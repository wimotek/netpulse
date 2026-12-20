package store

import (
	"fmt"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
)

// StoredSshProfile mirrors the Node.js StoredSshProfile schema in state.json.
type StoredSshProfile struct {
	ID                   string `json:"id"`
	Name                 string `json:"name"`
	GroupName            string `json:"groupName,omitempty"`
	Host                 string `json:"host"`
	Port                 int    `json:"port"`
	Username             string `json:"username"`
	AuthType             string `json:"authType"` // "password" | "privateKey"
	PasswordEncrypted    string `json:"passwordEncrypted,omitempty"`
	PrivateKeyEncrypted  string `json:"privateKeyEncrypted,omitempty"`
	PassphraseEncrypted  string `json:"passphraseEncrypted,omitempty"`
	LinkedHostID         string `json:"linkedHostId,omitempty"`
	KeepaliveIntervalSec int    `json:"keepaliveIntervalSec"`
	Notes                string `json:"notes,omitempty"`
	LastConnectedAt      string `json:"lastConnectedAt,omitempty"`
	CreatedAt            string `json:"createdAt"`
	UpdatedAt            string `json:"updatedAt"`
}

// SshProfilePublic is the redacted API view matching SshProfile in models.ts.
type SshProfilePublic struct {
	ID                   string `json:"id"`
	Name                 string `json:"name"`
	GroupName            string `json:"groupName,omitempty"`
	Host                 string `json:"host"`
	Port                 int    `json:"port"`
	Username             string `json:"username"`
	AuthType             string `json:"authType"`
	HasPassword          bool   `json:"hasPassword"`
	HasPrivateKey        bool   `json:"hasPrivateKey"`
	HasPassphrase        bool   `json:"hasPassphrase"`
	LinkedHostID         string `json:"linkedHostId,omitempty"`
	KeepaliveIntervalSec int    `json:"keepaliveIntervalSec"`
	Notes                string `json:"notes,omitempty"`
	LastConnectedAt      string `json:"lastConnectedAt,omitempty"`
	CreatedAt            string `json:"createdAt"`
	UpdatedAt            string `json:"updatedAt"`
}

// SshProfileSecrets carries plaintext SSH credentials in memory only.
type SshProfileSecrets struct {
	Password        string
	PrivateKey      string
	Passphrase      string
	ClearPassphrase bool
}

// ToPublic converts a stored SSH profile into a secret-free API payload.
func (p StoredSshProfile) ToPublic() SshProfilePublic {
	keepalive := p.KeepaliveIntervalSec
	if keepalive <= 0 {
		keepalive = 15
	}
	port := p.Port
	if port <= 0 {
		port = 22
	}
	authType := p.AuthType
	if authType != "privateKey" {
		authType = "password"
	}
	return SshProfilePublic{
		ID:                   p.ID,
		Name:                 p.Name,
		GroupName:            p.GroupName,
		Host:                 p.Host,
		Port:                 port,
		Username:             p.Username,
		AuthType:             authType,
		HasPassword:          p.PasswordEncrypted != "",
		HasPrivateKey:        p.PrivateKeyEncrypted != "",
		HasPassphrase:        p.PassphraseEncrypted != "",
		LinkedHostID:         p.LinkedHostID,
		KeepaliveIntervalSec: keepalive,
		Notes:                p.Notes,
		LastConnectedAt:      p.LastConnectedAt,
		CreatedAt:            p.CreatedAt,
		UpdatedAt:            p.UpdatedAt,
	}
}

func (s *Store) applySshProfileSecretsLocked(p *StoredSshProfile, sec SshProfileSecrets) error {
	if sec.Password != "" {
		enc, err := s.crypto.Encrypt(sec.Password)
		if err != nil {
			return err
		}
		p.PasswordEncrypted = enc
	}
	if trimmedKey := strings.TrimSpace(sec.PrivateKey); trimmedKey != "" {
		enc, err := s.crypto.Encrypt(trimmedKey)
		if err != nil {
			return err
		}
		p.PrivateKeyEncrypted = enc
	}
	if sec.ClearPassphrase {
		p.PassphraseEncrypted = ""
	} else if sec.Passphrase != "" {
		enc, err := s.crypto.Encrypt(sec.Passphrase)
		if err != nil {
			return err
		}
		p.PassphraseEncrypted = enc
	}
	return nil
}

// ListSshProfiles returns all SSH profiles with secrets redacted.
func (s *Store) ListSshProfiles() []SshProfilePublic {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SshProfilePublic, 0, len(s.state.SshProfiles))
	for _, p := range s.state.SshProfiles {
		out = append(out, p.ToPublic())
	}
	return out
}

// GetSshProfile returns a single stored SSH profile by ID.
func (s *Store) GetSshProfile(id string) (StoredSshProfile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.state.SshProfiles {
		if p.ID == id {
			return p, true
		}
	}
	return StoredSshProfile{}, false
}

// FindSshProfileByLinkedHost returns an existing SSH profile bound to a cloud host.
func (s *Store) FindSshProfileByLinkedHost(hostID string) (StoredSshProfile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.state.SshProfiles {
		if p.LinkedHostID != "" && p.LinkedHostID == hostID {
			return p, true
		}
	}
	return StoredSshProfile{}, false
}

// GetSshProfileSecrets decrypts stored SSH secrets for server-side dialing.
func (s *Store) GetSshProfileSecrets(id string) SshProfileSecrets {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.state.SshProfiles {
		if p.ID == id {
			var sec SshProfileSecrets
			if p.PasswordEncrypted != "" {
				sec.Password, _ = s.crypto.Decrypt(p.PasswordEncrypted)
			}
			if p.PrivateKeyEncrypted != "" {
				sec.PrivateKey, _ = s.crypto.Decrypt(p.PrivateKeyEncrypted)
			}
			if p.PassphraseEncrypted != "" {
				sec.Passphrase, _ = s.crypto.Decrypt(p.PassphraseEncrypted)
			}
			return sec
		}
	}
	return SshProfileSecrets{}
}

// CreateSshProfile encrypts credentials, prepends the profile, and persists state.json.
func (s *Store) CreateSshProfile(p StoredSshProfile, sec SshProfileSecrets) (StoredSshProfile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339)
	if p.ID == "" {
		p.ID = "ssh-" + crypto.RandomHex(5)
	}
	if p.Port < 1 || p.Port > 65535 {
		p.Port = 22
	}
	if p.AuthType != "privateKey" {
		p.AuthType = "password"
	}
	if p.KeepaliveIntervalSec < 5 {
		p.KeepaliveIntervalSec = 15
	} else if p.KeepaliveIntervalSec > 120 {
		p.KeepaliveIntervalSec = 120
	}
	p.CreatedAt = now
	p.UpdatedAt = now

	if err := s.applySshProfileSecretsLocked(&p, sec); err != nil {
		return StoredSshProfile{}, err
	}

	s.state.SshProfiles = append([]StoredSshProfile{p}, s.state.SshProfiles...)
	if err := s.saveStateLocked(); err != nil {
		return StoredSshProfile{}, err
	}
	return p, nil
}

// UpdateSshProfile mutates an existing SSH profile and optionally rotates encrypted secrets.
func (s *Store) UpdateSshProfile(id string, mutate func(p *StoredSshProfile), sec SshProfileSecrets) (StoredSshProfile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i := range s.state.SshProfiles {
		if s.state.SshProfiles[i].ID == id {
			p := &s.state.SshProfiles[i]
			if mutate != nil {
				mutate(p)
			}
			if p.Port < 1 || p.Port > 65535 {
				p.Port = 22
			}
			if p.AuthType != "privateKey" {
				p.AuthType = "password"
			}
			if p.KeepaliveIntervalSec < 5 {
				p.KeepaliveIntervalSec = 5
			} else if p.KeepaliveIntervalSec > 120 {
				p.KeepaliveIntervalSec = 120
			}
			if err := s.applySshProfileSecretsLocked(p, sec); err != nil {
				return StoredSshProfile{}, err
			}
			p.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			if err := s.saveStateLocked(); err != nil {
				return StoredSshProfile{}, err
			}
			return *p, nil
		}
	}
	return StoredSshProfile{}, fmt.Errorf("SSH profile not found")
}

// TouchSshProfileConnected records the lastConnectedAt timestamp for an SSH profile.
func (s *Store) TouchSshProfileConnected(id string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.SshProfiles {
		if s.state.SshProfiles[i].ID == id {
			s.state.SshProfiles[i].LastConnectedAt = time.Now().UTC().Format(time.RFC3339)
			_ = s.saveStateLocked()
			return
		}
	}
}

// DeleteSshProfile removes an SSH profile by ID and persists state.json.
func (s *Store) DeleteSshProfile(id string) (StoredSshProfile, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.state.SshProfiles {
		if p.ID == id {
			s.state.SshProfiles = append(s.state.SshProfiles[:i], s.state.SshProfiles[i+1:]...)
			if err := s.saveStateLocked(); err != nil {
				return StoredSshProfile{}, false, err
			}
			return p, true, nil
		}
	}
	return StoredSshProfile{}, false, nil
}
