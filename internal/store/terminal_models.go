package store

import (
	"fmt"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
)

// StoredSshKey stores a reusable SSH private key / certificate encrypted at rest.
type StoredSshKey struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	KeyType             string `json:"keyType,omitempty"` // "ED25519" | "RSA" | "ECDSA" | "DSA" | "PEM"
	Fingerprint         string `json:"fingerprint,omitempty"`
	PublicKey           string `json:"publicKey,omitempty"`
	PrivateKeyEncrypted string `json:"privateKeyEncrypted"`
	PassphraseEncrypted string `json:"passphraseEncrypted,omitempty"`
	Remark              string `json:"remark,omitempty"`
	CreatedAt           string `json:"createdAt"`
	UpdatedAt           string `json:"updatedAt"`
}

// SshKeyPublic is the secret-free API representation of a stored SSH key.
type SshKeyPublic struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	KeyType            string `json:"keyType"`
	Fingerprint        string `json:"fingerprint,omitempty"`
	PublicKey          string `json:"publicKey,omitempty"`
	HasPassphrase      bool   `json:"hasPassphrase"`
	LinkedProfileCount int    `json:"linkedProfileCount"`
	Remark             string `json:"remark,omitempty"`
	CreatedAt          string `json:"createdAt"`
	UpdatedAt          string `json:"updatedAt"`
}

// SshKeySecrets carries plaintext private key & passphrase in memory only.
type SshKeySecrets struct {
	PrivateKey string
	Passphrase string
}

// ToPublic converts a StoredSshKey into a redacted API payload.
func (k StoredSshKey) ToPublic(linkedCount int) SshKeyPublic {
	kt := strings.TrimSpace(k.KeyType)
	if kt == "" {
		kt = "PEM"
	}
	return SshKeyPublic{
		ID:                 k.ID,
		Name:               k.Name,
		KeyType:            kt,
		Fingerprint:        k.Fingerprint,
		PublicKey:          k.PublicKey,
		HasPassphrase:      k.PassphraseEncrypted != "",
		LinkedProfileCount: linkedCount,
		Remark:             k.Remark,
		CreatedAt:          k.CreatedAt,
		UpdatedAt:          k.UpdatedAt,
	}
}

// StoredSshProfile mirrors the Node.js StoredSshProfile schema in state.json.
type StoredSshProfile struct {
	ID                   string `json:"id"`
	Name                 string `json:"name"`
	GroupName            string `json:"groupName,omitempty"`
	Host                 string `json:"host"`
	Port                 int    `json:"port"`
	Username             string `json:"username"`
	AuthType             string `json:"authType"` // "password" | "privateKey"
	SshKeyID             string `json:"sshKeyId,omitempty"`
	SshKeyName           string `json:"sshKeyName,omitempty"`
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
	SshKeyID             string `json:"sshKeyId,omitempty"`
	SshKeyName           string `json:"sshKeyName,omitempty"`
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
		SshKeyID:             p.SshKeyID,
		SshKeyName:           p.SshKeyName,
		HasPassword:          p.PasswordEncrypted != "",
		HasPrivateKey:        p.PrivateKeyEncrypted != "" || p.SshKeyID != "",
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

// ListSshKeys returns all saved SSH keys with secret fields stripped and linked host counts computed.
func (s *Store) ListSshKeys() []SshKeyPublic {
	s.mu.RLock()
	defer s.mu.RUnlock()
	counts := make(map[string]int, len(s.state.SshKeys))
	for _, p := range s.state.SshProfiles {
		if p.SshKeyID != "" {
			counts[p.SshKeyID]++
		}
	}
	out := make([]SshKeyPublic, 0, len(s.state.SshKeys))
	for _, k := range s.state.SshKeys {
		out = append(out, k.ToPublic(counts[k.ID]))
	}
	return out
}

// GetSshKey returns a stored SSH key record by ID.
func (s *Store) GetSshKey(id string) (StoredSshKey, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, k := range s.state.SshKeys {
		if k.ID == id {
			return k, true
		}
	}
	return StoredSshKey{}, false
}

// GetSshKeySecrets decrypts a saved SSH key's private key and passphrase in memory.
func (s *Store) GetSshKeySecrets(id string) (SshKeySecrets, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, k := range s.state.SshKeys {
		if k.ID == id {
			var sec SshKeySecrets
			if k.PrivateKeyEncrypted != "" {
				sec.PrivateKey, _ = s.crypto.Decrypt(k.PrivateKeyEncrypted)
			}
			if k.PassphraseEncrypted != "" {
				sec.Passphrase, _ = s.crypto.Decrypt(k.PassphraseEncrypted)
			}
			return sec, true
		}
	}
	return SshKeySecrets{}, false
}

// CreateSshKey encrypts and stores a reusable SSH key/certificate.
func (s *Store) CreateSshKey(k StoredSshKey, sec SshKeySecrets) (StoredSshKey, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	trimmedKey := strings.TrimSpace(sec.PrivateKey)
	if trimmedKey == "" {
		return StoredSshKey{}, fmt.Errorf("SSH 私钥内容不能为空")
	}
	encKey, err := s.crypto.Encrypt(trimmedKey)
	if err != nil {
		return StoredSshKey{}, err
	}
	k.PrivateKeyEncrypted = encKey
	if sec.Passphrase != "" {
		encPass, err := s.crypto.Encrypt(sec.Passphrase)
		if err != nil {
			return StoredSshKey{}, err
		}
		k.PassphraseEncrypted = encPass
	}

	now := time.Now().UTC().Format(time.RFC3339)
	if k.ID == "" {
		k.ID = "sshkey-" + crypto.RandomHex(5)
	}
	if strings.TrimSpace(k.KeyType) == "" {
		k.KeyType = "PEM"
	}
	k.CreatedAt = now
	k.UpdatedAt = now

	s.state.SshKeys = append([]StoredSshKey{k}, s.state.SshKeys...)
	if err := s.saveStateLocked(); err != nil {
		return StoredSshKey{}, err
	}
	return k, nil
}

// DeleteSshKey removes an SSH key by ID. If force is false and profiles still reference it, returns an error.
func (s *Store) DeleteSshKey(id string, force bool) (StoredSshKey, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	linked := 0
	for _, p := range s.state.SshProfiles {
		if p.SshKeyID == id {
			linked++
		}
	}
	if linked > 0 && !force {
		return StoredSshKey{}, false, fmt.Errorf("该密钥正被 %d 台 SSH 主机引用，请先切换主机认证方式后再删除", linked)
	}

	for i, k := range s.state.SshKeys {
		if k.ID == id {
			s.state.SshKeys = append(s.state.SshKeys[:i], s.state.SshKeys[i+1:]...)
			if linked > 0 {
				for pi := range s.state.SshProfiles {
					if s.state.SshProfiles[pi].SshKeyID == id {
						s.state.SshProfiles[pi].SshKeyID = ""
						s.state.SshProfiles[pi].SshKeyName = ""
					}
				}
			}
			if err := s.saveStateLocked(); err != nil {
				return StoredSshKey{}, false, err
			}
			return k, true, nil
		}
	}
	return StoredSshKey{}, false, nil
}

// ListSshProfiles returns all SSH profiles with secrets redacted.
func (s *Store) ListSshProfiles() []SshProfilePublic {
	s.mu.RLock()
	defer s.mu.RUnlock()
	keyNames := make(map[string]string, len(s.state.SshKeys))
	for _, k := range s.state.SshKeys {
		keyNames[k.ID] = k.Name
	}
	out := make([]SshProfilePublic, 0, len(s.state.SshProfiles))
	for _, p := range s.state.SshProfiles {
		pub := p.ToPublic()
		if pub.SshKeyID != "" {
			if name, ok := keyNames[pub.SshKeyID]; ok {
				pub.SshKeyName = name
			}
		}
		out = append(out, pub)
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
// If the profile references a reusable SshKeyID from the SSH Key Vault, that key is resolved automatically.
func (s *Store) GetSshProfileSecrets(id string) SshProfileSecrets {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.state.SshProfiles {
		if p.ID == id {
			var sec SshProfileSecrets
			if p.PasswordEncrypted != "" {
				sec.Password, _ = s.crypto.Decrypt(p.PasswordEncrypted)
			}
			if p.SshKeyID != "" {
				for _, k := range s.state.SshKeys {
					if k.ID == p.SshKeyID {
						if k.PrivateKeyEncrypted != "" {
							sec.PrivateKey, _ = s.crypto.Decrypt(k.PrivateKeyEncrypted)
						}
						if k.PassphraseEncrypted != "" {
							sec.Passphrase, _ = s.crypto.Decrypt(k.PassphraseEncrypted)
						}
						break
					}
				}
			}
			if sec.PrivateKey == "" && p.PrivateKeyEncrypted != "" {
				sec.PrivateKey, _ = s.crypto.Decrypt(p.PrivateKeyEncrypted)
			}
			if sec.Passphrase == "" && p.PassphraseEncrypted != "" {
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
	if p.SshKeyID != "" && p.SshKeyName == "" {
		for _, k := range s.state.SshKeys {
			if k.ID == p.SshKeyID {
				p.SshKeyName = k.Name
				break
			}
		}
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
			if p.SshKeyID != "" {
				p.SshKeyName = ""
				for _, k := range s.state.SshKeys {
					if k.ID == p.SshKeyID {
						p.SshKeyName = k.Name
						break
					}
				}
			} else {
				p.SshKeyName = ""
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
