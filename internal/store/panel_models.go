package store

import (
	"errors"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
)

// ---- Batch 5: Host Panel, OpenResty/Websites, Container Prefs, SSL/ACME, Databases & Backups ----

// PanelComposeStack persists a Docker Compose stack definition per node.
type PanelComposeStack struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	NodeID      string `json:"nodeId"`
	WorkDir     string `json:"workDir"`
	ComposeYaml string `json:"composeYaml"`
	LastStatus  string `json:"lastStatus,omitempty"`
	CreatedAt   string `json:"createdAt"`
	UpdatedAt   string `json:"updatedAt"`
}

// PanelOpenRestyConfig persists unified single-directory OpenResty configuration per node.
type PanelOpenRestyConfig struct {
	NodeID        string `json:"nodeId"`
	BaseDir       string `json:"baseDir"`
	HTTPPort      int    `json:"httpPort"`
	HTTPSPort     int    `json:"httpsPort"`
	Image         string `json:"image"`
	ContainerName string `json:"containerName"`
	Mode          string `json:"mode"` // "docker" | "native"
	UpdatedAt     string `json:"updatedAt"`
}

// PanelWebsite persists a managed OpenResty/Nginx virtual host.
type PanelWebsite struct {
	ID            string   `json:"id"`
	NodeID        string   `json:"nodeId"`
	Name          string   `json:"name"`
	PrimaryDomain string   `json:"primaryDomain"`
	Aliases       []string `json:"aliases"`
	Type          string   `json:"type"` // "static" | "proxy" | "redirect"
	Enabled       bool     `json:"enabled"`
	HTTPPort      int      `json:"httpPort"`
	HTTPSEnabled  bool     `json:"httpsEnabled"`
	HTTPSPort     int      `json:"httpsPort"`
	ForceHTTPS    bool     `json:"forceHttps"`
	HTTP2         bool     `json:"http2"`
	Gzip          bool     `json:"gzip"`
	WebSocket     bool     `json:"websocket"`
	RootDir       string   `json:"rootDir"`
	ConfPath      string   `json:"confPath"`
	CertDir       string   `json:"certDir"`
	SslCertID     string   `json:"sslCertId,omitempty"`
	ProxyPass     string   `json:"proxyPass,omitempty"`
	RedirectURL   string   `json:"redirectUrl,omitempty"`
	RedirectCode  int      `json:"redirectCode,omitempty"`
	IndexFiles    string   `json:"indexFiles,omitempty"`
	Remark        string   `json:"remark,omitempty"`
	CreatedAt     string   `json:"createdAt"`
	UpdatedAt     string   `json:"updatedAt"`
}

// PanelContainerPrefs persists per-node container pinning, hiding, and custom remarks.
type PanelContainerPrefs struct {
	Pinned    []string          `json:"pinned"`
	Hidden    []string          `json:"hidden"`
	Remarks   map[string]string `json:"remarks"`
	UpdatedAt string            `json:"updatedAt,omitempty"`
}

// StoredAcmeAccount persists an ACME CA account with encrypted EAB HMAC key.
type StoredAcmeAccount struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	Email               string `json:"email"`
	Provider            string `json:"provider"` // letsencrypt | letsencrypt_staging | zerossl | google | buypass | custom
	DirectoryURL        string `json:"directoryUrl,omitempty"`
	KeyAlgorithm        string `json:"keyAlgorithm"` // EC-256 | EC-384 | RSA-2048 | RSA-4096
	EabKid              string `json:"eabKid,omitempty"`
	EabHmacKeyEncrypted string `json:"eabHmacKeyEncrypted,omitempty"`
	IsDefault           bool   `json:"isDefault"`
	Status              string `json:"status"` // active | pending | error
	LastError           string `json:"lastError,omitempty"`
	CreatedAt           string `json:"createdAt"`
	UpdatedAt           string `json:"updatedAt"`
}

// PublicAcmeAccount is the redacted API projection of StoredAcmeAccount.
type PublicAcmeAccount struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Email         string `json:"email"`
	Provider      string `json:"provider"`
	DirectoryURL  string `json:"directoryUrl,omitempty"`
	KeyAlgorithm  string `json:"keyAlgorithm"`
	EabKid        string `json:"eabKid,omitempty"`
	HasEabHmacKey bool   `json:"hasEabHmacKey"`
	IsDefault     bool   `json:"isDefault"`
	Status        string `json:"status"`
	LastError     string `json:"lastError,omitempty"`
	CreatedAt     string `json:"createdAt"`
	UpdatedAt     string `json:"updatedAt"`
}

// ToPublic redacts EAB HMAC key material.
func (a StoredAcmeAccount) ToPublic() PublicAcmeAccount {
	return PublicAcmeAccount{
		ID:            a.ID,
		Name:          a.Name,
		Email:         a.Email,
		Provider:      a.Provider,
		DirectoryURL:  a.DirectoryURL,
		KeyAlgorithm:  a.KeyAlgorithm,
		EabKid:        a.EabKid,
		HasEabHmacKey: a.EabHmacKeyEncrypted != "",
		IsDefault:     a.IsDefault,
		Status:        a.Status,
		LastError:     a.LastError,
		CreatedAt:     a.CreatedAt,
		UpdatedAt:     a.UpdatedAt,
	}
}

// SslCertDeployment tracks where a managed SSL certificate has been pushed.
type SslCertDeployment struct {
	ID            string `json:"id"`
	Kind          string `json:"kind"` // website | panel_https | custom_path
	NodeID        string `json:"nodeId"`
	WebsiteID     string `json:"websiteId,omitempty"`
	WebsiteDomain string `json:"websiteDomain,omitempty"`
	TargetDir     string `json:"targetDir,omitempty"`
	DeployedAt    string `json:"deployedAt"`
	Status        string `json:"status"` // synced | error
	Message       string `json:"message,omitempty"`
}

// StoredSslCertificate persists a managed SSL certificate with AES-256-GCM encrypted private key PEM.
type StoredSslCertificate struct {
	ID                string              `json:"id"`
	Name              string              `json:"name"`
	PrimaryDomain     string              `json:"primaryDomain"`
	Domains           []string            `json:"domains"`
	Source            string              `json:"source"` // acme_dns | acme_http | manual_upload | self_signed | node_imported
	Status            string              `json:"status"` // valid | expiring | expired | pending | issuing | failed
	AcmeAccountID     string              `json:"acmeAccountId,omitempty"`
	DnsProviderID     string              `json:"dnsProviderId,omitempty"`
	WebrootNodeID     string              `json:"webrootNodeId,omitempty"`
	WebrootPath       string              `json:"webrootPath,omitempty"`
	KeyAlgorithm      string              `json:"keyAlgorithm"`
	Issuer            string              `json:"issuer,omitempty"`
	Subject           string              `json:"subject,omitempty"`
	SerialNumber      string              `json:"serialNumber,omitempty"`
	FingerprintSha256 string              `json:"fingerprintSha256,omitempty"`
	ValidFrom         string              `json:"validFrom,omitempty"`
	ValidTo           string              `json:"validTo,omitempty"`
	DaysRemaining     *int                `json:"daysRemaining,omitempty"`
	CertPem           string              `json:"certPem,omitempty"`
	KeyPemEncrypted   string              `json:"keyPemEncrypted,omitempty"`
	AutoRenew         bool                `json:"autoRenew"`
	RenewBeforeDays   int                 `json:"renewBeforeDays"`
	AutoPushOnRenew   bool                `json:"autoPushOnRenew"`
	Deployments       []SslCertDeployment `json:"deployments"`
	LastIssuedAt      string              `json:"lastIssuedAt,omitempty"`
	LastRenewedAt     string              `json:"lastRenewedAt,omitempty"`
	LastError         string              `json:"lastError,omitempty"`
	LastLog           string              `json:"lastLog,omitempty"`
	Remark            string              `json:"remark,omitempty"`
	CreatedAt         string              `json:"createdAt"`
	UpdatedAt         string              `json:"updatedAt"`
}

// PublicSslCertificate is the redacted API projection of StoredSslCertificate (omits certPem and encrypted key).
type PublicSslCertificate struct {
	ID                string              `json:"id"`
	Name              string              `json:"name"`
	PrimaryDomain     string              `json:"primaryDomain"`
	Domains           []string            `json:"domains"`
	Source            string              `json:"source"`
	Status            string              `json:"status"`
	AcmeAccountID     string              `json:"acmeAccountId,omitempty"`
	DnsProviderID     string              `json:"dnsProviderId,omitempty"`
	WebrootNodeID     string              `json:"webrootNodeId,omitempty"`
	WebrootPath       string              `json:"webrootPath,omitempty"`
	KeyAlgorithm      string              `json:"keyAlgorithm"`
	Issuer            string              `json:"issuer,omitempty"`
	Subject           string              `json:"subject,omitempty"`
	SerialNumber      string              `json:"serialNumber,omitempty"`
	FingerprintSha256 string              `json:"fingerprintSha256,omitempty"`
	ValidFrom         string              `json:"validFrom,omitempty"`
	ValidTo           string              `json:"validTo,omitempty"`
	DaysRemaining     *int                `json:"daysRemaining,omitempty"`
	HasCert           bool                `json:"hasCert"`
	HasKey            bool                `json:"hasKey"`
	AutoRenew         bool                `json:"autoRenew"`
	RenewBeforeDays   int                 `json:"renewBeforeDays"`
	AutoPushOnRenew   bool                `json:"autoPushOnRenew"`
	Deployments       []SslCertDeployment `json:"deployments"`
	LastIssuedAt      string              `json:"lastIssuedAt,omitempty"`
	LastRenewedAt     string              `json:"lastRenewedAt,omitempty"`
	LastError         string              `json:"lastError,omitempty"`
	LastLog           string              `json:"lastLog,omitempty"`
	Remark            string              `json:"remark,omitempty"`
	CreatedAt         string              `json:"createdAt"`
	UpdatedAt         string              `json:"updatedAt"`
}

// ToPublic recomputes live daysRemaining/status and strips private key / full PEM payload.
func (c StoredSslCertificate) ToPublic() PublicSslCertificate {
	status := c.Status
	days := c.DaysRemaining
	if c.ValidTo != "" {
		if t, err := time.Parse(time.RFC3339, c.ValidTo); err == nil {
			rem := int(time.Until(t).Hours() / 24)
			days = &rem
			if status != "issuing" && status != "pending" {
				if rem <= 0 {
					status = "expired"
				} else if rem <= max(1, c.RenewBeforeDays) {
					status = "expiring"
				} else if c.CertPem != "" {
					status = "valid"
				}
			}
		}
	}
	domains := c.Domains
	if domains == nil {
		domains = []string{}
	}
	deployments := c.Deployments
	if deployments == nil {
		deployments = []SslCertDeployment{}
	}
	return PublicSslCertificate{
		ID:                c.ID,
		Name:              c.Name,
		PrimaryDomain:     c.PrimaryDomain,
		Domains:           domains,
		Source:            c.Source,
		Status:            status,
		AcmeAccountID:     c.AcmeAccountID,
		DnsProviderID:     c.DnsProviderID,
		WebrootNodeID:     c.WebrootNodeID,
		WebrootPath:       c.WebrootPath,
		KeyAlgorithm:      c.KeyAlgorithm,
		Issuer:            c.Issuer,
		Subject:           c.Subject,
		SerialNumber:      c.SerialNumber,
		FingerprintSha256: c.FingerprintSha256,
		ValidFrom:         c.ValidFrom,
		ValidTo:           c.ValidTo,
		DaysRemaining:     days,
		HasCert:           c.CertPem != "",
		HasKey:            c.KeyPemEncrypted != "",
		AutoRenew:         c.AutoRenew,
		RenewBeforeDays:   c.RenewBeforeDays,
		AutoPushOnRenew:   c.AutoPushOnRenew,
		Deployments:       deployments,
		LastIssuedAt:      c.LastIssuedAt,
		LastRenewedAt:     c.LastRenewedAt,
		LastError:         c.LastError,
		LastLog:           c.LastLog,
		Remark:            c.Remark,
		CreatedAt:         c.CreatedAt,
		UpdatedAt:         c.UpdatedAt,
	}
}

// StoredDatabaseInstance persists a managed database connection with encrypted password.
type StoredDatabaseInstance struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Engine            string `json:"engine"` // mysql | mariadb | postgresql | redis | sqlite | mongodb
	Mode              string `json:"mode"`   // docker | remote | local_file
	NodeID            string `json:"nodeId"`
	ContainerName     string `json:"containerName,omitempty"`
	Host              string `json:"host"`
	Port              int    `json:"port"`
	Username          string `json:"username,omitempty"`
	DefaultDatabase   string `json:"defaultDatabase,omitempty"`
	FilePath          string `json:"filePath,omitempty"`
	Charset           string `json:"charset,omitempty"`
	PasswordEncrypted string `json:"passwordEncrypted,omitempty"`
	PasswordPreview   string `json:"passwordPreview,omitempty"`
	Version           string `json:"version,omitempty"`
	Status            string `json:"status"` // online | offline | unverified
	LastLatencyMs     *int   `json:"lastLatencyMs,omitempty"`
	LastCheckedAt     string `json:"lastCheckedAt,omitempty"`
	LastBackupAt      string `json:"lastBackupAt,omitempty"`
	LastError         string `json:"lastError,omitempty"`
	Notes             string `json:"notes,omitempty"`
	CreatedAt         string `json:"createdAt"`
	UpdatedAt         string `json:"updatedAt"`
}

// PublicDatabaseInstance is the redacted API projection of StoredDatabaseInstance.
type PublicDatabaseInstance struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Engine          string `json:"engine"`
	Mode            string `json:"mode"`
	NodeID          string `json:"nodeId"`
	ContainerName   string `json:"containerName,omitempty"`
	Host            string `json:"host"`
	Port            int    `json:"port"`
	Username        string `json:"username,omitempty"`
	DefaultDatabase string `json:"defaultDatabase,omitempty"`
	FilePath        string `json:"filePath,omitempty"`
	Charset         string `json:"charset,omitempty"`
	HasPassword     bool   `json:"hasPassword"`
	PasswordPreview string `json:"passwordPreview,omitempty"`
	Version         string `json:"version,omitempty"`
	Status          string `json:"status"`
	LastLatencyMs   *int   `json:"lastLatencyMs,omitempty"`
	LastCheckedAt   string `json:"lastCheckedAt,omitempty"`
	LastBackupAt    string `json:"lastBackupAt,omitempty"`
	LastError       string `json:"lastError,omitempty"`
	Notes           string `json:"notes,omitempty"`
	CreatedAt       string `json:"createdAt"`
	UpdatedAt       string `json:"updatedAt"`
}

// ToPublic strips the encrypted database password.
func (d StoredDatabaseInstance) ToPublic() PublicDatabaseInstance {
	return PublicDatabaseInstance{
		ID:              d.ID,
		Name:            d.Name,
		Engine:          d.Engine,
		Mode:            d.Mode,
		NodeID:          d.NodeID,
		ContainerName:   d.ContainerName,
		Host:            d.Host,
		Port:            d.Port,
		Username:        d.Username,
		DefaultDatabase: d.DefaultDatabase,
		FilePath:        d.FilePath,
		Charset:         d.Charset,
		HasPassword:     d.PasswordEncrypted != "",
		PasswordPreview: d.PasswordPreview,
		Version:         d.Version,
		Status:          d.Status,
		LastLatencyMs:   d.LastLatencyMs,
		LastCheckedAt:   d.LastCheckedAt,
		LastBackupAt:    d.LastBackupAt,
		LastError:       d.LastError,
		Notes:           d.Notes,
		CreatedAt:       d.CreatedAt,
		UpdatedAt:       d.UpdatedAt,
	}
}

// BackupArchiveRecord tracks state & database backup archives stored under <dataDir>/backups/.
type BackupArchiveRecord struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	Kind           string         `json:"kind"` // full_state | selective_state | database_dump | pre_restore_guard
	Scopes         []string       `json:"scopes"`
	Filename       string         `json:"filename"`
	StorageDir     string         `json:"storageDir,omitempty"`
	SizeBytes      int64          `json:"sizeBytes"`
	Sha256         string         `json:"sha256"`
	Encrypted      bool           `json:"encrypted"`
	IncludeSecrets bool           `json:"includeSecrets"`
	SourceHost     string         `json:"sourceHost"`
	DatabaseID     string         `json:"databaseId,omitempty"`
	DatabaseName   string         `json:"databaseName,omitempty"`
	ItemCounts     map[string]int `json:"itemCounts"`
	Notes          string         `json:"notes,omitempty"`
	CreatedBy      string         `json:"createdBy"`
	CreatedAt      string         `json:"createdAt"`
}

// =========================================================================
// Panel Compose Stacks CRUD
// =========================================================================

// ListPanelStacks returns Compose stacks, optionally filtered by nodeId.
func (s *Store) ListPanelStacks(nodeID string) []PanelComposeStack {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PanelComposeStack, 0, len(s.state.PanelStacks))
	for _, st := range s.state.PanelStacks {
		if nodeID != "" && st.NodeID != nodeID {
			continue
		}
		out = append(out, st)
	}
	return out
}

// GetPanelStack retrieves a single Compose stack by ID.
func (s *Store) GetPanelStack(id string) (PanelComposeStack, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, st := range s.state.PanelStacks {
		if st.ID == id {
			return st, true
		}
	}
	return PanelComposeStack{}, false
}

// UpsertPanelStack creates or updates a Compose stack.
func (s *Store) UpsertPanelStack(stack PanelComposeStack) (PanelComposeStack, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if stack.ID == "" {
		stack.ID = "stk-" + crypto.RandomHex(5)
	}
	if stack.CreatedAt == "" {
		stack.CreatedAt = now
	}
	stack.UpdatedAt = now
	for i := range s.state.PanelStacks {
		if s.state.PanelStacks[i].ID == stack.ID {
			stack.CreatedAt = s.state.PanelStacks[i].CreatedAt
			s.state.PanelStacks[i] = stack
			return stack, s.saveStateLocked()
		}
	}
	s.state.PanelStacks = append(s.state.PanelStacks, stack)
	return stack, s.saveStateLocked()
}

// DeletePanelStack removes a Compose stack by ID.
func (s *Store) DeletePanelStack(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.PanelStacks {
		if s.state.PanelStacks[i].ID == id {
			s.state.PanelStacks = append(s.state.PanelStacks[:i], s.state.PanelStacks[i+1:]...)
			return true, s.saveStateLocked()
		}
	}
	return false, nil
}

// =========================================================================
// OpenResty Config & Websites CRUD
// =========================================================================

// GetPanelOpenRestyConfig returns the OpenResty config for a node, if configured.
func (s *Store) GetPanelOpenRestyConfig(nodeID string) (PanelOpenRestyConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state.PanelOpenRestyConfigs == nil {
		return PanelOpenRestyConfig{}, false
	}
	cfg, ok := s.state.PanelOpenRestyConfigs[nodeID]
	return cfg, ok
}

// SavePanelOpenRestyConfig persists a node's OpenResty configuration.
func (s *Store) SavePanelOpenRestyConfig(cfg PanelOpenRestyConfig) (PanelOpenRestyConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.PanelOpenRestyConfigs == nil {
		s.state.PanelOpenRestyConfigs = make(map[string]PanelOpenRestyConfig)
	}
	cfg.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	s.state.PanelOpenRestyConfigs[cfg.NodeID] = cfg
	return cfg, s.saveStateLocked()
}

// ListPanelWebsites returns managed websites, optionally filtered by nodeId.
func (s *Store) ListPanelWebsites(nodeID string) []PanelWebsite {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PanelWebsite, 0, len(s.state.PanelWebsites))
	for _, w := range s.state.PanelWebsites {
		if nodeID != "" && w.NodeID != nodeID {
			continue
		}
		if w.Aliases == nil {
			w.Aliases = []string{}
		}
		out = append(out, w)
	}
	return out
}

// GetPanelWebsite retrieves a website by ID.
func (s *Store) GetPanelWebsite(id string) (PanelWebsite, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, w := range s.state.PanelWebsites {
		if w.ID == id {
			if w.Aliases == nil {
				w.Aliases = []string{}
			}
			return w, true
		}
	}
	return PanelWebsite{}, false
}

// UpsertPanelWebsite creates or updates a managed website.
func (s *Store) UpsertPanelWebsite(site PanelWebsite) (PanelWebsite, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if site.ID == "" {
		site.ID = "web-" + crypto.RandomHex(5)
	}
	if site.Aliases == nil {
		site.Aliases = []string{}
	}
	if site.CreatedAt == "" {
		site.CreatedAt = now
	}
	site.UpdatedAt = now
	for i := range s.state.PanelWebsites {
		if s.state.PanelWebsites[i].ID == site.ID {
			site.CreatedAt = s.state.PanelWebsites[i].CreatedAt
			s.state.PanelWebsites[i] = site
			return site, s.saveStateLocked()
		}
	}
	s.state.PanelWebsites = append(s.state.PanelWebsites, site)
	return site, s.saveStateLocked()
}

// DeletePanelWebsite removes a website by ID.
func (s *Store) DeletePanelWebsite(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.PanelWebsites {
		if s.state.PanelWebsites[i].ID == id {
			s.state.PanelWebsites = append(s.state.PanelWebsites[:i], s.state.PanelWebsites[i+1:]...)
			return true, s.saveStateLocked()
		}
	}
	return false, nil
}

// =========================================================================
// Container List Preferences (Pin / Hide / Remarks)
// =========================================================================

// GetContainerPrefs returns the container prefs for a node (empty defaults if unset).
func (s *Store) GetContainerPrefs(nodeID string) PanelContainerPrefs {
	s.mu.RLock()
	defer s.mu.RUnlock()
	key := strings.TrimSpace(nodeID)
	if key == "" {
		key = "local"
	}
	if s.state.PanelContainerPrefs != nil {
		if p, ok := s.state.PanelContainerPrefs[key]; ok {
			pinned := append([]string{}, p.Pinned...)
			hidden := append([]string{}, p.Hidden...)
			remarks := make(map[string]string, len(p.Remarks))
			for k, v := range p.Remarks {
				remarks[k] = v
			}
			return PanelContainerPrefs{
				Pinned:    pinned,
				Hidden:    hidden,
				Remarks:   remarks,
				UpdatedAt: p.UpdatedAt,
			}
		}
	}
	return PanelContainerPrefs{
		Pinned:  []string{},
		Hidden:  []string{},
		Remarks: map[string]string{},
	}
}

// SaveContainerPrefs merges and persists container pin/hide/remark preferences for a node.
func (s *Store) SaveContainerPrefs(nodeID string, pinned *[]string, hidden *[]string, remarks map[string]string) (PanelContainerPrefs, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.TrimSpace(nodeID)
	if key == "" {
		key = "local"
	}
	if s.state.PanelContainerPrefs == nil {
		s.state.PanelContainerPrefs = make(map[string]PanelContainerPrefs)
	}
	cur := s.state.PanelContainerPrefs[key]
	if cur.Pinned == nil {
		cur.Pinned = []string{}
	}
	if cur.Hidden == nil {
		cur.Hidden = []string{}
	}
	if cur.Remarks == nil {
		cur.Remarks = map[string]string{}
	}
	if pinned != nil {
		cur.Pinned = dedupeTrimmed(*pinned)
	}
	if hidden != nil {
		cur.Hidden = dedupeTrimmed(*hidden)
	}
	if remarks != nil {
		nextRemarks := make(map[string]string, len(remarks))
		for k, v := range remarks {
			ck := strings.TrimSpace(k)
			cv := strings.TrimSpace(v)
			if ck != "" && cv != "" {
				nextRemarks[ck] = cv
			}
		}
		cur.Remarks = nextRemarks
	}
	cur.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	s.state.PanelContainerPrefs[key] = cur
	return cur, s.saveStateLocked()
}

func dedupeTrimmed(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}

// =========================================================================
// ACME Accounts CRUD
// =========================================================================

// ListAcmeAccounts returns all stored ACME accounts.
func (s *Store) ListAcmeAccounts() []StoredAcmeAccount {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]StoredAcmeAccount, len(s.state.AcmeAccounts))
	copy(out, s.state.AcmeAccounts)
	return out
}

// GetAcmeAccount retrieves an ACME account by ID.
func (s *Store) GetAcmeAccount(id string) (StoredAcmeAccount, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.state.AcmeAccounts {
		if a.ID == id {
			return a, true
		}
	}
	return StoredAcmeAccount{}, false
}

// CreateAcmeAccount encrypts optional EAB HMAC key and stores a new ACME account.
func (s *Store) CreateAcmeAccount(acc StoredAcmeAccount, plainEabHmacKey string) (StoredAcmeAccount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if acc.ID == "" {
		acc.ID = "acme-" + crypto.RandomHex(5)
	}
	if strings.TrimSpace(plainEabHmacKey) != "" {
		enc, err := s.crypto.Encrypt(strings.TrimSpace(plainEabHmacKey))
		if err != nil {
			return StoredAcmeAccount{}, err
		}
		acc.EabHmacKeyEncrypted = enc
	}
	if len(s.state.AcmeAccounts) == 0 {
		acc.IsDefault = true
	}
	if acc.IsDefault {
		for i := range s.state.AcmeAccounts {
			s.state.AcmeAccounts[i].IsDefault = false
		}
	}
	acc.CreatedAt = now
	acc.UpdatedAt = now
	s.state.AcmeAccounts = append(s.state.AcmeAccounts, acc)
	return acc, s.saveStateLocked()
}

// DeleteAcmeAccount deletes an ACME account by ID.
func (s *Store) DeleteAcmeAccount(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.AcmeAccounts {
		if s.state.AcmeAccounts[i].ID == id {
			wasDefault := s.state.AcmeAccounts[i].IsDefault
			s.state.AcmeAccounts = append(s.state.AcmeAccounts[:i], s.state.AcmeAccounts[i+1:]...)
			if wasDefault && len(s.state.AcmeAccounts) > 0 {
				s.state.AcmeAccounts[0].IsDefault = true
			}
			return true, s.saveStateLocked()
		}
	}
	return false, nil
}

// DecryptAcmeEabKey decrypts the stored EAB HMAC key for an ACME account.
func (s *Store) DecryptAcmeEabKey(acc StoredAcmeAccount) (string, error) {
	if acc.EabHmacKeyEncrypted == "" {
		return "", nil
	}
	return s.crypto.Decrypt(acc.EabHmacKeyEncrypted)
}

// =========================================================================
// SSL Certificates CRUD
// =========================================================================

// ListSslCertificates returns all stored SSL certificates.
func (s *Store) ListSslCertificates() []StoredSslCertificate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]StoredSslCertificate, len(s.state.SslCertificates))
	copy(out, s.state.SslCertificates)
	return out
}

// GetSslCertificate retrieves an SSL certificate by ID.
func (s *Store) GetSslCertificate(id string) (StoredSslCertificate, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, c := range s.state.SslCertificates {
		if c.ID == id {
			return c, true
		}
	}
	return StoredSslCertificate{}, false
}

// UpsertSslCertificate encrypts optional private key PEM and persists a certificate record.
func (s *Store) UpsertSslCertificate(cert StoredSslCertificate, plainKeyPem string) (StoredSslCertificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if cert.ID == "" {
		cert.ID = "ssl-" + crypto.RandomHex(5)
	}
	if cert.Domains == nil {
		cert.Domains = []string{}
	}
	if cert.Deployments == nil {
		cert.Deployments = []SslCertDeployment{}
	}
	if plainKeyPem != "" {
		enc, err := s.crypto.Encrypt(plainKeyPem)
		if err != nil {
			return StoredSslCertificate{}, err
		}
		cert.KeyPemEncrypted = enc
	}
	cert.UpdatedAt = now
	for i := range s.state.SslCertificates {
		if s.state.SslCertificates[i].ID == cert.ID {
			if cert.CreatedAt == "" {
				cert.CreatedAt = s.state.SslCertificates[i].CreatedAt
			}
			if cert.KeyPemEncrypted == "" {
				cert.KeyPemEncrypted = s.state.SslCertificates[i].KeyPemEncrypted
			}
			s.state.SslCertificates[i] = cert
			return cert, s.saveStateLocked()
		}
	}
	if cert.CreatedAt == "" {
		cert.CreatedAt = now
	}
	s.state.SslCertificates = append(s.state.SslCertificates, cert)
	return cert, s.saveStateLocked()
}

// DeleteSslCertificate removes an SSL certificate by ID.
func (s *Store) DeleteSslCertificate(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.SslCertificates {
		if s.state.SslCertificates[i].ID == id {
			s.state.SslCertificates = append(s.state.SslCertificates[:i], s.state.SslCertificates[i+1:]...)
			return true, s.saveStateLocked()
		}
	}
	return false, nil
}

// DecryptSslPrivateKey decrypts the private key PEM for a managed certificate.
func (s *Store) DecryptSslPrivateKey(cert StoredSslCertificate) (string, error) {
	if cert.KeyPemEncrypted == "" {
		return "", errors.New("certificate has no stored private key")
	}
	return s.crypto.Decrypt(cert.KeyPemEncrypted)
}

// =========================================================================
// Managed Databases CRUD
// =========================================================================

// ListDatabases returns managed database instances, optionally filtered by nodeId.
func (s *Store) ListDatabases(nodeID string) []StoredDatabaseInstance {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]StoredDatabaseInstance, 0, len(s.state.Databases))
	for _, db := range s.state.Databases {
		if nodeID != "" && db.NodeID != nodeID {
			continue
		}
		out = append(out, db)
	}
	return out
}

// GetDatabase retrieves a managed database instance by ID.
func (s *Store) GetDatabase(id string) (StoredDatabaseInstance, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, db := range s.state.Databases {
		if db.ID == id {
			return db, true
		}
	}
	return StoredDatabaseInstance{}, false
}

// CreateDatabase encrypts optional password and stores a new managed database instance.
func (s *Store) CreateDatabase(db StoredDatabaseInstance, plainPassword string) (StoredDatabaseInstance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if db.ID == "" {
		db.ID = "db-" + crypto.RandomHex(5)
	}
	if plainPassword != "" {
		enc, err := s.crypto.Encrypt(plainPassword)
		if err != nil {
			return StoredDatabaseInstance{}, err
		}
		db.PasswordEncrypted = enc
		db.PasswordPreview = maskSecretPreview(plainPassword)
	}
	if db.Status == "" {
		db.Status = "unverified"
	}
	db.CreatedAt = now
	db.UpdatedAt = now
	s.state.Databases = append(s.state.Databases, db)
	return db, s.saveStateLocked()
}

// UpdateDatabase modifies an existing database instance and optionally updates/clears its password.
func (s *Store) UpdateDatabase(id string, mutate func(d *StoredDatabaseInstance), plainPassword *string, clearPassword bool) (StoredDatabaseInstance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Databases {
		if s.state.Databases[i].ID == id {
			if mutate != nil {
				mutate(&s.state.Databases[i])
			}
			if clearPassword {
				s.state.Databases[i].PasswordEncrypted = ""
				s.state.Databases[i].PasswordPreview = ""
			} else if plainPassword != nil && *plainPassword != "" {
				enc, err := s.crypto.Encrypt(*plainPassword)
				if err != nil {
					return StoredDatabaseInstance{}, err
				}
				s.state.Databases[i].PasswordEncrypted = enc
				s.state.Databases[i].PasswordPreview = maskSecretPreview(*plainPassword)
			}
			s.state.Databases[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			return s.state.Databases[i], s.saveStateLocked()
		}
	}
	return StoredDatabaseInstance{}, errors.New("database instance not found")
}

// DeleteDatabase deletes a managed database instance by ID.
func (s *Store) DeleteDatabase(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Databases {
		if s.state.Databases[i].ID == id {
			s.state.Databases = append(s.state.Databases[:i], s.state.Databases[i+1:]...)
			return true, s.saveStateLocked()
		}
	}
	return false, nil
}

// DecryptDatabasePassword decrypts the stored password for a managed database instance.
func (s *Store) DecryptDatabasePassword(db StoredDatabaseInstance) (string, error) {
	if db.PasswordEncrypted == "" {
		return "", nil
	}
	return s.crypto.Decrypt(db.PasswordEncrypted)
}

// =========================================================================
// Backup Archives (shared with Batch 6 Backup Manager)
// =========================================================================

// AddBackupArchive prepends a backup archive record to state.json.
func (s *Store) AddBackupArchive(rec BackupArchiveRecord) (BackupArchiveRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.ID == "" {
		rec.ID = "bkp-" + crypto.RandomHex(5)
	}
	if rec.CreatedAt == "" {
		rec.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if rec.Scopes == nil {
		rec.Scopes = []string{}
	}
	if rec.ItemCounts == nil {
		rec.ItemCounts = map[string]int{}
	}
	s.state.BackupArchives = append([]BackupArchiveRecord{rec}, s.state.BackupArchives...)
	if len(s.state.BackupArchives) > 200 {
		s.state.BackupArchives = s.state.BackupArchives[:200]
	}
	return rec, s.saveStateLocked()
}

// ListBackupArchives returns all recorded backup archives.
func (s *Store) ListBackupArchives() []BackupArchiveRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]BackupArchiveRecord, len(s.state.BackupArchives))
	copy(out, s.state.BackupArchives)
	return out
}

func maskSecretPreview(secret string) string {
	if len(secret) <= 4 {
		return "****"
	}
	return secret[:2] + "****" + secret[len(secret)-2:]
}
