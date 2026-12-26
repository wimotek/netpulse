package store

import (
	"errors"
	"net/netip"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
)

// StoredOciProfile mirrors StoredOciProfile in server/lib/store.ts for 100% state.json compatibility.
type StoredOciProfile struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	Region              string   `json:"region"`
	HomeRegion          string   `json:"homeRegion,omitempty"`
	TenancyOCID         string   `json:"tenancyOcid"`
	UserOCID            string   `json:"userOcid"`
	CompartmentOCID     string   `json:"compartmentOcid"`
	Fingerprint         string   `json:"fingerprint"`
	SubnetOCID          string   `json:"subnetOcid"`
	AvailabilityDomains []string `json:"availabilityDomains"`
	InstanceCount       int      `json:"instanceCount"`
	Status              string   `json:"status"` // "active" | "unverified" | "error"
	LastCheckedAt       string   `json:"lastCheckedAt,omitempty"`
	Notes               string   `json:"notes,omitempty"`
	PrivateKeyEncrypted string   `json:"privateKeyEncrypted,omitempty"`
	PrivateKeyPreview   string   `json:"privateKeyPreview,omitempty"`
	CreatedAt           string   `json:"createdAt"`
	UpdatedAt           string   `json:"updatedAt"`
}

// OciProfilePublic is the redacted API response DTO (never includes privateKeyEncrypted).
type OciProfilePublic struct {
	ID                  string   `json:"id"`
	Name                string   `json:"name"`
	Region              string   `json:"region"`
	HomeRegion          string   `json:"homeRegion,omitempty"`
	TenancyOCID         string   `json:"tenancyOcid"`
	UserOCID            string   `json:"userOcid"`
	CompartmentOCID     string   `json:"compartmentOcid"`
	Fingerprint         string   `json:"fingerprint"`
	SubnetOCID          string   `json:"subnetOcid"`
	AvailabilityDomains []string `json:"availabilityDomains"`
	HasPrivateKey       bool     `json:"hasPrivateKey"`
	PrivateKeyPreview   string   `json:"privateKeyPreview,omitempty"`
	InstanceCount       int      `json:"instanceCount"`
	Status              string   `json:"status"`
	LastCheckedAt       string   `json:"lastCheckedAt,omitempty"`
	Notes               string   `json:"notes,omitempty"`
	CreatedAt           string   `json:"createdAt"`
	UpdatedAt           string   `json:"updatedAt"`
}

// ToPublic strips encrypted key ciphertext and sets hasPrivateKey.
func (p StoredOciProfile) ToPublic() OciProfilePublic {
	ads := p.AvailabilityDomains
	if ads == nil {
		ads = []string{}
	}
	return OciProfilePublic{
		ID:                  p.ID,
		Name:                p.Name,
		Region:              p.Region,
		HomeRegion:          p.HomeRegion,
		TenancyOCID:         p.TenancyOCID,
		UserOCID:            p.UserOCID,
		CompartmentOCID:     p.CompartmentOCID,
		Fingerprint:         p.Fingerprint,
		SubnetOCID:          p.SubnetOCID,
		AvailabilityDomains: ads,
		HasPrivateKey:       p.PrivateKeyEncrypted != "",
		PrivateKeyPreview:   p.PrivateKeyPreview,
		InstanceCount:       p.InstanceCount,
		Status:              p.Status,
		LastCheckedAt:       p.LastCheckedAt,
		Notes:               p.Notes,
		CreatedAt:           p.CreatedAt,
		UpdatedAt:           p.UpdatedAt,
	}
}

// StoredOciSniperTask mirrors OciSniperTask in state.json.
type StoredOciSniperTask struct {
	ID                     string   `json:"id"`
	Name                   string   `json:"name"`
	ProfileID              string   `json:"profileId"`
	DisplayName            string   `json:"displayName"`
	Shape                  string   `json:"shape"` // "VM.Standard.A1.Flex" | "VM.Standard.E2.1.Micro"
	OCPUs                  int      `json:"ocpus"`
	MemoryInGBs            int      `json:"memoryInGBs"`
	BootVolumeSizeInGBs    int      `json:"bootVolumeSizeInGBs"`
	ImageOCID              string   `json:"imageOcid"`
	OsPreset               string   `json:"osPreset"`
	SSHPublicKey           string   `json:"sshPublicKey"`
	AvailabilityDomains    []string `json:"availabilityDomains"`
	AssignPublicIP         bool     `json:"assignPublicIp"`
	AssignIPv6             bool     `json:"assignIpv6"`
	AdaptiveInterval       *bool    `json:"adaptiveInterval,omitempty"`
	MinIntervalSeconds     int      `json:"minIntervalSeconds,omitempty"`
	IntervalSeconds        int      `json:"intervalSeconds"`
	MaxIntervalSeconds     int      `json:"maxIntervalSeconds,omitempty"`
	StepUp429Seconds       int      `json:"stepUp429Seconds,omitempty"`
	StepDownOkSeconds      int      `json:"stepDownOkSeconds,omitempty"`
	CurrentIntervalSeconds int      `json:"currentIntervalSeconds,omitempty"`
	Consecutive429Count    int      `json:"consecutive429Count,omitempty"`
	ConsecutiveOkCount     int      `json:"consecutiveOkCount,omitempty"`
	JitterPercent          int      `json:"jitterPercent"`
	RetryOnOutOfCapacity   bool     `json:"retryOnOutOfCapacity"`
	BackoffOn429Seconds    int      `json:"backoffOn429Seconds"`
	MaxAttempts            int      `json:"maxAttempts"`
	AutoStopOnSuccess      bool     `json:"autoStopOnSuccess"`
	AutoBindDnsRuleID      string   `json:"autoBindDnsRuleId,omitempty"`
	UseSystemNotifications bool     `json:"useSystemNotifications"`
	NotifyChannelIDs       []string `json:"notifyChannelIds"`
	Status                 string   `json:"status"` // "running" | "paused" | "succeeded" | "failed"
	Attempts               int      `json:"attempts"`
	LastAttemptAt          string   `json:"lastAttemptAt,omitempty"`
	NextAttemptAt          string   `json:"nextAttemptAt,omitempty"`
	LastResponseCode       int      `json:"lastResponseCode,omitempty"`
	LastMessage            string   `json:"lastMessage,omitempty"`
	CreatedInstanceID      string   `json:"createdInstanceId,omitempty"`
	CreatedAt              string   `json:"createdAt"`
	UpdatedAt              string   `json:"updatedAt"`
}

// AdaptiveEnabled returns true unless explicitly set to false.
func (t StoredOciSniperTask) AdaptiveEnabled() bool {
	if t.AdaptiveInterval == nil {
		return true
	}
	return *t.AdaptiveInterval
}

// NormalizedCopy ensures slice fields serialize as [] rather than null.
func (t StoredOciSniperTask) NormalizedCopy() StoredOciSniperTask {
	out := t
	if out.AvailabilityDomains == nil {
		out.AvailabilityDomains = []string{}
	} else {
		out.AvailabilityDomains = append([]string(nil), out.AvailabilityDomains...)
	}
	if out.NotifyChannelIDs == nil {
		out.NotifyChannelIDs = []string{}
	} else {
		out.NotifyChannelIDs = append([]string(nil), out.NotifyChannelIDs...)
	}
	return out
}

// StoredCloudAccount mirrors StoredCloudAccount in server/lib/store.ts.
type StoredCloudAccount struct {
	ID                          string `json:"id"`
	Name                        string `json:"name"`
	Provider                    string `json:"provider"` // "aws" | "aliyun" | "tencent" | "gcp"
	Region                      string `json:"region"`
	Zone                        string `json:"zone,omitempty"`
	ProjectID                   string `json:"projectId,omitempty"`
	ClientEmail                 string `json:"clientEmail,omitempty"`
	AccessKeyIDEncrypted        string `json:"accessKeyIdEncrypted,omitempty"`
	SecretKeyEncrypted          string `json:"secretKeyEncrypted,omitempty"`
	ServiceAccountJSONEncrypted string `json:"serviceAccountJsonEncrypted,omitempty"`
	AccessKeyIDPreview          string `json:"accessKeyIdPreview,omitempty"`
	InstanceCount               int    `json:"instanceCount"`
	Status                      string `json:"status"` // "active" | "unverified" | "error"
	LastCheckedAt               string `json:"lastCheckedAt,omitempty"`
	Notes                       string `json:"notes,omitempty"`
	CreatedAt                   string `json:"createdAt"`
	UpdatedAt                   string `json:"updatedAt"`
}

// CloudAccountPublic is the redacted API response DTO for AWS/Aliyun/GCP accounts.
type CloudAccountPublic struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Provider           string `json:"provider"`
	Region             string `json:"region"`
	Zone               string `json:"zone,omitempty"`
	ProjectID          string `json:"projectId,omitempty"`
	ClientEmail        string `json:"clientEmail,omitempty"`
	HasCredentials     bool   `json:"hasCredentials"`
	AccessKeyIDPreview string `json:"accessKeyIdPreview,omitempty"`
	InstanceCount      int    `json:"instanceCount"`
	Status             string `json:"status"`
	LastCheckedAt      string `json:"lastCheckedAt,omitempty"`
	Notes              string `json:"notes,omitempty"`
	CreatedAt          string `json:"createdAt"`
	UpdatedAt          string `json:"updatedAt"`
}

// CloudAccountSecrets holds decrypted credentials in memory only.
type CloudAccountSecrets struct {
	AccessKeyID        string
	SecretKey          string
	ServiceAccountJSON string
}

// ToPublic strips encrypted credentials from the cloud account.
func (a StoredCloudAccount) ToPublic() CloudAccountPublic {
	hasCreds := a.AccessKeyIDEncrypted != "" && a.SecretKeyEncrypted != ""
	if a.Provider == "gcp" {
		hasCreds = a.ServiceAccountJSONEncrypted != ""
	}
	return CloudAccountPublic{
		ID:                 a.ID,
		Name:               a.Name,
		Provider:           a.Provider,
		Region:             a.Region,
		Zone:               a.Zone,
		ProjectID:          a.ProjectID,
		ClientEmail:        a.ClientEmail,
		HasCredentials:     hasCreds,
		AccessKeyIDPreview: a.AccessKeyIDPreview,
		InstanceCount:      a.InstanceCount,
		Status:             a.Status,
		LastCheckedAt:      a.LastCheckedAt,
		Notes:              a.Notes,
		CreatedAt:          a.CreatedAt,
		UpdatedAt:          a.UpdatedAt,
	}
}

// OciIPv6Entry pairs an OCI ocid1.ipv6... resource ID with its IPv6 address.
type OciIPv6Entry struct {
	ID        string `json:"id"`
	IPAddress string `json:"ipAddress"`
}

// StoredCloudHost mirrors StoredCloudHost in server/lib/store.ts.
type StoredCloudHost struct {
	ID                           string         `json:"id"`
	Name                         string         `json:"name"`
	GroupName                    string         `json:"groupName,omitempty"`
	Provider                     string         `json:"provider"` // "oracle" | "aws" | "aliyun" | "tencent" | "gcp"
	Region                       string         `json:"region"`
	InstanceID                   string         `json:"instanceId"`
	Architecture                 string         `json:"architecture"` // "arm64" | "x86_64"
	Specs                        string         `json:"specs"`
	IPv4                         string         `json:"ipv4"`
	IPv6List                     []string       `json:"ipv6List"`
	SSHPort                      int            `json:"sshPort"`
	SSHUser                      string         `json:"sshUser"`
	LinkedDnsRuleID              string         `json:"linkedDnsRuleId,omitempty"`
	LinkedDnsRuleIDs             []string       `json:"linkedDnsRuleIds,omitempty"`
	OciProfileID                 string         `json:"ociProfileId,omitempty"`
	OciVnicID                    string         `json:"ociVnicId,omitempty"`
	OciPrimaryPrivateIPID        string         `json:"ociPrimaryPrivateIpId,omitempty"`
	OciPublicIPID                string         `json:"ociPublicIpId,omitempty"`
	OciPublicIPLifetime          string         `json:"ociPublicIpLifetime,omitempty"`
	OciIPv6Entries               []OciIPv6Entry `json:"ociIpv6Entries,omitempty"`
	OciLifecycleState            string         `json:"ociLifecycleState,omitempty"`
	AvailabilityDomain           string         `json:"availabilityDomain,omitempty"`
	CloudAccountID               string         `json:"cloudAccountId,omitempty"`
	CloudZone                    string         `json:"cloudZone,omitempty"`
	CloudNetworkInterfaceID      string         `json:"cloudNetworkInterfaceId,omitempty"`
	CloudEipAllocationID         string         `json:"cloudEipAllocationId,omitempty"`
	CloudAllocationAssociationID string         `json:"cloudAllocationAssociationId,omitempty"`
	Status                       string         `json:"status"` // "online" | "degraded" | "offline" | "provisioning"
	LastCheckedAt                string         `json:"lastCheckedAt,omitempty"`
	LastLatencyMs                *int           `json:"lastLatencyMs,omitempty"`
	LastProbeMessage             string         `json:"lastProbeMessage,omitempty"`
	Notes                        string         `json:"notes,omitempty"`
	APISecretEncrypted           string         `json:"apiSecretEncrypted,omitempty"`
	CreatedAt                    string         `json:"createdAt"`
	UpdatedAt                    string         `json:"updatedAt"`
}

// CloudHostPublic is the redacted API response DTO for managed cloud hosts.
type CloudHostPublic struct {
	ID                           string         `json:"id"`
	Name                         string         `json:"name"`
	GroupName                    string         `json:"groupName,omitempty"`
	Provider                     string         `json:"provider"`
	Region                       string         `json:"region"`
	InstanceID                   string         `json:"instanceId"`
	Architecture                 string         `json:"architecture"`
	Specs                        string         `json:"specs"`
	IPv4                         string         `json:"ipv4"`
	IPv6List                     []string       `json:"ipv6List"`
	SSHPort                      int            `json:"sshPort"`
	SSHUser                      string         `json:"sshUser"`
	LinkedDnsRuleID              string         `json:"linkedDnsRuleId,omitempty"`
	LinkedDnsRuleIDs             []string       `json:"linkedDnsRuleIds,omitempty"`
	OciProfileID                 string         `json:"ociProfileId,omitempty"`
	OciVnicID                    string         `json:"ociVnicId,omitempty"`
	OciPrimaryPrivateIPID        string         `json:"ociPrimaryPrivateIpId,omitempty"`
	OciPublicIPID                string         `json:"ociPublicIpId,omitempty"`
	OciPublicIPLifetime          string         `json:"ociPublicIpLifetime,omitempty"`
	OciIPv6Entries               []OciIPv6Entry `json:"ociIpv6Entries,omitempty"`
	OciLifecycleState            string         `json:"ociLifecycleState,omitempty"`
	AvailabilityDomain           string         `json:"availabilityDomain,omitempty"`
	CloudAccountID               string         `json:"cloudAccountId,omitempty"`
	CloudZone                    string         `json:"cloudZone,omitempty"`
	CloudNetworkInterfaceID      string         `json:"cloudNetworkInterfaceId,omitempty"`
	CloudEipAllocationID         string         `json:"cloudEipAllocationId,omitempty"`
	CloudAllocationAssociationID string         `json:"cloudAllocationAssociationId,omitempty"`
	HasAPISecret                 bool           `json:"hasApiSecret"`
	Status                       string         `json:"status"`
	LastCheckedAt                string         `json:"lastCheckedAt,omitempty"`
	LastLatencyMs                *int           `json:"lastLatencyMs,omitempty"`
	LastProbeMessage             string         `json:"lastProbeMessage,omitempty"`
	Notes                        string         `json:"notes,omitempty"`
	CreatedAt                    string         `json:"createdAt"`
	UpdatedAt                    string         `json:"updatedAt"`
}

// ToPublic strips apiSecretEncrypted and normalizes slice fields.
func (h StoredCloudHost) ToPublic() CloudHostPublic {
	v6 := h.IPv6List
	if v6 == nil {
		v6 = []string{}
	}
	return CloudHostPublic{
		ID:                           h.ID,
		Name:                         h.Name,
		GroupName:                    h.GroupName,
		Provider:                     h.Provider,
		Region:                       h.Region,
		InstanceID:                   h.InstanceID,
		Architecture:                 h.Architecture,
		Specs:                        h.Specs,
		IPv4:                         h.IPv4,
		IPv6List:                     v6,
		SSHPort:                      h.SSHPort,
		SSHUser:                      h.SSHUser,
		LinkedDnsRuleID:              h.LinkedDnsRuleID,
		LinkedDnsRuleIDs:             h.LinkedDnsRuleIDs,
		OciProfileID:                 h.OciProfileID,
		OciVnicID:                    h.OciVnicID,
		OciPrimaryPrivateIPID:        h.OciPrimaryPrivateIPID,
		OciPublicIPID:                h.OciPublicIPID,
		OciPublicIPLifetime:          h.OciPublicIPLifetime,
		OciIPv6Entries:               h.OciIPv6Entries,
		OciLifecycleState:            h.OciLifecycleState,
		AvailabilityDomain:           h.AvailabilityDomain,
		CloudAccountID:               h.CloudAccountID,
		CloudZone:                    h.CloudZone,
		CloudNetworkInterfaceID:      h.CloudNetworkInterfaceID,
		CloudEipAllocationID:         h.CloudEipAllocationID,
		CloudAllocationAssociationID: h.CloudAllocationAssociationID,
		HasAPISecret:                 h.APISecretEncrypted != "",
		Status:                       h.Status,
		LastCheckedAt:                h.LastCheckedAt,
		LastLatencyMs:                h.LastLatencyMs,
		LastProbeMessage:             h.LastProbeMessage,
		Notes:                        h.Notes,
		CreatedAt:                    h.CreatedAt,
		UpdatedAt:                    h.UpdatedAt,
	}
}

// ManagedIPRecord mirrors ManagedIpRecord in models.ts.
type ManagedIPRecord struct {
	ID               string   `json:"id"`
	Address          string   `json:"address"`
	Version          string   `json:"version"` // "ipv4" | "ipv6"
	Label            string   `json:"label"`
	Domain           string   `json:"domain,omitempty"`
	DnsRuleID        string   `json:"dnsRuleId,omitempty"`
	HostID           string   `json:"hostId,omitempty"`
	HostName         string   `json:"hostName,omitempty"`
	Provider         string   `json:"provider,omitempty"`
	Region           string   `json:"region,omitempty"`
	OciProfileID     string   `json:"ociProfileId,omitempty"`
	OciVnicID        string   `json:"ociVnicId,omitempty"`
	OciResourceID    string   `json:"ociResourceId,omitempty"`
	OciPrivateIPID   string   `json:"ociPrivateIpId,omitempty"`
	OciLifetime      string   `json:"ociLifetime,omitempty"`
	LinkedDnsRuleIDs []string `json:"linkedDnsRuleIds"`
	Status           string   `json:"status"` // "active" | "replaced" | "standby"
	LastRotatedAt    string   `json:"lastRotatedAt,omitempty"`
	ReplacedAt       string   `json:"replacedAt,omitempty"`
	PreviousAddress  string   `json:"previousAddress,omitempty"`
	Notes            string   `json:"notes,omitempty"`
	CreatedAt        string   `json:"createdAt"`
	UpdatedAt        string   `json:"updatedAt"`
}

// CloudOverviewStats aggregates Batch 2 metrics for /api/overview.
type CloudOverviewStats struct {
	OciProfiles         int
	RunningSnipers      int
	TotalSniperAttempts int
	CloudHosts          int
}

// ManagedProviders is the allowlist of API-managed cloud providers.
func IsManagedProvider(provider string) bool {
	switch strings.ToLower(strings.TrimSpace(provider)) {
	case "oracle", "aws", "aliyun", "tencent", "gcp":
		return true
	default:
		return false
	}
}

// SanitizeIPv6List validates and deduplicates IPv6 addresses.
func SanitizeIPv6List(raw []string) []string {
	out := make([]string, 0, len(raw))
	seen := make(map[string]struct{}, len(raw))
	for _, s := range raw {
		clean := strings.TrimSpace(s)
		addr, err := netip.ParseAddr(clean)
		if err != nil || !addr.Is6() || addr.Is4In6() {
			continue
		}
		key := strings.ToLower(addr.String())
		if _, dup := seen[key]; dup {
			continue
		}
		seen[key] = struct{}{}
		out = append(out, clean)
	}
	return out
}

// CloudOverview computes live counts across OCI profiles, sniper tasks, and cloud hosts.
func (s *Store) CloudOverview() CloudOverviewStats {
	s.mu.RLock()
	defer s.mu.RUnlock()
	stats := CloudOverviewStats{
		OciProfiles: len(s.state.OciProfiles),
	}
	for _, t := range s.state.OciSniperTasks {
		if t.Status == "running" {
			stats.RunningSnipers++
		}
		stats.TotalSniperAttempts += t.Attempts
	}
	for _, h := range s.state.CloudHosts {
		if IsManagedProvider(h.Provider) {
			stats.CloudHosts++
		}
	}
	return stats
}

// ---------------- OCI Profiles CRUD ----------------

func (s *Store) ListOciProfiles() []StoredOciProfile {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]StoredOciProfile, len(s.state.OciProfiles))
	copy(out, s.state.OciProfiles)
	return out
}

func (s *Store) GetOciProfile(id string) (StoredOciProfile, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.state.OciProfiles {
		if p.ID == id {
			return p, true
		}
	}
	return StoredOciProfile{}, false
}

func (s *Store) GetOciPrivateKey(profileID string) string {
	pem, _, _ := s.InspectOciPrivateKey(profileID)
	return pem
}

// InspectOciPrivateKey returns the decrypted PEM along with whether an encrypted key exists and any decryption error.
func (s *Store) InspectOciPrivateKey(profileID string) (pem string, hasEncrypted bool, err error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.crypto == nil {
		return "", false, errors.New("加密组件未初始化")
	}
	for _, p := range s.state.OciProfiles {
		if p.ID == profileID {
			if strings.TrimSpace(p.PrivateKeyEncrypted) == "" {
				return "", false, nil
			}
			plain, decErr := s.crypto.Decrypt(p.PrivateKeyEncrypted)
			if decErr != nil {
				return "", true, decErr
			}
			return plain, true, nil
		}
	}
	return "", false, errors.New("OCI 凭据不存在")
}

func (s *Store) CreateOciProfile(profile StoredOciProfile, privateKeyPEM string) (StoredOciProfile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if profile.ID == "" {
		profile.ID = "oci-" + crypto.RandomHex(5)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if profile.CreatedAt == "" {
		profile.CreatedAt = now
	}
	profile.UpdatedAt = now
	if privateKeyPEM != "" && s.crypto != nil {
		enc, err := s.crypto.Encrypt(privateKeyPEM)
		if err != nil {
			return StoredOciProfile{}, err
		}
		profile.PrivateKeyEncrypted = enc
		profile.PrivateKeyPreview = "PEM Configured (AES-256-GCM)"
	}
	s.state.OciProfiles = append([]StoredOciProfile{profile}, s.state.OciProfiles...)
	if err := s.saveStateLocked(); err != nil {
		return StoredOciProfile{}, err
	}
	return profile, nil
}

func (s *Store) UpdateOciProfile(id string, mutate func(p *StoredOciProfile) error) (StoredOciProfile, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.OciProfiles {
		if s.state.OciProfiles[i].ID == id {
			if err := mutate(&s.state.OciProfiles[i]); err != nil {
				return StoredOciProfile{}, err
			}
			s.state.OciProfiles[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			if err := s.saveStateLocked(); err != nil {
				return StoredOciProfile{}, err
			}
			return s.state.OciProfiles[i], nil
		}
	}
	return StoredOciProfile{}, errors.New("OCI profile not found")
}

func (s *Store) EncryptOciPrivateKey(p *StoredOciProfile, pem string) error {
	if strings.TrimSpace(pem) == "" || s.crypto == nil {
		return nil
	}
	enc, err := s.crypto.Encrypt(pem)
	if err != nil {
		return err
	}
	p.PrivateKeyEncrypted = enc
	p.PrivateKeyPreview = "PEM Configured (AES-256-GCM)"
	return nil
}

func (s *Store) DeleteOciProfile(id string) (StoredOciProfile, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, p := range s.state.OciProfiles {
		if p.ID == id {
			s.state.OciProfiles = append(s.state.OciProfiles[:i], s.state.OciProfiles[i+1:]...)
			return p, true, s.saveStateLocked()
		}
	}
	return StoredOciProfile{}, false, nil
}

// ---------------- OCI Sniper Tasks CRUD ----------------

func (s *Store) ListSniperTasks() []StoredOciSniperTask {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]StoredOciSniperTask, len(s.state.OciSniperTasks))
	for i, t := range s.state.OciSniperTasks {
		out[i] = t.NormalizedCopy()
	}
	return out
}

func (s *Store) GetSniperTask(id string) (StoredOciSniperTask, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.state.OciSniperTasks {
		if t.ID == id {
			return t.NormalizedCopy(), true
		}
	}
	return StoredOciSniperTask{}, false
}

func (s *Store) CreateSniperTask(task StoredOciSniperTask) (StoredOciSniperTask, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if task.ID == "" {
		task.ID = "sniper-" + crypto.RandomHex(5)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if task.CreatedAt == "" {
		task.CreatedAt = now
	}
	task.UpdatedAt = now
	task = task.NormalizedCopy()
	s.state.OciSniperTasks = append([]StoredOciSniperTask{task}, s.state.OciSniperTasks...)
	if err := s.saveStateLocked(); err != nil {
		return StoredOciSniperTask{}, err
	}
	return task, nil
}

func (s *Store) UpdateSniperTask(id string, mutate func(t *StoredOciSniperTask) error) (StoredOciSniperTask, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.OciSniperTasks {
		if s.state.OciSniperTasks[i].ID == id {
			if err := mutate(&s.state.OciSniperTasks[i]); err != nil {
				return StoredOciSniperTask{}, err
			}
			s.state.OciSniperTasks[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			if err := s.saveStateLocked(); err != nil {
				return StoredOciSniperTask{}, err
			}
			return s.state.OciSniperTasks[i].NormalizedCopy(), nil
		}
	}
	return StoredOciSniperTask{}, errors.New("sniper task not found")
}

func (s *Store) DeleteSniperTask(id string) (StoredOciSniperTask, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, t := range s.state.OciSniperTasks {
		if t.ID == id {
			s.state.OciSniperTasks = append(s.state.OciSniperTasks[:i], s.state.OciSniperTasks[i+1:]...)
			return t, true, s.saveStateLocked()
		}
	}
	return StoredOciSniperTask{}, false, nil
}

// ---------------- External Cloud Accounts CRUD (AWS / Aliyun / Tencent / GCP) ----------------

func (s *Store) ListCloudAccounts() []StoredCloudAccount {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]StoredCloudAccount, len(s.state.CloudAccounts))
	copy(out, s.state.CloudAccounts)
	return out
}

func (s *Store) GetCloudAccount(id string) (StoredCloudAccount, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.state.CloudAccounts {
		if a.ID == id {
			return a, true
		}
	}
	return StoredCloudAccount{}, false
}

func (s *Store) GetCloudAccountSecrets(accountID string) CloudAccountSecrets {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.crypto == nil {
		return CloudAccountSecrets{}
	}
	for _, a := range s.state.CloudAccounts {
		if a.ID == accountID {
			var out CloudAccountSecrets
			if a.AccessKeyIDEncrypted != "" {
				out.AccessKeyID, _ = s.crypto.Decrypt(a.AccessKeyIDEncrypted)
			}
			if a.SecretKeyEncrypted != "" {
				out.SecretKey, _ = s.crypto.Decrypt(a.SecretKeyEncrypted)
			}
			if a.ServiceAccountJSONEncrypted != "" {
				out.ServiceAccountJSON, _ = s.crypto.Decrypt(a.ServiceAccountJSONEncrypted)
			}
			return out
		}
	}
	return CloudAccountSecrets{}
}

func (s *Store) applyCloudAccountSecretsLocked(a *StoredCloudAccount, secrets CloudAccountSecrets) error {
	if s.crypto == nil {
		return nil
	}
	if ak := strings.TrimSpace(secrets.AccessKeyID); ak != "" {
		enc, err := s.crypto.Encrypt(ak)
		if err != nil {
			return err
		}
		a.AccessKeyIDEncrypted = enc
		a.AccessKeyIDPreview = crypto.MaskSecret(ak)
	}
	if sk := strings.TrimSpace(secrets.SecretKey); sk != "" {
		enc, err := s.crypto.Encrypt(sk)
		if err != nil {
			return err
		}
		a.SecretKeyEncrypted = enc
	}
	if sa := strings.TrimSpace(secrets.ServiceAccountJSON); sa != "" {
		enc, err := s.crypto.Encrypt(sa)
		if err != nil {
			return err
		}
		a.ServiceAccountJSONEncrypted = enc
		if a.ClientEmail != "" {
			a.AccessKeyIDPreview = a.ClientEmail
		} else {
			a.AccessKeyIDPreview = "Service Account JSON (AES-256-GCM)"
		}
	}
	return nil
}

func (s *Store) CreateCloudAccount(account StoredCloudAccount, secrets CloudAccountSecrets) (StoredCloudAccount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if account.ID == "" {
		account.ID = "cld-" + account.Provider + "-" + crypto.RandomHex(4)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if account.CreatedAt == "" {
		account.CreatedAt = now
	}
	account.UpdatedAt = now
	if err := s.applyCloudAccountSecretsLocked(&account, secrets); err != nil {
		return StoredCloudAccount{}, err
	}
	s.state.CloudAccounts = append([]StoredCloudAccount{account}, s.state.CloudAccounts...)
	if err := s.saveStateLocked(); err != nil {
		return StoredCloudAccount{}, err
	}
	return account, nil
}

func (s *Store) UpdateCloudAccount(id string, secrets *CloudAccountSecrets, mutate func(a *StoredCloudAccount) error) (StoredCloudAccount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.CloudAccounts {
		if s.state.CloudAccounts[i].ID == id {
			if mutate != nil {
				if err := mutate(&s.state.CloudAccounts[i]); err != nil {
					return StoredCloudAccount{}, err
				}
			}
			if secrets != nil {
				if err := s.applyCloudAccountSecretsLocked(&s.state.CloudAccounts[i], *secrets); err != nil {
					return StoredCloudAccount{}, err
				}
			}
			s.state.CloudAccounts[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			if err := s.saveStateLocked(); err != nil {
				return StoredCloudAccount{}, err
			}
			return s.state.CloudAccounts[i], nil
		}
	}
	return StoredCloudAccount{}, errors.New("cloud account not found")
}

func (s *Store) DeleteCloudAccount(id string) (StoredCloudAccount, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, a := range s.state.CloudAccounts {
		if a.ID == id {
			s.state.CloudAccounts = append(s.state.CloudAccounts[:i], s.state.CloudAccounts[i+1:]...)
			return a, true, s.saveStateLocked()
		}
	}
	return StoredCloudAccount{}, false, nil
}

// ---------------- Managed Cloud Hosts CRUD ----------------

func (s *Store) ListCloudHosts() []StoredCloudHost {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]StoredCloudHost, 0, len(s.state.CloudHosts))
	for _, h := range s.state.CloudHosts {
		if IsManagedProvider(h.Provider) {
			out = append(out, h)
		}
	}
	return out
}

func (s *Store) GetCloudHost(id string) (StoredCloudHost, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, h := range s.state.CloudHosts {
		if h.ID == id {
			return h, true
		}
	}
	return StoredCloudHost{}, false
}

func (s *Store) FindCloudHostByInstance(provider, instanceID string) (StoredCloudHost, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cleanID := strings.TrimSpace(instanceID)
	for _, h := range s.state.CloudHosts {
		if h.Provider == provider && strings.TrimSpace(h.InstanceID) == cleanID {
			return h, true
		}
	}
	return StoredCloudHost{}, false
}

func (s *Store) CreateCloudHost(host StoredCloudHost, apiSecret string) (StoredCloudHost, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if host.ID == "" {
		host.ID = "host-" + crypto.RandomHex(5)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	if host.CreatedAt == "" {
		host.CreatedAt = now
	}
	host.UpdatedAt = now
	if host.IPv6List == nil {
		host.IPv6List = []string{}
	}
	if strings.TrimSpace(apiSecret) != "" && s.crypto != nil {
		enc, err := s.crypto.Encrypt(strings.TrimSpace(apiSecret))
		if err != nil {
			return StoredCloudHost{}, err
		}
		host.APISecretEncrypted = enc
	}
	s.state.CloudHosts = append([]StoredCloudHost{host}, s.state.CloudHosts...)
	if err := s.saveStateLocked(); err != nil {
		return StoredCloudHost{}, err
	}
	return host, nil
}

func (s *Store) UpdateCloudHost(id string, mutate func(h *StoredCloudHost) error) (StoredCloudHost, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.CloudHosts {
		if s.state.CloudHosts[i].ID == id {
			if err := mutate(&s.state.CloudHosts[i]); err != nil {
				return StoredCloudHost{}, err
			}
			s.state.CloudHosts[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			if err := s.saveStateLocked(); err != nil {
				return StoredCloudHost{}, err
			}
			return s.state.CloudHosts[i], nil
		}
	}
	return StoredCloudHost{}, errors.New("cloud host not found")
}

func (s *Store) DeleteCloudHost(id string) (StoredCloudHost, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, h := range s.state.CloudHosts {
		if h.ID == id {
			s.state.CloudHosts = append(s.state.CloudHosts[:i], s.state.CloudHosts[i+1:]...)
			return h, true, s.saveStateLocked()
		}
	}
	return StoredCloudHost{}, false, nil
}
