package store

import (
	"errors"
	"net"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
)

// StoredDnsProvider matches server/lib/store.ts StoredDnsProvider 1:1.
type StoredDnsProvider struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Type              string `json:"type"` // cloudflare | dnspod | aliyun | route53 | porkbun | namecheap | huawei | webhook
	ZoneID            string `json:"zoneId,omitempty"`
	Domain            string `json:"domain,omitempty"`
	EndpointURL       string `json:"endpointUrl,omitempty"`
	AccountEmail      string `json:"accountEmail,omitempty"`
	SecretEncrypted   string `json:"secretEncrypted,omitempty"`
	SecretIDEncrypted string `json:"secretIdEncrypted,omitempty"`
	SecretPreview     string `json:"secretPreview,omitempty"`
	CreatedAt         string `json:"createdAt"`
	UpdatedAt         string `json:"updatedAt"`
}

// DnsProviderPublic is the secret-redacted representation returned by /api/dns/providers.
type DnsProviderPublic struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Type          string `json:"type"`
	ZoneID        string `json:"zoneId,omitempty"`
	Domain        string `json:"domain,omitempty"`
	EndpointURL   string `json:"endpointUrl,omitempty"`
	AccountEmail  string `json:"accountEmail,omitempty"`
	HasSecret     bool   `json:"hasSecret"`
	SecretPreview string `json:"secretPreview,omitempty"`
	CreatedAt     string `json:"createdAt"`
	UpdatedAt     string `json:"updatedAt"`
}

// DnsProviderSecrets holds decrypted credentials in memory only.
type DnsProviderSecrets struct {
	Secret   string
	SecretID string
}

// ToPublic strips encrypted ciphertexts and returns the API-safe DTO.
func (p StoredDnsProvider) ToPublic() DnsProviderPublic {
	return DnsProviderPublic{
		ID:            p.ID,
		Name:          p.Name,
		Type:          p.Type,
		ZoneID:        p.ZoneID,
		Domain:        p.Domain,
		EndpointURL:   p.EndpointURL,
		AccountEmail:  p.AccountEmail,
		HasSecret:     p.SecretEncrypted != "" || (p.Type == "webhook" && p.EndpointURL != ""),
		SecretPreview: p.SecretPreview,
		CreatedAt:     p.CreatedAt,
		UpdatedAt:     p.UpdatedAt,
	}
}

// DnsZoneSummary represents a provider zone or domain summary.
type DnsZoneSummary struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Status string `json:"status,omitempty"`
}

// DnsIPv6Target represents a single IPv6 AAAA sync target in a DnsSyncRule.
type DnsIPv6Target struct {
	ID           string `json:"id"`
	RecordName   string `json:"recordName"`
	Address      string `json:"address"`
	Proxied      *bool  `json:"proxied,omitempty"`
	Enabled      bool   `json:"enabled"`
	OciIPv6ID    string `json:"ociIpv6Id,omitempty"`
	LastSyncedAt string `json:"lastSyncedAt,omitempty"`
	LastStatus   string `json:"lastStatus,omitempty"` // synced | failed | pending | dry_run
	LastMessage  string `json:"lastMessage,omitempty"`
}

// DnsSyncRule matches src/types/models.ts DnsSyncRule 1:1.
type DnsSyncRule struct {
	ID                    string          `json:"id"`
	Name                  string          `json:"name"`
	ProviderID            string          `json:"providerId"`
	Domain                string          `json:"domain"`
	ResolvedZoneID        string          `json:"resolvedZoneId,omitempty"`
	RecordName            string          `json:"recordName"`
	TTL                   int             `json:"ttl"`
	Proxied               bool            `json:"proxied"`
	Line                  string          `json:"line"`
	SyncIPv4              bool            `json:"syncIpv4"`
	IPv4Address           string          `json:"ipv4Address"`
	IPv4Source            string          `json:"ipv4Source"` // manual | auto_public | cloud_host
	SyncIPv6              bool            `json:"syncIpv6"`
	IPv6Mode              string          `json:"ipv6Mode"` // round_robin | per_host
	IPv6Targets           []DnsIPv6Target `json:"ipv6Targets"`
	LinkedHostID          string          `json:"linkedHostId,omitempty"`
	OciProfileID          string          `json:"ociProfileId,omitempty"`
	OciInstanceID         string          `json:"ociInstanceId,omitempty"`
	OciInstanceName       string          `json:"ociInstanceName,omitempty"`
	OciVnicID             string          `json:"ociVnicId,omitempty"`
	OciPrimaryPrivateIPID string          `json:"ociPrimaryPrivateIpId,omitempty"`
	OciPublicIPID         string          `json:"ociPublicIpId,omitempty"`
	OciPublicIPLifetime   string          `json:"ociPublicIpLifetime,omitempty"`
	DryRun                bool            `json:"dryRun"`
	Enabled               bool            `json:"enabled"`
	LastSyncedAt          string          `json:"lastSyncedAt,omitempty"`
	LastStatus            string          `json:"lastStatus,omitempty"` // synced | partial | failed | pending | dry_run
	LastMessage           string          `json:"lastMessage,omitempty"`
	CreatedAt             string          `json:"createdAt"`
	UpdatedAt             string          `json:"updatedAt"`
}

// ManagedDnsRecord matches src/types/models.ts ManagedDnsRecord 1:1.
type ManagedDnsRecord struct {
	ID             string `json:"id"`
	ProviderID     string `json:"providerId"`
	Domain         string `json:"domain"`
	ZoneID         string `json:"zoneId,omitempty"`
	RemoteRecordID string `json:"remoteRecordId,omitempty"`
	Name           string `json:"name"`
	FQDN           string `json:"fqdn"`
	Type           string `json:"type"` // A | AAAA | CNAME | TXT | MX | NS | SRV | CAA | PTR
	Content        string `json:"content"`
	TTL            int    `json:"ttl"`
	Proxied        *bool  `json:"proxied,omitempty"`
	Priority       *int   `json:"priority,omitempty"`
	Line           string `json:"line,omitempty"`
	GroupName      string `json:"groupName"`
	Notes          string `json:"notes,omitempty"`
	Source         string `json:"source"`    // remote_sync | manual
	SyncState      string `json:"syncState"` // synced | local_only | error
	LastSyncedAt   string `json:"lastSyncedAt,omitempty"`
	CreatedAt      string `json:"createdAt"`
	UpdatedAt      string `json:"updatedAt"`
}

// ManagedDomain matches src/types/models.ts ManagedDomain 1:1.
type ManagedDomain struct {
	ID                  string   `json:"id"`
	ProviderID          string   `json:"providerId"`
	Domain              string   `json:"domain"`
	ZoneID              string   `json:"zoneId,omitempty"`
	Status              string   `json:"status"`
	NameServers         []string `json:"nameServers"`
	OriginalNameServers []string `json:"originalNameServers,omitempty"`
	CurrentLiveNS       []string `json:"currentLiveNs,omitempty"`
	NSVerified          *bool    `json:"nsVerified,omitempty"`
	NSCheckedAt         string   `json:"nsCheckedAt,omitempty"`
	NSNote              string   `json:"nsNote,omitempty"`
	Notes               string   `json:"notes,omitempty"`
	CreatedAt           string   `json:"createdAt"`
	UpdatedAt           string   `json:"updatedAt"`
}

// DnsPullPolicy matches src/types/models.ts DnsPullPolicy 1:1.
type DnsPullPolicy struct {
	FilterMode        string   `json:"filterMode"` // none | whitelist | blacklist
	Patterns          []string `json:"patterns"`
	WhitelistPatterns []string `json:"whitelistPatterns,omitempty"`
	BlacklistPatterns []string `json:"blacklistPatterns,omitempty"`
	RecordTypes       []string `json:"recordTypes"`
	UpdatedAt         string   `json:"updatedAt,omitempty"`
}

// DnsPullSnapshot matches src/types/models.ts DnsPullSnapshot 1:1.
type DnsPullSnapshot struct {
	ID               string             `json:"id"`
	CreatedAt        string             `json:"createdAt"`
	ProviderID       string             `json:"providerId"`
	ProviderName     string             `json:"providerName"`
	Scope            string             `json:"scope"` // single | all
	Domain           string             `json:"domain,omitempty"`
	Domains          []string           `json:"domains"`
	RecordCount      int                `json:"recordCount"`
	FilteredOutCount int                `json:"filteredOutCount,omitempty"`
	FilterSummary    string             `json:"filterSummary,omitempty"`
	Records          []ManagedDnsRecord `json:"records"`
}

// DnsOverviewStats summarizes DNS state for /api/overview.
type DnsOverviewStats struct {
	DnsProviders     int
	DnsRules         int
	TotalIPv4Targets int
	TotalIPv6Targets int
}

const MaxDnsPullSnapshotsPerBucket = 3

// GetHostLinkedRuleIDs returns deduplicated DNS rule IDs linked to a cloud host.
func GetHostLinkedRuleIDs(h StoredCloudHost) []string {
	seen := make(map[string]struct{})
	out := make([]string, 0, len(h.LinkedDnsRuleIDs)+1)
	for _, id := range h.LinkedDnsRuleIDs {
		clean := strings.TrimSpace(id)
		if clean == "" {
			continue
		}
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		out = append(out, clean)
	}
	if clean := strings.TrimSpace(h.LinkedDnsRuleID); clean != "" {
		if _, ok := seen[clean]; !ok {
			out = append(out, clean)
		}
	}
	return out
}

// SetHostLinkedRuleIDs updates both linkedDnsRuleIds and primary linkedDnsRuleId consistently.
func SetHostLinkedRuleIDs(h *StoredCloudHost, ids []string) []string {
	seen := make(map[string]struct{})
	norm := make([]string, 0, len(ids))
	for _, id := range ids {
		clean := strings.TrimSpace(id)
		if clean == "" {
			continue
		}
		if _, ok := seen[clean]; ok {
			continue
		}
		seen[clean] = struct{}{}
		norm = append(norm, clean)
	}
	h.LinkedDnsRuleIDs = norm
	if len(norm) > 0 {
		h.LinkedDnsRuleID = norm[0]
	} else {
		h.LinkedDnsRuleID = ""
	}
	return norm
}

// DnsOverview returns live DNS provider, rule, IPv4, and IPv6 target counts.
func (s *Store) DnsOverview() DnsOverviewStats {
	s.mu.RLock()
	defer s.mu.RUnlock()

	stats := DnsOverviewStats{
		DnsProviders: len(s.state.DnsProviders),
		DnsRules:     len(s.state.DnsRules),
	}
	for _, r := range s.state.DnsRules {
		if r.SyncIPv4 && strings.TrimSpace(r.IPv4Address) != "" {
			stats.TotalIPv4Targets++
		}
		if r.SyncIPv6 {
			for _, t := range r.IPv6Targets {
				if t.Enabled && strings.TrimSpace(t.Address) != "" {
					stats.TotalIPv6Targets++
				}
			}
		}
	}
	return stats
}

// ============================================================================
// DNS Providers CRUD
// ============================================================================

func (s *Store) ListDnsProviders() []StoredDnsProvider {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]StoredDnsProvider, len(s.state.DnsProviders))
	copy(out, s.state.DnsProviders)
	return out
}

func (s *Store) GetDnsProvider(id string) (StoredDnsProvider, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.state.DnsProviders {
		if p.ID == id {
			return p, true
		}
	}
	return StoredDnsProvider{}, false
}

func (s *Store) GetDnsProviderSecrets(providerID string) DnsProviderSecrets {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.crypto == nil {
		return DnsProviderSecrets{}
	}
	for _, p := range s.state.DnsProviders {
		if p.ID == providerID {
			var out DnsProviderSecrets
			if p.SecretEncrypted != "" {
				if plain, err := s.crypto.Decrypt(p.SecretEncrypted); err == nil {
					out.Secret = plain
				}
			}
			if p.SecretIDEncrypted != "" {
				if plain, err := s.crypto.Decrypt(p.SecretIDEncrypted); err == nil {
					out.SecretID = plain
				}
			}
			return out
		}
	}
	return DnsProviderSecrets{}
}

func (s *Store) applyDnsProviderSecretsLocked(p *StoredDnsProvider, secret, secretID string) error {
	if s.crypto == nil {
		return nil
	}
	if clean := strings.TrimSpace(secret); clean != "" {
		enc, err := s.crypto.Encrypt(clean)
		if err != nil {
			return err
		}
		p.SecretEncrypted = enc
		p.SecretPreview = crypto.MaskSecret(clean)
	}
	if clean := strings.TrimSpace(secretID); clean != "" {
		enc, err := s.crypto.Encrypt(clean)
		if err != nil {
			return err
		}
		p.SecretIDEncrypted = enc
	}
	return nil
}

func (s *Store) CreateDnsProvider(p StoredDnsProvider, secret, secretID string) (StoredDnsProvider, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339)
	if p.ID == "" {
		p.ID = "prov-" + crypto.RandomHex(5)
	}
	p.CreatedAt = now
	p.UpdatedAt = now
	if err := s.applyDnsProviderSecretsLocked(&p, secret, secretID); err != nil {
		return StoredDnsProvider{}, err
	}
	s.state.DnsProviders = append([]StoredDnsProvider{p}, s.state.DnsProviders...)
	if err := s.saveStateLocked(); err != nil {
		return StoredDnsProvider{}, err
	}
	return p, nil
}

func (s *Store) UpdateDnsProvider(id, secret, secretID string, mutate func(p *StoredDnsProvider) error) (StoredDnsProvider, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i := range s.state.DnsProviders {
		if s.state.DnsProviders[i].ID == id {
			if err := mutate(&s.state.DnsProviders[i]); err != nil {
				return StoredDnsProvider{}, err
			}
			if err := s.applyDnsProviderSecretsLocked(&s.state.DnsProviders[i], secret, secretID); err != nil {
				return StoredDnsProvider{}, err
			}
			s.state.DnsProviders[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			if err := s.saveStateLocked(); err != nil {
				return StoredDnsProvider{}, err
			}
			return s.state.DnsProviders[i], nil
		}
	}
	return StoredDnsProvider{}, errors.New("DNS provider not found")
}

func (s *Store) DeleteDnsProvider(id string) (StoredDnsProvider, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i, p := range s.state.DnsProviders {
		if p.ID == id {
			s.state.DnsProviders = append(s.state.DnsProviders[:i], s.state.DnsProviders[i+1:]...)
			return p, true, s.saveStateLocked()
		}
	}
	return StoredDnsProvider{}, false, nil
}

// ============================================================================
// DNS Sync Rules CRUD
// ============================================================================

func cloneRule(r DnsSyncRule) DnsSyncRule {
	if r.IPv6Targets == nil {
		r.IPv6Targets = []DnsIPv6Target{}
	} else {
		cp := make([]DnsIPv6Target, len(r.IPv6Targets))
		copy(cp, r.IPv6Targets)
		r.IPv6Targets = cp
	}
	return r
}

func (s *Store) ListDnsRules() []DnsSyncRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]DnsSyncRule, len(s.state.DnsRules))
	for i, r := range s.state.DnsRules {
		out[i] = cloneRule(r)
	}
	return out
}

func (s *Store) GetDnsRule(id string) (DnsSyncRule, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.state.DnsRules {
		if r.ID == id {
			return cloneRule(r), true
		}
	}
	return DnsSyncRule{}, false
}

func (s *Store) CreateDnsRule(rule DnsSyncRule) (DnsSyncRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339)
	if rule.ID == "" {
		rule.ID = "rule-" + crypto.RandomHex(5)
	}
	if rule.IPv6Targets == nil {
		rule.IPv6Targets = []DnsIPv6Target{}
	}
	if rule.CreatedAt == "" {
		rule.CreatedAt = now
	}
	rule.UpdatedAt = now
	s.state.DnsRules = append([]DnsSyncRule{cloneRule(rule)}, s.state.DnsRules...)
	if err := s.saveStateLocked(); err != nil {
		return DnsSyncRule{}, err
	}
	return cloneRule(rule), nil
}

func (s *Store) UpdateDnsRule(id string, mutate func(r *DnsSyncRule) error) (DnsSyncRule, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i := range s.state.DnsRules {
		if s.state.DnsRules[i].ID == id {
			if err := mutate(&s.state.DnsRules[i]); err != nil {
				return DnsSyncRule{}, err
			}
			if s.state.DnsRules[i].IPv6Targets == nil {
				s.state.DnsRules[i].IPv6Targets = []DnsIPv6Target{}
			}
			s.state.DnsRules[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			if err := s.saveStateLocked(); err != nil {
				return DnsSyncRule{}, err
			}
			return cloneRule(s.state.DnsRules[i]), nil
		}
	}
	return DnsSyncRule{}, errors.New("DNS rule not found")
}

func (s *Store) DeleteDnsRule(id string) (DnsSyncRule, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i, r := range s.state.DnsRules {
		if r.ID == id {
			s.state.DnsRules = append(s.state.DnsRules[:i], s.state.DnsRules[i+1:]...)
			// Clean up host links referencing this deleted rule
			for hi := range s.state.CloudHosts {
				linked := GetHostLinkedRuleIDs(s.state.CloudHosts[hi])
				filtered := make([]string, 0, len(linked))
				changed := false
				for _, lid := range linked {
					if lid == id {
						changed = true
						continue
					}
					filtered = append(filtered, lid)
				}
				if changed {
					SetHostLinkedRuleIDs(&s.state.CloudHosts[hi], filtered)
				}
			}
			return cloneRule(r), true, s.saveStateLocked()
		}
	}
	return DnsSyncRule{}, false, nil
}

// ============================================================================
// Managed Domains CRUD
// ============================================================================

func cloneDomain(d ManagedDomain) ManagedDomain {
	if d.NameServers == nil {
		d.NameServers = []string{}
	} else {
		cp := make([]string, len(d.NameServers))
		copy(cp, d.NameServers)
		d.NameServers = cp
	}
	return d
}

func (s *Store) ListManagedDomains() []ManagedDomain {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ManagedDomain, len(s.state.ManagedDomains))
	for i, d := range s.state.ManagedDomains {
		out[i] = cloneDomain(d)
	}
	return out
}

func (s *Store) GetManagedDomain(id string) (ManagedDomain, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, d := range s.state.ManagedDomains {
		if d.ID == id {
			return cloneDomain(d), true
		}
	}
	return ManagedDomain{}, false
}

func (s *Store) UpsertManagedDomain(entry ManagedDomain) (ManagedDomain, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339)
	cleanDom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(entry.Domain), "."))
	for i := range s.state.ManagedDomains {
		existing := &s.state.ManagedDomains[i]
		if existing.ProviderID == entry.ProviderID && strings.EqualFold(existing.Domain, cleanDom) {
			if entry.ZoneID != "" {
				existing.ZoneID = entry.ZoneID
			}
			if entry.Status != "" {
				existing.Status = entry.Status
			}
			if len(entry.NameServers) > 0 {
				existing.NameServers = entry.NameServers
			}
			if len(entry.OriginalNameServers) > 0 {
				existing.OriginalNameServers = entry.OriginalNameServers
			}
			if entry.CurrentLiveNS != nil {
				existing.CurrentLiveNS = entry.CurrentLiveNS
			}
			if entry.NSVerified != nil {
				existing.NSVerified = entry.NSVerified
			}
			if entry.NSCheckedAt != "" {
				existing.NSCheckedAt = entry.NSCheckedAt
			}
			if entry.NSNote != "" {
				existing.NSNote = entry.NSNote
			}
			if entry.Notes != "" {
				existing.Notes = entry.Notes
			}
			existing.UpdatedAt = now
			if err := s.saveStateLocked(); err != nil {
				return ManagedDomain{}, err
			}
			return cloneDomain(*existing), nil
		}
	}

	if entry.ID == "" {
		entry.ID = "dom-" + crypto.RandomHex(5)
	}
	entry.Domain = cleanDom
	if entry.NameServers == nil {
		entry.NameServers = []string{}
	}
	entry.CreatedAt = now
	entry.UpdatedAt = now
	s.state.ManagedDomains = append([]ManagedDomain{cloneDomain(entry)}, s.state.ManagedDomains...)
	if err := s.saveStateLocked(); err != nil {
		return ManagedDomain{}, err
	}
	return cloneDomain(entry), nil
}

func (s *Store) UpdateManagedDomain(id string, mutate func(d *ManagedDomain) error) (ManagedDomain, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i := range s.state.ManagedDomains {
		if s.state.ManagedDomains[i].ID == id {
			if err := mutate(&s.state.ManagedDomains[i]); err != nil {
				return ManagedDomain{}, err
			}
			s.state.ManagedDomains[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			if err := s.saveStateLocked(); err != nil {
				return ManagedDomain{}, err
			}
			return cloneDomain(s.state.ManagedDomains[i]), nil
		}
	}
	return ManagedDomain{}, errors.New("domain record not found")
}

func (s *Store) DeleteManagedDomain(id string) (ManagedDomain, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i, d := range s.state.ManagedDomains {
		if d.ID == id {
			s.state.ManagedDomains = append(s.state.ManagedDomains[:i], s.state.ManagedDomains[i+1:]...)
			return cloneDomain(d), true, s.saveStateLocked()
		}
	}
	return ManagedDomain{}, false, nil
}

// ============================================================================
// Managed DNS Records, Pull Policies & Pull Snapshots
// ============================================================================

func (s *Store) ListDnsRecords() []ManagedDnsRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ManagedDnsRecord, len(s.state.DnsRecords))
	copy(out, s.state.DnsRecords)
	return out
}

func (s *Store) GetDnsRecord(id string) (ManagedDnsRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.state.DnsRecords {
		if r.ID == id {
			return r, true
		}
	}
	return ManagedDnsRecord{}, false
}

func (s *Store) CreateDnsRecord(rec ManagedDnsRecord) (ManagedDnsRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339)
	if rec.ID == "" {
		rec.ID = "rec-" + crypto.RandomHex(5)
	}
	if rec.CreatedAt == "" {
		rec.CreatedAt = now
	}
	rec.UpdatedAt = now
	s.state.DnsRecords = append([]ManagedDnsRecord{rec}, s.state.DnsRecords...)
	if err := s.saveStateLocked(); err != nil {
		return ManagedDnsRecord{}, err
	}
	return rec, nil
}

func (s *Store) UpdateDnsRecord(id string, mutate func(r *ManagedDnsRecord) error) (ManagedDnsRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i := range s.state.DnsRecords {
		if s.state.DnsRecords[i].ID == id {
			if err := mutate(&s.state.DnsRecords[i]); err != nil {
				return ManagedDnsRecord{}, err
			}
			s.state.DnsRecords[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			if err := s.saveStateLocked(); err != nil {
				return ManagedDnsRecord{}, err
			}
			return s.state.DnsRecords[i], nil
		}
	}
	return ManagedDnsRecord{}, errors.New("DNS record not found")
}

func (s *Store) DeleteDnsRecord(id string) (ManagedDnsRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	for i, r := range s.state.DnsRecords {
		if r.ID == id {
			s.state.DnsRecords = append(s.state.DnsRecords[:i], s.state.DnsRecords[i+1:]...)
			return r, true, s.saveStateLocked()
		}
	}
	return ManagedDnsRecord{}, false, nil
}

func (s *Store) BatchGroupDnsRecords(ids []string, groupName string) (int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	idSet := make(map[string]struct{}, len(ids))
	for _, id := range ids {
		idSet[id] = struct{}{}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	count := 0
	for i := range s.state.DnsRecords {
		if _, ok := idSet[s.state.DnsRecords[i].ID]; ok {
			s.state.DnsRecords[i].GroupName = groupName
			s.state.DnsRecords[i].UpdatedAt = now
			count++
		}
	}
	if err := s.saveStateLocked(); err != nil {
		return 0, err
	}
	return count, nil
}

// ReconcilePulledDomainRecords merges remote pulled records for (providerID, domain), removes stale remote_sync rows, and saves a per-domain snapshot.
func (s *Store) ReconcilePulledDomainRecords(
	providerID, providerName, domain, zoneID, defaultGroupName string,
	pulled []ManagedDnsRecord,
	filteredOutCount int,
	policySummary string,
) (added, updated, removed int, snapshotID string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	cleanDomain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	now := time.Now().UTC().Format(time.RFC3339)

	byRemoteID := make(map[string]int)
	for i, r := range s.state.DnsRecords {
		if r.ProviderID == providerID && strings.EqualFold(r.Domain, cleanDomain) && r.RemoteRecordID != "" {
			byRemoteID[r.RemoteRecordID] = i
		}
	}

	seenRemote := make(map[string]struct{}, len(pulled))
	newRecords := make([]ManagedDnsRecord, 0)

	for _, item := range pulled {
		seenRemote[item.RemoteRecordID] = struct{}{}
		if idx, exists := byRemoteID[item.RemoteRecordID]; exists {
			ex := &s.state.DnsRecords[idx]
			ex.Domain = item.Domain
			if item.ZoneID != "" {
				ex.ZoneID = item.ZoneID
			} else if zoneID != "" {
				ex.ZoneID = zoneID
			}
			ex.Name = item.Name
			ex.FQDN = item.FQDN
			ex.Type = item.Type
			ex.Content = item.Content
			ex.TTL = item.TTL
			ex.Proxied = item.Proxied
			ex.Priority = item.Priority
			ex.Line = item.Line
			ex.Source = "remote_sync"
			ex.SyncState = "synced"
			ex.LastSyncedAt = now
			ex.UpdatedAt = now
			updated++
		} else {
			rec := item
			rec.ID = "rec-" + crypto.RandomHex(5)
			rec.ProviderID = providerID
			if rec.ZoneID == "" {
				rec.ZoneID = zoneID
			}
			rec.GroupName = defaultGroupName
			rec.Source = "remote_sync"
			rec.SyncState = "synced"
			rec.LastSyncedAt = now
			rec.CreatedAt = now
			rec.UpdatedAt = now
			newRecords = append(newRecords, rec)
			added++
		}
	}

	if len(newRecords) > 0 {
		s.state.DnsRecords = append(newRecords, s.state.DnsRecords...)
	}

	kept := make([]ManagedDnsRecord, 0, len(s.state.DnsRecords))
	for _, r := range s.state.DnsRecords {
		if r.ProviderID == providerID && strings.EqualFold(r.Domain, cleanDomain) && r.Source == "remote_sync" && r.RemoteRecordID != "" {
			if _, ok := seenRemote[r.RemoteRecordID]; !ok {
				removed++
				continue
			}
		}
		kept = append(kept, r)
	}
	s.state.DnsRecords = kept

	snapRecs := make([]ManagedDnsRecord, 0)
	for _, r := range s.state.DnsRecords {
		if r.ProviderID == providerID && strings.EqualFold(r.Domain, cleanDomain) {
			snapRecs = append(snapRecs, r)
		}
	}
	snapshotID = "snap-" + crypto.RandomHex(5)
	s.savePullSnapshotLocked(DnsPullSnapshot{
		ID:               snapshotID,
		CreatedAt:        now,
		ProviderID:       providerID,
		ProviderName:     providerName,
		Scope:            "single",
		Domain:           cleanDomain,
		Domains:          []string{cleanDomain},
		RecordCount:      len(snapRecs),
		FilteredOutCount: filteredOutCount,
		FilterSummary:    policySummary,
		Records:          snapRecs,
	})

	if err = s.saveStateLocked(); err != nil {
		return 0, 0, 0, "", err
	}
	return added, updated, removed, snapshotID, nil
}

func domainPolicyKey(providerID, domain string) string {
	return strings.ToLower(strings.TrimSpace(providerID)) + "::" + strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
}

func (s *Store) GetDomainPullPolicy(providerID, domain string) (DnsPullPolicy, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state.DnsPullPolicies == nil {
		return DnsPullPolicy{}, false
	}
	p, ok := s.state.DnsPullPolicies[domainPolicyKey(providerID, domain)]
	return p, ok
}

func (s *Store) SetDomainPullPolicy(providerID, domain string, policy DnsPullPolicy) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.DnsPullPolicies == nil {
		s.state.DnsPullPolicies = make(map[string]DnsPullPolicy)
	}
	s.state.DnsPullPolicies[domainPolicyKey(providerID, domain)] = policy
	return s.saveStateLocked()
}

func snapshotBucketKey(snap DnsPullSnapshot) string {
	dom := strings.TrimSpace(snap.Domain)
	if dom == "" && len(snap.Domains) == 1 {
		dom = snap.Domains[0]
	}
	if dom == "" {
		dom = "__all__"
	}
	dom = strings.ToLower(strings.TrimSuffix(dom, "."))
	return strings.ToLower(strings.TrimSpace(snap.ProviderID)) + "::" + dom
}

func (s *Store) savePullSnapshotLocked(snap DnsPullSnapshot) {
	combined := append([]DnsPullSnapshot{snap}, s.state.DnsPullSnapshots...)
	counts := make(map[string]int)
	kept := make([]DnsPullSnapshot, 0, len(combined))
	for _, item := range combined {
		key := snapshotBucketKey(item)
		if counts[key] < MaxDnsPullSnapshotsPerBucket {
			counts[key]++
			kept = append(kept, item)
		}
	}
	s.state.DnsPullSnapshots = kept
}

func (s *Store) ListDnsPullSnapshots(providerID, domain string) []DnsPullSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()

	cleanProv := strings.TrimSpace(providerID)
	cleanDom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(domain), "."))
	if cleanProv == "" || cleanDom == "" {
		return []DnsPullSnapshot{}
	}

	out := make([]DnsPullSnapshot, 0, MaxDnsPullSnapshotsPerBucket)
	for _, snap := range s.state.DnsPullSnapshots {
		if snap.ProviderID != cleanProv {
			continue
		}
		snapDom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(snap.Domain), "."))
		matched := snapDom == cleanDom
		if !matched {
			for _, d := range snap.Domains {
				if strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), ".")) == cleanDom {
					matched = true
					break
				}
			}
		}
		if !matched {
			continue
		}
		if snapDom == cleanDom || (len(snap.Domains) == 1 && strings.EqualFold(snap.Domains[0], cleanDom)) {
			out = append(out, snap)
		} else {
			filtered := make([]ManagedDnsRecord, 0)
			for _, r := range snap.Records {
				if strings.EqualFold(r.Domain, cleanDom) {
					filtered = append(filtered, r)
				}
			}
			cp := snap
			cp.Scope = "single"
			cp.Domain = cleanDom
			cp.Domains = []string{cleanDom}
			cp.RecordCount = len(filtered)
			cp.Records = filtered
			out = append(out, cp)
		}
		if len(out) >= MaxDnsPullSnapshotsPerBucket {
			break
		}
	}
	return out
}

func (s *Store) RestoreDnsPullSnapshot(snapshotID, reqDomain string) (DnsPullSnapshot, []string, int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	var snap *DnsPullSnapshot
	for i := range s.state.DnsPullSnapshots {
		if s.state.DnsPullSnapshots[i].ID == snapshotID {
			cp := s.state.DnsPullSnapshots[i]
			snap = &cp
			break
		}
	}
	if snap == nil {
		return DnsPullSnapshot{}, nil, 0, errors.New("未找到指定的拉取历史快照")
	}

	cleanReq := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(reqDomain), "."))
	var targetDomains []string
	if cleanReq != "" {
		targetDomains = []string{cleanReq}
	} else if snap.Domain != "" {
		targetDomains = []string{strings.ToLower(snap.Domain)}
	} else {
		for _, d := range snap.Domains {
			targetDomains = append(targetDomains, strings.ToLower(d))
		}
	}
	domainSet := make(map[string]struct{}, len(targetDomains))
	for _, d := range targetDomains {
		domainSet[d] = struct{}{}
	}

	remaining := make([]ManagedDnsRecord, 0, len(s.state.DnsRecords))
	for _, r := range s.state.DnsRecords {
		if r.ProviderID == snap.ProviderID {
			if _, drop := domainSet[strings.ToLower(r.Domain)]; drop {
				continue
			}
		}
		remaining = append(remaining, r)
	}

	now := time.Now().UTC().Format(time.RFC3339)
	restored := make([]ManagedDnsRecord, 0, len(snap.Records))
	for _, r := range snap.Records {
		if cleanReq != "" && !strings.EqualFold(r.Domain, cleanReq) {
			continue
		}
		cp := r
		cp.UpdatedAt = now
		restored = append(restored, cp)
	}

	s.state.DnsRecords = append(restored, remaining...)
	if err := s.saveStateLocked(); err != nil {
		return DnsPullSnapshot{}, nil, 0, err
	}
	return *snap, targetDomains, len(restored), nil
}

// ============================================================================
// Managed IPs CRUD & Domain Reconciliation
// ============================================================================

func (s *Store) ListManagedIPs() []ManagedIPRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ManagedIPRecord, len(s.state.ManagedIPs))
	copy(out, s.state.ManagedIPs)
	return out
}

func (s *Store) GetManagedIP(id string) (ManagedIPRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, m := range s.state.ManagedIPs {
		if m.ID == id {
			return m, true
		}
	}
	return ManagedIPRecord{}, false
}

func (s *Store) AddManagedIP(rec ManagedIPRecord, applyToHostAndDns bool) (ManagedIPRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339)
	if rec.ID == "" {
		rec.ID = "ip-" + crypto.RandomHex(5)
	}
	if rec.LinkedDnsRuleIDs == nil {
		rec.LinkedDnsRuleIDs = []string{}
	}
	rec.CreatedAt = now
	rec.UpdatedAt = now

	if applyToHostAndDns {
		if rec.HostID != "" {
			for i := range s.state.CloudHosts {
				h := &s.state.CloudHosts[i]
				if h.ID == rec.HostID {
					if rec.Version == "ipv4" {
						h.IPv4 = rec.Address
					} else {
						exists := false
						for _, a := range h.IPv6List {
							if a == rec.Address {
								exists = true
								break
							}
						}
						if !exists {
							h.IPv6List = append(h.IPv6List, rec.Address)
						}
					}
					h.UpdatedAt = now
					break
				}
			}
		}
		for _, ruleID := range rec.LinkedDnsRuleIDs {
			for i := range s.state.DnsRules {
				r := &s.state.DnsRules[i]
				if r.ID != ruleID {
					continue
				}
				if rec.Version == "ipv4" {
					r.IPv4Address = rec.Address
				} else {
					exists := false
					for _, t := range r.IPv6Targets {
						if t.Address == rec.Address {
							exists = true
							break
						}
					}
					if !exists {
						sub := r.RecordName
						if r.IPv6Mode != "round_robin" {
							sub = "v6-" + itoaSimple(len(r.IPv6Targets)+1) + "." + r.RecordName
						}
						prox := r.Proxied
						r.IPv6Targets = append(r.IPv6Targets, DnsIPv6Target{
							ID:         "v6-" + crypto.RandomHex(4),
							RecordName: sub,
							Address:    rec.Address,
							Proxied:    &prox,
							Enabled:    true,
							LastStatus: "pending",
						})
					}
				}
				r.UpdatedAt = now
			}
		}
	}

	s.state.ManagedIPs = append([]ManagedIPRecord{rec}, s.state.ManagedIPs...)
	if err := s.saveStateLocked(); err != nil {
		return ManagedIPRecord{}, err
	}
	return rec, nil
}

// ReplaceManagedIP swaps an IP atomically across ManagedIPs, CloudHosts, and DnsRules.
func (s *Store) ReplaceManagedIP(id, newAddr string) (rec ManagedIPRecord, oldAddr string, hostsUpdated, dnsRulesUpdated int, touchedRuleIDs []string, err error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	for i := range s.state.ManagedIPs {
		if s.state.ManagedIPs[i].ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		return ManagedIPRecord{}, "", 0, 0, nil, errors.New("IP record not found")
	}

	item := &s.state.ManagedIPs[idx]
	oldAddr = item.Address
	now := time.Now().UTC().Format(time.RFC3339)
	item.PreviousAddress = oldAddr
	item.Address = newAddr
	item.ReplacedAt = now
	item.UpdatedAt = now

	for i := range s.state.CloudHosts {
		h := &s.state.CloudHosts[i]
		if item.Version == "ipv4" && h.IPv4 == oldAddr {
			h.IPv4 = newAddr
			h.UpdatedAt = now
			hostsUpdated++
		} else if item.Version == "ipv6" {
			changed := false
			for j, a := range h.IPv6List {
				if a == oldAddr {
					h.IPv6List[j] = newAddr
					changed = true
				}
			}
			if changed {
				h.UpdatedAt = now
				hostsUpdated++
			}
		}
	}

	touchedSet := make(map[string]struct{})
	for _, rid := range item.LinkedDnsRuleIDs {
		touchedSet[rid] = struct{}{}
	}
	for i := range s.state.DnsRules {
		r := &s.state.DnsRules[i]
		changed := false
		if item.Version == "ipv4" && r.IPv4Address == oldAddr {
			r.IPv4Address = newAddr
			changed = true
		} else if item.Version == "ipv6" {
			for j := range r.IPv6Targets {
				if r.IPv6Targets[j].Address == oldAddr {
					r.IPv6Targets[j].Address = newAddr
					r.IPv6Targets[j].LastStatus = "pending"
					changed = true
				}
			}
		}
		if changed {
			r.UpdatedAt = now
			touchedSet[r.ID] = struct{}{}
			dnsRulesUpdated++
		}
	}

	touchedRuleIDs = make([]string, 0, len(touchedSet))
	for rid := range touchedSet {
		touchedRuleIDs = append(touchedRuleIDs, rid)
	}

	if err := s.saveStateLocked(); err != nil {
		return ManagedIPRecord{}, "", 0, 0, nil, err
	}
	return *item, oldAddr, hostsUpdated, dnsRulesUpdated, touchedRuleIDs, nil
}

func (s *Store) DeleteManagedIP(id string, pruneRefs bool) (ManagedIPRecord, bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	idx := -1
	for i := range s.state.ManagedIPs {
		if s.state.ManagedIPs[i].ID == id {
			idx = i
			break
		}
	}
	if idx == -1 {
		return ManagedIPRecord{}, false, nil
	}
	removed := s.state.ManagedIPs[idx]
	s.state.ManagedIPs = append(s.state.ManagedIPs[:idx], s.state.ManagedIPs[idx+1:]...)

	if pruneRefs {
		for i := range s.state.CloudHosts {
			h := &s.state.CloudHosts[i]
			if removed.Version == "ipv4" && h.IPv4 == removed.Address {
				h.IPv4 = ""
			}
			if removed.Version == "ipv6" {
				kept := make([]string, 0, len(h.IPv6List))
				for _, a := range h.IPv6List {
					if a != removed.Address {
						kept = append(kept, a)
					}
				}
				h.IPv6List = kept
			}
		}
		for i := range s.state.DnsRules {
			r := &s.state.DnsRules[i]
			if removed.Version == "ipv4" && r.IPv4Address == removed.Address {
				r.IPv4Address = ""
			}
			if removed.Version == "ipv6" {
				kept := make([]DnsIPv6Target, 0, len(r.IPv6Targets))
				for _, t := range r.IPv6Targets {
					if t.Address != removed.Address {
						kept = append(kept, t)
					}
				}
				r.IPv6Targets = kept
			}
		}
	}

	return removed, true, s.saveStateLocked()
}

// ReconcileDomainManagedIPs syncs domain-scoped managedIps records from a DnsSyncRule.
func (s *Store) ReconcileDomainManagedIPs(rule DnsSyncRule) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	now := time.Now().UTC().Format(time.RFC3339)
	fqdn := rule.Domain
	if rule.RecordName != "" && rule.RecordName != "@" {
		fqdn = rule.RecordName + "." + rule.Domain
	}

	region := ""
	provider := ""
	if rule.OciProfileID != "" {
		provider = "oracle"
		for _, p := range s.state.OciProfiles {
			if p.ID == rule.OciProfileID {
				region = p.Region
				break
			}
		}
	}

	filtered := make([]ManagedIPRecord, 0, len(s.state.ManagedIPs))
	for _, m := range s.state.ManagedIPs {
		if m.DnsRuleID == rule.ID {
			continue
		}
		filtered = append(filtered, m)
	}

	prepended := make([]ManagedIPRecord, 0, len(rule.IPv6Targets)+1)
	if ip := net.ParseIP(strings.TrimSpace(rule.IPv4Address)); ip != nil && ip.To4() != nil {
		lifetime := rule.OciPublicIPLifetime
		if lifetime == "" {
			lifetime = "EPHEMERAL"
		}
		prepended = append(prepended, ManagedIPRecord{
			ID:               "ip-" + crypto.RandomHex(4),
			Address:          strings.TrimSpace(rule.IPv4Address),
			Version:          "ipv4",
			Label:            fqdn + " (IPv4)",
			Domain:           rule.Domain,
			DnsRuleID:        rule.ID,
			HostName:         rule.OciInstanceName,
			Provider:         provider,
			Region:           region,
			OciProfileID:     rule.OciProfileID,
			OciVnicID:        rule.OciVnicID,
			OciResourceID:    rule.OciPublicIPID,
			OciPrivateIPID:   rule.OciPrimaryPrivateIPID,
			OciLifetime:      lifetime,
			LinkedDnsRuleIDs: []string{rule.ID},
			Status:           "active",
			CreatedAt:        now,
			UpdatedAt:        now,
		})
	}
	for _, v6 := range rule.IPv6Targets {
		addr := strings.TrimSpace(v6.Address)
		if ip := net.ParseIP(addr); ip == nil || ip.To4() != nil {
			continue
		}
		labelHost := rule.Domain
		if v6.RecordName != "" && v6.RecordName != "@" {
			labelHost = v6.RecordName + "." + rule.Domain
		}
		st := "standby"
		if v6.Enabled {
			st = "active"
		}
		prepended = append(prepended, ManagedIPRecord{
			ID:               "ip-" + crypto.RandomHex(4),
			Address:          addr,
			Version:          "ipv6",
			Label:            labelHost + " (IPv6)",
			Domain:           rule.Domain,
			DnsRuleID:        rule.ID,
			HostName:         rule.OciInstanceName,
			Provider:         provider,
			Region:           region,
			OciProfileID:     rule.OciProfileID,
			OciVnicID:        rule.OciVnicID,
			OciResourceID:    v6.OciIPv6ID,
			OciLifetime:      "IPV6",
			LinkedDnsRuleIDs: []string{rule.ID},
			Status:           st,
			CreatedAt:        now,
			UpdatedAt:        now,
		})
	}

	s.state.ManagedIPs = append(prepended, filtered...)
	return s.saveStateLocked()
}

func itoaSimple(n int) string {
	if n == 0 {
		return "0"
	}
	neg := n < 0
	if neg {
		n = -n
	}
	var buf [20]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = byte('0' + n%10)
		n /= 10
	}
	if neg {
		i--
		buf[i] = '-'
	}
	return string(buf[i:])
}
