package api

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/wimotek/netpulse/internal/cloud"
	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/dns"
	"github.com/wimotek/netpulse/internal/store"
)

func (s *Server) registerDnsRoutes(r chi.Router) {
	// DNS Providers
	r.With(s.requirePerm("dns", "read")).Get("/api/dns/providers", s.handleListDnsProviders)
	r.With(s.requirePerm("dns", "write")).Post("/api/dns/providers", s.handleCreateDnsProvider)
	r.With(s.requirePerm("dns", "write")).Put("/api/dns/providers/{id}", s.handleUpdateDnsProvider)
	r.With(s.requirePerm("dns", "read")).Get("/api/dns/providers/{id}/zones", s.handleListDnsProviderZones)
	r.With(s.requirePerm("dns", "read")).Get("/api/dns/providers/{id}/domains", s.handleListDnsProviderDomains)
	r.With(s.requirePerm("dns", "write")).Delete("/api/dns/providers/{id}", s.handleDeleteDnsProvider)

	// DNS Sync Rules, Batch Sync & Detect IP
	r.With(s.requirePerm("dns", "read")).Get("/api/dns/rules", s.handleListDnsRules)
	r.With(s.requirePerm("dns", "write")).Post("/api/dns/rules", s.handleCreateDnsRule)
	r.With(s.requirePerm("dns", "write")).Put("/api/dns/rules/{id}", s.handleUpdateDnsRule)
	r.With(s.requirePerm("dns", "write")).Delete("/api/dns/rules/{id}", s.handleDeleteDnsRule)
	r.With(s.requirePerm("dns", "write")).Post("/api/dns/sync", s.handleDnsSync)
	r.With(s.requirePerm("dns", "read")).Get("/api/dns/detect-ip", s.handleDetectPublicIP)

	// Managed Domains & NS Verification
	r.With(s.requirePerm("dns", "read")).Get("/api/dns/domains", s.handleListManagedDomains)
	r.With(s.requirePerm("dns", "write")).Post("/api/dns/domains", s.handleCreateManagedDomain)
	r.With(s.requirePerm("dns", "write")).Post("/api/dns/domains/{id}/check-ns", s.handleCheckManagedDomainNS)
	r.With(s.requirePerm("dns", "write")).Delete("/api/dns/domains/{id}", s.handleDeleteManagedDomain)

	// DNS Pull Policies & Snapshots
	r.With(s.requirePerm("dns", "read")).Get("/api/dns/pull-policy", s.handleGetDnsPullPolicy)
	r.With(s.requirePerm("dns", "write")).Put("/api/dns/pull-policy", s.handlePutDnsPullPolicy)
	r.With(s.requirePerm("dns", "read")).Get("/api/dns/pull-snapshots", s.handleListDnsPullSnapshots)
	r.With(s.requirePerm("dns", "write")).Post("/api/dns/pull-snapshots/{id}/restore", s.handleRestoreDnsPullSnapshot)

	// Managed DNS Records CRUD & Sync
	r.With(s.requirePerm("dns", "read")).Get("/api/dns/records", s.handleListDnsRecords)
	r.With(s.requirePerm("dns", "write")).Post("/api/dns/records/pull", s.handlePullDnsRecords)
	r.With(s.requirePerm("dns", "write")).Post("/api/dns/records/pull-all", s.handlePullAllDnsRecords)
	r.With(s.requirePerm("dns", "write")).Post("/api/dns/records/batch-group", s.handleBatchGroupDnsRecords)
	r.With(s.requirePerm("dns", "write")).Post("/api/dns/records", s.handleCreateDnsRecord)
	r.With(s.requirePerm("dns", "write")).Put("/api/dns/records/{id}", s.handleUpdateDnsRecord)
	r.With(s.requirePerm("dns", "write")).Post("/api/dns/records/{id}/push", s.handlePushDnsRecord)
	r.With(s.requirePerm("dns", "write")).Delete("/api/dns/records/{id}", s.handleDeleteDnsRecord)

	// Managed IPs
	r.With(s.requirePerm("dns", "read")).Get("/api/ips", s.handleListManagedIPs)
	r.With(s.requirePerm("dns", "write")).Post("/api/ips", s.handleCreateManagedIP)
	r.With(s.requirePerm("dns", "write")).Post("/api/ips/{id}/replace", s.handleReplaceManagedIP)
	r.With(s.requirePerm("dns", "write")).Delete("/api/ips/{id}", s.handleDeleteManagedIP)

	// OCI Domain VNIC & Real IP Lifecycle
	r.With(s.requirePerm("dns", "write")).Post("/api/oci/domains/{ruleId}/bind-vnic", s.handleOciDomainBindVnic)
	r.With(s.requirePerm("dns", "write")).Post("/api/oci/domains/{ruleId}/sync-ips", s.handleOciDomainSyncIPs)
	r.With(s.requirePerm("dns", "write")).Post("/api/oci/domains/{ruleId}/swap-ipv4", s.handleOciDomainSwapIPv4)
	r.With(s.requirePerm("dns", "write")).Post("/api/oci/domains/{ruleId}/add-ipv6", s.handleOciDomainAddIPv6)
	r.With(s.requirePerm("dns", "write")).Post("/api/oci/domains/{ruleId}/swap-ipv6", s.handleOciDomainSwapIPv6)
	r.With(s.requirePerm("dns", "write")).Post("/api/oci/domains/{ruleId}/delete-ip", s.handleOciDomainDeleteIP)

	// Cloud Host <-> DNS Domain Binding & Push
	r.With(s.requirePerm("cloud", "write")).Post("/api/clouds/hosts/{id}/bind-domain", s.handleCloudHostBindDomain)
	r.With(s.requirePerm("cloud", "write")).Post("/api/clouds/hosts/{id}/push-dns", s.handleCloudHostPushDns)
}

func isValidDnsProviderType(t string) bool {
	switch t {
	case "cloudflare", "tencent", "dnspod", "aliyun", "route53", "porkbun", "namecheap", "huawei", "webhook":
		return true
	default:
		return false
	}
}

func providerHasCreds(p store.StoredDnsProvider, secrets store.DnsProviderSecrets) bool {
	if p.Type == "webhook" {
		return strings.TrimSpace(p.EndpointURL) != ""
	}
	if p.Type == "tencent" {
		return strings.TrimSpace(secrets.SecretID) != "" && strings.TrimSpace(secrets.Secret) != ""
	}
	return strings.TrimSpace(secrets.Secret) != ""
}

// ============================================================================
// DNS Providers Handlers
// ============================================================================

func (s *Server) handleListDnsProviders(w http.ResponseWriter, _ *http.Request) {
	items := s.store.ListDnsProviders()
	out := make([]store.DnsProviderPublic, 0, len(items))
	for _, p := range items {
		out = append(out, p.ToPublic())
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateDnsProvider(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name         string `json:"name"`
		Type         string `json:"type"`
		ZoneID       string `json:"zoneId"`
		Domain       string `json:"domain"`
		EndpointURL  string `json:"endpointUrl"`
		AccountEmail string `json:"accountEmail"`
		Secret       string `json:"secret"`
		SecretID     string `json:"secretId"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	name := strings.TrimSpace(body.Name)
	provType := strings.ToLower(strings.TrimSpace(body.Type))
	if name == "" || !isValidDnsProviderType(provType) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Provider name and valid type are required"})
		return
	}
	endpoint := strings.TrimSpace(body.EndpointURL)
	if provType == "webhook" && endpoint == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Webhook endpoint URL is required"})
		return
	}
	if endpoint != "" {
		if err := crypto.ValidateSafeExternalURL(endpoint); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	}

	created, err := s.store.CreateDnsProvider(store.StoredDnsProvider{
		Name:         name,
		Type:         provType,
		ZoneID:       strings.TrimSpace(body.ZoneID),
		Domain:       strings.TrimSpace(body.Domain),
		EndpointURL:  endpoint,
		AccountEmail: strings.TrimSpace(body.AccountEmail),
	}, body.Secret, body.SecretID)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	credDesc := "no secret"
	if created.SecretEncrypted != "" || created.EndpointURL != "" {
		credDesc = "credentials configured"
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: "info",
		Action:   "DNS_PROVIDER_CREATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", created.Name, created.Type),
		Details:  fmt.Sprintf("Saved reusable DNS provider account (%s)", credDesc),
	})
	writeJSON(w, http.StatusCreated, created.ToPublic())
}

func (s *Server) handleUpdateDnsProvider(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var body struct {
		Name         *string `json:"name"`
		Type         *string `json:"type"`
		ZoneID       *string `json:"zoneId"`
		Domain       *string `json:"domain"`
		EndpointURL  *string `json:"endpointUrl"`
		AccountEmail *string `json:"accountEmail"`
		Secret       string  `json:"secret"`
		SecretID     string  `json:"secretId"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if body.EndpointURL != nil && strings.TrimSpace(*body.EndpointURL) != "" {
		if err := crypto.ValidateSafeExternalURL(strings.TrimSpace(*body.EndpointURL)); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	}
	if body.Type != nil && !isValidDnsProviderType(strings.ToLower(strings.TrimSpace(*body.Type))) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid DNS provider type"})
		return
	}

	updated, err := s.store.UpdateDnsProvider(id, body.Secret, body.SecretID, func(p *store.StoredDnsProvider) error {
		if body.Name != nil && strings.TrimSpace(*body.Name) != "" {
			p.Name = strings.TrimSpace(*body.Name)
		}
		if body.Type != nil {
			p.Type = strings.ToLower(strings.TrimSpace(*body.Type))
		}
		if body.ZoneID != nil {
			p.ZoneID = strings.TrimSpace(*body.ZoneID)
		}
		if body.Domain != nil {
			p.Domain = strings.TrimSpace(*body.Domain)
		}
		if body.EndpointURL != nil {
			p.EndpointURL = strings.TrimSpace(*body.EndpointURL)
		}
		if body.AccountEmail != nil {
			p.AccountEmail = strings.TrimSpace(*body.AccountEmail)
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "DNS provider not found"})
		return
	}

	rotNote := ""
	if strings.TrimSpace(body.Secret) != "" {
		rotNote = " & rotated API secret"
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: "info",
		Action:   "DNS_PROVIDER_UPDATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", updated.Name, updated.Type),
		Details:  "Updated provider configuration" + rotNote,
	})
	writeJSON(w, http.StatusOK, updated.ToPublic())
}

func (s *Server) handleListDnsProviderZones(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	prov, ok := s.store.GetDnsProvider(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "DNS provider not found"})
		return
	}
	if prov.Type != "cloudflare" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "zones": []any{}, "autoZoneSupported": false})
		return
	}
	secrets := s.store.GetDnsProviderSecrets(prov.ID)
	if strings.TrimSpace(secrets.Secret) == "" {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "zones": []any{}, "autoZoneSupported": true, "error": "API Token not configured"})
		return
	}
	force := r.URL.Query().Get("refresh") == "1" || r.URL.Query().Get("refresh") == "true"
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	zones, err := dns.ListCloudflareZones(ctx, secrets.Secret, force, prov.AccountEmail)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "zones": []any{}, "autoZoneSupported": true, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "zones": zones, "autoZoneSupported": true})
}

func (s *Server) handleListDnsProviderDomains(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	prov, ok := s.store.GetDnsProvider(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "DNS provider not found"})
		return
	}
	secrets := s.store.GetDnsProviderSecrets(prov.ID)
	force := r.URL.Query().Get("refresh") == "1" || r.URL.Query().Get("refresh") == "true"
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	domains, supported, err := dns.ListProviderDomains(ctx, prov, secrets, force)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"ok": false, "domains": []any{}, "supported": supported, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "domains": domains, "supported": supported})
}

func (s *Server) handleDeleteDnsProvider(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	removed, ok, err := s.store.DeleteDnsProvider(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "DNS provider not found"})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: "warning",
		Action:   "DNS_PROVIDER_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   removed.Name,
		Details:  fmt.Sprintf("Deleted DNS provider (%s)", removed.Type),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ============================================================================
// DNS Sync Rules, Batch Sync & Public IP Detection
// ============================================================================

func (s *Server) handleListDnsRules(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.ListDnsRules())
}

type dnsIPv6TargetInput struct {
	ID           string `json:"id"`
	RecordName   string `json:"recordName"`
	Address      string `json:"address"`
	Proxied      *bool  `json:"proxied"`
	Enabled      *bool  `json:"enabled"`
	OciIPv6ID    string `json:"ociIpv6Id"`
	LastSyncedAt string `json:"lastSyncedAt"`
	LastStatus   string `json:"lastStatus"`
	LastMessage  string `json:"lastMessage"`
}

func normalizeIPv6Targets(in []dnsIPv6TargetInput, defaultRecordName string) []store.DnsIPv6Target {
	out := make([]store.DnsIPv6Target, 0, len(in))
	for _, t := range in {
		addr := strings.TrimSpace(t.Address)
		if addr == "" {
			continue
		}
		id := strings.TrimSpace(t.ID)
		if id == "" {
			id = "v6-" + crypto.RandomHex(4)
		}
		recName := strings.TrimSpace(t.RecordName)
		if recName == "" {
			recName = nonEmpty(defaultRecordName, "@")
		}
		enabled := true
		if t.Enabled != nil {
			enabled = *t.Enabled
		}
		prox := false
		if t.Proxied != nil {
			prox = *t.Proxied
		}
		status := nonEmpty(t.LastStatus, "pending")
		out = append(out, store.DnsIPv6Target{
			ID:           id,
			RecordName:   recName,
			Address:      addr,
			Proxied:      &prox,
			Enabled:      enabled,
			OciIPv6ID:    strings.TrimSpace(t.OciIPv6ID),
			LastSyncedAt: t.LastSyncedAt,
			LastStatus:   status,
			LastMessage:  t.LastMessage,
		})
	}
	return out
}

func (s *Server) handleCreateDnsRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name           string               `json:"name"`
		ProviderID     string               `json:"providerId"`
		Domain         string               `json:"domain"`
		ResolvedZoneID string               `json:"resolvedZoneId"`
		RecordName     string               `json:"recordName"`
		TTL            int                  `json:"ttl"`
		Proxied        bool                 `json:"proxied"`
		Line           string               `json:"line"`
		SyncIPv4       *bool                `json:"syncIpv4"`
		IPv4Address    string               `json:"ipv4Address"`
		IPv4Source     string               `json:"ipv4Source"`
		SyncIPv6       *bool                `json:"syncIpv6"`
		IPv6Mode       string               `json:"ipv6Mode"`
		IPv6Targets    []dnsIPv6TargetInput `json:"ipv6Targets"`
		LinkedHostID   string               `json:"linkedHostId"`
		DryRun         *bool                `json:"dryRun"`
		Enabled        *bool                `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body, 256*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	domain := strings.TrimSpace(body.Domain)
	if strings.TrimSpace(body.ProviderID) == "" || domain == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Provider and domain are required"})
		return
	}
	prov, ok := s.store.GetDnsProvider(strings.TrimSpace(body.ProviderID))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Selected DNS provider not found"})
		return
	}

	resolvedZoneID := strings.TrimSpace(body.ResolvedZoneID)
	secrets := s.store.GetDnsProviderSecrets(prov.ID)
	if prov.Type == "cloudflare" && resolvedZoneID == "" && secrets.Secret != "" {
		ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
		z, _, _ := dns.ResolveCloudflareZoneID(ctx, secrets.Secret, domain, prov.ZoneID, prov.AccountEmail)
		cancel()
		if z != "" {
			resolvedZoneID = z
		}
	}

	recordName := nonEmpty(body.RecordName, "@")
	autoName := domain
	if recordName != "@" {
		autoName = recordName + "." + domain
	}
	defaultLine := "default"
	if prov.Type == "dnspod" {
		defaultLine = "默认"
	}
	ttl := body.TTL
	if ttl < 60 {
		ttl = 120
	}
	syncV4 := body.SyncIPv4 == nil || *body.SyncIPv4
	syncV6 := body.SyncIPv6 == nil || *body.SyncIPv6
	enabled := body.Enabled == nil || *body.Enabled
	dryRun := !providerHasCreds(prov, secrets)
	if body.DryRun != nil {
		dryRun = *body.DryRun
	}
	v6Mode := "round_robin"
	if body.IPv6Mode == "per_host" {
		v6Mode = "per_host"
	}
	v4Source := nonEmpty(body.IPv4Source, "manual")

	created, err := s.store.CreateDnsRule(store.DnsSyncRule{
		Name:           nonEmpty(body.Name, autoName),
		ProviderID:     prov.ID,
		Domain:         domain,
		ResolvedZoneID: resolvedZoneID,
		RecordName:     recordName,
		TTL:            ttl,
		Proxied:        body.Proxied,
		Line:           nonEmpty(body.Line, defaultLine),
		SyncIPv4:       syncV4,
		IPv4Address:    strings.TrimSpace(body.IPv4Address),
		IPv4Source:     v4Source,
		SyncIPv6:       syncV6,
		IPv6Mode:       v6Mode,
		IPv6Targets:    normalizeIPv6Targets(body.IPv6Targets, recordName),
		LinkedHostID:   strings.TrimSpace(body.LinkedHostID),
		DryRun:         dryRun,
		Enabled:        enabled,
		LastStatus:     "pending",
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	v4Summary := "off"
	if created.SyncIPv4 {
		v4Summary = nonEmpty(created.IPv4Address, "auto")
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: "info",
		Action:   "DNS_RULE_CREATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s.%s)", created.Name, created.RecordName, created.Domain),
		Details:  fmt.Sprintf("Provider=%s, Zone=%s, IPv4=%s, IPv6=%d", prov.Name, nonEmpty(resolvedZoneID, "auto"), v4Summary, len(created.IPv6Targets)),
	})
	writeJSON(w, http.StatusCreated, created)
}

func (s *Server) handleUpdateDnsRule(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	existing, ok := s.store.GetDnsRule(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "DNS rule not found"})
		return
	}

	var body struct {
		Name           *string               `json:"name"`
		ProviderID     *string               `json:"providerId"`
		Domain         *string               `json:"domain"`
		ResolvedZoneID *string               `json:"resolvedZoneId"`
		RecordName     *string               `json:"recordName"`
		TTL            *int                  `json:"ttl"`
		Proxied        *bool                 `json:"proxied"`
		Line           *string               `json:"line"`
		SyncIPv4       *bool                 `json:"syncIpv4"`
		IPv4Address    *string               `json:"ipv4Address"`
		IPv4Source     *string               `json:"ipv4Source"`
		SyncIPv6       *bool                 `json:"syncIpv6"`
		IPv6Mode       *string               `json:"ipv6Mode"`
		IPv6Targets    *[]dnsIPv6TargetInput `json:"ipv6Targets"`
		LinkedHostID   *string               `json:"linkedHostId"`
		DryRun         *bool                 `json:"dryRun"`
		Enabled        *bool                 `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body, 256*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}

	nextDomain := existing.Domain
	if body.Domain != nil {
		nextDomain = strings.TrimSpace(*body.Domain)
	}
	nextProviderID := existing.ProviderID
	if body.ProviderID != nil {
		nextProviderID = strings.TrimSpace(*body.ProviderID)
	}
	nextZoneID := existing.ResolvedZoneID
	if body.ResolvedZoneID != nil {
		nextZoneID = strings.TrimSpace(*body.ResolvedZoneID)
	} else if nextDomain != existing.Domain || nextProviderID != existing.ProviderID {
		nextZoneID = ""
	}

	if prov, pOk := s.store.GetDnsProvider(nextProviderID); pOk && prov.Type == "cloudflare" && nextZoneID == "" {
		secrets := s.store.GetDnsProviderSecrets(prov.ID)
		if secrets.Secret != "" {
			ctx, cancel := context.WithTimeout(r.Context(), 12*time.Second)
			z, _, _ := dns.ResolveCloudflareZoneID(ctx, secrets.Secret, nextDomain, prov.ZoneID, prov.AccountEmail)
			cancel()
			if z != "" {
				nextZoneID = z
			}
		}
	}

	updated, err := s.store.UpdateDnsRule(id, func(rule *store.DnsSyncRule) error {
		if body.Name != nil && strings.TrimSpace(*body.Name) != "" {
			rule.Name = strings.TrimSpace(*body.Name)
		}
		rule.ProviderID = nextProviderID
		rule.Domain = nextDomain
		rule.ResolvedZoneID = nextZoneID
		if body.RecordName != nil {
			rule.RecordName = strings.TrimSpace(*body.RecordName)
		}
		if body.TTL != nil {
			t := *body.TTL
			if t < 60 {
				t = 120
			}
			rule.TTL = t
		}
		if body.Proxied != nil {
			rule.Proxied = *body.Proxied
		}
		if body.Line != nil {
			rule.Line = strings.TrimSpace(*body.Line)
		}
		if body.SyncIPv4 != nil {
			rule.SyncIPv4 = *body.SyncIPv4
		}
		if body.IPv4Address != nil {
			rule.IPv4Address = strings.TrimSpace(*body.IPv4Address)
		}
		if body.IPv4Source != nil {
			rule.IPv4Source = strings.TrimSpace(*body.IPv4Source)
		}
		if body.SyncIPv6 != nil {
			rule.SyncIPv6 = *body.SyncIPv6
		}
		if body.IPv6Mode != nil {
			if *body.IPv6Mode == "per_host" {
				rule.IPv6Mode = "per_host"
			} else {
				rule.IPv6Mode = "round_robin"
			}
		}
		if body.IPv6Targets != nil {
			rule.IPv6Targets = normalizeIPv6Targets(*body.IPv6Targets, rule.RecordName)
		}
		if body.LinkedHostID != nil {
			rule.LinkedHostID = strings.TrimSpace(*body.LinkedHostID)
		}
		if body.DryRun != nil {
			rule.DryRun = *body.DryRun
		}
		if body.Enabled != nil {
			rule.Enabled = *body.Enabled
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: "info",
		Action:   "DNS_RULE_UPDATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   updated.Name,
		Details:  fmt.Sprintf("Updated rule (%d IPv6 targets, dryRun=%t)", len(updated.IPv6Targets), updated.DryRun),
	})
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleDeleteDnsRule(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	removed, ok, err := s.store.DeleteDnsRule(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "DNS rule not found"})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: "warning",
		Action:   "DNS_RULE_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   removed.Name,
		Details:  fmt.Sprintf("Deleted DNS sync rule for %s.%s", removed.RecordName, removed.Domain),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDnsSync(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RuleIDs []string `json:"ruleIds"`
	}
	_ = decodeJSON(w, r, &body, 64*1024)

	allRules := s.store.ListDnsRules()
	var targets []store.DnsSyncRule
	if len(body.RuleIDs) > 0 {
		wanted := make(map[string]struct{}, len(body.RuleIDs))
		for _, id := range body.RuleIDs {
			wanted[id] = struct{}{}
		}
		for _, rule := range allRules {
			if _, ok := wanted[rule.ID]; ok {
				targets = append(targets, rule)
			}
		}
	} else {
		for _, rule := range allRules {
			if rule.Enabled {
				targets = append(targets, rule)
			}
		}
	}

	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()

	actor := actorFromRequest(r)
	ip := clientIP(r)
	reports := make([]dns.RuleSyncReport, 0, len(targets))
	for _, rule := range targets {
		if rep := dns.ExecuteDnsSyncRule(ctx, s.store, rule.ID, actor, ip); rep != nil {
			reports = append(reports, *rep)
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"reports": reports})
}

func (s *Server) handleDetectPublicIP(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()
	writeJSON(w, http.StatusOK, dns.DetectPublicIPs(ctx, s.store))
}

// ============================================================================
// Managed Domains & Live NS Verification
// ============================================================================

func (s *Server) handleListManagedDomains(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.ListManagedDomains())
}

func (s *Server) handleCreateManagedDomain(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProviderID string `json:"providerId"`
		Domain     string `json:"domain"`
		Notes      string `json:"notes"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	prov, ok := s.store.GetDnsProvider(strings.TrimSpace(body.ProviderID))
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请选择有效的 DNS 服务商"})
		return
	}
	rawDom := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(body.Domain), "."))
	notes := strings.TrimSpace(body.Notes)
	if len(notes) > 500 {
		notes = notes[:500]
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	secrets := s.store.GetDnsProviderSecrets(prov.ID)
	created := dns.CreateProviderDomain(ctx, prov, secrets, rawDom)
	if !created.OK {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": nonEmpty(created.Error, nonEmpty(created.Message, "添加域名失败"))})
		return
	}

	nsCheck := dns.CheckDomainNSDelegation(ctx, created.Domain, created.NameServers)
	verified := nsCheck.Verified
	status := created.Status
	if verified {
		status = "active"
	}
	now := time.Now().UTC().Format(time.RFC3339)

	entry, err := s.store.UpsertManagedDomain(store.ManagedDomain{
		ProviderID:          prov.ID,
		Domain:              created.Domain,
		ZoneID:              created.ZoneID,
		Status:              status,
		NameServers:         created.NameServers,
		OriginalNameServers: created.OriginalNameServers,
		CurrentLiveNS:       nsCheck.LiveNS,
		NSVerified:          &verified,
		NSCheckedAt:         now,
		NSNote:              created.NSNote,
		Notes:               notes,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: "success",
		Action:   "DNS_DOMAIN_ADDED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", entry.Domain, prov.Name),
		Details:  fmt.Sprintf("Added domain with NS=[%s] (verified=%t)", strings.Join(entry.NameServers, ", "), verified),
	})

	writeJSON(w, http.StatusCreated, map[string]any{
		"domain":              entry,
		"nameServers":         entry.NameServers,
		"originalNameServers": entry.OriginalNameServers,
		"currentLiveNs":       entry.CurrentLiveNS,
		"nsVerified":          entry.NSVerified,
		"nsNote":              entry.NSNote,
		"message":             created.Message,
	})
}

func (s *Server) handleCheckManagedDomainNS(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	entry, ok := s.store.GetManagedDomain(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "域名记录不存在"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 10*time.Second)
	defer cancel()

	check := dns.CheckDomainNSDelegation(ctx, entry.Domain, entry.NameServers)
	now := time.Now().UTC().Format(time.RFC3339)
	verified := check.Verified
	updated, err := s.store.UpdateManagedDomain(id, func(d *store.ManagedDomain) error {
		d.CurrentLiveNS = check.LiveNS
		d.NSVerified = &verified
		d.NSCheckedAt = now
		if verified {
			d.Status = "active"
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"domain": updated, "check": check})
}

func (s *Server) handleDeleteManagedDomain(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	removed, ok, err := s.store.DeleteManagedDomain(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "域名记录不存在"})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: "info",
		Action:   "DNS_DOMAIN_REMOVED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   removed.Domain,
		Details:  "Removed domain from local managed domain list",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ============================================================================
// Pull Policy & Pull Snapshots
// ============================================================================

func (s *Server) handleGetDnsPullPolicy(w http.ResponseWriter, r *http.Request) {
	provID := strings.TrimSpace(r.URL.Query().Get("providerId"))
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.URL.Query().Get("domain")), "."))
	if provID != "" && domain != "" {
		if pol, ok := s.store.GetDomainPullPolicy(provID, domain); ok {
			writeJSON(w, http.StatusOK, pol)
			return
		}
	}
	writeJSON(w, http.StatusOK, dns.CreateEmptyPullPolicy())
}

func (s *Server) handlePutDnsPullPolicy(w http.ResponseWriter, r *http.Request) {
	var body map[string]any
	if err := decodeJSON(w, r, &body, 128*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	provID := strings.TrimSpace(nonEmpty(mapString(body, "providerId"), r.URL.Query().Get("providerId")))
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(nonEmpty(mapString(body, "domain"), r.URL.Query().Get("domain"))), "."))
	if provID == "" || domain == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少 providerId 或 domain 参数，请进入具体域名后再设置拉取策略。"})
		return
	}

	reqWL := dns.ParsePatternList(body["whitelistPatterns"])
	reqBL := dns.ParsePatternList(body["blacklistPatterns"])
	if len(reqWL) > 0 && len(reqBL) > 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "黑白名单只能二选一：已设置白名单时不能同时设置黑名单，请先清空其中一项。"})
		return
	}

	var fallback *store.DnsPullPolicy
	if prev, ok := s.store.GetDomainPullPolicy(provID, domain); ok {
		fallback = &prev
	}
	updated := dns.SanitizeDnsPullPolicy(body, fallback)
	if err := s.store.SetDomainPullPolicy(provID, domain, updated); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: "info",
		Action:   "DNS_PULL_POLICY_UPDATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", domain, provID),
		Details:  dns.SummarizePullPolicy(updated),
	})
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleListDnsPullSnapshots(w http.ResponseWriter, r *http.Request) {
	provID := strings.TrimSpace(r.URL.Query().Get("providerId"))
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(r.URL.Query().Get("domain")), "."))
	writeJSON(w, http.StatusOK, s.store.ListDnsPullSnapshots(provID, domain))
}

func (s *Server) handleRestoreDnsPullSnapshot(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var body struct {
		Domain string `json:"domain"`
	}
	_ = decodeJSON(w, r, &body, 32*1024)
	reqDom := nonEmpty(body.Domain, r.URL.Query().Get("domain"))

	snap, domains, count, err := s.store.RestoreDnsPullSnapshot(id, reqDom)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: "warning",
		Action:   "DNS_SNAPSHOT_RESTORED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", snap.ProviderName, strings.Join(domains, ", ")),
		Details:  fmt.Sprintf("Restored %d DNS record(s) from snapshot %s (%s)", count, snap.ID, snap.CreatedAt),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"restoredCount": count,
		"domains":       domains,
		"message":       fmt.Sprintf("已从 %s 历史快照恢复 %d 条本地 DNS 记录", strings.Join(domains, ", "), count),
	})
}

// ============================================================================
// Managed DNS Records CRUD, Pull, Pull-All, Push & Batch-Group
// ============================================================================

func (s *Server) handleListDnsRecords(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	provID := strings.TrimSpace(q.Get("providerId"))
	domain := strings.ToLower(strings.TrimSpace(q.Get("domain")))
	group := strings.TrimSpace(q.Get("group"))
	recType := strings.ToUpper(strings.TrimSpace(q.Get("type")))
	search := strings.ToLower(strings.TrimSpace(q.Get("q")))

	all := s.store.ListDnsRecords()
	out := make([]store.ManagedDnsRecord, 0, len(all))
	for _, rec := range all {
		if provID != "" && provID != "all" && rec.ProviderID != provID {
			continue
		}
		if domain != "" && domain != "all" && !strings.EqualFold(rec.Domain, domain) {
			continue
		}
		if group != "" && group != "all" && nonEmpty(rec.GroupName, "默认分组") != group {
			continue
		}
		if recType != "" && recType != "ALL" && rec.Type != recType {
			continue
		}
		if search != "" {
			hay := strings.ToLower(strings.Join([]string{rec.FQDN, rec.Name, rec.Domain, rec.Type, rec.Content, rec.GroupName, rec.Notes}, " "))
			if !strings.Contains(hay, search) {
				continue
			}
		}
		out = append(out, rec)
	}
	writeJSON(w, http.StatusOK, out)
}

func pulledToManaged(p dns.PulledDnsRecord) store.ManagedDnsRecord {
	return store.ManagedDnsRecord{
		RemoteRecordID: p.RemoteRecordID,
		ZoneID:         p.ZoneID,
		Domain:         p.Domain,
		Name:           p.Name,
		FQDN:           p.FQDN,
		Type:           p.Type,
		Content:        p.Content,
		TTL:            p.TTL,
		Proxied:        p.Proxied,
		Priority:       p.Priority,
		Line:           p.Line,
	}
}

func (s *Server) handlePullDnsRecords(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProviderID       string         `json:"providerId"`
		Domain           string         `json:"domain"`
		ZoneID           string         `json:"zoneId"`
		DefaultGroupName string         `json:"defaultGroupName"`
		Policy           map[string]any `json:"policy"`
	}
	if err := decodeJSON(w, r, &body, 128*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	prov, ok := s.store.GetDnsProvider(strings.TrimSpace(body.ProviderID))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "未找到选中的 DNS 服务商"})
		return
	}
	domain := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(body.Domain), "."))
	defaultGroup := nonEmpty(body.DefaultGroupName, nonEmpty(domain, "默认分组"))

	domainPol, hasPol := s.store.GetDomainPullPolicy(prov.ID, domain)
	if !hasPol {
		domainPol = dns.CreateEmptyPullPolicy()
	}
	effectivePol := domainPol
	if body.Policy != nil {
		effectivePol = dns.SanitizeDnsPullPolicy(body.Policy, &domainPol)
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	secrets := s.store.GetDnsProviderSecrets(prov.ID)
	pulled, resolvedZone, err := dns.PullProviderDnsRecords(ctx, prov, secrets, domain, strings.TrimSpace(body.ZoneID))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}

	filtered := make([]store.ManagedDnsRecord, 0, len(pulled))
	for _, item := range pulled {
		if dns.RecordMatchesPolicy(item, effectivePol) {
			filtered = append(filtered, pulledToManaged(item))
		}
	}
	filteredOut := len(pulled) - len(filtered)
	polSummary := dns.SummarizePullPolicy(effectivePol)

	added, updated, removed, snapID, recErr := s.store.ReconcilePulledDomainRecords(
		prov.ID, prov.Name, domain, resolvedZone, defaultGroup, filtered, filteredOut, polSummary,
	)
	if recErr != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": recErr.Error()})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: "success",
		Action:   "DNS_RECORDS_PULLED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s / %s", prov.Name, domain),
		Details:  fmt.Sprintf("Pulled %d/%d live DNS records (added=%d, updated=%d, removed=%d, filteredOut=%d, policy=%s)", len(filtered), len(pulled), added, updated, removed, filteredOut, polSummary),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"total":            len(filtered),
		"rawTotal":         len(pulled),
		"filteredOutCount": filteredOut,
		"addedCount":       added,
		"updatedCount":     updated,
		"removedCount":     removed,
		"zoneId":           resolvedZone,
		"snapshotId":       snapID,
		"policySummary":    polSummary,
	})
}

func (s *Server) handlePullAllDnsRecords(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProviderID       string         `json:"providerId"`
		DefaultGroupName string         `json:"defaultGroupName"`
		Domains          []string       `json:"domains"`
		Policy           map[string]any `json:"policy"`
	}
	if err := decodeJSON(w, r, &body, 128*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	prov, ok := s.store.GetDnsProvider(strings.TrimSpace(body.ProviderID))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "未找到选中的 DNS 服务商"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 90*time.Second)
	defer cancel()

	secrets := s.store.GetDnsProviderSecrets(prov.ID)
	listed, _, err := dns.ListProviderDomains(ctx, prov, secrets, true)
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}

	reqSet := make(map[string]struct{}, len(body.Domains))
	for _, d := range body.Domains {
		c := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(d), "."))
		if c != "" {
			reqSet[c] = struct{}{}
		}
	}
	targets := make([]dns.ProviderDomainSummary, 0, len(listed))
	for _, d := range listed {
		if len(reqSet) > 0 {
			if _, ok := reqSet[strings.ToLower(d.Name)]; !ok {
				continue
			}
		}
		targets = append(targets, d)
	}

	type domSummary struct {
		Domain  string `json:"domain"`
		Count   int    `json:"count"`
		Added   int    `json:"added"`
		Updated int    `json:"updated"`
		Removed int    `json:"removed"`
	}
	type domErr struct {
		Domain string `json:"domain"`
		Error  string `json:"error"`
	}

	summaries := make([]domSummary, 0, len(targets))
	errs := make([]domErr, 0)
	totalRecords, totalFiltered, totalAdded, totalUpdated, totalRemoved := 0, 0, 0, 0, 0

	for _, dom := range targets {
		cleanDom := strings.ToLower(dom.Name)
		domPol, hasPol := s.store.GetDomainPullPolicy(prov.ID, cleanDom)
		if !hasPol {
			domPol = dns.CreateEmptyPullPolicy()
		}
		effPol := domPol
		if body.Policy != nil {
			effPol = dns.SanitizeDnsPullPolicy(body.Policy, &domPol)
		}

		pulled, resolvedZone, pullErr := dns.PullProviderDnsRecords(ctx, prov, secrets, cleanDom, dom.ID)
		if pullErr != nil {
			errs = append(errs, domErr{Domain: cleanDom, Error: pullErr.Error()})
			continue
		}

		filtered := make([]store.ManagedDnsRecord, 0, len(pulled))
		for _, item := range pulled {
			if dns.RecordMatchesPolicy(item, effPol) {
				filtered = append(filtered, pulledToManaged(item))
			}
		}
		domFilteredOut := len(pulled) - len(filtered)
		groupName := nonEmpty(body.DefaultGroupName, cleanDom)

		added, updated, removed, _, recErr := s.store.ReconcilePulledDomainRecords(
			prov.ID, prov.Name, cleanDom, resolvedZone, groupName, filtered, domFilteredOut, dns.SummarizePullPolicy(effPol),
		)
		if recErr != nil {
			errs = append(errs, domErr{Domain: cleanDom, Error: recErr.Error()})
			continue
		}

		totalRecords += len(filtered)
		totalFiltered += domFilteredOut
		totalAdded += added
		totalUpdated += updated
		totalRemoved += removed
		summaries = append(summaries, domSummary{
			Domain: cleanDom, Count: len(filtered), Added: added, Updated: updated, Removed: removed,
		})
	}

	sev := "success"
	if len(errs) > 0 {
		sev = "warning"
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: sev,
		Action:   "DNS_ALL_DOMAINS_PULLED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%d domains)", prov.Name, len(summaries)),
		Details:  fmt.Sprintf("Pulled %d records across %d domain(s) (added=%d, updated=%d, removed=%d, filteredOut=%d, errors=%d)", totalRecords, len(summaries), totalAdded, totalUpdated, totalRemoved, totalFiltered, len(errs)),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":                  true,
		"domainCount":         len(summaries),
		"skippedDomainsCount": 0,
		"totalRecords":        totalRecords,
		"filteredOutCount":    totalFiltered,
		"addedCount":          totalAdded,
		"updatedCount":        totalUpdated,
		"removedCount":        totalRemoved,
		"domains":             summaries,
		"errors":              errs,
	})
}

func (s *Server) handleCreateDnsRecord(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProviderID string `json:"providerId"`
		Domain     string `json:"domain"`
		ZoneID     string `json:"zoneId"`
		Name       string `json:"name"`
		Type       string `json:"type"`
		Content    string `json:"content"`
		TTL        int    `json:"ttl"`
		Proxied    bool   `json:"proxied"`
		Priority   *int   `json:"priority"`
		Line       string `json:"line"`
		GroupName  string `json:"groupName"`
		Notes      string `json:"notes"`
		SyncRemote *bool  `json:"syncRemote"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	prov, ok := s.store.GetDnsProvider(strings.TrimSpace(body.ProviderID))
	if !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请选择有效的 DNS 服务商"})
		return
	}
	val, vErr := dns.ValidateDnsRecordInput(body.Domain, nonEmpty(body.Name, "@"), nonEmpty(body.Type, "A"), body.Content, body.TTL, body.Priority)
	if vErr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": vErr.Error()})
		return
	}

	line := strings.TrimSpace(body.Line)
	if line == "" && prov.Type == "dnspod" {
		line = "默认"
	}
	groupName := nonEmpty(body.GroupName, "默认分组")
	notes := strings.TrimSpace(body.Notes)
	if len(notes) > 500 {
		notes = notes[:500]
	}
	syncRemote := body.SyncRemote == nil || *body.SyncRemote

	remoteID := ""
	zoneID := strings.TrimSpace(body.ZoneID)
	syncState := "local_only"
	remoteMsg := "已保存为本地记录"

	var proxPtr *bool
	if prov.Type == "cloudflare" {
		p := body.Proxied
		proxPtr = &p
	}

	if syncRemote {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		secrets := s.store.GetDnsProviderSecrets(prov.ID)
		res := dns.CreateProviderDnsRecord(ctx, prov, secrets, dns.RecordMutationInput{
			Domain:   val.Domain,
			ZoneID:   zoneID,
			Name:     val.Name,
			FQDN:     val.FQDN,
			Type:     val.Type,
			Content:  val.Content,
			TTL:      val.TTL,
			Proxied:  proxPtr,
			Priority: val.Priority,
			Line:     line,
		})
		cancel()
		if !res.OK {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": res.Message})
			return
		}
		remoteID = res.RemoteRecordID
		if res.ZoneID != "" {
			zoneID = res.ZoneID
		}
		if res.Synced {
			syncState = "synced"
		}
		remoteMsg = res.Message
	}

	lastSynced := ""
	if syncState == "synced" {
		lastSynced = time.Now().UTC().Format(time.RFC3339)
	}
	rec, err := s.store.CreateDnsRecord(store.ManagedDnsRecord{
		ProviderID:     prov.ID,
		Domain:         val.Domain,
		ZoneID:         zoneID,
		RemoteRecordID: remoteID,
		Name:           val.Name,
		FQDN:           val.FQDN,
		Type:           val.Type,
		Content:        val.Content,
		TTL:            val.TTL,
		Proxied:        proxPtr,
		Priority:       val.Priority,
		Line:           line,
		GroupName:      groupName,
		Notes:          notes,
		Source:         "manual",
		SyncState:      syncState,
		LastSyncedAt:   lastSynced,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: "info",
		Action:   "DNS_RECORD_CREATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", rec.FQDN, rec.Type),
		Details:  fmt.Sprintf("Value=%s, Group=%s, Sync=%s (%s)", rec.Content, rec.GroupName, syncState, remoteMsg),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"record": rec, "message": remoteMsg})
}

func (s *Server) handleUpdateDnsRecord(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	existing, ok := s.store.GetDnsRecord(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "DNS 记录不存在"})
		return
	}
	var body struct {
		ProviderID *string `json:"providerId"`
		Domain     *string `json:"domain"`
		Name       *string `json:"name"`
		Type       *string `json:"type"`
		Content    *string `json:"content"`
		TTL        *int    `json:"ttl"`
		Proxied    *bool   `json:"proxied"`
		Priority   *int    `json:"priority"`
		Line       *string `json:"line"`
		GroupName  *string `json:"groupName"`
		Notes      *string `json:"notes"`
		SyncRemote *bool   `json:"syncRemote"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}

	provID := existing.ProviderID
	if body.ProviderID != nil && strings.TrimSpace(*body.ProviderID) != "" {
		provID = strings.TrimSpace(*body.ProviderID)
	}
	prov, pOk := s.store.GetDnsProvider(provID)
	if !pOk {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "关联的 DNS 服务商不存在"})
		return
	}

	domIn := existing.Domain
	if body.Domain != nil {
		domIn = *body.Domain
	}
	nameIn := existing.Name
	if body.Name != nil {
		nameIn = *body.Name
	}
	typeIn := existing.Type
	if body.Type != nil {
		typeIn = *body.Type
	}
	contentIn := existing.Content
	if body.Content != nil {
		contentIn = *body.Content
	}
	ttlIn := existing.TTL
	if body.TTL != nil {
		ttlIn = *body.TTL
	}
	prioIn := existing.Priority
	if body.Priority != nil {
		prioIn = body.Priority
	}

	val, vErr := dns.ValidateDnsRecordInput(domIn, nameIn, typeIn, contentIn, ttlIn, prioIn)
	if vErr != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": vErr.Error()})
		return
	}

	nextProx := existing.Proxied
	if body.Proxied != nil {
		p := *body.Proxied
		nextProx = &p
	}
	nextLine := existing.Line
	if body.Line != nil {
		nextLine = strings.TrimSpace(*body.Line)
	}
	nextGroup := existing.GroupName
	if body.GroupName != nil {
		nextGroup = nonEmpty(*body.GroupName, "默认分组")
	}
	nextNotes := existing.Notes
	if body.Notes != nil {
		n := strings.TrimSpace(*body.Notes)
		if len(n) > 500 {
			n = n[:500]
		}
		nextNotes = n
	}
	syncRemote := body.SyncRemote == nil || *body.SyncRemote

	proxChanged := (nextProx == nil) != (existing.Proxied == nil) || (nextProx != nil && existing.Proxied != nil && *nextProx != *existing.Proxied)
	prioChanged := (val.Priority == nil) != (existing.Priority == nil) || (val.Priority != nil && existing.Priority != nil && *val.Priority != *existing.Priority)
	dnsFieldsChanged := val.Domain != existing.Domain || val.Name != existing.Name || val.Type != existing.Type ||
		val.Content != existing.Content || val.TTL != existing.TTL || proxChanged || prioChanged || nextLine != existing.Line

	remoteMsg := "已更新记录"
	nextRemoteID := existing.RemoteRecordID
	nextZoneID := existing.ZoneID
	nextSyncState := existing.SyncState
	nextLastSynced := existing.LastSyncedAt

	if syncRemote && dnsFieldsChanged {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		secrets := s.store.GetDnsProviderSecrets(prov.ID)
		res := dns.UpdateProviderDnsRecord(ctx, prov, secrets, existing, dns.RecordMutationInput{
			Domain:   val.Domain,
			ZoneID:   existing.ZoneID,
			Name:     val.Name,
			FQDN:     val.FQDN,
			Type:     val.Type,
			Content:  val.Content,
			TTL:      val.TTL,
			Proxied:  nextProx,
			Priority: val.Priority,
			Line:     nextLine,
		})
		cancel()
		if !res.OK {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": res.Message})
			return
		}
		if res.RemoteRecordID != "" {
			nextRemoteID = res.RemoteRecordID
		}
		if res.ZoneID != "" {
			nextZoneID = res.ZoneID
		}
		if res.Synced {
			nextSyncState = "synced"
			nextLastSynced = time.Now().UTC().Format(time.RFC3339)
		} else {
			nextSyncState = "local_only"
		}
		remoteMsg = res.Message
	}

	updated, err := s.store.UpdateDnsRecord(id, func(rec *store.ManagedDnsRecord) error {
		rec.ProviderID = prov.ID
		rec.Domain = val.Domain
		rec.Name = val.Name
		rec.FQDN = val.FQDN
		rec.Type = val.Type
		rec.Content = val.Content
		rec.TTL = val.TTL
		if prov.Type == "cloudflare" {
			p := nextProx != nil && *nextProx
			rec.Proxied = &p
		} else {
			rec.Proxied = nil
		}
		rec.Priority = val.Priority
		rec.Line = nextLine
		rec.GroupName = nextGroup
		rec.Notes = nextNotes
		rec.RemoteRecordID = nextRemoteID
		rec.ZoneID = nextZoneID
		rec.SyncState = nextSyncState
		rec.LastSyncedAt = nextLastSynced
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: "info",
		Action:   "DNS_RECORD_UPDATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", updated.FQDN, updated.Type),
		Details:  fmt.Sprintf("Value=%s, Group=%s (%s)", updated.Content, updated.GroupName, remoteMsg),
	})
	writeJSON(w, http.StatusOK, map[string]any{"record": updated, "message": remoteMsg})
}

func (s *Server) handlePushDnsRecord(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	rec, ok := s.store.GetDnsRecord(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "DNS 记录不存在"})
		return
	}
	prov, pOk := s.store.GetDnsProvider(rec.ProviderID)
	if !pOk {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "关联的 DNS 服务商不存在"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	secrets := s.store.GetDnsProviderSecrets(prov.ID)
	res := dns.UpdateProviderDnsRecord(ctx, prov, secrets, rec, dns.RecordMutationInput{
		Domain:   rec.Domain,
		ZoneID:   rec.ZoneID,
		Name:     rec.Name,
		FQDN:     rec.FQDN,
		Type:     rec.Type,
		Content:  rec.Content,
		TTL:      rec.TTL,
		Proxied:  rec.Proxied,
		Priority: rec.Priority,
		Line:     rec.Line,
	})
	now := time.Now().UTC().Format(time.RFC3339)
	if !res.OK {
		updated, _ := s.store.UpdateDnsRecord(id, func(x *store.ManagedDnsRecord) error {
			x.SyncState = "error"
			return nil
		})
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": res.Message, "record": updated})
		return
	}

	updated, _ := s.store.UpdateDnsRecord(id, func(x *store.ManagedDnsRecord) error {
		if res.RemoteRecordID != "" {
			x.RemoteRecordID = res.RemoteRecordID
		}
		if res.ZoneID != "" {
			x.ZoneID = res.ZoneID
		}
		if res.Synced {
			x.SyncState = "synced"
			x.LastSyncedAt = now
		} else {
			x.SyncState = "local_only"
		}
		return nil
	})

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: "success",
		Action:   "DNS_RECORD_PUSHED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", updated.FQDN, updated.Type),
		Details:  fmt.Sprintf("Pushed single record to %s: %s", prov.Name, res.Message),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "record": updated, "message": res.Message})
}

func (s *Server) handleBatchGroupDnsRecords(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs       []string `json:"ids"`
		GroupName string   `json:"groupName"`
	}
	if err := decodeJSON(w, r, &body, 128*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if len(body.IDs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请先选择至少一条 DNS 记录"})
		return
	}
	groupName := nonEmpty(body.GroupName, "默认分组")
	count, err := s.store.BatchGroupDnsRecords(body.IDs, groupName)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: "info",
		Action:   "DNS_RECORDS_BATCH_GROUP",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   groupName,
		Details:  fmt.Sprintf("Moved %d DNS record(s) to group %q", count, groupName),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "updatedCount": count, "groupName": groupName})
}

func (s *Server) handleDeleteDnsRecord(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	rec, ok := s.store.GetDnsRecord(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "DNS 记录不存在"})
		return
	}
	var body struct {
		DeleteRemote *bool `json:"deleteRemote"`
	}
	_ = decodeJSON(w, r, &body, 32*1024)
	deleteRemote := r.URL.Query().Get("deleteRemote") != "false" && (body.DeleteRemote == nil || *body.DeleteRemote)
	remoteMsg := "已删除本地记录"

	if deleteRemote {
		if prov, pOk := s.store.GetDnsProvider(rec.ProviderID); pOk {
			ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
			secrets := s.store.GetDnsProviderSecrets(prov.ID)
			res := dns.DeleteProviderDnsRecord(ctx, prov, secrets, rec)
			cancel()
			if !res.OK {
				writeJSON(w, http.StatusBadGateway, map[string]any{"error": res.Message})
				return
			}
			remoteMsg = res.Message
		}
	}

	_, _, err := s.store.DeleteDnsRecord(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "dns",
		Severity: "warning",
		Action:   "DNS_RECORD_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", rec.FQDN, rec.Type),
		Details:  fmt.Sprintf("Deleted record %s (%s)", rec.Content, remoteMsg),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": remoteMsg})
}

// ============================================================================
// Managed IPs Handlers
// ============================================================================

func (s *Server) handleListManagedIPs(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.ListManagedIPs())
}

func (s *Server) handleCreateManagedIP(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Address           string   `json:"address"`
		Label             string   `json:"label"`
		HostID            string   `json:"hostId"`
		Provider          string   `json:"provider"`
		Region            string   `json:"region"`
		LinkedDnsRuleIDs  []string `json:"linkedDnsRuleIds"`
		Status            string   `json:"status"`
		Notes             string   `json:"notes"`
		ApplyToHostAndDns *bool    `json:"applyToHostAndDns"`
		SyncDnsNow        bool     `json:"syncDnsNow"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	rawAddr := strings.TrimSpace(body.Address)
	ip := net.ParseIP(rawAddr)
	if ip == nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Valid IPv4 or IPv6 address is required"})
		return
	}
	isV4 := ip.To4() != nil
	version := "ipv6"
	verLabel := "IPv6"
	if isV4 {
		version = "ipv4"
		verLabel = "IPv4"
	}

	var hostID, hostName, provider, region string
	if body.HostID != "" {
		if h, ok := s.store.GetCloudHost(strings.TrimSpace(body.HostID)); ok {
			hostID = h.ID
			hostName = h.Name
			provider = h.Provider
			region = h.Region
		}
	}
	if provider == "" {
		provider = strings.TrimSpace(body.Provider)
	}
	if region == "" {
		region = strings.TrimSpace(body.Region)
	}
	status := "active"
	if body.Status == "standby" {
		status = "standby"
	}
	label := strings.TrimSpace(body.Label)
	if label == "" {
		label = nonEmpty(hostName, "Node") + " " + verLabel
	}
	apply := body.ApplyToHostAndDns == nil || *body.ApplyToHostAndDns

	rec, err := s.store.AddManagedIP(store.ManagedIPRecord{
		Address:          rawAddr,
		Version:          version,
		Label:            label,
		HostID:           hostID,
		HostName:         hostName,
		Provider:         provider,
		Region:           region,
		LinkedDnsRuleIDs: body.LinkedDnsRuleIDs,
		Status:           status,
		Notes:            strings.TrimSpace(body.Notes),
	}, apply)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	if body.SyncDnsNow && len(rec.LinkedDnsRuleIDs) > 0 {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		for _, rid := range rec.LinkedDnsRuleIDs {
			dns.ExecuteDnsSyncRule(ctx, s.store, rid, actorFromRequest(r), clientIP(r))
		}
		cancel()
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "ip",
		Severity: "info",
		Action:   "IP_ADDED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   rec.Address,
		Details:  fmt.Sprintf("Added %s (%s) -> host=%s, dnsRules=%d", strings.ToUpper(rec.Version), rec.Label, nonEmpty(rec.HostName, "none"), len(rec.LinkedDnsRuleIDs)),
	})
	writeJSON(w, http.StatusCreated, rec)
}

func (s *Server) handleReplaceManagedIP(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	existing, ok := s.store.GetManagedIP(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "IP record not found"})
		return
	}
	var body struct {
		NewAddress string `json:"newAddress"`
		SyncDnsNow *bool  `json:"syncDnsNow"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	newAddr := strings.TrimSpace(body.NewAddress)
	parsed := net.ParseIP(newAddr)
	valid := parsed != nil && ((existing.Version == "ipv4" && parsed.To4() != nil) || (existing.Version == "ipv6" && parsed.To4() == nil))
	if !valid {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("Valid %s address is required", strings.ToUpper(existing.Version))})
		return
	}

	rec, oldAddr, hostsUpdated, dnsRulesUpdated, touchedRuleIDs, err := s.store.ReplaceManagedIP(id, newAddr)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	syncReports := make([]dns.RuleSyncReport, 0)
	if body.SyncDnsNow == nil || *body.SyncDnsNow {
		ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
		for _, rid := range touchedRuleIDs {
			if rep := dns.ExecuteDnsSyncRule(ctx, s.store, rid, actorFromRequest(r), clientIP(r)); rep != nil {
				syncReports = append(syncReports, *rep)
			}
		}
		cancel()
	}

	summary := fmt.Sprintf("Swapped %s -> %s (hosts:%d, dnsRules:%d, monitors:0, synced:%d)", oldAddr, newAddr, hostsUpdated, dnsRulesUpdated, len(syncReports))
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "ip",
		Severity: "warning",
		Action:   "IP_REPLACED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   rec.Label,
		Details:  summary,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"record":          rec,
		"hostsUpdated":    hostsUpdated,
		"dnsRulesUpdated": dnsRulesUpdated,
		"monitorsUpdated": 0,
		"syncReports":     syncReports,
	})
}

func (s *Server) handleDeleteManagedIP(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	prune := r.URL.Query().Get("pruneRefs") == "true"
	removed, ok, err := s.store.DeleteManagedIP(id, prune)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "IP record not found"})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "ip",
		Severity: "warning",
		Action:   "IP_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   removed.Address,
		Details:  fmt.Sprintf("Deleted %s (%s), pruneRefs=%t", strings.ToUpper(removed.Version), removed.Label, prune),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ============================================================================
// OCI Domain VNIC Binding & Real IP Lifecycle (/api/oci/domains/{ruleId}/*)
// ============================================================================

func (s *Server) resolveOciRuleContext(ruleID string) (store.DnsSyncRule, store.StoredOciProfile, string, int, string) {
	rule, ok := s.store.GetDnsRule(ruleID)
	if !ok {
		return store.DnsSyncRule{}, store.StoredOciProfile{}, "", http.StatusNotFound, "Domain DNS rule not found"
	}
	if rule.OciProfileID == "" || rule.OciVnicID == "" {
		return rule, store.StoredOciProfile{}, "", http.StatusBadRequest, "Domain must be bound to an OCI VNIC"
	}
	prof, pOk := s.store.GetOciProfile(rule.OciProfileID)
	if !pOk {
		return rule, store.StoredOciProfile{}, "", http.StatusNotFound, "Bound OCI profile not found"
	}
	pem := s.store.GetOciPrivateKey(prof.ID)
	if pem == "" {
		return rule, prof, "", http.StatusPreconditionFailed, "Bound OCI profile has no PEM private key configured"
	}
	return rule, prof, pem, 0, ""
}

func (s *Server) handleOciDomainBindVnic(w http.ResponseWriter, r *http.Request) {
	ruleID := chi.URLParam(r, "ruleId")
	rule, ok := s.store.GetDnsRule(ruleID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Domain DNS rule not found"})
		return
	}
	var body struct {
		ProfileID    string `json:"profileId"`
		InstanceID   string `json:"instanceId"`
		InstanceName string `json:"instanceName"`
		VnicID       string `json:"vnicId"`
		SyncFromOci  *bool  `json:"syncFromOci"`
		SyncDnsNow   bool   `json:"syncDnsNow"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	prof, pOk := s.store.GetOciProfile(strings.TrimSpace(body.ProfileID))
	if !pOk {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "OCI profile not found"})
		return
	}
	pem := s.store.GetOciPrivateKey(prof.ID)
	if pem == "" {
		writeJSON(w, http.StatusPreconditionFailed, map[string]any{"error": "Selected OCI profile does not have a PEM private key configured"})
		return
	}
	cleanVnic := strings.TrimSpace(body.VnicID)
	if !cloud.IsValidOCID(cleanVnic) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Valid OCI VNIC OCID is required"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	vnic, err := cloud.InspectOciVnicIPs(ctx, prof, pem, cleanVnic)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	syncFromOci := body.SyncFromOci == nil || *body.SyncFromOci
	updated, err := s.store.UpdateDnsRule(rule.ID, func(x *store.DnsSyncRule) error {
		x.OciProfileID = prof.ID
		if strings.TrimSpace(body.InstanceID) != "" {
			x.OciInstanceID = strings.TrimSpace(body.InstanceID)
		}
		x.OciInstanceName = nonEmpty(body.InstanceName, vnic.VnicName)
		x.OciVnicID = vnic.VnicID
		x.OciPrimaryPrivateIPID = vnic.PrimaryPrivateIPID
		x.OciPublicIPID = vnic.PublicIPID
		x.OciPublicIPLifetime = vnic.PublicIPLifetime
		if syncFromOci {
			if vnic.PublicIP != "" {
				x.IPv4Address = vnic.PublicIP
				x.IPv4Source = "cloud_host"
			}
			targets := make([]store.DnsIPv6Target, 0, len(vnic.IPv6s))
			for idx, v := range vnic.IPv6s {
				recName := x.RecordName
				if x.IPv6Mode != "round_robin" {
					recName = fmt.Sprintf("v6-%d.%s", idx+1, x.RecordName)
				}
				prox := x.Proxied
				targets = append(targets, store.DnsIPv6Target{
					ID:         "v6-" + crypto.RandomHex(4),
					RecordName: recName,
					Address:    v.IPAddress,
					OciIPv6ID:  v.ID,
					Proxied:    &prox,
					Enabled:    true,
					LastStatus: "pending",
				})
			}
			x.IPv6Targets = targets
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	_ = s.store.ReconcileDomainManagedIPs(updated)

	var dnsReport *dns.RuleSyncReport
	if body.SyncDnsNow {
		dnsReport = dns.ExecuteDnsSyncRule(ctx, s.store, updated.ID, actorFromRequest(r), clientIP(r))
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "ip",
		Severity: "success",
		Action:   "DOMAIN_OCI_VNIC_BOUND",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s.%s", updated.RecordName, updated.Domain),
		Details:  fmt.Sprintf("Bound to OCI %s / %s (%s); IPv4=%s, IPv6=%d", prof.Region, updated.OciInstanceName, updated.OciVnicID, nonEmpty(updated.IPv4Address, "none"), len(updated.IPv6Targets)),
	})
	writeJSON(w, http.StatusOK, map[string]any{"rule": updated, "vnic": vnic, "dnsReport": dnsReport})
}

func (s *Server) handleOciDomainSyncIPs(w http.ResponseWriter, r *http.Request) {
	rule, prof, pem, errCode, errMsg := s.resolveOciRuleContext(chi.URLParam(r, "ruleId"))
	if errCode != 0 {
		writeJSON(w, errCode, map[string]any{"error": errMsg})
		return
	}
	var body struct {
		SyncDnsNow bool `json:"syncDnsNow"`
	}
	_ = decodeJSON(w, r, &body, 32*1024)

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()

	vnic, err := cloud.InspectOciVnicIPs(ctx, prof, pem, rule.OciVnicID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	updated, err := s.store.UpdateDnsRule(rule.ID, func(x *store.DnsSyncRule) error {
		if vnic.PrimaryPrivateIPID != "" {
			x.OciPrimaryPrivateIPID = vnic.PrimaryPrivateIPID
		}
		x.OciPublicIPID = vnic.PublicIPID
		x.OciPublicIPLifetime = vnic.PublicIPLifetime
		x.IPv4Address = vnic.PublicIP

		prevByAddr := make(map[string]store.DnsIPv6Target, len(x.IPv6Targets))
		for _, t := range x.IPv6Targets {
			prevByAddr[t.Address] = t
		}
		targets := make([]store.DnsIPv6Target, 0, len(vnic.IPv6s))
		for idx, v := range vnic.IPv6s {
			prev, hasPrev := prevByAddr[v.IPAddress]
			id := "v6-" + crypto.RandomHex(4)
			recName := x.RecordName
			if x.IPv6Mode != "round_robin" {
				recName = fmt.Sprintf("v6-%d.%s", idx+1, x.RecordName)
			}
			prox := x.Proxied
			enabled := true
			status := "pending"
			if hasPrev {
				id = prev.ID
				if prev.RecordName != "" {
					recName = prev.RecordName
				}
				if prev.Proxied != nil {
					prox = *prev.Proxied
				}
				enabled = prev.Enabled
				status = nonEmpty(prev.LastStatus, "pending")
			}
			targets = append(targets, store.DnsIPv6Target{
				ID:         id,
				RecordName: recName,
				Address:    v.IPAddress,
				OciIPv6ID:  v.ID,
				Proxied:    &prox,
				Enabled:    enabled,
				LastStatus: status,
			})
		}
		x.IPv6Targets = targets
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	_ = s.store.ReconcileDomainManagedIPs(updated)

	var dnsReport *dns.RuleSyncReport
	if body.SyncDnsNow {
		dnsReport = dns.ExecuteDnsSyncRule(ctx, s.store, updated.ID, actorFromRequest(r), clientIP(r))
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "ip",
		Severity: "info",
		Action:   "DOMAIN_OCI_IPS_SYNCED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s.%s", updated.RecordName, updated.Domain),
		Details:  fmt.Sprintf("Pulled live OCI VNIC IPs: IPv4=%s, IPv6=%d", nonEmpty(updated.IPv4Address, "none"), len(updated.IPv6Targets)),
	})
	writeJSON(w, http.StatusOK, map[string]any{"rule": updated, "vnic": vnic, "dnsReport": dnsReport})
}

func (s *Server) handleOciDomainSwapIPv4(w http.ResponseWriter, r *http.Request) {
	rule, prof, pem, errCode, errMsg := s.resolveOciRuleContext(chi.URLParam(r, "ruleId"))
	if errCode != 0 {
		writeJSON(w, errCode, map[string]any{"error": errMsg})
		return
	}
	var body struct {
		SyncDnsNow *bool `json:"syncDnsNow"`
	}
	_ = decodeJSON(w, r, &body, 32*1024)

	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()

	privateIPID := rule.OciPrimaryPrivateIPID
	if privateIPID == "" {
		vnic, err := cloud.InspectOciVnicIPs(ctx, prof, pem, rule.OciVnicID)
		if err != nil || vnic.PrimaryPrivateIPID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Could not resolve OCI Primary Private IP OCID"})
			return
		}
		privateIPID = vnic.PrimaryPrivateIPID
	}

	oldAddr, newAddr, pubIPID, lifetime, err := cloud.OciSwapPublicIPv4(ctx, prof, pem, privateIPID)
	if err != nil || newAddr == "" {
		msg := "OCI Public IPv4 swap failed"
		if err != nil {
			msg = err.Error()
		}
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": msg})
		return
	}
	oldIP := nonEmpty(oldAddr, rule.IPv4Address)

	updated, _ := s.store.UpdateDnsRule(rule.ID, func(x *store.DnsSyncRule) error {
		x.OciPrimaryPrivateIPID = privateIPID
		x.IPv4Address = newAddr
		x.OciPublicIPID = pubIPID
		x.OciPublicIPLifetime = lifetime
		return nil
	})
	if oldIP != "" {
		for _, h := range s.store.ListCloudHosts() {
			if h.IPv4 == oldIP {
				_, _ = s.store.UpdateCloudHost(h.ID, func(ch *store.StoredCloudHost) error {
					ch.IPv4 = newAddr
					return nil
				})
			}
		}
	}
	_ = s.store.ReconcileDomainManagedIPs(updated)

	var dnsReport *dns.RuleSyncReport
	if body.SyncDnsNow == nil || *body.SyncDnsNow {
		dnsReport = dns.ExecuteDnsSyncRule(ctx, s.store, updated.ID, actorFromRequest(r), clientIP(r))
	}

	summary := fmt.Sprintf("OCI Public IPv4 swapped for %s.%s: %s -> %s", updated.RecordName, updated.Domain, nonEmpty(oldIP, "none"), newAddr)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "ip",
		Severity: "success",
		Action:   "OCI_IPV4_SWAPPED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s.%s", updated.RecordName, updated.Domain),
		Details:  summary,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"rule":       updated,
		"oldAddress": oldIP,
		"newAddress": newAddr,
		"dnsReport":  dnsReport,
	})
}

func (s *Server) handleOciDomainAddIPv6(w http.ResponseWriter, r *http.Request) {
	rule, prof, pem, errCode, errMsg := s.resolveOciRuleContext(chi.URLParam(r, "ruleId"))
	if errCode != 0 {
		writeJSON(w, errCode, map[string]any{"error": errMsg})
		return
	}
	var body struct {
		IPAddress  string `json:"ipAddress"`
		RecordName string `json:"recordName"`
		SyncDnsNow *bool  `json:"syncDnsNow"`
	}
	_ = decodeJSON(w, r, &body, 32*1024)

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	ipv6ID, ipAddr, err := cloud.OciAddIPv6ToVnic(ctx, prof, pem, rule.OciVnicID, strings.TrimSpace(body.IPAddress))
	if err != nil || ipAddr == "" {
		msg := "OCI IPv6 allocation failed"
		if err != nil {
			msg = err.Error()
		}
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": msg})
		return
	}

	updated, _ := s.store.UpdateDnsRule(rule.ID, func(x *store.DnsSyncRule) error {
		recName := strings.TrimSpace(body.RecordName)
		if recName == "" {
			if x.IPv6Mode == "round_robin" {
				recName = x.RecordName
			} else {
				recName = fmt.Sprintf("v6-%d.%s", len(x.IPv6Targets)+1, x.RecordName)
			}
		}
		prox := x.Proxied
		x.SyncIPv6 = true
		x.IPv6Targets = append(x.IPv6Targets, store.DnsIPv6Target{
			ID:         "v6-" + crypto.RandomHex(4),
			RecordName: recName,
			Address:    ipAddr,
			OciIPv6ID:  ipv6ID,
			Proxied:    &prox,
			Enabled:    true,
			LastStatus: "pending",
		})
		return nil
	})
	_ = s.store.ReconcileDomainManagedIPs(updated)

	var dnsReport *dns.RuleSyncReport
	if body.SyncDnsNow == nil || *body.SyncDnsNow {
		dnsReport = dns.ExecuteDnsSyncRule(ctx, s.store, updated.ID, actorFromRequest(r), clientIP(r))
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "ip",
		Severity: "success",
		Action:   "OCI_IPV6_ADDED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s.%s", updated.RecordName, updated.Domain),
		Details:  fmt.Sprintf("Allocated real OCI IPv6 %s (%s) on VNIC %s", ipAddr, ipv6ID, updated.OciVnicID),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"rule":      updated,
		"ipAddress": ipAddr,
		"ipv6Id":    ipv6ID,
		"dnsReport": dnsReport,
	})
}

func (s *Server) handleOciDomainSwapIPv6(w http.ResponseWriter, r *http.Request) {
	rule, prof, pem, errCode, errMsg := s.resolveOciRuleContext(chi.URLParam(r, "ruleId"))
	if errCode != 0 {
		writeJSON(w, errCode, map[string]any{"error": errMsg})
		return
	}
	var body struct {
		TargetID     string `json:"targetId"`
		NewIPAddress string `json:"newIpAddress"`
		SyncDnsNow   *bool  `json:"syncDnsNow"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	targetID := strings.TrimSpace(body.TargetID)
	targetIdx := -1
	for i, t := range rule.IPv6Targets {
		if t.ID == targetID || t.OciIPv6ID == targetID {
			targetIdx = i
			break
		}
	}
	if targetIdx == -1 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "IPv6 target not found on this domain"})
		return
	}
	target := rule.IPv6Targets[targetIdx]

	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()

	ociIPv6ID := target.OciIPv6ID
	if ociIPv6ID == "" {
		found := cloud.OciFindIPv6ResourceID(ctx, prof, pem, rule.OciVnicID, target.Address)
		if found.Error == "" && found.IPv6ID != "" {
			ociIPv6ID = found.IPv6ID
		} else if vnic, vErr := cloud.InspectOciVnicIPs(ctx, prof, pem, rule.OciVnicID); vErr == nil {
			for _, v := range vnic.IPv6s {
				if cloud.SameIPv6(v.IPAddress, target.Address) {
					ociIPv6ID = v.ID
					break
				}
			}
		}
	}
	if ociIPv6ID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Could not locate matching OCI IPv6 resource ID on VNIC. Sync live OCI IPs first."})
		return
	}

	if err := cloud.OciDeleteIPv6(ctx, prof, pem, ociIPv6ID); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "Failed to release old OCI IPv6: " + err.Error()})
		return
	}
	newIPv6ID, newAddr, err := cloud.OciAddIPv6ToVnic(ctx, prof, pem, rule.OciVnicID, strings.TrimSpace(body.NewIPAddress))
	if err != nil || newAddr == "" {
		msg := "unknown error"
		if err != nil {
			msg = err.Error()
		}
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "Released old IPv6, but failed to allocate new OCI IPv6: " + msg})
		return
	}

	oldAddr := target.Address
	updated, _ := s.store.UpdateDnsRule(rule.ID, func(x *store.DnsSyncRule) error {
		for i := range x.IPv6Targets {
			if x.IPv6Targets[i].ID == target.ID {
				x.IPv6Targets[i].Address = newAddr
				x.IPv6Targets[i].OciIPv6ID = newIPv6ID
				x.IPv6Targets[i].LastStatus = "pending"
				break
			}
		}
		return nil
	})
	_ = s.store.ReconcileDomainManagedIPs(updated)

	var dnsReport *dns.RuleSyncReport
	if body.SyncDnsNow == nil || *body.SyncDnsNow {
		dnsReport = dns.ExecuteDnsSyncRule(ctx, s.store, updated.ID, actorFromRequest(r), clientIP(r))
	}

	summary := fmt.Sprintf("OCI IPv6 swapped for %s.%s: %s -> %s", updated.RecordName, updated.Domain, oldAddr, newAddr)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "ip",
		Severity: "success",
		Action:   "OCI_IPV6_SWAPPED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s.%s", updated.RecordName, updated.Domain),
		Details:  summary,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"rule":       updated,
		"oldAddress": oldAddr,
		"newAddress": newAddr,
		"ipv6Id":     newIPv6ID,
		"dnsReport":  dnsReport,
	})
}

func (s *Server) handleOciDomainDeleteIP(w http.ResponseWriter, r *http.Request) {
	rule, prof, pem, errCode, errMsg := s.resolveOciRuleContext(chi.URLParam(r, "ruleId"))
	if errCode != 0 {
		writeJSON(w, errCode, map[string]any{"error": errMsg})
		return
	}
	var body struct {
		Version    string `json:"version"`
		TargetID   string `json:"targetId"`
		SyncDnsNow bool   `json:"syncDnsNow"`
	}
	_ = decodeJSON(w, r, &body, 32*1024)

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	if body.Version == "ipv4" {
		pubIPID := rule.OciPublicIPID
		lifetime := rule.OciPublicIPLifetime
		if pubIPID == "" {
			if vnic, vErr := cloud.InspectOciVnicIPs(ctx, prof, pem, rule.OciVnicID); vErr == nil {
				pubIPID = vnic.PublicIPID
				lifetime = vnic.PublicIPLifetime
			}
		}
		if pubIPID == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "No active OCI Public IPv4 found on bound VNIC"})
			return
		}
		if err := cloud.OciDeletePublicIPv4(ctx, prof, pem, pubIPID, lifetime); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": "Failed to release OCI Public IPv4: " + err.Error()})
			return
		}
		removedIP := rule.IPv4Address
		updated, _ := s.store.UpdateDnsRule(rule.ID, func(x *store.DnsSyncRule) error {
			x.IPv4Address = ""
			x.OciPublicIPID = ""
			return nil
		})
		_ = s.store.ReconcileDomainManagedIPs(updated)
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "ip",
			Severity: "warning",
			Action:   "OCI_IPV4_RELEASED",
			Actor:    actorFromRequest(r),
			IP:       clientIP(r),
			Target:   fmt.Sprintf("%s.%s", updated.RecordName, updated.Domain),
			Details:  fmt.Sprintf("Released OCI Public IPv4 %s (%s)", removedIP, pubIPID),
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": updated})
		return
	}

	targetID := strings.TrimSpace(body.TargetID)
	targetIdx := -1
	for i, t := range rule.IPv6Targets {
		if t.ID == targetID || t.OciIPv6ID == targetID {
			targetIdx = i
			break
		}
	}
	if targetIdx == -1 {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "IPv6 target not found on this domain"})
		return
	}
	target := rule.IPv6Targets[targetIdx]
	ociIPv6ID := target.OciIPv6ID
	if ociIPv6ID == "" {
		if vnic, vErr := cloud.InspectOciVnicIPs(ctx, prof, pem, rule.OciVnicID); vErr == nil {
			for _, v := range vnic.IPv6s {
				if cloud.SameIPv6(v.IPAddress, target.Address) {
					ociIPv6ID = v.ID
					break
				}
			}
		}
	}
	if ociIPv6ID == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Could not locate OCI IPv6 OCID on bound VNIC"})
		return
	}
	if err := cloud.OciDeleteIPv6(ctx, prof, pem, ociIPv6ID); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": "Failed to delete OCI IPv6: " + err.Error()})
		return
	}

	updated, _ := s.store.UpdateDnsRule(rule.ID, func(x *store.DnsSyncRule) error {
		kept := make([]store.DnsIPv6Target, 0, len(x.IPv6Targets))
		for _, t := range x.IPv6Targets {
			if t.ID != target.ID {
				kept = append(kept, t)
			}
		}
		x.IPv6Targets = kept
		return nil
	})
	_ = s.store.ReconcileDomainManagedIPs(updated)

	var dnsReport *dns.RuleSyncReport
	if body.SyncDnsNow {
		dnsReport = dns.ExecuteDnsSyncRule(ctx, s.store, updated.ID, actorFromRequest(r), clientIP(r))
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "ip",
		Severity: "warning",
		Action:   "OCI_IPV6_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s.%s", updated.RecordName, updated.Domain),
		Details:  fmt.Sprintf("Deleted OCI IPv6 %s (%s)", target.Address, ociIPv6ID),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "rule": updated, "dnsReport": dnsReport})
}

// ============================================================================
// Cloud Host <-> DNS Binding, Cascade & Push (/api/clouds/hosts/{id}/bind-domain & push-dns)
// ============================================================================

func (s *Server) cascadeHostIPsToDomain(ctx context.Context, host store.StoredCloudHost, actor, ip string, triggerDnsSync bool, onlyRuleID string) *dns.RuleSyncReport {
	boundIDs := store.GetHostLinkedRuleIDs(host)
	var targetIDs []string
	if onlyRuleID != "" {
		for _, id := range boundIDs {
			if id == onlyRuleID {
				targetIDs = append(targetIDs, id)
			}
		}
	} else {
		targetIDs = boundIDs
	}

	for _, ruleID := range targetIDs {
		_, _ = s.store.UpdateDnsRule(ruleID, func(rule *store.DnsSyncRule) error {
			rule.IPv4Address = host.IPv4
			rule.LinkedHostID = host.ID
			targets := make([]store.DnsIPv6Target, 0, len(host.IPv6List))
			for idx, addr := range host.IPv6List {
				ociID := ""
				for _, e := range host.OciIPv6Entries {
					if strings.EqualFold(e.IPAddress, addr) {
						ociID = e.ID
						break
					}
				}
				recName := rule.RecordName
				if rule.IPv6Mode != "round_robin" {
					recName = fmt.Sprintf("v6-%d.%s", idx+1, rule.RecordName)
				}
				prox := rule.Proxied
				targets = append(targets, store.DnsIPv6Target{
					ID:         fmt.Sprintf("v6-%s-%d", host.ID, idx+1),
					RecordName: recName,
					Address:    addr,
					Proxied:    &prox,
					Enabled:    true,
					OciIPv6ID:  ociID,
					LastStatus: "pending",
				})
			}
			rule.IPv6Targets = targets
			if host.Provider == "oracle" && host.OciProfileID != "" {
				rule.OciProfileID = host.OciProfileID
				rule.OciInstanceID = host.InstanceID
				rule.OciInstanceName = host.Name
				rule.OciVnicID = host.OciVnicID
				rule.OciPrimaryPrivateIPID = host.OciPrimaryPrivateIPID
				rule.OciPublicIPID = host.OciPublicIPID
				rule.OciPublicIPLifetime = host.OciPublicIPLifetime
			}
			return nil
		})
	}

	var firstReport *dns.RuleSyncReport
	if triggerDnsSync {
		for _, ruleID := range targetIDs {
			if rep := dns.ExecuteDnsSyncRule(ctx, s.store, ruleID, actor, ip); rep != nil && firstReport == nil {
				firstReport = rep
			}
		}
	}
	return firstReport
}

func (s *Server) findHostOwningFQDN(excludeHostID, targetFQDN string) (store.StoredCloudHost, bool) {
	norm := strings.ToLower(strings.TrimSuffix(strings.TrimSpace(targetFQDN), "."))
	rules := s.store.ListDnsRules()
	byID := make(map[string]store.DnsSyncRule, len(rules))
	for _, r := range rules {
		byID[r.ID] = r
	}
	for _, other := range s.store.ListCloudHosts() {
		if other.ID == excludeHostID {
			continue
		}
		for _, rid := range store.GetHostLinkedRuleIDs(other) {
			if r, ok := byID[rid]; ok {
				_, _, fqdn := dns.NormalizeRecordNameAndFQDN(r.Domain, r.RecordName)
				if fqdn == norm {
					return other, true
				}
			}
		}
	}
	return store.StoredCloudHost{}, false
}

func buildHostIPv6Targets(host store.StoredCloudHost, recordName, ipv6Mode string, proxied bool) []store.DnsIPv6Target {
	targets := make([]store.DnsIPv6Target, 0, len(host.IPv6List))
	for idx, addr := range host.IPv6List {
		ociID := ""
		for _, e := range host.OciIPv6Entries {
			if strings.EqualFold(e.IPAddress, addr) {
				ociID = e.ID
				break
			}
		}
		sub := recordName
		if ipv6Mode != "round_robin" {
			sub = fmt.Sprintf("v6-%d.%s", idx+1, recordName)
		}
		prox := proxied
		targets = append(targets, store.DnsIPv6Target{
			ID:         fmt.Sprintf("v6-%s-%d", host.ID, idx+1),
			RecordName: sub,
			Address:    addr,
			Proxied:    &prox,
			Enabled:    true,
			OciIPv6ID:  ociID,
			LastStatus: "pending",
		})
	}
	return targets
}

func (s *Server) handleCloudHostBindDomain(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "id")
	host, ok := s.store.GetCloudHost(hostID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cloud host not found"})
		return
	}

	var body struct {
		Unbind     bool    `json:"unbind"`
		RuleID     *string `json:"ruleId"`
		RecordID   string  `json:"recordId"`
		SyncNow    bool    `json:"syncNow"`
		CreateRule *struct {
			ProviderID string `json:"providerId"`
			Domain     string `json:"domain"`
			RecordName string `json:"recordName"`
			Name       string `json:"name"`
			TTL        int    `json:"ttl"`
			Proxied    bool   `json:"proxied"`
			IPv6Mode   string `json:"ipv6Mode"`
		} `json:"createRule"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}

	currentRuleIDs := store.GetHostLinkedRuleIDs(host)

	// Unbind path
	if body.Unbind || (body.RuleID != nil && *body.RuleID == "" && body.CreateRule == nil && strings.TrimSpace(body.RecordID) == "") {
		targetUnbind := ""
		if body.RuleID != nil {
			targetUnbind = strings.TrimSpace(*body.RuleID)
		}
		if targetUnbind != "" {
			_, _ = s.store.UpdateDnsRule(targetUnbind, func(x *store.DnsSyncRule) error {
				if x.LinkedHostID == host.ID {
					x.LinkedHostID = ""
				}
				return nil
			})
			kept := make([]string, 0, len(currentRuleIDs))
			for _, id := range currentRuleIDs {
				if id != targetUnbind {
					kept = append(kept, id)
				}
			}
			host, _ = s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
				store.SetHostLinkedRuleIDs(h, kept)
				return nil
			})
		} else {
			for _, id := range currentRuleIDs {
				_, _ = s.store.UpdateDnsRule(id, func(x *store.DnsSyncRule) error {
					if x.LinkedHostID == host.ID {
						x.LinkedHostID = ""
					}
					return nil
				})
			}
			host, _ = s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
				store.SetHostLinkedRuleIDs(h, []string{})
				return nil
			})
		}

		detail := "Unbound all DNS rules from host"
		if targetUnbind != "" {
			detail = "Unbound DNS rule " + targetUnbind
		}
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "cloud",
			Severity: "info",
			Action:   "CLOUD_HOST_DOMAIN_UNBOUND",
			Actor:    actorFromRequest(r),
			IP:       clientIP(r),
			Target:   host.Name,
			Details:  detail,
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "host": host.ToPublic()})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()

	var rule store.DnsSyncRule

	switch {
	case strings.TrimSpace(body.RecordID) != "":
		rec, rOk := s.store.GetDnsRecord(strings.TrimSpace(body.RecordID))
		if !rOk {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "未找到所选的 DNS 域名记录，请先在 DNS 管理中拉取记录"})
			return
		}
		_, _, targetFQDN := dns.NormalizeRecordNameAndFQDN(rec.Domain, rec.Name)
		if conflict, hasConf := s.findHostOwningFQDN(host.ID, targetFQDN); hasConf {
			writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("域名 %s 已绑定到云主机「%s」，一个域名只能绑定一个云主机实例", targetFQDN, conflict.Name)})
			return
		}
		prov, pOk := s.store.GetDnsProvider(rec.ProviderID)
		if !pOk {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "该域名记录关联的 DNS 服务商不存在"})
			return
		}
		if !providerHasCreds(prov, s.store.GetDnsProviderSecrets(prov.ID)) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("DNS 服务商「%s」尚未配置 API 凭据", prov.Name)})
			return
		}

		var reused *store.DnsSyncRule
		for _, candidate := range s.store.ListDnsRules() {
			_, _, candFQDN := dns.NormalizeRecordNameAndFQDN(candidate.Domain, candidate.RecordName)
			if candidate.ProviderID == prov.ID && candFQDN == targetFQDN {
				cp := candidate
				reused = &cp
				break
			}
		}
		if reused != nil {
			rule, _ = s.store.UpdateDnsRule(reused.ID, func(x *store.DnsSyncRule) error {
				x.LinkedHostID = host.ID
				x.IPv4Source = "cloud_host"
				x.IPv4Address = host.IPv4
				return nil
			})
		} else {
			prox := rec.Proxied != nil && *rec.Proxied
			defaultLine := "default"
			if prov.Type == "dnspod" {
				defaultLine = "默认"
			}
			newRule := store.DnsSyncRule{
				Name:                  fmt.Sprintf("%s -> %s", host.Name, targetFQDN),
				ProviderID:            prov.ID,
				Domain:                rec.Domain,
				ResolvedZoneID:        nonEmpty(rec.ZoneID, prov.ZoneID),
				RecordName:            nonEmpty(rec.Name, "@"),
				TTL:                   max(60, rec.TTL),
				Proxied:               prox,
				Line:                  nonEmpty(rec.Line, defaultLine),
				SyncIPv4:              true,
				IPv4Address:           host.IPv4,
				IPv4Source:            "cloud_host",
				SyncIPv6:              len(host.IPv6List) > 0,
				IPv6Mode:              "round_robin",
				IPv6Targets:           buildHostIPv6Targets(host, nonEmpty(rec.Name, "@"), "round_robin", prox),
				LinkedHostID:          host.ID,
				OciProfileID:          host.OciProfileID,
				OciVnicID:             host.OciVnicID,
				OciPrimaryPrivateIPID: host.OciPrimaryPrivateIPID,
				OciPublicIPID:         host.OciPublicIPID,
				OciPublicIPLifetime:   host.OciPublicIPLifetime,
				DryRun:                false,
				Enabled:               true,
				LastStatus:            "pending",
			}
			if host.Provider == "oracle" {
				newRule.OciInstanceID = host.InstanceID
				newRule.OciInstanceName = host.Name
			}
			rule, _ = s.store.CreateDnsRule(newRule)
		}

	case body.CreateRule != nil:
		cr := body.CreateRule
		prov, pOk := s.store.GetDnsProvider(strings.TrimSpace(cr.ProviderID))
		if !pOk {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请选择有效的已配置 DNS 服务商"})
			return
		}
		domain := strings.ToLower(strings.TrimSpace(cr.Domain))
		if domain == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请填写主域名（例如 example.com）"})
			return
		}
		recName := nonEmpty(cr.RecordName, "@")
		_, _, fqdn := dns.NormalizeRecordNameAndFQDN(domain, recName)
		if conflict, hasConf := s.findHostOwningFQDN(host.ID, fqdn); hasConf {
			writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("域名 %s 已绑定到云主机「%s」，一个域名只能绑定一个云主机实例", fqdn, conflict.Name)})
			return
		}
		secrets := s.store.GetDnsProviderSecrets(prov.ID)
		if !providerHasCreds(prov, secrets) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("DNS 服务商「%s」尚未配置凭据，请先在 DNS 域名管理中配置", prov.Name)})
			return
		}
		zoneID := prov.ZoneID
		if prov.Type == "cloudflare" && secrets.Secret != "" {
			if z, _, zErr := dns.ResolveCloudflareZoneID(ctx, secrets.Secret, domain, prov.ZoneID, prov.AccountEmail); zErr == nil && z != "" {
				zoneID = z
			}
		}
		v6Mode := "round_robin"
		if cr.IPv6Mode == "per_host" {
			v6Mode = "per_host"
		}
		line := "default"
		if prov.Type == "dnspod" {
			line = "默认"
		}
		ttl := cr.TTL
		if ttl < 60 {
			ttl = 120
		}
		newRule := store.DnsSyncRule{
			Name:                  nonEmpty(cr.Name, fmt.Sprintf("%s -> %s", host.Name, fqdn)),
			ProviderID:            prov.ID,
			Domain:                domain,
			ResolvedZoneID:        zoneID,
			RecordName:            recName,
			TTL:                   ttl,
			Proxied:               cr.Proxied,
			Line:                  line,
			SyncIPv4:              true,
			IPv4Address:           host.IPv4,
			IPv4Source:            "cloud_host",
			SyncIPv6:              len(host.IPv6List) > 0,
			IPv6Mode:              v6Mode,
			IPv6Targets:           buildHostIPv6Targets(host, recName, v6Mode, cr.Proxied),
			LinkedHostID:          host.ID,
			OciProfileID:          host.OciProfileID,
			OciVnicID:             host.OciVnicID,
			OciPrimaryPrivateIPID: host.OciPrimaryPrivateIPID,
			OciPublicIPID:         host.OciPublicIPID,
			OciPublicIPLifetime:   host.OciPublicIPLifetime,
			DryRun:                false,
			Enabled:               true,
			LastStatus:            "pending",
		}
		if host.Provider == "oracle" {
			newRule.OciInstanceID = host.InstanceID
			newRule.OciInstanceName = host.Name
		}
		rule, _ = s.store.CreateDnsRule(newRule)

	default:
		rid := ""
		if body.RuleID != nil {
			rid = strings.TrimSpace(*body.RuleID)
		}
		found, fOk := s.store.GetDnsRule(rid)
		if !fOk {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "Selected DNS rule not found"})
			return
		}
		_, _, targetFQDN := dns.NormalizeRecordNameAndFQDN(found.Domain, found.RecordName)
		if conflict, hasConf := s.findHostOwningFQDN(host.ID, targetFQDN); hasConf {
			writeJSON(w, http.StatusConflict, map[string]any{"error": fmt.Sprintf("域名 %s 已绑定到云主机「%s」，一个域名只能绑定一个云主机实例", targetFQDN, conflict.Name)})
			return
		}
		prov, pOk := s.store.GetDnsProvider(found.ProviderID)
		if !pOk {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "该域名规则关联的 DNS 服务商不存在，请重新选择已配置的 DNS 服务商。"})
			return
		}
		if !providerHasCreds(prov, s.store.GetDnsProviderSecrets(prov.ID)) && !found.DryRun {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("该域名绑定的 DNS 服务商「%s」尚未配置 API 凭据，请先前往「DNS 服务商」配置后再绑定。", prov.Name)})
			return
		}
		rule = found
	}

	updatedHost, _ := s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
		store.SetHostLinkedRuleIDs(h, append(currentRuleIDs, rule.ID))
		return nil
	})
	dnsReport := s.cascadeHostIPsToDomain(ctx, updatedHost, actorFromRequest(r), clientIP(r), body.SyncNow, rule.ID)

	// Re-fetch updated rule after cascade
	if freshRule, ok := s.store.GetDnsRule(rule.ID); ok {
		rule = freshRule
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "cloud",
		Severity: "info",
		Action:   "CLOUD_HOST_DOMAIN_BOUND",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s -> %s.%s", updatedHost.Name, rule.RecordName, rule.Domain),
		Details:  fmt.Sprintf("Bound DNS rule %s (total bound=%d, syncNow=%t)", rule.ID, len(store.GetHostLinkedRuleIDs(updatedHost)), body.SyncNow),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"host":      updatedHost.ToPublic(),
		"rule":      rule,
		"dnsReport": dnsReport,
	})
}

func (s *Server) handleCloudHostPushDns(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "id")
	host, ok := s.store.GetCloudHost(hostID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cloud host not found"})
		return
	}
	var body struct {
		RuleID string `json:"ruleId"`
	}
	_ = decodeJSON(w, r, &body, 32*1024)

	boundIDs := store.GetHostLinkedRuleIDs(host)
	targetIDs := boundIDs
	if explicit := strings.TrimSpace(body.RuleID); explicit != "" {
		targetIDs = []string{explicit}
	}

	targetRules := make([]store.DnsSyncRule, 0, len(targetIDs))
	for _, rid := range targetIDs {
		if rule, rOk := s.store.GetDnsRule(rid); rOk {
			targetRules = append(targetRules, rule)
		}
	}
	if len(targetRules) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "该主机尚未绑定域名，请先点击「绑定域名」并选择 DNS 服务商。"})
		return
	}

	for _, rule := range targetRules {
		prov, pOk := s.store.GetDnsProvider(rule.ProviderID)
		if !pOk {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("绑定域名 %s.%s 对应的 DNS 服务商已删除，请重新绑定。", rule.RecordName, rule.Domain)})
			return
		}
		if !providerHasCreds(prov, s.store.GetDnsProviderSecrets(prov.ID)) && !rule.DryRun {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("DNS 服务商「%s」尚未配置 API 凭据，请先前往「DNS 服务商」保存密钥。", prov.Name)})
			return
		}
	}

	// Ensure explicit ruleId is persisted in host.LinkedDnsRuleIDs and cascade IPs
	nextBound := append([]string{}, boundIDs...)
	for _, rule := range targetRules {
		nextBound = append(nextBound, rule.ID)
	}
	host, _ = s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
		store.SetHostLinkedRuleIDs(h, nextBound)
		return nil
	})

	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()

	// Update rule targets from host IPs without triggering sync yet, then execute sync per target rule to collect all reports
	s.cascadeHostIPsToDomain(ctx, host, actorFromRequest(r), clientIP(r), false, "")

	reports := make([]dns.RuleSyncReport, 0, len(targetRules))
	syncedCount := 0
	for _, rule := range targetRules {
		if rep := dns.ExecuteDnsSyncRule(ctx, s.store, rule.ID, actorFromRequest(r), clientIP(r)); rep != nil {
			reports = append(reports, *rep)
			if rep.Status != "failed" {
				syncedCount++
			}
		}
	}

	var firstRep any
	if len(reports) > 0 {
		firstRep = reports[0]
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"host":        host.ToPublic(),
		"report":      firstRep,
		"reports":     reports,
		"syncedCount": syncedCount,
		"totalCount":  len(targetRules),
	})
}

func mapString(m map[string]any, key string) string {
	if m == nil {
		return ""
	}
	v, ok := m[key]
	if !ok || v == nil {
		return ""
	}
	if s, ok := v.(string); ok {
		return s
	}
	return fmt.Sprint(v)
}
