package api

import (
	"context"
	"fmt"
	"net/http"
	"net/netip"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/wimotek/netpulse/internal/cloud"
	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/store"
)

func (s *Server) registerCloudRoutes(r chi.Router) {
	// ---- Oracle Cloud (OCI) Profiles & Discovery ----
	r.With(s.requirePerm("cloud", "write")).Post("/api/oci/compute-fingerprint", s.handleOciComputeFingerprint)
	r.With(s.requirePerm("cloud", "write")).Post("/api/oci/profiles/discover", s.handleOciDiscover)
	r.With(s.requirePerm("cloud", "read")).Get("/api/oci/profiles", s.handleListOciProfiles)
	r.With(s.requirePerm("cloud", "write")).Post("/api/oci/profiles", s.handleCreateOciProfile)
	r.With(s.requirePerm("cloud", "write")).Put("/api/oci/profiles/{id}", s.handleUpdateOciProfile)
	r.With(s.requirePerm("cloud", "write")).Delete("/api/oci/profiles/{id}", s.handleDeleteOciProfile)
	r.With(s.requirePerm("cloud", "read")).Get("/api/oci/profiles/{id}/images", s.handleOciProfileImages)
	r.With(s.requirePerm("cloud", "read")).Get("/api/oci/profiles/{id}/vnics", s.handleOciProfileVnics)
	r.With(s.requirePerm("cloud", "read")).Get("/api/oci/profiles/{id}/instances", s.handleOciProfileInstances)

	// ---- OCI ARM Sniper ----
	r.With(s.requirePerm("cloud", "read")).Get("/api/oci/sniper", s.handleListSniperTasks)
	r.With(s.requirePerm("cloud", "write")).Post("/api/oci/sniper/auto-resolve", s.handleSniperAutoResolve)
	r.With(s.requirePerm("cloud", "write")).Post("/api/oci/sniper/generate-ssh-key", s.handleSniperGenerateSSHKey)
	r.With(s.requirePerm("cloud", "write")).Post("/api/oci/sniper", s.handleCreateSniperTask)
	r.With(s.requirePerm("cloud", "write")).Put("/api/oci/sniper/{id}", s.handleUpdateSniperTask)
	r.With(s.requirePerm("cloud", "write")).Post("/api/oci/sniper/{id}/run-once", s.handleSniperRunOnce)
	r.With(s.requirePerm("cloud", "read")).Get("/api/oci/sniper/{id}/script", s.handleSniperScript)
	r.With(s.requirePerm("cloud", "write")).Delete("/api/oci/sniper/{id}", s.handleDeleteSniperTask)

	// ---- Multi-Cloud API Accounts (AWS / Aliyun / Tencent / GCP) ----
	r.With(s.requirePerm("cloud", "read")).Get("/api/clouds/accounts", s.handleListCloudAccounts)
	r.With(s.requirePerm("cloud", "write")).Post("/api/clouds/accounts/parse-gcp-json", s.handleParseGCPJSON)
	r.With(s.requirePerm("cloud", "write")).Post("/api/clouds/accounts", s.handleCreateCloudAccount)
	r.With(s.requirePerm("cloud", "write")).Put("/api/clouds/accounts/{id}", s.handleUpdateCloudAccount)
	r.With(s.requirePerm("cloud", "write")).Delete("/api/clouds/accounts/{id}", s.handleDeleteCloudAccount)
	r.With(s.requirePerm("cloud", "write")).Post("/api/clouds/accounts/{id}/test", s.handleTestCloudAccount)
	r.With(s.requirePerm("cloud", "read")).Get("/api/clouds/accounts/{id}/instances", s.handleCloudAccountInstances)

	// ---- Multi-Cloud Managed Hosts & Elastic IP Lifecycle ----
	r.With(s.requirePerm("cloud", "read")).Get("/api/clouds/hosts", s.handleListCloudHosts)
	r.With(s.requirePerm("cloud", "write")).Post("/api/clouds/hosts", s.handleCreateCloudHost)
	r.With(s.requirePerm("cloud", "write")).Post("/api/clouds/hosts/import-oci", s.handleImportOciHosts)
	r.With(s.requirePerm("cloud", "write")).Post("/api/clouds/hosts/import-cloud", s.handleImportCloudHosts)
	r.With(s.requirePerm("cloud", "write")).Post("/api/clouds/hosts/sync-all", s.handleSyncAllClouds)
	r.With(s.requirePerm("cloud", "write")).Post("/api/clouds/hosts/sync-all-oci", s.handleSyncAllClouds)
	r.With(s.requirePerm("cloud", "write")).Put("/api/clouds/hosts/{id}", s.handleUpdateCloudHost)
	r.With(s.requirePerm("cloud", "write")).Delete("/api/clouds/hosts/{id}", s.handleDeleteCloudHost)
	r.With(s.requirePerm("cloud", "write")).Post("/api/clouds/hosts/{id}/refresh-status", s.handleRefreshCloudHostStatus)
	r.With(s.requirePerm("cloud", "write")).Post("/api/clouds/hosts/{id}/monitor", s.handleCloudHostMonitorProbe)
	r.With(s.requirePerm("cloud", "write")).Post("/api/clouds/hosts/{id}/power", s.handleCloudHostPower)
	r.With(s.requirePerm("cloud", "read")).Get("/api/clouds/hosts/{id}/ipv6-prefix", s.handleCloudHostIPv6Prefix)
	r.With(s.requirePerm("cloud", "write")).Post("/api/clouds/hosts/{id}/ips/add", s.handleCloudHostIPAdd)
	r.With(s.requirePerm("cloud", "write")).Post("/api/clouds/hosts/{id}/ips/swap", s.handleCloudHostIPSwap)
	r.With(s.requirePerm("cloud", "write")).Post("/api/clouds/hosts/{id}/ips/delete", s.handleCloudHostIPDelete)
}

func actorFromRequest(r *http.Request) string {
	user, _ := r.Context().Value(ctxUserKey).(string)
	return nonEmpty(user, "admin")
}

func isValidIPv4(raw string) bool {
	addr, err := netip.ParseAddr(strings.TrimSpace(raw))
	return err == nil && addr.Is4()
}

// ==================== OCI Profiles & Discovery ====================

func (s *Server) handleOciComputeFingerprint(w http.ResponseWriter, r *http.Request) {
	var body struct {
		PrivateKeyPEM string `json:"privateKeyPem"`
	}
	if err := decodeJSON(w, r, &body, 256*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	fp, err := cloud.ComputeOciFingerprint(body.PrivateKeyPEM)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"fingerprint": fp})
}

func (s *Server) handleOciDiscover(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProfileID       string `json:"profileId"`
		Region          string `json:"region"`
		TenancyOCID     string `json:"tenancyOcid"`
		UserOCID        string `json:"userOcid"`
		CompartmentOCID string `json:"compartmentOcid"`
		PrivateKeyPEM   string `json:"privateKeyPem"`
	}
	if err := decodeJSON(w, r, &body, 256*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}

	pem := strings.TrimSpace(body.PrivateKeyPEM)
	region := strings.ToLower(strings.TrimSpace(body.Region))
	tenancy := strings.TrimSpace(body.TenancyOCID)
	user := strings.TrimSpace(body.UserOCID)
	comp := strings.TrimSpace(body.CompartmentOCID)

	if body.ProfileID != "" {
		if existing, ok := s.store.GetOciProfile(body.ProfileID); ok {
			if pem == "" {
				pem = s.store.GetOciPrivateKey(existing.ID)
			}
			if region == "" {
				region = existing.Region
			}
			if tenancy == "" {
				tenancy = existing.TenancyOCID
			}
			if user == "" {
				user = existing.UserOCID
			}
			if comp == "" {
				comp = existing.CompartmentOCID
			}
		}
	}

	if region == "" || tenancy == "" || user == "" || pem == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Region, Tenancy OCID, User OCID, and PEM Private Key are required for OCI discovery"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	resources, err := cloud.DiscoverOciResources(ctx, region, tenancy, user, comp, pem)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	if body.ProfileID != "" {
		_, _ = s.store.UpdateOciProfile(body.ProfileID, func(p *store.StoredOciProfile) error {
			p.Fingerprint = resources.Fingerprint
			if resources.HomeRegion != "" {
				p.HomeRegion = resources.HomeRegion
			}
			if len(resources.AvailabilityDomains) > 0 {
				p.AvailabilityDomains = resources.AvailabilityDomains
			}
			p.InstanceCount = resources.InstanceCount
			p.Status = "active"
			p.LastCheckedAt = time.Now().UTC().Format(time.RFC3339)
			return nil
		})
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "oci",
		Severity: "success",
		Action:   "OCI_RESOURCES_DISCOVERED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   region,
		Details:  fmt.Sprintf("Auto-discovered %d AD(s), %d subnet(s), %d compartment(s), %d instance(s)", len(resources.AvailabilityDomains), len(resources.Subnets), len(resources.Compartments), resources.InstanceCount),
	})
	writeJSON(w, http.StatusOK, resources)
}

func (s *Server) handleListOciProfiles(w http.ResponseWriter, _ *http.Request) {
	profiles := s.store.ListOciProfiles()
	out := make([]store.OciProfilePublic, 0, len(profiles))
	for _, p := range profiles {
		out = append(out, p.ToPublic())
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateOciProfile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name                string   `json:"name"`
		Region              string   `json:"region"`
		HomeRegion          string   `json:"homeRegion"`
		TenancyOCID         string   `json:"tenancyOcid"`
		UserOCID            string   `json:"userOcid"`
		CompartmentOCID     string   `json:"compartmentOcid"`
		SubnetOCID          string   `json:"subnetOcid"`
		AvailabilityDomains []string `json:"availabilityDomains"`
		InstanceCount       int      `json:"instanceCount"`
		Notes               string   `json:"notes"`
		PrivateKeyPEM       string   `json:"privateKeyPem"`
	}
	if err := decodeJSON(w, r, &body, 256*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if strings.TrimSpace(body.Name) == "" || strings.TrimSpace(body.Region) == "" || strings.TrimSpace(body.TenancyOCID) == "" || strings.TrimSpace(body.UserOCID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Name, region, tenancyOcid, and userOcid are required"})
		return
	}
	cleanRegion := strings.ToLower(strings.TrimSpace(body.Region))
	if !cloud.IsValidOciRegion(cleanRegion) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid OCI region format (e.g. ap-tokyo-1)"})
		return
	}

	var computedFP, normalizedPEM string
	if strings.TrimSpace(body.PrivateKeyPEM) != "" {
		norm, err := cloud.NormalizeOciPEM(body.PrivateKeyPEM)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		fp, err := cloud.ComputeOciFingerprint(norm)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		normalizedPEM = norm
		computedFP = fp
	}

	cleanTenancy := cloud.SanitizeOCID(body.TenancyOCID)
	cleanUser := cloud.SanitizeOCID(body.UserOCID)
	cleanComp := cloud.SanitizeOCID(body.CompartmentOCID)
	if cleanComp == "" {
		cleanComp = cleanTenancy
	}

	ads := make([]string, 0, len(body.AvailabilityDomains))
	for _, a := range body.AvailabilityDomains {
		if t := strings.TrimSpace(a); t != "" {
			ads = append(ads, t)
		}
	}

	created, err := s.store.CreateOciProfile(store.StoredOciProfile{
		Name:                strings.TrimSpace(body.Name),
		Region:              cleanRegion,
		HomeRegion:          strings.ToLower(strings.TrimSpace(body.HomeRegion)),
		TenancyOCID:         cleanTenancy,
		UserOCID:            cleanUser,
		CompartmentOCID:     cleanComp,
		Fingerprint:         computedFP,
		SubnetOCID:          strings.TrimSpace(body.SubnetOCID),
		AvailabilityDomains: ads,
		InstanceCount:       body.InstanceCount,
		Status:              "unverified",
		Notes:               strings.TrimSpace(body.Notes),
	}, normalizedPEM)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "oci",
		Severity: "info",
		Action:   "OCI_PROFILE_CREATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", created.Name, created.Region),
		Details:  fmt.Sprintf("Added OCI regional profile (fingerprint=%s, ADs=%d)", nonEmpty(computedFP, "pending PEM"), len(created.AvailabilityDomains)),
	})
	writeJSON(w, http.StatusCreated, created.ToPublic())
}

func (s *Server) handleUpdateOciProfile(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var body struct {
		Name                *string  `json:"name"`
		Region              *string  `json:"region"`
		HomeRegion          *string  `json:"homeRegion"`
		TenancyOCID         *string  `json:"tenancyOcid"`
		UserOCID            *string  `json:"userOcid"`
		CompartmentOCID     *string  `json:"compartmentOcid"`
		SubnetOCID          *string  `json:"subnetOcid"`
		AvailabilityDomains []string `json:"availabilityDomains"`
		Notes               *string  `json:"notes"`
		PrivateKeyPEM       *string  `json:"privateKeyPem"`
	}
	if err := decodeJSON(w, r, &body, 256*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}

	var normPEM, nextFP string
	if body.PrivateKeyPEM != nil && strings.TrimSpace(*body.PrivateKeyPEM) != "" {
		norm, err := cloud.NormalizeOciPEM(*body.PrivateKeyPEM)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		fp, err := cloud.ComputeOciFingerprint(norm)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		normPEM = norm
		nextFP = fp
	}

	if body.Region != nil && strings.TrimSpace(*body.Region) != "" {
		if !cloud.IsValidOciRegion(*body.Region) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid OCI region format (e.g. ap-tokyo-1)"})
			return
		}
	}

	updated, err := s.store.UpdateOciProfile(id, func(p *store.StoredOciProfile) error {
		if body.Region != nil && strings.TrimSpace(*body.Region) != "" {
			p.Region = strings.ToLower(strings.TrimSpace(*body.Region))
		}
		if body.Name != nil && strings.TrimSpace(*body.Name) != "" {
			p.Name = strings.TrimSpace(*body.Name)
		}
		prevTenancy := p.TenancyOCID
		if body.TenancyOCID != nil && strings.TrimSpace(*body.TenancyOCID) != "" {
			nextT := cloud.SanitizeOCID(*body.TenancyOCID)
			p.TenancyOCID = nextT
			if (body.CompartmentOCID == nil || strings.TrimSpace(*body.CompartmentOCID) == "") && (p.CompartmentOCID == "" || p.CompartmentOCID == prevTenancy) {
				p.CompartmentOCID = nextT
			}
		}
		if body.UserOCID != nil && strings.TrimSpace(*body.UserOCID) != "" {
			p.UserOCID = cloud.SanitizeOCID(*body.UserOCID)
		}
		if body.HomeRegion != nil && strings.TrimSpace(*body.HomeRegion) != "" {
			p.HomeRegion = strings.ToLower(strings.TrimSpace(*body.HomeRegion))
		}
		if body.CompartmentOCID != nil && strings.TrimSpace(*body.CompartmentOCID) != "" {
			p.CompartmentOCID = cloud.SanitizeOCID(*body.CompartmentOCID)
		}
		if body.SubnetOCID != nil {
			p.SubnetOCID = strings.TrimSpace(*body.SubnetOCID)
		}
		if len(body.AvailabilityDomains) > 0 {
			ads := make([]string, 0, len(body.AvailabilityDomains))
			for _, a := range body.AvailabilityDomains {
				if t := strings.TrimSpace(a); t != "" {
					ads = append(ads, t)
				}
			}
			p.AvailabilityDomains = ads
		}
		if body.Notes != nil {
			p.Notes = strings.TrimSpace(*body.Notes)
		}
		if normPEM != "" {
			if err := s.store.EncryptOciPrivateKey(p, normPEM); err != nil {
				return err
			}
			p.Fingerprint = nextFP
			p.Status = "unverified"
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "OCI profile not found"})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "oci",
		Severity: "info",
		Action:   "OCI_PROFILE_UPDATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", updated.Name, updated.Region),
		Details:  "Updated OCI regional configuration",
	})
	writeJSON(w, http.StatusOK, updated.ToPublic())
}

func (s *Server) handleDeleteOciProfile(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	removed, ok, err := s.store.DeleteOciProfile(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "OCI profile not found"})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "oci",
		Severity: "warning",
		Action:   "OCI_PROFILE_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", removed.Name, removed.Region),
		Details:  "Removed OCI regional profile",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleOciProfileImages(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	profile, ok := s.store.GetOciProfile(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "OCI profile not found"})
		return
	}
	pem := s.store.GetOciPrivateKey(profile.ID)
	if pem == "" {
		writeJSON(w, http.StatusPreconditionFailed, map[string]any{"error": "Upload OCI PEM private key in this profile first"})
		return
	}
	shape := nonEmpty(r.URL.Query().Get("shape"), "VM.Standard.A1.Flex")
	ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
	defer cancel()
	images, err := cloud.ListOciImages(ctx, profile, pem, shape)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"images": images})
}

func (s *Server) handleOciProfileVnics(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	profile, ok := s.store.GetOciProfile(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "OCI profile not found"})
		return
	}
	pem := s.store.GetOciPrivateKey(profile.ID)
	if pem == "" {
		writeJSON(w, http.StatusPreconditionFailed, map[string]any{"error": "Upload OCI PEM private key in this profile first"})
		return
	}
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	vnics, err := cloud.DiscoverOciInstanceVnics(ctx, profile, pem)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	instSet := make(map[string]bool)
	for _, v := range vnics {
		instSet[v.InstanceID] = true
	}
	_, _ = s.store.UpdateOciProfile(profile.ID, func(p *store.StoredOciProfile) error {
		p.InstanceCount = len(instSet)
		p.Status = "active"
		p.LastCheckedAt = time.Now().UTC().Format(time.RFC3339)
		return nil
	})
	writeJSON(w, http.StatusOK, map[string]any{"vnics": vnics})
}

func (s *Server) handleOciProfileInstances(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	profile, ok := s.store.GetOciProfile(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "OCI profile not found"})
		return
	}
	pem := s.store.GetOciPrivateKey(profile.ID)
	if pem == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "OCI profile has no private key configured"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	instances, err := cloud.ListOciInstancesDetailed(ctx, profile, pem)
	if err != nil {
		_, _ = s.store.UpdateOciProfile(profile.ID, func(p *store.StoredOciProfile) error {
			p.Status = "error"
			p.LastCheckedAt = time.Now().UTC().Format(time.RFC3339)
			return nil
		})
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "instances": []any{}, "error": err.Error()})
		return
	}

	imported := make(map[string]string)
	for _, h := range s.store.ListCloudHosts() {
		if h.InstanceID != "" {
			imported[strings.TrimSpace(h.InstanceID)] = h.ID
		}
	}
	for i := range instances {
		if hid, exists := imported[strings.TrimSpace(instances[i].InstanceID)]; exists {
			instances[i].AlreadyImported = true
			instances[i].ImportedHostID = hid
		}
	}

	_, _ = s.store.UpdateOciProfile(profile.ID, func(p *store.StoredOciProfile) error {
		p.InstanceCount = len(instances)
		p.Status = "active"
		p.LastCheckedAt = time.Now().UTC().Format(time.RFC3339)
		return nil
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"profileId": profile.ID,
		"region":    profile.Region,
		"instances": instances,
	})
}

// ==================== OCI ARM Sniper ====================

func (s *Server) handleListSniperTasks(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.store.ListSniperTasks())
}

func (s *Server) handleSniperAutoResolve(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ProfileID  string `json:"profileId"`
		Shape      string `json:"shape"`
		OsHint     string `json:"osHint"`
		AssignIPv6 *bool  `json:"assignIpv6"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	profile, ok := s.store.GetOciProfile(strings.TrimSpace(body.ProfileID))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "未找到对应的 OCI 云凭据，请先在「多云主机管理 → 云账号凭据」中配置。"})
		return
	}
	pem := s.store.GetOciPrivateKey(profile.ID)
	if pem == "" || !strings.Contains(pem, "BEGIN") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("OCI 凭据「%s」尚未上传 PEM 私钥，请先在云凭证管理中上传。", profile.Name)})
		return
	}
	shape := "VM.Standard.A1.Flex"
	if body.Shape == "VM.Standard.E2.1.Micro" {
		shape = "VM.Standard.E2.1.Micro"
	}
	assignV6 := true
	if body.AssignIPv6 != nil {
		assignV6 = *body.AssignIPv6
	}

	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	resolved := cloud.AutoResolveSniperParams(ctx, s.store, profile, pem, shape, body.OsHint, assignV6)
	if !resolved.OK {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": resolved.Error})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "oci",
		Severity: "info",
		Action:   "OCI_SNIPER_AUTO_RESOLVED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", profile.Name, profile.Region),
		Details:  fmt.Sprintf("Auto-resolved zero-main.tf params: ADs=%d, Subnets=%d, Images=%d", len(resolved.AvailabilityDomains), len(resolved.Subnets), len(resolved.Images)),
	})
	writeJSON(w, http.StatusOK, resolved)
}

func (s *Server) handleSniperGenerateSSHKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Comment string `json:"comment"`
	}
	_ = decodeJSON(w, r, &body, 16*1024)
	pair, err := cloud.GenerateEd25519SSHKeypair(nonEmpty(body.Comment, "netpulse-oci-arm"))
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"publicKey":     pair.PublicKey,
		"privateKeyPem": pair.PrivateKeyPEM,
		"fingerprint":   pair.Fingerprint,
	})
}

func clampRange(val, minV, maxV int) int {
	if val < minV {
		return minV
	}
	if val > maxV {
		return maxV
	}
	return val
}

func (s *Server) handleCreateSniperTask(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name                   string   `json:"name"`
		ProfileID              string   `json:"profileId"`
		DisplayName            string   `json:"displayName"`
		Shape                  string   `json:"shape"`
		OCPUs                  int      `json:"ocpus"`
		MemoryInGBs            int      `json:"memoryInGBs"`
		BootVolumeSizeInGBs    int      `json:"bootVolumeSizeInGBs"`
		ImageOCID              string   `json:"imageOcid"`
		OsPreset               string   `json:"osPreset"`
		SSHPublicKey           string   `json:"sshPublicKey"`
		AvailabilityDomains    []string `json:"availabilityDomains"`
		AssignPublicIP         *bool    `json:"assignPublicIp"`
		AssignIPv6             *bool    `json:"assignIpv6"`
		AdaptiveInterval       *bool    `json:"adaptiveInterval"`
		MinIntervalSeconds     int      `json:"minIntervalSeconds"`
		IntervalSeconds        int      `json:"intervalSeconds"`
		MaxIntervalSeconds     int      `json:"maxIntervalSeconds"`
		StepUp429Seconds       int      `json:"stepUp429Seconds"`
		StepDownOkSeconds      int      `json:"stepDownOkSeconds"`
		JitterPercent          *int     `json:"jitterPercent"`
		RetryOnOutOfCapacity   *bool    `json:"retryOnOutOfCapacity"`
		BackoffOn429Seconds    int      `json:"backoffOn429Seconds"`
		MaxAttempts            int      `json:"maxAttempts"`
		AutoStopOnSuccess      *bool    `json:"autoStopOnSuccess"`
		AutoBindDnsRuleID      string   `json:"autoBindDnsRuleId"`
		UseSystemNotifications *bool    `json:"useSystemNotifications"`
		NotifyChannelIDs       []string `json:"notifyChannelIds"`
	}
	if err := decodeJSON(w, r, &b, 128*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	profileID := strings.TrimSpace(b.ProfileID)
	if strings.TrimSpace(b.Name) == "" || profileID == "" || strings.TrimSpace(b.DisplayName) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Task name, profileId, and displayName are required"})
		return
	}
	if _, ok := s.store.GetOciProfile(profileID); !ok {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "所选 OCI 区域凭据不存在，请重新选择有效的 OCI 账号"})
		return
	}

	shape := "VM.Standard.A1.Flex"
	if b.Shape == "VM.Standard.E2.1.Micro" {
		shape = "VM.Standard.E2.1.Micro"
	}
	ocpus := b.OCPUs
	if ocpus == 0 {
		ocpus = 4
	}
	memGB := b.MemoryInGBs
	if memGB == 0 {
		memGB = 24
	}
	bootGB := b.BootVolumeSizeInGBs
	if bootGB == 0 {
		bootGB = 100
	}
	minInt := b.MinIntervalSeconds
	if minInt == 0 {
		minInt = 20
	}
	minInt = clampRange(minInt, 10, 300)
	initInt := b.IntervalSeconds
	if initInt == 0 {
		initInt = 30
	}
	initInt = clampRange(initInt, minInt, 600)
	maxInt := b.MaxIntervalSeconds
	if maxInt == 0 {
		maxInt = 120
	}
	maxInt = clampRange(maxInt, initInt, 600)
	stepUp := b.StepUp429Seconds
	if stepUp == 0 {
		stepUp = 15
	}
	stepDown := b.StepDownOkSeconds
	if stepDown == 0 {
		stepDown = 5
	}
	jitter := 15
	if b.JitterPercent != nil {
		jitter = clampRange(*b.JitterPercent, 0, 50)
	}
	backoff := b.BackoffOn429Seconds
	if backoff == 0 {
		backoff = 60
	}
	ads := b.AvailabilityDomains
	if len(ads) == 0 {
		ads = []string{"AD-1"}
	}
	adaptiveVal := true
	if b.AdaptiveInterval != nil {
		adaptiveVal = *b.AdaptiveInterval
	}

	task, err := s.store.CreateSniperTask(store.StoredOciSniperTask{
		Name:                   strings.TrimSpace(b.Name),
		ProfileID:              profileID,
		DisplayName:            strings.TrimSpace(b.DisplayName),
		Shape:                  shape,
		OCPUs:                  clampRange(ocpus, 1, 4),
		MemoryInGBs:            clampRange(memGB, 1, 24),
		BootVolumeSizeInGBs:    clampRange(bootGB, 50, 200),
		ImageOCID:              strings.TrimSpace(b.ImageOCID),
		OsPreset:               nonEmpty(b.OsPreset, "Ubuntu 24.04 Minimal aarch64"),
		SSHPublicKey:           strings.TrimSpace(b.SSHPublicKey),
		AvailabilityDomains:    ads,
		AssignPublicIP:         b.AssignPublicIP == nil || *b.AssignPublicIP,
		AssignIPv6:             b.AssignIPv6 == nil || *b.AssignIPv6,
		AdaptiveInterval:       &adaptiveVal,
		MinIntervalSeconds:     minInt,
		IntervalSeconds:        initInt,
		MaxIntervalSeconds:     maxInt,
		StepUp429Seconds:       clampRange(stepUp, 5, 120),
		StepDownOkSeconds:      clampRange(stepDown, 1, 60),
		CurrentIntervalSeconds: initInt,
		JitterPercent:          jitter,
		RetryOnOutOfCapacity:   b.RetryOnOutOfCapacity == nil || *b.RetryOnOutOfCapacity,
		BackoffOn429Seconds:    max(30, backoff),
		MaxAttempts:            max(0, b.MaxAttempts),
		AutoStopOnSuccess:      b.AutoStopOnSuccess == nil || *b.AutoStopOnSuccess,
		AutoBindDnsRuleID:      strings.TrimSpace(b.AutoBindDnsRuleID),
		UseSystemNotifications: b.UseSystemNotifications == nil || *b.UseSystemNotifications,
		NotifyChannelIDs:       b.NotifyChannelIDs,
		Status:                 "paused",
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "oci",
		Severity: "info",
		Action:   "OCI_SNIPER_CREATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   task.Name,
		Details:  fmt.Sprintf("%s %dC/%dG · adaptive=%t (%d-%ds, init=%ds)", task.Shape, task.OCPUs, task.MemoryInGBs, task.AdaptiveEnabled(), task.MinIntervalSeconds, task.MaxIntervalSeconds, task.IntervalSeconds),
	})
	writeJSON(w, http.StatusCreated, task)
}

func (s *Server) handleUpdateSniperTask(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var b struct {
		Name                   *string  `json:"name"`
		ProfileID              *string  `json:"profileId"`
		DisplayName            *string  `json:"displayName"`
		Shape                  *string  `json:"shape"`
		OCPUs                  *int     `json:"ocpus"`
		MemoryInGBs            *int     `json:"memoryInGBs"`
		BootVolumeSizeInGBs    *int     `json:"bootVolumeSizeInGBs"`
		ImageOCID              *string  `json:"imageOcid"`
		OsPreset               *string  `json:"osPreset"`
		SSHPublicKey           *string  `json:"sshPublicKey"`
		AvailabilityDomains    []string `json:"availabilityDomains"`
		AssignPublicIP         *bool    `json:"assignPublicIp"`
		AssignIPv6             *bool    `json:"assignIpv6"`
		AdaptiveInterval       *bool    `json:"adaptiveInterval"`
		MinIntervalSeconds     *int     `json:"minIntervalSeconds"`
		IntervalSeconds        *int     `json:"intervalSeconds"`
		MaxIntervalSeconds     *int     `json:"maxIntervalSeconds"`
		StepUp429Seconds       *int     `json:"stepUp429Seconds"`
		StepDownOkSeconds      *int     `json:"stepDownOkSeconds"`
		JitterPercent          *int     `json:"jitterPercent"`
		RetryOnOutOfCapacity   *bool    `json:"retryOnOutOfCapacity"`
		BackoffOn429Seconds    *int     `json:"backoffOn429Seconds"`
		MaxAttempts            *int     `json:"maxAttempts"`
		AutoStopOnSuccess      *bool    `json:"autoStopOnSuccess"`
		AutoBindDnsRuleID      *string  `json:"autoBindDnsRuleId"`
		UseSystemNotifications *bool    `json:"useSystemNotifications"`
		NotifyChannelIDs       []string `json:"notifyChannelIds"`
		Status                 *string  `json:"status"`
	}
	if err := decodeJSON(w, r, &b, 128*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}

	if b.ProfileID != nil {
		pid := strings.TrimSpace(*b.ProfileID)
		if _, ok := s.store.GetOciProfile(pid); !ok {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "所选 OCI 区域凭据不存在，请重新选择有效的 OCI 账号"})
			return
		}
	}

	updated, err := s.store.UpdateSniperTask(id, func(t *store.StoredOciSniperTask) error {
		if b.Name != nil {
			t.Name = strings.TrimSpace(*b.Name)
		}
		if b.ProfileID != nil {
			nextPID := strings.TrimSpace(*b.ProfileID)
			if t.ProfileID != nextPID && t.Status == "failed" {
				t.Status = "paused"
				t.LastMessage = ""
			}
			t.ProfileID = nextPID
		}
		if b.DisplayName != nil {
			t.DisplayName = strings.TrimSpace(*b.DisplayName)
		}
		if b.Shape != nil {
			if *b.Shape == "VM.Standard.E2.1.Micro" {
				t.Shape = "VM.Standard.E2.1.Micro"
			} else {
				t.Shape = "VM.Standard.A1.Flex"
			}
		}
		if b.OCPUs != nil {
			t.OCPUs = clampRange(*b.OCPUs, 1, 4)
		}
		if b.MemoryInGBs != nil {
			t.MemoryInGBs = clampRange(*b.MemoryInGBs, 1, 24)
		}
		if b.BootVolumeSizeInGBs != nil {
			t.BootVolumeSizeInGBs = clampRange(*b.BootVolumeSizeInGBs, 50, 200)
		}
		if b.ImageOCID != nil {
			t.ImageOCID = strings.TrimSpace(*b.ImageOCID)
		}
		if b.OsPreset != nil {
			t.OsPreset = strings.TrimSpace(*b.OsPreset)
		}
		if b.SSHPublicKey != nil {
			t.SSHPublicKey = strings.TrimSpace(*b.SSHPublicKey)
		}
		if b.AvailabilityDomains != nil {
			t.AvailabilityDomains = b.AvailabilityDomains
		}
		if b.AssignPublicIP != nil {
			t.AssignPublicIP = *b.AssignPublicIP
		}
		if b.AssignIPv6 != nil {
			t.AssignIPv6 = *b.AssignIPv6
		}
		if b.AdaptiveInterval != nil {
			v := *b.AdaptiveInterval
			t.AdaptiveInterval = &v
		}
		if b.MinIntervalSeconds != nil {
			t.MinIntervalSeconds = clampRange(*b.MinIntervalSeconds, 10, 300)
		}
		if b.IntervalSeconds != nil {
			t.IntervalSeconds = clampRange(*b.IntervalSeconds, 10, 600)
			t.CurrentIntervalSeconds = t.IntervalSeconds
		}
		if b.MaxIntervalSeconds != nil {
			t.MaxIntervalSeconds = clampRange(*b.MaxIntervalSeconds, max(20, t.MinIntervalSeconds), 600)
		}
		if b.StepUp429Seconds != nil {
			t.StepUp429Seconds = clampRange(*b.StepUp429Seconds, 5, 120)
		}
		if b.StepDownOkSeconds != nil {
			t.StepDownOkSeconds = clampRange(*b.StepDownOkSeconds, 1, 60)
		}
		if b.JitterPercent != nil {
			t.JitterPercent = clampRange(*b.JitterPercent, 0, 50)
		}
		if b.RetryOnOutOfCapacity != nil {
			t.RetryOnOutOfCapacity = *b.RetryOnOutOfCapacity
		}
		if b.BackoffOn429Seconds != nil {
			t.BackoffOn429Seconds = max(30, *b.BackoffOn429Seconds)
		}
		if b.MaxAttempts != nil {
			t.MaxAttempts = max(0, *b.MaxAttempts)
		}
		if b.AutoStopOnSuccess != nil {
			t.AutoStopOnSuccess = *b.AutoStopOnSuccess
		}
		if b.AutoBindDnsRuleID != nil {
			t.AutoBindDnsRuleID = strings.TrimSpace(*b.AutoBindDnsRuleID)
		}
		if b.UseSystemNotifications != nil {
			t.UseSystemNotifications = *b.UseSystemNotifications
		}
		if b.NotifyChannelIDs != nil {
			t.NotifyChannelIDs = b.NotifyChannelIDs
		}
		if b.Status != nil {
			switch *b.Status {
			case "running", "paused", "succeeded", "failed":
				t.Status = *b.Status
				if t.Status == "running" {
					t.NextAttemptAt = time.Now().UTC().Format(time.RFC3339)
					t.Consecutive429Count = 0
					t.ConsecutiveOkCount = 0
					if t.CurrentIntervalSeconds == 0 {
						t.CurrentIntervalSeconds = max(10, t.IntervalSeconds)
					}
				} else {
					t.NextAttemptAt = ""
				}
			}
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Sniper task not found"})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "oci",
		Severity: "info",
		Action:   "OCI_SNIPER_UPDATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   updated.Name,
		Details:  fmt.Sprintf("Status=%s, %dC/%dG, adaptive=%t, interval=%ds", updated.Status, updated.OCPUs, updated.MemoryInGBs, updated.AdaptiveEnabled(), updated.IntervalSeconds),
	})
	writeJSON(w, http.StatusOK, updated)
}

func (s *Server) handleSniperRunOnce(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	res := cloud.RunOciSniperAttempt(ctx, s.store, id, actorFromRequest(r), clientIP(r))
	task, ok := s.store.GetSniperTask(id)
	var taskOut any
	if ok {
		taskOut = task
	}
	writeJSON(w, http.StatusOK, map[string]any{"result": res, "task": taskOut})
}

func (s *Server) handleSniperScript(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	task, ok := s.store.GetSniperTask(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Sniper task not found"})
		return
	}
	profile, ok := s.store.GetOciProfile(task.ProfileID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Linked OCI profile not found"})
		return
	}
	format := "bash"
	if r.URL.Query().Get("format") == "python" {
		format = "python"
	}
	writeJSON(w, http.StatusOK, cloud.GenerateStandaloneOciScript(profile, task, format))
}

func (s *Server) handleDeleteSniperTask(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	removed, ok, err := s.store.DeleteSniperTask(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Sniper task not found"})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "oci",
		Severity: "warning",
		Action:   "OCI_SNIPER_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   removed.Name,
		Details:  "Deleted OCI ARM sniper configuration",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// ==================== Multi-Cloud Accounts (AWS / Aliyun / Tencent / GCP) ====================

func (s *Server) handleListCloudAccounts(w http.ResponseWriter, _ *http.Request) {
	accounts := s.store.ListCloudAccounts()
	out := make([]store.CloudAccountPublic, 0, len(accounts))
	for _, a := range accounts {
		out = append(out, a.ToPublic())
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleParseGCPJSON(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ServiceAccountJSON string `json:"serviceAccountJson"`
	}
	if err := decodeJSON(w, r, &body, 256*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	parsed, err := cloud.ParseGCPServiceAccountJSON(body.ServiceAccountJSON)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":          true,
		"projectId":   parsed.ProjectID,
		"clientEmail": parsed.ClientEmail,
	})
}

func (s *Server) handleCreateCloudAccount(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name               string `json:"name"`
		Provider           string `json:"provider"`
		Region             string `json:"region"`
		Zone               string `json:"zone"`
		AccessKeyID        string `json:"accessKeyId"`
		SecretKey          string `json:"secretKey"`
		ServiceAccountJSON string `json:"serviceAccountJson"`
		Notes              string `json:"notes"`
	}
	if err := decodeJSON(w, r, &b, 256*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	provider := strings.ToLower(strings.TrimSpace(b.Provider))
	if provider != "aws" && provider != "aliyun" && provider != "tencent" && provider != "gcp" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "仅支持配置 AWS (EC2)、阿里云 (ECS)、腾讯云 (CVM/轻量) 或 Google Cloud (GCP) 云账号凭据"})
		return
	}
	name := strings.TrimSpace(b.Name)
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请填写云账号配置名称"})
		return
	}
	region := strings.ToLower(strings.TrimSpace(b.Region))
	if region == "" && provider == "gcp" {
		region = "all"
	}
	if !cloud.ValidateCloudRegion(provider, region) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("无效的 %s 区域格式", strings.ToUpper(provider))})
		return
	}
	zone := strings.ToLower(strings.TrimSpace(b.Zone))
	if zone != "" && provider == "gcp" && !cloud.IsValidGCPZone(zone) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的 GCP Zone 格式（例如 asia-east1-b）"})
		return
	}

	var projectID, clientEmail string
	if provider == "gcp" {
		parsed, err := cloud.ParseGCPServiceAccountJSON(b.ServiceAccountJSON)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		projectID = parsed.ProjectID
		clientEmail = parsed.ClientEmail
	} else {
		if strings.TrimSpace(b.AccessKeyID) == "" || strings.TrimSpace(b.SecretKey) == "" {
			if provider == "tencent" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请填写完整的腾讯云 SecretId 与 SecretKey"})
			} else {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请填写完整的 AccessKey ID 与 AccessKey Secret"})
			}
			return
		}
	}

	created, err := s.store.CreateCloudAccount(store.StoredCloudAccount{
		Name:        name,
		Provider:    provider,
		Region:      region,
		Zone:        zone,
		ProjectID:   projectID,
		ClientEmail: clientEmail,
		Status:      "unverified",
		Notes:       strings.TrimSpace(b.Notes),
	}, store.CloudAccountSecrets{
		AccessKeyID:        strings.TrimSpace(b.AccessKeyID),
		SecretKey:          strings.TrimSpace(b.SecretKey),
		ServiceAccountJSON: strings.TrimSpace(b.ServiceAccountJSON),
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "cloud",
		Severity: "info",
		Action:   "CLOUD_ACCOUNT_CREATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s/%s)", created.Name, strings.ToUpper(provider), region),
		Details:  fmt.Sprintf("Added %s API account", strings.ToUpper(provider)),
	})
	writeJSON(w, http.StatusCreated, created.ToPublic())
}

func (s *Server) handleUpdateCloudAccount(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	existing, ok := s.store.GetCloudAccount(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cloud account not found"})
		return
	}
	var b struct {
		Name               *string `json:"name"`
		Region             *string `json:"region"`
		Zone               *string `json:"zone"`
		AccessKeyID        *string `json:"accessKeyId"`
		SecretKey          *string `json:"secretKey"`
		ServiceAccountJSON *string `json:"serviceAccountJson"`
		Notes              *string `json:"notes"`
	}
	if err := decodeJSON(w, r, &b, 256*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}

	if b.Region != nil && !cloud.ValidateCloudRegion(existing.Provider, *b.Region) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("无效的 %s 区域格式", strings.ToUpper(existing.Provider))})
		return
	}
	if b.Zone != nil && strings.TrimSpace(*b.Zone) != "" && existing.Provider == "gcp" && !cloud.IsValidGCPZone(*b.Zone) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的 GCP Zone 格式（例如 asia-east1-b）"})
		return
	}

	var secrets *store.CloudAccountSecrets
	var nextProj, nextEmail string
	if existing.Provider == "gcp" && b.ServiceAccountJSON != nil && strings.TrimSpace(*b.ServiceAccountJSON) != "" {
		parsed, err := cloud.ParseGCPServiceAccountJSON(*b.ServiceAccountJSON)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		nextProj = parsed.ProjectID
		nextEmail = parsed.ClientEmail
		secrets = &store.CloudAccountSecrets{ServiceAccountJSON: strings.TrimSpace(*b.ServiceAccountJSON)}
	} else if existing.Provider != "gcp" && (b.AccessKeyID != nil || b.SecretKey != nil) {
		sec := store.CloudAccountSecrets{}
		if b.AccessKeyID != nil {
			sec.AccessKeyID = strings.TrimSpace(*b.AccessKeyID)
		}
		if b.SecretKey != nil {
			sec.SecretKey = strings.TrimSpace(*b.SecretKey)
		}
		secrets = &sec
	}

	updated, err := s.store.UpdateCloudAccount(id, secrets, func(a *store.StoredCloudAccount) error {
		if b.Name != nil && strings.TrimSpace(*b.Name) != "" {
			a.Name = strings.TrimSpace(*b.Name)
		}
		if b.Region != nil {
			a.Region = strings.ToLower(strings.TrimSpace(*b.Region))
		}
		if b.Zone != nil {
			a.Zone = strings.ToLower(strings.TrimSpace(*b.Zone))
		}
		if b.Notes != nil {
			a.Notes = strings.TrimSpace(*b.Notes)
		}
		if nextProj != "" {
			a.ProjectID = nextProj
		}
		if nextEmail != "" {
			a.ClientEmail = nextEmail
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "cloud",
		Severity: "info",
		Action:   "CLOUD_ACCOUNT_UPDATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s/%s)", updated.Name, strings.ToUpper(updated.Provider), updated.Region),
		Details:  "Updated cloud API account credentials/settings",
	})
	writeJSON(w, http.StatusOK, updated.ToPublic())
}

func (s *Server) handleDeleteCloudAccount(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	removed, ok, err := s.store.DeleteCloudAccount(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cloud account not found"})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "cloud",
		Severity: "warning",
		Action:   "CLOUD_ACCOUNT_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", removed.Name, strings.ToUpper(removed.Provider)),
		Details:  "Removed cloud API account",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTestCloudAccount(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	account, ok := s.store.GetCloudAccount(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cloud account not found"})
		return
	}
	secrets := s.store.GetCloudAccountSecrets(account.ID)
	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	count, err := cloud.TestCloudAccount(ctx, account, secrets)
	now := time.Now().UTC().Format(time.RFC3339)

	updated, _ := s.store.UpdateCloudAccount(account.ID, nil, func(a *store.StoredCloudAccount) error {
		a.LastCheckedAt = now
		if err != nil {
			a.Status = "error"
		} else {
			a.Status = "active"
			a.InstanceCount = count
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": err.Error(), "account": updated.ToPublic()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "instanceCount": count, "account": updated.ToPublic()})
}

func (s *Server) handleCloudAccountInstances(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	account, ok := s.store.GetCloudAccount(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cloud account not found"})
		return
	}
	secrets := s.store.GetCloudAccountSecrets(account.ID)
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	instances, err := cloud.ListCloudAccountInstances(ctx, account, secrets)
	now := time.Now().UTC().Format(time.RFC3339)
	if err != nil {
		_, _ = s.store.UpdateCloudAccount(account.ID, nil, func(a *store.StoredCloudAccount) error {
			a.Status = "error"
			a.LastCheckedAt = now
			return nil
		})
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "instances": []any{}, "error": err.Error()})
		return
	}

	imported := make(map[string]string)
	for _, h := range s.store.ListCloudHosts() {
		if h.InstanceID != "" {
			imported[h.Provider+":"+strings.TrimSpace(h.InstanceID)] = h.ID
		}
	}
	for i := range instances {
		if hid, exists := imported[instances[i].Provider+":"+strings.TrimSpace(instances[i].InstanceID)]; exists {
			instances[i].AlreadyImported = true
			instances[i].ImportedHostID = hid
		}
	}

	_, _ = s.store.UpdateCloudAccount(account.ID, nil, func(a *store.StoredCloudAccount) error {
		a.InstanceCount = len(instances)
		a.Status = "active"
		a.LastCheckedAt = now
		return nil
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":        true,
		"accountId": account.ID,
		"provider":  account.Provider,
		"region":    account.Region,
		"instances": instances,
	})
}

// ==================== Multi-Cloud Hosts & IP Lifecycle ====================

func (s *Server) handleListCloudHosts(w http.ResponseWriter, _ *http.Request) {
	hosts := s.store.ListCloudHosts()
	out := make([]store.CloudHostPublic, 0, len(hosts))
	for _, h := range hosts {
		out = append(out, h.ToPublic())
	}
	writeJSON(w, http.StatusOK, out)
}

func (s *Server) handleCreateCloudHost(w http.ResponseWriter, r *http.Request) {
	var b struct {
		Name                         string   `json:"name"`
		GroupName                    string   `json:"groupName"`
		Provider                     string   `json:"provider"`
		Region                       string   `json:"region"`
		InstanceID                   string   `json:"instanceId"`
		Architecture                 string   `json:"architecture"`
		Specs                        string   `json:"specs"`
		IPv4                         string   `json:"ipv4"`
		IPv6List                     []string `json:"ipv6List"`
		SSHPort                      int      `json:"sshPort"`
		SSHUser                      string   `json:"sshUser"`
		LinkedDnsRuleID              string   `json:"linkedDnsRuleId"`
		OciProfileID                 string   `json:"ociProfileId"`
		OciVnicID                    string   `json:"ociVnicId"`
		OciPrimaryPrivateIPID        string   `json:"ociPrimaryPrivateIpId"`
		OciLifecycleState            string   `json:"ociLifecycleState"`
		AvailabilityDomain           string   `json:"availabilityDomain"`
		CloudAccountID               string   `json:"cloudAccountId"`
		CloudZone                    string   `json:"cloudZone"`
		CloudNetworkInterfaceID      string   `json:"cloudNetworkInterfaceId"`
		CloudEipAllocationID         string   `json:"cloudEipAllocationId"`
		CloudAllocationAssociationID string   `json:"cloudAllocationAssociationId"`
		Status                       string   `json:"status"`
		Notes                        string   `json:"notes"`
		APISecret                    string   `json:"apiSecret"`
	}
	if err := decodeJSON(w, r, &b, 128*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if strings.TrimSpace(b.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Host name is required"})
		return
	}
	provider := strings.ToLower(nonEmpty(b.Provider, "oracle"))
	if !store.IsManagedProvider(provider) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "本项目仅保留支持 API 实控管理的云主机（Oracle OCI / AWS EC2 / 阿里云 ECS / GCP）"})
		return
	}
	ipv4 := strings.TrimSpace(b.IPv4)
	if ipv4 != "" && !isValidIPv4(ipv4) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid IPv4 address format"})
		return
	}

	cleanInstID := strings.TrimSpace(b.InstanceID)
	resolvedRegion := strings.TrimSpace(b.Region)
	defaultGroup := "默认分组"
	var ociProfileID, cloudAccountID string

	if provider == "oracle" {
		prof, ok := s.store.GetOciProfile(strings.TrimSpace(b.OciProfileID))
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请关联已配置的 Oracle OCI 区域凭据，或使用「从云端导入实例」自动添加。"})
			return
		}
		if !cloud.IsValidOCID(cleanInstID) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请提供有效的 OCI 实例 OCID。"})
			return
		}
		ociProfileID = prof.ID
		resolvedRegion = nonEmpty(resolvedRegion, prof.Region)
		defaultGroup = nonEmpty(prof.Name, nonEmpty(prof.Region, "默认分组"))
	} else {
		acct, ok := s.store.GetCloudAccount(strings.TrimSpace(b.CloudAccountID))
		if !ok || acct.Provider != provider {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("请关联已配置的 %s 云账号凭据。", strings.ToUpper(provider))})
			return
		}
		if !cloud.IsValidCloudInstanceID(cleanInstID) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("请提供有效的 %s 实例 ID。", strings.ToUpper(provider))})
			return
		}
		cloudAccountID = acct.ID
		resolvedRegion = nonEmpty(resolvedRegion, acct.Region)
		defaultGroup = nonEmpty(acct.Name, nonEmpty(acct.Region, "默认分组"))
	}

	if _, dup := s.store.FindCloudHostByInstance(provider, cleanInstID); dup {
		writeJSON(w, http.StatusConflict, map[string]any{"error": "该实例已添加，不能重复添加 (Instance already exists)"})
		return
	}

	arch := "x86_64"
	if b.Architecture == "arm64" {
		arch = "arm64"
	}
	sshPort := b.SSHPort
	if sshPort < 1 || sshPort > 65535 {
		sshPort = 22
	}
	now := time.Now().UTC().Format(time.RFC3339)

	host, err := s.store.CreateCloudHost(store.StoredCloudHost{
		Name:                         strings.TrimSpace(b.Name),
		GroupName:                    nonEmpty(b.GroupName, defaultGroup),
		Provider:                     provider,
		Region:                       resolvedRegion,
		InstanceID:                   cleanInstID,
		Architecture:                 arch,
		Specs:                        strings.TrimSpace(b.Specs),
		IPv4:                         ipv4,
		IPv6List:                     store.SanitizeIPv6List(b.IPv6List),
		SSHPort:                      sshPort,
		SSHUser:                      nonEmpty(b.SSHUser, "ubuntu"),
		LinkedDnsRuleID:              strings.TrimSpace(b.LinkedDnsRuleID),
		OciProfileID:                 ociProfileID,
		OciVnicID:                    strings.TrimSpace(b.OciVnicID),
		OciPrimaryPrivateIPID:        strings.TrimSpace(b.OciPrimaryPrivateIPID),
		OciLifecycleState:            strings.TrimSpace(b.OciLifecycleState),
		AvailabilityDomain:           strings.TrimSpace(b.AvailabilityDomain),
		CloudAccountID:               cloudAccountID,
		CloudZone:                    strings.TrimSpace(b.CloudZone),
		CloudNetworkInterfaceID:      strings.TrimSpace(b.CloudNetworkInterfaceID),
		CloudEipAllocationID:         strings.TrimSpace(b.CloudEipAllocationID),
		CloudAllocationAssociationID: strings.TrimSpace(b.CloudAllocationAssociationID),
		Status:                       nonEmpty(b.Status, "online"),
		LastCheckedAt:                now,
		Notes:                        strings.TrimSpace(b.Notes),
	}, b.APISecret)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "cloud",
		Severity: "info",
		Action:   "CLOUD_HOST_CREATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s/%s/%s)", host.Name, strings.ToUpper(host.Provider), host.GroupName, host.Region),
		Details:  fmt.Sprintf("IPv4=%s, IPv6 count=%d", nonEmpty(host.IPv4, "none"), len(host.IPv6List)),
	})
	writeJSON(w, http.StatusCreated, host.ToPublic())
}

func (s *Server) handleImportOciHosts(w http.ResponseWriter, r *http.Request) {
	var b struct {
		ProfileID string `json:"profileId"`
		GroupName string `json:"groupName"`
		Instances []struct {
			InstanceID         string               `json:"instanceId"`
			DisplayName        string               `json:"displayName"`
			Name               string               `json:"name"`
			Region             string               `json:"region"`
			Architecture       string               `json:"architecture"`
			Specs              string               `json:"specs"`
			Shape              string               `json:"shape"`
			PublicIP           string               `json:"publicIp"`
			IPv4               string               `json:"ipv4"`
			IPv6List           []string             `json:"ipv6List"`
			LifecycleState     string               `json:"lifecycleState"`
			VnicID             string               `json:"vnicId"`
			PrimaryPrivateIPID string               `json:"primaryPrivateIpId"`
			PublicIPID         string               `json:"publicIpId"`
			PublicIPLifetime   string               `json:"publicIpLifetime"`
			IPv6Entries        []store.OciIPv6Entry `json:"ipv6Entries"`
			AvailabilityDomain string               `json:"availabilityDomain"`
		} `json:"instances"`
	}
	if err := decodeJSON(w, r, &b, 512*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	profile, ok := s.store.GetOciProfile(strings.TrimSpace(b.ProfileID))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "OCI profile not found"})
		return
	}
	if s.store.GetOciPrivateKey(profile.ID) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "OCI profile has no private key configured"})
		return
	}
	if len(b.Instances) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "No instances selected to import"})
		return
	}

	groupName := nonEmpty(b.GroupName, nonEmpty(profile.Name, nonEmpty(profile.Region, "默认分组")))
	now := time.Now().UTC().Format(time.RFC3339)
	added := make([]store.CloudHostPublic, 0, len(b.Instances))
	skipped := 0

	for _, it := range b.Instances {
		instID := strings.TrimSpace(it.InstanceID)
		if !cloud.IsValidOCID(instID) {
			skipped++
			continue
		}
		if _, dup := s.store.FindCloudHostByInstance("oracle", instID); dup {
			skipped++
			continue
		}
		v4 := strings.TrimSpace(nonEmpty(it.PublicIP, it.IPv4))
		if !isValidIPv4(v4) {
			v4 = ""
		}
		state := strings.ToUpper(nonEmpty(it.LifecycleState, "RUNNING"))
		arch := "x86_64"
		if it.Architecture == "arm64" {
			arch = "arm64"
		}
		host, err := s.store.CreateCloudHost(store.StoredCloudHost{
			Name:                  nonEmpty(it.DisplayName, nonEmpty(it.Name, instID)),
			GroupName:             groupName,
			Provider:              "oracle",
			Region:                nonEmpty(it.Region, profile.Region),
			InstanceID:            instID,
			Architecture:          arch,
			Specs:                 nonEmpty(it.Specs, nonEmpty(it.Shape, "OCI Compute")),
			IPv4:                  v4,
			IPv6List:              store.SanitizeIPv6List(it.IPv6List),
			SSHPort:               22,
			SSHUser:               "ubuntu",
			OciProfileID:          profile.ID,
			OciVnicID:             strings.TrimSpace(it.VnicID),
			OciPrimaryPrivateIPID: strings.TrimSpace(it.PrimaryPrivateIPID),
			OciPublicIPID:         strings.TrimSpace(it.PublicIPID),
			OciPublicIPLifetime:   strings.TrimSpace(it.PublicIPLifetime),
			OciIPv6Entries:        it.IPv6Entries,
			OciLifecycleState:     state,
			AvailabilityDomain:    strings.TrimSpace(it.AvailabilityDomain),
			Status:                cloud.MapOciStateToHostStatus(state),
			LastCheckedAt:         now,
		}, "")
		if err == nil {
			added = append(added, host.ToPublic())
		}
	}

	if len(added) > 0 {
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "cloud",
			Severity: "success",
			Action:   "CLOUD_HOSTS_IMPORTED_OCI",
			Actor:    actorFromRequest(r),
			IP:       clientIP(r),
			Target:   fmt.Sprintf("%s (%s) -> %s", profile.Name, profile.Region, groupName),
			Details:  fmt.Sprintf("Imported %d OCI instance(s), skipped %d duplicate(s)", len(added), skipped),
		})
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":              true,
		"added":           added,
		"skippedCount":    skipped,
		"monitorsCreated": 0,
	})
}

func (s *Server) handleImportCloudHosts(w http.ResponseWriter, r *http.Request) {
	var b struct {
		AccountID string `json:"accountId"`
		GroupName string `json:"groupName"`
		Instances []struct {
			InstanceID         string   `json:"instanceId"`
			DisplayName        string   `json:"displayName"`
			Name               string   `json:"name"`
			Region             string   `json:"region"`
			Zone               string   `json:"zone"`
			Architecture       string   `json:"architecture"`
			Specs              string   `json:"specs"`
			Shape              string   `json:"shape"`
			PublicIP           string   `json:"publicIp"`
			IPv4               string   `json:"ipv4"`
			IPv6List           []string `json:"ipv6List"`
			LifecycleState     string   `json:"lifecycleState"`
			NetworkInterfaceID string   `json:"networkInterfaceId"`
			EipAllocationID    string   `json:"eipAllocationId"`
			EipAssociationID   string   `json:"eipAssociationId"`
		} `json:"instances"`
	}
	if err := decodeJSON(w, r, &b, 512*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	account, ok := s.store.GetCloudAccount(strings.TrimSpace(b.AccountID))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cloud account not found"})
		return
	}
	secrets := s.store.GetCloudAccountSecrets(account.ID)
	hasCreds := secrets.AccessKeyID != "" && secrets.SecretKey != ""
	if account.Provider == "gcp" {
		hasCreds = secrets.ServiceAccountJSON != ""
	}
	if !hasCreds {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("%s 云账号未配置有效凭据", strings.ToUpper(account.Provider))})
		return
	}
	if len(b.Instances) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "No instances selected to import"})
		return
	}

	groupName := nonEmpty(b.GroupName, nonEmpty(account.Name, nonEmpty(account.Region, "默认分组")))
	now := time.Now().UTC().Format(time.RFC3339)
	added := make([]store.CloudHostPublic, 0, len(b.Instances))
	skipped := 0

	for _, it := range b.Instances {
		instID := strings.TrimSpace(it.InstanceID)
		if !cloud.IsValidCloudInstanceID(instID) {
			skipped++
			continue
		}
		if _, dup := s.store.FindCloudHostByInstance(account.Provider, instID); dup {
			skipped++
			continue
		}
		v4 := strings.TrimSpace(nonEmpty(it.PublicIP, it.IPv4))
		if !isValidIPv4(v4) {
			v4 = ""
		}
		state := strings.ToUpper(nonEmpty(it.LifecycleState, "RUNNING"))
		arch := "x86_64"
		if it.Architecture == "arm64" {
			arch = "arm64"
		}
		sshUser := "ubuntu"
		if account.Provider == "aliyun" {
			sshUser = "root"
		}
		host, err := s.store.CreateCloudHost(store.StoredCloudHost{
			Name:                         nonEmpty(it.DisplayName, nonEmpty(it.Name, instID)),
			GroupName:                    groupName,
			Provider:                     account.Provider,
			Region:                       nonEmpty(it.Region, account.Region),
			InstanceID:                   instID,
			Architecture:                 arch,
			Specs:                        nonEmpty(it.Specs, nonEmpty(it.Shape, strings.ToUpper(account.Provider))),
			IPv4:                         v4,
			IPv6List:                     store.SanitizeIPv6List(it.IPv6List),
			SSHPort:                      22,
			SSHUser:                      sshUser,
			OciLifecycleState:            state,
			CloudAccountID:               account.ID,
			CloudZone:                    nonEmpty(it.Zone, account.Zone),
			CloudNetworkInterfaceID:      strings.TrimSpace(it.NetworkInterfaceID),
			CloudEipAllocationID:         strings.TrimSpace(it.EipAllocationID),
			CloudAllocationAssociationID: strings.TrimSpace(it.EipAssociationID),
			Status:                       cloud.MapCloudStateToHostStatus(state),
			LastCheckedAt:                now,
		}, "")
		if err == nil {
			added = append(added, host.ToPublic())
		}
	}

	if len(added) > 0 {
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "cloud",
			Severity: "success",
			Action:   "CLOUD_HOSTS_IMPORTED",
			Actor:    actorFromRequest(r),
			IP:       clientIP(r),
			Target:   fmt.Sprintf("%s (%s/%s) -> %s", account.Name, strings.ToUpper(account.Provider), account.Region, groupName),
			Details:  fmt.Sprintf("Imported %d %s instance(s), skipped %d duplicate(s)", len(added), strings.ToUpper(account.Provider), skipped),
		})
	}
	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":              true,
		"added":           added,
		"skippedCount":    skipped,
		"monitorsCreated": 0,
	})
}

func (s *Server) handleSyncAllClouds(w http.ResponseWriter, r *http.Request) {
	allProfiles := s.store.ListOciProfiles()
	readyOci := make([]store.StoredOciProfile, 0)
	for _, p := range allProfiles {
		if s.store.GetOciPrivateKey(p.ID) != "" {
			readyOci = append(readyOci, p)
		}
	}
	allAccts := s.store.ListCloudAccounts()
	readyAccts := make([]store.StoredCloudAccount, 0)
	for _, a := range allAccts {
		sec := s.store.GetCloudAccountSecrets(a.ID)
		if (a.Provider == "gcp" && sec.ServiceAccountJSON != "") || (a.Provider != "gcp" && sec.AccessKeyID != "" && sec.SecretKey != "") {
			readyAccts = append(readyAccts, a)
		}
	}
	if len(readyOci) == 0 && len(readyAccts) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "尚未配置任何可用云凭据（OCI 私钥或 AWS / 阿里云 / 腾讯云 / GCP 账号），请先添加云账号凭据。"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 60*time.Second)
	defer cancel()
	now := time.Now().UTC().Format(time.RFC3339)
	imported, updated := 0, 0
	errs := make([]string, 0)

	for _, profile := range readyOci {
		pem := s.store.GetOciPrivateKey(profile.ID)
		discovered, err := cloud.ListOciInstancesDetailed(ctx, profile, pem)
		if err != nil {
			errs = append(errs, fmt.Sprintf("OCI %s (%s): %s", profile.Name, profile.Region, err.Error()))
			continue
		}
		_, _ = s.store.UpdateOciProfile(profile.ID, func(p *store.StoredOciProfile) error {
			p.InstanceCount = len(discovered)
			p.Status = "active"
			p.LastCheckedAt = now
			return nil
		})
		for _, inst := range discovered {
			v4 := inst.PublicIP
			if !isValidIPv4(v4) {
				v4 = ""
			}
			v6 := store.SanitizeIPv6List(inst.IPv6List)
			st := strings.ToUpper(nonEmpty(inst.LifecycleState, "RUNNING"))
			if existing, ok := s.store.FindCloudHostByInstance("oracle", inst.InstanceID); ok {
				_, _ = s.store.UpdateCloudHost(existing.ID, func(h *store.StoredCloudHost) error {
					h.OciProfileID = profile.ID
					h.Region = profile.Region
					h.Specs = nonEmpty(inst.Specs, h.Specs)
					h.Architecture = inst.Architecture
					h.IPv4 = v4
					h.IPv6List = v6
					h.OciVnicID = nonEmpty(inst.VnicID, h.OciVnicID)
					h.OciPrimaryPrivateIPID = nonEmpty(inst.PrimaryPrivateIPID, h.OciPrimaryPrivateIPID)
					h.OciPublicIPID = inst.PublicIPID
					h.OciPublicIPLifetime = inst.PublicIPLifetime
					h.OciIPv6Entries = inst.IPv6Entries
					h.OciLifecycleState = st
					h.AvailabilityDomain = nonEmpty(inst.AvailabilityDomain, h.AvailabilityDomain)
					h.Status = cloud.MapOciStateToHostStatus(st)
					h.LastCheckedAt = now
					return nil
				})
				updated++
			} else {
				_, _ = s.store.CreateCloudHost(store.StoredCloudHost{
					Name:                  nonEmpty(inst.DisplayName, inst.InstanceID),
					GroupName:             nonEmpty(profile.Name, nonEmpty(profile.Region, "默认分组")),
					Provider:              "oracle",
					Region:                profile.Region,
					InstanceID:            inst.InstanceID,
					Architecture:          inst.Architecture,
					Specs:                 nonEmpty(inst.Specs, "OCI Compute"),
					IPv4:                  v4,
					IPv6List:              v6,
					SSHPort:               22,
					SSHUser:               "ubuntu",
					OciProfileID:          profile.ID,
					OciVnicID:             inst.VnicID,
					OciPrimaryPrivateIPID: inst.PrimaryPrivateIPID,
					OciPublicIPID:         inst.PublicIPID,
					OciPublicIPLifetime:   inst.PublicIPLifetime,
					OciIPv6Entries:        inst.IPv6Entries,
					OciLifecycleState:     st,
					AvailabilityDomain:    inst.AvailabilityDomain,
					Status:                cloud.MapOciStateToHostStatus(st),
					LastCheckedAt:         now,
				}, "")
				imported++
			}
		}
	}

	for _, acct := range readyAccts {
		sec := s.store.GetCloudAccountSecrets(acct.ID)
		discovered, err := cloud.ListCloudAccountInstances(ctx, acct, sec)
		if err != nil {
			_, _ = s.store.UpdateCloudAccount(acct.ID, nil, func(a *store.StoredCloudAccount) error {
				a.Status = "error"
				a.LastCheckedAt = now
				return nil
			})
			errs = append(errs, fmt.Sprintf("%s %s: %s", strings.ToUpper(acct.Provider), acct.Name, err.Error()))
			continue
		}
		_, _ = s.store.UpdateCloudAccount(acct.ID, nil, func(a *store.StoredCloudAccount) error {
			a.InstanceCount = len(discovered)
			a.Status = "active"
			a.LastCheckedAt = now
			return nil
		})
		for _, inst := range discovered {
			v4 := inst.PublicIP
			if !isValidIPv4(v4) {
				v4 = ""
			}
			v6 := store.SanitizeIPv6List(inst.IPv6List)
			st := strings.ToUpper(nonEmpty(inst.LifecycleState, "RUNNING"))
			if existing, ok := s.store.FindCloudHostByInstance(acct.Provider, inst.InstanceID); ok {
				_, _ = s.store.UpdateCloudHost(existing.ID, func(h *store.StoredCloudHost) error {
					h.CloudAccountID = acct.ID
					h.Region = nonEmpty(inst.Region, acct.Region)
					h.CloudZone = nonEmpty(inst.Zone, h.CloudZone)
					h.Specs = nonEmpty(inst.Specs, h.Specs)
					h.Architecture = inst.Architecture
					h.IPv4 = v4
					h.IPv6List = v6
					h.CloudNetworkInterfaceID = nonEmpty(inst.NetworkInterfaceID, h.CloudNetworkInterfaceID)
					h.CloudEipAllocationID = inst.EipAllocationID
					h.CloudAllocationAssociationID = inst.EipAssociationID
					h.OciLifecycleState = st
					h.Status = cloud.MapCloudStateToHostStatus(st)
					h.LastCheckedAt = now
					return nil
				})
				updated++
			} else {
				sshUser := "ubuntu"
				if acct.Provider == "aliyun" {
					sshUser = "root"
				}
				_, _ = s.store.CreateCloudHost(store.StoredCloudHost{
					Name:                         nonEmpty(inst.DisplayName, inst.InstanceID),
					GroupName:                    nonEmpty(acct.Name, nonEmpty(acct.Region, "默认分组")),
					Provider:                     acct.Provider,
					Region:                       nonEmpty(inst.Region, acct.Region),
					InstanceID:                   inst.InstanceID,
					Architecture:                 inst.Architecture,
					Specs:                        nonEmpty(inst.Specs, strings.ToUpper(acct.Provider)),
					IPv4:                         v4,
					IPv6List:                     v6,
					SSHPort:                      22,
					SSHUser:                      sshUser,
					OciLifecycleState:            st,
					CloudAccountID:               acct.ID,
					CloudZone:                    nonEmpty(inst.Zone, acct.Zone),
					CloudNetworkInterfaceID:      inst.NetworkInterfaceID,
					CloudEipAllocationID:         inst.EipAllocationID,
					CloudAllocationAssociationID: inst.EipAssociationID,
					Status:                       cloud.MapCloudStateToHostStatus(st),
					LastCheckedAt:                now,
				}, "")
				imported++
			}
		}
	}

	totalSources := len(readyOci) + len(readyAccts)
	sev := "success"
	if len(errs) > 0 {
		sev = "warning"
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "cloud",
		Severity: sev,
		Action:   "CLOUD_HOSTS_SYNC_ALL",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%d cloud account(s)/region(s)", totalSources),
		Details:  fmt.Sprintf("Imported %d, refreshed %d", imported, updated),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"profilesScanned": totalSources,
		"importedCount":   imported,
		"updatedCount":    updated,
		"errors":          errs,
	})
}

func (s *Server) handleUpdateCloudHost(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var b struct {
		Name            *string `json:"name"`
		GroupName       *string `json:"groupName"`
		SSHPort         *int    `json:"sshPort"`
		SSHUser         *string `json:"sshUser"`
		LinkedDnsRuleID *string `json:"linkedDnsRuleId"`
		Notes           *string `json:"notes"`
	}
	if err := decodeJSON(w, r, &b, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	updated, err := s.store.UpdateCloudHost(id, func(h *store.StoredCloudHost) error {
		if b.Name != nil && strings.TrimSpace(*b.Name) != "" {
			h.Name = strings.TrimSpace(*b.Name)
		}
		if b.GroupName != nil {
			h.GroupName = nonEmpty(*b.GroupName, "默认分组")
		}
		if b.SSHPort != nil {
			h.SSHPort = clampRange(*b.SSHPort, 1, 65535)
		}
		if b.SSHUser != nil {
			h.SSHUser = nonEmpty(*b.SSHUser, "ubuntu")
		}
		if b.LinkedDnsRuleID != nil {
			h.LinkedDnsRuleID = strings.TrimSpace(*b.LinkedDnsRuleID)
		}
		if b.Notes != nil {
			h.Notes = strings.TrimSpace(*b.Notes)
		}
		return nil
	})
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cloud host not found"})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "cloud",
		Severity: "info",
		Action:   "CLOUD_HOST_UPDATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s/%s)", updated.Name, strings.ToUpper(updated.Provider), nonEmpty(updated.GroupName, "默认分组")),
		Details:  fmt.Sprintf("Updated cloud host metadata (SSH %s@:%d)", updated.SSHUser, updated.SSHPort),
	})
	writeJSON(w, http.StatusOK, updated.ToPublic())
}

func (s *Server) handleDeleteCloudHost(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	removed, ok, err := s.store.DeleteCloudHost(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cloud host not found"})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "cloud",
		Severity: "warning",
		Action:   "CLOUD_HOST_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", removed.Name, removed.Provider),
		Details:  "Removed cloud host from inventory",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRefreshCloudHostStatus(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	host, ok := s.store.GetCloudHost(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cloud host not found"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	ociRefreshed := false
	var ociErr string

	if host.Provider == "oracle" && host.OciProfileID != "" && cloud.IsValidOCID(host.InstanceID) {
		if prof, found := s.store.GetOciProfile(host.OciProfileID); found {
			if pem := s.store.GetOciPrivateKey(prof.ID); pem != "" {
				if det, err := cloud.GetOciInstanceDetail(ctx, prof, pem, host.InstanceID, host.OciVnicID); err == nil {
					ociRefreshed = true
					if det.LifecycleState != "" {
						host.OciLifecycleState = det.LifecycleState
						host.Status = cloud.MapOciStateToHostStatus(det.LifecycleState)
					}
					if det.Specs != "" {
						host.Specs = det.Specs
					}
					if det.AvailabilityDomain != "" {
						host.AvailabilityDomain = det.AvailabilityDomain
					}
					if det.VnicID != "" {
						host.OciVnicID = det.VnicID
					}
					if det.PrimaryPrivateIPID != "" {
						host.OciPrimaryPrivateIPID = det.PrimaryPrivateIPID
					}
					if det.PublicIPPresent {
						host.IPv4 = det.PublicIP
					}
					host.OciPublicIPID = det.PublicIPID
					host.OciPublicIPLifetime = det.PublicIPLifetime
					if det.IPv6List != nil {
						host.IPv6List = det.IPv6List
					}
					if det.IPv6Entries != nil {
						host.OciIPv6Entries = det.IPv6Entries
					}
				} else {
					ociErr = err.Error()
				}
			}
		}
	} else if (host.Provider == "aws" || host.Provider == "aliyun" || host.Provider == "tencent" || host.Provider == "gcp") && host.CloudAccountID != "" {
		if acct, found := s.store.GetCloudAccount(host.CloudAccountID); found {
			sec := s.store.GetCloudAccountSecrets(acct.ID)
			if det, err := cloud.GetCloudHostDetail(ctx, acct, sec, host); err == nil {
				ociRefreshed = true
				if det.LifecycleState != "" {
					host.OciLifecycleState = det.LifecycleState
					host.Status = cloud.MapCloudStateToHostStatus(det.LifecycleState)
				}
				if det.Specs != "" {
					host.Specs = det.Specs
				}
				if det.Zone != "" {
					host.CloudZone = det.Zone
				}
				if det.NetworkInterfaceID != "" {
					host.CloudNetworkInterfaceID = det.NetworkInterfaceID
				}
				if det.PublicIPPresent {
					host.IPv4 = det.PublicIP
				}
				host.CloudEipAllocationID = det.EipAllocationID
				host.CloudAllocationAssociationID = det.EipAssociationID
				if det.IPv6List != nil {
					host.IPv6List = det.IPv6List
				}
			} else {
				ociErr = err.Error()
			}
		}
	}

	targetAddr := host.IPv4
	if targetAddr == "" && len(host.IPv6List) > 0 {
		targetAddr = host.IPv6List[0]
	}
	var probe *cloud.TCPProbeResult
	if targetAddr != "" {
		p := cloud.ProbeTCP(targetAddr, host.SSHPort, 4500*time.Millisecond)
		probe = &p
		lat := p.LatencyMs
		host.LastLatencyMs = &lat
		host.LastProbeMessage = p.Message
		if !ociRefreshed {
			switch p.Status {
			case "up":
				host.Status = "online"
			case "degraded":
				host.Status = "degraded"
			default:
				host.Status = "offline"
			}
		} else if host.OciLifecycleState == "RUNNING" && p.Status == "down" {
			host.Status = "degraded"
		}
	}

	now := time.Now().UTC().Format(time.RFC3339)
	updated, _ := s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
		*h = host
		h.LastCheckedAt = now
		return nil
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"host":         updated.ToPublic(),
		"ociRefreshed": ociRefreshed,
		"ociError":     ociErr,
		"probe":        probe,
		"monitor":      nil,
	})
}

func (s *Server) handleCloudHostMonitorProbe(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	host, ok := s.store.GetCloudHost(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cloud host not found"})
		return
	}
	targetAddr := host.IPv4
	if targetAddr == "" && len(host.IPv6List) > 0 {
		targetAddr = host.IPv6List[0]
	}
	if targetAddr == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "该实例暂无可探测的公网 IPv4/IPv6 地址"})
		return
	}
	p := cloud.ProbeTCP(targetAddr, host.SSHPort, 5000*time.Millisecond)
	lat := p.LatencyMs
	updated, _ := s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
		h.LastLatencyMs = &lat
		h.LastProbeMessage = p.Message
		h.LastCheckedAt = p.Timestamp
		return nil
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":   true,
		"host": updated.ToPublic(),
		"monitor": map[string]any{
			"id":            "mon-" + crypto.RandomHex(4),
			"name":          fmt.Sprintf("%s (TCP :%d)", updated.Name, updated.SSHPort),
			"type":          "tcp",
			"target":        targetAddr,
			"port":          updated.SSHPort,
			"status":        p.Status,
			"lastLatencyMs": p.LatencyMs,
			"lastMessage":   p.Message,
			"lastCheckedAt": p.Timestamp,
		},
	})
}

func (s *Server) handleCloudHostPower(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	host, ok := s.store.GetCloudHost(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cloud host not found"})
		return
	}
	var body struct {
		Action string `json:"action"`
	}
	if err := decodeJSON(w, r, &body, 16*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	action := strings.ToUpper(strings.TrimSpace(body.Action))
	switch action {
	case "SOFTRESET", "RESET", "START", "SOFTSTOP", "STOP":
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid power action (allowed: SOFTRESET, RESET, START, SOFTSTOP, STOP)"})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 25*time.Second)
	defer cancel()
	pTag := strings.ToUpper(host.Provider)
	var nextState string
	var actErr error

	if host.Provider == "oracle" {
		prof, found := s.store.GetOciProfile(host.OciProfileID)
		pem := ""
		if found {
			pem = s.store.GetOciPrivateKey(prof.ID)
		}
		if !found || pem == "" || !cloud.IsValidOCID(host.InstanceID) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "关联的 OCI 凭据不存在或未配置私钥 PEM"})
			return
		}
		nextState, actErr = cloud.OciInstancePowerAction(ctx, prof, pem, host.InstanceID, action)
	} else {
		acct, found := s.store.GetCloudAccount(host.CloudAccountID)
		if !found {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("该 %s 主机未关联云账号凭据", pTag)})
			return
		}
		sec := s.store.GetCloudAccountSecrets(acct.ID)
		nextState, actErr = cloud.CloudHostPowerAction(ctx, acct, sec, host, action)
	}

	if actErr != nil {
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "cloud",
			Severity: "error",
			Action:   "CLOUD_INSTANCE_" + action + "_FAILED",
			Actor:    actorFromRequest(r),
			IP:       clientIP(r),
			Target:   fmt.Sprintf("%s (%s/%s)", host.Name, pTag, host.Region),
			Details:  actErr.Error(),
		})
		writeJSON(w, http.StatusBadGateway, map[string]any{"ok": false, "error": actErr.Error()})
		return
	}

	now := time.Now().UTC().Format(time.RFC3339)
	updated, _ := s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
		if nextState != "" {
			h.OciLifecycleState = nextState
		}
		if action == "SOFTRESET" || action == "RESET" {
			h.Status = "provisioning"
		} else if h.Provider == "oracle" {
			h.Status = cloud.MapOciStateToHostStatus(nextState)
		} else {
			h.Status = cloud.MapCloudStateToHostStatus(nextState)
		}
		h.LastCheckedAt = now
		return nil
	})

	sev := "success"
	if action == "RESET" || action == "STOP" {
		sev = "warning"
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "cloud",
		Severity: sev,
		Action:   "CLOUD_INSTANCE_" + action,
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s/%s)", updated.Name, pTag, updated.Region),
		Details:  fmt.Sprintf("Executed %s %s on %s -> state=%s", pTag, action, updated.InstanceID, nonEmpty(updated.OciLifecycleState, "PENDING")),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":             true,
		"action":         action,
		"lifecycleState": updated.OciLifecycleState,
		"host":           updated.ToPublic(),
	})
}

func (s *Server) resolveHostOciContext(ctx context.Context, host *store.StoredCloudHost) (store.StoredOciProfile, string, int, string) {
	if host.OciProfileID == "" || !cloud.IsValidOCID(host.InstanceID) {
		return store.StoredOciProfile{}, "", http.StatusBadRequest, "该 Oracle 主机未关联有效的 OCI 凭据与实例 OCID"
	}
	prof, found := s.store.GetOciProfile(host.OciProfileID)
	if !found {
		return store.StoredOciProfile{}, "", http.StatusBadRequest, "关联的 OCI 凭据不存在"
	}
	pem := s.store.GetOciPrivateKey(prof.ID)
	if pem == "" {
		return store.StoredOciProfile{}, "", http.StatusBadRequest, "关联的 OCI 凭据未配置私钥 PEM"
	}
	if host.Region != "" && cloud.IsValidOciRegion(host.Region) && !strings.EqualFold(host.Region, prof.Region) {
		prof.Region = strings.ToLower(strings.TrimSpace(host.Region))
	}
	if host.OciVnicID == "" || host.OciPrimaryPrivateIPID == "" {
		det, err := cloud.GetOciInstanceDetail(ctx, prof, pem, host.InstanceID, host.OciVnicID)
		if err != nil || det.VnicID == "" || det.PrimaryPrivateIPID == "" {
			msg := "无法从 OCI 获取该实例的主 VNIC 与主私有 IP 信息"
			if err != nil {
				msg = err.Error()
			}
			return store.StoredOciProfile{}, "", http.StatusBadGateway, msg
		}
		host.OciVnicID = det.VnicID
		host.OciPrimaryPrivateIPID = det.PrimaryPrivateIPID
		if det.PublicIPPresent {
			host.IPv4 = det.PublicIP
		}
		host.OciPublicIPID = det.PublicIPID
		host.OciPublicIPLifetime = det.PublicIPLifetime
		if det.IPv6List != nil {
			host.IPv6List = det.IPv6List
		}
		if det.IPv6Entries != nil {
			host.OciIPv6Entries = det.IPv6Entries
		}
		_, _ = s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
			*h = *host
			return nil
		})
	}
	return prof, pem, http.StatusOK, ""
}

func (s *Server) resolveHostExternalCloud(host store.StoredCloudHost) (store.StoredCloudAccount, store.CloudAccountSecrets, int, string) {
	pTag := strings.ToUpper(host.Provider)
	if host.CloudAccountID == "" {
		return store.StoredCloudAccount{}, store.CloudAccountSecrets{}, http.StatusBadRequest, fmt.Sprintf("该 %s 主机未关联云账号凭据", pTag)
	}
	acct, ok := s.store.GetCloudAccount(host.CloudAccountID)
	if !ok {
		return store.StoredCloudAccount{}, store.CloudAccountSecrets{}, http.StatusBadRequest, fmt.Sprintf("关联的 %s 云账号凭据已被删除", pTag)
	}
	sec := s.store.GetCloudAccountSecrets(acct.ID)
	ready := sec.AccessKeyID != "" && sec.SecretKey != ""
	if acct.Provider == "gcp" {
		ready = sec.ServiceAccountJSON != ""
	}
	if !ready {
		return store.StoredCloudAccount{}, store.CloudAccountSecrets{}, http.StatusBadRequest, fmt.Sprintf("关联的 %s 云账号尚未保存完整 API 凭据", pTag)
	}
	return acct, sec, http.StatusOK, ""
}

func (s *Server) handleCloudHostIPv6Prefix(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	host, ok := s.store.GetCloudHost(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cloud host not found"})
		return
	}
	fallbackPrefix := ""
	if len(host.IPv6List) > 0 {
		fallbackPrefix = cloud.ExtractIPv6Slash64Prefix(host.IPv6List[0])
	}
	if host.Provider == "oracle" {
		ctx, cancel := context.WithTimeout(r.Context(), 20*time.Second)
		defer cancel()
		prof, pem, code, _ := s.resolveHostOciContext(ctx, &host)
		if code == http.StatusOK {
			if info, err := cloud.OciGetVnicIPv6SubnetInfo(ctx, prof, pem, host.OciVnicID); err == nil && (info.Prefix != "" || info.PrimaryCIDR != "") {
				source := "existing_ipv6"
				if info.PrimaryCIDR != "" {
					source = "oci_subnet"
				}
				writeJSON(w, http.StatusOK, map[string]any{
					"ok":     true,
					"cidr":   info.PrimaryCIDR,
					"cidrs":  info.CIDRs,
					"prefix": nonEmpty(info.Prefix, fallbackPrefix),
					"source": source,
				})
				return
			}
		}
	}
	cidrs := []string{}
	cidr := ""
	source := "none"
	if fallbackPrefix != "" {
		cidr = fallbackPrefix + "/64"
		cidrs = []string{cidr}
		source = "existing_ipv6"
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":     true,
		"cidr":   cidr,
		"cidrs":  cidrs,
		"prefix": fallbackPrefix,
		"source": source,
	})
}

func (s *Server) handleCloudHostIPAdd(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	host, ok := s.store.GetCloudHost(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cloud host not found"})
		return
	}
	var body struct {
		Version string `json:"version"`
		Address string `json:"address"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if body.Version != "ipv4" && body.Version != "ipv6" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": `Specify version: "ipv4" or "ipv6"`})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	actor := actorFromRequest(r)
	ip := clientIP(r)

	if host.Provider == "oracle" {
		prof, pem, code, errMsg := s.resolveHostOciContext(ctx, &host)
		if code != http.StatusOK {
			writeJSON(w, code, map[string]any{"error": errMsg})
			return
		}
		if body.Version == "ipv4" {
			if host.IPv4 != "" {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("当前实例已有公网 IPv4 (%s)，请点击换 IPv4 或先删除旧 IPv4", host.IPv4)})
				return
			}
			newIP, pubID, lifetime, err := cloud.OciAllocatePublicIPv4(ctx, prof, pem, host.OciPrimaryPrivateIPID)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
				return
			}
			updated, _ := s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
				h.IPv4 = newIP
				h.OciPublicIPID = pubID
				h.OciPublicIPLifetime = lifetime
				return nil
			})
			dnsReport := s.cascadeHostIPsToDomain(ctx, updated, actor, ip, true, "")
			s.store.AppendAudit(store.AuditLogEntry{
				Category: "ip",
				Severity: "success",
				Action:   "HOST_OCI_IPV4_ADDED",
				Actor:    actor,
				IP:       ip,
				Target:   updated.Name,
				Details:  fmt.Sprintf("Allocated OCI Ephemeral IPv4 %s (%s)", newIP, pubID),
			})
			writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "version": "ipv4", "address": newIP, "host": updated.ToPublic(), "dnsReport": dnsReport})
			return
		}

		v6ID, newV6, err := cloud.OciAddIPv6ToVnic(ctx, prof, pem, host.OciVnicID, strings.TrimSpace(body.Address))
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		updated, _ := s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
			exists := false
			for _, a := range h.IPv6List {
				if cloud.SameIPv6(a, newV6) {
					exists = true
					break
				}
			}
			if !exists {
				h.IPv6List = append(h.IPv6List, newV6)
			}
			nextEntries := make([]store.OciIPv6Entry, 0, len(h.OciIPv6Entries)+1)
			for _, e := range h.OciIPv6Entries {
				if !cloud.SameIPv6(e.IPAddress, newV6) {
					nextEntries = append(nextEntries, e)
				}
			}
			nextEntries = append(nextEntries, store.OciIPv6Entry{ID: v6ID, IPAddress: newV6})
			h.OciIPv6Entries = nextEntries
			return nil
		})
		dnsReport := s.cascadeHostIPsToDomain(ctx, updated, actor, ip, true, "")
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "ip",
			Severity: "success",
			Action:   "HOST_OCI_IPV6_ADDED",
			Actor:    actor,
			IP:       ip,
			Target:   updated.Name,
			Details:  fmt.Sprintf("Allocated OCI IPv6 %s (%s)", newV6, v6ID),
		})
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "version": "ipv6", "address": newV6, "host": updated.ToPublic(), "dnsReport": dnsReport})
		return
	}

	acct, sec, code, errMsg := s.resolveHostExternalCloud(host)
	if code != http.StatusOK {
		writeJSON(w, code, map[string]any{"error": errMsg})
		return
	}
	pTag := strings.ToUpper(host.Provider)
	if body.Version == "ipv4" {
		if host.IPv4 != "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": fmt.Sprintf("当前 %s 实例已有公网 IPv4 (%s)，请点击「更换 IPv4」", pTag, host.IPv4)})
			return
		}
		newIP, allocID, assocID, err := cloud.CloudHostAddIPv4(ctx, acct, sec, host)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		updated, _ := s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
			h.IPv4 = newIP
			h.CloudEipAllocationID = allocID
			h.CloudAllocationAssociationID = assocID
			return nil
		})
		dnsReport := s.cascadeHostIPsToDomain(ctx, updated, actor, ip, true, "")
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "ip",
			Severity: "success",
			Action:   "HOST_CLOUD_IPV4_ADDED",
			Actor:    actor,
			IP:       ip,
			Target:   fmt.Sprintf("%s (%s)", updated.Name, pTag),
			Details:  fmt.Sprintf("Allocated %s IPv4 %s", pTag, newIP),
		})
		writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "version": "ipv4", "address": newIP, "host": updated.ToPublic(), "dnsReport": dnsReport})
		return
	}

	newV6, err := cloud.CloudHostAddIPv6(ctx, acct, sec, host, strings.TrimSpace(body.Address))
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	updated, _ := s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
		h.IPv6List = store.SanitizeIPv6List(append(h.IPv6List, newV6))
		return nil
	})
	dnsReport := s.cascadeHostIPsToDomain(ctx, updated, actor, ip, true, "")
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "ip",
		Severity: "success",
		Action:   "HOST_CLOUD_IPV6_ADDED",
		Actor:    actor,
		IP:       ip,
		Target:   fmt.Sprintf("%s (%s)", updated.Name, pTag),
		Details:  fmt.Sprintf("Allocated %s IPv6 %s", pTag, newV6),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "version": "ipv6", "address": newV6, "host": updated.ToPublic(), "dnsReport": dnsReport})
}

func (s *Server) handleCloudHostIPSwap(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	host, ok := s.store.GetCloudHost(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cloud host not found"})
		return
	}
	var body struct {
		Version       string `json:"version"`
		Address       string `json:"address"`
		OciResourceID string `json:"ociResourceId"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if body.Version != "ipv4" && body.Version != "ipv6" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": `Specify version: "ipv4" or "ipv6"`})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 45*time.Second)
	defer cancel()
	actor := actorFromRequest(r)
	ip := clientIP(r)

	if host.Provider == "oracle" {
		prof, pem, code, errMsg := s.resolveHostOciContext(ctx, &host)
		if code != http.StatusOK {
			writeJSON(w, code, map[string]any{"error": errMsg})
			return
		}
		if body.Version == "ipv4" {
			oldIP, newIP, pubID, lifetime, err := cloud.OciSwapPublicIPv4(ctx, prof, pem, host.OciPrimaryPrivateIPID)
			if err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
				return
			}
			updated, _ := s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
				h.IPv4 = newIP
				h.OciPublicIPID = pubID
				h.OciPublicIPLifetime = lifetime
				return nil
			})
			dnsReport := s.cascadeHostIPsToDomain(ctx, updated, actor, ip, true, "")
			s.store.AppendAudit(store.AuditLogEntry{
				Category: "ip",
				Severity: "success",
				Action:   "HOST_OCI_IPV4_SWAPPED",
				Actor:    actor,
				IP:       ip,
				Target:   updated.Name,
				Details:  fmt.Sprintf("Swapped OCI IPv4 %s -> %s", nonEmpty(oldIP, "none"), newIP),
			})
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "oldAddress": oldIP, "newAddress": newIP, "host": updated.ToPublic(), "dnsReport": dnsReport})
			return
		}

		oldAddr := strings.TrimSpace(body.Address)
		oldV6ID := strings.TrimSpace(body.OciResourceID)
		if oldV6ID == "" {
			for _, e := range host.OciIPv6Entries {
				if cloud.SameIPv6(e.IPAddress, oldAddr) {
					oldV6ID = e.ID
					break
				}
			}
		}
		if oldV6ID == "" {
			lookup := cloud.OciFindIPv6ResourceID(ctx, prof, pem, host.OciVnicID, oldAddr)
			if lookup.IPv6ID != "" {
				oldV6ID = lookup.IPv6ID
			} else if lookup.IsPrefixOnly {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": fmt.Sprintf("地址 %s 属于 VNIC 绑定的 IPv6 前缀网段，无法单独切换", oldAddr)})
				return
			} else {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": fmt.Sprintf("未在 OCI VNIC 上找到 %s 对应的 IPv6 资源 ID，请先点击「检测」同步最新状态", oldAddr)})
				return
			}
		}

		newV6ID, newV6, err := cloud.OciAddIPv6ToVnic(ctx, prof, pem, host.OciVnicID, "")
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		if err := cloud.OciDeleteIPv6(ctx, prof, pem, oldV6ID); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": fmt.Sprintf("新 IPv6 (%s) 已创建，但删除旧 IPv6 失败：%s", newV6, err.Error())})
			return
		}
		updated, _ := s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
			replaced := false
			for i, a := range h.IPv6List {
				if cloud.SameIPv6(a, oldAddr) {
					h.IPv6List[i] = newV6
					replaced = true
				}
			}
			if !replaced {
				h.IPv6List = append(h.IPv6List, newV6)
			}
			nextEntries := make([]store.OciIPv6Entry, 0, len(h.OciIPv6Entries)+1)
			for _, e := range h.OciIPv6Entries {
				if e.ID != oldV6ID && !cloud.SameIPv6(e.IPAddress, oldAddr) {
					nextEntries = append(nextEntries, e)
				}
			}
			nextEntries = append(nextEntries, store.OciIPv6Entry{ID: newV6ID, IPAddress: newV6})
			h.OciIPv6Entries = nextEntries
			return nil
		})
		dnsReport := s.cascadeHostIPsToDomain(ctx, updated, actor, ip, true, "")
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "ip",
			Severity: "success",
			Action:   "HOST_OCI_IPV6_SWAPPED",
			Actor:    actor,
			IP:       ip,
			Target:   updated.Name,
			Details:  fmt.Sprintf("Swapped OCI IPv6 %s -> %s", oldAddr, newV6),
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "oldAddress": oldAddr, "newAddress": newV6, "host": updated.ToPublic(), "dnsReport": dnsReport})
		return
	}

	acct, sec, code, errMsg := s.resolveHostExternalCloud(host)
	if code != http.StatusOK {
		writeJSON(w, code, map[string]any{"error": errMsg})
		return
	}
	pTag := strings.ToUpper(host.Provider)
	if body.Version == "ipv4" {
		oldIP, newIP, allocID, assocID, err := cloud.CloudHostSwapIPv4(ctx, acct, sec, host)
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		updated, _ := s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
			h.IPv4 = newIP
			h.CloudEipAllocationID = allocID
			h.CloudAllocationAssociationID = assocID
			return nil
		})
		dnsReport := s.cascadeHostIPsToDomain(ctx, updated, actor, ip, true, "")
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "ip",
			Severity: "success",
			Action:   "HOST_CLOUD_IPV4_SWAPPED",
			Actor:    actor,
			IP:       ip,
			Target:   fmt.Sprintf("%s (%s)", updated.Name, pTag),
			Details:  fmt.Sprintf("Swapped %s IPv4 %s -> %s", pTag, nonEmpty(oldIP, "none"), newIP),
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "oldAddress": oldIP, "newAddress": newIP, "host": updated.ToPublic(), "dnsReport": dnsReport})
		return
	}

	oldAddr := strings.TrimSpace(body.Address)
	if oldAddr == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "缺少待更换的原 IPv6 地址"})
		return
	}
	var newV6 string
	if acct.Provider == "gcp" {
		if err := cloud.CloudHostDeleteIPv6(ctx, acct, sec, host, oldAddr); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		var err error
		newV6, err = cloud.CloudHostAddIPv6(ctx, acct, sec, host, "")
		if err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		updated, _ := s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
			h.IPv6List = []string{newV6}
			return nil
		})
		dnsReport := s.cascadeHostIPsToDomain(ctx, updated, actor, ip, true, "")
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "ip",
			Severity: "success",
			Action:   "HOST_CLOUD_IPV6_SWAPPED",
			Actor:    actor,
			IP:       ip,
			Target:   fmt.Sprintf("%s (%s)", updated.Name, pTag),
			Details:  fmt.Sprintf("Swapped %s IPv6 %s -> %s", pTag, oldAddr, newV6),
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "oldAddress": oldAddr, "newAddress": newV6, "host": updated.ToPublic(), "dnsReport": dnsReport})
		return
	}

	newV6, err := cloud.CloudHostAddIPv6(ctx, acct, sec, host, "")
	if err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	if err := cloud.CloudHostDeleteIPv6(ctx, acct, sec, host, oldAddr); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": fmt.Sprintf("新 IPv6 (%s) 已创建，但删除旧 IPv6 失败：%s", newV6, err.Error())})
		return
	}
	updated, _ := s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
		next := make([]string, 0, len(h.IPv6List)+1)
		replaced := false
		for _, a := range h.IPv6List {
			if cloud.SameIPv6(a, oldAddr) {
				next = append(next, newV6)
				replaced = true
			} else {
				next = append(next, a)
			}
		}
		if !replaced {
			next = append(next, newV6)
		}
		h.IPv6List = next
		return nil
	})
	dnsReport := s.cascadeHostIPsToDomain(ctx, updated, actor, ip, true, "")
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "ip",
		Severity: "success",
		Action:   "HOST_CLOUD_IPV6_SWAPPED",
		Actor:    actor,
		IP:       ip,
		Target:   fmt.Sprintf("%s (%s)", updated.Name, pTag),
		Details:  fmt.Sprintf("Swapped %s IPv6 %s -> %s", pTag, oldAddr, newV6),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "oldAddress": oldAddr, "newAddress": newV6, "host": updated.ToPublic(), "dnsReport": dnsReport})
}

func (s *Server) handleCloudHostIPDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	host, ok := s.store.GetCloudHost(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cloud host not found"})
		return
	}
	var body struct {
		Version       string `json:"version"`
		Address       string `json:"address"`
		OciResourceID string `json:"ociResourceId"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	addr := strings.TrimSpace(body.Address)
	if (body.Version != "ipv4" && body.Version != "ipv6") || addr == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": `Version ("ipv4" or "ipv6") and address are required`})
		return
	}

	ctx, cancel := context.WithTimeout(r.Context(), 35*time.Second)
	defer cancel()
	actor := actorFromRequest(r)
	ip := clientIP(r)

	if host.Provider == "oracle" {
		prof, pem, code, errMsg := s.resolveHostOciContext(ctx, &host)
		if code != http.StatusOK {
			writeJSON(w, code, map[string]any{"error": errMsg})
			return
		}
		if body.Version == "ipv4" {
			pubID := nonEmpty(body.OciResourceID, host.OciPublicIPID)
			lifetime := host.OciPublicIPLifetime
			if pubID == "" {
				if vnic, err := cloud.InspectOciVnicIPs(ctx, prof, pem, host.OciVnicID); err == nil && vnic != nil {
					pubID = vnic.PublicIPID
					lifetime = vnic.PublicIPLifetime
				}
			}
			if pubID == "" {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": "未在 OCI VNIC 上找到该公网 IPv4 的资源 ID，请先点击检测刷新状态"})
				return
			}
			if err := cloud.OciDeletePublicIPv4(ctx, prof, pem, pubID, lifetime); err != nil {
				writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
				return
			}
			updated, _ := s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
				h.IPv4 = ""
				h.OciPublicIPID = ""
				h.OciPublicIPLifetime = ""
				return nil
			})
			dnsReport := s.cascadeHostIPsToDomain(ctx, updated, actor, ip, true, "")
			s.store.AppendAudit(store.AuditLogEntry{
				Category: "ip",
				Severity: "warning",
				Action:   "HOST_OCI_IPV4_DELETED",
				Actor:    actor,
				IP:       ip,
				Target:   updated.Name,
				Details:  fmt.Sprintf("Released OCI Public IPv4 %s (%s)", addr, pubID),
			})
			writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deletedAddress": addr, "host": updated.ToPublic(), "dnsReport": dnsReport})
			return
		}

		v6ID := strings.TrimSpace(body.OciResourceID)
		if v6ID == "" {
			for _, e := range host.OciIPv6Entries {
				if cloud.SameIPv6(e.IPAddress, addr) {
					v6ID = e.ID
					break
				}
			}
		}
		if v6ID == "" {
			lookup := cloud.OciFindIPv6ResourceID(ctx, prof, pem, host.OciVnicID, addr)
			if lookup.IPv6ID != "" {
				v6ID = lookup.IPv6ID
			} else {
				writeJSON(w, http.StatusNotFound, map[string]any{"error": fmt.Sprintf("未在 OCI VNIC 上找到 %s 对应的 IPv6 资源 ID，请先点击「检测」同步最新状态", addr)})
				return
			}
		}
		if err := cloud.OciDeleteIPv6(ctx, prof, pem, v6ID); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		updated, _ := s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
			nextV6 := make([]string, 0, len(h.IPv6List))
			for _, a := range h.IPv6List {
				if !cloud.SameIPv6(a, addr) {
					nextV6 = append(nextV6, a)
				}
			}
			h.IPv6List = nextV6
			nextEntries := make([]store.OciIPv6Entry, 0, len(h.OciIPv6Entries))
			for _, e := range h.OciIPv6Entries {
				if e.ID != v6ID && !cloud.SameIPv6(e.IPAddress, addr) {
					nextEntries = append(nextEntries, e)
				}
			}
			h.OciIPv6Entries = nextEntries
			return nil
		})
		dnsReport := s.cascadeHostIPsToDomain(ctx, updated, actor, ip, true, "")
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "ip",
			Severity: "warning",
			Action:   "HOST_OCI_IPV6_DELETED",
			Actor:    actor,
			IP:       ip,
			Target:   updated.Name,
			Details:  fmt.Sprintf("Deleted OCI IPv6 %s (%s)", addr, v6ID),
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deletedAddress": addr, "host": updated.ToPublic(), "dnsReport": dnsReport})
		return
	}

	acct, sec, code, errMsg := s.resolveHostExternalCloud(host)
	if code != http.StatusOK {
		writeJSON(w, code, map[string]any{"error": errMsg})
		return
	}
	pTag := strings.ToUpper(host.Provider)
	if body.Version == "ipv4" {
		if err := cloud.CloudHostDeleteIPv4(ctx, acct, sec, host); err != nil {
			writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
			return
		}
		updated, _ := s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
			h.IPv4 = ""
			h.CloudEipAllocationID = ""
			h.CloudAllocationAssociationID = ""
			return nil
		})
		dnsReport := s.cascadeHostIPsToDomain(ctx, updated, actor, ip, true, "")
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "ip",
			Severity: "warning",
			Action:   "HOST_CLOUD_IPV4_DELETED",
			Actor:    actor,
			IP:       ip,
			Target:   fmt.Sprintf("%s (%s)", updated.Name, pTag),
			Details:  fmt.Sprintf("Released %s Public IPv4 %s", pTag, addr),
		})
		writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deletedAddress": addr, "host": updated.ToPublic(), "dnsReport": dnsReport})
		return
	}

	if err := cloud.CloudHostDeleteIPv6(ctx, acct, sec, host, addr); err != nil {
		writeJSON(w, http.StatusBadGateway, map[string]any{"error": err.Error()})
		return
	}
	updated, _ := s.store.UpdateCloudHost(host.ID, func(h *store.StoredCloudHost) error {
		next := make([]string, 0, len(h.IPv6List))
		for _, a := range h.IPv6List {
			if !cloud.SameIPv6(a, addr) {
				next = append(next, a)
			}
		}
		h.IPv6List = next
		return nil
	})
	dnsReport := s.cascadeHostIPsToDomain(ctx, updated, actor, ip, true, "")
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "ip",
		Severity: "warning",
		Action:   "HOST_CLOUD_IPV6_DELETED",
		Actor:    actor,
		IP:       ip,
		Target:   fmt.Sprintf("%s (%s)", updated.Name, pTag),
		Details:  fmt.Sprintf("Deleted %s IPv6 %s", pTag, addr),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deletedAddress": addr, "host": updated.ToPublic(), "dnsReport": dnsReport})
}
