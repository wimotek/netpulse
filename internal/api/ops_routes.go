package api

import (
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/wimotek/netpulse/internal/backup"
	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/mcp"
	"github.com/wimotek/netpulse/internal/notifier"
	"github.com/wimotek/netpulse/internal/redisclient"
	"github.com/wimotek/netpulse/internal/scheduler"
	"github.com/wimotek/netpulse/internal/store"
)

func (s *Server) registerPublicMcpRoutes(r chi.Router) {
	r.Post("/api/mcp", s.handleMcpRPC)
	r.Get("/api/mcp", s.handleMcpDiscovery)
}

func (s *Server) registerOpsRoutes(pr chi.Router) {
	// ---- Notification Channels ----
	// GET is allowed for authenticated users so monitor/ops forms can populate channel selectors; mutations require notifications:write.
	pr.Get("/api/notifications/channels", s.handleListNotificationChannels)
	pr.With(s.requirePerm("notifications", "write")).Post("/api/notifications/channels", s.handleCreateNotificationChannel)
	pr.With(s.requirePerm("notifications", "write")).Put("/api/notifications/channels/{id}", s.handleUpdateNotificationChannel)
	pr.With(s.requirePerm("notifications", "write")).Delete("/api/notifications/channels/{id}", s.handleDeleteNotificationChannel)
	pr.With(s.requirePerm("notifications", "write")).Post("/api/notifications/channels/{id}/test", s.handleTestNotificationChannel)

	// ---- Event Notification Center ----
	pr.With(s.requirePerm("ops", "read")).Get("/api/events/meta", s.handleEventMeta)
	pr.With(s.requirePerm("ops", "read")).Get("/api/events/stats", s.handleEventStats)
	pr.With(s.requirePerm("ops", "read")).Get("/api/events/rules", s.handleListEventRules)
	pr.With(s.requirePerm("ops", "write")).Post("/api/events/rules", s.handleCreateEventRule)
	pr.With(s.requirePerm("ops", "write")).Put("/api/events/rules/{id}", s.handleUpdateEventRule)
	pr.With(s.requirePerm("ops", "write")).Delete("/api/events/rules/{id}", s.handleDeleteEventRule)
	pr.With(s.requirePerm("ops", "write")).Put("/api/events/routing", s.handleUpdateEventRouting)
	pr.With(s.requirePerm("ops", "read")).Get("/api/events/history", s.handleListEventHistory)
	pr.With(s.requirePerm("ops", "write")).Post("/api/events/history/{id}/ack", s.handleAckEvent)
	pr.With(s.requirePerm("ops", "write")).Post("/api/events/history/ack-all", s.handleAckAllEvents)
	pr.With(s.requirePerm("ops", "write")).Delete("/api/events/history", s.handleClearEventHistory)
	pr.With(s.requirePerm("ops", "write")).Post("/api/events/emit", s.handleManualEmitEvent)

	// ---- Service Availability Monitors ----
	pr.With(s.requirePerm("monitors", "read")).Get("/api/monitors", s.handleListMonitors)
	pr.With(s.requirePerm("monitors", "write")).Post("/api/monitors", s.handleCreateMonitor)
	pr.With(s.requirePerm("monitors", "write")).Put("/api/monitors/{id}", s.handleUpdateMonitor)
	pr.With(s.requirePerm("monitors", "write")).Delete("/api/monitors/{id}", s.handleDeleteMonitor)
	pr.With(s.requirePerm("monitors", "write")).Post("/api/monitors/{id}/check", s.handleCheckMonitor)
	pr.With(s.requirePerm("monitors", "write")).Post("/api/monitors/check-all", s.handleCheckAllMonitors)

	// ---- Cron Scheduler ----
	pr.With(s.requirePerm("ops", "read")).Get("/api/cron/jobs", s.handleListCronJobs)
	pr.With(s.requirePerm("ops", "write")).Post("/api/cron/jobs", s.handleCreateCronJob)
	pr.With(s.requirePerm("ops", "write")).Put("/api/cron/jobs/{id}", s.handleUpdateCronJob)
	pr.With(s.requirePerm("ops", "write")).Delete("/api/cron/jobs/{id}", s.handleDeleteCronJob)
	pr.With(s.requirePerm("ops", "write")).Post("/api/cron/jobs/{id}/run", s.handleRunCronJob)

	// ---- Optional Redis Backend ----
	pr.With(s.requirePerm("security", "read")).Get("/api/system/redis/config", s.handleGetRedisConfig)
	pr.With(s.requireAdmin).Put("/api/system/redis/config", s.handleUpdateRedisConfig)
	pr.With(s.requireAdmin).Post("/api/system/redis/test", s.handleTestRedis)
	pr.With(s.requireAdmin).Post("/api/system/redis/flush-cache", s.handleFlushRedisCache)

	// ---- System Global SMTP Configuration ----
	pr.With(s.requirePerm("security", "read")).Get("/api/system/smtp/config", s.handleGetSMTPConfig)
	pr.With(s.requireAdmin).Put("/api/system/smtp/config", s.handleUpdateSMTPConfig)
	pr.With(s.requireAdmin).Post("/api/system/smtp/test", s.handleTestSMTPConfig)

	// ---- Data Migration & Backup Manager ----
	pr.With(s.requirePerm("security", "read")).Get("/api/backups/scopes", s.handleBackupScopes)
	pr.With(s.requirePerm("security", "read")).Get("/api/backups/archives", s.handleListBackupArchives)
	pr.With(s.requireAdmin).Post("/api/backups/create", s.handleCreateBackup)
	pr.With(s.requireAdmin).Get("/api/backups/archives/{id}/download", s.handleDownloadBackup)
	pr.With(s.requireAdmin).Delete("/api/backups/archives/{id}", s.handleDeleteBackup)
	pr.With(s.requireAdmin).Post("/api/backups/inspect", s.handleInspectBackup)
	pr.With(s.requireAdmin).Post("/api/backups/restore", s.handleRestoreBackup)
	pr.With(s.requirePerm("security", "read")).Get("/api/backups/settings", s.handleGetBackupSettings)
	pr.With(s.requireAdmin).Put("/api/backups/settings", s.handleUpdateBackupSettings)
	pr.With(s.requireAdmin).Post("/api/backups/settings/test-dir", s.handleTestBackupDir)
	pr.With(s.requirePerm("security", "read")).Get("/api/backups/schedules", s.handleListBackupSchedules)
	pr.With(s.requireAdmin).Post("/api/backups/schedules", s.handleCreateBackupSchedule)
	pr.With(s.requireAdmin).Put("/api/backups/schedules/{id}", s.handleUpdateBackupSchedule)
	pr.With(s.requireAdmin).Delete("/api/backups/schedules/{id}", s.handleDeleteBackupSchedule)
	pr.With(s.requireAdmin).Post("/api/backups/schedules/{id}/run", s.handleRunBackupSchedule)

	// ---- Control-Plane Dual-Mode Database (SQLite3 / MySQL / JSON) ----
	pr.With(s.requirePerm("security", "read")).Get("/api/system/database/status", s.handleGetDatabaseStatus)
	pr.With(s.requireAdmin).Post("/api/system/database/backup", s.handleCreateDatabaseSnapshot)

	// ---- MCP Admin & Playground ----
	pr.With(s.requirePerm("mcp", "read")).Get("/api/mcp/info", s.handleMcpInfo)
	pr.With(s.requirePerm("mcp", "write")).Post("/api/mcp/playground", s.handleMcpPlayground)
	pr.With(s.requirePerm("mcp", "read")).Get("/api/mcp/tokens", s.handleListMcpTokens)
	pr.With(s.requirePerm("mcp", "write")).Post("/api/mcp/tokens", s.handleCreateMcpToken)
	pr.With(s.requirePerm("mcp", "write")).Put("/api/mcp/tokens/{id}", s.handleUpdateMcpToken)
	pr.With(s.requirePerm("mcp", "write")).Delete("/api/mcp/tokens/{id}", s.handleDeleteMcpToken)
	pr.With(s.requirePerm("mcp", "read")).Get("/api/mcp/logs", s.handleListMcpLogs)
	pr.With(s.requirePerm("mcp", "write")).Delete("/api/mcp/logs", s.handleClearMcpLogs)
}

// ==================== Notification Channels ====================

func (s *Server) handleListNotificationChannels(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"channels": s.store.ListNotificationChannels()})
}

func (s *Server) handleCreateNotificationChannel(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name       string   `json:"name"`
		Type       string   `json:"type"`
		Enabled    *bool    `json:"enabled"`
		Events     []string `json:"events"`
		SMTPHost   string   `json:"smtpHost"`
		SMTPPort   int      `json:"smtpPort"`
		SMTPSecure bool     `json:"smtpSecure"`
		SMTPUser   string   `json:"smtpUser"`
		EmailFrom  string   `json:"emailFrom"`
		EmailTo    string   `json:"emailTo"`
		Target     string   `json:"target"`
		Secret     string   `json:"secret"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	chType := strings.ToLower(strings.TrimSpace(body.Type))
	if strings.TrimSpace(body.Name) == "" || chType == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "name and type are required"})
		return
	}
	if chType == "serverchan" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Server酱渠道已移除，请改用 Wimotek/Notify"})
		return
	}
	if chType == "notify" {
		if strings.TrimSpace(body.Target) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请填写 Notify Base URL"})
			return
		}
		if strings.TrimSpace(body.Secret) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请填写 Push SendKey"})
			return
		}
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	if chType == "email" && enabled && !s.store.IsSMTPReady() {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "全局 SMTP 邮件服务尚未启用或配置不完整，请先在「系统与审计 → 设置 → SMTP 邮件」中完成配置后再启用"})
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	ch := store.StoredNotificationChannel{
		ID:         "ntf-" + crypto.RandomHex(5),
		Name:       strings.TrimSpace(body.Name),
		Type:       chType,
		Enabled:    enabled,
		Events:     body.Events,
		SMTPHost:   strings.TrimSpace(body.SMTPHost),
		SMTPPort:   body.SMTPPort,
		SMTPSecure: body.SMTPSecure,
		SMTPUser:   strings.TrimSpace(body.SMTPUser),
		EmailFrom:  strings.TrimSpace(body.EmailFrom),
		EmailTo:    strings.TrimSpace(body.EmailTo),
		Target:     strings.TrimSpace(body.Target),
		CreatedAt:  now,
		UpdatedAt:  now,
	}
	if chType == "email" {
		ch.SMTPHost = ""
		ch.SMTPPort = 0
		ch.SMTPSecure = false
		ch.SMTPUser = ""
		ch.EmailFrom = ""
	}
	var secPtr *string
	if body.Secret != "" {
		secPtr = &body.Secret
	}
	if err := s.store.SaveNotificationChannel(ch, secPtr); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	saved, _ := s.store.GetNotificationChannel(ch.ID)
	writeJSON(w, http.StatusCreated, map[string]any{"channel": saved.ToPublic()})
}

func (s *Server) handleUpdateNotificationChannel(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	ch, ok := s.store.GetNotificationChannel(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Notification channel not found"})
		return
	}
	var body struct {
		Name       *string  `json:"name"`
		Type       *string  `json:"type"`
		Enabled    *bool    `json:"enabled"`
		Events     []string `json:"events"`
		SMTPHost   *string  `json:"smtpHost"`
		SMTPPort   *int     `json:"smtpPort"`
		SMTPSecure *bool    `json:"smtpSecure"`
		SMTPUser   *string  `json:"smtpUser"`
		EmailFrom  *string  `json:"emailFrom"`
		EmailTo    *string  `json:"emailTo"`
		Target     *string  `json:"target"`
		Secret     *string  `json:"secret"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if body.Name != nil {
		ch.Name = strings.TrimSpace(*body.Name)
	}
	if body.Type != nil {
		nextType := strings.ToLower(strings.TrimSpace(*body.Type))
		if nextType == "serverchan" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Server酱渠道已移除，请改用 Wimotek/Notify"})
			return
		}
		ch.Type = nextType
	}
	if body.Enabled != nil {
		ch.Enabled = *body.Enabled
	}
	if ch.Type == "email" && ch.Enabled && !s.store.IsSMTPReady() {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "全局 SMTP 邮件服务尚未启用或配置不完整，请先在「系统与审计 → 设置 → SMTP 邮件」中完成配置后再启用"})
		return
	}
	if body.Events != nil {
		ch.Events = body.Events
	}
	if body.SMTPHost != nil {
		ch.SMTPHost = strings.TrimSpace(*body.SMTPHost)
	}
	if body.SMTPPort != nil {
		ch.SMTPPort = *body.SMTPPort
	}
	if body.SMTPSecure != nil {
		ch.SMTPSecure = *body.SMTPSecure
	}
	if body.SMTPUser != nil {
		ch.SMTPUser = strings.TrimSpace(*body.SMTPUser)
	}
	if body.EmailFrom != nil {
		ch.EmailFrom = strings.TrimSpace(*body.EmailFrom)
	}
	if body.EmailTo != nil {
		ch.EmailTo = strings.TrimSpace(*body.EmailTo)
	}
	if body.Target != nil {
		ch.Target = strings.TrimSpace(*body.Target)
	}
	if ch.Type == "notify" {
		if strings.TrimSpace(ch.Target) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请填写 Notify Base URL"})
			return
		}
		hasNewSecret := body.Secret != nil && strings.TrimSpace(*body.Secret) != ""
		if !hasNewSecret && strings.TrimSpace(ch.EncryptedSecret) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请填写 Push SendKey"})
			return
		}
	}
	if ch.Type == "email" {
		ch.SMTPHost = ""
		ch.SMTPPort = 0
		ch.SMTPSecure = false
		ch.SMTPUser = ""
		ch.EmailFrom = ""
	}
	ch.UpdatedAt = time.Now().UTC().Format(time.RFC3339)

	if err := s.store.SaveNotificationChannel(ch, body.Secret); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	saved, _ := s.store.GetNotificationChannel(ch.ID)
	writeJSON(w, http.StatusOK, map[string]any{"channel": saved.ToPublic()})
}

func (s *Server) handleDeleteNotificationChannel(w http.ResponseWriter, r *http.Request) {
	if !s.store.DeleteNotificationChannel(chi.URLParam(r, "id")) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Notification channel not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleTestNotificationChannel(w http.ResponseWriter, r *http.Request) {
	user, _ := r.Context().Value(ctxUserKey).(string)
	res := s.notifier.TestChannel(r.Context(), chi.URLParam(r, "id"), nonEmpty(user, "admin"), clientIP(r))
	status := http.StatusOK
	if !res.OK {
		status = http.StatusBadRequest
	}
	writeJSON(w, status, res)
}

// ==================== Event Notification Center ====================

func (s *Server) handleEventMeta(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"events":   notifier.EventCatalog,
		"channels": s.store.ListNotificationChannels(),
	})
}

func (s *Server) handleEventStats(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.notifier.EventCenterStats())
}

func (s *Server) handleListEventRules(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"rules": s.store.ListEventRules()})
}

func (s *Server) handleCreateEventRule(w http.ResponseWriter, r *http.Request) {
	var body store.SystemEventRule
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if strings.TrimSpace(body.Name) == "" || strings.TrimSpace(body.Event) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "name and event are required"})
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	body.ID = "evr-" + crypto.RandomHex(5)
	body.CreatedAt = now
	body.UpdatedAt = now
	if err := s.store.SaveEventRule(body); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"rule": body})
}

func (s *Server) handleUpdateEventRule(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var body store.SystemEventRule
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	body.ID = id
	body.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := s.store.SaveEventRule(body); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"rule": body})
}

func (s *Server) handleDeleteEventRule(w http.ResponseWriter, r *http.Request) {
	if !s.store.DeleteEventRule(chi.URLParam(r, "id")) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Event rule not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUpdateEventRouting(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Event      string   `json:"event"`
		ChannelIDs []string `json:"channelIds"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil || strings.TrimSpace(body.Event) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "event and channelIds are required"})
		return
	}
	if err := s.store.UpdateEventRouting(body.Event, body.ChannelIDs); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "channels": s.store.ListNotificationChannels()})
}

func (s *Server) handleListEventHistory(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	all := s.store.ListEventHistory()
	evFilter := strings.TrimSpace(q.Get("event"))
	sevFilter := strings.TrimSpace(q.Get("severity"))
	unackedOnly := q.Get("unacknowledged") == "true"
	limit, _ := strconv.Atoi(q.Get("limit"))
	if limit <= 0 || limit > 300 {
		limit = 100
	}

	out := make([]store.SystemEventRecord, 0, min(limit, len(all)))
	for _, rec := range all {
		if evFilter != "" && evFilter != "all" && rec.Event != evFilter {
			continue
		}
		if sevFilter != "" && sevFilter != "all" && rec.Severity != sevFilter {
			continue
		}
		if unackedOnly && rec.Acknowledged {
			continue
		}
		out = append(out, rec)
		if len(out) >= limit {
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"history": out,
		"stats":   s.notifier.EventCenterStats(),
	})
}

func (s *Server) handleAckEvent(w http.ResponseWriter, r *http.Request) {
	user, _ := r.Context().Value(ctxUserKey).(string)
	if !s.store.AckEventRecord(chi.URLParam(r, "id"), nonEmpty(user, "admin")) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Event record not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAckAllEvents(w http.ResponseWriter, r *http.Request) {
	user, _ := r.Context().Value(ctxUserKey).(string)
	n := s.store.AckAllEvents(nonEmpty(user, "admin"))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "count": n})
}

func (s *Server) handleClearEventHistory(w http.ResponseWriter, _ *http.Request) {
	n := s.store.ClearEventHistory()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cleared": n})
}

func (s *Server) handleManualEmitEvent(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Event      string   `json:"event"`
		Severity   string   `json:"severity"`
		Title      string   `json:"title"`
		Message    string   `json:"message"`
		ChannelIDs []string `json:"channelIds"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil || strings.TrimSpace(body.Title) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "event and title are required"})
		return
	}
	user, _ := r.Context().Value(ctxUserKey).(string)
	rec := s.notifier.EmitEvent(r.Context(), notifier.EmitInput{
		Event:      nonEmpty(body.Event, "monitor_down"),
		Severity:   body.Severity,
		Title:      body.Title,
		Message:    nonEmpty(body.Message, body.Title),
		Source:     "manual-test",
		Actor:      nonEmpty(user, "admin"),
		IP:         clientIP(r),
		ChannelIDs: body.ChannelIDs,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "record": rec})
}

// ==================== Monitors ====================

func (s *Server) handleListMonitors(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"monitors": s.store.ListMonitors()})
}

func (s *Server) handleCreateMonitor(w http.ResponseWriter, r *http.Request) {
	var body store.MonitorTarget
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if strings.TrimSpace(body.Name) == "" || strings.TrimSpace(body.Target) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "name and target are required"})
		return
	}
	now := time.Now().UTC().Format(time.RFC3339)
	body.ID = "mon-" + crypto.RandomHex(5)
	if body.Type == "" {
		body.Type = "https"
	}
	if body.IntervalSeconds < 15 {
		body.IntervalSeconds = 60
	}
	if body.TimeoutMs < 1000 {
		body.TimeoutMs = 5000
	}
	if body.FailureThreshold < 1 {
		body.FailureThreshold = 2
	}
	body.Status = "pending"
	body.UptimePercent = 100
	body.History = []store.MonitorCheckSample{}
	body.CreatedAt = now
	body.UpdatedAt = now
	if err := s.store.SaveMonitor(body); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"monitor": body})
}

func (s *Server) handleUpdateMonitor(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	existing, ok := s.store.GetMonitor(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Monitor not found"})
		return
	}
	var patch map[string]json.RawMessage
	if err := decodeJSON(w, r, &patch, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	origBytes, _ := json.Marshal(existing)
	var merged map[string]json.RawMessage
	_ = json.Unmarshal(origBytes, &merged)
	for k, v := range patch {
		if k == "id" || k == "createdAt" || k == "history" {
			continue
		}
		merged[k] = v
	}
	mergedBytes, _ := json.Marshal(merged)
	var updated store.MonitorTarget
	_ = json.Unmarshal(mergedBytes, &updated)
	updated.ID = id
	updated.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := s.store.SaveMonitor(updated); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"monitor": updated})
}

func (s *Server) handleDeleteMonitor(w http.ResponseWriter, r *http.Request) {
	if !s.store.DeleteMonitor(chi.URLParam(r, "id")) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Monitor not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleCheckMonitor(w http.ResponseWriter, r *http.Request) {
	mon, err := s.monitor.RunMonitorCheck(r.Context(), chi.URLParam(r, "id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"monitor": mon})
}

func (s *Server) handleCheckAllMonitors(w http.ResponseWriter, r *http.Request) {
	results := s.monitor.RunAllChecks(r.Context())
	writeJSON(w, http.StatusOK, map[string]any{"monitors": results, "checked": len(results)})
}

// ==================== Cron Jobs ====================

func (s *Server) handleListCronJobs(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"jobs": s.store.ListCronJobs()})
}

func (s *Server) handleCreateCronJob(w http.ResponseWriter, r *http.Request) {
	var body store.CronJob
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if strings.TrimSpace(body.Name) == "" || strings.TrimSpace(body.Type) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "name and type are required"})
		return
	}
	if err := scheduler.ValidateCronExpression(body.Expression); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid cron expression: " + err.Error()})
		return
	}
	now := time.Now().UTC()
	body.ID = "cron-" + crypto.RandomHex(5)
	body.CreatedAt = now.Format(time.RFC3339)
	body.UpdatedAt = body.CreatedAt
	if next, err := scheduler.NextCronRun(body.Expression, now); err == nil {
		body.NextRunAt = next
	}
	if err := s.store.SaveCronJob(body); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"job": body})
}

func (s *Server) handleUpdateCronJob(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	existing, ok := s.store.GetCronJob(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cron job not found"})
		return
	}
	var body store.CronJob
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if body.Expression != "" {
		if err := scheduler.ValidateCronExpression(body.Expression); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid cron expression: " + err.Error()})
			return
		}
		existing.Expression = body.Expression
		if next, err := scheduler.NextCronRun(body.Expression, time.Now().UTC()); err == nil {
			existing.NextRunAt = next
		}
	}
	if body.Name != "" {
		existing.Name = body.Name
	}
	if body.Type != "" {
		existing.Type = body.Type
	}
	if body.TargetIDs != nil {
		existing.TargetIDs = body.TargetIDs
	}
	if body.IPPolicy != nil {
		existing.IPPolicy = body.IPPolicy
	}
	existing.Enabled = body.Enabled
	existing.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := s.store.SaveCronJob(existing); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"job": existing})
}

func (s *Server) handleDeleteCronJob(w http.ResponseWriter, r *http.Request) {
	deleted, err := s.store.DeleteCronJob(chi.URLParam(r, "id"))
	if err != nil {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": err.Error()})
		return
	}
	if !deleted {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cron job not found"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRunCronJob(w http.ResponseWriter, r *http.Request) {
	user, _ := r.Context().Value(ctxUserKey).(string)
	job, err := s.scheduler.RunCronJobNow(r.Context(), chi.URLParam(r, "id"), nonEmpty(user, "admin"), clientIP(r))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "job": job})
}

// ==================== Global SMTP Configuration ====================

func (s *Server) handleGetSMTPConfig(w http.ResponseWriter, _ *http.Request) {
	cfg := s.store.GetSMTPConfig()
	writeJSON(w, http.StatusOK, map[string]any{
		"config":     cfg.ToPublic(),
		"configured": cfg.IsReady(),
	})
}

func (s *Server) handleUpdateSMTPConfig(w http.ResponseWriter, r *http.Request) {
	if !isAdminCtx(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "仅管理员可修改 SMTP 配置"})
		return
	}
	var body struct {
		Enabled       *bool   `json:"enabled"`
		Host          *string `json:"host"`
		Port          *int    `json:"port"`
		Secure        *bool   `json:"secure"`
		Username      *string `json:"username"`
		Password      *string `json:"password"`
		ClearPassword bool    `json:"clearPassword"`
		FromAddress   *string `json:"fromAddress"`
		FromName      *string `json:"fromName"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	cfg := s.store.GetSMTPConfig()
	if body.Enabled != nil {
		cfg.Enabled = *body.Enabled
	}
	if body.Host != nil {
		host := strings.TrimSpace(*body.Host)
		if host != "" && (strings.Contains(host, "://") || strings.ContainsAny(host, " /\t")) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "SMTP 主机名格式不正确，请勿包含协议、端口或空格"})
			return
		}
		cfg.Host = host
	}
	if body.Port != nil {
		if *body.Port < 1 || *body.Port > 65535 {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "SMTP 端口须在 1-65535 之间"})
			return
		}
		cfg.Port = *body.Port
	}
	if body.Secure != nil {
		cfg.Secure = *body.Secure
	}
	if body.Username != nil {
		cfg.Username = strings.TrimSpace(*body.Username)
	}
	if body.FromAddress != nil {
		cfg.FromAddress = strings.TrimSpace(*body.FromAddress)
	}
	if body.FromName != nil {
		cfg.FromName = strings.TrimSpace(*body.FromName)
	}
	saved, err := s.store.SaveSMTPConfig(cfg, body.Password, body.ClearPassword)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "warning",
		Action:   "SMTP_CONFIG_UPDATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Details:  fmt.Sprintf("Updated global SMTP config (enabled=%v, host=%s:%d)", saved.Enabled, saved.Host, saved.Port),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":         true,
		"config":     saved.ToPublic(),
		"configured": saved.IsReady(),
	})
}

func (s *Server) handleTestSMTPConfig(w http.ResponseWriter, r *http.Request) {
	if !isAdminCtx(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "仅管理员可发送测试邮件"})
		return
	}
	var body struct {
		To string `json:"to"`
	}
	if err := decodeJSON(w, r, &body, 8*1024); err != nil || strings.TrimSpace(body.To) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请填写收件测试邮箱地址"})
		return
	}
	msg, err := s.notifier.SendSystemEmail(strings.TrimSpace(body.To), "[NetPulse] SMTP 邮件服务测试", "恭喜，您的 NetPulse 系统全局 SMTP 邮件配置已联通，可用于告警邮件渠道与邮箱验证码校验。")
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "测试邮件已发送：" + msg})
}

// ==================== Redis Backend ====================

func (s *Server) handleGetRedisConfig(w http.ResponseWriter, r *http.Request) {
	cfg := s.store.GetRedisConfig()
	writeJSON(w, http.StatusOK, map[string]any{
		"config": cfg.ToPublic(),
		"status": s.redis.InspectStatus(r.Context()),
	})
}

func (s *Server) handleUpdateRedisConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Enabled         bool    `json:"enabled"`
		Host            string  `json:"host"`
		Port            int     `json:"port"`
		DB              int     `json:"db"`
		Username        string  `json:"username"`
		Password        *string `json:"password"`
		ClearPassword   bool    `json:"clearPassword"`
		TLS             bool    `json:"tls"`
		KeyPrefix       string  `json:"keyPrefix"`
		UseForSessions  bool    `json:"useForSessions"`
		UseForCache     bool    `json:"useForCache"`
		UseForRateLimit bool    `json:"useForRateLimit"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	cfg := store.StoredRedisConfig{
		Enabled:         body.Enabled,
		Host:            strings.TrimSpace(body.Host),
		Port:            body.Port,
		DB:              body.DB,
		Username:        strings.TrimSpace(body.Username),
		TLS:             body.TLS,
		KeyPrefix:       strings.TrimSpace(body.KeyPrefix),
		UseForSessions:  body.UseForSessions,
		UseForCache:     body.UseForCache,
		UseForRateLimit: body.UseForRateLimit,
	}
	if err := s.store.SaveRedisConfig(cfg, body.Password, body.ClearPassword); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	connErr := s.redis.Reconnect(r.Context())
	user, _ := r.Context().Value(ctxUserKey).(string)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "info",
		Action:   "REDIS_CONFIG_UPDATED",
		Actor:    nonEmpty(user, "admin"),
		IP:       clientIP(r),
		Details:  redisclient.FormatSummary(cfg),
	})
	resp := map[string]any{
		"ok":     connErr == nil,
		"config": s.store.GetRedisConfig().ToPublic(),
		"status": s.redis.InspectStatus(r.Context()),
	}
	if connErr != nil {
		resp["warning"] = connErr.Error()
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleTestRedis(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Host     string `json:"host"`
		Port     int    `json:"port"`
		DB       int    `json:"db"`
		Username string `json:"username"`
		Password string `json:"password"`
		TLS      bool   `json:"tls"`
	}
	_ = decodeJSON(w, r, &body, 32*1024)
	cfg := s.store.GetRedisConfig()
	pass := s.store.GetRedisPassword()
	if strings.TrimSpace(body.Host) != "" {
		cfg.Host = strings.TrimSpace(body.Host)
		cfg.Port = body.Port
		cfg.DB = body.DB
		cfg.Username = strings.TrimSpace(body.Username)
		cfg.TLS = body.TLS
		if body.Password != "" {
			pass = body.Password
		}
	}
	st, err := s.redis.TestConnection(r.Context(), cfg, pass)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error(), "status": st})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": st})
}

func (s *Server) handleFlushRedisCache(w http.ResponseWriter, r *http.Request) {
	deleted, err := s.redis.FlushCache(r.Context())
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "deleted": deleted})
}

// ==================== Backups & Migration ====================

func (s *Server) handleBackupScopes(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"scopes": backup.AllScopes})
}

func (s *Server) handleListBackupArchives(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"archives":     s.store.ListBackupArchives(),
		"effectiveDir": s.backup.EffectiveBackupDir(),
		"defaultDir":   s.backup.DefaultBackupDir(),
	})
}

func (s *Server) handleCreateBackup(w http.ResponseWriter, r *http.Request) {
	var opts backup.CreateOptions
	if err := decodeJSON(w, r, &opts, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	user, _ := r.Context().Value(ctxUserKey).(string)
	opts.Actor = nonEmpty(user, "admin")
	opts.IP = clientIP(r)
	opts.Trigger = "manual"
	rec, _, err := s.backup.CreateArchive(r.Context(), opts)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"ok": true, "archive": rec})
}

func (s *Server) handleDownloadBackup(w http.ResponseWriter, r *http.Request) {
	rec, raw, err := s.backup.ReadArchiveBytes(chi.URLParam(r, "id"))
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	safeName := strings.Map(func(r rune) rune {
		if r == '"' || r == '\\' || r == '/' || r == '\r' || r == '\n' || r < 0x20 {
			return -1
		}
		return r
	}, rec.Filename)
	if safeName == "" {
		safeName = "netpulse-backup.json"
	}
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s"`, safeName))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(raw)
}

func (s *Server) handleDeleteBackup(w http.ResponseWriter, r *http.Request) {
	if err := s.backup.DeleteArchive(chi.URLParam(r, "id")); err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleInspectBackup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ArchiveID  string          `json:"archiveId"`
		Content    json.RawMessage `json:"content"`
		RawText    string          `json:"rawText"`
		Passphrase string          `json:"passphrase"`
	}
	if err := decodeJSON(w, r, &body, 32*1024*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	var raw []byte
	var err error
	switch {
	case body.ArchiveID != "":
		_, raw, err = s.backup.ReadArchiveBytes(body.ArchiveID)
	case strings.TrimSpace(body.RawText) != "":
		raw = []byte(body.RawText)
	case len(body.Content) > 0:
		raw = body.Content
	default:
		err = fmt.Errorf("archiveId or backup content is required")
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	info, _, err := s.backup.InspectBytes(raw, body.Passphrase)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, info)
}

func (s *Server) handleRestoreBackup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ArchiveID  string          `json:"archiveId"`
		Content    json.RawMessage `json:"content"`
		RawText    string          `json:"rawText"`
		Passphrase string          `json:"passphrase"`
		Mode       string          `json:"mode"`
		Scopes     []string        `json:"scopes"`
	}
	if err := decodeJSON(w, r, &body, 32*1024*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	var raw []byte
	var err error
	switch {
	case body.ArchiveID != "":
		_, raw, err = s.backup.ReadArchiveBytes(body.ArchiveID)
	case strings.TrimSpace(body.RawText) != "":
		raw = []byte(body.RawText)
	case len(body.Content) > 0:
		raw = body.Content
	default:
		err = fmt.Errorf("archiveId or backup content is required")
	}
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	user, _ := r.Context().Value(ctxUserKey).(string)
	res, err := s.backup.RestoreBytes(r.Context(), raw, body.Passphrase, body.Mode, body.Scopes, nonEmpty(user, "admin"), clientIP(r))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleGetBackupSettings(w http.ResponseWriter, _ *http.Request) {
	bs := s.store.GetBackupSettings()
	writeJSON(w, http.StatusOK, map[string]any{
		"settings":     bs,
		"defaultDir":   s.backup.DefaultBackupDir(),
		"effectiveDir": s.backup.EffectiveBackupDir(),
	})
}

func (s *Server) handleUpdateBackupSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		CustomDir string `json:"customDir"`
	}
	if err := decodeJSON(w, r, &body, 16*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	clean, err := backup.ValidateCustomBackupDir(body.CustomDir)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if clean != "" {
		if _, tErr := s.backup.TestDirectory(clean); tErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": tErr.Error()})
			return
		}
	}
	bs := store.BackupSettings{CustomDir: clean}
	if err := s.store.SaveBackupSettings(bs); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"settings":     s.store.GetBackupSettings(),
		"effectiveDir": s.backup.EffectiveBackupDir(),
	})
}

func (s *Server) handleTestBackupDir(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Dir string `json:"dir"`
	}
	_ = decodeJSON(w, r, &body, 16*1024)
	resolved, err := s.backup.TestDirectory(body.Dir)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "dir": resolved, "error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "dir": resolved, "message": "Directory is writable"})
}

func (s *Server) handleListBackupSchedules(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"schedules": s.store.ListBackupSchedules()})
}

func (s *Server) handleCreateBackupSchedule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name           string   `json:"name"`
		Enabled        *bool    `json:"enabled"`
		CronExpression string   `json:"cronExpression"`
		Scopes         []string `json:"scopes"`
		IncludeSecrets bool     `json:"includeSecrets"`
		Encrypt        bool     `json:"encrypt"`
		Passphrase     string   `json:"passphrase"`
		RetentionCount int      `json:"retentionCount"`
		RetentionDays  int      `json:"retentionDays"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if strings.TrimSpace(body.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "name is required"})
		return
	}
	if err := scheduler.ValidateCronExpression(body.CronExpression); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid cronExpression: " + err.Error()})
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	encPass := ""
	if body.Encrypt && body.Passphrase != "" {
		var err error
		encPass, err = s.crypto.Encrypt(body.Passphrase)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
	}
	now := time.Now().UTC().Format(time.RFC3339)
	sc := store.BackupSchedule{
		ID:             "bsc-" + crypto.RandomHex(5),
		Name:           strings.TrimSpace(body.Name),
		Enabled:        enabled,
		CronExpression: strings.TrimSpace(body.CronExpression),
		Scopes:         body.Scopes,
		IncludeSecrets: body.IncludeSecrets,
		Encrypt:        body.Encrypt,
		EncryptedPass:  encPass,
		RetentionCount: max(1, body.RetentionCount),
		RetentionDays:  max(0, body.RetentionDays),
		CreatedAt:      now,
		UpdatedAt:      now,
	}
	if err := s.store.SaveBackupSchedule(sc); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.syncBackupScheduleToCronJob(sc)
	writeJSON(w, http.StatusCreated, map[string]any{"schedule": sc})
}

func (s *Server) syncBackupScheduleToCronJob(sc store.BackupSchedule) {
	cronID := "cron-bk-" + sc.ID
	now := time.Now().UTC()
	nextRun := ""
	if n, err := scheduler.NextCronRun(sc.CronExpression, now); err == nil {
		nextRun = n
	}
	existing, found := s.store.GetCronJob(cronID)
	if !found {
		existing = store.CronJob{
			ID:        cronID,
			CreatedAt: sc.CreatedAt,
		}
	}
	existing.Name = "[定时备份] " + sc.Name
	existing.Type = "backup_schedule"
	existing.Expression = sc.CronExpression
	existing.TargetIDs = []string{sc.ID}
	existing.Enabled = sc.Enabled
	existing.NextRunAt = nextRun
	existing.UpdatedAt = now.Format(time.RFC3339)
	_ = s.store.SaveCronJob(existing)
}

func (s *Server) handleUpdateBackupSchedule(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	sc, ok := s.store.GetBackupSchedule(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Backup schedule not found"})
		return
	}
	var body struct {
		Name           *string  `json:"name"`
		Enabled        *bool    `json:"enabled"`
		CronExpression *string  `json:"cronExpression"`
		Scopes         []string `json:"scopes"`
		IncludeSecrets *bool    `json:"includeSecrets"`
		Encrypt        *bool    `json:"encrypt"`
		Passphrase     *string  `json:"passphrase"`
		RetentionCount *int     `json:"retentionCount"`
		RetentionDays  *int     `json:"retentionDays"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if body.Name != nil {
		sc.Name = strings.TrimSpace(*body.Name)
	}
	if body.Enabled != nil {
		sc.Enabled = *body.Enabled
	}
	if body.CronExpression != nil {
		if err := scheduler.ValidateCronExpression(*body.CronExpression); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Invalid cronExpression: " + err.Error()})
			return
		}
		sc.CronExpression = strings.TrimSpace(*body.CronExpression)
	}
	if body.Scopes != nil {
		sc.Scopes = body.Scopes
	}
	if body.IncludeSecrets != nil {
		sc.IncludeSecrets = *body.IncludeSecrets
	}
	if body.Encrypt != nil {
		sc.Encrypt = *body.Encrypt
	}
	if body.Passphrase != nil && *body.Passphrase != "" {
		if enc, err := s.crypto.Encrypt(*body.Passphrase); err == nil {
			sc.EncryptedPass = enc
		}
	}
	if body.RetentionCount != nil && *body.RetentionCount > 0 {
		sc.RetentionCount = *body.RetentionCount
	}
	if body.RetentionDays != nil && *body.RetentionDays >= 0 {
		sc.RetentionDays = *body.RetentionDays
	}
	sc.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := s.store.SaveBackupSchedule(sc); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.syncBackupScheduleToCronJob(sc)
	writeJSON(w, http.StatusOK, map[string]any{"schedule": sc})
}

func (s *Server) handleDeleteBackupSchedule(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !s.store.DeleteBackupSchedule(id) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Backup schedule not found"})
		return
	}
	_, _ = s.store.DeleteCronJob("cron-bk-" + id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleRunBackupSchedule(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, ok := s.store.GetBackupSchedule(id); !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Backup schedule not found"})
		return
	}
	s.backup.RunSchedule(r.Context(), id)
	updated, _ := s.store.GetBackupSchedule(id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "schedule": updated})
}

// ==================== MCP JSON-RPC 2.0 Gateway ====================

func (s *Server) handleMcpDiscovery(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"name":            "netpulse-mcp",
		"protocolVersion": mcp.ProtocolVersion,
		"transport":       "streamable-http",
		"endpoint":        "/api/mcp",
		"auth":            "Bearer <npmcp_token> or X-MCP-Token header",
	})
}

func (s *Server) handleMcpRPC(w http.ResponseWriter, r *http.Request) {
	rawToken := strings.TrimSpace(r.Header.Get("X-MCP-Token"))
	if rawToken == "" {
		if authz := r.Header.Get("Authorization"); strings.HasPrefix(authz, "Bearer ") {
			rawToken = strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		}
	}
	ip := clientIP(r)
	if allowed, retry := s.guard.CheckRateLimit("mcp:"+ip, 60, 120); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeJSON(w, http.StatusTooManyRequests, mcp.RPCResponse{
			JSONRPC: "2.0",
			Error:   &mcp.RPCError{Code: -32005, Message: "rate limit exceeded"},
		})
		return
	}

	tok, err := s.mcp.AuthenticateToken(rawToken)
	if err != nil {
		writeJSON(w, http.StatusUnauthorized, mcp.RPCResponse{
			JSONRPC: "2.0",
			Error:   &mcp.RPCError{Code: -32001, Message: err.Error()},
		})
		return
	}

	rawBody, err := io.ReadAll(io.LimitReader(r.Body, 1024*1024))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, mcp.RPCResponse{
			JSONRPC: "2.0",
			Error:   &mcp.RPCError{Code: -32700, Message: "failed to read request body"},
		})
		return
	}
	trimmed := strings.TrimSpace(string(rawBody))

	// Support JSON-RPC 2.0 batch requests (capped at 50 items) as well as single requests
	if strings.HasPrefix(trimmed, "[") {
		var batch []mcp.RPCRequest
		if err := json.Unmarshal(rawBody, &batch); err != nil {
			writeJSON(w, http.StatusBadRequest, mcp.RPCResponse{
				JSONRPC: "2.0",
				Error:   &mcp.RPCError{Code: -32700, Message: "parse error"},
			})
			return
		}
		if len(batch) == 0 || len(batch) > 50 {
			writeJSON(w, http.StatusBadRequest, mcp.RPCResponse{
				JSONRPC: "2.0",
				Error:   &mcp.RPCError{Code: -32600, Message: "batch request must contain between 1 and 50 items"},
			})
			return
		}
		responses := make([]mcp.RPCResponse, 0, len(batch))
		for _, req := range batch {
			responses = append(responses, s.mcp.HandleRPC(r.Context(), req, tok, ip, false))
		}
		writeJSON(w, http.StatusOK, responses)
		return
	}

	var req mcp.RPCRequest
	if err := json.Unmarshal(rawBody, &req); err != nil {
		writeJSON(w, http.StatusBadRequest, mcp.RPCResponse{
			JSONRPC: "2.0",
			Error:   &mcp.RPCError{Code: -32700, Message: "parse error"},
		})
		return
	}
	resp := s.mcp.HandleRPC(r.Context(), req, tok, ip, false)
	writeJSON(w, http.StatusOK, resp)
}

func intersectMcpScopes(requested, allowed []string) []string {
	allowSet := make(map[string]bool, len(allowed))
	for _, s := range allowed {
		allowSet[s] = true
	}
	out := make([]string, 0, len(requested))
	seen := make(map[string]bool, len(requested))
	for _, s := range requested {
		sc := strings.TrimSpace(s)
		if sc == "" || seen[sc] {
			continue
		}
		if allowSet["*"] || allowSet[sc] {
			seen[sc] = true
			out = append(out, sc)
		}
	}
	if len(out) == 0 && (allowSet["*"] || allowSet["read"]) {
		out = append(out, "read")
	}
	return out
}

func (s *Server) handleMcpInfo(w http.ResponseWriter, r *http.Request) {
	_, _, _, role, perms := sessionFromCtx(r)
	allowedScopes := store.AllowedMcpScopesForPerms(role, perms)
	proto := "http"
	if isHTTPS(r) {
		proto = "https"
	}
	endpoint := fmt.Sprintf("%s://%s/api/mcp", proto, nonEmpty(r.Header.Get("X-Forwarded-Host"), r.Host))
	writeJSON(w, http.StatusOK, map[string]any{
		"name":            "netpulse-mcp",
		"version":         s.version,
		"protocolVersion": mcp.ProtocolVersion,
		"endpoint":        endpoint,
		"tools":           s.mcp.Tools(),
		"resources":       s.mcp.Resources(),
		"scopes":          []string{"read", "ops", "dns", "database", "backup", "events"},
		"allowedScopes":   allowedScopes,
	})
}

func (s *Server) handleMcpPlayground(w http.ResponseWriter, r *http.Request) {
	var req mcp.RPCRequest
	if err := decodeJSON(w, r, &req, 256*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	userID, username, _, role, perms := sessionFromCtx(r)
	allowedScopes := store.AllowedMcpScopesForPerms(role, perms)
	if role == "admin" {
		allowedScopes = []string{"*"}
	}
	playTok := store.StoredMcpToken{
		ID:            "playground",
		Name:          "Playground (" + username + ")",
		OwnerUserID:   userID,
		OwnerUsername: username,
		OwnerRole:     role,
		Scopes:        allowedScopes,
	}
	resp := s.mcp.HandleRPC(r.Context(), req, playTok, clientIP(r), role == "admin")
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleListMcpTokens(w http.ResponseWriter, r *http.Request) {
	userID, _, _, role, _ := sessionFromCtx(r)
	showAll := role == "admin" && r.URL.Query().Get("scope") == "all"
	writeJSON(w, http.StatusOK, map[string]any{"tokens": s.store.ListMcpTokensByOwner(userID, showAll)})
}

func (s *Server) handleCreateMcpToken(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name      string   `json:"name"`
		Scopes    []string `json:"scopes"`
		ExpiresAt string   `json:"expiresAt"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil || strings.TrimSpace(body.Name) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "name is required"})
		return
	}
	userID, username, _, role, perms := sessionFromCtx(r)
	allowed := store.AllowedMcpScopesForPerms(role, perms)
	reqScopes := body.Scopes
	if len(reqScopes) == 0 {
		reqScopes = []string{"read"}
	}
	scopes := intersectMcpScopes(reqScopes, allowed)
	if len(scopes) == 0 {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "当前账号权限不足，无法签发所选 MCP Scope"})
		return
	}
	rawTok, hash, prefix := mcp.GenerateToken()
	now := time.Now().UTC().Format(time.RFC3339)
	rec := store.StoredMcpToken{
		ID:            "mcp-" + crypto.RandomHex(5),
		Name:          strings.TrimSpace(body.Name),
		TokenHash:     hash,
		TokenPrefix:   prefix,
		Scopes:        scopes,
		Enabled:       true,
		OwnerUserID:   userID,
		OwnerUsername: username,
		OwnerRole:     role,
		ExpiresAt:     strings.TrimSpace(body.ExpiresAt),
		CreatedAt:     now,
		UpdatedAt:     now,
	}
	if err := s.store.SaveMcpToken(rec); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "mcp",
		Severity: "warning",
		Action:   "MCP_TOKEN_CREATED",
		Actor:    username,
		IP:       clientIP(r),
		Target:   rec.Name,
		Details:  fmt.Sprintf("scopes=%s prefix=%s owner=%s", strings.Join(scopes, ","), prefix, username),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"token":     rec.ToPublic(),
		"plainText": rawTok,
		"rawToken":  rawTok,
	})
}

func (s *Server) handleUpdateMcpToken(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	tok, ok := s.store.GetMcpToken(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "MCP token not found"})
		return
	}
	userID, _, _, role, perms := sessionFromCtx(r)
	if role != "admin" && tok.OwnerUserID != userID {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "无权修改其他用户的 MCP Token"})
		return
	}
	var body struct {
		Name      *string  `json:"name"`
		Scopes    []string `json:"scopes"`
		Enabled   *bool    `json:"enabled"`
		ExpiresAt *string  `json:"expiresAt"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if body.Name != nil {
		tok.Name = strings.TrimSpace(*body.Name)
	}
	if body.Scopes != nil {
		allowed := store.AllowedMcpScopesForPerms(role, perms)
		if role == "admin" && tok.OwnerUserID != "" && tok.OwnerUserID != "admin" {
			ownerPerms := s.store.GetUserPermissions(tok.OwnerUserID, tok.OwnerRole)
			allowed = store.AllowedMcpScopesForPerms(tok.OwnerRole, ownerPerms)
		}
		tok.Scopes = intersectMcpScopes(body.Scopes, allowed)
	}
	if body.Enabled != nil {
		tok.Enabled = *body.Enabled
	}
	if body.ExpiresAt != nil {
		tok.ExpiresAt = strings.TrimSpace(*body.ExpiresAt)
	}
	tok.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := s.store.SaveMcpToken(tok); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"token": tok.ToPublic()})
}

func (s *Server) handleDeleteMcpToken(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	tok, ok := s.store.GetMcpToken(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "MCP token not found"})
		return
	}
	userID, _, _, role, _ := sessionFromCtx(r)
	if role != "admin" && tok.OwnerUserID != userID {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "无权删除其他用户的 MCP Token"})
		return
	}
	s.store.DeleteMcpToken(id)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleListMcpLogs(w http.ResponseWriter, r *http.Request) {
	userID, _, _, role, _ := sessionFromCtx(r)
	showAll := role == "admin" && r.URL.Query().Get("scope") == "all"
	limit, _ := strconv.Atoi(r.URL.Query().Get("limit"))
	writeJSON(w, http.StatusOK, map[string]any{"logs": s.store.ListMcpAccessLogsByOwner(limit, userID, showAll)})
}

func (s *Server) handleClearMcpLogs(w http.ResponseWriter, r *http.Request) {
	userID, _, _, role, _ := sessionFromCtx(r)
	clearAll := role == "admin" && r.URL.Query().Get("scope") == "all"
	n := s.store.ClearMcpAccessLogsByOwner(userID, clearAll)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "cleared": n})
}

// ==================== Control-Plane Dual-Mode Database ====================

func (s *Server) handleGetDatabaseStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"database": s.store.DatabaseStatus()})
}

func (s *Server) handleCreateDatabaseSnapshot(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RetentionCount int `json:"retentionCount"`
		RetentionDays  int `json:"retentionDays"`
	}
	_ = decodeJSON(w, r, &body, 8*1024)
	snap, err := s.store.CreateDatabaseSnapshot(r.Context(), body.RetentionCount, body.RetentionDays)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	user, _ := r.Context().Value(ctxUserKey).(string)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "system",
		Severity: "success",
		Action:   "DB_MANUAL_SNAPSHOT",
		Actor:    nonEmpty(user, "admin"),
		IP:       clientIP(r),
		Target:   snap.Filename,
		Details:  fmt.Sprintf("手动创建控制面数据库在线快照 (%s, %d bytes)", snap.Method, snap.SizeBytes),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"snapshot": snap,
		"database": s.store.DatabaseStatus(),
	})
}
