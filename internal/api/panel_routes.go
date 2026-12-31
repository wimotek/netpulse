package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"os/exec"
	"path"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/notifier"
	"github.com/wimotek/netpulse/internal/panel"
	"github.com/wimotek/netpulse/internal/scheduler"
	"github.com/wimotek/netpulse/internal/store"
)

func (s *Server) registerPanelRoutes(r chi.Router) {
	// Nodes & System Metrics (nodes list is needed by global header switcher for any authenticated user)
	r.Get("/api/panel/nodes", s.handlePanelNodes)
	r.With(s.requirePerm("overview", "read")).Get("/api/panel/system", s.handlePanelSystem)

	// Docker Containers, Prefs & Batch Operations
	r.With(s.requirePerm("containers", "read")).Get("/api/panel/docker/containers", s.handlePanelListContainers)
	r.With(s.requirePerm("containers", "write")).Post("/api/panel/docker/containers", s.handlePanelCreateContainer)
	r.With(s.requirePerm("containers", "read")).Get("/api/panel/docker/containers/prefs", s.handlePanelGetContainerPrefs)
	r.With(s.requirePerm("containers", "write")).Put("/api/panel/docker/containers/prefs", s.handlePanelPutContainerPrefs)
	r.With(s.requirePerm("containers", "read")).Get("/api/panel/docker/containers/auto-update-config", s.handlePanelGetAutoUpdateConfig)
	r.With(s.requirePerm("containers", "write")).Put("/api/panel/docker/containers/auto-update-config", s.handlePanelPutAutoUpdateConfig)
	r.With(s.requirePerm("containers", "read")).Get("/api/panel/docker/containers/auto-update-status", s.handlePanelGetAutoUpdateStatus)
	r.With(s.requirePerm("containers", "write")).Post("/api/panel/docker/containers/check-updates", s.handlePanelCheckContainerUpdates)
	r.With(s.requirePerm("containers", "write")).Post("/api/panel/docker/containers/batch", s.handlePanelBatchContainers)
	r.With(s.requirePerm("containers", "write")).Post("/api/panel/docker/containers/{id}/{action}", s.handlePanelContainerAction)
	r.With(s.requirePerm("containers", "read")).Get("/api/panel/docker/containers/{id}/logs", s.handlePanelContainerLogs)
	r.With(s.requirePerm("containers", "read")).Get("/api/panel/docker/containers/{id}/inspect", s.handlePanelContainerInspect)

	// Docker Images, Volumes & Networks
	r.With(s.requirePerm("containers", "read")).Get("/api/panel/docker/images", s.handlePanelListImages)
	r.With(s.requirePerm("containers", "write")).Post("/api/panel/docker/images/pull", s.handlePanelPullImage)
	r.With(s.requirePerm("containers", "write")).Delete("/api/panel/docker/images/{id}", s.handlePanelRemoveImage)
	r.With(s.requirePerm("containers", "read")).Get("/api/panel/docker/volumes", s.handlePanelListVolumes)
	r.With(s.requirePerm("containers", "read")).Get("/api/panel/docker/networks", s.handlePanelListNetworks)

	// Docker Repositories, Custom Compose Templates & Daemon Settings
	r.With(s.requirePerm("containers", "read")).Get("/api/panel/docker/repos", s.handlePanelListRepos)
	r.With(s.requirePerm("containers", "write")).Post("/api/panel/docker/repos", s.handlePanelSaveRepo)
	r.With(s.requirePerm("containers", "write")).Put("/api/panel/docker/repos/{id}", s.handlePanelSaveRepo)
	r.With(s.requirePerm("containers", "write")).Delete("/api/panel/docker/repos/{id}", s.handlePanelDeleteRepo)
	r.With(s.requirePerm("containers", "write")).Post("/api/panel/docker/repos/{id}/test", s.handlePanelTestRepo)
	r.With(s.requirePerm("containers", "read")).Get("/api/panel/docker/templates", s.handlePanelListTemplates)
	r.With(s.requirePerm("containers", "write")).Post("/api/panel/docker/templates", s.handlePanelSaveTemplate)
	r.With(s.requirePerm("containers", "write")).Put("/api/panel/docker/templates/{id}", s.handlePanelSaveTemplate)
	r.With(s.requirePerm("containers", "write")).Delete("/api/panel/docker/templates/{id}", s.handlePanelDeleteTemplate)
	r.With(s.requirePerm("containers", "read")).Get("/api/panel/docker/settings", s.handlePanelGetDockerSettings)
	r.With(s.requirePerm("containers", "write")).Put("/api/panel/docker/settings", s.handlePanelPutDockerSettings)
	r.With(s.requirePerm("containers", "write")).Post("/api/panel/docker/service/{action}", s.handlePanelDockerServiceAction)

	// Compose Stacks
	r.With(s.requirePerm("containers", "read")).Get("/api/panel/stacks", s.handlePanelListStacks)
	r.With(s.requirePerm("containers", "read")).Get("/api/panel/stacks/detect", s.handlePanelDetectStacks)
	r.With(s.requirePerm("containers", "write")).Post("/api/panel/stacks/import", s.handlePanelImportStack)
	r.With(s.requirePerm("containers", "write")).Post("/api/panel/stacks", s.handlePanelSaveStack)
	r.With(s.requirePerm("containers", "write")).Post("/api/panel/stacks/{id}/{action}", s.handlePanelStackAction)

	// File Manager
	r.With(s.requirePerm("files", "read")).Get("/api/panel/files", s.handlePanelListFiles)
	r.With(s.requirePerm("files", "read")).Get("/api/panel/files/content", s.handlePanelReadFile)
	r.With(s.requirePerm("files", "write")).Put("/api/panel/files/content", s.handlePanelWriteFile)
	r.With(s.requirePerm("files", "read")).Get("/api/panel/files/download", s.handlePanelDownloadFile)
	r.With(s.requirePerm("files", "write")).Post("/api/panel/files/mkdir", s.handlePanelMkdir)
	r.With(s.requirePerm("files", "write")).Post("/api/panel/files/rename", s.handlePanelRenameFile)
	r.With(s.requirePerm("files", "write")).Post("/api/panel/files/upload", s.handlePanelUploadFile)
	r.With(s.requirePerm("files", "write")).Delete("/api/panel/files", s.handlePanelDeleteFile)

	// Services, Listening Ports & Firewall
	r.With(s.requirePerm("services", "read")).Get("/api/panel/services", s.handlePanelServices)
	r.With(s.requirePerm("services", "write")).Post("/api/panel/services/{name}/{action}", s.handlePanelServiceAction)
	r.With(s.requirePerm("services", "read")).Get("/api/panel/firewall", s.handlePanelFirewall)
	r.With(s.requirePerm("services", "write")).Post("/api/panel/firewall/toggle", s.handlePanelFirewallToggle)
	r.With(s.requirePerm("services", "write")).Post("/api/panel/firewall/rules", s.handlePanelFirewallAddRule)
	r.With(s.requirePerm("services", "write")).Post("/api/panel/firewall/rules/delete", s.handlePanelFirewallDeleteRule)
	r.With(s.requirePerm("services", "write")).Delete("/api/panel/firewall/rules", s.handlePanelFirewallDeleteRule)
	r.With(s.requirePerm("services", "write")).Post("/api/panel/firewall/reload", s.handlePanelFirewallReload)

	// Unified OpenResty, Websites & App Store
	r.With(s.requirePerm("websites", "read")).Get("/api/panel/openresty", s.handlePanelGetOpenResty)
	r.With(s.requirePerm("websites", "write")).Post("/api/panel/openresty/init", s.handlePanelInitOpenResty)
	r.With(s.requirePerm("websites", "write")).Post("/api/panel/openresty/reload", s.handlePanelReloadOpenResty)
	r.With(s.requirePerm("websites", "write")).Post("/api/panel/openresty/action", s.handlePanelActionOpenResty)
	r.With(s.requirePerm("websites", "read")).Get("/api/panel/openresty/stream", s.handlePanelGetStreamSni)
	r.With(s.requirePerm("websites", "write")).Put("/api/panel/openresty/stream", s.handlePanelSaveStreamSni)
	r.With(s.requirePerm("websites", "read")).Get("/api/panel/website-groups", s.handlePanelListWebsiteGroups)
	r.With(s.requirePerm("websites", "write")).Post("/api/panel/website-groups", s.handlePanelSaveWebsiteGroup)
	r.With(s.requirePerm("websites", "write")).Delete("/api/panel/website-groups/{id}", s.handlePanelDeleteWebsiteGroup)
	r.With(s.requirePerm("websites", "read")).Get("/api/panel/websites", s.handlePanelListWebsites)
	r.With(s.requirePerm("websites", "read")).Get("/api/panel/websites/all", s.handlePanelListAllWebsites)
	r.With(s.requirePerm("websites", "write")).Post("/api/panel/websites", s.handlePanelSaveWebsite)
	r.With(s.requirePerm("websites", "write")).Post("/api/panel/websites/batch", s.handlePanelBatchWebsites)
	r.With(s.requirePerm("websites", "write")).Put("/api/panel/websites/{id}", s.handlePanelUpdateWebsite)
	r.With(s.requirePerm("websites", "write")).Put("/api/panel/websites/{id}/config", s.handlePanelSaveWebsiteConfig)
	r.With(s.requirePerm("websites", "read")).Get("/api/panel/websites/{id}/snapshots", s.handlePanelListWebsiteSnapshots)
	r.With(s.requirePerm("websites", "write")).Post("/api/panel/websites/{id}/snapshots/{snapId}/restore", s.handlePanelRestoreWebsiteSnapshot)
	r.With(s.requirePerm("websites", "write")).Delete("/api/panel/websites/{id}/snapshots/{snapId}", s.handlePanelDeleteWebsiteSnapshot)
	r.With(s.requirePerm("websites", "read")).Get("/api/panel/websites/{id}/backups", s.handlePanelListWebsiteBackups)
	r.With(s.requirePerm("websites", "write")).Post("/api/panel/websites/{id}/backups", s.handlePanelCreateWebsiteBackup)
	r.With(s.requirePerm("websites", "write")).Post("/api/panel/websites/{id}/backups/{backupId}/restore", s.handlePanelRestoreWebsiteBackup)
	r.With(s.requirePerm("websites", "write")).Delete("/api/panel/websites/{id}/backups/{backupId}", s.handlePanelDeleteWebsiteBackup)
	r.With(s.requirePerm("websites", "read")).Get("/api/panel/websites/{id}/waf-logs", s.handlePanelGetWebsiteWafLogs)
	r.With(s.requirePerm("websites", "write")).Post("/api/panel/websites/{id}/alerts/check", s.handlePanelCheckWebsiteAlert)
	r.With(s.requirePerm("websites", "write")).Post("/api/panel/websites/alerts/sweep", s.handlePanelSweepWebsiteAlerts)
	r.With(s.requirePerm("websites", "read")).Get("/api/panel/websites/{id}/logs", s.handlePanelGetWebsiteLogs)
	r.With(s.requirePerm("websites", "read")).Get("/api/panel/websites/{id}/analytics", s.handlePanelWebsiteAnalytics)
	r.With(s.requirePerm("websites", "write")).Delete("/api/panel/websites/{id}/logs", s.handlePanelClearWebsiteLogs)
	r.With(s.requirePerm("websites", "write")).Post("/api/panel/websites/{id}/sync-node", s.handlePanelSyncWebsiteNode)
	r.With(s.requirePerm("websites", "write")).Post("/api/panel/websites/{id}/toggle", s.handlePanelToggleWebsite)
	r.With(s.requirePerm("websites", "write")).Delete("/api/panel/websites/{id}", s.handlePanelDeleteWebsite)
	r.With(s.requirePerm("appstore", "read")).Get("/api/panel/appstore", s.handlePanelAppStore)
	r.With(s.requirePerm("appstore", "read")).Get("/api/panel/appstore/settings", s.handlePanelGetAppStoreSettings)
	r.With(s.requirePerm("appstore", "write")).Put("/api/panel/appstore/settings", s.handlePanelSaveAppStoreSettings)
	r.With(s.requirePerm("appstore", "write")).Post("/api/panel/appstore/sync", s.handlePanelSyncAppStore)
	r.With(s.requirePerm("appstore", "write")).Post("/api/panel/appstore/sync-local", s.handlePanelSyncLocalAppStore)
	r.With(s.requirePerm("appstore", "write")).Post("/api/panel/appstore/install", s.handlePanelInstallApp)
	r.With(s.requirePerm("appstore", "write")).Post("/api/panel/appstore/upgrade", s.handlePanelUpgradeApp)
	r.With(s.requirePerm("appstore", "write")).Post("/api/panel/appstore/uninstall", s.handlePanelUninstallApp)

	// Multi-language Runtime Environments (PHP / Java / Node.js / Go / Python / .NET)
	r.With(s.requirePerm("runtimes", "read")).Get("/api/panel/runtimes", s.handlePanelListRuntimes)
	r.With(s.requirePerm("runtimes", "read")).Get("/api/panel/runtimes/extensions", s.handlePanelRuntimeExtensions)
	r.With(s.requirePerm("runtimes", "write")).Post("/api/panel/runtimes", s.handlePanelCreateRuntime)
	r.With(s.requirePerm("runtimes", "write")).Put("/api/panel/runtimes/{id}", s.handlePanelUpdateRuntime)
	r.With(s.requirePerm("runtimes", "write")).Post("/api/panel/runtimes/clean-cache", s.handlePanelCleanRuntimeCache)
	r.With(s.requirePerm("runtimes", "write")).Post("/api/panel/runtimes/{id}/{action}", s.handlePanelRuntimeAction)
	r.With(s.requirePerm("runtimes", "write")).Delete("/api/panel/runtimes/{id}", s.handlePanelDeleteRuntime)

	// Enterprise SSL & ACME Certificate Management
	r.With(s.requirePerm("ssl", "read")).Get("/api/panel/ssl/accounts", s.handleSslListAccounts)
	r.With(s.requirePerm("ssl", "write")).Post("/api/panel/ssl/accounts", s.handleSslCreateAccount)
	r.With(s.requirePerm("ssl", "write")).Delete("/api/panel/ssl/accounts/{id}", s.handleSslDeleteAccount)
	r.With(s.requirePerm("ssl", "read")).Get("/api/panel/ssl/certificates", s.handleSslListCertificates)
	r.With(s.requirePerm("ssl", "write")).Get("/api/panel/ssl/certificates/{id}/pem", s.handleSslExportPem)
	r.With(s.requirePerm("ssl", "write")).Post("/api/panel/ssl/certificates/acme", s.handleSslIssueAcme)
	r.With(s.requirePerm("ssl", "write")).Post("/api/panel/ssl/certificates/upload", s.handleSslUploadCert)
	r.With(s.requirePerm("ssl", "write")).Post("/api/panel/ssl/certificates/self-signed", s.handleSslSelfSigned)
	r.With(s.requirePerm("ssl", "write")).Post("/api/panel/ssl/certificates/{id}/renew", s.handleSslRenewCert)
	r.With(s.requirePerm("ssl", "write")).Post("/api/panel/ssl/certificates/{id}/deploy", s.handleSslDeployCert)
	r.With(s.requirePerm("ssl", "write")).Post("/api/panel/ssl/certificates/{id}/deploy-all", s.handleSslDeployAll)
	r.With(s.requirePerm("ssl", "write")).Patch("/api/panel/ssl/certificates/{id}/deployments/{depId}", s.handleSslUpdateDeployment)
	r.With(s.requirePerm("ssl", "write")).Delete("/api/panel/ssl/certificates/{id}/deployments/{depId}", s.handleSslDeleteDeployment)
	r.With(s.requirePerm("ssl", "write")).Patch("/api/panel/ssl/certificates/{id}", s.handleSslUpdateCert)
	r.With(s.requirePerm("ssl", "write")).Delete("/api/panel/ssl/certificates/{id}", s.handleSslDeleteCert)
	r.With(s.requirePerm("ssl", "write")).Post("/api/panel/ssl/scan", s.handleSslScanNode)

	// Database Management (MySQL / MariaDB / PostgreSQL / Redis / SQLite / MongoDB)
	r.With(s.requirePerm("databases", "read")).Get("/api/panel/databases", s.handleDbList)
	r.With(s.requirePerm("databases", "read")).Get("/api/panel/databases/discover", s.handleDbDiscover)
	r.With(s.requirePerm("databases", "write")).Post("/api/panel/databases", s.handleDbCreate)
	r.With(s.requirePerm("databases", "write")).Put("/api/panel/databases/{id}", s.handleDbUpdate)
	r.With(s.requirePerm("databases", "write")).Delete("/api/panel/databases/{id}", s.handleDbDelete)
	r.With(s.requirePerm("databases", "write")).Post("/api/panel/databases/{id}/test", s.handleDbTest)
	r.With(s.requirePerm("databases", "read")).Get("/api/panel/databases/{id}/schemas", s.handleDbListSchemas)
	r.With(s.requirePerm("databases", "write")).Post("/api/panel/databases/{id}/schemas", s.handleDbCreateSchema)
	r.With(s.requirePerm("databases", "write")).Post("/api/panel/databases/{id}/query", s.handleDbQuery)
	r.With(s.requirePerm("databases", "write")).Post("/api/panel/databases/{id}/backup", s.handleDbBackup)
}

func resolveNodeID(r *http.Request, bodyNodeID string) string {
	if q := strings.TrimSpace(r.URL.Query().Get("nodeId")); q != "" {
		return q
	}
	if b := strings.TrimSpace(bodyNodeID); b != "" {
		return b
	}
	return "local"
}

// =========================================================================
// Nodes & System Metrics
// =========================================================================

func (s *Server) handlePanelNodes(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"nodes": s.panel.ListNodes()})
}

func (s *Server) handlePanelSystem(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	metrics, err := s.panel.GetSystemMetrics(r.Context(), nodeID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"metrics": metrics})
}

// =========================================================================
// Docker Containers, Prefs & Batch Operations
// =========================================================================

func (s *Server) handlePanelListContainers(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	all := r.URL.Query().Get("all") != "false"
	containers, err := s.panel.ListContainers(r.Context(), nodeID, all)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"containers": containers})
}

func (s *Server) handlePanelCreateContainer(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"nodeId"`
		panel.CreateContainerInput
	}
	if err := decodeJSON(w, r, &body, 128*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	id, err := s.panel.CreateContainer(r.Context(), nodeID, body.CreateContainerInput)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "DOCKER_CONTAINER_CREATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/%s", nodeID, nonEmpty(body.Name, body.Image)),
		Details:  fmt.Sprintf("Started container %s from %s", id, body.Image),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"id": id, "message": "容器创建并启动成功"})
}

func (s *Server) handlePanelGetContainerPrefs(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	prefs := s.store.GetContainerPrefs(nodeID)
	nextRunAt := ""
	if prefs.AutoUpdateConfig.Enabled && strings.TrimSpace(prefs.AutoUpdateConfig.CronExpression) != "" {
		if next, err := scheduler.NextCronRun(prefs.AutoUpdateConfig.CronExpression, time.Now().UTC()); err == nil {
			nextRunAt = next
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodeId":    nodeID,
		"prefs":     prefs,
		"nextRunAt": nextRunAt,
	})
}

func (s *Server) handlePanelPutContainerPrefs(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID           string                       `json:"nodeId"`
		Pinned           *[]string                    `json:"pinned"`
		Hidden           *[]string                    `json:"hidden"`
		AutoUpdate       *[]string                    `json:"autoUpdate"`
		AutoUpdateConfig *store.PanelAutoUpdateConfig `json:"autoUpdateConfig"`
		Remarks          map[string]string            `json:"remarks"`
	}
	if err := decodeJSON(w, r, &body, 128*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	prefs, err := s.store.SaveContainerPrefsFull(nodeID, body.Pinned, body.Hidden, body.AutoUpdate, body.Remarks)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if body.AutoUpdateConfig != nil {
		cfg := *body.AutoUpdateConfig
		if strings.TrimSpace(cfg.CronExpression) == "" {
			cfg.CronExpression = "0 4 * * *"
		}
		if err := scheduler.ValidateCronExpression(cfg.CronExpression); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的 Cron 表达式：" + err.Error()})
			return
		}
		// Preserve historical run metadata when caller only edits policy fields.
		if cfg.LastRunAt == "" {
			cfg.LastRunAt = prefs.AutoUpdateConfig.LastRunAt
			cfg.LastStatus = prefs.AutoUpdateConfig.LastStatus
			cfg.LastSummary = prefs.AutoUpdateConfig.LastSummary
			cfg.LastResults = prefs.AutoUpdateConfig.LastResults
		}
		prefs, err = s.store.SaveContainerAutoUpdateConfig(nodeID, cfg)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
	}
	nextRunAt := ""
	if prefs.AutoUpdateConfig.Enabled && strings.TrimSpace(prefs.AutoUpdateConfig.CronExpression) != "" {
		if next, nErr := scheduler.NextCronRun(prefs.AutoUpdateConfig.CronExpression, time.Now().UTC()); nErr == nil {
			nextRunAt = next
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodeId": nodeID, "prefs": prefs, "nextRunAt": nextRunAt})
}

func (s *Server) handlePanelGetAutoUpdateConfig(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	prefs := s.store.GetContainerPrefs(nodeID)
	nextRunAt := ""
	if prefs.AutoUpdateConfig.Enabled && strings.TrimSpace(prefs.AutoUpdateConfig.CronExpression) != "" {
		if next, err := scheduler.NextCronRun(prefs.AutoUpdateConfig.CronExpression, time.Now().UTC()); err == nil {
			nextRunAt = next
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodeId":           nodeID,
		"autoUpdateConfig": prefs.AutoUpdateConfig,
		"targets":          prefs.AutoUpdate,
		"nextRunAt":        nextRunAt,
	})
}

func (s *Server) handlePanelPutAutoUpdateConfig(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID         string `json:"nodeId"`
		Enabled        bool   `json:"enabled"`
		CronExpression string `json:"cronExpression"`
		OnlyIfChanged  *bool  `json:"onlyIfChanged"`
		CleanupOld     *bool  `json:"cleanupOld"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	expr := strings.TrimSpace(body.CronExpression)
	if expr == "" {
		expr = "0 4 * * *"
	}
	if err := scheduler.ValidateCronExpression(expr); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的 Cron 表达式：" + err.Error()})
		return
	}
	cur := s.store.GetContainerPrefs(nodeID).AutoUpdateConfig
	cur.Enabled = body.Enabled
	cur.CronExpression = expr
	if body.OnlyIfChanged != nil {
		cur.OnlyIfChanged = *body.OnlyIfChanged
	}
	if body.CleanupOld != nil {
		cur.CleanupOld = *body.CleanupOld
	}
	prefs, err := s.store.SaveContainerAutoUpdateConfig(nodeID, cur)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	nextRunAt := ""
	if prefs.AutoUpdateConfig.Enabled {
		if next, nErr := scheduler.NextCronRun(prefs.AutoUpdateConfig.CronExpression, time.Now().UTC()); nErr == nil {
			nextRunAt = next
		}
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "DOCKER_AUTO_UPDATE_CONFIG",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   nodeID,
		Details:  fmt.Sprintf("enabled=%v cron=%q onlyIfChanged=%v cleanupOld=%v", prefs.AutoUpdateConfig.Enabled, prefs.AutoUpdateConfig.CronExpression, prefs.AutoUpdateConfig.OnlyIfChanged, prefs.AutoUpdateConfig.CleanupOld),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               true,
		"nodeId":           nodeID,
		"autoUpdateConfig": prefs.AutoUpdateConfig,
		"prefs":            prefs,
		"nextRunAt":        nextRunAt,
		"message":          "容器定时自动更新策略已保存",
	})
}

func (s *Server) handlePanelGetAutoUpdateStatus(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	live := s.panel.GetNodeAutoUpdateStatus(nodeID)
	prefs := s.store.GetContainerPrefs(nodeID)
	cfg := prefs.AutoUpdateConfig
	if strings.TrimSpace(cfg.CronExpression) == "" {
		cfg = store.DefaultPanelAutoUpdateConfig()
	}
	nextRunAt := ""
	if cfg.Enabled && strings.TrimSpace(cfg.CronExpression) != "" {
		if next, nErr := scheduler.NextCronRun(cfg.CronExpression, time.Now().UTC()); nErr == nil {
			nextRunAt = next
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"nodeId":           nodeID,
		"liveState":        live,
		"autoUpdateConfig": cfg,
		"nextRunAt":        nextRunAt,
	})
}

func (s *Server) handlePanelCheckContainerUpdates(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID        string   `json:"nodeId"`
		ContainerIDs  []string `json:"containerIds"`
		OnlyIfChanged *bool    `json:"onlyIfChanged"`
		ForceRebuild  bool     `json:"forceRebuild"`
		CleanupOld    *bool    `json:"cleanupOld"`
		Async         bool     `json:"async"`
	}
	_ = decodeJSON(w, r, &body, 32*1024)
	nodeID := resolveNodeID(r, body.NodeID)
	onlyIfChanged := body.OnlyIfChanged
	if body.ForceRebuild {
		v := false
		onlyIfChanged = &v
	}
	actor := actorFromRequest(r)
	ip := clientIP(r)

	if body.Async {
		live, err := s.panel.StartNodeAutoUpdateAsync(nodeID, body.ContainerIDs, onlyIfChanged, body.CleanupOld, func(report panel.AutoUpdateReport) {
			sev := "info"
			if report.Errors > 0 {
				sev = "warning"
			} else if report.Updated > 0 {
				sev = "success"
			}
			s.store.AppendAudit(store.AuditLogEntry{
				Category: "panel",
				Severity: sev,
				Action:   "DOCKER_AUTO_UPDATE_RUN",
				Actor:    actor,
				IP:       ip,
				Target:   nodeID,
				Details:  report.Message,
			})
		})
		if err != nil {
			writeJSON(w, http.StatusConflict, map[string]any{
				"error":     err.Error(),
				"liveState": live,
			})
			return
		}
		writeJSON(w, http.StatusAccepted, map[string]any{
			"ok":        true,
			"async":     true,
			"started":   true,
			"liveState": live,
			"message":   "已启动容器自动更新任务，正在实时拉取与重建...",
		})
		return
	}

	report, err := s.panel.RunNodeAutoUpdate(context.WithoutCancel(r.Context()), nodeID, body.ContainerIDs, onlyIfChanged, body.CleanupOld)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{
			"error":     err.Error(),
			"liveState": s.panel.GetNodeAutoUpdateStatus(nodeID),
		})
		return
	}
	sev := "info"
	if report.Errors > 0 {
		sev = "warning"
	} else if report.Updated > 0 {
		sev = "success"
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: sev,
		Action:   "DOCKER_AUTO_UPDATE_RUN",
		Actor:    actor,
		IP:       ip,
		Target:   nodeID,
		Details:  report.Message,
	})
	nextRunAt := ""
	if report.Config.Enabled && strings.TrimSpace(report.Config.CronExpression) != "" {
		if next, nErr := scheduler.NextCronRun(report.Config.CronExpression, time.Now().UTC()); nErr == nil {
			nextRunAt = next
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":               report.Errors == 0,
		"checked":          report.Checked,
		"updated":          report.Updated,
		"pulled":           report.Updated + report.UpToDate,
		"upToDate":         report.UpToDate,
		"skipped":          report.Skipped,
		"errors":           report.Errors,
		"status":           report.Status,
		"results":          report.Results,
		"liveState":        s.panel.GetNodeAutoUpdateStatus(nodeID),
		"autoUpdateConfig": report.Config,
		"nextRunAt":        nextRunAt,
		"message":          report.Message,
	})
}

func (s *Server) handlePanelListRepos(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"repos": s.store.ListDockerRepos()})
}

func (s *Server) handlePanelSaveRepo(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID           string `json:"id"`
		Name         string `json:"name"`
		Type         string `json:"type"`
		URL          string `json:"url"`
		Namespace    string `json:"namespace"`
		AuthRequired bool   `json:"authRequired"`
		Username     string `json:"username"`
		Password     string `json:"password"`
		IsDefault    bool   `json:"isDefault"`
		Enabled      *bool  `json:"enabled"`
		Remark       string `json:"remark"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	id := chi.URLParam(r, "id")
	if id == "" {
		id = strings.TrimSpace(body.ID)
	}
	rawURL := strings.TrimSpace(body.URL)
	if strings.TrimSpace(body.Name) == "" || rawURL == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "仓库名称与地址不能为空"})
		return
	}
	if parsed, err := url.Parse(rawURL); err != nil || (parsed.Scheme != "http" && parsed.Scheme != "https") || parsed.Host == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "仓库地址需为合法的 http:// 或 https:// URL"})
		return
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	repoType := strings.TrimSpace(body.Type)
	if repoType == "" {
		repoType = "custom"
	}
	var pwdPtr *string
	if strings.TrimSpace(body.Password) != "" {
		p := strings.TrimSpace(body.Password)
		pwdPtr = &p
	}
	saved, err := s.store.UpsertDockerRepo(store.StoredDockerRepo{
		ID:           id,
		Name:         strings.TrimSpace(body.Name),
		Type:         repoType,
		URL:          strings.TrimRight(rawURL, "/"),
		Namespace:    strings.TrimSpace(body.Namespace),
		AuthRequired: body.AuthRequired,
		Username:     strings.TrimSpace(body.Username),
		IsDefault:    body.IsDefault,
		Enabled:      enabled,
		Remark:       strings.TrimSpace(body.Remark),
	}, pwdPtr)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "DOCKER_REPO_SAVED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   saved.Name,
		Details:  saved.URL,
	})
	writeJSON(w, http.StatusOK, map[string]any{"repo": saved.ToPublic()})
}

func (s *Server) handlePanelDeleteRepo(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !s.store.DeleteDockerRepo(id) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "仓库不存在"})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "warning",
		Action:   "DOCKER_REPO_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   id,
		Details:  "Removed Docker registry configuration",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handlePanelTestRepo(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	repo, ok := s.store.GetDockerRepo(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "仓库不存在"})
		return
	}
	probeURL := strings.TrimRight(strings.TrimSpace(repo.URL), "/") + "/v2/"
	parsedProbe, parseErr := url.Parse(probeURL)
	if parseErr != nil || (parsedProbe.Scheme != "http" && parsedProbe.Scheme != "https") || parsedProbe.Hostname() == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "无效的镜像仓库地址，仅支持 http/https"})
		return
	}
	client := crypto.NewSafeHTTPClient(6*time.Second, true)
	req, reqErr := http.NewRequestWithContext(r.Context(), http.MethodGet, probeURL, nil)
	var resp *http.Response
	var err error
	if reqErr != nil {
		err = reqErr
	} else {
		resp, err = client.Do(req)
	}
	status := "online"
	message := "仓库端点可达"
	if err != nil {
		status = "error"
		message = err.Error()
	} else {
		_ = resp.Body.Close()
		if resp.StatusCode >= 500 {
			status = "error"
			message = fmt.Sprintf("仓库返回状态码 %d", resp.StatusCode)
		} else {
			message = fmt.Sprintf("连接正常 (HTTP %d)", resp.StatusCode)
		}
	}
	repo.Status = status
	repo.LastCheckedAt = time.Now().UTC().Format(time.RFC3339)
	_, _ = s.store.UpsertDockerRepo(repo, nil)
	writeJSON(w, http.StatusOK, map[string]any{"ok": status == "online", "status": status, "message": message, "repo": repo.ToPublic()})
}

func (s *Server) handlePanelListTemplates(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"templates": s.store.ListComposeTemplates()})
}

func (s *Server) handlePanelSaveTemplate(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID          string `json:"id"`
		Name        string `json:"name"`
		Category    string `json:"category"`
		Description string `json:"description"`
		EnvHint     string `json:"envHint"`
		ComposeYaml string `json:"composeYaml"`
	}
	if err := decodeJSON(w, r, &body, 256*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if strings.TrimSpace(body.Name) == "" || strings.TrimSpace(body.ComposeYaml) == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "模板名称与 YAML 内容不能为空"})
		return
	}
	id := chi.URLParam(r, "id")
	if id == "" {
		id = strings.TrimSpace(body.ID)
	}
	cat := strings.TrimSpace(body.Category)
	if cat == "" {
		cat = "自定义"
	}
	saved, err := s.store.UpsertComposeTemplate(store.ComposeTemplate{
		ID:          id,
		Name:        strings.TrimSpace(body.Name),
		Category:    cat,
		Description: strings.TrimSpace(body.Description),
		EnvHint:     strings.TrimSpace(body.EnvHint),
		ComposeYaml: body.ComposeYaml,
		CreatedBy:   actorFromRequest(r),
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "COMPOSE_TEMPLATE_SAVED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   saved.Name,
		Details:  "category=" + saved.Category,
	})
	writeJSON(w, http.StatusOK, map[string]any{"template": saved})
}

func (s *Server) handlePanelDeleteTemplate(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !s.store.DeleteComposeTemplate(id) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "模板不存在"})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "warning",
		Action:   "COMPOSE_TEMPLATE_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   id,
		Details:  "Deleted custom Compose template",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handlePanelGetDockerSettings(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	settings := s.store.GetDockerDaemonSettings(nodeID)
	if settings.Version == "" {
		if out, err := exec.CommandContext(r.Context(), "docker", "version", "--format", "{{.Server.Version}}").Output(); err == nil {
			settings.Version = strings.TrimSpace(string(out))
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodeId": nodeID, "settings": settings})
}

func (s *Server) handlePanelPutDockerSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID   string                     `json:"nodeId"`
		Settings store.DockerDaemonSettings `json:"settings"`
	}
	if err := decodeJSON(w, r, &body, 128*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	saved, err := s.store.SaveDockerDaemonSettings(nodeID, body.Settings)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "warning",
		Action:   "DOCKER_SETTINGS_UPDATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   nodeID,
		Details:  fmt.Sprintf("cgroupDriver=%s, liveRestore=%v, ipv6=%v", saved.CgroupDriver, saved.LiveRestore, saved.IPv6),
	})
	writeJSON(w, http.StatusOK, map[string]any{"nodeId": nodeID, "settings": saved, "message": "Docker 配置已保存"})
}

func (s *Server) handlePanelDockerServiceAction(w http.ResponseWriter, r *http.Request) {
	action := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "action")))
	if action != "start" && action != "stop" && action != "restart" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "仅支持 start / stop / restart 操作"})
		return
	}
	nodeID := resolveNodeID(r, "")
	settings := s.store.GetDockerDaemonSettings(nodeID)
	message := "已执行 Docker 服务操作：" + action
	if nodeID == "local" {
		cmd := exec.CommandContext(r.Context(), "systemctl", action, "docker")
		if out, err := cmd.CombinedOutput(); err != nil {
			message = fmt.Sprintf("已记录状态（systemctl 返回：%s）", strings.TrimSpace(string(out)))
		}
	}
	if action == "stop" {
		settings.Running = false
	} else {
		settings.Running = true
		settings.Enabled = true
	}
	saved, _ := s.store.SaveDockerDaemonSettings(nodeID, settings)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "warning",
		Action:   "DOCKER_SERVICE_" + strings.ToUpper(action),
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   nodeID,
		Details:  message,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": message, "settings": saved})
}

func (s *Server) handlePanelBatchContainers(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID       string   `json:"nodeId"`
		ContainerIDs []string `json:"containerIds"`
		Action       string   `json:"action"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	if len(body.ContainerIDs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请至少选择一个容器"})
		return
	}
	action := strings.TrimSpace(body.Action)
	if action != "start" && action != "stop" && action != "restart" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "仅支持批量 start / stop / restart 操作"})
		return
	}
	type batchRes struct {
		ID      string `json:"id"`
		OK      bool   `json:"ok"`
		Message string `json:"message"`
	}
	results := make([]batchRes, 0, len(body.ContainerIDs))
	allOK := true
	var detailParts []string
	for _, cid := range body.ContainerIDs {
		out, err := s.panel.ContainerAction(r.Context(), nodeID, cid, action)
		if err != nil {
			allOK = false
			results = append(results, batchRes{ID: cid, OK: false, Message: err.Error()})
			detailParts = append(detailParts, cid+":"+err.Error())
		} else {
			results = append(results, batchRes{ID: cid, OK: true, Message: nonEmpty(out, "OK")})
			detailParts = append(detailParts, cid+":ok")
		}
	}
	sev := "info"
	if !allOK {
		sev = "warning"
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: sev,
		Action:   "DOCKER_BATCH_" + strings.ToUpper(action),
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%d containers)", nodeID, len(body.ContainerIDs)),
		Details:  strings.Join(detailParts, " | "),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": allOK, "results": results})
}

func (s *Server) handlePanelContainerAction(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	cid := chi.URLParam(r, "id")
	action := chi.URLParam(r, "action")
	out, err := s.panel.ContainerAction(r.Context(), nodeID, cid, action)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "DOCKER_CONTAINER_" + strings.ToUpper(action),
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/%s", nodeID, cid),
		Details:  out,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

func (s *Server) handlePanelContainerLogs(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	cid := chi.URLParam(r, "id")
	tail, _ := strconv.Atoi(r.URL.Query().Get("tail"))
	logs, err := s.panel.GetContainerLogs(r.Context(), nodeID, cid, tail)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"logs": logs})
}

func (s *Server) handlePanelContainerInspect(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	cid := chi.URLParam(r, "id")
	data, err := s.panel.InspectContainer(r.Context(), nodeID, cid)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"inspect": data})
}

// =========================================================================
// Docker Images, Volumes & Networks
// =========================================================================

func (s *Server) handlePanelListImages(w http.ResponseWriter, r *http.Request) {
	images, err := s.panel.ListImages(r.Context(), resolveNodeID(r, ""))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"images": images})
}

func (s *Server) handlePanelPullImage(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"nodeId"`
		Image  string `json:"image"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	out, err := s.panel.PullImage(r.Context(), nodeID, body.Image)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "DOCKER_IMAGE_PULL",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/%s", nodeID, body.Image),
		Details:  "Pulled Docker image",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

func (s *Server) handlePanelRemoveImage(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	imgID := chi.URLParam(r, "id")
	force := r.URL.Query().Get("force") == "true"
	out, err := s.panel.RemoveImage(r.Context(), nodeID, imgID, force)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "warning",
		Action:   "DOCKER_IMAGE_REMOVE",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/%s", nodeID, imgID),
		Details:  out,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

func (s *Server) handlePanelListVolumes(w http.ResponseWriter, r *http.Request) {
	volumes, err := s.panel.ListVolumes(r.Context(), resolveNodeID(r, ""))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"volumes": volumes})
}

func (s *Server) handlePanelListNetworks(w http.ResponseWriter, r *http.Request) {
	networks, err := s.panel.ListNetworks(r.Context(), resolveNodeID(r, ""))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"networks": networks})
}

// =========================================================================
// Compose Stacks
// =========================================================================

func (s *Server) handlePanelListStacks(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.URL.Query().Get("nodeId"))
	writeJSON(w, http.StatusOK, map[string]any{"stacks": s.store.ListPanelStacks(nodeID)})
}

func (s *Server) handlePanelDetectStacks(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	detected, err := s.panel.DetectComposeStacks(r.Context(), nodeID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"detected": detected})
}

func (s *Server) handlePanelImportStack(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID      string `json:"nodeId"`
		Name        string `json:"name"`
		WorkDir     string `json:"workDir"`
		ComposeFile string `json:"composeFile"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	stack, err := s.panel.ImportComposeStack(r.Context(), nodeID, body.Name, body.WorkDir, body.ComposeFile)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "COMPOSE_STACK_IMPORTED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/%s", nodeID, stack.Name),
		Details:  fmt.Sprintf("workDir=%s, composeFile=%s", stack.WorkDir, stack.ComposeFile),
	})
	writeJSON(w, http.StatusOK, map[string]any{"stack": stack, "output": fmt.Sprintf("已导入编排 %s（%s）", stack.Name, stack.ComposeFile)})
}

func (s *Server) handlePanelSaveStack(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID          string `json:"id"`
		NodeID      string `json:"nodeId"`
		Name        string `json:"name"`
		WorkDir     string `json:"workDir"`
		ComposeFile string `json:"composeFile"`
		ComposeYaml string `json:"composeYaml"`
		DeployNow   bool   `json:"deployNow"`
	}
	if err := decodeJSON(w, r, &body, 512*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	stack, out, err := s.panel.SaveComposeStackWithFile(r.Context(), body.ID, nodeID, body.Name, body.WorkDir, body.ComposeFile, body.ComposeYaml, body.DeployNow)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "output": out})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "COMPOSE_STACK_SAVED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/%s", nodeID, stack.Name),
		Details:  fmt.Sprintf("workDir=%s, deployNow=%v", stack.WorkDir, body.DeployNow),
	})
	writeJSON(w, http.StatusOK, map[string]any{"stack": stack, "output": out})
}

func (s *Server) handlePanelStackAction(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	action := chi.URLParam(r, "action")
	out, err := s.panel.ComposeStackAction(context.WithoutCancel(r.Context()), id, action)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "output": out})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "COMPOSE_STACK_" + strings.ToUpper(action),
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   id,
		Details:  "Executed Compose stack action: " + action,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

// =========================================================================
// File Manager
// =========================================================================

func (s *Server) handlePanelListFiles(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	p := nonEmpty(r.URL.Query().Get("path"), "/")
	cleanPath, entries, err := s.panel.ListFiles(r.Context(), nodeID, p)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": cleanPath, "entries": entries})
}

func (s *Server) handlePanelReadFile(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	p := r.URL.Query().Get("path")
	cleanPath, content, size, err := s.panel.ReadFile(r.Context(), nodeID, p)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": cleanPath, "content": content, "size": size})
}

func (s *Server) handlePanelWriteFile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID  string `json:"nodeId"`
		Path    string `json:"path"`
		Content string `json:"content"`
	}
	if err := decodeJSON(w, r, &body, 3*1024*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	if err := s.panel.WriteFile(r.Context(), nodeID, body.Path, body.Content); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "FILE_WRITTEN",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s:%s", nodeID, body.Path),
		Details:  fmt.Sprintf("Saved %d bytes", len(body.Content)),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": body.Path})
}

func (s *Server) handlePanelDownloadFile(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	p := r.URL.Query().Get("path")
	filename, data, err := s.panel.ReadFileBuffer(r.Context(), nodeID, p)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	w.Header().Set("Content-Type", "application/octet-stream")
	w.Header().Set("Content-Disposition", fmt.Sprintf("attachment; filename*=UTF-8''%s", url.PathEscape(filename)))
	w.Header().Set("Content-Length", strconv.Itoa(len(data)))
	w.WriteHeader(http.StatusOK)
	_, _ = w.Write(data)
}

func (s *Server) handlePanelMkdir(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"nodeId"`
		Path   string `json:"path"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	if err := s.panel.MakeDirectory(r.Context(), nodeID, body.Path); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": body.Path})
}

func (s *Server) handlePanelRenameFile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"nodeId"`
		From   string `json:"from"`
		To     string `json:"to"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	if err := s.panel.RenameFile(r.Context(), nodeID, body.From, body.To); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "FILE_RENAMED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s:%s", nodeID, body.From),
		Details:  "Renamed to " + body.To,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handlePanelUploadFile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID        string `json:"nodeId"`
		Dir           string `json:"dir"`
		Filename      string `json:"filename"`
		ContentBase64 string `json:"contentBase64"`
	}
	if err := decodeJSON(w, r, &body, 15*1024*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	fullPath, size, err := s.panel.UploadFileBase64(r.Context(), nodeID, body.Dir, body.Filename, body.ContentBase64)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "FILE_UPLOADED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s:%s", nodeID, fullPath),
		Details:  fmt.Sprintf("Uploaded %d bytes", size),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": fullPath, "size": size})
}

func (s *Server) handlePanelDeleteFile(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	p := r.URL.Query().Get("path")
	if err := s.panel.DeleteFile(r.Context(), nodeID, p); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "warning",
		Action:   "FILE_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s:%s", nodeID, p),
		Details:  "Removed file/directory",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

// =========================================================================
// Services, Listening Ports & Firewall
// =========================================================================

func (s *Server) handlePanelServices(w http.ResponseWriter, r *http.Request) {
	services, ports, systemdAvail, err := s.panel.ListServicesAndPorts(r.Context(), resolveNodeID(r, ""))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"services":         services,
		"ports":            ports,
		"systemdAvailable": systemdAvail,
	})
}

func (s *Server) handlePanelServiceAction(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	name := chi.URLParam(r, "name")
	action := chi.URLParam(r, "action")
	out, err := s.panel.ServiceAction(r.Context(), nodeID, name, action)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "warning",
		Action:   "SERVICE_" + strings.ToUpper(action),
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/%s", nodeID, name),
		Details:  out,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

func (s *Server) handlePanelFirewall(w http.ResponseWriter, r *http.Request) {
	fw, err := s.panel.GetFirewallStatus(r.Context(), resolveNodeID(r, ""))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"firewall": fw})
}

func (s *Server) handlePanelFirewallToggle(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"nodeId"`
		Enable bool   `json:"enable"`
	}
	if err := decodeJSON(w, r, &body, 16*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	fw, out, err := s.panel.ToggleFirewall(r.Context(), nodeID, body.Enable)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	action := "FIREWALL_DISABLE"
	if body.Enable {
		action = "FIREWALL_ENABLE"
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "warning",
		Action:   action,
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   nodeID,
		Details:  out,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "firewall": fw, "output": out})
}

func (s *Server) handlePanelFirewallAddRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"nodeId"`
		panel.FirewallRuleInput
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	fw, out, err := s.panel.AddFirewallRule(r.Context(), nodeID, body.FirewallRuleInput)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "warning",
		Action:   "FIREWALL_ADD_RULE",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/%s:%s", nodeID, body.Port, body.Protocol),
		Details:  fmt.Sprintf("%s from=%s %s", body.Action, body.Source, out),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "firewall": fw, "output": out})
}

func (s *Server) handlePanelFirewallDeleteRule(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"nodeId"`
		panel.FirewallDeleteInput
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	fw, out, err := s.panel.DeleteFirewallRule(r.Context(), nodeID, body.FirewallDeleteInput)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "warning",
		Action:   "FIREWALL_DELETE_RULE",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/#%d/%s", nodeID, body.Number, body.Port),
		Details:  out,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "firewall": fw, "output": out})
}

func (s *Server) handlePanelFirewallReload(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"nodeId"`
	}
	_ = decodeJSON(w, r, &body, 16*1024)
	nodeID := resolveNodeID(r, body.NodeID)
	fw, out, err := s.panel.ReloadFirewall(r.Context(), nodeID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "FIREWALL_RELOAD",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   nodeID,
		Details:  out,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "firewall": fw, "output": out})
}

// =========================================================================
// OpenResty, Websites & App Store
// =========================================================================

func (s *Server) handlePanelGetOpenResty(w http.ResponseWriter, r *http.Request) {
	st, err := s.panel.GetOpenRestyStatus(r.Context(), resolveNodeID(r, ""))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"status": st})
}

func (s *Server) handlePanelInitOpenResty(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"nodeId"`
		panel.InitOpenRestyInput
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	st, out, err := s.panel.InitOpenResty(r.Context(), nodeID, body.InitOpenRestyInput)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "output": out})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "success",
		Action:   "OPENRESTY_INITIALIZED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s:%s", nodeID, st.Config.BaseDir),
		Details:  fmt.Sprintf("HTTP=%d HTTPS=%d", st.Config.HTTPPort, st.Config.HTTPSPort),
	})
	writeJSON(w, http.StatusOK, map[string]any{"status": st, "output": out})
}

func (s *Server) handlePanelReloadOpenResty(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"nodeId"`
	}
	_ = decodeJSON(w, r, &body, 8*1024)
	nodeID := resolveNodeID(r, body.NodeID)
	out, err := s.panel.ReloadOpenResty(r.Context(), nodeID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out, "message": out})
}

func (s *Server) handlePanelActionOpenResty(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"nodeId"`
		Action string `json:"action"`
	}
	if err := decodeJSON(w, r, &body, 8*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	st, out, err := s.panel.ControlOpenResty(r.Context(), nodeID, body.Action)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "output": out})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "OPENRESTY_" + strings.ToUpper(strings.TrimSpace(body.Action)),
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   nodeID,
		Details:  out,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "status": st, "output": out, "message": out})
}

func (s *Server) handlePanelListWebsiteGroups(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"groups": s.store.ListPanelWebsiteGroups()})
}

func (s *Server) handlePanelSaveWebsiteGroup(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID     string `json:"id"`
		Name   string `json:"name"`
		Color  string `json:"color"`
		Remark string `json:"remark"`
	}
	if err := decodeJSON(w, r, &body, 16*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "分组名称不能为空"})
		return
	}
	grp, err := s.store.UpsertPanelWebsiteGroup(store.PanelWebsiteGroup{
		ID:     strings.TrimSpace(body.ID),
		Name:   name,
		Color:  strings.TrimSpace(body.Color),
		Remark: strings.TrimSpace(body.Remark),
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"group": grp, "groups": s.store.ListPanelWebsiteGroups()})
}

func (s *Server) handlePanelDeleteWebsiteGroup(w http.ResponseWriter, r *http.Request) {
	id := strings.TrimSpace(chi.URLParam(r, "id"))
	if id == "grp-default" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "默认分组不可删除"})
		return
	}
	if _, err := s.store.DeletePanelWebsiteGroup(id); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "groups": s.store.ListPanelWebsiteGroups()})
}

func (s *Server) filterWebsitesByGroupPerm(r *http.Request, list []store.PanelWebsite) []store.PanelWebsite {
	if _, restricted := s.userAllowedWebsiteGroups(r); !restricted {
		return list
	}
	out := make([]store.PanelWebsite, 0, len(list))
	for _, w := range list {
		if s.canAccessWebsiteGroup(r, w.GroupID) {
			out = append(out, w)
		}
	}
	return out
}

func (s *Server) handlePanelListWebsites(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	writeJSON(w, http.StatusOK, map[string]any{"websites": s.filterWebsitesByGroupPerm(r, s.store.ListPanelWebsites(nodeID))})
}

func (s *Server) handlePanelListAllWebsites(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"websites": s.filterWebsitesByGroupPerm(r, s.store.ListPanelWebsites(""))})
}

func (s *Server) handlePanelSaveWebsite(w http.ResponseWriter, r *http.Request) {
	var body panel.SaveWebsiteInput
	if err := decodeJSON(w, r, &body, 128*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if !s.canAccessWebsiteGroup(r, body.GroupID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "当前账号无权在该网站分组下创建或修改站点"})
		return
	}
	body.NodeID = resolveNodeID(r, body.NodeID)
	site, out, err := s.panel.SaveWebsite(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if s.ssl != nil {
		if bindErr := s.ssl.SyncWebsiteBinding(r.Context(), site); bindErr != nil {
			out = strings.TrimSpace(out + "；证书自动同步提示: " + bindErr.Error())
		}
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "websites",
		Severity: "info",
		Action:   "WEBSITE_SAVED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/%s", site.NodeID, site.PrimaryDomain),
		Details:  fmt.Sprintf("group=%s type=%s https=%v", site.GroupID, site.Type, site.HTTPSEnabled),
	})
	writeJSON(w, http.StatusOK, map[string]any{"website": site, "output": out})
}

func (s *Server) handlePanelToggleWebsite(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if existing, ok := s.store.GetPanelWebsite(id); ok && !s.canAccessWebsiteGroup(r, existing.GroupID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "当前账号无权操作该分组下的站点"})
		return
	}
	var body struct {
		Enabled bool `json:"enabled"`
	}
	if err := decodeJSON(w, r, &body, 16*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	site, out, err := s.panel.ToggleWebsite(r.Context(), id, body.Enabled)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"website": site, "output": out})
}

func (s *Server) handlePanelDeleteWebsite(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	existing, exists := s.store.GetPanelWebsite(id)
	if exists && !s.canAccessWebsiteGroup(r, existing.GroupID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "当前账号无权删除该分组下的站点"})
		return
	}
	out, err := s.panel.DeleteWebsite(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if s.ssl != nil {
		s.ssl.RemoveWebsiteDeployments(id)
	}
	target := id
	if exists {
		target = fmt.Sprintf("%s/%s", existing.NodeID, existing.PrimaryDomain)
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "websites",
		Severity: "warning",
		Action:   "WEBSITE_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   target,
		Details:  out,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

func (s *Server) handlePanelUpdateWebsite(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	existing, ok := s.store.GetPanelWebsite(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "站点不存在"})
		return
	}
	if !s.canAccessWebsiteGroup(r, existing.GroupID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "当前账号无权修改该分组下的站点"})
		return
	}
	var patch struct {
		Name               *string                         `json:"name"`
		PrimaryDomain      *string                         `json:"primaryDomain"`
		Aliases            []string                        `json:"aliases"`
		DomainEntries      []store.PanelWebsiteDomainEntry `json:"domainEntries"`
		Type               *string                         `json:"type"`
		ProjectType        *string                         `json:"projectType"`
		RuntimeLanguage    *string                         `json:"runtimeLanguage"`
		RuntimeMode        *string                         `json:"runtimeMode"`
		RuntimeID          *string                         `json:"runtimeId"`
		RuntimeName        *string                         `json:"runtimeName"`
		Alias              *string                         `json:"alias"`
		GroupID            *string                         `json:"groupId"`
		GroupName          *string                         `json:"groupName"`
		Enabled            *bool                           `json:"enabled"`
		ListenIPv6         *bool                           `json:"listenIpv6"`
		HTTPPort           *int                            `json:"httpPort"`
		HTTPSEnabled       *bool                           `json:"httpsEnabled"`
		HTTPSPort          *int                            `json:"httpsPort"`
		ForceHTTPS         *bool                           `json:"forceHttps"`
		HTTP2              *bool                           `json:"http2"`
		Gzip               *bool                           `json:"gzip"`
		WebSocket          *bool                           `json:"websocket"`
		SslCertID          *string                         `json:"sslCertId"`
		ProxyPass          *string                         `json:"proxyPass"`
		RedirectURL        *string                         `json:"redirectUrl"`
		RedirectCode       *int                            `json:"redirectCode"`
		SubsitePath        *string                         `json:"subsitePath"`
		ParentSiteID       *string                         `json:"parentSiteId"`
		TcpProtocol        *string                         `json:"tcpProtocol"`
		TcpListenPort      *int                            `json:"tcpListenPort"`
		TcpTarget          *string                         `json:"tcpTarget"`
		RootDir            *string                         `json:"rootDir"`
		IndexFiles         *string                         `json:"indexFiles"`
		RunSubDir          *string                         `json:"runSubDir"`
		RewritePreset      *string                         `json:"rewritePreset"`
		RewriteConf        *string                         `json:"rewriteConf"`
		FastcgiPass        *string                         `json:"fastcgiPass"`
		RunCommand         *string                         `json:"runCommand"`
		RunDir             *string                         `json:"runDir"`
		HSTS               *bool                           `json:"hsts"`
		ClientMaxBodySize  *string                         `json:"clientMaxBodySize"`
		AntiHotlinkEnabled *bool                           `json:"antiHotlinkEnabled"`
		AntiHotlinkDomains *string                         `json:"antiHotlinkDomains"`
		AntiHotlinkExts    *string                         `json:"antiHotlinkExts"`
		RateLimitEnabled   *bool                           `json:"rateLimitEnabled"`
		RateLimitConn      *int                            `json:"rateLimitConn"`
		RateLimitRate      *string                         `json:"rateLimitRate"`
		IpAccessMode       *string                         `json:"ipAccessMode"`
		IpAccessList       *string                         `json:"ipAccessList"`
		WafEnabled         *bool                           `json:"wafEnabled"`
		WafMode            *string                         `json:"wafMode"`
		WafSqlInjection    *bool                           `json:"wafSqlInjection"`
		WafXss             *bool                           `json:"wafXss"`
		WafPathTraversal   *bool                           `json:"wafPathTraversal"`
		WafScannerBlock    *bool                           `json:"wafScannerBlock"`
		WafCcEnabled       *bool                           `json:"wafCcEnabled"`
		WafCcRate          *int                            `json:"wafCcRate"`
		WafCcBurst         *int                            `json:"wafCcBurst"`
		WafCcStatus        *int                            `json:"wafCcStatus"`
		WafIpWhitelist      *string                         `json:"wafIpWhitelist"`
		WafCustomRules      *string                         `json:"wafCustomRules"`
		ProxyRules          *[]store.PanelProxyRule         `json:"proxyRules"`
		AlertEnabled        *bool                           `json:"alertEnabled"`
		AlertSslExpireDays  *int                            `json:"alertSslExpireDays"`
		AlertOnSiteDown     *bool                           `json:"alertOnSiteDown"`
		AlertHealthPath     *string                         `json:"alertHealthPath"`
		AlertExpectedStatus *int                            `json:"alertExpectedStatus"`
		AlertChannelIDs     *[]string                       `json:"alertChannelIds"`
		DatabaseID          *string                         `json:"databaseId"`
		DatabaseName        *string                         `json:"databaseName"`
		FtpAccount          *string                         `json:"ftpAccount"`
		Remark              *string                         `json:"remark"`
	}
	if err := decodeJSON(w, r, &patch, 128*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}

	enabled := existing.Enabled
	listenIPv6 := existing.ListenIPv6
	http2 := existing.HTTP2
	gzip := existing.Gzip
	ws := existing.WebSocket
	input := panel.SaveWebsiteInput{
		ID:                 existing.ID,
		NodeID:             existing.NodeID,
		Name:               existing.Name,
		PrimaryDomain:      existing.PrimaryDomain,
		Aliases:            existing.Aliases,
		DomainEntries:      existing.DomainEntries,
		Type:               existing.Type,
		ProjectType:        existing.ProjectType,
		RuntimeLanguage:    existing.RuntimeLanguage,
		RuntimeMode:        existing.RuntimeMode,
		RuntimeID:          existing.RuntimeID,
		RuntimeName:        existing.RuntimeName,
		AppID:              existing.AppID,
		AppName:            existing.AppName,
		AppSource:          existing.AppSource,
		GroupID:            existing.GroupID,
		GroupName:          existing.GroupName,
		Alias:              existing.Alias,
		Enabled:            &enabled,
		ListenIPv6:         &listenIPv6,
		AllowFirewall:      existing.AllowFirewall,
		HTTPPort:           existing.HTTPPort,
		HTTPSEnabled:       existing.HTTPSEnabled,
		HTTPSPort:          existing.HTTPSPort,
		ForceHTTPS:         existing.ForceHTTPS,
		HTTP2:              &http2,
		Gzip:               &gzip,
		WebSocket:          &ws,
		SslCertID:          existing.SslCertID,
		ProxyPass:          existing.ProxyPass,
		RedirectURL:        existing.RedirectURL,
		RedirectCode:       existing.RedirectCode,
		SubsitePath:        existing.SubsitePath,
		ParentSiteID:       existing.ParentSiteID,
		TcpProtocol:        existing.TcpProtocol,
		TcpListenPort:      existing.TcpListenPort,
		TcpTarget:          existing.TcpTarget,
		RootDir:            existing.RootDir,
		IndexFiles:         existing.IndexFiles,
		RunSubDir:          existing.RunSubDir,
		RewritePreset:      existing.RewritePreset,
		RewriteConf:        existing.RewriteConf,
		FastcgiPass:        existing.FastcgiPass,
		RunCommand:         existing.RunCommand,
		RunDir:             existing.RunDir,
		HSTS:               existing.HSTS,
		ClientMaxBodySize:  existing.ClientMaxBodySize,
		AntiHotlinkEnabled: existing.AntiHotlinkEnabled,
		AntiHotlinkDomains: existing.AntiHotlinkDomains,
		AntiHotlinkExts:    existing.AntiHotlinkExts,
		RateLimitEnabled:   existing.RateLimitEnabled,
		RateLimitConn:      existing.RateLimitConn,
		RateLimitRate:      existing.RateLimitRate,
		IpAccessMode:       existing.IpAccessMode,
		IpAccessList:       existing.IpAccessList,
		WafEnabled:         existing.WafEnabled,
		WafMode:            existing.WafMode,
		WafSqlInjection:    existing.WafSqlInjection,
		WafXss:             existing.WafXss,
		WafPathTraversal:   existing.WafPathTraversal,
		WafScannerBlock:    existing.WafScannerBlock,
		WafCcEnabled:       existing.WafCcEnabled,
		WafCcRate:          existing.WafCcRate,
		WafCcBurst:         existing.WafCcBurst,
		WafCcStatus:        existing.WafCcStatus,
		WafIpWhitelist:      existing.WafIpWhitelist,
		WafCustomRules:      existing.WafCustomRules,
		ProxyRules:          existing.ProxyRules,
		AlertEnabled:        existing.AlertEnabled,
		AlertSslExpireDays:  existing.AlertSslExpireDays,
		AlertOnSiteDown:     existing.AlertOnSiteDown,
		AlertHealthPath:     existing.AlertHealthPath,
		AlertExpectedStatus: existing.AlertExpectedStatus,
		AlertChannelIDs:     existing.AlertChannelIDs,
		DatabaseID:          existing.DatabaseID,
		DatabaseName:        existing.DatabaseName,
		FtpAccount:          existing.FtpAccount,
		Remark:              existing.Remark,
	}
	if patch.Name != nil {
		input.Name = *patch.Name
	}
	if patch.PrimaryDomain != nil {
		input.PrimaryDomain = *patch.PrimaryDomain
	}
	if patch.Aliases != nil {
		input.Aliases = patch.Aliases
	}
	if patch.DomainEntries != nil {
		input.DomainEntries = patch.DomainEntries
	}
	if patch.Type != nil {
		input.Type = *patch.Type
	}
	if patch.ProjectType != nil {
		input.ProjectType = *patch.ProjectType
	}
	if patch.RuntimeLanguage != nil {
		input.RuntimeLanguage = *patch.RuntimeLanguage
	}
	if patch.RuntimeMode != nil {
		input.RuntimeMode = *patch.RuntimeMode
	}
	if patch.RuntimeID != nil {
		input.RuntimeID = *patch.RuntimeID
	}
	if patch.RuntimeName != nil {
		input.RuntimeName = *patch.RuntimeName
	}
	if patch.Alias != nil {
		input.Alias = *patch.Alias
	}
	if patch.GroupID != nil {
		input.GroupID = *patch.GroupID
		if patch.GroupName == nil {
			if g, ok := s.store.GetPanelWebsiteGroup(*patch.GroupID); ok {
				input.GroupName = g.Name
			}
		}
	}
	if patch.GroupName != nil {
		input.GroupName = *patch.GroupName
	}
	if patch.Enabled != nil {
		input.Enabled = patch.Enabled
	}
	if patch.ListenIPv6 != nil {
		input.ListenIPv6 = patch.ListenIPv6
	}
	if patch.HTTPPort != nil {
		input.HTTPPort = *patch.HTTPPort
	}
	if patch.HTTPSEnabled != nil {
		input.HTTPSEnabled = *patch.HTTPSEnabled
	}
	if patch.HTTPSPort != nil {
		input.HTTPSPort = *patch.HTTPSPort
	}
	if patch.ForceHTTPS != nil {
		input.ForceHTTPS = *patch.ForceHTTPS
	}
	if patch.HTTP2 != nil {
		input.HTTP2 = patch.HTTP2
	}
	if patch.Gzip != nil {
		input.Gzip = patch.Gzip
	}
	if patch.WebSocket != nil {
		input.WebSocket = patch.WebSocket
	}
	if patch.SslCertID != nil {
		input.SslCertID = *patch.SslCertID
	}
	if patch.ProxyPass != nil {
		input.ProxyPass = *patch.ProxyPass
	}
	if patch.RedirectURL != nil {
		input.RedirectURL = *patch.RedirectURL
	}
	if patch.RedirectCode != nil {
		input.RedirectCode = *patch.RedirectCode
	}
	if patch.SubsitePath != nil {
		input.SubsitePath = *patch.SubsitePath
	}
	if patch.ParentSiteID != nil {
		input.ParentSiteID = *patch.ParentSiteID
	}
	if patch.TcpProtocol != nil {
		input.TcpProtocol = *patch.TcpProtocol
	}
	if patch.TcpListenPort != nil {
		input.TcpListenPort = *patch.TcpListenPort
	}
	if patch.TcpTarget != nil {
		input.TcpTarget = *patch.TcpTarget
	}
	if patch.RootDir != nil {
		input.RootDir = *patch.RootDir
	}
	if patch.IndexFiles != nil {
		input.IndexFiles = *patch.IndexFiles
	}
	if patch.RunSubDir != nil {
		input.RunSubDir = *patch.RunSubDir
	}
	if patch.RewritePreset != nil {
		input.RewritePreset = *patch.RewritePreset
	}
	if patch.RewriteConf != nil {
		input.RewriteConf = *patch.RewriteConf
	}
	if patch.FastcgiPass != nil {
		input.FastcgiPass = *patch.FastcgiPass
	}
	if patch.RunCommand != nil {
		input.RunCommand = *patch.RunCommand
	}
	if patch.RunDir != nil {
		input.RunDir = *patch.RunDir
	}
	if patch.HSTS != nil {
		input.HSTS = *patch.HSTS
	}
	if patch.ClientMaxBodySize != nil {
		input.ClientMaxBodySize = *patch.ClientMaxBodySize
	}
	if patch.AntiHotlinkEnabled != nil {
		input.AntiHotlinkEnabled = *patch.AntiHotlinkEnabled
	}
	if patch.AntiHotlinkDomains != nil {
		input.AntiHotlinkDomains = *patch.AntiHotlinkDomains
	}
	if patch.AntiHotlinkExts != nil {
		input.AntiHotlinkExts = *patch.AntiHotlinkExts
	}
	if patch.RateLimitEnabled != nil {
		input.RateLimitEnabled = *patch.RateLimitEnabled
	}
	if patch.RateLimitConn != nil {
		input.RateLimitConn = *patch.RateLimitConn
	}
	if patch.RateLimitRate != nil {
		input.RateLimitRate = *patch.RateLimitRate
	}
	if patch.IpAccessMode != nil {
		input.IpAccessMode = *patch.IpAccessMode
	}
	if patch.IpAccessList != nil {
		input.IpAccessList = *patch.IpAccessList
	}
	if patch.WafEnabled != nil {
		input.WafEnabled = *patch.WafEnabled
	}
	if patch.WafMode != nil {
		input.WafMode = *patch.WafMode
	}
	if patch.WafSqlInjection != nil {
		input.WafSqlInjection = *patch.WafSqlInjection
	}
	if patch.WafXss != nil {
		input.WafXss = *patch.WafXss
	}
	if patch.WafPathTraversal != nil {
		input.WafPathTraversal = *patch.WafPathTraversal
	}
	if patch.WafScannerBlock != nil {
		input.WafScannerBlock = *patch.WafScannerBlock
	}
	if patch.WafCcEnabled != nil {
		input.WafCcEnabled = *patch.WafCcEnabled
	}
	if patch.WafCcRate != nil {
		input.WafCcRate = *patch.WafCcRate
	}
	if patch.WafCcBurst != nil {
		input.WafCcBurst = *patch.WafCcBurst
	}
	if patch.WafCcStatus != nil {
		input.WafCcStatus = *patch.WafCcStatus
	}
	if patch.WafIpWhitelist != nil {
		input.WafIpWhitelist = *patch.WafIpWhitelist
	}
	if patch.WafCustomRules != nil {
		input.WafCustomRules = *patch.WafCustomRules
	}
	if patch.ProxyRules != nil {
		input.ProxyRules = *patch.ProxyRules
	}
	if patch.AlertEnabled != nil {
		input.AlertEnabled = *patch.AlertEnabled
	}
	if patch.AlertSslExpireDays != nil {
		input.AlertSslExpireDays = *patch.AlertSslExpireDays
	}
	if patch.AlertOnSiteDown != nil {
		input.AlertOnSiteDown = *patch.AlertOnSiteDown
	}
	if patch.AlertHealthPath != nil {
		input.AlertHealthPath = *patch.AlertHealthPath
	}
	if patch.AlertExpectedStatus != nil {
		input.AlertExpectedStatus = *patch.AlertExpectedStatus
	}
	if patch.AlertChannelIDs != nil {
		input.AlertChannelIDs = *patch.AlertChannelIDs
	}
	if patch.DatabaseID != nil {
		input.DatabaseID = *patch.DatabaseID
	}
	if patch.DatabaseName != nil {
		input.DatabaseName = *patch.DatabaseName
	}
	if patch.FtpAccount != nil {
		input.FtpAccount = *patch.FtpAccount
	}
	if patch.Remark != nil {
		input.Remark = *patch.Remark
	}

	site, out, err := s.panel.SaveWebsite(r.Context(), input)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if s.ssl != nil {
		if bindErr := s.ssl.SyncWebsiteBinding(r.Context(), site); bindErr != nil {
			out = strings.TrimSpace(out + "；证书自动同步提示: " + bindErr.Error())
		}
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "WEBSITE_UPDATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/%s", site.NodeID, site.PrimaryDomain),
		Details:  fmt.Sprintf("type=%s https=%v", site.Type, site.HTTPSEnabled),
	})
	writeJSON(w, http.StatusOK, map[string]any{"website": site, "output": out})
}

func (s *Server) handlePanelBatchWebsites(w http.ResponseWriter, r *http.Request) {
	var body struct {
		IDs       []string `json:"ids"`
		Action    string   `json:"action"`
		GroupID   string   `json:"groupId"`
		GroupName string   `json:"groupName"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if len(body.IDs) == 0 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请先选择至少一个站点"})
		return
	}
	affected := 0
	switch strings.TrimSpace(body.Action) {
	case "enable", "disable":
		enabled := body.Action == "enable"
		for _, id := range body.IDs {
			if _, _, err := s.panel.ToggleWebsite(r.Context(), strings.TrimSpace(id), enabled); err == nil {
				affected++
			}
		}
		label := "停用"
		if enabled {
			label = "启用"
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"affected": affected,
			"message":  fmt.Sprintf("已批量%s %d 个站点并重载配置", label, affected),
		})
	case "group":
		groupID := strings.TrimSpace(body.GroupID)
		if groupID == "" {
			groupID = "grp-default"
		}
		groupName := strings.TrimSpace(body.GroupName)
		if groupName == "" {
			if g, ok := s.store.GetPanelWebsiteGroup(groupID); ok {
				groupName = g.Name
			} else {
				groupName = "默认分组"
			}
		}
		for _, id := range body.IDs {
			if site, ok := s.store.GetPanelWebsite(strings.TrimSpace(id)); ok {
				site.GroupID = groupID
				site.GroupName = groupName
				if _, err := s.store.UpsertPanelWebsite(site); err == nil {
					affected++
				}
			}
		}
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"affected": affected,
			"message":  fmt.Sprintf("已将 %d 个站点移动至分组「%s」", affected, groupName),
		})
	case "delete":
		for _, id := range body.IDs {
			cleanID := strings.TrimSpace(id)
			if _, err := s.panel.DeleteWebsite(r.Context(), cleanID); err == nil {
				if s.ssl != nil {
					s.ssl.RemoveWebsiteDeployments(cleanID)
				}
				affected++
			}
		}
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "panel",
			Severity: "warning",
			Action:   "WEBSITES_BATCH_DELETED",
			Actor:    actorFromRequest(r),
			IP:       clientIP(r),
			Target:   strings.Join(body.IDs, ","),
			Details:  fmt.Sprintf("deleted=%d", affected),
		})
		writeJSON(w, http.StatusOK, map[string]any{
			"ok":       true,
			"affected": affected,
			"message":  fmt.Sprintf("已批量删除 %d 个站点", affected),
		})
	default:
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "不支持的批量操作"})
	}
}

func (s *Server) handlePanelGetWebsiteLogs(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	site, ok := s.store.GetPanelWebsite(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "站点不存在"})
		return
	}
	if !s.canAccessWebsiteGroup(r, site.GroupID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "当前账号无权查看该分组下的站点日志"})
		return
	}
	kind := "access"
	if r.URL.Query().Get("kind") == "error" {
		kind = "error"
	}
	logPath := s.panel.GetWebsiteLogPath(site, kind)
	_, content, _, err := s.panel.ReadFile(r.Context(), site.NodeID, logPath)
	if err != nil {
		writeJSON(w, http.StatusOK, map[string]any{"path": logPath, "content": ""})
		return
	}
	if len(content) > 256*1024 {
		content = content[len(content)-256*1024:]
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": logPath, "content": content})
}

func (s *Server) handlePanelWebsiteAnalytics(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	site, ok := s.store.GetPanelWebsite(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "站点不存在"})
		return
	}
	if !s.canAccessWebsiteGroup(r, site.GroupID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "当前账号无权查看该分组下的流量分析"})
		return
	}
	lines, _ := strconv.Atoi(strings.TrimSpace(r.URL.Query().Get("lines")))
	if lines <= 0 {
		lines = 1000
	}
	report, err := s.panel.AnalyzeWebsiteAccessLog(r.Context(), id, lines)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"analytics": report})
}

func (s *Server) handlePanelSyncWebsiteNode(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	site, ok := s.store.GetPanelWebsite(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "站点不存在"})
		return
	}
	if !s.canAccessWebsiteGroup(r, site.GroupID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "当前账号无权同步或迁移该分组下的站点"})
		return
	}
	var body panel.SyncWebsiteNodeInput
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if body.TargetGroupID != "" && !s.canAccessWebsiteGroup(r, body.TargetGroupID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "当前账号无权写入所选目标分组"})
		return
	}
	res, err := s.panel.SyncWebsiteToNode(r.Context(), id, body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	if body.IncludeSsl && s.ssl != nil && res.TargetWebsite.HTTPSEnabled {
		if bindErr := s.ssl.SyncWebsiteBinding(r.Context(), res.TargetWebsite); bindErr != nil {
			res.Message = res.Message + "（证书同步提示: " + bindErr.Error() + "）"
		} else {
			res.SslSynced = true
		}
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "websites",
		Severity: "info",
		Action:   "WEBSITE_NODE_SYNCED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s -> %s)", site.PrimaryDomain, res.SourceNodeID, res.TargetNodeID),
		Details:  fmt.Sprintf("mode=%s includeSsl=%v sslSynced=%v sourceDisabled=%v", res.Mode, body.IncludeSsl, res.SslSynced, res.SourceDisabled),
	})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handlePanelClearWebsiteLogs(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	site, ok := s.store.GetPanelWebsite(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "站点不存在"})
		return
	}
	if !s.canAccessWebsiteGroup(r, site.GroupID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "当前账号无权清空该分组下的站点日志"})
		return
	}
	kind := "access"
	if r.URL.Query().Get("kind") == "error" {
		kind = "error"
	}
	logPath := s.panel.GetWebsiteLogPath(site, kind)
	if err := s.panel.WriteFile(r.Context(), site.NodeID, logPath, ""); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "清空日志失败: " + err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "path": logPath, "message": fmt.Sprintf("已清空 %s.log", kind)})
}

func (s *Server) handlePanelSaveWebsiteConfig(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if existing, ok := s.store.GetPanelWebsite(id); ok && !s.canAccessWebsiteGroup(r, existing.GroupID) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "当前账号无权编辑该分组下的站点配置"})
		return
	}
	var body struct {
		Content string `json:"content"`
	}
	if err := decodeJSON(w, r, &body, 512*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	out, err := s.panel.SaveWebsiteRawConfig(r.Context(), id, body.Content, actorFromRequest(r))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "websites",
		Severity: "info",
		Action:   "WEBSITE_CONFIG_SAVED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   id,
		Details:  fmt.Sprintf("saved %d bytes with auto-snapshot", len(body.Content)),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

func (s *Server) handlePanelListWebsiteSnapshots(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, ok := s.store.GetPanelWebsite(id); !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "站点不存在"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"snapshots": s.store.ListPanelWebsiteSnapshots(id)})
}

func (s *Server) handlePanelRestoreWebsiteSnapshot(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	snapID := chi.URLParam(r, "snapId")
	out, err := s.panel.RestoreWebsiteSnapshot(r.Context(), id, snapID, actorFromRequest(r))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "warning",
		Action:   "WEBSITE_SNAPSHOT_RESTORED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   id,
		Details:  "snapshot=" + snapID,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

func (s *Server) handlePanelDeleteWebsiteSnapshot(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	snapID := chi.URLParam(r, "snapId")
	snap, ok := s.store.GetPanelWebsiteSnapshot(snapID)
	if !ok || snap.WebsiteID != id {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "历史快照不存在"})
		return
	}
	if _, err := s.store.DeletePanelWebsiteSnapshot(snapID); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handlePanelListWebsiteBackups(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, ok := s.store.GetPanelWebsite(id); !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "站点不存在"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"backups": s.store.ListPanelWebsiteBackups(id)})
}

func (s *Server) handlePanelCreateWebsiteBackup(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var body struct {
		IncludeFiles *bool  `json:"includeFiles"`
		IncludeConf  *bool  `json:"includeConf"`
		MaxKeep      int    `json:"maxKeep"`
		Remark       string `json:"remark"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	incFiles := body.IncludeFiles == nil || *body.IncludeFiles
	incConf := body.IncludeConf == nil || *body.IncludeConf
	bk, err := s.panel.CreateWebsiteBackup(r.Context(), id, incFiles, incConf, body.MaxKeep, body.Remark)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "WEBSITE_BACKUP_CREATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/%s", bk.NodeID, bk.PrimaryDomain),
		Details:  fmt.Sprintf("file=%s size=%d", bk.Filename, bk.SizeBytes),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"backup": bk, "message": "站点备份已创建：" + bk.Filename})
}

func (s *Server) handlePanelRestoreWebsiteBackup(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	backupID := chi.URLParam(r, "backupId")
	out, err := s.panel.RestoreWebsiteBackup(r.Context(), id, backupID, actorFromRequest(r))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "warning",
		Action:   "WEBSITE_BACKUP_RESTORED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   id,
		Details:  "backup=" + backupID,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

func (s *Server) handlePanelDeleteWebsiteBackup(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	backupID := chi.URLParam(r, "backupId")
	if err := s.panel.DeleteWebsiteBackup(r.Context(), id, backupID); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handlePanelGetWebsiteWafLogs(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	site, ok := s.store.GetPanelWebsite(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "站点不存在"})
		return
	}
	logPath := s.panel.GetWebsiteLogPath(site, "error")
	_, content, _, err := s.panel.ReadFile(r.Context(), site.NodeID, logPath)
	events := make([]string, 0)
	if err == nil && content != "" {
		lines := strings.Split(content, "\n")
		for i := len(lines) - 1; i >= 0 && len(events) < 200; i-- {
			ln := strings.TrimSpace(lines[i])
			if strings.Contains(ln, "[NP-WAF]") {
				events = append(events, ln)
			}
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{"path": logPath, "events": events, "count": len(events)})
}

func (s *Server) handlePanelCheckWebsiteAlert(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var body struct {
		TriggerNotify bool `json:"triggerNotify"`
		ForceTest     bool `json:"forceTest"`
	}
	_ = decodeJSON(w, r, &body, 16*1024)

	res, site, err := s.panel.CheckWebsiteAlert(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}

	notified := false
	deliverySummary := ""
	shouldDispatch := body.ForceTest || (body.TriggerNotify && (res.SslAlertTriggered || res.SiteDownTriggered))
	if shouldDispatch && s.notifier != nil {
		eventType := "website_alert"
		sev := "critical"
		title := fmt.Sprintf("站点异常告警: %s", site.PrimaryDomain)
		if body.ForceTest {
			sev = "info"
			title = fmt.Sprintf("站点告警测试通知: %s", site.PrimaryDomain)
		} else if res.SslAlertTriggered && !res.SiteDownTriggered {
			eventType = "ssl_expiring"
			sev = "warning"
			if res.Status == "critical" {
				sev = "critical"
			}
			title = fmt.Sprintf("SSL 证书到期告警: %s", site.PrimaryDomain)
		}
		rec := s.notifier.EmitEvent(r.Context(), notifier.EmitInput{
			Event:      eventType,
			Severity:   sev,
			Title:      title,
			Message:    res.Message,
			Source:     fmt.Sprintf("website:%s/%s", site.NodeID, site.PrimaryDomain),
			Actor:      actorFromRequest(r),
			IP:         clientIP(r),
			ChannelIDs: site.AlertChannelIDs,
		})
		notified = rec.DeliveryStatus == "sent" || rec.DeliveryStatus == "partial"
		deliverySummary = rec.DeliverySummary
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"result":          res,
		"website":         site,
		"notified":        notified,
		"deliverySummary": deliverySummary,
	})
}

func (s *Server) handlePanelSweepWebsiteAlerts(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID        string `json:"nodeId"`
		TriggerNotify *bool  `json:"triggerNotify"`
	}
	_ = decodeJSON(w, r, &body, 16*1024)
	nodeID := strings.TrimSpace(body.NodeID)
	trigger := body.TriggerNotify == nil || *body.TriggerNotify

	sites := s.store.ListPanelWebsites(nodeID)
	results := make([]panel.WebsiteAlertCheckResult, 0)
	warnings := 0
	criticals := 0
	notifiedCount := 0

	for _, st := range sites {
		if !st.AlertEnabled && !st.HTTPSEnabled {
			continue
		}
		res, updatedSite, err := s.panel.CheckWebsiteAlert(r.Context(), st.ID)
		if err != nil {
			continue
		}
		results = append(results, res)
		if res.Status == "warning" {
			warnings++
		} else if res.Status == "critical" {
			criticals++
		}
		if trigger && s.notifier != nil && (res.SslAlertTriggered || res.SiteDownTriggered) {
			eventType := "website_alert"
			sev := res.Status
			title := fmt.Sprintf("站点异常告警: %s", updatedSite.PrimaryDomain)
			if res.SslAlertTriggered && !res.SiteDownTriggered {
				eventType = "ssl_expiring"
				title = fmt.Sprintf("SSL 证书到期告警: %s", updatedSite.PrimaryDomain)
			}
			rec := s.notifier.EmitEvent(r.Context(), notifier.EmitInput{
				Event:      eventType,
				Severity:   sev,
				Title:      title,
				Message:    res.Message,
				Source:     fmt.Sprintf("website:%s/%s", updatedSite.NodeID, updatedSite.PrimaryDomain),
				Actor:      actorFromRequest(r),
				IP:         clientIP(r),
				ChannelIDs: updatedSite.AlertChannelIDs,
			})
			if rec.DeliveryStatus == "sent" || rec.DeliveryStatus == "partial" {
				notifiedCount++
			}
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"checked":       len(results),
		"warnings":      warnings,
		"criticals":     criticals,
		"notifiedCount": notifiedCount,
		"results":       results,
		"message":       fmt.Sprintf("已完成 %d 个站点告警巡检（预警 %d，严重 %d，触发通知 %d）", len(results), warnings, criticals, notifiedCount),
	})
}

func (s *Server) handlePanelAppStore(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	templates := panel.AppStoreTemplates()
	installedMap := make(map[string]store.InstalledAppRecord)
	for _, rec := range s.store.ListInstalledApps(nodeID) {
		installedMap[rec.AppID] = rec
	}
	out := make([]map[string]any, 0, len(templates))
	for _, tpl := range templates {
		item := map[string]any{
			"id":                 tpl.ID,
			"name":               tpl.Name,
			"category":           tpl.Category,
			"description":        tpl.Description,
			"image":              tpl.Image,
			"defaultPort":        tpl.DefaultPort,
			"singleMountSummary": tpl.SingleMountSummary,
			"defaultName":        tpl.DefaultName,
			"composeTemplate":    tpl.ComposeTemplate,
			"version":            "latest",
			"latestVersion":      "latest",
			"versions":           []string{"latest"},
		}
		if rec, ok := installedMap[tpl.ID]; ok {
			item["installed"] = true
			item["installedName"] = rec.InstalledName
			item["installedVersion"] = rec.InstalledVer
			item["installedStatus"] = nonEmpty(rec.InstalledStatus, "running")
			item["installedAt"] = rec.InstalledAt
			item["workDir"] = rec.WorkDir
			if rec.Port > 0 {
				item["port"] = rec.Port
			}
			if strings.TrimSpace(rec.ComposeYAML) != "" {
				item["composeTemplate"] = rec.ComposeYAML
			}
		}
		out = append(out, item)
	}
	writeJSON(w, http.StatusOK, map[string]any{"templates": out})
}

func (s *Server) handlePanelGetAppStoreSettings(w http.ResponseWriter, _ *http.Request) {
	cfg := s.store.GetAppStoreSettings()
	templates := panel.AppStoreTemplates()
	writeJSON(w, http.StatusOK, map[string]any{
		"settings": map[string]any{
			"repoUrl":           cfg.RepoURL,
			"localDir":          cfg.LocalDir,
			"autoSync":          cfg.AutoSync,
			"syncIntervalHours": cfg.SyncIntervalHours,
			"mcpAutoEnabled":    cfg.McpAutoEnabled,
			"lastSyncAt":        cfg.LastSyncAt,
			"totalApps":         len(templates),
		},
	})
}

func (s *Server) handlePanelSaveAppStoreSettings(w http.ResponseWriter, r *http.Request) {
	var body struct {
		RepoURL           *string `json:"repoUrl"`
		LocalDir          *string `json:"localDir"`
		AutoSync          *bool   `json:"autoSync"`
		SyncIntervalHours *int    `json:"syncIntervalHours"`
		McpAutoEnabled    *bool   `json:"mcpAutoEnabled"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	cfg := s.store.GetAppStoreSettings()
	if body.RepoURL != nil {
		cfg.RepoURL = strings.TrimSpace(*body.RepoURL)
	}
	if body.LocalDir != nil {
		cfg.LocalDir = strings.TrimSpace(*body.LocalDir)
	}
	if body.AutoSync != nil {
		cfg.AutoSync = *body.AutoSync
	}
	if body.SyncIntervalHours != nil && *body.SyncIntervalHours > 0 {
		cfg.SyncIntervalHours = *body.SyncIntervalHours
	}
	if body.McpAutoEnabled != nil {
		cfg.McpAutoEnabled = *body.McpAutoEnabled
	}
	if err := s.store.SaveAppStoreSettings(cfg); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "settings": cfg})
}

func (s *Server) handlePanelSyncAppStore(w http.ResponseWriter, _ *http.Request) {
	cfg := s.store.GetAppStoreSettings()
	cfg.LastSyncAt = time.Now().UTC().Format(time.RFC3339)
	_ = s.store.SaveAppStoreSettings(cfg)
	total := len(panel.AppStoreTemplates())
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"total":    total,
		"syncedAt": cfg.LastSyncAt,
		"message":  fmt.Sprintf("已同步应用商店目录（共 %d 个可用模板）", total),
	})
}

func (s *Server) handlePanelSyncLocalAppStore(w http.ResponseWriter, _ *http.Request) {
	cfg := s.store.GetAppStoreSettings()
	cfg.LastSyncAt = time.Now().UTC().Format(time.RFC3339)
	_ = s.store.SaveAppStoreSettings(cfg)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":       true,
		"total":    0,
		"syncedAt": cfg.LastSyncAt,
		"message":  fmt.Sprintf("已扫描本地应用目录 %s", cfg.LocalDir),
	})
}

func (s *Server) handlePanelInstallApp(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID         string `json:"nodeId"`
		AppID          string `json:"appId"`
		Name           string `json:"name"`
		Version        string `json:"version"`
		Port           string `json:"port"`
		WorkDir        string `json:"workDir"`
		ComposeYAML    string `json:"composeYaml"`
		AutoCreateSite bool   `json:"autoCreateSite"`
		SiteDomain     string `json:"siteDomain"`
		SiteGroupID    string `json:"siteGroupId"`
		SiteSslCertID  string `json:"siteSslCertId"`
		SiteWebsocket  *bool  `json:"siteWebsocket"`
	}
	if err := decodeJSON(w, r, &body, 256*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	appID := strings.TrimSpace(body.AppID)
	var tpl *panel.AppTemplate
	for _, item := range panel.AppStoreTemplates() {
		if item.ID == appID {
			cp := item
			tpl = &cp
			break
		}
	}
	if tpl == nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "应用模板不存在"})
		return
	}
	instName := nonEmpty(strings.TrimSpace(body.Name), tpl.DefaultName)
	instVer := nonEmpty(strings.TrimSpace(body.Version), "latest")
	workDir := strings.TrimSpace(body.WorkDir)
	if workDir == "" {
		if tpl.ID == "openresty" {
			workDir = panel.DefaultOpenRestyBaseDir()
		} else {
			workDir = path.Join(panel.DefaultDataDir(), "apps", instName)
		}
	}
	composeYAML := body.ComposeYAML
	if strings.TrimSpace(composeYAML) == "" {
		composeYAML = tpl.ComposeTemplate
	}
	// Guard against invalid openresty tag like "latest-0-alpine"
	if tpl.ID == "openresty" {
		composeYAML = strings.ReplaceAll(composeYAML, "openresty/openresty:latest-0-alpine", "openresty/openresty:alpine")
	}

	var portNum int
	if p := strings.TrimSpace(body.Port); p != "" {
		if n, err := strconv.Atoi(p); err == nil && n > 0 && n <= 65535 {
			portNum = n
		}
	}

	stackID := "app-" + tpl.ID + "-" + nodeID
	if tpl.ID == "openresty" {
		stackID = "stack-openresty"
	}
	stack, out, err := s.panel.SaveComposeStack(r.Context(), stackID, nodeID, instName, workDir, composeYAML, true)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "应用部署失败：" + err.Error(), "output": out})
		return
	}

	rec := store.InstalledAppRecord{
		AppID:           tpl.ID,
		NodeID:          nodeID,
		InstalledName:   instName,
		InstalledVer:    instVer,
		InstalledStatus: "running",
		WorkDir:         workDir,
		Port:            portNum,
		ComposeYAML:     composeYAML,
	}
	_ = s.store.UpsertInstalledApp(rec)

	siteMsg := ""
	if body.AutoCreateSite && strings.TrimSpace(body.SiteDomain) != "" {
		domain := strings.ToLower(strings.TrimSpace(body.SiteDomain))
		targetPort := portNum
		if targetPort <= 0 {
			targetPort = 8080
		}
		en := true
		http2 := true
		gzip := true
		ws := body.SiteWebsocket == nil || *body.SiteWebsocket
		sslCertID := strings.TrimSpace(body.SiteSslCertID)
		httpsEnabled := sslCertID != ""
		createdSite, _, siteErr := s.panel.SaveWebsite(r.Context(), panel.SaveWebsiteInput{
			NodeID:        nodeID,
			Name:          tpl.Name + " 反代",
			PrimaryDomain: domain,
			Type:          "proxy",
			ProjectType:   "deployment",
			AppID:         tpl.ID,
			AppName:       tpl.Name,
			AppSource:     "appstore",
			GroupID:       strings.TrimSpace(body.SiteGroupID),
			Enabled:       &en,
			HTTPPort:      80,
			HTTPSEnabled:  httpsEnabled,
			SslCertID:     sslCertID,
			HTTP2:         &http2,
			Gzip:          &gzip,
			WebSocket:     &ws,
			ProxyPass:     fmt.Sprintf("http://127.0.0.1:%d", targetPort),
			Remark:        fmt.Sprintf("由应用商店联动创建 (%s)", instName),
		})
		if siteErr == nil {
			if httpsEnabled && s.ssl != nil {
				_ = s.ssl.SyncWebsiteBinding(r.Context(), createdSite)
			}
			siteMsg = "，并已创建反代网站 " + domain
		} else {
			siteMsg = "（创建反代网站失败：" + siteErr.Error() + "）"
		}
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "APPSTORE_INSTALL",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", instName, nodeID),
		Details:  tpl.Name + " " + instVer + siteMsg,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"app":     rec,
		"stack":   stack,
		"output":  out,
		"message": fmt.Sprintf("%s (%s) 已部署启动%s", tpl.Name, instVer, siteMsg),
	})
}

func (s *Server) handlePanelUpgradeApp(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"nodeId"`
		AppID  string `json:"appId"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	rec, ok := s.store.GetInstalledApp(strings.TrimSpace(body.AppID), nodeID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "未找到已安装的应用记录"})
		return
	}
	stackID := "app-" + rec.AppID + "-" + nodeID
	if rec.AppID == "openresty" {
		stackID = "stack-openresty"
	}
	_, out, err := s.panel.SaveComposeStack(r.Context(), stackID, nodeID, rec.InstalledName, rec.WorkDir, rec.ComposeYAML, true)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "应用升级失败：" + err.Error(), "output": out})
		return
	}
	rec.InstalledStatus = "running"
	_ = s.store.UpsertInstalledApp(rec)
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"app":     rec,
		"output":  out,
		"message": fmt.Sprintf("%s 已重新拉取并升级完成", rec.InstalledName),
	})
}

func (s *Server) handlePanelUninstallApp(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID string `json:"nodeId"`
		AppID  string `json:"appId"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	appID := strings.TrimSpace(body.AppID)
	if !s.store.DeleteInstalledApp(appID, nodeID) {
		writeJSON(w, http.StatusOK, map[string]any{"ok": true})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "warning",
		Action:   "APPSTORE_UNINSTALL",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", appID, nodeID),
		Details:  "Removed installed app record from App Store",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handlePanelGetStreamSni(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	cfg := s.panel.GetStreamSniConfig(r.Context(), nodeID)
	writeJSON(w, http.StatusOK, map[string]any{"config": cfg})
}

func (s *Server) handlePanelSaveStreamSni(w http.ResponseWriter, r *http.Request) {
	var body panel.SaveStreamSniInput
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	body.NodeID = resolveNodeID(r, body.NodeID)
	cfg, migrated, msg, err := s.panel.SaveStreamSniConfig(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "OPENRESTY_STREAM_SNI_UPDATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s:%d->%d", cfg.NodeID, cfg.ListenPort, cfg.DefaultPort),
		Details:  fmt.Sprintf("enabled=%v rules=%d migrated=%d autoMigrate=%v", cfg.Enabled, len(cfg.Rules), migrated, body.AutoMigrate443),
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"config":        cfg,
		"migratedCount": migrated,
		"message":       msg,
	})
}

// =========================================================================
// SSL & ACME Certificate Management
// =========================================================================

func (s *Server) handleSslListAccounts(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"accounts": s.ssl.ListAccounts()})
}

func (s *Server) handleSslCreateAccount(w http.ResponseWriter, r *http.Request) {
	var body panel.CreateAcmeAccountInput
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	acc, err := s.ssl.CreateAccount(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "info",
		Action:   "ACME_ACCOUNT_CREATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   acc.Email,
		Details:  fmt.Sprintf("provider=%s keyAlgo=%s", acc.Provider, acc.KeyAlgorithm),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"account": acc})
}

func (s *Server) handleSslDeleteAccount(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	ok, err := s.ssl.DeleteAccount(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "ACME 账号不存在"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSslListCertificates(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"certificates": s.ssl.ListCertificates()})
}

func (s *Server) handleSslExportPem(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	domain, certPem, keyPem, err := s.ssl.ExportCertificatePem(id)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "warning",
		Action:   "SSL_CERT_PEM_EXPORTED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   domain,
		Details:  "Exported PEM certificate & private key",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"primaryDomain": domain,
		"certPem":       certPem,
		"keyPem":        keyPem,
	})
}

func (s *Server) handleSslIssueAcme(w http.ResponseWriter, r *http.Request) {
	var body panel.IssueAcmeInput
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	cert, err := s.ssl.IssueAcmeCertificate(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{
			"error":   err.Error(),
			"lastLog": cert.LastLog,
		})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "success",
		Action:   "SSL_ACME_ISSUED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   cert.PrimaryDomain,
		Details:  fmt.Sprintf("source=%s domains=%d", cert.Source, len(cert.Domains)),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"certificate": cert})
}

func (s *Server) handleSslUploadCert(w http.ResponseWriter, r *http.Request) {
	var body panel.UploadCertInput
	if err := decodeJSON(w, r, &body, 512*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	cert, err := s.ssl.UploadCertificate(body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "info",
		Action:   "SSL_CERT_UPLOADED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   cert.PrimaryDomain,
		Details:  "Uploaded custom PEM certificate",
	})
	writeJSON(w, http.StatusCreated, map[string]any{"certificate": cert})
}

func (s *Server) handleSslSelfSigned(w http.ResponseWriter, r *http.Request) {
	var body panel.SelfSignedCertInput
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	cert, err := s.ssl.CreateSelfSignedCert(body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "info",
		Action:   "SSL_SELF_SIGNED_CREATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   cert.PrimaryDomain,
		Details:  fmt.Sprintf("Pure-Go %s self-signed certificate", cert.KeyAlgorithm),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"certificate": cert})
}

func (s *Server) handleSslRenewCert(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var body struct {
		Force bool `json:"force"`
	}
	_ = decodeJSON(w, r, &body, 16*1024)
	cert, err := s.ssl.RenewCertificate(r.Context(), id, body.Force)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "certificate": cert})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "success",
		Action:   "SSL_CERT_RENEWED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   cert.PrimaryDomain,
		Details:  "Renewed ACME certificate",
	})
	writeJSON(w, http.StatusOK, map[string]any{"certificate": cert})
}

func (s *Server) handleSslDeployCert(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var body panel.DeployCertInput
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	cert, msg, err := s.ssl.DeployCertificate(r.Context(), id, body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "success",
		Action:   "SSL_CERT_DEPLOYED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   cert.PrimaryDomain,
		Details:  msg,
	})
	writeJSON(w, http.StatusOK, map[string]any{"certificate": cert, "message": msg})
}

func (s *Server) handleSslDeployAll(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	cert, okCount, failCount, err := s.ssl.DeployAllTargets(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	msg := fmt.Sprintf("已同步推送至 %d 个位置（失败 %d 个）", okCount, failCount)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "success",
		Action:   "SSL_CERT_DEPLOY_ALL",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   cert.PrimaryDomain,
		Details:  msg,
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"certificate": cert,
		"okCount":     okCount,
		"failCount":   failCount,
		"message":     msg,
	})
}

func (s *Server) handleSslUpdateDeployment(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	depID := chi.URLParam(r, "depId")
	var body struct {
		Remark string `json:"remark"`
	}
	if err := decodeJSON(w, r, &body, 16*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	cert, err := s.ssl.UpdateDeploymentRemark(id, depID, body.Remark)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"certificate": cert})
}

func (s *Server) handleSslDeleteDeployment(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	depID := chi.URLParam(r, "depId")
	cert, err := s.ssl.RemoveDeployment(id, depID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "info",
		Action:   "SSL_CERT_DEPLOYMENT_REMOVED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   cert.PrimaryDomain,
		Details:  "Removed deployment target " + depID,
	})
	writeJSON(w, http.StatusOK, map[string]any{"certificate": cert})
}

func (s *Server) handleSslUpdateCert(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var body struct {
		Name            *string `json:"name"`
		AutoRenew       *bool   `json:"autoRenew"`
		RenewBeforeDays *int    `json:"renewBeforeDays"`
		AutoPushOnRenew *bool   `json:"autoPushOnRenew"`
		Remark          *string `json:"remark"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	cert, err := s.ssl.UpdateCertificate(id, body.Name, body.AutoRenew, body.RenewBeforeDays, body.AutoPushOnRenew, body.Remark)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"certificate": cert})
}

func (s *Server) handleSslDeleteCert(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	ok, err := s.ssl.DeleteCertificate(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "证书不存在"})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "warning",
		Action:   "SSL_CERT_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   id,
		Details:  "Deleted managed SSL certificate",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleSslScanNode(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID     string `json:"nodeId"`
		AutoImport bool   `json:"autoImport"`
	}
	_ = decodeJSON(w, r, &body, 16*1024)
	nodeID := resolveNodeID(r, body.NodeID)
	found, importedCount, err := s.ssl.ScanNodeCertificates(r.Context(), nodeID, body.AutoImport)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"found":         found,
		"importedCount": importedCount,
	})
}

// =========================================================================
// Database Management
// =========================================================================

func (s *Server) handleDbList(w http.ResponseWriter, r *http.Request) {
	nodeID := strings.TrimSpace(r.URL.Query().Get("nodeId"))
	writeJSON(w, http.StatusOK, map[string]any{"databases": s.db.ListInstances(nodeID)})
}

func (s *Server) handleDbDiscover(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	containers, err := s.db.DiscoverDockerDatabases(r.Context(), nodeID)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"nodeId": nodeID, "containers": containers})
}

func (s *Server) handleDbCreate(w http.ResponseWriter, r *http.Request) {
	var body panel.UpsertDatabaseInput
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	inst, err := s.db.CreateInstance(body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "database",
		Severity: "info",
		Action:   "DATABASE_CREATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s (%s)", inst.Name, inst.Engine),
		Details:  fmt.Sprintf("mode=%s node=%s", inst.Mode, inst.NodeID),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"database": inst})
}

func (s *Server) handleDbUpdate(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var body panel.UpsertDatabaseInput
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	inst, err := s.db.UpdateInstance(id, body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "database",
		Severity: "info",
		Action:   "DATABASE_UPDATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   inst.Name,
		Details:  fmt.Sprintf("Updated %s instance (%s)", inst.Engine, inst.Mode),
	})
	writeJSON(w, http.StatusOK, map[string]any{"database": inst})
}

func (s *Server) handleDbDelete(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	ok, err := s.db.DeleteInstance(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "数据库实例不存在"})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "database",
		Severity: "warning",
		Action:   "DATABASE_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   id,
		Details:  "Removed managed database connection record",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleDbTest(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	res, err := s.db.TestConnection(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDbListSchemas(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	res, err := s.db.ListSchemas(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDbCreateSchema(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var body struct {
		Name    string `json:"name"`
		Charset string `json:"charset"`
	}
	if err := decodeJSON(w, r, &body, 16*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	res, err := s.db.CreateSchema(r.Context(), id, body.Name, body.Charset)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "database",
		Severity: "success",
		Action:   "DATABASE_SCHEMA_CREATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/%s", id, body.Name),
		Details:  "Created database schema",
	})
	writeJSON(w, http.StatusCreated, res)
}

func (s *Server) handleDbQuery(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var body struct {
		Query    string `json:"query"`
		Database string `json:"database"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	res, err := s.db.ExecuteQuery(r.Context(), id, body.Query, body.Database)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	sev := "info"
	if !res.OK {
		sev = "warning"
	}
	preview := body.Query
	if len(preview) > 120 {
		preview = preview[:120]
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "database",
		Severity: sev,
		Action:   "DATABASE_QUERY_EXEC",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   id,
		Details:  fmt.Sprintf("duration=%dms rows=%d sql=%s", res.DurationMs, res.RowCount, preview),
	})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleDbBackup(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	var body struct {
		TargetDatabase string `json:"targetDatabase"`
		Notes          string `json:"notes"`
	}
	_ = decodeJSON(w, r, &body, 16*1024)
	archive, err := s.db.BackupDatabase(r.Context(), id, body.TargetDatabase, body.Notes, actorFromRequest(r), clientIP(r))
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusCreated, map[string]any{"archive": archive})
}
