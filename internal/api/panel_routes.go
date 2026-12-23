package api

import (
	"fmt"
	"net/http"
	"net/url"
	"os/exec"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/wimotek/netpulse/internal/panel"
	"github.com/wimotek/netpulse/internal/store"
)

func (s *Server) registerPanelRoutes(r chi.Router) {
	// Nodes & System Metrics
	r.Get("/api/panel/nodes", s.handlePanelNodes)
	r.Get("/api/panel/system", s.handlePanelSystem)

	// Docker Containers, Prefs & Batch Operations
	r.Get("/api/panel/docker/containers", s.handlePanelListContainers)
	r.Post("/api/panel/docker/containers", s.handlePanelCreateContainer)
	r.Get("/api/panel/docker/containers/prefs", s.handlePanelGetContainerPrefs)
	r.Put("/api/panel/docker/containers/prefs", s.handlePanelPutContainerPrefs)
	r.Post("/api/panel/docker/containers/check-updates", s.handlePanelCheckContainerUpdates)
	r.Post("/api/panel/docker/containers/batch", s.handlePanelBatchContainers)
	r.Post("/api/panel/docker/containers/{id}/{action}", s.handlePanelContainerAction)
	r.Get("/api/panel/docker/containers/{id}/logs", s.handlePanelContainerLogs)
	r.Get("/api/panel/docker/containers/{id}/inspect", s.handlePanelContainerInspect)

	// Docker Images, Volumes & Networks
	r.Get("/api/panel/docker/images", s.handlePanelListImages)
	r.Post("/api/panel/docker/images/pull", s.handlePanelPullImage)
	r.Delete("/api/panel/docker/images/{id}", s.handlePanelRemoveImage)
	r.Get("/api/panel/docker/volumes", s.handlePanelListVolumes)
	r.Get("/api/panel/docker/networks", s.handlePanelListNetworks)

	// Docker Repositories, Custom Compose Templates & Daemon Settings
	r.Get("/api/panel/docker/repos", s.handlePanelListRepos)
	r.Post("/api/panel/docker/repos", s.handlePanelSaveRepo)
	r.Put("/api/panel/docker/repos/{id}", s.handlePanelSaveRepo)
	r.Delete("/api/panel/docker/repos/{id}", s.handlePanelDeleteRepo)
	r.Post("/api/panel/docker/repos/{id}/test", s.handlePanelTestRepo)
	r.Get("/api/panel/docker/templates", s.handlePanelListTemplates)
	r.Post("/api/panel/docker/templates", s.handlePanelSaveTemplate)
	r.Put("/api/panel/docker/templates/{id}", s.handlePanelSaveTemplate)
	r.Delete("/api/panel/docker/templates/{id}", s.handlePanelDeleteTemplate)
	r.Get("/api/panel/docker/settings", s.handlePanelGetDockerSettings)
	r.Put("/api/panel/docker/settings", s.handlePanelPutDockerSettings)
	r.Post("/api/panel/docker/service/{action}", s.handlePanelDockerServiceAction)

	// Compose Stacks
	r.Get("/api/panel/stacks", s.handlePanelListStacks)
	r.Post("/api/panel/stacks", s.handlePanelSaveStack)
	r.Post("/api/panel/stacks/{id}/{action}", s.handlePanelStackAction)

	// File Manager
	r.Get("/api/panel/files", s.handlePanelListFiles)
	r.Get("/api/panel/files/content", s.handlePanelReadFile)
	r.Put("/api/panel/files/content", s.handlePanelWriteFile)
	r.Get("/api/panel/files/download", s.handlePanelDownloadFile)
	r.Post("/api/panel/files/mkdir", s.handlePanelMkdir)
	r.Post("/api/panel/files/rename", s.handlePanelRenameFile)
	r.Post("/api/panel/files/upload", s.handlePanelUploadFile)
	r.Delete("/api/panel/files", s.handlePanelDeleteFile)

	// Services, Listening Ports & Firewall
	r.Get("/api/panel/services", s.handlePanelServices)
	r.Post("/api/panel/services/{name}/{action}", s.handlePanelServiceAction)
	r.Get("/api/panel/firewall", s.handlePanelFirewall)
	r.Post("/api/panel/firewall/toggle", s.handlePanelFirewallToggle)
	r.Post("/api/panel/firewall/rules", s.handlePanelFirewallAddRule)
	r.Post("/api/panel/firewall/rules/delete", s.handlePanelFirewallDeleteRule)
	r.Delete("/api/panel/firewall/rules", s.handlePanelFirewallDeleteRule)
	r.Post("/api/panel/firewall/reload", s.handlePanelFirewallReload)

	// Unified OpenResty, Websites & App Store
	r.Get("/api/panel/openresty", s.handlePanelGetOpenResty)
	r.Post("/api/panel/openresty/init", s.handlePanelInitOpenResty)
	r.Post("/api/panel/openresty/reload", s.handlePanelReloadOpenResty)
	r.Get("/api/panel/openresty/stream", s.handlePanelGetStreamSni)
	r.Put("/api/panel/openresty/stream", s.handlePanelSaveStreamSni)
	r.Get("/api/panel/websites", s.handlePanelListWebsites)
	r.Get("/api/panel/websites/all", s.handlePanelListAllWebsites)
	r.Post("/api/panel/websites", s.handlePanelSaveWebsite)
	r.Post("/api/panel/websites/{id}/toggle", s.handlePanelToggleWebsite)
	r.Delete("/api/panel/websites/{id}", s.handlePanelDeleteWebsite)
	r.Get("/api/panel/appstore", s.handlePanelAppStore)

	// Multi-language Runtime Environments (PHP / Java / Node.js / Go / Python / .NET)
	r.Get("/api/panel/runtimes", s.handlePanelListRuntimes)
	r.Get("/api/panel/runtimes/extensions", s.handlePanelRuntimeExtensions)
	r.Post("/api/panel/runtimes", s.handlePanelCreateRuntime)
	r.Post("/api/panel/runtimes/clean-cache", s.handlePanelCleanRuntimeCache)
	r.Post("/api/panel/runtimes/{id}/{action}", s.handlePanelRuntimeAction)
	r.Delete("/api/panel/runtimes/{id}", s.handlePanelDeleteRuntime)

	// Enterprise SSL & ACME Certificate Management
	r.Get("/api/panel/ssl/accounts", s.handleSslListAccounts)
	r.Post("/api/panel/ssl/accounts", s.handleSslCreateAccount)
	r.Delete("/api/panel/ssl/accounts/{id}", s.handleSslDeleteAccount)
	r.Get("/api/panel/ssl/certificates", s.handleSslListCertificates)
	r.Get("/api/panel/ssl/certificates/{id}/pem", s.handleSslExportPem)
	r.Post("/api/panel/ssl/certificates/acme", s.handleSslIssueAcme)
	r.Post("/api/panel/ssl/certificates/upload", s.handleSslUploadCert)
	r.Post("/api/panel/ssl/certificates/self-signed", s.handleSslSelfSigned)
	r.Post("/api/panel/ssl/certificates/{id}/renew", s.handleSslRenewCert)
	r.Post("/api/panel/ssl/certificates/{id}/deploy", s.handleSslDeployCert)
	r.Patch("/api/panel/ssl/certificates/{id}", s.handleSslUpdateCert)
	r.Delete("/api/panel/ssl/certificates/{id}", s.handleSslDeleteCert)
	r.Post("/api/panel/ssl/scan", s.handleSslScanNode)

	// Database Management (MySQL / MariaDB / PostgreSQL / Redis / SQLite / MongoDB)
	r.Get("/api/panel/databases", s.handleDbList)
	r.Get("/api/panel/databases/discover", s.handleDbDiscover)
	r.Post("/api/panel/databases", s.handleDbCreate)
	r.Put("/api/panel/databases/{id}", s.handleDbUpdate)
	r.Delete("/api/panel/databases/{id}", s.handleDbDelete)
	r.Post("/api/panel/databases/{id}/test", s.handleDbTest)
	r.Get("/api/panel/databases/{id}/schemas", s.handleDbListSchemas)
	r.Post("/api/panel/databases/{id}/schemas", s.handleDbCreateSchema)
	r.Post("/api/panel/databases/{id}/query", s.handleDbQuery)
	r.Post("/api/panel/databases/{id}/backup", s.handleDbBackup)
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
	writeJSON(w, http.StatusOK, map[string]any{
		"nodeId": nodeID,
		"prefs":  s.store.GetContainerPrefs(nodeID),
	})
}

func (s *Server) handlePanelPutContainerPrefs(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID     string            `json:"nodeId"`
		Pinned     *[]string         `json:"pinned"`
		Hidden     *[]string         `json:"hidden"`
		AutoUpdate *[]string         `json:"autoUpdate"`
		Remarks    map[string]string `json:"remarks"`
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
	writeJSON(w, http.StatusOK, map[string]any{"nodeId": nodeID, "prefs": prefs})
}

func (s *Server) handlePanelCheckContainerUpdates(w http.ResponseWriter, r *http.Request) {
	var body struct {
		NodeID       string   `json:"nodeId"`
		ContainerIDs []string `json:"containerIds"`
	}
	_ = decodeJSON(w, r, &body, 32*1024)
	nodeID := resolveNodeID(r, body.NodeID)
	prefs := s.store.GetContainerPrefs(nodeID)
	targets := body.ContainerIDs
	if len(targets) == 0 {
		targets = prefs.AutoUpdate
	}
	type updateCheck struct {
		ID      string `json:"id"`
		Name    string `json:"name"`
		Image   string `json:"image"`
		Status  string `json:"status"`
		Message string `json:"message"`
	}
	results := make([]updateCheck, 0, len(targets))
	containers, err := s.panel.ListContainers(r.Context(), nodeID, true)
	byKey := map[string]panel.DockerContainer{}
	if err == nil {
		for _, c := range containers {
			byKey[c.ID] = c
			if len(c.ID) >= 12 {
				byKey[c.ID[:12]] = c
			}
			if c.Name != "" {
				byKey[c.Name] = c
			}
		}
	}
	checkedCount := 0
	errorCount := 0
	for _, id := range targets {
		c, found := byKey[id]
		if !found {
			results = append(results, updateCheck{ID: id, Name: id, Status: "skipped", Message: "未找到容器"})
			continue
		}
		if _, pullErr := s.panel.PullImage(r.Context(), nodeID, c.Image); pullErr != nil {
			errorCount++
			results = append(results, updateCheck{ID: c.ID, Name: c.Name, Image: c.Image, Status: "error", Message: pullErr.Error()})
			continue
		}
		checkedCount++
		results = append(results, updateCheck{ID: c.ID, Name: c.Name, Image: c.Image, Status: "checked", Message: "镜像已拉取至最新（需手动重建容器以应用新镜像）"})
	}
	msg := "当前暂无开启自动更新的容器"
	if len(targets) > 0 {
		msg = fmt.Sprintf("已完成 %d/%d 个容器的镜像拉取检查（失败 %d 个）；为保障业务稳定，请确认后手动重建容器以应用新镜像", checkedCount, len(targets), errorCount)
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "DOCKER_CHECK_UPDATES",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   nodeID,
		Details:  fmt.Sprintf("Checked image updates for %d container(s), pulled=%d errors=%d", len(results), checkedCount, errorCount),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "checked": len(results), "pulled": checkedCount, "errors": errorCount, "results": results, "message": msg})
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
	client := &http.Client{Timeout: 6 * time.Second}
	probeURL := strings.TrimRight(repo.URL, "/") + "/v2/"
	resp, err := client.Get(probeURL)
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

func (s *Server) handlePanelSaveStack(w http.ResponseWriter, r *http.Request) {
	var body struct {
		ID          string `json:"id"`
		NodeID      string `json:"nodeId"`
		Name        string `json:"name"`
		WorkDir     string `json:"workDir"`
		ComposeYaml string `json:"composeYaml"`
		DeployNow   bool   `json:"deployNow"`
	}
	if err := decodeJSON(w, r, &body, 512*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	nodeID := resolveNodeID(r, body.NodeID)
	stack, out, err := s.panel.SaveComposeStack(r.Context(), body.ID, nodeID, body.Name, body.WorkDir, body.ComposeYaml, body.DeployNow)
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
	out, err := s.panel.ComposeStackAction(r.Context(), id, action)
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

func (s *Server) handlePanelListWebsites(w http.ResponseWriter, r *http.Request) {
	nodeID := resolveNodeID(r, "")
	writeJSON(w, http.StatusOK, map[string]any{"websites": s.store.ListPanelWebsites(nodeID)})
}

func (s *Server) handlePanelListAllWebsites(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"websites": s.store.ListPanelWebsites("")})
}

func (s *Server) handlePanelSaveWebsite(w http.ResponseWriter, r *http.Request) {
	var body panel.SaveWebsiteInput
	if err := decodeJSON(w, r, &body, 128*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	body.NodeID = resolveNodeID(r, body.NodeID)
	site, out, err := s.panel.SaveWebsite(r.Context(), body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "info",
		Action:   "WEBSITE_SAVED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s/%s", site.NodeID, site.PrimaryDomain),
		Details:  fmt.Sprintf("type=%s https=%v", site.Type, site.HTTPSEnabled),
	})
	writeJSON(w, http.StatusOK, map[string]any{"website": site, "output": out})
}

func (s *Server) handlePanelToggleWebsite(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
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
	out, err := s.panel.DeleteWebsite(r.Context(), id)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "panel",
		Severity: "warning",
		Action:   "WEBSITE_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   id,
		Details:  out,
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "output": out})
}

func (s *Server) handlePanelAppStore(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{"templates": panel.AppStoreTemplates()})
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
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error(), "certificate": cert})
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
