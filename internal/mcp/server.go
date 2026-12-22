package mcp

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/backup"
	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/dns"
	"github.com/wimotek/netpulse/internal/notifier"
	"github.com/wimotek/netpulse/internal/panel"
	"github.com/wimotek/netpulse/internal/scheduler"
	"github.com/wimotek/netpulse/internal/store"
)

const ProtocolVersion = "2024-11-05"

// ToolDefinition describes one MCP JSON-RPC 2.0 tool.
type ToolDefinition struct {
	Name          string         `json:"name"`
	Description   string         `json:"description"`
	RequiredScope string         `json:"requiredScope"`
	InputSchema   map[string]any `json:"inputSchema"`
}

// ResourceDefinition describes one MCP JSON-RPC 2.0 readable resource.
type ResourceDefinition struct {
	URI           string `json:"uri"`
	Name          string `json:"name"`
	Description   string `json:"description"`
	MimeType      string `json:"mimeType"`
	RequiredScope string `json:"requiredScope"`
}

// RPCRequest is a standard JSON-RPC 2.0 request envelope.
type RPCRequest struct {
	JSONRPC string          `json:"jsonrpc"`
	ID      any             `json:"id,omitempty"`
	Method  string          `json:"method"`
	Params  json.RawMessage `json:"params,omitempty"`
}

// RPCResponse is a standard JSON-RPC 2.0 response envelope.
type RPCResponse struct {
	JSONRPC string    `json:"jsonrpc"`
	ID      any       `json:"id,omitempty"`
	Result  any       `json:"result,omitempty"`
	Error   *RPCError `json:"error,omitempty"`
}

type RPCError struct {
	Code    int    `json:"code"`
	Message string `json:"message"`
}

// Server exposes NetPulse operations over Streamable HTTP MCP JSON-RPC 2.0.
type Server struct {
	store     *store.Store
	panel     *panel.Manager
	db        *panel.DatabaseManager
	monitor   *scheduler.MonitorService
	scheduler *scheduler.Scheduler
	backup    *backup.Manager
	notifier  *notifier.Service
	version   string
}

func NewServer(
	st *store.Store,
	pm *panel.Manager,
	dbm *panel.DatabaseManager,
	mon *scheduler.MonitorService,
	sched *scheduler.Scheduler,
	bak *backup.Manager,
	notif *notifier.Service,
	version string,
) *Server {
	return &Server{
		store:     st,
		panel:     pm,
		db:        dbm,
		monitor:   mon,
		scheduler: sched,
		backup:    bak,
		notifier:  notif,
		version:   version,
	}
}

// HashToken returns hex-encoded SHA-256 digest of a raw MCP bearer token.
func HashToken(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

// GenerateToken creates a new npmcp_ token and returns (rawToken, tokenHash, prefix).
func GenerateToken() (raw, hash, prefix string) {
	raw = "npmcp_" + crypto.GenerateToken(28)
	hash = HashToken(raw)
	prefix = raw[:14] + "..."
	return raw, hash, prefix
}

// AuthenticateToken validates an MCP bearer token against stored SHA-256 hashes, enabled flag, and expiry.
func (s *Server) AuthenticateToken(rawToken string) (store.StoredMcpToken, error) {
	trimmed := strings.TrimSpace(rawToken)
	if trimmed == "" {
		return store.StoredMcpToken{}, errors.New("missing MCP token")
	}
	tok, ok := s.store.FindMcpTokenByHash(HashToken(trimmed))
	if !ok {
		return store.StoredMcpToken{}, errors.New("invalid MCP token")
	}
	if !tok.Enabled {
		return tok, errors.New("MCP token is disabled")
	}
	if tok.ExpiresAt != "" {
		if exp, err := time.Parse(time.RFC3339, tok.ExpiresAt); err == nil && time.Now().UTC().After(exp) {
			return tok, errors.New("MCP token has expired")
		}
	}
	return tok, nil
}

// Tools returns all 16 MCP tool definitions.
func (s *Server) Tools() []ToolDefinition {
	emptyObj := map[string]any{"type": "object", "properties": map[string]any{}}
	return []ToolDefinition{
		{Name: "get_system_overview", Description: "Get NetPulse cluster overview counts (DNS, Cloud, Monitors, Cron, Audit)", RequiredScope: "read", InputSchema: emptyObj},
		{Name: "list_hosts", Description: "List managed cloud hosts and public IPv4/IPv6 addresses", RequiredScope: "read", InputSchema: emptyObj},
		{Name: "get_host_metrics", Description: "Collect live CPU/RAM/Disk/Docker metrics for local or SSH nodeId", RequiredScope: "ops", InputSchema: map[string]any{"type": "object", "properties": map[string]any{"nodeId": map[string]any{"type": "string"}}}},
		{Name: "list_containers", Description: "List Docker containers on local or SSH nodeId", RequiredScope: "ops", InputSchema: map[string]any{"type": "object", "properties": map[string]any{"nodeId": map[string]any{"type": "string"}}}},
		{Name: "control_container", Description: "Start, stop, or restart a Docker container on a node", RequiredScope: "ops", InputSchema: map[string]any{"type": "object", "required": []string{"containerId", "action"}, "properties": map[string]any{"nodeId": map[string]any{"type": "string"}, "containerId": map[string]any{"type": "string"}, "action": map[string]any{"type": "string", "enum": []string{"start", "stop", "restart"}}}}},
		{Name: "list_dns_rules", Description: "List configured DNS sync rules and last sync status", RequiredScope: "dns", InputSchema: emptyObj},
		{Name: "trigger_dns_sync", Description: "Execute a specific DNS sync rule immediately", RequiredScope: "dns", InputSchema: map[string]any{"type": "object", "required": []string{"ruleId"}, "properties": map[string]any{"ruleId": map[string]any{"type": "string"}}}},
		{Name: "list_monitors", Description: "List availability monitor targets and latest uptime/latency", RequiredScope: "read", InputSchema: emptyObj},
		{Name: "run_monitor_check", Description: "Probe a specific availability monitor target immediately", RequiredScope: "ops", InputSchema: map[string]any{"type": "object", "required": []string{"monitorId"}, "properties": map[string]any{"monitorId": map[string]any{"type": "string"}}}},
		{Name: "list_databases", Description: "List managed MySQL/PostgreSQL/Redis database instances", RequiredScope: "database", InputSchema: emptyObj},
		{Name: "list_websites", Description: "List OpenResty managed websites and SSL status", RequiredScope: "ops", InputSchema: emptyObj},
		{Name: "list_ssl_certificates", Description: "List managed ACME/SSL certificates and expiry status", RequiredScope: "read", InputSchema: emptyObj},
		{Name: "list_cron_jobs", Description: "List scheduled cron jobs and last run summaries", RequiredScope: "read", InputSchema: emptyObj},
		{Name: "run_cron_job", Description: "Run a configured cron job immediately", RequiredScope: "ops", InputSchema: map[string]any{"type": "object", "required": []string{"jobId"}, "properties": map[string]any{"jobId": map[string]any{"type": "string"}}}},
		{Name: "create_backup", Description: "Create a NetPulse system backup archive (secrets excluded by default)", RequiredScope: "backup", InputSchema: map[string]any{"type": "object", "properties": map[string]any{"label": map[string]any{"type": "string"}, "scopes": map[string]any{"type": "array", "items": map[string]any{"type": "string"}}, "includeSecrets": map[string]any{"type": "boolean"}}}},
		{Name: "emit_event", Description: "Emit a custom alert or operational event through the Event Notification Center", RequiredScope: "events", InputSchema: map[string]any{"type": "object", "required": []string{"event", "title", "message"}, "properties": map[string]any{"event": map[string]any{"type": "string"}, "severity": map[string]any{"type": "string"}, "title": map[string]any{"type": "string"}, "message": map[string]any{"type": "string"}}}},
		{Name: "list_appstore_apps", Description: "List 1Panel-style App Store catalog and installed status (filter by category, query, installedOnly)", RequiredScope: "read", InputSchema: map[string]any{"type": "object", "properties": map[string]any{"category": map[string]any{"type": "string"}, "query": map[string]any{"type": "string"}, "installedOnly": map[string]any{"type": "boolean"}}}},
		{Name: "install_appstore_app", Description: "Install and deploy an app from the App Store using single-mount Docker Compose", RequiredScope: "ops", InputSchema: map[string]any{"type": "object", "required": []string{"appId"}, "properties": map[string]any{"nodeId": map[string]any{"type": "string"}, "appId": map[string]any{"type": "string"}, "name": map[string]any{"type": "string"}, "port": map[string]any{"type": "string"}, "composeYaml": map[string]any{"type": "string"}}}},
		{Name: "sync_appstore", Description: "Synchronize App Store catalog templates", RequiredScope: "ops", InputSchema: emptyObj},
		{Name: "get_stream_sni_config", Description: "Inspect stream.d/443-sni.conf SNI routing rules, nginx.conf include status, and 443 port conflicts", RequiredScope: "read", InputSchema: map[string]any{"type": "object", "properties": map[string]any{"nodeId": map[string]any{"type": "string"}}}},
		{Name: "update_stream_sni_config", Description: "Update stream.d/443-sni.conf SNI routing rules with optional automatic 443->defaultPort migration", RequiredScope: "ops", InputSchema: map[string]any{"type": "object", "properties": map[string]any{"nodeId": map[string]any{"type": "string"}, "enabled": map[string]any{"type": "boolean"}, "defaultPort": map[string]any{"type": "integer"}, "autoMigrate443": map[string]any{"type": "boolean"}, "rules": map[string]any{"type": "array"}}}},
		{Name: "save_website", Description: "Create or update an OpenResty reverse proxy, static, or redirect website", RequiredScope: "ops", InputSchema: map[string]any{"type": "object", "required": []string{"primaryDomain"}, "properties": map[string]any{"nodeId": map[string]any{"type": "string"}, "primaryDomain": map[string]any{"type": "string"}, "type": map[string]any{"type": "string"}, "proxyPass": map[string]any{"type": "string"}, "httpsEnabled": map[string]any{"type": "boolean"}, "httpsPort": map[string]any{"type": "integer"}}}},
	}
}

// Resources returns all readable MCP resources.
func (s *Server) Resources() []ResourceDefinition {
	return []ResourceDefinition{
		{URI: "netpulse://overview", Name: "System Overview", Description: "Live infrastructure counts and runtime summary", MimeType: "application/json", RequiredScope: "read"},
		{URI: "netpulse://hosts", Name: "Managed Cloud Hosts", Description: "All cloud hosts and IPv4/IPv6 inventory", MimeType: "application/json", RequiredScope: "read"},
		{URI: "netpulse://monitors", Name: "Availability Monitors", Description: "Monitor targets, status, latency, and TLS expiry", MimeType: "application/json", RequiredScope: "read"},
		{URI: "netpulse://appstore", Name: "App Store Catalog", Description: "Curated single-mount Docker Compose App Store templates", MimeType: "application/json", RequiredScope: "read"},
		{URI: "netpulse://stream-sni", Name: "Stream 443 SNI Config", Description: "stream.d/443-sni.conf rules, port conflicts, and rendered config", MimeType: "application/json", RequiredScope: "read"},
		{URI: "netpulse://events", Name: "Recent System Events", Description: "Latest 50 event notification center records", MimeType: "application/json", RequiredScope: "read"},
		{URI: "netpulse://audit", Name: "Recent Audit Logs", Description: "Latest 50 security and operations audit logs", MimeType: "application/json", RequiredScope: "read"},
	}
}

// HandleRPC processes a single MCP JSON-RPC 2.0 call with scope enforcement and access logging.
func (s *Server) HandleRPC(ctx context.Context, req RPCRequest, tok store.StoredMcpToken, ip string, isPlayground bool) RPCResponse {
	start := time.Now()
	if req.JSONRPC == "" {
		req.JSONRPC = "2.0"
	}

	var resp RPCResponse
	resp.JSONRPC = "2.0"
	resp.ID = req.ID

	toolOrRes := ""
	status := "ok"
	summary := ""

	effectiveScopes := tok.Scopes
	if !isPlayground && tok.OwnerUserID != "" && tok.OwnerUserID != "admin" {
		if owner, ok := s.store.GetLocalUser(tok.OwnerUserID); !ok || !owner.IsEnabled() {
			effectiveScopes = nil
		} else {
			ownerPerms := s.store.GetUserPermissions(owner.ID, owner.Role)
			allowed := store.AllowedMcpScopesForPerms(owner.Role, ownerPerms)
			allowMap := make(map[string]bool, len(allowed))
			for _, sc := range allowed {
				allowMap[sc] = true
			}
			filtered := make([]string, 0, len(tok.Scopes))
			for _, sc := range tok.Scopes {
				if allowMap["*"] || allowMap[sc] {
					filtered = append(filtered, sc)
				}
			}
			effectiveScopes = filtered
		}
	}

	switch req.Method {
	case "initialize":
		resp.Result = map[string]any{
			"protocolVersion": ProtocolVersion,
			"capabilities": map[string]any{
				"tools":     map[string]any{"listChanged": false},
				"resources": map[string]any{"subscribe": false, "listChanged": false},
			},
			"serverInfo": map[string]any{
				"name":    "netpulse-mcp",
				"version": s.version,
			},
		}
		summary = "MCP initialize handshake"

	case "notifications/initialized", "ping":
		resp.Result = map[string]any{}
		summary = req.Method

	case "tools/list":
		resp.Result = map[string]any{"tools": s.Tools()}
		summary = fmt.Sprintf("Listed %d tools", len(s.Tools()))

	case "resources/list":
		resp.Result = map[string]any{"resources": s.Resources()}
		summary = fmt.Sprintf("Listed %d resources", len(s.Resources()))

	case "tools/call":
		var params struct {
			Name      string         `json:"name"`
			Arguments map[string]any `json:"arguments"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || params.Name == "" {
			resp.Error = &RPCError{Code: -32602, Message: "invalid tools/call params"}
			status = "error"
			summary = "Invalid params"
			break
		}
		toolOrRes = params.Name
		def, found := s.findTool(params.Name)
		if !found {
			resp.Error = &RPCError{Code: -32601, Message: "unknown tool: " + params.Name}
			status = "error"
			summary = "Unknown tool"
			break
		}
		if !isPlayground && !hasScope(effectiveScopes, def.RequiredScope) {
			resp.Error = &RPCError{Code: -32003, Message: fmt.Sprintf("insufficient scope: requires %q", def.RequiredScope)}
			status = "denied"
			summary = "Scope denied: " + def.RequiredScope
			break
		}
		data, err := s.execTool(ctx, params.Name, params.Arguments, tok.Name, ip)
		if err != nil {
			resp.Result = map[string]any{
				"isError": true,
				"content": []map[string]any{{"type": "text", "text": err.Error()}},
			}
			status = "error"
			summary = err.Error()
		} else {
			pretty, _ := json.MarshalIndent(data, "", "  ")
			resp.Result = map[string]any{
				"content": []map[string]any{{"type": "text", "text": string(pretty)}},
			}
			summary = "Executed " + params.Name
		}

	case "resources/read":
		var params struct {
			URI string `json:"uri"`
		}
		if err := json.Unmarshal(req.Params, &params); err != nil || params.URI == "" {
			resp.Error = &RPCError{Code: -32602, Message: "invalid resources/read params"}
			status = "error"
			summary = "Invalid URI"
			break
		}
		toolOrRes = params.URI
		resDef, found := s.findResource(params.URI)
		if !found {
			resp.Error = &RPCError{Code: -32601, Message: "unknown resource: " + params.URI}
			status = "error"
			summary = "Unknown resource"
			break
		}
		if !isPlayground && !hasScope(effectiveScopes, resDef.RequiredScope) {
			resp.Error = &RPCError{Code: -32003, Message: fmt.Sprintf("insufficient scope: requires %q", resDef.RequiredScope)}
			status = "denied"
			summary = "Scope denied: " + resDef.RequiredScope
			break
		}
		data, err := s.readResource(params.URI)
		if err != nil {
			resp.Error = &RPCError{Code: -32000, Message: err.Error()}
			status = "error"
			summary = err.Error()
		} else {
			pretty, _ := json.MarshalIndent(data, "", "  ")
			resp.Result = map[string]any{
				"contents": []map[string]any{{
					"uri":      params.URI,
					"mimeType": "application/json",
					"text":     string(pretty),
				}},
			}
			summary = "Read " + params.URI
		}

	default:
		resp.Error = &RPCError{Code: -32601, Message: "method not found: " + req.Method}
		status = "error"
		summary = "Unknown method"
	}

	if !isPlayground && tok.ID != "" {
		s.store.TouchMcpToken(tok.ID, ip)
	}
	s.store.AppendMcpAccessLog(store.McpAccessLog{
		TokenID:       tok.ID,
		TokenName:     tok.Name,
		OwnerUserID:   tok.OwnerUserID,
		OwnerUsername: tok.OwnerUsername,
		Method:        req.Method,
		ToolOrRes:     toolOrRes,
		Status:        status,
		DurationMs:    time.Since(start).Milliseconds(),
		IP:            ip,
		Summary:       summary,
	})
	return resp
}

func (s *Server) execTool(ctx context.Context, name string, args map[string]any, actor, ip string) (any, error) {
	if args == nil {
		args = map[string]any{}
	}
	switch name {
	case "get_system_overview":
		return s.buildOverviewPayload(), nil
	case "list_hosts":
		return s.store.ListCloudHosts(), nil
	case "get_host_metrics":
		nodeID := strArg(args, "nodeId", "local")
		return s.panel.GetSystemMetrics(ctx, nodeID)
	case "list_containers":
		nodeID := strArg(args, "nodeId", "local")
		return s.panel.ListContainers(ctx, nodeID, true)
	case "control_container":
		nodeID := strArg(args, "nodeId", "local")
		cid := strArg(args, "containerId", "")
		action := strArg(args, "action", "")
		if cid == "" || (action != "start" && action != "stop" && action != "restart") {
			return nil, errors.New("containerId and valid action (start/stop/restart) are required")
		}
		out, err := s.panel.ContainerAction(ctx, nodeID, cid, action)
		return map[string]any{"ok": err == nil, "output": out}, err
	case "list_dns_rules":
		return s.store.ListDnsRules(), nil
	case "trigger_dns_sync":
		ruleID := strArg(args, "ruleId", "")
		if ruleID == "" {
			return nil, errors.New("ruleId is required")
		}
		rep := dns.ExecuteDnsSyncRule(ctx, s.store, ruleID, "mcp:"+actor, ip)
		if rep == nil {
			return nil, errors.New("DNS rule not found")
		}
		return rep, nil
	case "list_monitors":
		return s.store.ListMonitors(), nil
	case "run_monitor_check":
		mid := strArg(args, "monitorId", "")
		if mid == "" {
			return nil, errors.New("monitorId is required")
		}
		return s.monitor.RunMonitorCheck(ctx, mid)
	case "list_databases":
		return s.store.ListDatabases(""), nil
	case "list_websites":
		return s.store.ListPanelWebsites(""), nil
	case "list_ssl_certificates":
		return s.store.ListSslCertificates(), nil
	case "list_cron_jobs":
		return s.store.ListCronJobs(), nil
	case "run_cron_job":
		jid := strArg(args, "jobId", "")
		if jid == "" {
			return nil, errors.New("jobId is required")
		}
		return s.scheduler.RunCronJobNow(ctx, jid, "mcp:"+actor, ip)
	case "create_backup":
		label := strArg(args, "label", "MCP Snapshot")
		includeSecrets, _ := args["includeSecrets"].(bool) // default false for MCP safety
		var scopes []string
		if rawScopes, ok := args["scopes"].([]any); ok {
			for _, item := range rawScopes {
				if sv, ok := item.(string); ok {
					scopes = append(scopes, sv)
				}
			}
		}
		rec, _, err := s.backup.CreateArchive(ctx, backup.CreateOptions{
			Label:          label,
			Scopes:         scopes,
			IncludeSecrets: includeSecrets,
			Trigger:        "mcp",
			Actor:          "mcp:" + actor,
			IP:             ip,
		})
		return rec, err
	case "emit_event":
		ev := strArg(args, "event", "mcp_api_call")
		sev := strArg(args, "severity", "info")
		title := strArg(args, "title", "")
		msg := strArg(args, "message", "")
		if title == "" || msg == "" {
			return nil, errors.New("title and message are required")
		}
		return s.notifier.EmitEvent(ctx, notifier.EmitInput{
			Event:    ev,
			Severity: sev,
			Title:    title,
			Message:  msg,
			Source:   "mcp:" + actor,
			Actor:    "mcp:" + actor,
			IP:       ip,
		}), nil
	case "list_appstore_apps":
		cat := strings.ToLower(strArg(args, "category", ""))
		q := strings.ToLower(strArg(args, "query", ""))
		all := panel.AppStoreTemplates()
		out := make([]panel.AppTemplate, 0, len(all))
		for _, a := range all {
			if cat != "" && !strings.Contains(strings.ToLower(a.Category), cat) {
				continue
			}
			if q != "" && !strings.Contains(strings.ToLower(a.Name+" "+a.Description+" "+a.Image), q) {
				continue
			}
			out = append(out, a)
		}
		return out, nil
	case "sync_appstore":
		return map[string]any{"ok": true, "total": len(panel.AppStoreTemplates()), "syncedAt": time.Now().UTC().Format(time.RFC3339)}, nil
	case "install_appstore_app":
		nodeID := strArg(args, "nodeId", "local")
		appID := strArg(args, "appId", "")
		var tpl *panel.AppTemplate
		for _, item := range panel.AppStoreTemplates() {
			if item.ID == appID {
				cp := item
				tpl = &cp
				break
			}
		}
		if tpl == nil {
			return nil, errors.New("appId not found in store catalog")
		}
		name := strArg(args, "name", tpl.DefaultName)
		yaml := strArg(args, "composeYaml", tpl.ComposeTemplate)
		workDir := "/opt/netpulse/apps/" + name
		stk, out, err := s.panel.SaveComposeStack(ctx, "", nodeID, name, workDir, yaml, true)
		return map[string]any{"stack": stk, "output": out}, err
	case "get_stream_sni_config":
		nodeID := strArg(args, "nodeId", "local")
		return s.panel.GetStreamSniConfig(ctx, nodeID), nil
	case "update_stream_sni_config":
		raw, _ := json.Marshal(args)
		var inp panel.SaveStreamSniInput
		if err := json.Unmarshal(raw, &inp); err != nil {
			return nil, err
		}
		if inp.NodeID == "" {
			inp.NodeID = "local"
		}
		cfg, migrated, msg, err := s.panel.SaveStreamSniConfig(ctx, inp)
		return map[string]any{"config": cfg, "migratedCount": migrated, "message": msg}, err
	case "save_website":
		raw, _ := json.Marshal(args)
		var inp panel.SaveWebsiteInput
		if err := json.Unmarshal(raw, &inp); err != nil {
			return nil, err
		}
		site, msg, err := s.panel.SaveWebsite(ctx, inp)
		return map[string]any{"website": site, "message": msg}, err
	default:
		return nil, errors.New("unsupported tool: " + name)
	}
}

func (s *Server) readResource(uri string) (any, error) {
	switch uri {
	case "netpulse://overview":
		return s.buildOverviewPayload(), nil
	case "netpulse://hosts":
		return s.store.ListCloudHosts(), nil
	case "netpulse://monitors":
		return s.store.ListMonitors(), nil
	case "netpulse://appstore":
		return panel.AppStoreTemplates(), nil
	case "netpulse://stream-sni":
		return s.panel.GetStreamSniConfig(context.Background(), "local"), nil
	case "netpulse://events":
		all := s.store.ListEventHistory()
		if len(all) > 50 {
			all = all[:50]
		}
		return all, nil
	case "netpulse://audit":
		logs, stats := s.store.ListAudit(50, "", "", "")
		return map[string]any{"logs": logs, "stats": stats}, nil
	default:
		return nil, errors.New("unknown resource URI")
	}
}

func (s *Server) buildOverviewPayload() map[string]any {
	cloudStats := s.store.CloudOverview()
	dnsStats := s.store.DnsOverview()
	opsStats := s.store.OpsOverview()
	return map[string]any{
		"dnsProviders":         dnsStats.DnsProviders,
		"dnsRules":             dnsStats.DnsRules,
		"ociProfiles":          cloudStats.OciProfiles,
		"runningSnipers":       cloudStats.RunningSnipers,
		"cloudHosts":           cloudStats.CloudHosts,
		"monitorsTotal":        opsStats.MonitorsTotal,
		"monitorsUp":           opsStats.MonitorsUp,
		"monitorsDown":         opsStats.MonitorsDown,
		"notificationChannels": opsStats.NotificationChannels,
		"activeCronJobs":       opsStats.ActiveCronJobs,
	}
}

func (s *Server) findTool(name string) (ToolDefinition, bool) {
	for _, t := range s.Tools() {
		if t.Name == name {
			return t, true
		}
	}
	return ToolDefinition{}, false
}

func (s *Server) findResource(uri string) (ResourceDefinition, bool) {
	for _, r := range s.Resources() {
		if r.URI == uri {
			return r, true
		}
	}
	return ResourceDefinition{}, false
}

func hasScope(scopes []string, required string) bool {
	if required == "" {
		return true
	}
	for _, sc := range scopes {
		if sc == "*" || sc == "admin" || sc == required {
			return true
		}
	}
	return false
}

func strArg(args map[string]any, key, fallback string) string {
	if v, ok := args[key].(string); ok && strings.TrimSpace(v) != "" {
		return strings.TrimSpace(v)
	}
	return fallback
}
