package api

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/go-chi/chi/v5/middleware"
	"github.com/wimotek/netpulse/internal/auth"
	"github.com/wimotek/netpulse/internal/backup"
	"github.com/wimotek/netpulse/internal/config"
	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/mcp"
	"github.com/wimotek/netpulse/internal/notifier"
	"github.com/wimotek/netpulse/internal/oauth"
	"github.com/wimotek/netpulse/internal/panel"
	"github.com/wimotek/netpulse/internal/redisclient"
	"github.com/wimotek/netpulse/internal/scheduler"
	"github.com/wimotek/netpulse/internal/server"
	"github.com/wimotek/netpulse/internal/store"
	"github.com/wimotek/netpulse/internal/terminal"
	"github.com/wimotek/netpulse/internal/tlsmanager"
	"github.com/wimotek/netpulse/web"
)

const (
	sessionCookieName  = "netpulse_sid"
	entranceCookieName = "netpulse_entrance"
)

type ctxKey string

const (
	ctxUserKey   ctxKey = "sessionUser"
	ctxTokenKey  ctxKey = "sessionToken"
	ctxUserIDKey ctxKey = "sessionUserID"
	ctxRoleKey   ctxKey = "sessionRole"
	ctxEmailKey  ctxKey = "sessionEmail"
	ctxPermsKey  ctxKey = "sessionPerms"
)

func sessionFromCtx(r *http.Request) (userID, username, email, role string, perms map[string]string) {
	userID, _ = r.Context().Value(ctxUserIDKey).(string)
	username, _ = r.Context().Value(ctxUserKey).(string)
	email, _ = r.Context().Value(ctxEmailKey).(string)
	role, _ = r.Context().Value(ctxRoleKey).(string)
	if p, ok := r.Context().Value(ctxPermsKey).(map[string]string); ok {
		perms = p
	}
	return userID, username, email, role, perms
}

func isAdminCtx(r *http.Request) bool {
	_, _, _, role, _ := sessionFromCtx(r)
	return role == "admin"
}

func hasModulePerm(role string, perms map[string]string, module, required string) bool {
	if role == "admin" {
		return true
	}
	if role == "" {
		return false
	}
	lvl := ""
	if perms != nil {
		lvl = perms[module]
	}
	if lvl == "" {
		lvl = store.DefaultPermissionsForRole(role)[module]
	}
	if required == "write" {
		return lvl == "write"
	}
	return lvl == "read" || lvl == "write"
}

func (s *Server) requireAdmin(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if !isAdminCtx(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "FORBIDDEN", "message": "仅管理员可执行此操作"})
			return
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) requirePerm(module, level string) func(http.Handler) http.Handler {
	return func(next http.Handler) http.Handler {
		return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
			_, _, _, role, perms := sessionFromCtx(r)
			if !hasModulePerm(role, perms, module, level) {
				writeJSON(w, http.StatusForbidden, map[string]any{"error": "FORBIDDEN", "message": "当前账号缺少该模块的访问或操作权限"})
				return
			}
			next.ServeHTTP(w, r)
		})
	}
}

// userAllowedWebsiteGroups returns (allowedGroupIDs, restricted). Admins and users without explicit group scoping are unrestricted.
func (s *Server) userAllowedWebsiteGroups(r *http.Request) ([]string, bool) {
	uid, _, _, role, _ := sessionFromCtx(r)
	if role == "admin" || uid == "" || uid == "admin" {
		return nil, false
	}
	u, ok := s.store.GetLocalUser(uid)
	if !ok || len(u.AllowedWebsiteGroups) == 0 {
		return nil, false
	}
	return u.AllowedWebsiteGroups, true
}

func (s *Server) canAccessWebsiteGroup(r *http.Request, groupID string) bool {
	allowed, restricted := s.userAllowedWebsiteGroups(r)
	if !restricted {
		return true
	}
	gid := strings.TrimSpace(groupID)
	if gid == "" {
		gid = "grp-default"
	}
	for _, a := range allowed {
		if a == gid {
			return true
		}
	}
	return false
}

// Server wires all HTTP API routes, middleware, and embedded SPA assets.
type Server struct {
	cfg           *config.Config
	crypto        *crypto.Manager
	store         *store.Store
	tls           *tlsmanager.Manager
	guard         *auth.AntiBotGuard
	terminal      *terminal.Manager
	panel         *panel.Manager
	ssl           *panel.SslManager
	db            *panel.DatabaseManager
	notifier      *notifier.Service
	monitor       *scheduler.MonitorService
	scheduler     *scheduler.Scheduler
	oauth         *oauth.Service
	redis         *redisclient.Manager
	backup        *backup.Manager
	mcp           *mcp.Server
	netCtrl       *server.Manager
	startedAt     time.Time
	httpListening bool
	version       string
}

// SetNetworkController attaches the live single-port HTTP/HTTPS server manager for runtime port/TLS updates.
func (s *Server) SetNetworkController(nc *server.Manager) {
	s.netCtrl = nc
}

// NewServer constructs the Chi v5 HTTP handler for NetPulse Go.
func NewServer(cfg *config.Config, cm *crypto.Manager, st *store.Store, tm *tlsmanager.Manager, guard *auth.AntiBotGuard, termMgr *terminal.Manager, panelMgr *panel.Manager, version string) *Server {
	if termMgr == nil {
		termMgr = terminal.NewManager(st)
	}
	if panelMgr == nil {
		panelMgr = panel.NewManager(st)
	}
	sslMgr := panel.NewSslManager(st, panelMgr, tm)
	dbMgr := panel.NewDatabaseManager(st, panelMgr)
	notifSvc := notifier.NewService(st)
	monSvc := scheduler.NewMonitorService(st, notifSvc)
	sched := scheduler.NewScheduler(st, monSvc, notifSvc)
	oauthSvc := oauth.NewService(st, cm)
	redisMgr := redisclient.NewManager(st)
	backupMgr := backup.NewManager(st, cm, notifSvc)
	sched.SetBackupRunner(backupMgr.RunSchedule)
	sched.SetContainerUpdateRunner(func(ctx context.Context, nodeID string) {
		report, runErr := panelMgr.RunNodeAutoUpdate(ctx, nodeID, nil, nil, nil)
		if runErr != nil {
			st.AppendAudit(store.AuditLogEntry{
				Category: "panel",
				Severity: "warning",
				Action:   "DOCKER_AUTO_UPDATE_SCHEDULED",
				Actor:    "scheduler",
				IP:       "127.0.0.1",
				Target:   nodeID,
				Details:  runErr.Error(),
			})
			return
		}
		sev := "info"
		if report.Errors > 0 {
			sev = "warning"
		} else if report.Updated > 0 {
			sev = "success"
		}
		st.AppendAudit(store.AuditLogEntry{
			Category: "panel",
			Severity: sev,
			Action:   "DOCKER_AUTO_UPDATE_SCHEDULED",
			Actor:    "scheduler",
			IP:       "127.0.0.1",
			Target:   nodeID,
			Details:  report.Message,
		})
		if notifSvc != nil && (report.Updated > 0 || report.Errors > 0) {
			go notifSvc.EmitEvent(context.Background(), notifier.EmitInput{
				Event:    "container_state",
				Severity: sev,
				Title:    fmt.Sprintf("容器定时自动更新完成 (%s)", nodeID),
				Message:  report.Message,
				Source:   "scheduler:docker_auto_update",
				Actor:    "scheduler",
				IP:       "127.0.0.1",
			})
		}
	})
	sched.SetSslRenewRunner(func(ctx context.Context) {
		renewed, failed, msgs := sslMgr.RunAutoRenewSweep(ctx)
		if renewed > 0 || failed > 0 {
			summary := fmt.Sprintf("自动续签完成：成功 %d 张，失败 %d 张", renewed, failed)
			if len(msgs) > 0 {
				summary = summary + " | " + strings.Join(msgs, "；")
			}
			sev := "success"
			if failed > 0 {
				sev = "warning"
			}
			st.AppendAudit(store.AuditLogEntry{
				Category: "panel",
				Severity: sev,
				Action:   "SSL_AUTO_RENEW_SWEEP",
				Actor:    "scheduler",
				IP:       "127.0.0.1",
				Target:   "ssl_vault",
				Details:  summary,
			})
			if notifSvc != nil {
				go notifSvc.EmitEvent(context.Background(), notifier.EmitInput{
					Event:    "ssl_expiring",
					Severity: sev,
					Title:    "SSL 证书自动续签巡检结果",
					Message:  summary,
					Source:   "scheduler:ssl_auto_renew",
					Actor:    "scheduler",
					IP:       "127.0.0.1",
				})
			}
		}
		// Sweep websites configured with SSL expiry / site health alerts
		for _, site := range st.ListPanelWebsites("") {
			if !site.AlertEnabled {
				continue
			}
			res, updated, err := panelMgr.CheckWebsiteAlert(ctx, site.ID)
			if err != nil || (!res.SslAlertTriggered && !res.SiteDownTriggered) || notifSvc == nil {
				continue
			}
			ev := "website_alert"
			title := fmt.Sprintf("站点异常告警: %s", updated.PrimaryDomain)
			if res.SslAlertTriggered && !res.SiteDownTriggered {
				ev = "ssl_expiring"
				title = fmt.Sprintf("SSL 证书到期告警: %s", updated.PrimaryDomain)
			}
			go notifSvc.EmitEvent(context.Background(), notifier.EmitInput{
				Event:      ev,
				Severity:   res.Status,
				Title:      title,
				Message:    res.Message,
				Source:     fmt.Sprintf("scheduler:website_alert:%s", updated.PrimaryDomain),
				Actor:      "scheduler",
				IP:         "127.0.0.1",
				ChannelIDs: updated.AlertChannelIDs,
			})
		}
	})
	dbCfg := st.DBConfig()
	if dbCfg.BackupEnabled {
		interval := time.Duration(dbCfg.BackupIntervalHours) * time.Hour
		if interval < time.Hour {
			interval = 24 * time.Hour
		}
		sched.SetDBBackupRunner(interval, func(ctx context.Context) {
			cur := st.DatabaseStatus()
			if cur.LastSnapshotAt != "" {
				if lastT, err := time.Parse(time.RFC3339, cur.LastSnapshotAt); err == nil && time.Since(lastT) < interval-time.Minute {
					return
				}
			}
			snap, err := st.CreateDatabaseSnapshot(ctx, dbCfg.BackupRetentionCount, dbCfg.BackupRetentionDays)
			if err != nil {
				st.AppendAudit(store.AuditLogEntry{
					Category: "system",
					Severity: "warning",
					Action:   "DB_AUTO_SNAPSHOT",
					Actor:    "scheduler",
					IP:       "127.0.0.1",
					Target:   dbCfg.Driver,
					Details:  "控制面数据库自动快照失败: " + err.Error(),
				})
				return
			}
			st.AppendAudit(store.AuditLogEntry{
				Category: "system",
				Severity: "info",
				Action:   "DB_AUTO_SNAPSHOT",
				Actor:    "scheduler",
				IP:       "127.0.0.1",
				Target:   snap.Filename,
				Details:  fmt.Sprintf("已生成控制面数据库在线快照 (%s, %d bytes)", snap.Method, snap.SizeBytes),
			})
		})
	}
	mcpSrv := mcp.NewServer(st, panelMgr, dbMgr, monSvc, sched, backupMgr, notifSvc, version)

	return &Server{
		cfg:           cfg,
		crypto:        cm,
		store:         st,
		tls:           tm,
		guard:         guard,
		terminal:      termMgr,
		panel:         panelMgr,
		ssl:           sslMgr,
		db:            dbMgr,
		notifier:      notifSvc,
		monitor:       monSvc,
		scheduler:     sched,
		oauth:         oauthSvc,
		redis:         redisMgr,
		backup:        backupMgr,
		mcp:           mcpSrv,
		startedAt:     time.Now(),
		httpListening: cfg.HTTPPort > 0,
		version:       version,
	}
}

// Scheduler returns the unified background scheduler for cron, monitors, and backup schedules.
func (s *Server) Scheduler() *scheduler.Scheduler {
	return s.scheduler
}

// Redis returns the optional Redis backend manager.
func (s *Server) Redis() *redisclient.Manager {
	return s.redis
}

// Handler returns the configured Chi router.
func (s *Server) Handler() http.Handler {
	r := chi.NewRouter()
	r.Use(middleware.Recoverer)
	r.Use(s.securityHeaders)
	r.Use(s.securityEntranceMiddleware)

	// Public health probe
	r.Get("/api/health", s.handleHealth)

	// Auth & Anti-Bot endpoints
	r.Route("/api/auth", func(ar chi.Router) {
		ar.Get("/status", s.handleAuthStatus)
		ar.Get("/captcha", s.handleCaptcha)
		ar.Post("/login", s.handleLogin)
		ar.Post("/forgot-password", s.handleForgotPassword)
		ar.Post("/reset-password", s.handleResetPassword)
		ar.With(s.requireAuth).Post("/logout", s.handleLogout)
	})

	// Public OAuth/OIDC & MCP Streamable HTTP JSON-RPC 2.0 endpoints
	s.registerPublicOAuthRoutes(r)
	s.registerPublicMcpRoutes(r)

	// Protected Core & Operations APIs
	r.Group(func(pr chi.Router) {
		pr.Use(s.requireAuth)

		pr.With(s.requirePerm("overview", "read")).Get("/api/overview", s.handleOverview)

		// Audit Logs
		pr.With(s.requirePerm("audit", "read")).Get("/api/audit/logs", s.handleAuditLogs)
		pr.With(s.requireAdmin).Post("/api/audit/enforce", s.handleAuditEnforce)
		pr.With(s.requireAdmin).Post("/api/audit/purge", s.handleAuditPurge)

		// Security & Credentials
		pr.With(s.requirePerm("security", "read")).Get("/api/security/config", s.handleGetSecurityConfig)
		pr.With(s.requireAdmin).Put("/api/security/config", s.handlePutSecurityConfig)

		// Multi-user & RBAC management
		s.registerUserRoutes(pr)

		// TLS & Single-Port Network Management (hot HTTPS toggle + runtime port switching)
		pr.With(s.requirePerm("security", "read")).Get("/api/system/network", s.handleGetPanelNetwork)
		pr.With(s.requireAdmin).Put("/api/system/network", s.handlePutPanelNetwork)
		pr.With(s.requirePerm("security", "read")).Get("/api/tls/status", s.handleTLSStatus)
		pr.With(s.requireAdmin).Post("/api/tls/reload", s.handleTLSReload)
		pr.With(s.requireAdmin).Post("/api/tls/self-signed", s.handleTLSSelfSigned)
		pr.With(s.requireAdmin).Post("/api/tls/generate", s.handleTLSSelfSigned)

		// Multi-Cloud Accounts, Managed Hosts, OCI Profiles & ARM Sniper
		s.registerCloudRoutes(pr)

		// DNS Providers, Public IP Detection, Batch Sync, Domains, Records & Managed IPs
		s.registerDnsRoutes(pr)

		// Persistent WebSSH, Local PTY & Docker Exec Terminal APIs
		s.registerTerminalRoutes(pr)

		// Host Operations Panel, Docker, Files, OpenResty/Websites, SSL/ACME & Databases
		s.registerPanelRoutes(pr)

		// OAuth/OIDC Admin, Credentials, Notifications, Event Center, Monitors, Cron, Redis, Backups & MCP
		s.registerProtectedOAuthRoutes(pr)
		s.registerOpsRoutes(pr)
	})

	// Authenticated WebSocket endpoint (supports both ws:// and wss:// via ticket or session cookie)
	r.Get("/ws/terminal", s.handleTerminalWS)

	// Embedded React SPA + static assets fallback
	r.Handle("/*", web.SPAHandler())

	return r
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		w.Header().Set("Permissions-Policy", "camera=(), microphone=(), geolocation=()")
		if isHTTPS(r) {
			w.Header().Set("Strict-Transport-Security", "max-age=31536000; includeSubDomains")
		}
		next.ServeHTTP(w, r)
	})
}

func (s *Server) isEntranceUnlocked(r *http.Request, entrance string) bool {
	if entrance == "" {
		return true
	}
	if tok, _ := extractAuthToken(r); tok != "" {
		if _, valid := s.store.ValidateSession(tok); valid {
			return true
		}
	}
	c, err := r.Cookie(entranceCookieName)
	if err != nil || strings.TrimSpace(c.Value) == "" {
		return false
	}
	return s.crypto.HMACVerify("entrance:"+entrance, strings.TrimSpace(c.Value))
}

func (s *Server) setEntranceCookie(r *http.Request, w http.ResponseWriter, entrance string) {
	if entrance == "" {
		s.clearEntranceCookie(r, w)
		return
	}
	sig := s.crypto.HMACSign("entrance:" + entrance)
	parts := []string{
		entranceCookieName + "=" + url.QueryEscape(sig),
		"Path=/",
		"HttpOnly",
		"Max-Age=86400",
	}
	if isHTTPS(r) {
		parts = append(parts, "Secure", "SameSite=None")
	} else {
		parts = append(parts, "SameSite=Lax")
	}
	w.Header().Add("Set-Cookie", strings.Join(parts, "; "))
}

func (s *Server) clearEntranceCookie(r *http.Request, w http.ResponseWriter) {
	parts := []string{
		entranceCookieName + "=",
		"Path=/",
		"HttpOnly",
		"Max-Age=0",
	}
	if isHTTPS(r) {
		parts = append(parts, "Secure", "SameSite=None")
	} else {
		parts = append(parts, "SameSite=Lax")
	}
	w.Header().Add("Set-Cookie", strings.Join(parts, "; "))
}

func isEntranceBypassPath(p string) bool {
	switch p {
	case "/api/health", "/api/auth/status", "/api/mcp", "/auth/callback", "/auth/callback/", "/callback", "/callback/":
		return true
	}
	if strings.HasPrefix(p, "/api/auth/oauth/") && (strings.HasSuffix(p, "/callback") || strings.HasSuffix(p, "/callback/")) {
		return true
	}
	return false
}

// securityEntranceMiddleware enforces 1Panel-style Security Entrance gating when configured.
func (s *Server) securityEntranceMiddleware(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		entrance := strings.Trim(strings.TrimSpace(s.store.Security().SecurityEntrance), "/")
		if entrance == "" {
			next.ServeHTTP(w, r)
			return
		}

		reqPath := r.URL.Path
		if isEntranceBypassPath(reqPath) {
			next.ServeHTTP(w, r)
			return
		}

		// Constant-time match against /<entrance> or /<entrance>/
		trimmed := strings.Trim(reqPath, "/")
		if !strings.Contains(trimmed, "/") && crypto.SafeEqual(trimmed, entrance) && (r.Method == http.MethodGet || r.Method == http.MethodHead) {
			s.setEntranceCookie(r, w, entrance)
			s.store.AppendAudit(store.AuditLogEntry{
				Category: "security",
				Severity: "info",
				Action:   "SECURITY_ENTRANCE_UNLOCKED",
				Actor:    "visitor",
				IP:       clientIP(r),
				Details:  "Unlocked panel login via configured security entrance",
			})
			target := "/"
			if r.URL.RawQuery != "" {
				target += "?" + r.URL.RawQuery
			}
			w.Header().Set("Cache-Control", "no-store")
			http.Redirect(w, r, target, http.StatusFound)
			return
		}

		if s.isEntranceUnlocked(r, entrance) {
			next.ServeHTTP(w, r)
			return
		}

		// Block unauthenticated API / WebSocket / login attempts without unlocked entrance
		if strings.HasPrefix(reqPath, "/api/") || strings.HasPrefix(reqPath, "/ws/") {
			writeJSON(w, http.StatusForbidden, map[string]any{
				"error":   "SECURITY_ENTRANCE_REQUIRED",
				"message": "Enabling security entrance will only allow logging in to the panel through specified security entrance.",
			})
			return
		}

		// Stealth 404 response for direct root or guessed path access
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		w.Header().Set("Cache-Control", "no-store")
		w.WriteHeader(http.StatusNotFound)
		_, _ = w.Write([]byte("<!doctype html><html><head><meta charset=\"utf-8\"><title>404 Not Found</title><style>body{font-family:system-ui,-apple-system,sans-serif;background:#0f172a;color:#e2e8f0;display:flex;align-items:center;justify-content:center;min-height:100vh;margin:0}main{max-width:440px;padding:32px;border:1px solid #1e293b;border-radius:12px;background:#111827}h1{margin:0 0 8px;font-size:20px}p{margin:0;color:#94a3b8;font-size:14px;line-height:1.6}</style></head><body><main><h1>404 Not Found</h1><p>Please access this panel through the configured security entrance. If you forgot the entrance, run <code>netpctl user-info</code> or <code>netpctl reset entrance</code> on the host.</p></main></body></html>"))
	})
}

func (s *Server) handleHealth(w http.ResponseWriter, _ *http.Request) {
	tlsStatus := s.tls.InspectStatus()
	httpPort := 0
	if s.httpListening {
		httpPort = s.cfg.HTTPPort
	}
	httpsPort := 0
	if tlsStatus.HTTPSListening {
		httpsPort = tlsStatus.HTTPSPort
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"status":         "ok",
		"runtime":        "go",
		"goVersion":      runtime.Version(),
		"version":        s.version,
		"uptimeSeconds":  int(time.Since(s.startedAt).Seconds()),
		"httpListening":  s.httpListening,
		"httpPort":       httpPort,
		"httpsListening": tlsStatus.HTTPSListening,
		"httpsPort":      httpsPort,
		"timestamp":      time.Now().UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleAuthStatus(w http.ResponseWriter, r *http.Request) {
	token, _ := extractAuthToken(r)
	sess, valid := s.store.ValidateSession(token)
	sec := s.store.Security()
	entranceEnabled := strings.TrimSpace(sec.SecurityEntrance) != ""
	entranceUnlocked := s.isEntranceUnlocked(r, sec.SecurityEntrance)

	turnstileTheme := sec.TurnstileTheme
	if turnstileTheme == "" {
		turnstileTheme = "auto"
	}
	turnstileMode := sec.TurnstileMode
	if turnstileMode == "" {
		turnstileMode = "always"
	}
	effectiveMode := sec.EffectiveHumanVerifyMode()
	turnstileActive := effectiveMode == "turnstile" || effectiveMode == "both"
	captchaActive := effectiveMode == "captcha" || effectiveMode == "both"
	_, _, priorFailures := s.guard.CheckLockout(clientIP(r))

	resp := map[string]any{
		"envManagedAdmin":         strings.TrimSpace(s.cfg.AdminPassword) != "",
		"authenticated":           valid,
		"securityEntranceEnabled": entranceEnabled,
		"entranceUnlocked":        entranceUnlocked,
		"forgotPasswordEnabled":   true,
		"oauthProviders":          s.oauth.PublicProviderStatus(),
		"wimotekOAuth":            s.oauth.WimotekStatus(),
		"turnstile": map[string]any{
			"enabled":        turnstileActive,
			"siteKey":        sec.TurnstileSiteKey,
			"theme":          turnstileTheme,
			"mode":           turnstileMode,
			"failedAttempts": priorFailures,
		},
		"security": map[string]any{
			"captchaDifficulty":   sec.CaptchaDifficulty,
			"powDifficulty":       sec.PowDifficulty,
			"requireSliderVerify": sec.RequireSliderVerify,
			"minFormDwellMs":      sec.MinFormDwellMs,
			"humanVerifyMode":     effectiveMode,
			"requireCaptcha":      captchaActive,
			"requireTurnstile":    turnstileActive,
		},
	}
	if valid {
		uid := sess.UserID
		role := sess.Role
		email := sess.Email
		if uid == "" && role == "" {
			// Legacy pre-RBAC admin session
			uid = "admin"
			role = "admin"
		} else if uid != "admin" {
			lu, exists := s.store.GetLocalUser(uid)
			if !exists || !lu.IsEnabled() {
				s.store.DeleteSession(token)
				valid = false
				resp["authenticated"] = false
			} else {
				role = nonEmpty(lu.Role, "viewer")
				email = nonEmpty(lu.Email, email)
			}
		} else if role == "" {
			role = "admin"
		}
		if valid {
			resp["userId"] = uid
			resp["username"] = sess.Username
			resp["email"] = email
			resp["role"] = role
			resp["permissions"] = s.store.GetUserPermissions(uid, role)
			if role != "admin" && uid != "" && uid != "admin" {
				if lu, exists := s.store.GetLocalUser(uid); exists && len(lu.AllowedWebsiteGroups) > 0 {
					resp["allowedWebsiteGroups"] = lu.AllowedWebsiteGroups
				}
			}
			resp["loginMethod"] = sess.LoginMethod
		}
	}
	writeJSON(w, http.StatusOK, resp)
}

func (s *Server) handleCaptcha(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	sec := s.store.Security()
	if allowed, retry := s.guard.CheckRateLimit("captcha:"+ip, sec.RateLimitWindowSec, sec.RateLimitMaxRequests); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "RATE_LIMITED", "retryAfterSec": retry})
		return
	}
	ch := s.guard.CreateChallenge(ip, sec)
	writeJSON(w, http.StatusOK, ch)
}

func (s *Server) handleLogin(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	sec := s.store.Security()

	if locked, retry, _ := s.guard.CheckLockout(ip); locked {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "ACCOUNT_LOCKED", "retryAfterSec": retry})
		return
	}
	if allowed, retry := s.guard.CheckRateLimit("login:"+ip, sec.RateLimitWindowSec, sec.RateLimitMaxRequests); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "RATE_LIMITED", "retryAfterSec": retry})
		return
	}

	var body struct {
		Username       string   `json:"username"`
		Password       string   `json:"password"`
		ChallengeID    string   `json:"challengeId"`
		CaptchaAnswer  string   `json:"captchaAnswer"`
		PowNonce       string   `json:"powNonce"`
		SliderValue    *float64 `json:"sliderValue"`
		Honeypot       string   `json:"honeypot"`
		TurnstileToken string   `json:"turnstileToken"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}

	_, _, priorFailures := s.guard.CheckLockout(ip)
	effectiveMode := sec.EffectiveHumanVerifyMode()
	needCaptcha := effectiveMode == "captcha" || effectiveMode == "both"
	needTurnstile := (effectiveMode == "turnstile" || effectiveMode == "both") &&
		(sec.TurnstileMode != "after_failures" || priorFailures > 0)

	if needCaptcha {
		ok, errCode := s.guard.VerifyChallenge(auth.VerifyRequest{
			ChallengeID: body.ChallengeID,
			Answer:      body.CaptchaAnswer,
			PowNonce:    body.PowNonce,
			SliderValue: body.SliderValue,
			Honeypot:    body.Honeypot,
			IP:          ip,
			Config:      sec,
		})
		if !ok {
			locked, left, retry := s.guard.RecordLoginFailure(ip, sec.MaxLoginAttempts, sec.LockoutMinutes)
			s.store.AppendAudit(store.AuditLogEntry{
				Category: "auth",
				Severity: "warning",
				Action:   "LOGIN_CAPTCHA_FAILED",
				Actor:    nonEmpty(body.Username, "unknown"),
				IP:       ip,
				Details:  "Anti-bot verification failed: " + errCode,
			})
			status := http.StatusBadRequest
			if locked {
				status = http.StatusTooManyRequests
			}
			writeJSON(w, status, map[string]any{
				"error":         errCode,
				"attemptsLeft":  left,
				"retryAfterSec": retry,
			})
			return
		}
	} else if strings.TrimSpace(body.Honeypot) != "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "BOT_HONEYPOT_TRIGGERED"})
		return
	}

	if needTurnstile {
		if secret := s.store.DecryptTurnstileSecret(); secret != "" {
			if err := auth.VerifyTurnstile(r.Context(), secret, body.TurnstileToken, ip); err != nil {
				locked, left, retry := s.guard.RecordLoginFailure(ip, sec.MaxLoginAttempts, sec.LockoutMinutes)
				s.store.AppendAudit(store.AuditLogEntry{
					Category: "auth",
					Severity: "warning",
					Action:   "LOGIN_TURNSTILE_FAILED",
					Actor:    nonEmpty(body.Username, "unknown"),
					IP:       ip,
					Details:  err.Error(),
				})
				status := http.StatusBadRequest
				if locked {
					status = http.StatusTooManyRequests
				}
				writeJSON(w, status, map[string]any{
					"error":         "TURNSTILE_FAILED",
					"message":       err.Error(),
					"attemptsLeft":  left,
					"retryAfterSec": retry,
				})
				return
			}
		}
	}

	acctKey := ""
	if unameLower := strings.ToLower(strings.TrimSpace(body.Username)); unameLower != "" {
		acctKey = "acct:" + unameLower
		if acctLocked, acctRetry, _ := s.guard.CheckLockout(acctKey); acctLocked {
			w.Header().Set("Retry-After", strconv.Itoa(acctRetry))
			writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "ACCOUNT_LOCKED", "retryAfterSec": acctRetry})
			return
		}
	}

	canonicalUser, userID, role, validCreds := s.store.VerifyUserOrAdmin(body.Username, body.Password)
	if !validCreds {
		locked, left, retry := s.guard.RecordLoginFailure(ip, sec.MaxLoginAttempts, sec.LockoutMinutes)
		if acctKey != "" {
			if acctLocked, acctLeft, acctRetry := s.guard.RecordLoginFailure(acctKey, sec.MaxLoginAttempts, sec.LockoutMinutes); acctLocked {
				locked = true
				if acctRetry > retry {
					retry = acctRetry
				}
			} else if acctLeft < left {
				left = acctLeft
			}
		}
		action := "LOGIN_INVALID_CREDENTIALS"
		code := "INVALID_CREDENTIALS"
		status := http.StatusUnauthorized
		if locked {
			action = "LOGIN_LOCKED_OUT"
			code = "ACCOUNT_LOCKED"
			status = http.StatusTooManyRequests
			if s.notifier != nil {
				go s.notifier.EmitEvent(context.Background(), notifier.EmitInput{
					Event:    "security_lockout",
					Severity: "warning",
					Title:    "Security Lockout Triggered",
					Message:  "Client IP " + ip + " locked after repeated invalid password attempts.",
					Source:   "auth",
					Actor:    "security",
					IP:       ip,
				})
			}
		}
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "auth",
			Severity: "warning",
			Action:   action,
			Actor:    nonEmpty(body.Username, "unknown"),
			IP:       ip,
			Details:  "User credential verification failed",
		})
		writeJSON(w, status, map[string]any{
			"error":         code,
			"attemptsLeft":  left,
			"retryAfterSec": retry,
		})
		return
	}

	s.guard.ClearLoginFailures(ip)
	if acctKey != "" {
		s.guard.ClearLoginFailures(acctKey)
	}
	email := ""
	if userID != "admin" {
		if lu, found := s.store.GetLocalUser(userID); found {
			email = lu.Email
		}
	}
	sess := s.store.CreateSessionForUser(userID, canonicalUser, email, role, ip, "password")
	s.store.TouchLocalUserLogin(userID)
	setSessionCookie(r, w, sess.Token, sess.ExpiresAt)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "auth",
		Severity: "success",
		Action:   "LOGIN_SUCCESS",
		Actor:    canonicalUser,
		IP:       ip,
		Details:  "Signed in (role=" + role + ")",
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"token":       sess.Token,
		"userId":      userID,
		"username":    canonicalUser,
		"email":       email,
		"role":        role,
		"permissions": s.store.GetUserPermissions(userID, role),
		"expiresAt":   time.UnixMilli(sess.ExpiresAt).UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleLogout(w http.ResponseWriter, r *http.Request) {
	token, _ := r.Context().Value(ctxTokenKey).(string)
	user, _ := r.Context().Value(ctxUserKey).(string)
	if token != "" {
		s.store.DeleteSession(token)
	}
	clearSessionCookie(r, w)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "auth",
		Severity: "info",
		Action:   "LOGOUT",
		Actor:    nonEmpty(user, "admin"),
		IP:       clientIP(r),
		Details:  "Administrator signed out",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleOverview(w http.ResponseWriter, _ *http.Request) {
	recentLogs, stats := s.store.ListAudit(25, "", "", "")
	cloudStats := s.store.CloudOverview()
	dnsStats := s.store.DnsOverview()
	opsStats := s.store.OpsOverview()
	hostname, _ := os.Hostname()
	writeJSON(w, http.StatusOK, map[string]any{
		"dnsProviders":         dnsStats.DnsProviders,
		"dnsRules":             dnsStats.DnsRules,
		"totalIpv4Targets":     dnsStats.TotalIPv4Targets,
		"totalIpv6Targets":     dnsStats.TotalIPv6Targets,
		"ociProfiles":          cloudStats.OciProfiles,
		"runningSnipers":       cloudStats.RunningSnipers,
		"totalSniperAttempts":  cloudStats.TotalSniperAttempts,
		"cloudHosts":           cloudStats.CloudHosts,
		"managedIps":           len(s.store.ListManagedIPs()),
		"monitorsTotal":        opsStats.MonitorsTotal,
		"monitorsUp":           opsStats.MonitorsUp,
		"monitorsDown":         opsStats.MonitorsDown,
		"activeCronJobs":       opsStats.ActiveCronJobs,
		"notificationChannels": opsStats.NotificationChannels,
		"auditStats":           stats,
		"recentLogs":           recentLogs,
		"tlsStatus":            s.tls.InspectStatus(),
		"containerInfo": map[string]any{
			"nodeVersion":   runtime.Version() + " (Go Single Binary)",
			"platform":      runtime.GOOS,
			"arch":          runtime.GOARCH,
			"hostname":      hostname,
			"dataDir":       s.cfg.DataDir,
			"uptimeSeconds": int(time.Since(s.startedAt).Seconds()),
		},
	})
}

func (s *Server) handleAuditLogs(w http.ResponseWriter, r *http.Request) {
	q := r.URL.Query()
	limit, _ := strconv.Atoi(q.Get("limit"))
	logs, stats := s.store.ListAudit(limit, q.Get("category"), q.Get("severity"), q.Get("q"))
	writeJSON(w, http.StatusOK, map[string]any{
		"logs":  logs,
		"stats": stats,
	})
}

func (s *Server) handleAuditEnforce(w http.ResponseWriter, r *http.Request) {
	if !isAdminCtx(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "仅管理员可执行审计日志清理策略"})
		return
	}
	stats := s.store.EnforceAuditCap()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "stats": stats})
}

func (s *Server) handleAuditPurge(w http.ResponseWriter, r *http.Request) {
	if !isAdminCtx(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "仅管理员可清空审计日志"})
		return
	}
	user, _ := r.Context().Value(ctxUserKey).(string)
	s.store.PurgeAudit(nonEmpty(user, "admin"), clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleGetSecurityConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"security":          s.store.Security().ToPublic(),
		"encryptionKeyInfo": s.crypto.Info(),
		"tlsStatus":         s.tls.InspectStatus(),
	})
}

func (s *Server) handlePutSecurityConfig(w http.ResponseWriter, r *http.Request) {
	if !isAdminCtx(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "仅管理员可修改安全策略"})
		return
	}
	var body struct {
		store.SecurityConfig
		TurnstileSecretKey *string `json:"turnstileSecretKey"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	cleanEntrance, err := store.NormalizeSecurityEntrance(body.SecurityEntrance)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	body.SecurityEntrance = cleanEntrance
	if err := s.store.UpdateSecurityWithTurnstileSecret(body.SecurityConfig, body.TurnstileSecretKey); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	// Immediately refresh/clear the admin's entrance cookie so they are never locked out after saving
	s.setEntranceCookie(r, w, cleanEntrance)

	user, _ := r.Context().Value(ctxUserKey).(string)
	entranceDetail := "disabled"
	if cleanEntrance != "" {
		entranceDetail = "enabled"
	}
	saved := s.store.Security()
	effectiveMode := saved.EffectiveHumanVerifyMode()
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "warning",
		Action:   "SECURITY_CONFIG_UPDATED",
		Actor:    nonEmpty(user, "admin"),
		IP:       clientIP(r),
		Details:  "Updated security & audit policy (securityEntrance=" + entranceDetail + ", verifyMode=" + nonEmpty(saved.HumanVerifyMode, "captcha") + ", effectiveMode=" + effectiveMode + ")",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "security": saved.ToPublic()})
}

func (s *Server) handleTLSStatus(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, s.tls.InspectStatus())
}

func (s *Server) handleTLSReload(w http.ResponseWriter, r *http.Request) {
	if err := s.tls.Reload(); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "message": err.Error(), "status": s.tls.InspectStatus()})
		return
	}
	user, _ := r.Context().Value(ctxUserKey).(string)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "success",
		Action:   "TLS_RELOADED",
		Actor:    nonEmpty(user, "admin"),
		IP:       clientIP(r),
		Details:  "Hot-reloaded TLS certificate context",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "TLS certificate hot-reloaded", "status": s.tls.InspectStatus()})
}

func (s *Server) handleTLSSelfSigned(w http.ResponseWriter, r *http.Request) {
	var opts tlsmanager.SelfSignedOptions
	if err := decodeJSON(w, r, &opts, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "message": "INVALID_JSON"})
		return
	}
	st, err := s.tls.GenerateSelfSigned(opts)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"ok": false, "message": err.Error(), "status": st})
		return
	}
	user, _ := r.Context().Value(ctxUserKey).(string)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "success",
		Action:   "TLS_SELF_SIGNED_GENERATED",
		Actor:    nonEmpty(user, "admin"),
		IP:       clientIP(r),
		Details:  "Generated pure-Go ECDSA P-256 self-signed TLS certificate",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "Self-signed certificate generated and loaded", "status": st})
}

func (s *Server) handleGetPanelNetwork(w http.ResponseWriter, _ *http.Request) {
	sec := s.store.Security()
	port := sec.PanelPort
	if port <= 0 {
		port = s.cfg.HTTPPort
	}
	if port <= 0 {
		port = 3000
	}
	host := s.cfg.Host
	httpsEnabled := sec.PanelHTTPSEnabled
	httpsRedirect := sec.EffectivePanelHTTPSRedirect()
	inContainer := false
	if s.netCtrl != nil {
		st := s.netCtrl.Status()
		host = st.Host
		port = st.Port
		httpsEnabled = st.HTTPSEnabled
		httpsRedirect = st.HTTPSRedirect
		inContainer = st.InContainer
	}

	type certOption struct {
		ID            string `json:"id"`
		Name          string `json:"name"`
		PrimaryDomain string `json:"primaryDomain"`
		Status        string `json:"status"`
		DaysRemaining *int   `json:"daysRemaining,omitempty"`
	}
	managedCerts := make([]certOption, 0)
	for _, c := range s.store.ListSslCertificates() {
		if strings.TrimSpace(c.CertPem) == "" || strings.TrimSpace(c.KeyPemEncrypted) == "" {
			continue
		}
		managedCerts = append(managedCerts, certOption{
			ID:            c.ID,
			Name:          nonEmpty(c.Name, c.PrimaryDomain),
			PrimaryDomain: c.PrimaryDomain,
			Status:        c.Status,
			DaysRemaining: c.DaysRemaining,
		})
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"host":          host,
		"port":          port,
		"httpsEnabled":  httpsEnabled,
		"httpsRedirect": httpsRedirect,
		"inContainer":   inContainer,
		"tlsStatus":     s.tls.InspectStatus(),
		"managedCerts":  managedCerts,
	})
}

func (s *Server) handlePutPanelNetwork(w http.ResponseWriter, r *http.Request) {
	if !isAdminCtx(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "仅管理员可修改面板端口与 HTTPS 设置"})
		return
	}
	var body struct {
		Port          *int   `json:"port"`
		HTTPSEnabled  *bool  `json:"httpsEnabled"`
		HTTPSRedirect *bool  `json:"httpsRedirect"`
		SslCertID     string `json:"sslCertId"`
		CertPEM       string `json:"certPem"`
		KeyPEM        string `json:"keyPem"`
	}
	if err := decodeJSON(w, r, &body, 256*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}

	prevSec := s.store.Security()
	curPort := prevSec.PanelPort
	if s.netCtrl != nil {
		curPort = s.netCtrl.Status().Port
	}
	if curPort <= 0 {
		curPort = s.cfg.HTTPPort
	}
	if curPort <= 0 {
		curPort = 3000
	}

	targetPort := curPort
	if body.Port != nil {
		targetPort = *body.Port
	}
	if targetPort < 1 || targetPort > 65535 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "面板端口号必须在 1 到 65535 之间"})
		return
	}

	targetHTTPS := prevSec.PanelHTTPSEnabled
	if s.netCtrl != nil {
		targetHTTPS = s.netCtrl.Status().HTTPSEnabled
	}
	if body.HTTPSEnabled != nil {
		targetHTTPS = *body.HTTPSEnabled
	}

	targetRedirect := prevSec.EffectivePanelHTTPSRedirect()
	if s.netCtrl != nil {
		targetRedirect = s.netCtrl.Status().HTTPSRedirect
	}
	if body.HTTPSRedirect != nil {
		targetRedirect = *body.HTTPSRedirect
	}

	// Optional certificate installation from managed SSL certificate or custom PEM upload
	panelHTTPSCertChanged := false
	panelHTTPSCertID := ""
	if certID := strings.TrimSpace(body.SslCertID); certID != "" {
		cert, ok := s.store.GetSslCertificate(certID)
		if !ok {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "指定的证书管理记录不存在"})
			return
		}
		keyPEM, decErr := s.crypto.Decrypt(cert.KeyPemEncrypted)
		if decErr != nil || strings.TrimSpace(cert.CertPem) == "" || strings.TrimSpace(keyPEM) == "" {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "该证书缺少完整的证书链或私钥，请先签发后再应用"})
			return
		}
		if _, saveErr := s.tls.SaveCustomPair(cert.CertPem, keyPEM); saveErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": saveErr.Error()})
			return
		}
		panelHTTPSCertChanged = true
		panelHTTPSCertID = certID
	} else if strings.TrimSpace(body.CertPEM) != "" || strings.TrimSpace(body.KeyPEM) != "" {
		if _, saveErr := s.tls.SaveCustomPair(body.CertPEM, body.KeyPEM); saveErr != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": saveErr.Error()})
			return
		}
		panelHTTPSCertChanged = true
		panelHTTPSCertID = ""
	}

	prevHTTPS := prevSec.PanelHTTPSEnabled
	prevRedirect := prevSec.EffectivePanelHTTPSRedirect()
	if s.netCtrl != nil {
		st := s.netCtrl.Status()
		prevHTTPS = st.HTTPSEnabled
		prevRedirect = st.HTTPSRedirect
	}

	// Validate & apply HTTPS first (ensures TLS cert is ready before persisting)
	if s.netCtrl != nil {
		if err := s.netCtrl.ApplyHTTPS(targetHTTPS, targetRedirect); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	} else if targetHTTPS {
		if err := s.tls.EnsureCertificate(); err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	}

	// Switch listening port if changed (binds new port BEFORE retiring old listener)
	portChanged := targetPort != curPort
	if portChanged && s.netCtrl != nil {
		if err := s.netCtrl.SwitchPort(targetPort); err != nil {
			// Roll back HTTPS state if port bind failed
			_ = s.netCtrl.ApplyHTTPS(prevHTTPS, prevRedirect)
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
	}

	if err := s.store.UpdatePanelNetwork(targetPort, targetHTTPS, targetRedirect); err != nil {
		if s.netCtrl != nil {
			if portChanged {
				_ = s.netCtrl.SwitchPort(curPort)
			}
			_ = s.netCtrl.ApplyHTTPS(prevHTTPS, prevRedirect)
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if panelHTTPSCertChanged && s.ssl != nil {
		s.ssl.SyncPanelHTTPSBinding(panelHTTPSCertID)
	}

	user, _ := r.Context().Value(ctxUserKey).(string)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "warning",
		Action:   "PANEL_NETWORK_UPDATED",
		Actor:    nonEmpty(user, "admin"),
		IP:       clientIP(r),
		Details:  fmt.Sprintf("Updated panel single-port listener (port=%d, https=%v, redirect=%v)", targetPort, targetHTTPS, targetRedirect),
	})

	httpsChanged := targetHTTPS != prevHTTPS
	inContainer := false
	if s.netCtrl != nil {
		inContainer = s.netCtrl.Status().InContainer
	}
	scheme := "http"
	if targetHTTPS {
		scheme = "https"
	}
	reqHost := strings.TrimSpace(strings.Split(nonEmpty(r.Header.Get("X-Forwarded-Host"), r.Host), ",")[0])
	hostname := reqHost
	if h, _, splitErr := net.SplitHostPort(reqHost); splitErr == nil && h != "" {
		hostname = h
	}
	redirectURL := ""
	if hostname != "" {
		if strings.Contains(hostname, ":") && !strings.HasPrefix(hostname, "[") {
			hostname = "[" + hostname + "]"
		}
		if (scheme == "http" && targetPort == 80) || (scheme == "https" && targetPort == 443) {
			redirectURL = fmt.Sprintf("%s://%s/", scheme, hostname)
		} else {
			redirectURL = fmt.Sprintf("%s://%s:%d/", scheme, hostname, targetPort)
		}
	}

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":            true,
		"port":          targetPort,
		"httpsEnabled":  targetHTTPS,
		"httpsRedirect": targetRedirect,
		"portChanged":   portChanged,
		"httpsChanged":  httpsChanged,
		"inContainer":   inContainer,
		"redirectUrl":   redirectURL,
		"tlsStatus":     s.tls.InspectStatus(),
		"message":       fmt.Sprintf("面板监听配置已生效（端口 %d，HTTPS %s）", targetPort, map[bool]string{true: "已开启", false: "已关闭"}[targetHTTPS]),
	})
}

func (s *Server) requireAuth(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		token, source := extractAuthToken(r)
		if token == "" {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Authentication required"})
			return
		}
		if source == "cookie" && !passesCookieCSRFCheck(r) {
			writeJSON(w, http.StatusForbidden, map[string]any{"error": "CSRF validation failed"})
			return
		}
		sess, valid := s.store.ValidateSession(token)
		if !valid {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Session expired or invalid"})
			return
		}
		uid := sess.UserID
		role := sess.Role
		email := sess.Email
		if uid == "" && role == "" {
			// Legacy pre-RBAC admin session compatibility
			uid = "admin"
			role = "admin"
		} else if uid != "admin" {
			lu, exists := s.store.GetLocalUser(uid)
			if !exists || !lu.IsEnabled() {
				s.store.DeleteSession(token)
				writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "Account disabled or removed"})
				return
			}
			role = nonEmpty(lu.Role, "viewer")
			email = nonEmpty(lu.Email, email)
		} else if role == "" {
			role = "admin"
		}
		ctx := context.WithValue(r.Context(), ctxUserKey, sess.Username)
		ctx = context.WithValue(ctx, ctxTokenKey, token)
		ctx = context.WithValue(ctx, ctxUserIDKey, uid)
		ctx = context.WithValue(ctx, ctxRoleKey, role)
		ctx = context.WithValue(ctx, ctxEmailKey, email)
		ctx = context.WithValue(ctx, ctxPermsKey, s.store.GetUserPermissions(uid, role))
		next.ServeHTTP(w, r.WithContext(ctx))
	})
}

func extractAuthToken(r *http.Request) (token string, source string) {
	if authz := r.Header.Get("Authorization"); strings.HasPrefix(authz, "Bearer ") {
		t := strings.TrimSpace(strings.TrimPrefix(authz, "Bearer "))
		if t != "" {
			return t, "bearer"
		}
	}
	if c, err := r.Cookie(sessionCookieName); err == nil {
		raw := strings.TrimSpace(c.Value)
		if unescaped, uErr := url.QueryUnescape(raw); uErr == nil && strings.TrimSpace(unescaped) != "" {
			raw = strings.TrimSpace(unescaped)
		}
		if raw != "" {
			return raw, "cookie"
		}
	}
	return "", "none"
}

func passesCookieCSRFCheck(r *http.Request) bool {
	switch r.Method {
	case http.MethodGet, http.MethodHead, http.MethodOptions:
		return true
	}
	if r.Header.Get("X-Requested-With") == "NetPlus" {
		return true
	}
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	host := strings.TrimSpace(strings.Split(nonEmpty(r.Header.Get("X-Forwarded-Host"), r.Host), ",")[0])
	if origin != "" && host != "" {
		if u, err := url.Parse(origin); err == nil && strings.EqualFold(u.Host, host) {
			return true
		}
	}
	return false
}

func isHTTPS(r *http.Request) bool {
	if r.TLS != nil {
		return true
	}
	proto := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]))
	return proto == "https"
}

func setSessionCookie(r *http.Request, w http.ResponseWriter, token string, expiresAtMs int64) {
	maxAge := int((expiresAtMs - time.Now().UnixMilli()) / 1000)
	if maxAge < 60 {
		maxAge = 60
	}
	parts := []string{
		sessionCookieName + "=" + url.QueryEscape(token),
		"Path=/",
		"HttpOnly",
		"Max-Age=" + strconv.Itoa(maxAge),
	}
	if isHTTPS(r) {
		// Unpartitioned SameSite=None; Secure so both standalone Mobile Edge redirects and iframe OAuth popups share the session cookie
		parts = append(parts, "Secure", "SameSite=None")
	} else {
		parts = append(parts, "SameSite=Lax")
	}
	w.Header().Add("Set-Cookie", strings.Join(parts, "; "))
}

func clearSessionCookie(r *http.Request, w http.ResponseWriter) {
	parts := []string{
		sessionCookieName + "=",
		"Path=/",
		"HttpOnly",
		"Max-Age=0",
	}
	if isHTTPS(r) {
		parts = append(parts, "Secure", "SameSite=None")
	} else {
		parts = append(parts, "SameSite=Lax")
	}
	w.Header().Add("Set-Cookie", strings.Join(parts, "; "))
}

func isTrustedProxyAddr(remoteAddr string) bool {
	host := remoteAddr
	if h, _, err := net.SplitHostPort(remoteAddr); err == nil && h != "" {
		host = h
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if ip == nil {
		return false
	}
	return ip.IsLoopback() || ip.IsPrivate()
}

func clientIP(r *http.Request) string {
	remoteHost, _, err := net.SplitHostPort(r.RemoteAddr)
	if err != nil || remoteHost == "" {
		remoteHost = r.RemoteAddr
	}
	if isTrustedProxyAddr(r.RemoteAddr) {
		if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
			first := strings.TrimSpace(strings.Split(xff, ",")[0])
			if net.ParseIP(first) != nil {
				return first
			}
		}
		if xri := strings.TrimSpace(r.Header.Get("X-Real-IP")); xri != "" && net.ParseIP(xri) != nil {
			return xri
		}
	}
	return remoteHost
}

func decodeJSON(w http.ResponseWriter, r *http.Request, dst any, maxBytes int64) error {
	defer r.Body.Close()
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, maxBytes))
	return dec.Decode(dst)
}

func writeJSON(w http.ResponseWriter, status int, payload any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(status)
	_ = json.NewEncoder(w).Encode(payload)
}

func nonEmpty(val, fallback string) string {
	if strings.TrimSpace(val) != "" {
		return strings.TrimSpace(val)
	}
	return fallback
}
