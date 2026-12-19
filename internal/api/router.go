package api

import (
	"context"
	"encoding/json"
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
	"github.com/wimotek/netpulse/internal/store"
	"github.com/wimotek/netpulse/internal/terminal"
	"github.com/wimotek/netpulse/internal/tlsmanager"
	"github.com/wimotek/netpulse/web"
)

const sessionCookieName = "netplus_sid"

type ctxKey string

const (
	ctxUserKey  ctxKey = "sessionUser"
	ctxTokenKey ctxKey = "sessionToken"
)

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
	startedAt     time.Time
	httpListening bool
	version       string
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
	r.Use(middleware.RealIP)
	r.Use(middleware.Recoverer)
	r.Use(s.securityHeaders)

	// Public health probe
	r.Get("/api/health", s.handleHealth)

	// Auth & Anti-Bot endpoints
	r.Route("/api/auth", func(ar chi.Router) {
		ar.Get("/status", s.handleAuthStatus)
		ar.Get("/captcha", s.handleCaptcha)
		ar.Post("/login", s.handleLogin)
		ar.With(s.requireAuth).Post("/logout", s.handleLogout)
	})

	// Batch 6: Public OAuth/OIDC & MCP Streamable HTTP JSON-RPC 2.0 endpoints
	s.registerPublicOAuthRoutes(r)
	s.registerPublicMcpRoutes(r)

	// Protected Core & Extended APIs (All 6 Batches Complete)
	r.Group(func(pr chi.Router) {
		pr.Use(s.requireAuth)

		pr.Get("/api/overview", s.handleOverview)

		// Audit Logs
		pr.Get("/api/audit/logs", s.handleAuditLogs)
		pr.Post("/api/audit/enforce", s.handleAuditEnforce)
		pr.Post("/api/audit/purge", s.handleAuditPurge)

		// Security & Credentials
		pr.Get("/api/security/config", s.handleGetSecurityConfig)
		pr.Put("/api/security/config", s.handlePutSecurityConfig)

		// TLS Management (Pure-Go ECDSA P-256 + atomic hot-reload)
		pr.Get("/api/tls/status", s.handleTLSStatus)
		pr.Post("/api/tls/reload", s.handleTLSReload)
		pr.Post("/api/tls/self-signed", s.handleTLSSelfSigned)
		pr.Post("/api/tls/generate", s.handleTLSSelfSigned)

		// Batch 2: Multi-Cloud Accounts, Managed Hosts, OCI Profiles & ARM Sniper
		s.registerCloudRoutes(pr)

		// Batch 3: 8 DNS Providers, Public IP Detection, Batch Sync, Domains, Records & Managed IPs
		s.registerDnsRoutes(pr)

		// Batch 4: Persistent WebSSH, Local PTY & Docker Exec Terminal APIs
		s.registerTerminalRoutes(pr)

		// Batch 5: Host Operations Panel, Docker, Files, OpenResty/Websites, SSL/ACME & Databases
		s.registerPanelRoutes(pr)

		// Batch 6: OAuth/OIDC Admin, Credentials, Notifications, Event Center, Monitors, Cron, Redis, Backups & MCP
		s.registerProtectedOAuthRoutes(pr)
		s.registerOpsRoutes(pr)
	})

	// Batch 4: Authenticated WebSocket endpoint (supports both ws:// and wss:// via ticket or session cookie)
	r.Get("/ws/terminal", s.handleTerminalWS)

	// Embedded React SPA + static assets fallback
	r.Handle("/*", web.SPAHandler())

	return r
}

func (s *Server) securityHeaders(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("X-Content-Type-Options", "nosniff")
		w.Header().Set("Referrer-Policy", "strict-origin-when-cross-origin")
		next.ServeHTTP(w, r)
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

	resp := map[string]any{
		"envManagedAdmin": strings.TrimSpace(s.cfg.AdminPassword) != "",
		"authenticated":   valid,
		"oauthProviders":  s.oauth.PublicProviderStatus(),
		"wimotekOAuth":    s.oauth.WimotekStatus(),
		"security": map[string]any{
			"captchaDifficulty":   sec.CaptchaDifficulty,
			"powDifficulty":       sec.PowDifficulty,
			"requireSliderVerify": sec.RequireSliderVerify,
			"minFormDwellMs":      sec.MinFormDwellMs,
		},
	}
	if valid {
		resp["username"] = sess.Username
		resp["loginMethod"] = sess.LoginMethod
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
		Username      string   `json:"username"`
		Password      string   `json:"password"`
		ChallengeID   string   `json:"challengeId"`
		CaptchaAnswer string   `json:"captchaAnswer"`
		PowNonce      string   `json:"powNonce"`
		SliderValue   *float64 `json:"sliderValue"`
		Honeypot      string   `json:"honeypot"`
	}
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}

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

	canonicalUser, _, _, validCreds := s.store.VerifyUserOrAdmin(body.Username, body.Password)
	if !validCreds {
		locked, left, retry := s.guard.RecordLoginFailure(ip, sec.MaxLoginAttempts, sec.LockoutMinutes)
		action := "LOGIN_INVALID_CREDENTIALS"
		code := "INVALID_CREDENTIALS"
		status := http.StatusUnauthorized
		if locked {
			action = "LOGIN_LOCKED_OUT"
			code = "ACCOUNT_LOCKED"
			status = http.StatusTooManyRequests
			if s.notifier != nil {
				go s.notifier.EmitEvent(r.Context(), notifier.EmitInput{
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
			Details:  "Administrator credential verification failed",
		})
		writeJSON(w, status, map[string]any{
			"error":         code,
			"attemptsLeft":  left,
			"retryAfterSec": retry,
		})
		return
	}

	s.guard.ClearLoginFailures(ip)
	sess := s.store.CreateSession(canonicalUser, ip, "password")
	setSessionCookie(r, w, sess.Token, sess.ExpiresAt)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "auth",
		Severity: "success",
		Action:   "LOGIN_SUCCESS",
		Actor:    canonicalUser,
		IP:       ip,
		Details:  "Signed in via Go single-binary authentication endpoint",
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"token":     sess.Token,
		"username":  canonicalUser,
		"expiresAt": time.UnixMilli(sess.ExpiresAt).UTC().Format(time.RFC3339),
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

func (s *Server) handleAuditEnforce(w http.ResponseWriter, _ *http.Request) {
	stats := s.store.EnforceAuditCap()
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "stats": stats})
}

func (s *Server) handleAuditPurge(w http.ResponseWriter, r *http.Request) {
	user, _ := r.Context().Value(ctxUserKey).(string)
	s.store.PurgeAudit(nonEmpty(user, "admin"), clientIP(r))
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleGetSecurityConfig(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"security":          s.store.Security(),
		"encryptionKeyInfo": s.crypto.Info(),
		"tlsStatus":         s.tls.InspectStatus(),
	})
}

func (s *Server) handlePutSecurityConfig(w http.ResponseWriter, r *http.Request) {
	var body store.SecurityConfig
	if err := decodeJSON(w, r, &body, 64*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if err := s.store.UpdateSecurity(body); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	user, _ := r.Context().Value(ctxUserKey).(string)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "warning",
		Action:   "SECURITY_CONFIG_UPDATED",
		Actor:    nonEmpty(user, "admin"),
		IP:       clientIP(r),
		Details:  "Updated security & audit policy",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "security": s.store.Security()})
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
		ctx := context.WithValue(r.Context(), ctxUserKey, sess.Username)
		ctx = context.WithValue(ctx, ctxTokenKey, token)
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
		if t := strings.TrimSpace(c.Value); t != "" {
			return t, "cookie"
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
		parts = append(parts, "Secure", "SameSite=None", "Partitioned")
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
		parts = append(parts, "Secure", "SameSite=None", "Partitioned")
	} else {
		parts = append(parts, "SameSite=Lax")
	}
	w.Header().Add("Set-Cookie", strings.Join(parts, "; "))
}

func clientIP(r *http.Request) string {
	if xff := strings.TrimSpace(r.Header.Get("X-Forwarded-For")); xff != "" {
		return strings.TrimSpace(strings.Split(xff, ",")[0])
	}
	host, _, err := net.SplitHostPort(r.RemoteAddr)
	if err == nil && host != "" {
		return host
	}
	return r.RemoteAddr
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
