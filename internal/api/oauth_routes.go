package api

import (
	"context"
	"fmt"
	"net/http"
	"net/url"
	"regexp"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/notifier"
	"github.com/wimotek/netpulse/internal/oauth"
	"github.com/wimotek/netpulse/internal/store"
)

var validUsernameRe = regexp.MustCompile(`^[a-zA-Z0-9._-]+$`)

func (s *Server) registerPublicOAuthRoutes(r chi.Router) {
	r.Get("/api/auth/oauth/providers", s.handleOAuthPublicProviders)
	r.Get("/api/auth/oauth/{provider}/url", s.handleOAuthAuthorizeURL)
	r.Get("/api/auth/oauth/{provider}/start", s.handleOAuthStart)
	r.Get("/api/auth/oauth/pending-bind", s.handleOAuthGetPendingBind)
	r.Post("/api/auth/oauth/complete-bind", s.handleOAuthCompleteBind)
	r.Post("/api/auth/oauth/register-new", s.handleOAuthRegisterNew)
	r.Post("/api/auth/oauth/cancel-bind", s.handleOAuthCancelBind)

	// Wimotek OIDC direct callback routes (support with & without trailing slash)
	for _, path := range []string{"/auth/callback", "/auth/callback/", "/callback", "/callback/"} {
		r.Get(path, func(w http.ResponseWriter, req *http.Request) {
			s.handleOAuthCallback(w, req, "wimotek")
		})
		r.Post(path, func(w http.ResponseWriter, req *http.Request) {
			s.handleOAuthCallback(w, req, "wimotek")
		})
	}

	// Generic provider callbacks (GET + POST for Apple form_post)
	for _, path := range []string{"/api/auth/oauth/{provider}/callback", "/api/auth/oauth/{provider}/callback/"} {
		r.Get(path, func(w http.ResponseWriter, req *http.Request) {
			s.handleOAuthCallback(w, req, "")
		})
		r.Post(path, func(w http.ResponseWriter, req *http.Request) {
			s.handleOAuthCallback(w, req, "")
		})
	}
}

func (s *Server) registerProtectedOAuthRoutes(pr chi.Router) {
	pr.With(s.requirePerm("security", "read")).Get("/api/security/oauth", s.handleSecurityOAuthList)
	pr.With(s.requireAdmin).Put("/api/security/oauth/{provider}", s.handleSecurityOAuthUpdate)
	pr.With(s.requireAdmin).Post("/api/security/oauth/{provider}/link", s.handleSecurityOAuthLink)
	pr.With(s.requireAdmin).Post("/api/security/oauth/bindings", s.handleSecurityOAuthBindManual)
	pr.With(s.requireAdmin).Delete("/api/security/oauth/bindings/{id}", s.handleSecurityOAuthUnbind)

	pr.With(s.requireAdmin).Post("/api/auth/change-password", s.handleUpdateCredentials)
	pr.With(s.requireAdmin).Post("/api/auth/credentials", s.handleUpdateCredentials)
}

func setAuthNoCache(w http.ResponseWriter) {
	w.Header().Set("Cache-Control", "no-store, no-cache, must-revalidate, private")
	w.Header().Set("Pragma", "no-cache")
}

func (s *Server) handleOAuthPublicProviders(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"providers":    s.oauth.PublicProviderStatus(),
		"wimotekOAuth": s.oauth.WimotekStatus(),
	})
}

func (s *Server) handleSecurityOAuthList(w http.ResponseWriter, r *http.Request) {
	providers := s.oauth.ListProviderConfigs(r)
	bindings := s.store.ListBoundOAuthAccounts()
	writeJSON(w, http.StatusOK, map[string]any{
		"providers":     providers,
		"bindings":      bindings,
		"boundAccounts": bindings,
		"users":         s.store.ListLocalUsers(),
	})
}

func (s *Server) handleSecurityOAuthUpdate(w http.ResponseWriter, r *http.Request) {
	provider := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "provider")))
	if !oauth.IsValidProvider(provider) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Unsupported OAuth provider"})
		return
	}
	var body struct {
		Enabled                  *bool   `json:"enabled"`
		ClientID                 *string `json:"clientId"`
		ClientSecret             *string `json:"clientSecret"`
		PrivateKey               *string `json:"privateKey"`
		IssuerURL                *string `json:"issuerUrl"`
		RedirectURI              *string `json:"redirectUri"`
		DirectLogin              *bool   `json:"directLogin"`
		AllowNewUserRegistration *bool   `json:"allowNewUserRegistration"`
		AdminEmail               *string `json:"adminEmail"`
		RestrictToBoundOnly      *bool   `json:"restrictToBoundOnly"`
		TenantID                 *string `json:"tenantId"`
		TeamID                   *string `json:"teamId"`
		KeyID                    *string `json:"keyId"`
	}
	if err := decodeJSON(w, r, &body, 128*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}

	cfg, exists := s.store.GetOAuthProvider(provider)
	if !exists {
		cfg = store.StoredOAuthProviderConfig{Provider: provider}
	}
	if body.Enabled != nil {
		cfg.Enabled = *body.Enabled
	}
	if body.ClientID != nil {
		cfg.ClientID = strings.TrimSpace(*body.ClientID)
	}
	if provider == "wimotek" {
		if body.IssuerURL != nil {
			raw := strings.TrimRight(strings.TrimSpace(*body.IssuerURL), "/")
			if raw != "" {
				if err := crypto.ValidateSafeExternalURL(raw); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Issuer URL 无效：" + err.Error()})
					return
				}
			}
			cfg.IssuerURL = raw
		}
		if body.RedirectURI != nil {
			raw := strings.TrimSpace(*body.RedirectURI)
			if raw != "" {
				if err := crypto.ValidateSafeExternalURL(raw); err != nil {
					writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Redirect URI 无效：" + err.Error()})
					return
				}
			}
			cfg.RedirectURI = raw
		}
		if body.DirectLogin != nil {
			cfg.DirectLogin = *body.DirectLogin
		}
		if body.AllowNewUserRegistration != nil {
			v := *body.AllowNewUserRegistration
			cfg.AllowNewUserRegistration = &v
		}
		if body.AdminEmail != nil {
			cfg.AdminEmail = strings.ToLower(strings.TrimSpace(*body.AdminEmail))
		}
		if body.RestrictToBoundOnly != nil {
			v := *body.RestrictToBoundOnly
			cfg.RestrictToBoundOnly = &v
		}
	}
	if body.TenantID != nil {
		t := strings.TrimSpace(*body.TenantID)
		if t == "" {
			t = "common"
		}
		cfg.TenantID = t
	}
	if body.TeamID != nil {
		cfg.TeamID = strings.TrimSpace(*body.TeamID)
	}
	if body.KeyID != nil {
		cfg.KeyID = strings.TrimSpace(*body.KeyID)
	}

	if err := s.store.SaveOAuthProvider(cfg, body.ClientSecret, body.PrivateKey); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	user, _ := r.Context().Value(ctxUserKey).(string)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "warning",
		Action:   "OAUTH_PROVIDER_UPDATED",
		Actor:    nonEmpty(user, "admin"),
		IP:       clientIP(r),
		Target:   strings.ToUpper(provider),
		Details:  fmt.Sprintf("Updated OAuth provider config (enabled=%v)", cfg.Enabled),
	})

	var updated *oauth.PublicProviderConfig
	for _, p := range s.oauth.ListProviderConfigs(r) {
		if p.Provider == provider {
			cp := p
			updated = &cp
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"provider":     updated,
		"wimotekOAuth": s.oauth.WimotekStatus(),
	})
}

func (s *Server) handleSecurityOAuthLink(w http.ResponseWriter, r *http.Request) {
	provider := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "provider")))
	if !oauth.IsValidProvider(provider) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Unsupported OAuth provider"})
		return
	}
	user, _ := r.Context().Value(ctxUserKey).(string)
	summary, err := s.oauth.VerifyProviderConfig(r.Context(), provider)
	if err != nil {
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "security",
			Severity: "warning",
			Action:   "OAUTH_PROVIDER_LINK_FAILED",
			Actor:    nonEmpty(user, "admin"),
			IP:       clientIP(r),
			Target:   strings.ToUpper(provider),
			Details:  err.Error(),
		})
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": err.Error()})
		return
	}

	cfg, exists := s.store.GetOAuthProvider(provider)
	if !exists {
		cfg = store.StoredOAuthProviderConfig{Provider: provider}
	}
	cfg.Enabled = true
	if provider == "wimotek" {
		cfg.DirectLogin = false
		t := true
		cfg.RestrictToBoundOnly = &t
	}
	_ = s.store.SaveOAuthProvider(cfg, nil, nil)

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "success",
		Action:   "OAUTH_PROVIDER_LINKED_AND_ENABLED",
		Actor:    nonEmpty(user, "admin"),
		IP:       clientIP(r),
		Target:   strings.ToUpper(provider),
		Details:  summary,
	})

	var updated *oauth.PublicProviderConfig
	for _, p := range s.oauth.ListProviderConfigs(r) {
		if p.Provider == provider {
			cp := p
			updated = &cp
			break
		}
	}
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"summary":      summary,
		"provider":     updated,
		"wimotekOAuth": s.oauth.WimotekStatus(),
	})
}

func (s *Server) handleSecurityOAuthBindManual(w http.ResponseWriter, r *http.Request) {
	if !isAdminCtx(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "仅管理员可手动绑定 OAuth 身份"})
		return
	}
	var body struct {
		UserID      string `json:"userId"`
		Provider    string `json:"provider"`
		Subject     string `json:"subject"`
		Email       string `json:"email"`
		DisplayName string `json:"displayName"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	provider := strings.ToLower(strings.TrimSpace(nonEmpty(body.Provider, "wimotek")))
	subject := strings.TrimSpace(nonEmpty(body.Subject, body.Email))
	if subject == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请填写邮箱或 OIDC Subject ID"})
		return
	}
	targetUserID := strings.TrimSpace(nonEmpty(body.UserID, "admin"))
	linkedUser := s.store.AdminUsername()
	role := "admin"
	if targetUserID != "admin" {
		if lu, ok := s.store.GetLocalUser(targetUserID); ok {
			linkedUser = lu.Username
			role = lu.Role
		} else {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "目标用户不存在"})
			return
		}
	}
	bound, err := s.store.UpsertBoundOAuthAccount(store.BoundOAuthAccount{
		UserID:         targetUserID,
		LinkedUsername: linkedUser,
		Role:           role,
		Provider:       provider,
		Subject:        subject,
		Email:          strings.ToLower(strings.TrimSpace(body.Email)),
		DisplayName:    strings.TrimSpace(nonEmpty(body.DisplayName, linkedUser)),
		BoundAt:        time.Now().UTC().Format(time.RFC3339),
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "info",
		Action:   "OAUTH_ACCOUNT_BOUND_MANUAL",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   provider + ":" + nonEmpty(bound.Email, bound.Subject),
		Details:  fmt.Sprintf("Manually bound %s OAuth identity to user %q", provider, linkedUser),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "binding": bound})
}

func (s *Server) handleSecurityOAuthUnbind(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	removed, err := s.store.DeleteBoundOAuthAccount(id)
	if err != nil {
		if err.Error() == "NOT_FOUND" {
			writeJSON(w, http.StatusNotFound, map[string]any{"error": "Bound OAuth account not found"})
			return
		}
		if strings.HasPrefix(err.Error(), "CANNOT_UNLINK_SOLE_LOGIN_METHOD:") {
			uname := strings.TrimPrefix(err.Error(), "CANNOT_UNLINK_SOLE_LOGIN_METHOD:")
			writeJSON(w, http.StatusBadRequest, map[string]any{
				"error":   "CANNOT_UNLINK_SOLE_LOGIN_METHOD",
				"message": fmt.Sprintf("无法解绑：账号 %q 未设置本地密码且仅剩此唯一第三方登录方式，解绑会导致账号锁死。", uname),
			})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	user, _ := r.Context().Value(ctxUserKey).(string)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "warning",
		Action:   "OAUTH_ACCOUNT_UNBOUND",
		Actor:    nonEmpty(user, "admin"),
		IP:       clientIP(r),
		Target:   removed.Provider + ":" + nonEmpty(removed.Email, removed.Subject),
		Details:  "Administrator unbound external OAuth identity",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleOAuthAuthorizeURL(w http.ResponseWriter, r *http.Request) {
	setAuthNoCache(w)
	provider := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "provider")))
	if !oauth.IsValidProvider(provider) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "Unsupported OAuth provider"})
		return
	}
	q := r.URL.Query()
	mode := "login"
	if q.Get("mode") == "bind" {
		mode = "bind"
	}
	flow := "popup"
	if q.Get("flow") == "redirect" {
		flow = "redirect"
	}
	returnTo := oauth.SanitizeReturnTo(q.Get("returnTo"))
	actor := ""
	if mode == "bind" {
		tok, _ := extractAuthToken(r)
		sess, valid := s.store.ValidateSession(tok)
		if !valid {
			writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "请先登录后再绑定第三方账号"})
			return
		}
		actor = sess.Username
	}

	authURL, cbURI, err := s.oauth.CreateAuthorizationURL(
		r.Context(), r, w, provider, mode, flow, returnTo, actor, q.Get("prompt"), q.Get("max_age"),
	)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"url": authURL, "callbackUri": cbURI})
}

// handleOAuthStart initiates a direct top-level HTTP 302 redirect to the OAuth provider.
// Using direct browser navigation (instead of async fetch + location.assign) ensures
// mobile browsers like Mobile Edge preserve user-gesture navigation and Set-Cookie headers.
func (s *Server) handleOAuthStart(w http.ResponseWriter, r *http.Request) {
	setAuthNoCache(w)
	provider := strings.ToLower(strings.TrimSpace(chi.URLParam(r, "provider")))
	q := r.URL.Query()
	flow := "redirect"
	if q.Get("flow") == "popup" {
		flow = "popup"
	}
	sendStartErr := func(msg string) {
		if flow == "popup" {
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(oauth.RenderPopupResultHTML(map[string]any{
				"ok":       false,
				"mode":     "login",
				"provider": provider,
				"error":    msg,
			})))
			return
		}
		http.Redirect(w, r, "/?local=1&oauth_error="+url.QueryEscape(msg), http.StatusFound)
	}

	if !oauth.IsValidProvider(provider) {
		sendStartErr("不支持的 OAuth 登录提供商")
		return
	}
	mode := "login"
	if q.Get("mode") == "bind" {
		mode = "bind"
	}
	returnTo := oauth.SanitizeReturnTo(q.Get("returnTo"))
	actor := ""
	if mode == "bind" {
		tok, _ := extractAuthToken(r)
		sess, valid := s.store.ValidateSession(tok)
		if !valid {
			sendStartErr("请先登录后再绑定第三方账号")
			return
		}
		actor = sess.Username
	}

	authURL, _, err := s.oauth.CreateAuthorizationURL(
		r.Context(), r, w, provider, mode, flow, returnTo, actor, q.Get("prompt"), q.Get("max_age"),
	)
	if err != nil {
		sendStartErr(err.Error())
		return
	}
	http.Redirect(w, r, authURL, http.StatusFound)
}

func (s *Server) handleOAuthCallback(w http.ResponseWriter, r *http.Request, forcedProvider string) {
	setAuthNoCache(w)
	provider := forcedProvider
	if provider == "" {
		provider = strings.ToLower(strings.TrimSpace(chi.URLParam(r, "provider")))
	}
	if !oauth.IsValidProvider(provider) {
		http.Error(w, "Unsupported OAuth provider", http.StatusBadRequest)
		return
	}

	var code, state, errMsg, appleUser string
	if r.Method == http.MethodPost {
		_ = r.ParseForm()
		code = strings.TrimSpace(r.FormValue("code"))
		state = strings.TrimSpace(r.FormValue("state"))
		errMsg = strings.TrimSpace(nonEmpty(r.FormValue("error_description"), r.FormValue("error")))
		appleUser = r.FormValue("user")
	} else {
		q := r.URL.Query()
		code = strings.TrimSpace(q.Get("code"))
		state = strings.TrimSpace(q.Get("state"))
		errMsg = strings.TrimSpace(nonEmpty(q.Get("error_description"), q.Get("error")))
	}

	sendErr := func(flow, msg string) {
		if flow == "redirect" {
			http.Redirect(w, r, "/?local=1&oauth_error="+url.QueryEscape(msg), http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(oauth.RenderPopupResultHTML(map[string]any{
			"ok":       false,
			"mode":     "login",
			"provider": provider,
			"error":    msg,
		})))
	}

	defaultFlow := "popup"
	if forcedProvider == "wimotek" {
		defaultFlow = "redirect"
	}
	if errMsg != "" {
		sendErr(defaultFlow, "授权被取消或拒绝："+errMsg)
		return
	}
	if code == "" || state == "" {
		sendErr(defaultFlow, "缺少授权码 (code) 或状态参数 (state)")
		return
	}

	res := s.oauth.CompleteCallback(r.Context(), r, w, provider, code, state, appleUser)
	if !res.OK {
		sendErr(res.Flow, res.Error)
		return
	}

	ip := clientIP(r)
	now := time.Now().UTC().Format(time.RFC3339)

	if res.Mode == "bind" {
		_, _ = s.store.UpsertBoundOAuthAccount(store.BoundOAuthAccount{
			Provider:       provider,
			Subject:        res.Identity.Subject,
			Email:          res.Identity.Email,
			DisplayName:    res.Identity.DisplayName,
			AvatarURL:      res.Identity.AvatarURL,
			LinkedUsername: nonEmpty(res.Actor, s.store.AdminUsername()),
			BoundAt:        now,
		})
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "security",
			Severity: "success",
			Action:   "OAUTH_ACCOUNT_BOUND",
			Actor:    nonEmpty(res.Actor, s.store.AdminUsername()),
			IP:       ip,
			Target:   provider + ":" + nonEmpty(res.Identity.Email, res.Identity.Subject),
			Details:  "Bound external OAuth account to console",
		})
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(oauth.RenderPopupResultHTML(map[string]any{
			"ok":       true,
			"mode":     "bind",
			"provider": provider,
			"boundAccount": map[string]any{
				"email":       res.Identity.Email,
				"displayName": res.Identity.DisplayName,
			},
		})))
		return
	}

	// Strict login mode: never auto-match by email; require explicit (provider, subject) binding
	matched, found := s.store.FindBoundOAuthAccount(provider, res.Identity.Subject)
	if !found {
		pb := s.oauth.CreatePendingBind(r, w, res.Identity, res.ReturnTo, res.Flow)
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "auth",
			Severity: "info",
			Action:   "OAUTH_LOGIN_BIND_REQUIRED",
			Actor:    nonEmpty(res.Identity.Email, res.Identity.Subject),
			IP:       ip,
			Target:   strings.ToUpper(provider) + ":" + res.Identity.Subject,
			Details:  "Unbound OAuth identity redirected to first-time local account binding verification",
		})
		if res.Flow == "redirect" {
			http.Redirect(w, r, "/?oauth_bind="+url.QueryEscape(pb.Token), http.StatusFound)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		_, _ = w.Write([]byte(oauth.RenderPopupResultHTML(map[string]any{
			"ok":           false,
			"needsBinding": true,
			"mode":         "login",
			"provider":     provider,
			"bindToken":    pb.Token,
			"pendingBind":  pb,
			"returnTo":     res.ReturnTo,
		})))
		return
	}

	matched.LastLoginAt = now
	if res.Identity.Email != "" {
		matched.Email = res.Identity.Email
	}
	if res.Identity.DisplayName != "" {
		matched.DisplayName = res.Identity.DisplayName
	}
	if res.Identity.AvatarURL != "" {
		matched.AvatarURL = res.Identity.AvatarURL
	}
	_, _ = s.store.UpsertBoundOAuthAccount(matched)

	resolvedUserID := ""
	resolvedUser := ""
	resolvedEmail := matched.Email
	resolvedRole := ""

	if matched.UserID != "" && matched.UserID != "admin" {
		lu, ok := s.store.GetLocalUser(matched.UserID)
		if !ok || !lu.IsEnabled() {
			errMsg := "该关联账号已被停用或不存在，请联系管理员"
			if res.Flow == "redirect" {
				http.Redirect(w, r, "/?oauth_error="+url.QueryEscape(errMsg), http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(oauth.RenderPopupResultHTML(map[string]any{
				"ok":       false,
				"mode":     "login",
				"provider": provider,
				"error":    errMsg,
			})))
			return
		}
		resolvedUserID = lu.ID
		resolvedUser = lu.Username
		resolvedEmail = nonEmpty(lu.Email, matched.Email)
		resolvedRole = nonEmpty(lu.Role, "viewer")
	} else if matched.UserID == "admin" || matched.Role == "admin" || (matched.LinkedUsername != "" && strings.EqualFold(matched.LinkedUsername, s.store.AdminUsername())) {
		resolvedUserID = "admin"
		resolvedUser = s.store.AdminUsername()
		resolvedRole = "admin"
	} else if matched.LinkedUsername != "" {
		lu, ok := s.store.FindLocalUserByIdentifier(matched.LinkedUsername)
		if !ok || !lu.IsEnabled() {
			errMsg := "该关联账号已被停用或不存在，请联系管理员"
			if res.Flow == "redirect" {
				http.Redirect(w, r, "/?oauth_error="+url.QueryEscape(errMsg), http.StatusFound)
				return
			}
			w.Header().Set("Content-Type", "text/html; charset=utf-8")
			_, _ = w.Write([]byte(oauth.RenderPopupResultHTML(map[string]any{
				"ok":       false,
				"mode":     "login",
				"provider": provider,
				"error":    errMsg,
			})))
			return
		}
		resolvedUserID = lu.ID
		resolvedUser = lu.Username
		resolvedEmail = nonEmpty(lu.Email, matched.Email)
		resolvedRole = nonEmpty(lu.Role, "viewer")
	} else {
		resolvedUserID = "admin"
		resolvedUser = s.store.AdminUsername()
		resolvedRole = "admin"
	}

	sess := s.store.CreateSessionForUser(resolvedUserID, resolvedUser, resolvedEmail, resolvedRole, ip, "oauth:"+provider)
	s.store.TouchLocalUserLogin(resolvedUserID)
	setSessionCookie(r, w, sess.Token, sess.ExpiresAt)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "auth",
		Severity: "success",
		Action:   "OAUTH_LOGIN_SUCCESS",
		Actor:    resolvedUser,
		IP:       ip,
		Target:   provider + ":" + nonEmpty(matched.Email, matched.Subject),
		Details:  fmt.Sprintf("Signed in via bound %s account (role=%s)", strings.ToUpper(provider), resolvedRole),
	})

	if res.Flow == "redirect" {
		http.Redirect(w, r, oauth.SanitizeReturnTo(res.ReturnTo), http.StatusFound)
		return
	}
	w.Header().Set("Content-Type", "text/html; charset=utf-8")
	_, _ = w.Write([]byte(oauth.RenderPopupResultHTML(map[string]any{
		"ok":        true,
		"mode":      "login",
		"provider":  provider,
		"token":     sess.Token,
		"username":  resolvedUser,
		"expiresAt": sess.ExpiresAt,
		"returnTo":  res.ReturnTo,
	})))
}

func (s *Server) handleOAuthGetPendingBind(w http.ResponseWriter, r *http.Request) {
	pb, ok := s.oauth.GetPendingBind(r, r.URL.Query().Get("token"))
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "BIND_TOKEN_EXPIRED"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "pendingBind": pb})
}

func (s *Server) handleOAuthCompleteBind(w http.ResponseWriter, r *http.Request) {
	if !passesCookieCSRFCheck(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "CSRF_CHECK_FAILED"})
		return
	}
	ip := clientIP(r)
	sec := s.store.Security()
	if locked, retry, _ := s.guard.CheckLockout(ip); locked {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "ACCOUNT_LOCKED", "retryAfterSec": retry})
		return
	}
	if allowed, retry := s.guard.CheckRateLimit("oauth-bind:"+ip, sec.RateLimitWindowSec, sec.RateLimitMaxRequests); !allowed {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "RATE_LIMITED", "retryAfterSec": retry})
		return
	}

	var body struct {
		BindToken string `json:"bindToken"`
		Username  string `json:"username"`
		Password  string `json:"password"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	pb, ok := s.oauth.GetPendingBind(r, body.BindToken)
	if !ok {
		s.oauth.ConsumePendingBind(r, w, body.BindToken)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "BIND_TOKEN_EXPIRED"})
		return
	}

	canonUser, userID, role, valid := s.store.VerifyUserOrAdmin(body.Username, body.Password)
	if !valid {
		locked, left, retry := s.guard.RecordLoginFailure(ip, sec.MaxLoginAttempts, sec.LockoutMinutes)
		if locked && s.notifier != nil {
			go s.notifier.EmitEvent(context.Background(), notifier.EmitInput{
				Event:    "security_lockout",
				Severity: "warning",
				Title:    "Security Lockout Triggered",
				Message:  fmt.Sprintf("Client IP %s locked for %ds after failed OAuth bind password attempts.", ip, retry),
				Source:   "auth",
				Actor:    "security",
				IP:       ip,
			})
		}
		status := http.StatusUnauthorized
		code := "INVALID_CREDENTIALS"
		if locked {
			status = http.StatusTooManyRequests
			code = "ACCOUNT_LOCKED"
		}
		writeJSON(w, status, map[string]any{"error": code, "attemptsLeft": left, "retryAfterSec": retry})
		return
	}

	s.oauth.ConsumePendingBind(r, w, pb.Token)
	s.guard.ClearLoginFailures(ip)

	now := time.Now().UTC().Format(time.RFC3339)
	bound, _ := s.store.UpsertBoundOAuthAccount(store.BoundOAuthAccount{
		UserID:         userID,
		LinkedUsername: canonUser,
		Role:           role,
		Provider:       pb.Provider,
		Subject:        pb.Subject,
		Email:          pb.Email,
		DisplayName:    pb.DisplayName,
		AvatarURL:      pb.AvatarURL,
		BoundAt:        now,
		LastLoginAt:    now,
	})

	sessEmail := pb.Email
	if userID != "admin" {
		if lu, ok := s.store.GetLocalUser(userID); ok && lu.Email != "" {
			sessEmail = lu.Email
		}
	}
	sess := s.store.CreateSessionForUser(userID, canonUser, sessEmail, role, ip, "oauth:"+pb.Provider)
	s.store.TouchLocalUserLogin(userID)
	setSessionCookie(r, w, sess.Token, sess.ExpiresAt)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "success",
		Action:   "OAUTH_ACCOUNT_BOUND",
		Actor:    canonUser,
		IP:       ip,
		Target:   pb.Provider + ":" + nonEmpty(pb.Email, pb.Subject),
		Details:  fmt.Sprintf("First-time OAuth login bound to local account %q", canonUser),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":           true,
		"token":        sess.Token,
		"username":     canonUser,
		"expiresAt":    time.UnixMilli(sess.ExpiresAt).UTC().Format(time.RFC3339),
		"boundAccount": bound,
	})
}

func (s *Server) handleOAuthRegisterNew(w http.ResponseWriter, r *http.Request) {
	setAuthNoCache(w)
	if !passesCookieCSRFCheck(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "CSRF_CHECK_FAILED"})
		return
	}
	ip := clientIP(r)
	sec := s.store.Security()
	if allowed, retry := s.guard.CheckRateLimit("oauth-reg:"+ip, sec.RateLimitWindowSec, sec.RateLimitMaxRequests); !allowed {
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "RATE_LIMITED", "retryAfterSec": retry})
		return
	}

	var body struct {
		BindToken string `json:"bindToken"`
		Username  string `json:"username"`
		Email     string `json:"email"`
		Password  string `json:"password"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	pb, ok := s.oauth.GetPendingBind(r, body.BindToken)
	if !ok {
		s.oauth.ConsumePendingBind(r, w, body.BindToken)
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "BIND_TOKEN_EXPIRED"})
		return
	}
	if !s.oauth.AllowNewUserRegistration(pb.Provider) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "registration_disabled", "message": "管理员已关闭新用户注册，请绑定已有本地账号。"})
		return
	}

	uname := strings.TrimSpace(body.Username)
	if uname == "" {
		uname = strings.TrimSpace(nonEmpty(pb.PreferredUsername, strings.Split(pb.Email, "@")[0]))
	}
	if len(uname) < 2 || len(uname) > 48 || !validUsernameRe.MatchString(uname) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_USERNAME", "message": "用户名需为 2-48 位字母、数字、点、下划线或连字符"})
		return
	}
	if body.Password != "" && len(body.Password) < 8 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "PASSWORD_TOO_SHORT", "message": "如设置本地备用密码，长度至少为 8 位"})
		return
	}
	email := strings.ToLower(strings.TrimSpace(nonEmpty(body.Email, pb.Email)))

	created, err := s.store.CreateLocalUser(uname, email, body.Password, "viewer")
	if err != nil {
		if err.Error() == "USERNAME_ALREADY_EXISTS" || err.Error() == "EMAIL_ALREADY_EXISTS" {
			writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	s.oauth.ConsumePendingBind(r, w, pb.Token)
	now := time.Now().UTC().Format(time.RFC3339)
	bound, _ := s.store.UpsertBoundOAuthAccount(store.BoundOAuthAccount{
		UserID:         created.ID,
		LinkedUsername: created.Username,
		Role:           created.Role,
		Provider:       pb.Provider,
		Subject:        pb.Subject,
		Email:          email,
		DisplayName:    nonEmpty(pb.DisplayName, created.Username),
		AvatarURL:      pb.AvatarURL,
		BoundAt:        now,
		LastLoginAt:    now,
	})

	sess := s.store.CreateSessionForUser(created.ID, created.Username, email, created.Role, ip, "oauth:"+pb.Provider)
	s.store.TouchLocalUserLogin(created.ID)
	setSessionCookie(r, w, sess.Token, sess.ExpiresAt)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "auth",
		Severity: "success",
		Action:   "OAUTH_USER_REGISTERED",
		Actor:    created.Username,
		IP:       ip,
		Target:   pb.Provider + ":" + pb.Subject,
		Details:  fmt.Sprintf("Registered new local user %q (role=%s) via %s SSO", created.Username, created.Role, strings.ToUpper(pb.Provider)),
	})

	writeJSON(w, http.StatusCreated, map[string]any{
		"ok":           true,
		"token":        sess.Token,
		"username":     created.Username,
		"role":         created.Role,
		"expiresAt":    time.UnixMilli(sess.ExpiresAt).UTC().Format(time.RFC3339),
		"boundAccount": bound,
	})
}

func (s *Server) handleOAuthCancelBind(w http.ResponseWriter, r *http.Request) {
	if !passesCookieCSRFCheck(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "CSRF_CHECK_FAILED"})
		return
	}
	var body struct {
		BindToken string `json:"bindToken"`
	}
	_ = decodeJSON(w, r, &body, 8*1024)
	s.oauth.ConsumePendingBind(r, w, body.BindToken)
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleUpdateCredentials(w http.ResponseWriter, r *http.Request) {
	if strings.TrimSpace(s.cfg.AdminPassword) != "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "ENV_MANAGED_ADMIN"})
		return
	}
	var body struct {
		CurrentPassword string `json:"currentPassword"`
		NewUsername     string `json:"newUsername"`
		NewPassword     string `json:"newPassword"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	currentAdmin := s.store.AdminUsername()
	if _, ok := s.store.VerifyAdmin(currentAdmin, body.CurrentPassword); !ok {
		writeJSON(w, http.StatusUnauthorized, map[string]any{"error": "INVALID_CURRENT_PASSWORD"})
		return
	}

	nextUser := strings.TrimSpace(body.NewUsername)
	wantsUser := nextUser != "" && nextUser != currentAdmin
	wantsPass := body.NewPassword != ""
	if !wantsUser && !wantsPass {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "NO_CHANGES_REQUESTED"})
		return
	}
	if wantsUser && (len(nextUser) < 3 || len(nextUser) > 32 || !validUsernameRe.MatchString(nextUser)) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_USERNAME"})
		return
	}
	if wantsPass && (len(body.NewPassword) < 8 || len(body.NewPassword) > 128) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "WEAK_PASSWORD"})
		return
	}

	if err := s.store.UpdateAdminPassword(nextUser, body.NewPassword); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "CREDENTIALS_UPDATE_FAILED"})
		return
	}
	finalUser := s.store.AdminUsername()
	tok, _ := r.Context().Value(ctxTokenKey).(string)
	s.store.RevokeOtherSessions(tok, finalUser)

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "warning",
		Action:   "PASSWORD_ROTATED",
		Actor:    finalUser,
		IP:       clientIP(r),
		Details:  fmt.Sprintf("Administrator credentials updated (usernameChanged=%v, passwordChanged=%v); other sessions revoked", wantsUser, wantsPass),
	})

	writeJSON(w, http.StatusOK, map[string]any{
		"ok":              true,
		"username":        finalUser,
		"usernameChanged": wantsUser,
		"passwordChanged": wantsPass,
	})
}
