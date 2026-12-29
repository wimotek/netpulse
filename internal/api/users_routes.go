package api

import (
	"crypto/sha256"
	"encoding/hex"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/go-chi/chi/v5"
	"github.com/wimotek/netpulse/internal/auth"
	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/store"
)

var usernamePattern = regexp.MustCompile(`^[a-zA-Z0-9._-]{3,32}$`)
var emailFormatPattern = regexp.MustCompile(`^[^\s@]+@[^\s@]+\.[^\s@]{2,}$`)

func hashResetToken(raw string) string {
	sum := sha256.Sum256([]byte(strings.TrimSpace(raw)))
	return hex.EncodeToString(sum[:])
}

func (s *Server) registerUserRoutes(r chi.Router) {
	r.Get("/api/users", s.handleListUsers)
	r.Post("/api/users", s.handleCreateUser)
	r.Put("/api/users/{id}", s.handleUpdateUser)
	r.Delete("/api/users/{id}", s.handleDeleteUser)
	r.Post("/api/users/{id}/reset-token", s.handleAdminIssueResetToken)
}

func (s *Server) handleListUsers(w http.ResponseWriter, r *http.Request) {
	userID, _, _, _, _ := sessionFromCtx(r)
	if isAdminCtx(r) {
		writeJSON(w, http.StatusOK, map[string]any{"users": s.store.ListLocalUsers()})
		return
	}
	if u, ok := s.store.GetLocalUser(userID); ok {
		writeJSON(w, http.StatusOK, map[string]any{"users": []store.LocalUserPublic{u.ToPublic()}})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"users": []store.LocalUserPublic{}})
}

func (s *Server) handleCreateUser(w http.ResponseWriter, r *http.Request) {
	if !isAdminCtx(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "仅管理员可创建用户"})
		return
	}
	var body struct {
		Username             string            `json:"username"`
		Email                string            `json:"email"`
		DisplayName          string            `json:"displayName"`
		Password             string            `json:"password"`
		Role                 string            `json:"role"`
		Enabled              *bool             `json:"enabled"`
		Permissions          map[string]string `json:"permissions"`
		AllowedWebsiteGroups []string          `json:"allowedWebsiteGroups"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	username := strings.TrimSpace(body.Username)
	if !usernamePattern.MatchString(username) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "用户名需为 3-32 位字母、数字、点、下划线或短横线"})
		return
	}
	email := strings.ToLower(strings.TrimSpace(body.Email))
	if email != "" && !emailFormatPattern.MatchString(email) {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "邮箱格式不正确"})
		return
	}
	if len(body.Password) < 8 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "密码长度至少 8 位"})
		return
	}
	role := strings.TrimSpace(body.Role)
	switch role {
	case "admin", "operator", "viewer", "custom":
	default:
		role = "operator"
	}
	enabled := true
	if body.Enabled != nil {
		enabled = *body.Enabled
	}
	u, err := s.store.CreateLocalUserWithPerms(username, email, body.DisplayName, body.Password, role, enabled, body.Permissions)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	cleanGroups := normalizeGroupIDs(body.AllowedWebsiteGroups)
	if role != "admin" && len(cleanGroups) > 0 {
		if updatedUser, upErr := s.store.UpdateLocalUser(u.ID, func(usr *store.StoredLocalUser) {
			usr.AllowedWebsiteGroups = cleanGroups
		}, nil); upErr == nil {
			u = updatedUser
		}
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "users",
		Severity: "info",
		Action:   "USER_CREATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   u.Username,
		Details:  "Created user with role=" + u.Role + formatGroupAuditSuffix(u.AllowedWebsiteGroups),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"user": u.ToPublic()})
}

func normalizeGroupIDs(raw []string) []string {
	seen := map[string]bool{}
	out := make([]string, 0, len(raw))
	for _, g := range raw {
		g = strings.TrimSpace(g)
		if g == "" || seen[g] {
			continue
		}
		seen[g] = true
		out = append(out, g)
	}
	return out
}

func formatGroupAuditSuffix(groups []string) string {
	if len(groups) == 0 {
		return " siteGroups=all"
	}
	return " siteGroups=" + strings.Join(groups, ",")
}

func (s *Server) handleUpdateUser(w http.ResponseWriter, r *http.Request) {
	if !isAdminCtx(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "仅管理员可修改用户"})
		return
	}
	id := chi.URLParam(r, "id")
	var body struct {
		Username             *string           `json:"username"`
		Email                *string           `json:"email"`
		DisplayName          *string           `json:"displayName"`
		Role                 *string           `json:"role"`
		Enabled              *bool             `json:"enabled"`
		Password             *string           `json:"password"`
		Permissions          map[string]string `json:"permissions"`
		AllowedWebsiteGroups *[]string         `json:"allowedWebsiteGroups"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if body.Password != nil && *body.Password != "" && len(*body.Password) < 8 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "密码长度至少 8 位"})
		return
	}
	if body.Email != nil {
		trimmedEmail := strings.ToLower(strings.TrimSpace(*body.Email))
		if trimmedEmail != "" && !emailFormatPattern.MatchString(trimmedEmail) {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "邮箱格式不正确"})
			return
		}
		body.Email = &trimmedEmail
	}
	if id == "admin" {
		if body.Enabled != nil && !*body.Enabled {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": "主管理员账号不能停用"})
			return
		}
		if body.Username != nil {
			trimmedUser := strings.TrimSpace(*body.Username)
			if trimmedUser != "" && !usernamePattern.MatchString(trimmedUser) {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "用户名需为 3-32 位字母、数字、点、下划线或短横线"})
				return
			}
			body.Username = &trimmedUser
		}
		updatedAdmin, err := s.store.UpdatePrimaryAdmin(body.Username, body.Email, body.DisplayName, nil, body.Password)
		if err != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
			return
		}
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "users",
			Severity: "warning",
			Action:   "ADMIN_PROFILE_UPDATED",
			Actor:    actorFromRequest(r),
			IP:       clientIP(r),
			Target:   updatedAdmin.Username,
			Details:  "Updated primary administrator profile",
		})
		writeJSON(w, http.StatusOK, map[string]any{"user": updatedAdmin})
		return
	}
	revokeSessions := false
	updated, err := s.store.UpdateLocalUser(id, func(u *store.StoredLocalUser) {
		if body.Email != nil {
			u.Email = strings.ToLower(strings.TrimSpace(*body.Email))
		}
		if body.DisplayName != nil {
			u.DisplayName = strings.TrimSpace(*body.DisplayName)
		}
		if body.Role != nil {
			switch strings.TrimSpace(*body.Role) {
			case "admin", "operator", "viewer", "custom":
				u.Role = strings.TrimSpace(*body.Role)
				if u.Role != "custom" && body.Permissions == nil {
					u.Permissions = store.DefaultPermissionsForRole(u.Role)
				}
			}
		}
		if body.Enabled != nil {
			en := *body.Enabled
			u.Enabled = &en
			if !en {
				revokeSessions = true
			}
		}
		if body.Permissions != nil && u.Role != "admin" {
			u.Permissions = body.Permissions
		}
		if body.AllowedWebsiteGroups != nil {
			if u.Role == "admin" {
				u.AllowedWebsiteGroups = nil
			} else {
				u.AllowedWebsiteGroups = normalizeGroupIDs(*body.AllowedWebsiteGroups)
			}
		}
	}, body.Password)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	if revokeSessions || (body.Password != nil && *body.Password != "") {
		s.store.DeleteSessionsForUser(id)
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "users",
		Severity: "warning",
		Action:   "USER_UPDATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   updated.Username,
		Details:  "Updated user account (role=" + updated.Role + formatGroupAuditSuffix(updated.AllowedWebsiteGroups) + ")",
	})
	writeJSON(w, http.StatusOK, map[string]any{"user": updated.ToPublic()})
}

func (s *Server) handleDeleteUser(w http.ResponseWriter, r *http.Request) {
	if !isAdminCtx(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "仅管理员可删除用户"})
		return
	}
	id := chi.URLParam(r, "id")
	if id == "admin" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "主管理员账号禁止删除"})
		return
	}
	curUserID, _, _, _, _ := sessionFromCtx(r)
	if id == curUserID {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "不能删除当前登录账号"})
		return
	}
	target, ok := s.store.GetLocalUser(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "用户不存在"})
		return
	}
	s.store.DeleteLocalUser(id)
	s.store.DeleteSessionsForUser(id)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "warning",
		Action:   "USER_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   target.Username,
		Details:  "Deleted local user and revoked active sessions",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleAdminIssueResetToken(w http.ResponseWriter, r *http.Request) {
	if !isAdminCtx(r) {
		writeJSON(w, http.StatusForbidden, map[string]any{"error": "仅管理员可签发重置口令"})
		return
	}
	id := chi.URLParam(r, "id")
	if id == "admin" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "主管理员请点击「编辑」直接修改密码"})
		return
	}
	target, ok := s.store.GetLocalUser(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "用户不存在"})
		return
	}
	rawToken := "nprst_" + crypto.GenerateToken(18)
	expMs, err := s.store.CreatePasswordResetToken(target.ID, target.Username, hashResetToken(rawToken), 30*time.Minute)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "security",
		Severity: "warning",
		Action:   "USER_RESET_TOKEN_ISSUED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   target.Username,
		Details:  "Administrator generated one-time password reset token (30m TTL)",
	})
	writeJSON(w, http.StatusOK, map[string]any{
		"token":      rawToken,
		"resetToken": rawToken,
		"username":   target.Username,
		"expiresAt":  time.UnixMilli(expMs).UTC().Format(time.RFC3339),
	})
}

func (s *Server) handleForgotPassword(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	sec := s.store.Security()
	if allowed, retry := s.guard.CheckRateLimit("forgot:"+ip, sec.RateLimitWindowSec, max(5, sec.RateLimitMaxRequests/2)); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "RATE_LIMITED", "retryAfterSec": retry})
		return
	}
	var body struct {
		Identifier     string `json:"identifier"`
		TurnstileToken string `json:"turnstileToken"`
	}
	if err := decodeJSON(w, r, &body, 16*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	ident := strings.TrimSpace(body.Identifier)
	if ident == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请输入用户名或邮箱"})
		return
	}
	effectiveMode := sec.EffectiveHumanVerifyMode()
	if effectiveMode == "turnstile" || effectiveMode == "both" {
		if secret := s.store.DecryptTurnstileSecret(); secret != "" {
			if err := auth.VerifyTurnstile(r.Context(), secret, body.TurnstileToken, ip); err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "TURNSTILE_FAILED", "message": err.Error()})
				return
			}
		}
	}
	if target, found := s.store.FindLocalUserByIdentifier(ident); found && target.IsEnabled() {
		rawToken := "nprst_" + crypto.GenerateToken(18)
		_, _ = s.store.CreatePasswordResetToken(target.ID, target.Username, hashResetToken(rawToken), 30*time.Minute)
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "auth",
			Severity: "info",
			Action:   "PASSWORD_RESET_REQUESTED",
			Actor:    target.Username,
			IP:       ip,
			Details:  "Password reset requested via login page (30m TTL token generated)",
		})
	}
	// Do not leak account existence or plaintext reset token in production response
	writeJSON(w, http.StatusOK, map[string]any{
		"ok":      true,
		"message": "如果账号存在，已提交重置申请。请联系管理员在「用户管理」中生成一次性重置口令后完成密码重置。",
	})
}

func (s *Server) handleResetPassword(w http.ResponseWriter, r *http.Request) {
	ip := clientIP(r)
	sec := s.store.Security()
	if allowed, retry := s.guard.CheckRateLimit("reset:"+ip, sec.RateLimitWindowSec, max(5, sec.RateLimitMaxRequests/2)); !allowed {
		w.Header().Set("Retry-After", strconv.Itoa(retry))
		writeJSON(w, http.StatusTooManyRequests, map[string]any{"error": "RATE_LIMITED", "retryAfterSec": retry})
		return
	}
	var body struct {
		Identifier  string `json:"identifier"`
		Token       string `json:"token"`
		NewPassword string `json:"newPassword"`
	}
	if err := decodeJSON(w, r, &body, 16*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	ident := strings.TrimSpace(body.Identifier)
	rawTok := strings.TrimSpace(body.Token)
	if ident == "" || rawTok == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请填写账号与重置口令"})
		return
	}
	if len(body.NewPassword) < 8 {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "新密码长度至少 8 位"})
		return
	}
	target, found := s.store.FindLocalUserByIdentifier(ident)
	if !found || !target.IsEnabled() {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "重置口令无效或已过期"})
		return
	}
	if !s.store.ConsumePasswordResetToken(target.ID, hashResetToken(rawTok)) {
		s.store.AppendAudit(store.AuditLogEntry{
			Category: "auth",
			Severity: "warning",
			Action:   "PASSWORD_RESET_FAILED",
			Actor:    target.Username,
			IP:       ip,
			Details:  "Invalid or expired password reset token",
		})
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "重置口令无效或已过期"})
		return
	}
	np := body.NewPassword
	if _, err := s.store.UpdateLocalUser(target.ID, nil, &np); err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.store.DeleteSessionsForUser(target.ID)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "auth",
		Severity: "success",
		Action:   "PASSWORD_RESET_SUCCESS",
		Actor:    target.Username,
		IP:       ip,
		Details:  "Password reset completed and previous sessions revoked",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true, "message": "密码已重置，请使用新密码登录"})
}
