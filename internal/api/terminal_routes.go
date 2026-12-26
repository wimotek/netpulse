package api

import (
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/websocket"
	"github.com/wimotek/netpulse/internal/store"
	"github.com/wimotek/netpulse/internal/terminal"
)

var terminalUpgrader = websocket.Upgrader{
	ReadBufferSize:  4096,
	WriteBufferSize: 8192,
	CheckOrigin:     isSameOriginWS,
}

func isSameOriginWS(r *http.Request) bool {
	origin := strings.TrimSpace(r.Header.Get("Origin"))
	if origin == "" {
		return true
	}
	u, err := url.Parse(origin)
	if err != nil || u.Host == "" {
		return false
	}
	expectedHost := strings.TrimSpace(strings.Split(nonEmpty(r.Header.Get("X-Forwarded-Host"), r.Host), ",")[0])
	if expectedHost == "" {
		return false
	}
	return strings.EqualFold(u.Host, expectedHost)
}

func (s *Server) registerTerminalRoutes(r chi.Router) {
	r.With(s.requirePerm("terminal", "read")).Get("/api/terminal/profiles", s.handleListSshProfiles)
	r.With(s.requirePerm("terminal", "write")).Post("/api/terminal/profiles", s.handleCreateSshProfile)
	r.With(s.requirePerm("terminal", "write")).Put("/api/terminal/profiles/{id}", s.handleUpdateSshProfile)
	r.With(s.requirePerm("terminal", "write")).Delete("/api/terminal/profiles/{id}", s.handleDeleteSshProfile)
	r.With(s.requirePerm("terminal", "write")).Post("/api/terminal/profiles/import-host/{hostId}", s.handleImportHostSshProfile)
	r.With(s.requirePerm("terminal", "write")).Post("/api/terminal/profiles/{id}/test", s.handleTestSavedSshProfile)
	r.With(s.requirePerm("terminal", "write")).Post("/api/terminal/test", s.handleTestAdhocSsh)

	r.With(s.requirePerm("terminal", "read")).Get("/api/terminal/sessions", s.handleListTerminalSessions)
	r.With(s.requirePerm("terminal", "write")).Post("/api/terminal/sessions", s.handleCreateTerminalSession)
	r.With(s.requirePerm("terminal", "write")).Post("/api/terminal/sessions/{id}/reconnect", s.handleReconnectTerminalSession)
	r.With(s.requirePerm("terminal", "write")).Delete("/api/terminal/sessions/{id}", s.handleDeleteTerminalSession)
	r.With(s.requirePerm("terminal", "write")).Post("/api/terminal/ws-ticket", s.handleCreateTerminalWsTicket)
}

// handleTerminalWS upgrades authenticated /ws/terminal connections over HTTP (ws://) or HTTPS (wss://).
func (s *Server) handleTerminalWS(w http.ResponseWriter, r *http.Request) {
	if !isSameOriginWS(r) {
		http.Error(w, "Forbidden origin", http.StatusForbidden)
		return
	}

	q := r.URL.Query()
	sessionID := strings.TrimSpace(q.Get("sessionId"))
	ticket := strings.TrimSpace(q.Get("ticket"))

	// Validate session cookie (with terminal write RBAC) and burn single-use ticket if supplied
	cookieAuthed := false
	cookieForbidden := false
	if c, err := r.Cookie(sessionCookieName); err == nil && strings.TrimSpace(c.Value) != "" {
		rawTok := strings.TrimSpace(c.Value)
		if unescaped, uErr := url.QueryUnescape(rawTok); uErr == nil && strings.TrimSpace(unescaped) != "" {
			rawTok = strings.TrimSpace(unescaped)
		}
		if sess, ok := s.store.ValidateSession(rawTok); ok {
			uid := sess.UserID
			role := sess.Role
			active := true
			if uid == "" && role == "" {
				uid = "admin"
				role = "admin"
			} else if uid != "admin" {
				lu, exists := s.store.GetLocalUser(uid)
				if !exists || !lu.IsEnabled() {
					active = false
				} else {
					role = nonEmpty(lu.Role, "viewer")
				}
			} else if role == "" {
				role = "admin"
			}
			if active {
				perms := s.store.GetUserPermissions(uid, role)
				if hasModulePerm(role, perms, "terminal", "write") {
					cookieAuthed = true
				} else {
					cookieForbidden = true
				}
			}
		}
	}
	ticketAuthed := false
	if ticket != "" {
		_, ticketAuthed = s.terminal.ConsumeWsTicket(ticket)
	}

	if !cookieAuthed && !ticketAuthed {
		if cookieForbidden {
			http.Error(w, "Forbidden", http.StatusForbidden)
			return
		}
		http.Error(w, "Unauthorized", http.StatusUnauthorized)
		return
	}

	if sessionID == "" {
		http.Error(w, "Session not found", http.StatusNotFound)
		return
	}
	if _, ok := s.terminal.GetSession(sessionID); !ok {
		http.Error(w, "Session not found", http.StatusNotFound)
		return
	}

	conn, err := terminalUpgrader.Upgrade(w, r, nil)
	if err != nil {
		return
	}
	s.terminal.AttachClient(sessionID, conn)
}

func (s *Server) handleListSshProfiles(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"profiles": s.store.ListSshProfiles(),
	})
}

func (s *Server) handleCreateSshProfile(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name                 string `json:"name"`
		GroupName            string `json:"groupName"`
		Host                 string `json:"host"`
		Port                 int    `json:"port"`
		Username             string `json:"username"`
		AuthType             string `json:"authType"`
		Password             string `json:"password"`
		PrivateKey           string `json:"privateKey"`
		Passphrase           string `json:"passphrase"`
		LinkedHostID         string `json:"linkedHostId"`
		KeepaliveIntervalSec int    `json:"keepaliveIntervalSec"`
		Notes                string `json:"notes"`
	}
	if err := decodeJSON(w, r, &body, 256*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}

	name := strings.TrimSpace(body.Name)
	host := strings.TrimSpace(body.Host)
	username := nonEmpty(body.Username, "root")
	if name == "" || host == "" || username == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请填写连接名称、主机地址和用户名"})
		return
	}
	if strings.ContainsAny(host, " \t\r\n") || strings.ContainsAny(username, " \t\r\n") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "主机地址或用户名包含非法空白字符"})
		return
	}

	port := body.Port
	if port < 1 || port > 65535 {
		port = 22
	}
	authType := "password"
	if body.AuthType == "privateKey" {
		authType = "privateKey"
	}
	keepalive := body.KeepaliveIntervalSec
	if keepalive <= 0 {
		keepalive = 15
	} else if keepalive < 5 {
		keepalive = 5
	} else if keepalive > 120 {
		keepalive = 120
	}

	created, err := s.store.CreateSshProfile(store.StoredSshProfile{
		Name:                 name,
		GroupName:            strings.TrimSpace(body.GroupName),
		Host:                 host,
		Port:                 port,
		Username:             username,
		AuthType:             authType,
		LinkedHostID:         strings.TrimSpace(body.LinkedHostID),
		KeepaliveIntervalSec: keepalive,
		Notes:                strings.TrimSpace(body.Notes),
	}, store.SshProfileSecrets{
		Password:   body.Password,
		PrivateKey: body.PrivateKey,
		Passphrase: body.Passphrase,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "terminal",
		Severity: "info",
		Action:   "SSH_PROFILE_CREATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s@%s:%d", username, host, port),
		Details:  fmt.Sprintf("Created SSH profile %q (%s)", name, authType),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"profile": created.ToPublic()})
}

func (s *Server) handleUpdateSshProfile(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if _, ok := s.store.GetSshProfile(id); !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "SSH profile not found"})
		return
	}

	var body struct {
		Name                 *string `json:"name"`
		GroupName            *string `json:"groupName"`
		Host                 *string `json:"host"`
		Port                 *int    `json:"port"`
		Username             *string `json:"username"`
		AuthType             *string `json:"authType"`
		Password             *string `json:"password"`
		PrivateKey           *string `json:"privateKey"`
		Passphrase           *string `json:"passphrase"`
		ClearPassphrase      bool    `json:"clearPassphrase"`
		KeepaliveIntervalSec *int    `json:"keepaliveIntervalSec"`
		Notes                *string `json:"notes"`
	}
	if err := decodeJSON(w, r, &body, 256*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}

	if body.Host != nil && strings.ContainsAny(strings.TrimSpace(*body.Host), " \t\r\n") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "主机地址包含非法空白字符"})
		return
	}
	if body.Username != nil && strings.ContainsAny(strings.TrimSpace(*body.Username), " \t\r\n") {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "用户名包含非法空白字符"})
		return
	}

	sec := store.SshProfileSecrets{
		ClearPassphrase: body.ClearPassphrase,
	}
	if body.Password != nil && *body.Password != "" {
		sec.Password = *body.Password
	}
	if body.PrivateKey != nil && strings.TrimSpace(*body.PrivateKey) != "" {
		sec.PrivateKey = *body.PrivateKey
	}
	if body.Passphrase != nil && *body.Passphrase != "" {
		sec.Passphrase = *body.Passphrase
	}

	updated, err := s.store.UpdateSshProfile(id, func(p *store.StoredSshProfile) {
		if body.Name != nil && strings.TrimSpace(*body.Name) != "" {
			p.Name = strings.TrimSpace(*body.Name)
		}
		if body.GroupName != nil {
			p.GroupName = strings.TrimSpace(*body.GroupName)
		}
		if body.Host != nil && strings.TrimSpace(*body.Host) != "" {
			p.Host = strings.TrimSpace(*body.Host)
		}
		if body.Port != nil {
			p.Port = *body.Port
		}
		if body.Username != nil && strings.TrimSpace(*body.Username) != "" {
			p.Username = strings.TrimSpace(*body.Username)
		}
		if body.AuthType != nil {
			if *body.AuthType == "privateKey" {
				p.AuthType = "privateKey"
			} else {
				p.AuthType = "password"
			}
		}
		if body.KeepaliveIntervalSec != nil {
			p.KeepaliveIntervalSec = *body.KeepaliveIntervalSec
		}
		if body.Notes != nil {
			p.Notes = strings.TrimSpace(*body.Notes)
		}
	}, sec)
	if err != nil {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": err.Error()})
		return
	}
	s.panel.InvalidateSshProfile(id)

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "terminal",
		Severity: "info",
		Action:   "SSH_PROFILE_UPDATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s@%s:%d", updated.Username, updated.Host, updated.Port),
		Details:  fmt.Sprintf("Updated SSH profile %q", updated.Name),
	})
	writeJSON(w, http.StatusOK, map[string]any{"profile": updated.ToPublic()})
}

func (s *Server) handleDeleteSshProfile(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	removed, ok, err := s.store.DeleteSshProfile(id)
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "SSH profile not found"})
		return
	}
	s.panel.InvalidateSshProfile(id)
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "terminal",
		Severity: "warning",
		Action:   "SSH_PROFILE_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s@%s:%d", removed.Username, removed.Host, removed.Port),
		Details:  fmt.Sprintf("Deleted SSH profile %q", removed.Name),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleImportHostSshProfile(w http.ResponseWriter, r *http.Request) {
	hostID := chi.URLParam(r, "hostId")
	host, ok := s.store.GetCloudHost(hostID)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Cloud host not found"})
		return
	}
	if existing, found := s.store.FindSshProfileByLinkedHost(host.ID); found {
		writeJSON(w, http.StatusOK, map[string]any{
			"profile": existing.ToPublic(),
			"existed": true,
		})
		return
	}

	targetAddr := strings.TrimSpace(host.IPv4)
	if targetAddr == "" && len(host.IPv6List) > 0 {
		targetAddr = strings.TrimSpace(host.IPv6List[0])
	}
	if targetAddr == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "该云主机尚无可用公网 IP 地址"})
		return
	}

	port := host.SSHPort
	if port < 1 || port > 65535 {
		port = 22
	}
	user := nonEmpty(host.SSHUser, "root")
	notes := strings.ToUpper(host.Provider)
	if host.Region != "" {
		notes += " · " + host.Region
	}

	created, err := s.store.CreateSshProfile(store.StoredSshProfile{
		Name:                 host.Name,
		GroupName:            host.GroupName,
		Host:                 targetAddr,
		Port:                 port,
		Username:             user,
		AuthType:             "password",
		LinkedHostID:         host.ID,
		KeepaliveIntervalSec: 15,
		Notes:                notes,
	}, store.SshProfileSecrets{})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "terminal",
		Severity: "info",
		Action:   "SSH_PROFILE_IMPORTED_FROM_HOST",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   fmt.Sprintf("%s@%s:%d", user, targetAddr, port),
		Details:  fmt.Sprintf("Imported SSH profile from cloud host %q", host.Name),
	})
	writeJSON(w, http.StatusCreated, map[string]any{
		"profile": created.ToPublic(),
		"existed": false,
	})
}

func (s *Server) handleTestSavedSshProfile(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	profile, ok := s.store.GetSshProfile(id)
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "SSH profile not found"})
		return
	}
	secrets := s.store.GetSshProfileSecrets(profile.ID)
	res := s.terminal.TestSshConnection(r.Context(), terminal.TestSshConfig{
		Host:       profile.Host,
		Port:       profile.Port,
		Username:   profile.Username,
		AuthType:   profile.AuthType,
		Password:   secrets.Password,
		PrivateKey: secrets.PrivateKey,
		Passphrase: secrets.Passphrase,
	})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleTestAdhocSsh(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Host       string `json:"host"`
		Port       int    `json:"port"`
		Username   string `json:"username"`
		AuthType   string `json:"authType"`
		Password   string `json:"password"`
		PrivateKey string `json:"privateKey"`
		Passphrase string `json:"passphrase"`
	}
	if err := decodeJSON(w, r, &body, 256*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "INVALID_JSON"})
		return
	}
	host := strings.TrimSpace(body.Host)
	username := nonEmpty(body.Username, "root")
	if host == "" || username == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "请填写主机地址与用户名"})
		return
	}
	port := body.Port
	if port < 1 || port > 65535 {
		port = 22
	}
	authType := "password"
	if body.AuthType == "privateKey" {
		authType = "privateKey"
	}
	res := s.terminal.TestSshConnection(r.Context(), terminal.TestSshConfig{
		Host:       host,
		Port:       port,
		Username:   username,
		AuthType:   authType,
		Password:   body.Password,
		PrivateKey: body.PrivateKey,
		Passphrase: body.Passphrase,
	})
	writeJSON(w, http.StatusOK, res)
}

func (s *Server) handleListTerminalSessions(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"sessions": s.terminal.ListSessions(),
	})
}

func (s *Server) handleCreateTerminalSession(w http.ResponseWriter, r *http.Request) {
	var body terminal.CreateSessionInput
	if err := decodeJSON(w, r, &body, 256*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	if body.Mode != "local" && body.Mode != "docker_exec" {
		body.Mode = "ssh"
	}
	if body.AuthType != "privateKey" {
		body.AuthType = "password"
	}

	session, err := s.terminal.CreateSession(body)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}

	s.store.AppendAudit(store.AuditLogEntry{
		Category: "terminal",
		Severity: "info",
		Action:   "TERMINAL_SESSION_OPENED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   session.Title,
		Details:  fmt.Sprintf("Opened persistent %s terminal session (%s)", body.Mode, session.ID),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"session": session})
}

func (s *Server) handleReconnectTerminalSession(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	session, err := s.terminal.ReconnectSession(id)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	writeJSON(w, http.StatusOK, map[string]any{"session": session})
}

func (s *Server) handleDeleteTerminalSession(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	if !s.terminal.TerminateSession(id) {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "Terminal session not found"})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "terminal",
		Severity: "info",
		Action:   "TERMINAL_SESSION_CLOSED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   id,
		Details:  "Terminated persistent terminal session",
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
}

func (s *Server) handleCreateTerminalWsTicket(w http.ResponseWriter, r *http.Request) {
	ticket := s.terminal.CreateWsTicket(actorFromRequest(r))
	writeJSON(w, http.StatusOK, map[string]any{"ticket": ticket})
}
