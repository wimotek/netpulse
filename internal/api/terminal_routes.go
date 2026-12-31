package api

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"net/http"
	"net/url"
	"strings"

	"github.com/go-chi/chi/v5"
	"github.com/gorilla/websocket"
	"github.com/wimotek/netpulse/internal/store"
	"github.com/wimotek/netpulse/internal/terminal"
	"golang.org/x/crypto/ssh"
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

	r.With(s.requirePerm("terminal", "read")).Get("/api/terminal/keys", s.handleListSshKeys)
	r.With(s.requirePerm("terminal", "write")).Post("/api/terminal/keys", s.handleCreateSshKey)
	r.With(s.requirePerm("terminal", "write")).Post("/api/terminal/keys/generate", s.handleGenerateSshKey)
	r.With(s.requirePerm("terminal", "write")).Delete("/api/terminal/keys/{id}", s.handleDeleteSshKey)

	r.With(s.requirePerm("terminal", "read")).Get("/api/terminal/sessions", s.handleListTerminalSessions)
	r.With(s.requirePerm("terminal", "write")).Post("/api/terminal/sessions", s.handleCreateTerminalSession)
	r.With(s.requirePerm("terminal", "write")).Post("/api/terminal/sessions/{id}/reconnect", s.handleReconnectTerminalSession)
	r.With(s.requirePerm("terminal", "write")).Delete("/api/terminal/sessions/{id}", s.handleDeleteTerminalSession)
	r.With(s.requirePerm("terminal", "write")).Post("/api/terminal/ws-ticket", s.handleCreateTerminalWsTicket)
}

const maxSshKeyBytes = 64 * 1024

func inspectSshPrivateKey(rawKey, passphrase string) (keyType, fingerprint, publicKey string, err error) {
	trimmed := strings.TrimSpace(rawKey)
	if trimmed == "" {
		return "", "", "", fmt.Errorf("SSH 私钥内容不能为空")
	}
	if len(trimmed) > maxSshKeyBytes {
		return "", "", "", fmt.Errorf("SSH 密钥文件过大（上限 64 KB）")
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", "", "", fmt.Errorf("无效的私钥文件格式（检测到二进制空字节）")
	}
	if !strings.Contains(trimmed, "-----BEGIN ") || !strings.Contains(trimmed, "PRIVATE KEY-----") {
		return "", "", "", fmt.Errorf("私钥格式无效，请上传或粘贴 PEM / OpenSSH 格式私钥文件（-----BEGIN ... PRIVATE KEY-----）")
	}

	var signer ssh.Signer
	if passphrase != "" {
		signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(trimmed), []byte(passphrase))
	} else {
		signer, err = ssh.ParsePrivateKey([]byte(trimmed))
	}
	if err != nil {
		if _, missing := err.(*ssh.PassphraseMissingError); missing {
			return "", "", "", fmt.Errorf("该私钥受口令保护，请同时填写私钥口令 (Passphrase)")
		}
		return "", "", "", fmt.Errorf("私钥解析失败，请检查文件完整性或口令是否正确: %v", err)
	}

	pub := signer.PublicKey()
	fingerprint = ssh.FingerprintSHA256(pub)
	publicKey = strings.TrimSpace(string(ssh.MarshalAuthorizedKey(pub)))
	switch {
	case strings.Contains(pub.Type(), "ed25519"):
		keyType = "ED25519"
	case strings.Contains(pub.Type(), "rsa"):
		keyType = "RSA"
	case strings.Contains(pub.Type(), "ecdsa"):
		keyType = "ECDSA"
	default:
		keyType = strings.ToUpper(pub.Type())
	}
	return keyType, fingerprint, publicKey, nil
}

func (s *Server) handleListSshKeys(w http.ResponseWriter, _ *http.Request) {
	writeJSON(w, http.StatusOK, map[string]any{
		"keys": s.store.ListSshKeys(),
	})
}

func (s *Server) handleCreateSshKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name       string `json:"name"`
		PrivateKey string `json:"privateKey"`
		Passphrase string `json:"passphrase"`
		Remark     string `json:"remark"`
	}
	if err := decodeJSON(w, r, &body, 128*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请填写密钥/证书名称"})
		return
	}
	keyType, fp, pubKey, err := inspectSshPrivateKey(body.PrivateKey, body.Passphrase)
	if err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
		return
	}
	created, err := s.store.CreateSshKey(store.StoredSshKey{
		Name:        name,
		KeyType:     keyType,
		Fingerprint: fp,
		PublicKey:   pubKey,
		Remark:      strings.TrimSpace(body.Remark),
	}, store.SshKeySecrets{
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
		Action:   "SSH_KEY_CREATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   name,
		Details:  fmt.Sprintf("Imported %s SSH key %q (%s)", keyType, name, fp),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"key": created.ToPublic(0)})
}

func (s *Server) handleGenerateSshKey(w http.ResponseWriter, r *http.Request) {
	var body struct {
		Name    string `json:"name"`
		KeyType string `json:"keyType"` // "ed25519" | "rsa"
		Remark  string `json:"remark"`
	}
	if err := decodeJSON(w, r, &body, 32*1024); err != nil {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "INVALID_JSON"})
		return
	}
	name := strings.TrimSpace(body.Name)
	if name == "" {
		writeJSON(w, http.StatusBadRequest, map[string]any{"error": "请填写新密钥名称"})
		return
	}
	algo := strings.ToLower(strings.TrimSpace(body.KeyType))
	var (
		privDER  []byte
		sshPub   ssh.PublicKey
		keyLabel string
		err      error
	)
	if algo == "rsa" {
		keyLabel = "RSA"
		privKey, gErr := rsa.GenerateKey(rand.Reader, 4096)
		if gErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "生成 RSA 密钥对失败"})
			return
		}
		privDER, err = x509.MarshalPKCS8PrivateKey(privKey)
		if err == nil {
			sshPub, err = ssh.NewPublicKey(&privKey.PublicKey)
		}
	} else {
		keyLabel = "ED25519"
		pub, priv, gErr := ed25519.GenerateKey(rand.Reader)
		if gErr != nil {
			writeJSON(w, http.StatusInternalServerError, map[string]any{"error": "生成 ED25519 密钥对失败"})
			return
		}
		privDER, err = x509.MarshalPKCS8PrivateKey(priv)
		if err == nil {
			sshPub, err = ssh.NewPublicKey(pub)
		}
	}
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": fmt.Sprintf("序列化密钥失败: %v", err)})
		return
	}

	privPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privDER}))
	fp := ssh.FingerprintSHA256(sshPub)
	pubLine := strings.TrimSpace(string(ssh.MarshalAuthorizedKey(sshPub)))

	created, err := s.store.CreateSshKey(store.StoredSshKey{
		Name:        name,
		KeyType:     keyLabel,
		Fingerprint: fp,
		PublicKey:   pubLine,
		Remark:      strings.TrimSpace(body.Remark),
	}, store.SshKeySecrets{
		PrivateKey: privPEM,
	})
	if err != nil {
		writeJSON(w, http.StatusInternalServerError, map[string]any{"error": err.Error()})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "terminal",
		Severity: "info",
		Action:   "SSH_KEY_GENERATED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   name,
		Details:  fmt.Sprintf("Generated %s SSH key pair %q (%s)", keyLabel, name, fp),
	})
	writeJSON(w, http.StatusCreated, map[string]any{"key": created.ToPublic(0)})
}

func (s *Server) handleDeleteSshKey(w http.ResponseWriter, r *http.Request) {
	id := chi.URLParam(r, "id")
	force := strings.EqualFold(strings.TrimSpace(r.URL.Query().Get("force")), "true")
	removed, ok, err := s.store.DeleteSshKey(id, force)
	if err != nil {
		writeJSON(w, http.StatusConflict, map[string]any{"error": err.Error()})
		return
	}
	if !ok {
		writeJSON(w, http.StatusNotFound, map[string]any{"error": "SSH 密钥不存在"})
		return
	}
	s.store.AppendAudit(store.AuditLogEntry{
		Category: "terminal",
		Severity: "warning",
		Action:   "SSH_KEY_DELETED",
		Actor:    actorFromRequest(r),
		IP:       clientIP(r),
		Target:   removed.Name,
		Details:  fmt.Sprintf("Deleted SSH key %q (%s)", removed.Name, removed.Fingerprint),
	})
	writeJSON(w, http.StatusOK, map[string]any{"ok": true})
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
		SshKeyID             string `json:"sshKeyId"`
		SaveKeyAsName        string `json:"saveKeyAsName"`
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

	sshKeyID := strings.TrimSpace(body.SshKeyID)
	sshKeyName := ""
	inlinePrivateKey := body.PrivateKey
	inlinePassphrase := body.Passphrase

	if authType == "privateKey" {
		if sshKeyID != "" {
			savedKey, ok := s.store.GetSshKey(sshKeyID)
			if !ok {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "所选 SSH 密钥不存在，请刷新后重试"})
				return
			}
			sshKeyName = savedKey.Name
			inlinePrivateKey = ""
			inlinePassphrase = ""
		} else if strings.TrimSpace(inlinePrivateKey) != "" {
			keyType, fp, pubKey, err := inspectSshPrivateKey(inlinePrivateKey, inlinePassphrase)
			if err != nil {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
				return
			}
			if saveName := strings.TrimSpace(body.SaveKeyAsName); saveName != "" {
				savedKey, kErr := s.store.CreateSshKey(store.StoredSshKey{
					Name:        saveName,
					KeyType:     keyType,
					Fingerprint: fp,
					PublicKey:   pubKey,
					Remark:      fmt.Sprintf("添加主机 %s 时自动保存", name),
				}, store.SshKeySecrets{
					PrivateKey: inlinePrivateKey,
					Passphrase: inlinePassphrase,
				})
				if kErr != nil {
					writeJSON(w, http.StatusInternalServerError, map[string]any{"error": kErr.Error()})
					return
				}
				sshKeyID = savedKey.ID
				sshKeyName = savedKey.Name
				inlinePrivateKey = ""
				inlinePassphrase = ""
			}
		}
	} else {
		sshKeyID = ""
		sshKeyName = ""
	}

	created, err := s.store.CreateSshProfile(store.StoredSshProfile{
		Name:                 name,
		GroupName:            strings.TrimSpace(body.GroupName),
		Host:                 host,
		Port:                 port,
		Username:             username,
		AuthType:             authType,
		SshKeyID:             sshKeyID,
		SshKeyName:           sshKeyName,
		LinkedHostID:         strings.TrimSpace(body.LinkedHostID),
		KeepaliveIntervalSec: keepalive,
		Notes:                strings.TrimSpace(body.Notes),
	}, store.SshProfileSecrets{
		Password:   body.Password,
		PrivateKey: inlinePrivateKey,
		Passphrase: inlinePassphrase,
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
	existing, ok := s.store.GetSshProfile(id)
	if !ok {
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
		SshKeyID             *string `json:"sshKeyId"`
		SaveKeyAsName        *string `json:"saveKeyAsName"`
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

	resolvedKeyID := existing.SshKeyID
	resolvedKeyName := existing.SshKeyName
	keySelectionChanged := false
	clearInlineKey := false

	if body.SshKeyID != nil {
		trimmedID := strings.TrimSpace(*body.SshKeyID)
		if trimmedID != "" {
			savedKey, exists := s.store.GetSshKey(trimmedID)
			if !exists {
				writeJSON(w, http.StatusBadRequest, map[string]any{"error": "所选 SSH 密钥不存在"})
				return
			}
			resolvedKeyID = savedKey.ID
			resolvedKeyName = savedKey.Name
			keySelectionChanged = true
			clearInlineKey = true
		} else {
			resolvedKeyID = ""
			resolvedKeyName = ""
			keySelectionChanged = true
		}
	}

	if body.PrivateKey != nil && strings.TrimSpace(*body.PrivateKey) != "" {
		passVal := ""
		if body.Passphrase != nil {
			passVal = *body.Passphrase
		}
		keyType, fp, pubKey, err := inspectSshPrivateKey(*body.PrivateKey, passVal)
		if err != nil {
			writeJSON(w, http.StatusBadRequest, map[string]any{"error": err.Error()})
			return
		}
		if body.SaveKeyAsName != nil && strings.TrimSpace(*body.SaveKeyAsName) != "" {
			profileName := existing.Name
			if body.Name != nil && strings.TrimSpace(*body.Name) != "" {
				profileName = strings.TrimSpace(*body.Name)
			}
			savedKey, kErr := s.store.CreateSshKey(store.StoredSshKey{
				Name:        strings.TrimSpace(*body.SaveKeyAsName),
				KeyType:     keyType,
				Fingerprint: fp,
				PublicKey:   pubKey,
				Remark:      fmt.Sprintf("编辑主机 %s 时自动保存", profileName),
			}, store.SshKeySecrets{
				PrivateKey: *body.PrivateKey,
				Passphrase: passVal,
			})
			if kErr != nil {
				writeJSON(w, http.StatusInternalServerError, map[string]any{"error": kErr.Error()})
				return
			}
			resolvedKeyID = savedKey.ID
			resolvedKeyName = savedKey.Name
			keySelectionChanged = true
			clearInlineKey = true
		} else {
			sec.PrivateKey = *body.PrivateKey
			if passVal != "" {
				sec.Passphrase = passVal
			}
			resolvedKeyID = ""
			resolvedKeyName = ""
			keySelectionChanged = true
		}
	} else if body.Passphrase != nil && *body.Passphrase != "" {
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
				p.SshKeyID = ""
				p.SshKeyName = ""
			}
		}
		if keySelectionChanged && p.AuthType == "privateKey" {
			p.SshKeyID = resolvedKeyID
			p.SshKeyName = resolvedKeyName
			if clearInlineKey {
				p.PrivateKeyEncrypted = ""
				p.PassphraseEncrypted = ""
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
		ProfileID  string `json:"profileId"`
		Host       string `json:"host"`
		Port       int    `json:"port"`
		Username   string `json:"username"`
		AuthType   string `json:"authType"`
		SshKeyID   string `json:"sshKeyId"`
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

	password := body.Password
	privateKey := body.PrivateKey
	passphrase := body.Passphrase

	if authType == "privateKey" {
		if strings.TrimSpace(privateKey) == "" && strings.TrimSpace(body.SshKeyID) != "" {
			keySec, ok := s.store.GetSshKeySecrets(strings.TrimSpace(body.SshKeyID))
			if !ok {
				writeJSON(w, http.StatusBadRequest, map[string]any{"ok": false, "error": "所选 SSH 密钥不存在"})
				return
			}
			privateKey = keySec.PrivateKey
			passphrase = keySec.Passphrase
		} else if strings.TrimSpace(privateKey) == "" && strings.TrimSpace(body.ProfileID) != "" {
			saved := s.store.GetSshProfileSecrets(strings.TrimSpace(body.ProfileID))
			privateKey = saved.PrivateKey
			passphrase = saved.Passphrase
		}
	} else if password == "" && strings.TrimSpace(body.ProfileID) != "" {
		saved := s.store.GetSshProfileSecrets(strings.TrimSpace(body.ProfileID))
		password = saved.Password
	}

	res := s.terminal.TestSshConnection(r.Context(), terminal.TestSshConfig{
		Host:       host,
		Port:       port,
		Username:   username,
		AuthType:   authType,
		Password:   password,
		PrivateKey: privateKey,
		Passphrase: passphrase,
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
