package terminal

import (
	"bytes"
	"context"
	"crypto/rand"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"regexp"
	"strconv"
	"strings"
	"sync"
	"time"
	"unicode/utf8"

	"github.com/gorilla/websocket"
	"github.com/wimotek/netpulse/internal/store"
	"golang.org/x/crypto/ssh"
)

const (
	maxScrollbackBytes = 160 * 1024
	wsTicketTTL        = 60 * time.Second
	wsWriteTimeout     = 10 * time.Second
	wsReadLimitBytes   = 256 * 1024
	sshDialTimeout     = 18 * time.Second
	sshTestTimeout     = 15 * time.Second
	sshKeepaliveMax    = 5
)

var (
	dockerIDRe  = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.-]{0,127}$`)
	hostBadChar = regexp.MustCompile(`[\s\x00-\x1f\x7f]`)
)

// TerminalSessionInfo matches TerminalSessionInfo in src/types/models.ts.
type TerminalSessionInfo struct {
	ID             string `json:"id"`
	Mode           string `json:"mode"` // "local" | "ssh" | "docker_exec"
	Title          string `json:"title"`
	ProfileID      string `json:"profileId,omitempty"`
	NodeID         string `json:"nodeId,omitempty"`
	Host           string `json:"host,omitempty"`
	Port           int    `json:"port,omitempty"`
	Username       string `json:"username,omitempty"`
	ContainerID    string `json:"containerId,omitempty"`
	Status         string `json:"status"` // "connecting" | "connected" | "closed" | "error"
	Error          string `json:"error,omitempty"`
	Cols           int    `json:"cols"`
	Rows           int    `json:"rows"`
	ClientCount    int    `json:"clientCount"`
	Persistent     bool   `json:"persistent"`
	CreatedAt      string `json:"createdAt"`
	LastActivityAt string `json:"lastActivityAt"`
}

// CreateSessionInput describes parameters to open a local, SSH, or Docker exec terminal session.
type CreateSessionInput struct {
	Mode        string `json:"mode"`
	ProfileID   string `json:"profileId,omitempty"`
	NodeID      string `json:"nodeId,omitempty"`
	ContainerID string `json:"containerId,omitempty"`
	Shell       string `json:"shell,omitempty"`
	Title       string `json:"title,omitempty"`
	Cols        int    `json:"cols,omitempty"`
	Rows        int    `json:"rows,omitempty"`
	Host        string `json:"host,omitempty"`
	Port        int    `json:"port,omitempty"`
	Username    string `json:"username,omitempty"`
	AuthType    string `json:"authType,omitempty"`
	Password    string `json:"password,omitempty"`
	PrivateKey  string `json:"privateKey,omitempty"`
	Passphrase  string `json:"passphrase,omitempty"`
}

// TestSshConfig carries parameters for testing SSH connectivity.
type TestSshConfig struct {
	Host       string
	Port       int
	Username   string
	AuthType   string
	Password   string
	PrivateKey string
	Passphrase string
}

// TestSshResult matches the JSON payload returned by /api/terminal/test and /api/terminal/profiles/:id/test.
type TestSshResult struct {
	OK        bool   `json:"ok"`
	Summary   string `json:"summary,omitempty"`
	Error     string `json:"error,omitempty"`
	LatencyMs int64  `json:"latencyMs"`
}

type sshDialParams struct {
	Host                 string
	Port                 int
	Username             string
	AuthType             string
	Password             string
	PrivateKey           string
	Passphrase           string
	KeepaliveIntervalSec int
}

type wsTicketRecord struct {
	username  string
	expiresAt time.Time
}

type wsClient struct {
	conn    *websocket.Conn
	writeMu sync.Mutex
}

func (c *wsClient) sendJSON(v any) error {
	raw, err := json.Marshal(v)
	if err != nil {
		return err
	}
	return c.sendText(raw)
}

func (c *wsClient) sendText(raw []byte) error {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(wsWriteTimeout))
	return c.conn.WriteMessage(websocket.TextMessage, raw)
}

func (c *wsClient) closeNormal(code int, reason string) {
	c.writeMu.Lock()
	defer c.writeMu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(2 * time.Second))
	_ = c.conn.WriteMessage(websocket.CloseMessage, websocket.FormatCloseMessage(code, reason))
	_ = c.conn.Close()
}

type managedSession struct {
	mu               sync.Mutex
	gen              uint64
	id               string
	mode             string
	title            string
	profileID        string
	nodeID           string
	host             string
	port             int
	username         string
	containerID      string
	shell            string
	status           string
	errMsg           string
	cols             int
	rows             int
	persistent       bool
	createdAt        string
	lastActivityAt   string
	scrollback       string
	clients          map[*wsClient]struct{}
	closedExplicitly bool

	// Active transport handles
	cancelTransport context.CancelFunc
	sshClient       *ssh.Client
	sshSession      *ssh.Session
	sshStdin        io.WriteCloser
	ptmx            *os.File
	pipeStdin       io.WriteCloser
	cmd             *exec.Cmd
}

// Manager coordinates persistent WebSSH, local PTY, and Docker exec terminal sessions.
type Manager struct {
	store     *store.Store
	mu        sync.RWMutex
	sessions  map[string]*managedSession
	order     []string
	wsTickets map[string]wsTicketRecord
}

// NewManager creates a terminal session manager backed by the application state store.
func NewManager(st *store.Store) *Manager {
	return &Manager{
		store:     st,
		sessions:  make(map[string]*managedSession),
		order:     make([]string, 0),
		wsTickets: make(map[string]wsTicketRecord),
	}
}

// CreateWsTicket issues a single-use 60-second WebSocket authentication ticket.
func (m *Manager) CreateWsTicket(username string) string {
	now := time.Now()
	buf := make([]byte, 24)
	_, _ = rand.Read(buf)
	ticket := base64.RawURLEncoding.EncodeToString(buf)

	m.mu.Lock()
	defer m.mu.Unlock()
	for k, rec := range m.wsTickets {
		if !now.Before(rec.expiresAt) {
			delete(m.wsTickets, k)
		}
	}
	m.wsTickets[ticket] = wsTicketRecord{
		username:  username,
		expiresAt: now.Add(wsTicketTTL),
	}
	return ticket
}

// ConsumeWsTicket validates and atomically deletes a single-use WebSocket ticket.
func (m *Manager) ConsumeWsTicket(ticket string) (string, bool) {
	if ticket == "" {
		return "", false
	}
	m.mu.Lock()
	defer m.mu.Unlock()
	rec, ok := m.wsTickets[ticket]
	if !ok {
		return "", false
	}
	delete(m.wsTickets, ticket)
	if time.Now().After(rec.expiresAt) {
		return "", false
	}
	return rec.username, true
}

func (s *managedSession) toPublicLocked() TerminalSessionInfo {
	return TerminalSessionInfo{
		ID:             s.id,
		Mode:           s.mode,
		Title:          s.title,
		ProfileID:      s.profileID,
		NodeID:         s.nodeID,
		Host:           s.host,
		Port:           s.port,
		Username:       s.username,
		ContainerID:    s.containerID,
		Status:         s.status,
		Error:          s.errMsg,
		Cols:           s.cols,
		Rows:           s.rows,
		ClientCount:    len(s.clients),
		Persistent:     s.persistent,
		CreatedAt:      s.createdAt,
		LastActivityAt: s.lastActivityAt,
	}
}

func (s *managedSession) snapshot() TerminalSessionInfo {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.toPublicLocked()
}

// ListSessions returns public metadata for all active persistent terminal sessions.
func (m *Manager) ListSessions() []TerminalSessionInfo {
	m.mu.RLock()
	list := make([]*managedSession, 0, len(m.order))
	for _, id := range m.order {
		if s, ok := m.sessions[id]; ok {
			list = append(list, s)
		}
	}
	m.mu.RUnlock()

	out := make([]TerminalSessionInfo, 0, len(list))
	for _, s := range list {
		out = append(out, s.snapshot())
	}
	return out
}

// GetSession looks up a session by ID.
func (m *Manager) GetSession(sessionID string) (TerminalSessionInfo, bool) {
	m.mu.RLock()
	s, ok := m.sessions[sessionID]
	m.mu.RUnlock()
	if !ok {
		return TerminalSessionInfo{}, false
	}
	return s.snapshot(), true
}

// CreateSession opens a persistent local shell, SSH, or Docker exec session.
func (m *Manager) CreateSession(input CreateSessionInput) (TerminalSessionInfo, error) {
	cols := clampInt(input.Cols, 40, 320)
	if input.Cols <= 0 {
		cols = 120
	}
	rows := clampInt(input.Rows, 12, 120)
	if input.Rows <= 0 {
		rows = 34
	}
	now := time.Now().UTC().Format(time.RFC3339)
	id := "term-" + randomHex(6)

	mode := strings.TrimSpace(input.Mode)
	if mode != "local" && mode != "docker_exec" {
		mode = "ssh"
	}

	if mode == "local" {
		title := strings.TrimSpace(input.Title)
		if title == "" {
			title = "Local Shell"
		}
		sess := &managedSession{
			id:             id,
			mode:           "local",
			title:          title,
			nodeID:         "local",
			status:         "connecting",
			cols:           cols,
			rows:           rows,
			persistent:     true,
			createdAt:      now,
			lastActivityAt: now,
			clients:        make(map[*wsClient]struct{}),
		}
		m.registerSession(sess)
		m.startLocalProcess(sess, []string{detectLocalShell()})
		return sess.snapshot(), nil
	}

	if mode == "docker_exec" {
		containerID := strings.TrimSpace(input.ContainerID)
		if !dockerIDRe.MatchString(containerID) {
			return TerminalSessionInfo{}, errors.New("无效的容器 ID 或名称")
		}
		nodeID := strings.TrimSpace(input.NodeID)
		if nodeID == "" {
			nodeID = "local"
		}
		shellChoice := normalizeShellChoice(input.Shell)
		shellArgv := dockerShellArgv(shellChoice)

		if nodeID == "local" {
			title := strings.TrimSpace(input.Title)
			if title == "" {
				title = "exec:" + truncateStr(containerID, 12)
			}
			sess := &managedSession{
				id:             id,
				mode:           "docker_exec",
				title:          title,
				nodeID:         "local",
				containerID:    containerID,
				shell:          shellChoice,
				status:         "connecting",
				cols:           cols,
				rows:           rows,
				persistent:     true,
				createdAt:      now,
				lastActivityAt: now,
				clients:        make(map[*wsClient]struct{}),
			}
			m.registerSession(sess)
			argv := append([]string{"docker", "exec", "-it", containerID}, shellArgv...)
			m.startLocalProcess(sess, argv)
			return sess.snapshot(), nil
		}

		profileID := strings.TrimSpace(input.ProfileID)
		if strings.HasPrefix(nodeID, "ssh:") {
			profileID = strings.TrimPrefix(nodeID, "ssh:")
		}
		if profileID == "" {
			return TerminalSessionInfo{}, errors.New("未指定远程 SSH 节点")
		}
		profile, ok := m.store.GetSshProfile(profileID)
		if !ok {
			return TerminalSessionInfo{}, errors.New("找不到对应的 SSH 主机配置")
		}
		secrets := m.store.GetSshProfileSecrets(profile.ID)
		title := strings.TrimSpace(input.Title)
		if title == "" {
			title = profile.Name + ":" + truncateStr(containerID, 12)
		}
		sess := &managedSession{
			id:             id,
			mode:           "docker_exec",
			title:          title,
			profileID:      profile.ID,
			nodeID:         "ssh:" + profile.ID,
			host:           profile.Host,
			port:           profile.Port,
			username:       profile.Username,
			containerID:    containerID,
			shell:          shellChoice,
			status:         "connecting",
			cols:           cols,
			rows:           rows,
			persistent:     true,
			createdAt:      now,
			lastActivityAt: now,
			clients:        make(map[*wsClient]struct{}),
		}
		m.registerSession(sess)
		remoteCmd := remoteDockerExecCommand(containerID, shellChoice)
		m.startSSHConnection(sess, sshDialParams{
			Host:                 profile.Host,
			Port:                 profile.Port,
			Username:             profile.Username,
			AuthType:             profile.AuthType,
			Password:             secrets.Password,
			PrivateKey:           secrets.PrivateKey,
			Passphrase:           secrets.Passphrase,
			KeepaliveIntervalSec: profile.KeepaliveIntervalSec,
		}, remoteCmd)
		return sess.snapshot(), nil
	}

	// SSH mode
	host := strings.TrimSpace(input.Host)
	port := input.Port
	if port < 1 || port > 65535 {
		port = 22
	}
	username := strings.TrimSpace(input.Username)
	authType := "password"
	if input.AuthType == "privateKey" {
		authType = "privateKey"
	}
	password := input.Password
	privateKey := input.PrivateKey
	passphrase := input.Passphrase
	keepaliveSec := 15
	title := strings.TrimSpace(input.Title)
	profileID := ""

	if strings.TrimSpace(input.ProfileID) != "" {
		profile, ok := m.store.GetSshProfile(strings.TrimSpace(input.ProfileID))
		if !ok {
			return TerminalSessionInfo{}, errors.New("找不到指定的 SSH 连接配置")
		}
		secrets := m.store.GetSshProfileSecrets(profile.ID)
		profileID = profile.ID
		host = profile.Host
		port = profile.Port
		if port < 1 || port > 65535 {
			port = 22
		}
		username = profile.Username
		authType = profile.AuthType
		password = secrets.Password
		privateKey = secrets.PrivateKey
		passphrase = secrets.Passphrase
		keepaliveSec = profile.KeepaliveIntervalSec
		if keepaliveSec <= 0 {
			keepaliveSec = 15
		}
		if title == "" {
			title = fmt.Sprintf("%s (%s@%s)", profile.Name, profile.Username, profile.Host)
		}
		m.store.TouchSshProfileConnected(profile.ID)
	}

	if host == "" || username == "" {
		return TerminalSessionInfo{}, errors.New("请填写主机地址与 SSH 用户名")
	}
	if hostBadChar.MatchString(host) || hostBadChar.MatchString(username) {
		return TerminalSessionInfo{}, errors.New("主机地址或用户名包含非法空白字符")
	}
	if title == "" {
		title = fmt.Sprintf("%s@%s:%d", username, host, port)
	}

	nodeID := ""
	if profileID != "" {
		nodeID = "ssh:" + profileID
	}
	sess := &managedSession{
		id:             id,
		mode:           "ssh",
		title:          title,
		profileID:      profileID,
		nodeID:         nodeID,
		host:           host,
		port:           port,
		username:       username,
		status:         "connecting",
		cols:           cols,
		rows:           rows,
		persistent:     true,
		createdAt:      now,
		lastActivityAt: now,
		clients:        make(map[*wsClient]struct{}),
	}
	m.registerSession(sess)
	m.startSSHConnection(sess, sshDialParams{
		Host:                 host,
		Port:                 port,
		Username:             username,
		AuthType:             authType,
		Password:             password,
		PrivateKey:           privateKey,
		Passphrase:           passphrase,
		KeepaliveIntervalSec: keepaliveSec,
	}, "")
	return sess.snapshot(), nil
}

func (m *Manager) registerSession(sess *managedSession) {
	m.mu.Lock()
	defer m.mu.Unlock()
	m.sessions[sess.id] = sess
	m.order = append(m.order, sess.id)
}

func (m *Manager) emitOutput(sess *managedSession, data string) {
	if data == "" {
		return
	}
	sess.mu.Lock()
	sess.lastActivityAt = time.Now().UTC().Format(time.RFC3339)
	sess.scrollback = trimScrollbackUTF8(sess.scrollback+data, maxScrollbackBytes)
	clients := snapshotClientsLocked(sess)
	sess.mu.Unlock()

	raw, err := json.Marshal(map[string]any{
		"type": "output",
		"data": data,
	})
	if err != nil {
		return
	}
	broadcastRaw(clients, raw)
}

func (m *Manager) emitStatus(sess *managedSession) {
	sess.mu.Lock()
	info := sess.toPublicLocked()
	clients := snapshotClientsLocked(sess)
	sess.mu.Unlock()

	raw, err := json.Marshal(map[string]any{
		"type":    "status",
		"session": info,
	})
	if err != nil {
		return
	}
	broadcastRaw(clients, raw)
}

func snapshotClientsLocked(sess *managedSession) []*wsClient {
	out := make([]*wsClient, 0, len(sess.clients))
	for c := range sess.clients {
		out = append(out, c)
	}
	return out
}

func broadcastRaw(clients []*wsClient, raw []byte) {
	for _, c := range clients {
		_ = c.sendText(raw)
	}
}

func (m *Manager) startLocalProcess(sess *managedSession, argv []string) {
	if len(argv) == 0 {
		argv = []string{"/bin/sh"}
	}

	ctx, cancel := context.WithCancel(context.Background())

	sess.mu.Lock()
	sess.gen++
	gen := sess.gen
	sess.cancelTransport = cancel
	cols := sess.cols
	rows := sess.rows
	sess.mu.Unlock()

	cmd := exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(),
		"TERM=xterm-256color",
		"COLORTERM=truecolor",
		"NP_COLS="+strconv.Itoa(cols),
		"NP_ROWS="+strconv.Itoa(rows),
	)

	ptmx, ptyErr := startWithPTY(cmd, cols, rows)
	if ptyErr == nil {
		sess.mu.Lock()
		if sess.gen != gen || sess.closedExplicitly {
			sess.mu.Unlock()
			_ = ptmx.Close()
			killProcessGracefully(cmd)
			cancel()
			return
		}
		sess.cmd = cmd
		sess.ptmx = ptmx
		sess.status = "connected"
		sess.errMsg = ""
		sess.mu.Unlock()
		m.emitStatus(sess)

		go func() {
			defer cancel()
			buf := make([]byte, 8192)
			for {
				n, err := ptmx.Read(buf)
				if n > 0 {
					m.emitOutput(sess, string(buf[:n]))
				}
				if err != nil {
					break
				}
			}
			waitErr := cmd.Wait()
			_ = ptmx.Close()
			m.handleProcessExit(sess, gen, waitErr)
		}()

		go func() {
			<-ctx.Done()
			_ = ptmx.Close()
			killProcessGracefully(cmd)
		}()
		return
	}

	// Fallback to standard pipes if PTY allocation fails in a constrained environment
	cmd = exec.Command(argv[0], argv[1:]...)
	cmd.Env = append(os.Environ(),
		"TERM=xterm-256color",
		"COLORTERM=truecolor",
	)
	stdinPipe, errIn := cmd.StdinPipe()
	stdoutPipe, errOut := cmd.StdoutPipe()
	stderrPipe, errErr := cmd.StderrPipe()
	if errIn != nil || errOut != nil || errErr != nil {
		cancel()
		err := firstError(errIn, errOut, errErr)
		m.failSession(sess, gen, "[Terminal Error] "+err.Error(), err.Error())
		return
	}
	if err := cmd.Start(); err != nil {
		cancel()
		m.failSession(sess, gen, "[Terminal Error] "+err.Error(), err.Error())
		return
	}

	sess.mu.Lock()
	if sess.gen != gen || sess.closedExplicitly {
		sess.mu.Unlock()
		_ = stdinPipe.Close()
		killProcessGracefully(cmd)
		cancel()
		return
	}
	sess.cmd = cmd
	sess.pipeStdin = stdinPipe
	sess.status = "connected"
	sess.errMsg = ""
	sess.mu.Unlock()
	m.emitStatus(sess)

	go func() {
		defer cancel()
		var wg sync.WaitGroup
		readPipe := func(r io.Reader) {
			defer wg.Done()
			buf := make([]byte, 8192)
			for {
				n, err := r.Read(buf)
				if n > 0 {
					m.emitOutput(sess, string(buf[:n]))
				}
				if err != nil {
					return
				}
			}
		}
		wg.Add(2)
		go readPipe(stdoutPipe)
		go readPipe(stderrPipe)
		wg.Wait()
		waitErr := cmd.Wait()
		_ = stdinPipe.Close()
		m.handleProcessExit(sess, gen, waitErr)
	}()

	go func() {
		<-ctx.Done()
		_ = stdinPipe.Close()
		killProcessGracefully(cmd)
	}()
}

func (m *Manager) handleProcessExit(sess *managedSession, gen uint64, waitErr error) {
	sess.mu.Lock()
	if sess.gen != gen || sess.closedExplicitly {
		sess.mu.Unlock()
		return
	}
	if sess.status != "error" {
		sess.status = "closed"
	}
	sess.ptmx = nil
	sess.pipeStdin = nil
	sess.cmd = nil
	sess.mu.Unlock()

	exitDesc := "code=0"
	if waitErr != nil {
		var ee *exec.ExitError
		if errors.As(waitErr, &ee) {
			exitDesc = fmt.Sprintf("code=%d", ee.ExitCode())
		} else {
			exitDesc = "code=1"
		}
	}
	m.emitOutput(sess, fmt.Sprintf("\r\n\x1b[33m[Session exited: %s]\x1b[0m\r\n", exitDesc))
	m.emitStatus(sess)
}

func (m *Manager) failSession(sess *managedSession, gen uint64, banner, errMsg string) {
	sess.mu.Lock()
	if sess.gen != gen || sess.closedExplicitly {
		sess.mu.Unlock()
		return
	}
	sess.status = "error"
	sess.errMsg = errMsg
	sess.mu.Unlock()
	m.emitOutput(sess, fmt.Sprintf("\r\n\x1b[31m%s\x1b[0m\r\n", banner))
	m.emitStatus(sess)
}

func buildSSHClientConfig(params sshDialParams) (*ssh.ClientConfig, error) {
	host := strings.TrimSpace(params.Host)
	user := strings.TrimSpace(params.Username)
	if host == "" || user == "" {
		return nil, errors.New("请填写主机地址与 SSH 用户名")
	}

	var authMethods []ssh.AuthMethod
	if params.AuthType == "privateKey" {
		rawKey := normalizePrivateKey(params.PrivateKey)
		if rawKey == "" {
			return nil, errors.New("SSH 私钥证书不能为空")
		}
		var signer ssh.Signer
		var err error
		if params.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(rawKey), []byte(params.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(rawKey))
		}
		if err != nil {
			return nil, fmt.Errorf("SSH 私钥解析失败: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	} else {
		pw := params.Password
		authMethods = append(authMethods,
			ssh.Password(pw),
			ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
				answers := make([]string, len(questions))
				for i := range questions {
					answers[i] = pw
				}
				return answers, nil
			}),
		)
	}

	return &ssh.ClientConfig{
		User:            user,
		Auth:            authMethods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         sshDialTimeout,
		HostKeyAlgorithms: []string{
			ssh.KeyAlgoED25519,
			ssh.KeyAlgoECDSA256,
			ssh.KeyAlgoECDSA384,
			ssh.KeyAlgoECDSA521,
			ssh.KeyAlgoRSASHA512,
			ssh.KeyAlgoRSASHA256,
			ssh.KeyAlgoRSA,
		},
	}, nil
}

func dialSSHContext(ctx context.Context, addr string, cfg *ssh.ClientConfig) (*ssh.Client, error) {
	dialer := &net.Dialer{
		Timeout:   cfg.Timeout,
		KeepAlive: 30 * time.Second,
	}
	rawConn, err := dialer.DialContext(ctx, "tcp", addr)
	if err != nil {
		return nil, err
	}

	// Enforce deadline during SSH handshake
	if deadline, ok := ctx.Deadline(); ok {
		_ = rawConn.SetDeadline(deadline)
	} else if cfg.Timeout > 0 {
		_ = rawConn.SetDeadline(time.Now().Add(cfg.Timeout))
	}

	c, chans, reqs, err := ssh.NewClientConn(rawConn, addr, cfg)
	if err != nil {
		_ = rawConn.Close()
		return nil, err
	}
	// Clear handshake deadline once SSH transport is ready
	_ = rawConn.SetDeadline(time.Time{})
	return ssh.NewClient(c, chans, reqs), nil
}

func (m *Manager) startSSHConnection(sess *managedSession, params sshDialParams, execCommand string) {
	keepaliveSec := clampInt(params.KeepaliveIntervalSec, 5, 120)
	if params.KeepaliveIntervalSec <= 0 {
		keepaliveSec = 15
	}
	port := params.Port
	if port < 1 || port > 65535 {
		port = 22
	}

	ctx, cancel := context.WithCancel(context.Background())

	sess.mu.Lock()
	sess.gen++
	gen := sess.gen
	sess.cancelTransport = cancel
	cols := sess.cols
	rows := sess.rows
	sess.mu.Unlock()

	authLabel := "Password"
	if params.AuthType == "privateKey" {
		authLabel = "Certificate / Private Key"
	}
	m.emitOutput(sess, fmt.Sprintf(
		"\x1b[36m[NetPulse SSH] Connecting to %s@%s:%d (%s, keepalive %ds)...\x1b[0m\r\n",
		params.Username, params.Host, port, authLabel, keepaliveSec,
	))

	cfg, err := buildSSHClientConfig(params)
	if err != nil {
		cancel()
		m.failSession(sess, gen, "[SSH Config Error] "+err.Error(), err.Error())
		return
	}

	go func() {
		defer cancel()

		dialCtx, dialCancel := context.WithTimeout(ctx, sshDialTimeout)
		addr := net.JoinHostPort(strings.TrimSpace(params.Host), strconv.Itoa(port))
		client, err := dialSSHContext(dialCtx, addr, cfg)
		dialCancel()
		if err != nil {
			m.failSession(sess, gen, "[SSH Error] "+err.Error(), err.Error())
			return
		}

		sshSess, err := client.NewSession()
		if err != nil {
			_ = client.Close()
			m.failSession(sess, gen, "[SSH Channel Error] "+err.Error(), err.Error())
			return
		}

		modes := ssh.TerminalModes{
			ssh.ECHO:          1,
			ssh.TTY_OP_ISPEED: 14400,
			ssh.TTY_OP_OSPEED: 14400,
		}
		if err := sshSess.RequestPty("xterm-256color", rows, cols, modes); err != nil {
			_ = sshSess.Close()
			_ = client.Close()
			m.failSession(sess, gen, "[SSH PTY Error] "+err.Error(), err.Error())
			return
		}

		stdinPipe, errIn := sshSess.StdinPipe()
		stdoutPipe, errOut := sshSess.StdoutPipe()
		stderrPipe, errErr := sshSess.StderrPipe()
		if errIn != nil || errOut != nil || errErr != nil {
			_ = sshSess.Close()
			_ = client.Close()
			pipeErr := firstError(errIn, errOut, errErr)
			m.failSession(sess, gen, "[SSH Pipe Error] "+pipeErr.Error(), pipeErr.Error())
			return
		}

		if execCommand != "" {
			err = sshSess.Start(execCommand)
		} else {
			err = sshSess.Shell()
		}
		if err != nil {
			_ = sshSess.Close()
			_ = client.Close()
			m.failSession(sess, gen, "[SSH Channel Error] "+err.Error(), err.Error())
			return
		}

		sess.mu.Lock()
		if sess.gen != gen || sess.closedExplicitly {
			sess.mu.Unlock()
			_ = sshSess.Close()
			_ = client.Close()
			return
		}
		sess.sshClient = client
		sess.sshSession = sshSess
		sess.sshStdin = stdinPipe
		sess.status = "connected"
		sess.errMsg = ""
		latestCols, latestRows := sess.cols, sess.rows
		sess.mu.Unlock()

		// Apply any window resize that arrived while connecting
		if latestCols != cols || latestRows != rows {
			_ = sshSess.WindowChange(latestRows, latestCols)
		}
		m.emitStatus(sess)

		// Watch context cancellation to tear down transport promptly
		go func() {
			<-ctx.Done()
			_ = stdinPipe.Close()
			_ = sshSess.Close()
			_ = client.Close()
		}()

		// SSH keepalive heartbeat goroutine (mirrors ssh2 keepaliveInterval + keepaliveCountMax: 5)
		kaStop := make(chan struct{})
		go func() {
			ticker := time.NewTicker(time.Duration(keepaliveSec) * time.Second)
			defer ticker.Stop()
			missed := 0
			for {
				select {
				case <-kaStop:
					return
				case <-ctx.Done():
					return
				case <-ticker.C:
					doneCh := make(chan error, 1)
					go func() {
						_, _, sendErr := client.SendRequest("keepalive@openssh.com", true, nil)
						doneCh <- sendErr
					}()
					select {
					case sendErr := <-doneCh:
						if sendErr != nil {
							missed++
						} else {
							missed = 0
						}
					case <-time.After(time.Duration(keepaliveSec) * time.Second):
						missed++
					case <-kaStop:
						return
					case <-ctx.Done():
						return
					}
					if missed >= sshKeepaliveMax {
						_ = client.Close()
						return
					}
				}
			}
		}()

		var wg sync.WaitGroup
		streamReader := func(r io.Reader) {
			defer wg.Done()
			buf := make([]byte, 8192)
			for {
				n, rErr := r.Read(buf)
				if n > 0 {
					m.emitOutput(sess, string(buf[:n]))
				}
				if rErr != nil {
					return
				}
			}
		}
		wg.Add(2)
		go streamReader(stdoutPipe)
		go streamReader(stderrPipe)
		wg.Wait()
		_ = sshSess.Wait()
		close(kaStop)
		_ = sshSess.Close()
		_ = client.Close()

		sess.mu.Lock()
		if sess.gen != gen || sess.closedExplicitly {
			sess.mu.Unlock()
			return
		}
		if sess.status != "error" {
			sess.status = "closed"
		}
		sess.sshClient = nil
		sess.sshSession = nil
		sess.sshStdin = nil
		sess.mu.Unlock()

		m.emitOutput(sess, "\r\n\x1b[33m[SSH connection closed]\x1b[0m\r\n")
		m.emitStatus(sess)
	}()
}

// AttachClient binds an upgraded WebSocket connection to an existing persistent session.
// Replays scrollback immediately and blocks until the WebSocket disconnects.
func (m *Manager) AttachClient(sessionID string, conn *websocket.Conn) {
	m.mu.RLock()
	sess, ok := m.sessions[sessionID]
	m.mu.RUnlock()

	client := &wsClient{conn: conn}
	if !ok {
		_ = client.sendJSON(map[string]any{"type": "error", "message": "Terminal session not found"})
		client.closeNormal(4004, "Session not found")
		return
	}

	conn.SetReadLimit(wsReadLimitBytes)

	sess.mu.Lock()
	sess.clients[client] = struct{}{}
	initInfo := sess.toPublicLocked()
	scrollback := sess.scrollback
	sess.mu.Unlock()

	// Replay scrollback immediately so reattaching restores screen seamlessly
	if err := client.sendJSON(map[string]any{
		"type":       "init",
		"session":    initInfo,
		"scrollback": scrollback,
	}); err != nil {
		m.detachClient(sess, client)
		return
	}
	m.emitStatus(sess)

	defer m.detachClient(sess, client)

	for {
		msgType, raw, err := conn.ReadMessage()
		if err != nil {
			return
		}
		if msgType != websocket.TextMessage && msgType != websocket.BinaryMessage {
			continue
		}
		var msg struct {
			Type string `json:"type"`
			Data string `json:"data"`
			Cols int    `json:"cols"`
			Rows int    `json:"rows"`
		}
		if json.Unmarshal(raw, &msg) != nil {
			continue
		}
		switch msg.Type {
		case "input":
			if msg.Data != "" {
				m.WriteInput(sess.id, msg.Data)
			}
		case "resize":
			if msg.Cols > 0 && msg.Rows > 0 {
				m.Resize(sess.id, msg.Cols, msg.Rows)
			}
		case "ping":
			_ = client.sendJSON(map[string]any{
				"type": "pong",
				"ts":   time.Now().UnixMilli(),
			})
		}
	}
}

func (m *Manager) detachClient(sess *managedSession, client *wsClient) {
	sess.mu.Lock()
	_, existed := sess.clients[client]
	delete(sess.clients, client)
	sess.mu.Unlock()
	_ = client.conn.Close()
	// Do NOT kill the underlying SSH/shell session on detach — keep server connection alive!
	if existed {
		m.emitStatus(sess)
	}
}

// WriteInput forwards keystrokes from a client to the active PTY or SSH channel.
func (m *Manager) WriteInput(sessionID, data string) {
	m.mu.RLock()
	sess, ok := m.sessions[sessionID]
	m.mu.RUnlock()
	if !ok {
		return
	}

	sess.mu.Lock()
	if sess.status != "connected" {
		sess.mu.Unlock()
		return
	}
	sess.lastActivityAt = time.Now().UTC().Format(time.RFC3339)
	sshStdin := sess.sshStdin
	ptmx := sess.ptmx
	pipeStdin := sess.pipeStdin
	sess.mu.Unlock()

	if sshStdin != nil {
		_, _ = io.WriteString(sshStdin, data)
	} else if ptmx != nil {
		_, _ = io.WriteString(ptmx, data)
	} else if pipeStdin != nil {
		_, _ = io.WriteString(pipeStdin, data)
	}
}

// Resize updates the terminal window dimensions on the underlying PTY or SSH session.
func (m *Manager) Resize(sessionID string, cols, rows int) {
	m.mu.RLock()
	sess, ok := m.sessions[sessionID]
	m.mu.RUnlock()
	if !ok {
		return
	}

	safeCols := clampInt(cols, 20, 320)
	safeRows := clampInt(rows, 8, 120)

	sess.mu.Lock()
	sess.cols = safeCols
	sess.rows = safeRows
	sshSess := sess.sshSession
	ptmx := sess.ptmx
	sess.mu.Unlock()

	if sshSess != nil {
		_ = sshSess.WindowChange(safeRows, safeCols)
	} else if ptmx != nil {
		_ = resizePTY(ptmx, safeCols, safeRows)
	}
}

func (m *Manager) teardownTransport(sess *managedSession) {
	sess.mu.Lock()
	sess.gen++
	cancel := sess.cancelTransport
	sshStdin := sess.sshStdin
	sshSess := sess.sshSession
	sshClient := sess.sshClient
	ptmx := sess.ptmx
	pipeStdin := sess.pipeStdin
	cmd := sess.cmd

	sess.cancelTransport = nil
	sess.sshStdin = nil
	sess.sshSession = nil
	sess.sshClient = nil
	sess.ptmx = nil
	sess.pipeStdin = nil
	sess.cmd = nil
	sess.mu.Unlock()

	if cancel != nil {
		cancel()
	}
	if sshStdin != nil {
		_ = sshStdin.Close()
	}
	if sshSess != nil {
		_ = sshSess.Close()
	}
	if sshClient != nil {
		_ = sshClient.Close()
	}
	if ptmx != nil {
		_ = ptmx.Close()
	}
	if pipeStdin != nil {
		_ = pipeStdin.Close()
	}
	if cmd != nil {
		killProcessGracefully(cmd)
	}
}

// ReconnectSession tears down the current transport and re-establishes the session.
func (m *Manager) ReconnectSession(sessionID string) (TerminalSessionInfo, error) {
	m.mu.RLock()
	sess, ok := m.sessions[sessionID]
	m.mu.RUnlock()
	if !ok {
		return TerminalSessionInfo{}, errors.New("会话不存在")
	}

	m.teardownTransport(sess)

	sess.mu.Lock()
	sess.status = "connecting"
	sess.errMsg = ""
	mode := sess.mode
	nodeID := sess.nodeID
	containerID := sess.containerID
	shellChoice := sess.shell
	profileID := sess.profileID
	sess.mu.Unlock()

	m.emitOutput(sess, "\r\n\x1b[36m[NetPulse] Reconnecting session...\x1b[0m\r\n")
	m.emitStatus(sess)

	switch {
	case mode == "local":
		m.startLocalProcess(sess, []string{detectLocalShell()})
	case mode == "docker_exec" && nodeID == "local" && containerID != "":
		if !dockerIDRe.MatchString(containerID) {
			sess.mu.Lock()
			sess.status = "error"
			sess.errMsg = "无效的容器 ID 或名称"
			sess.mu.Unlock()
			m.emitStatus(sess)
			break
		}
		argv := append([]string{"docker", "exec", "-it", containerID}, dockerShellArgv(shellChoice)...)
		m.startLocalProcess(sess, argv)
	case profileID != "":
		profile, found := m.store.GetSshProfile(profileID)
		if !found {
			sess.mu.Lock()
			sess.status = "error"
			sess.errMsg = "关联的 SSH 配置已被删除"
			sess.mu.Unlock()
			m.emitStatus(sess)
		} else {
			secrets := m.store.GetSshProfileSecrets(profile.ID)
			execCmd := ""
			if mode == "docker_exec" && containerID != "" {
				execCmd = remoteDockerExecCommand(containerID, shellChoice)
			}
			m.startSSHConnection(sess, sshDialParams{
				Host:                 profile.Host,
				Port:                 profile.Port,
				Username:             profile.Username,
				AuthType:             profile.AuthType,
				Password:             secrets.Password,
				PrivateKey:           secrets.PrivateKey,
				Passphrase:           secrets.Passphrase,
				KeepaliveIntervalSec: profile.KeepaliveIntervalSec,
			}, execCmd)
		}
	default:
		sess.mu.Lock()
		sess.status = "error"
		sess.errMsg = "临时 SSH 会话不支持自动重连，请重新建立连接或保存为配置"
		sess.mu.Unlock()
		m.emitStatus(sess)
	}

	return sess.snapshot(), nil
}

// TerminateSession forcefully closes a persistent session and disconnects all attached browsers.
func (m *Manager) TerminateSession(sessionID string) bool {
	m.mu.Lock()
	sess, ok := m.sessions[sessionID]
	if ok {
		delete(m.sessions, sessionID)
		nextOrder := make([]string, 0, len(m.order))
		for _, id := range m.order {
			if id != sessionID {
				nextOrder = append(nextOrder, id)
			}
		}
		m.order = nextOrder
	}
	m.mu.Unlock()
	if !ok {
		return false
	}

	sess.mu.Lock()
	sess.closedExplicitly = true
	sess.status = "closed"
	clients := snapshotClientsLocked(sess)
	sess.clients = make(map[*wsClient]struct{})
	sess.mu.Unlock()

	m.teardownTransport(sess)

	termPayload, _ := json.Marshal(map[string]any{
		"type":      "terminated",
		"sessionId": sessionID,
	})
	for _, c := range clients {
		_ = c.sendText(termPayload)
		c.closeNormal(websocket.CloseNormalClosure, "Session terminated")
	}
	return true
}

// CloseAll terminates every active terminal session during graceful server shutdown.
func (m *Manager) CloseAll() {
	m.mu.RLock()
	ids := make([]string, 0, len(m.sessions))
	for id := range m.sessions {
		ids = append(ids, id)
	}
	m.mu.RUnlock()

	for _, id := range ids {
		m.TerminateSession(id)
	}
}

// TestSshConnection performs a live SSH handshake and runs `uname -srm && hostname`.
func (m *Manager) TestSshConnection(parentCtx context.Context, cfg TestSshConfig) TestSshResult {
	started := time.Now()
	port := cfg.Port
	if port < 1 || port > 65535 {
		port = 22
	}
	if hostBadChar.MatchString(strings.TrimSpace(cfg.Host)) || hostBadChar.MatchString(strings.TrimSpace(cfg.Username)) {
		return TestSshResult{
			OK:        false,
			Error:     "主机地址或用户名包含非法空白字符",
			LatencyMs: time.Since(started).Milliseconds(),
		}
	}

	sshCfg, err := buildSSHClientConfig(sshDialParams{
		Host:                 cfg.Host,
		Port:                 port,
		Username:             cfg.Username,
		AuthType:             cfg.AuthType,
		Password:             cfg.Password,
		PrivateKey:           cfg.PrivateKey,
		Passphrase:           cfg.Passphrase,
		KeepaliveIntervalSec: 10,
	})
	if err != nil {
		return TestSshResult{
			OK:        false,
			Error:     err.Error(),
			LatencyMs: time.Since(started).Milliseconds(),
		}
	}
	sshCfg.Timeout = sshTestTimeout

	ctx, cancel := context.WithTimeout(parentCtx, sshTestTimeout)
	defer cancel()

	addr := net.JoinHostPort(strings.TrimSpace(cfg.Host), strconv.Itoa(port))
	client, err := dialSSHContext(ctx, addr, sshCfg)
	if err != nil {
		msg := err.Error()
		if errors.Is(ctx.Err(), context.DeadlineExceeded) {
			msg = "SSH 连接超时 (15s)"
		}
		return TestSshResult{
			OK:        false,
			Error:     msg,
			LatencyMs: time.Since(started).Milliseconds(),
		}
	}
	defer client.Close()

	sess, err := client.NewSession()
	if err != nil {
		return TestSshResult{
			OK:        true,
			Summary:   fmt.Sprintf("SSH 认证成功 (%s@%s:%d)", cfg.Username, cfg.Host, port),
			LatencyMs: time.Since(started).Milliseconds(),
		}
	}
	defer sess.Close()

	var stdout bytes.Buffer
	sess.Stdout = &stdout
	doneCh := make(chan error, 1)
	go func() {
		doneCh <- sess.Run("uname -srm && hostname")
	}()

	select {
	case runErr := <-doneCh:
		if runErr != nil {
			return TestSshResult{
				OK:        true,
				Summary:   fmt.Sprintf("SSH 认证成功 (%s@%s:%d)", cfg.Username, cfg.Host, port),
				LatencyMs: time.Since(started).Milliseconds(),
			}
		}
		fields := strings.Fields(stdout.String())
		summary := strings.Join(fields, " · ")
		if summary == "" {
			summary = fmt.Sprintf("SSH 连接成功 (%s@%s:%d)", cfg.Username, cfg.Host, port)
		}
		return TestSshResult{
			OK:        true,
			Summary:   summary,
			LatencyMs: time.Since(started).Milliseconds(),
		}
	case <-ctx.Done():
		_ = sess.Close()
		return TestSshResult{
			OK:        true,
			Summary:   fmt.Sprintf("SSH 认证成功 (%s@%s:%d)", cfg.Username, cfg.Host, port),
			LatencyMs: time.Since(started).Milliseconds(),
		}
	}
}

func detectLocalShell() string {
	for _, candidate := range []string{"/bin/bash", "/usr/bin/bash", "/bin/sh"} {
		if _, err := os.Stat(candidate); err == nil {
			return candidate
		}
	}
	return "/bin/sh"
}

func normalizePrivateKey(raw string) string {
	trimmed := strings.TrimSpace(strings.ReplaceAll(raw, "\r\n", "\n"))
	if trimmed == "" {
		return ""
	}
	return trimmed + "\n"
}

func normalizeShellChoice(shell string) string {
	switch strings.ToLower(strings.TrimSpace(shell)) {
	case "bash":
		return "bash"
	case "sh":
		return "sh"
	default:
		return "auto"
	}
}

func dockerShellArgv(choice string) []string {
	switch choice {
	case "bash":
		return []string{"/bin/bash"}
	case "sh":
		return []string{"/bin/sh"}
	default:
		return []string{"/bin/sh", "-c", "command -v bash >/dev/null 2>&1 && exec bash || exec sh"}
	}
}

func remoteDockerExecCommand(containerID, choice string) string {
	switch choice {
	case "bash":
		return fmt.Sprintf("docker exec -it %s /bin/bash", containerID)
	case "sh":
		return fmt.Sprintf("docker exec -it %s /bin/sh", containerID)
	default:
		return fmt.Sprintf("docker exec -it %s /bin/sh -c 'command -v bash >/dev/null 2>&1 && exec bash || exec sh'", containerID)
	}
}

func trimScrollbackUTF8(s string, maxBytes int) string {
	if len(s) <= maxBytes {
		return s
	}
	start := len(s) - maxBytes
	for start < len(s) && !utf8.RuneStart(s[start]) {
		start++
	}
	return s[start:]
}

func clampInt(v, lo, hi int) int {
	if v < lo {
		return lo
	}
	if v > hi {
		return hi
	}
	return v
}

func truncateStr(s string, n int) string {
	if len(s) <= n {
		return s
	}
	return s[:n]
}

func randomHex(nBytes int) string {
	b := make([]byte, nBytes)
	_, _ = rand.Read(b)
	return hex.EncodeToString(b)
}

func firstError(errs ...error) error {
	for _, err := range errs {
		if err != nil {
			return err
		}
	}
	return nil
}
