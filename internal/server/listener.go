package server

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"net"
	"net/http"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/wimotek/netpulse/internal/tlsmanager"
)

// NetworkStatus describes the live single-port HTTP/HTTPS listener state.
type NetworkStatus struct {
	Host          string `json:"host"`
	Port          int    `json:"port"`
	HTTPSEnabled  bool   `json:"httpsEnabled"`
	HTTPSRedirect bool   `json:"httpsRedirect"`
	InContainer   bool   `json:"inContainer"`
}

// Manager runs a single-port HTTP/HTTPS multiplexed server supporting zero-downtime
// HTTPS toggling and runtime port hot-switching without restarting the process.
type Manager struct {
	host        string
	baseHandler http.Handler
	tlsMgr      *tlsmanager.Manager
	logger      *slog.Logger
	inContainer bool

	mu            sync.Mutex
	port          int
	httpsEnabled  atomic.Bool
	httpsRedirect atomic.Bool
	activeSrv     *http.Server
	activeMux     *muxListener
	closed        bool
}

// NewManager creates a single-port multiplexed HTTP/HTTPS server manager.
func NewManager(host string, initialPort int, httpsEnabled, httpsRedirect bool, handler http.Handler, tlsMgr *tlsmanager.Manager, logger *slog.Logger) *Manager {
	if strings.TrimSpace(host) == "" {
		host = "0.0.0.0"
	}
	if initialPort < 1 || initialPort > 65535 {
		initialPort = 3000
	}
	if logger == nil {
		logger = slog.Default()
	}
	m := &Manager{
		host:        host,
		baseHandler: handler,
		tlsMgr:      tlsMgr,
		logger:      logger,
		inContainer: detectInContainer(),
		port:        initialPort,
	}
	m.httpsEnabled.Store(httpsEnabled)
	m.httpsRedirect.Store(httpsRedirect)
	if tlsMgr != nil {
		tlsMgr.SetPort(initialPort)
		tlsMgr.SetListening(httpsEnabled)
	}
	return m
}

// Start binds the initial port and begins serving HTTP/HTTPS traffic.
func (m *Manager) Start() error {
	m.mu.Lock()
	defer m.mu.Unlock()
	if m.closed {
		return errors.New("server manager already closed")
	}
	if m.httpsEnabled.Load() && m.tlsMgr != nil {
		if err := m.tlsMgr.EnsureCertificate(); err != nil {
			m.logger.Warn("panel HTTPS disabled at boot because TLS certificate is unavailable", "error", err)
			m.httpsEnabled.Store(false)
			m.tlsMgr.SetListening(false)
		}
	}
	srv, muxLn, err := m.bindAndServeLocked(m.port)
	if err != nil {
		return err
	}
	m.activeSrv = srv
	m.activeMux = muxLn
	return nil
}

// Status returns the current live listener status.
func (m *Manager) Status() NetworkStatus {
	m.mu.Lock()
	p := m.port
	m.mu.Unlock()
	return NetworkStatus{
		Host:          m.host,
		Port:          p,
		HTTPSEnabled:  m.httpsEnabled.Load(),
		HTTPSRedirect: m.httpsRedirect.Load(),
		InContainer:   m.inContainer,
	}
}

// ApplyHTTPS atomically enables or disables HTTPS on the active shared port.
func (m *Manager) ApplyHTTPS(enabled, redirect bool) error {
	if enabled {
		if m.tlsMgr == nil {
			return errors.New("TLS manager unavailable")
		}
		if err := m.tlsMgr.EnsureCertificate(); err != nil {
			return fmt.Errorf("无法加载或生成 TLS 证书: %w", err)
		}
	}
	m.httpsEnabled.Store(enabled)
	m.httpsRedirect.Store(redirect)
	if m.tlsMgr != nil {
		m.tlsMgr.SetListening(enabled)
	}
	m.logger.Info("panel HTTPS state updated on shared port", "port", m.Status().Port, "httpsEnabled", enabled, "httpsRedirect", redirect)
	return nil
}

// SwitchPort binds a new TCP port first and gracefully retires the previous listener
// after a brief grace window so the current HTTP response completes cleanly.
func (m *Manager) SwitchPort(newPort int) error {
	if newPort < 1 || newPort > 65535 {
		return fmt.Errorf("端口号必须在 1-65535 之间（收到 %d）", newPort)
	}

	m.mu.Lock()
	if m.closed {
		m.mu.Unlock()
		return errors.New("server manager is shutting down")
	}
	if newPort == m.port && m.activeSrv != nil {
		m.mu.Unlock()
		return nil
	}

	newSrv, newMux, err := m.bindAndServeLocked(newPort)
	if err != nil {
		m.mu.Unlock()
		return err
	}

	oldSrv := m.activeSrv
	oldPort := m.port
	m.activeSrv = newSrv
	m.activeMux = newMux
	m.port = newPort
	if m.tlsMgr != nil {
		m.tlsMgr.SetPort(newPort)
	}
	m.mu.Unlock()

	m.logger.Info("panel listener hot-switched port", "oldPort", oldPort, "newPort", newPort, "httpsEnabled", m.httpsEnabled.Load())

	if oldSrv != nil {
		go func(srv *http.Server, p int) {
			// Allow the HTTP response confirming the port change to flush to the browser.
			time.Sleep(800 * time.Millisecond)
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			defer cancel()
			if err := srv.Shutdown(ctx); err != nil && !errors.Is(err, http.ErrServerClosed) {
				m.logger.Warn("graceful shutdown of previous listener returned error", "port", p, "error", err)
			} else {
				m.logger.Info("previous panel listener closed cleanly", "port", p)
			}
		}(oldSrv, oldPort)
	}
	return nil
}

// Shutdown gracefully stops the active HTTP/HTTPS server.
func (m *Manager) Shutdown(ctx context.Context) error {
	m.mu.Lock()
	m.closed = true
	srv := m.activeSrv
	m.activeSrv = nil
	m.activeMux = nil
	m.mu.Unlock()

	if m.tlsMgr != nil {
		m.tlsMgr.SetListening(false)
	}
	if srv != nil {
		return srv.Shutdown(ctx)
	}
	return nil
}

func (m *Manager) bindAndServeLocked(port int) (*http.Server, *muxListener, error) {
	addr := fmt.Sprintf("%s:%d", m.host, port)
	rawLn, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, nil, fmt.Errorf("无法监听端口 %d (%s): %w", port, addr, err)
	}

	muxLn := newMuxListener(rawLn, &m.httpsEnabled, m.tlsMgr)
	srv := &http.Server{
		Addr:              addr,
		Handler:           m.wrapRedirectHandler(m.baseHandler),
		ReadHeaderTimeout: 15 * time.Second,
		IdleTimeout:       120 * time.Second,
	}

	go func() {
		m.logger.Info("panel single-port listener started", "addr", addr, "httpsEnabled", m.httpsEnabled.Load())
		if serveErr := srv.Serve(muxLn); serveErr != nil && !errors.Is(serveErr, http.ErrServerClosed) {
			m.logger.Error("panel listener exited unexpectedly", "addr", addr, "error", serveErr)
		}
	}()

	return srv, muxLn, nil
}

// wrapRedirectHandler redirects direct plain-HTTP requests to HTTPS on the SAME port
// when panel HTTPS + auto-redirect are enabled, while exempting healthchecks and outer reverse proxies.
func (m *Manager) wrapRedirectHandler(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if m.httpsEnabled.Load() && m.httpsRedirect.Load() && r.TLS == nil {
			// Always allow local healthcheck endpoint over HTTP
			if r.URL.Path == "/api/health" {
				next.ServeHTTP(w, r)
				return
			}
			// If an outer reverse proxy (OpenResty/Nginx/Caddy/Cloudflare) already terminated TLS,
			// do not redirect loop back to HTTPS.
			xfp := strings.ToLower(strings.TrimSpace(strings.Split(r.Header.Get("X-Forwarded-Proto"), ",")[0]))
			if xfp == "https" {
				next.ServeHTTP(w, r)
				return
			}
			host := strings.TrimSpace(r.Host)
			if host == "" {
				m.mu.Lock()
				p := m.port
				m.mu.Unlock()
				host = fmt.Sprintf("127.0.0.1:%d", p)
			}
			target := "https://" + host + r.URL.RequestURI()
			http.Redirect(w, r, target, http.StatusTemporaryRedirect)
			return
		}
		next.ServeHTTP(w, r)
	})
}

func detectInContainer() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		return true
	}
	if raw, err := os.ReadFile("/proc/1/cgroup"); err == nil {
		s := strings.ToLower(string(raw))
		if strings.Contains(s, "docker") || strings.Contains(s, "containerd") || strings.Contains(s, "kubepods") || strings.Contains(s, "podman") {
			return true
		}
	}
	return false
}

// muxListener peeks the first byte of each accepted TCP connection without head-of-line blocking:
// byte 0x16 (TLS ClientHello) is wrapped in tls.Server using hot-reloaded certs;
// all other traffic is passed through as plain HTTP on the exact same port.
type muxListener struct {
	base         net.Listener
	httpsEnabled *atomic.Bool
	tlsMgr       *tlsmanager.Manager

	connCh  chan net.Conn
	errCh   chan error
	closeCh chan struct{}
	once    sync.Once
}

func newMuxListener(base net.Listener, httpsEnabled *atomic.Bool, tlsMgr *tlsmanager.Manager) *muxListener {
	ml := &muxListener{
		base:         base,
		httpsEnabled: httpsEnabled,
		tlsMgr:       tlsMgr,
		connCh:       make(chan net.Conn, 128),
		errCh:        make(chan error, 1),
		closeCh:      make(chan struct{}),
	}
	go ml.acceptLoop()
	return ml
}

func (l *muxListener) acceptLoop() {
	for {
		rawConn, err := l.base.Accept()
		if err != nil {
			select {
			case <-l.closeCh:
				return
			default:
			}
			var netErr net.Error
			if errors.As(err, &netErr) && netErr.Timeout() {
				continue
			}
			select {
			case l.errCh <- err:
			default:
			}
			return
		}

		// Fast path: HTTPS is disabled -> pass straight through without peeking
		if !l.httpsEnabled.Load() || l.tlsMgr == nil {
			l.deliver(rawConn)
			continue
		}

		// Peek first byte asynchronously so a slow/idle TCP peer cannot stall Accept()
		go l.sniffAndDeliver(rawConn)
	}
}

func (l *muxListener) sniffAndDeliver(rawConn net.Conn) {
	_ = rawConn.SetReadDeadline(time.Now().Add(5 * time.Second))
	var first [1]byte
	n, err := rawConn.Read(first[:])
	_ = rawConn.SetReadDeadline(time.Time{})
	if err != nil || n == 0 {
		_ = rawConn.Close()
		return
	}

	pc := &peekConn{
		Conn:      rawConn,
		firstByte: first[0],
		unread:    true,
	}

	var out net.Conn = pc
	// 0x16 = TLS Handshake record (ClientHello)
	if first[0] == 0x16 && l.httpsEnabled.Load() && l.tlsMgr != nil {
		out = tls.Server(pc, l.tlsMgr.TLSConfig())
	}
	l.deliver(out)
}

func (l *muxListener) deliver(c net.Conn) {
	select {
	case l.connCh <- c:
	case <-l.closeCh:
		_ = c.Close()
	}
}

func (l *muxListener) Accept() (net.Conn, error) {
	select {
	case c := <-l.connCh:
		return c, nil
	case err := <-l.errCh:
		return nil, err
	case <-l.closeCh:
		return nil, net.ErrClosed
	}
}

func (l *muxListener) Close() error {
	var err error
	l.once.Do(func() {
		close(l.closeCh)
		err = l.base.Close()
		for {
			select {
			case c := <-l.connCh:
				_ = c.Close()
			default:
				return
			}
		}
	})
	return err
}

func (l *muxListener) Addr() net.Addr {
	return l.base.Addr()
}

type peekConn struct {
	net.Conn
	firstByte byte
	unread    bool
}

func (c *peekConn) Read(p []byte) (int, error) {
	if len(p) == 0 {
		return 0, nil
	}
	if c.unread {
		p[0] = c.firstByte
		c.unread = false
		return 1, nil
	}
	n, err := c.Conn.Read(p)
	if err != nil && errors.Is(err, io.EOF) {
		return n, io.EOF
	}
	return n, err
}
