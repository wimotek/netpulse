package tlsmanager

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"
)

var validHostPattern = regexp.MustCompile(`^[a-zA-Z0-9._*-]{1,128}$`)

// SelfSignedOptions customizes pure-Go ECDSA P-256 self-signed certificate generation.
type SelfSignedOptions struct {
	CommonName string   `json:"commonName"`
	SANDomains []string `json:"sanDomains"`
	SANIPs     []string `json:"sanIps"`
	Days       int      `json:"days"`
}

// Status mirrors the frontend TLSStatus API contract.
type Status struct {
	Enabled             bool     `json:"enabled"`
	HasCert             bool     `json:"hasCert"`
	HTTPSEnabled        bool     `json:"httpsEnabled"`
	HTTPSListening      bool     `json:"httpsListening"`
	HTTPSPort           int      `json:"httpsPort"`
	Source              string   `json:"source"` // "mounted" | "self_signed" | "custom" | "none"
	CertDir             string   `json:"certDir"`
	CustomCertDir       string   `json:"customCertDir"`
	ActiveDir           string   `json:"activeDir"`
	CertPath            string   `json:"certPath,omitempty"`
	KeyPath             string   `json:"keyPath,omitempty"`
	Readable            bool     `json:"readable"`
	StagedFromReadOnly  bool     `json:"stagedFromReadOnly"`
	AutoSelfSigned      bool     `json:"autoSelfSigned"`
	Subject             string   `json:"subject,omitempty"`
	Issuer              string   `json:"issuer,omitempty"`
	SANList             []string `json:"sanList,omitempty"`
	ValidFrom           string   `json:"validFrom,omitempty"`
	ValidTo             string   `json:"validTo,omitempty"`
	DaysRemaining       int      `json:"daysRemaining,omitempty"`
	LastLoadedAt        string   `json:"lastLoadedAt,omitempty"`
	PermissionIssue     string   `json:"permissionIssue,omitempty"`
}

// Manager handles TLS certificate discovery, pure-Go self-signed generation, and zero-downtime hot reload.
type Manager struct {
	mu             sync.RWMutex
	httpsPort      int
	certDir        string
	stagedDir      string
	customCertDir  string
	certFileEnv    string
	keyFileEnv     string
	autoSelfSigned bool
	defaultCN      string
	defaultDays    int

	activeCert     atomic.Pointer[tls.Certificate]
	httpsListening atomic.Bool
	lastLoadedAt   string
}

// New creates a new TLS Manager. Zero external OpenSSL binary required.
func New(httpsPort int, dataDir, certDir, stagedDir, certFile, keyFile string, autoSelfSigned bool, defaultCN string, defaultDays int) *Manager {
	if defaultCN == "" {
		defaultCN = "netpulse.local"
	}
	if defaultDays < 30 || defaultDays > 3650 {
		defaultDays = 825
	}
	return &Manager{
		httpsPort:      httpsPort,
		certDir:        certDir,
		stagedDir:      stagedDir,
		customCertDir:  filepath.Join(dataDir, "certs"),
		certFileEnv:    certFile,
		keyFileEnv:     keyFile,
		autoSelfSigned: autoSelfSigned,
		defaultCN:      defaultCN,
		defaultDays:    defaultDays,
	}
}

// SetListening updates whether the HTTPS listener is actively bound.
func (m *Manager) SetListening(listening bool) {
	m.httpsListening.Store(listening)
}

// SetPort updates the active panel port reported in TLS status.
func (m *Manager) SetPort(port int) {
	if port < 1 || port > 65535 {
		return
	}
	m.mu.Lock()
	m.httpsPort = port
	m.mu.Unlock()
}

// CustomCertDir returns the writable directory where panel-managed HTTPS certificates live.
func (m *Manager) CustomCertDir() string {
	return m.customCertDir
}

// TLSConfig builds a hardened TLS 1.2+ config using atomic GetCertificate hot-reload.
func (m *Manager) TLSConfig() *tls.Config {
	return &tls.Config{
		MinVersion: tls.VersionTLS12,
		GetCertificate: func(_ *tls.ClientHelloInfo) (*tls.Certificate, error) {
			cert := m.activeCert.Load()
			if cert == nil {
				return nil, errors.New("no active TLS certificate loaded")
			}
			return cert, nil
		},
	}
}

// EnsureCertificate loads an existing mounted/custom cert or generates a persistent ECDSA P-256 self-signed cert.
func (m *Manager) EnsureCertificate() error {
	if err := m.Reload(); err == nil {
		return nil
	}
	if !m.autoSelfSigned {
		return errors.New("no readable TLS certificate found and TLS_AUTO_SELF_SIGNED=false")
	}
	if _, err := m.GenerateSelfSigned(SelfSignedOptions{
		CommonName: m.defaultCN,
		Days:       m.defaultDays,
	}); err != nil {
		return err
	}
	return m.Reload()
}

// Reload atomically swaps the active TLS certificate in memory without dropping active HTTPS connections.
func (m *Manager) Reload() error {
	_, _, _, certPath, keyPath := m.resolveSource()
	if certPath == "" || keyPath == "" {
		return errors.New("no certificate pair found")
	}
	pair, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return fmt.Errorf("load TLS key pair: %w", err)
	}
	m.activeCert.Store(&pair)
	m.mu.Lock()
	m.lastLoadedAt = time.Now().UTC().Format(time.RFC3339)
	m.mu.Unlock()
	return nil
}

// SaveCustomPair validates a PEM certificate and private key pair, saves them atomically
// to the writable custom cert directory, and hot-reloads the active TLS context.
func (m *Manager) SaveCustomPair(certPEM, keyPEM string) (Status, error) {
	certClean := strings.TrimSpace(certPEM)
	keyClean := strings.TrimSpace(keyPEM)
	if certClean == "" || keyClean == "" {
		return m.InspectStatus(), errors.New("证书链 (fullchain PEM) 与私钥 (privkey PEM) 不能为空")
	}
	pair, err := tls.X509KeyPair([]byte(certClean+"\n"), []byte(keyClean+"\n"))
	if err != nil {
		return m.InspectStatus(), fmt.Errorf("证书与私钥校验失败: %w", err)
	}

	targetDir := m.customCertDir
	if m.certDir != "" {
		if mkErr := os.MkdirAll(m.certDir, 0o700); mkErr == nil {
			probe := filepath.Join(m.certDir, ".write-probe")
			if wErr := os.WriteFile(probe, []byte("ok"), 0o600); wErr == nil {
				_ = os.Remove(probe)
				targetDir = m.certDir
			}
		}
	}
	if err := os.MkdirAll(targetDir, 0o700); err != nil {
		return m.InspectStatus(), err
	}
	certPath := filepath.Join(targetDir, "fullchain.pem")
	keyPath := filepath.Join(targetDir, "privkey.pem")
	tmpCert := certPath + ".tmp"
	tmpKey := keyPath + ".tmp"

	if err := os.WriteFile(tmpKey, []byte(keyClean+"\n"), 0o600); err != nil {
		return m.InspectStatus(), err
	}
	if err := os.WriteFile(tmpCert, []byte(certClean+"\n"), 0o644); err != nil {
		_ = os.Remove(tmpKey)
		return m.InspectStatus(), err
	}
	if err := os.Rename(tmpKey, keyPath); err != nil {
		_ = os.Remove(tmpKey)
		_ = os.Remove(tmpCert)
		return m.InspectStatus(), err
	}
	if err := os.Rename(tmpCert, certPath); err != nil {
		_ = os.Remove(tmpCert)
		return m.InspectStatus(), err
	}

	m.activeCert.Store(&pair)
	m.mu.Lock()
	m.lastLoadedAt = time.Now().UTC().Format(time.RFC3339)
	m.mu.Unlock()
	return m.InspectStatus(), nil
}

// GenerateSelfSigned generates a persistent ECDSA P-256 X.509 certificate in DATA_DIR/certs using Go stdlib.
func (m *Manager) GenerateSelfSigned(opts SelfSignedOptions) (Status, error) {
	cn := strings.TrimSpace(opts.CommonName)
	if cn == "" || !validHostPattern.MatchString(cn) {
		cn = "netpulse.local"
	}
	days := opts.Days
	if days < 30 {
		days = 30
	}
	if days > 3650 {
		days = 3650
	}

	dnsSet := map[string]struct{}{
		"localhost":     {},
		"netpulse.local": {},
	}
	if net.ParseIP(cn) == nil && validHostPattern.MatchString(cn) {
		dnsSet[cn] = struct{}{}
	}
	if host, err := os.Hostname(); err == nil {
		host = strings.TrimSpace(host)
		if host != "" && net.ParseIP(host) == nil && validHostPattern.MatchString(host) {
			dnsSet[host] = struct{}{}
		}
	}
	for _, d := range opts.SANDomains {
		clean := strings.TrimSpace(d)
		if clean != "" && net.ParseIP(clean) == nil && validHostPattern.MatchString(clean) {
			dnsSet[clean] = struct{}{}
		}
	}

	ipList := []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}
	seenIP := map[string]struct{}{"127.0.0.1": {}, "::1": {}}
	if parsed := net.ParseIP(cn); parsed != nil {
		if _, ok := seenIP[parsed.String()]; !ok {
			seenIP[parsed.String()] = struct{}{}
			ipList = append(ipList, parsed)
		}
	}
	for _, rawIP := range opts.SANIPs {
		if parsed := net.ParseIP(strings.TrimSpace(rawIP)); parsed != nil {
			if _, ok := seenIP[parsed.String()]; !ok {
				seenIP[parsed.String()] = struct{}{}
				ipList = append(ipList, parsed)
			}
		}
	}

	dnsNames := make([]string, 0, len(dnsSet))
	for d := range dnsSet {
		dnsNames = append(dnsNames, d)
	}

	privKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return m.InspectStatus(), err
	}
	serialLimit := new(big.Int).Lsh(big.NewInt(1), 128)
	serialNumber, err := rand.Int(rand.Reader, serialLimit)
	if err != nil {
		return m.InspectStatus(), err
	}

	now := time.Now().UTC()
	tmpl := &x509.Certificate{
		SerialNumber: serialNumber,
		Subject: pkix.Name{
			CommonName:   cn,
			Organization: []string{"NetPulse Console"},
		},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(time.Duration(days) * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageKeyEncipherment,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  false,
		DNSNames:              dnsNames,
		IPAddresses:           ipList,
	}

	derBytes, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &privKey.PublicKey, privKey)
	if err != nil {
		return m.InspectStatus(), err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(privKey)
	if err != nil {
		return m.InspectStatus(), err
	}

	if err := os.MkdirAll(m.customCertDir, 0o700); err != nil {
		return m.InspectStatus(), err
	}

	certPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: derBytes})
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})

	certPath := filepath.Join(m.customCertDir, "fullchain.pem")
	keyPath := filepath.Join(m.customCertDir, "privkey.pem")
	tmpCert := certPath + ".tmp"
	tmpKey := keyPath + ".tmp"

	if err := os.WriteFile(tmpKey, keyPEM, 0o600); err != nil {
		return m.InspectStatus(), err
	}
	if err := os.WriteFile(tmpCert, certPEM, 0o644); err != nil {
		_ = os.Remove(tmpKey)
		return m.InspectStatus(), err
	}
	if err := os.Rename(tmpKey, keyPath); err != nil {
		_ = os.Remove(tmpKey)
		_ = os.Remove(tmpCert)
		return m.InspectStatus(), err
	}
	if err := os.Rename(tmpCert, certPath); err != nil {
		_ = os.Remove(tmpCert)
		return m.InspectStatus(), err
	}

	_ = m.Reload()
	return m.InspectStatus(), nil
}

// InspectStatus returns full metadata about the currently active TLS certificate.
func (m *Manager) InspectStatus() Status {
	source, activeDir, staged, certPath, keyPath := m.resolveSource()

	m.mu.RLock()
	lastLoaded := m.lastLoadedAt
	livePort := m.httpsPort
	m.mu.RUnlock()

	listening := m.httpsListening.Load()
	hasFiles := certPath != "" && keyPath != ""
	st := Status{
		Enabled:            hasFiles,
		HasCert:            hasFiles,
		HTTPSEnabled:       listening,
		HTTPSListening:     listening,
		HTTPSPort:          livePort,
		Source:             source,
		CertDir:            m.certDir,
		CustomCertDir:      m.customCertDir,
		ActiveDir:          activeDir,
		CertPath:           certPath,
		KeyPath:            keyPath,
		StagedFromReadOnly: staged,
		AutoSelfSigned:     m.autoSelfSigned,
		LastLoadedAt:       lastLoaded,
	}

	if certPath == "" || keyPath == "" {
		return st
	}

	certBytes, err := os.ReadFile(certPath)
	if err != nil {
		st.PermissionIssue = err.Error()
		return st
	}
	if _, err := os.ReadFile(keyPath); err != nil {
		st.PermissionIssue = err.Error()
		return st
	}
	block, _ := pem.Decode(certBytes)
	if block == nil {
		st.PermissionIssue = "failed to decode PEM certificate"
		return st
	}
	parsed, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		st.PermissionIssue = err.Error()
		return st
	}

	st.Readable = true
	st.Subject = parsed.Subject.String()
	st.Issuer = parsed.Issuer.String()
	st.ValidFrom = parsed.NotBefore.UTC().Format(time.RFC3339)
	st.ValidTo = parsed.NotAfter.UTC().Format(time.RFC3339)
	st.DaysRemaining = int(time.Until(parsed.NotAfter).Hours() / 24)
	sanList := make([]string, 0, len(parsed.DNSNames)+len(parsed.IPAddresses))
	for _, d := range parsed.DNSNames {
		sanList = append(sanList, "DNS:"+d)
	}
	for _, ip := range parsed.IPAddresses {
		sanList = append(sanList, "IP:"+ip.String())
	}
	st.SANList = sanList
	return st
}

func (m *Manager) resolveSource() (source, activeDir string, staged bool, certPath, keyPath string) {
	if m.stagedDir != "" {
		if c, k := m.findPair(m.stagedDir); c != "" && k != "" {
			return "mounted", m.stagedDir, m.stagedDir != m.certDir, c, k
		}
	}
	if m.certDir != "" {
		if c, k := m.findPair(m.certDir); c != "" && k != "" {
			return "mounted", m.certDir, false, c, k
		}
	}
	if c, k := m.findPair(m.customCertDir); c != "" && k != "" {
		return "self_signed", m.customCertDir, false, c, k
	}
	return "none", m.customCertDir, false, "", ""
}

func (m *Manager) findPair(dir string) (string, string) {
	certCandidates := []string{
		m.certFileEnv,
		filepath.Join(dir, "fullchain.pem"),
		filepath.Join(dir, "cert.pem"),
		filepath.Join(dir, "server.crt"),
	}
	keyCandidates := []string{
		m.keyFileEnv,
		filepath.Join(dir, "privkey.pem"),
		filepath.Join(dir, "key.pem"),
		filepath.Join(dir, "server.key"),
	}
	var foundCert, foundKey string
	for _, p := range certCandidates {
		if p != "" {
			if info, err := os.Stat(p); err == nil && !info.IsDir() {
				foundCert = p
				break
			}
		}
	}
	for _, p := range keyCandidates {
		if p != "" {
			if info, err := os.Stat(p); err == nil && !info.IsDir() {
				foundKey = p
				break
			}
		}
	}
	return foundCert, foundKey
}
