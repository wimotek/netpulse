package crypto

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/base64"
	"encoding/hex"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"golang.org/x/crypto/scrypt"
)

var hex64Pattern = regexp.MustCompile(`^[0-9a-fA-F]{64}$`)

// KeyInfo describes where the active AES-256 master key was loaded from.
type KeyInfo struct {
	Source string `json:"source"` // "env" | "file" | "ephemeral"
	Path   string `json:"path,omitempty"`
}

// Manager provides Node.js-compatible AES-256-GCM encryption and scrypt password verification.
type Manager struct {
	mu      sync.RWMutex
	key     []byte
	keyInfo KeyInfo
}

// NewManager initializes the encryption key from envKey, DATA_DIR/.app.key, or a newly generated file.
func NewManager(dataDir, envKey string) *Manager {
	m := &Manager{}
	m.initKey(dataDir, strings.TrimSpace(envKey))
	return m
}

func (m *Manager) initKey(dataDir, envKey string) {
	if envKey != "" {
		if hex64Pattern.MatchString(envKey) {
			if raw, err := hex.DecodeString(envKey); err == nil && len(raw) == 32 {
				m.key = raw
				m.keyInfo = KeyInfo{Source: "env"}
				return
			}
		}
		sum := sha256.Sum256([]byte(envKey))
		m.key = sum[:]
		m.keyInfo = KeyInfo{Source: "env"}
		return
	}

	keyPath := filepath.Join(dataDir, ".app.key")
	if rawBytes, err := os.ReadFile(keyPath); err == nil {
		trimmed := strings.TrimSpace(string(rawBytes))
		if hex64Pattern.MatchString(trimmed) {
			if decoded, decErr := hex.DecodeString(trimmed); decErr == nil && len(decoded) == 32 {
				m.key = decoded
				m.keyInfo = KeyInfo{Source: "file", Path: keyPath}
				return
			}
		}
	}

	generated := make([]byte, 32)
	_, _ = rand.Read(generated)

	if err := os.MkdirAll(dataDir, 0o700); err == nil {
		tmpPath := fmt.Sprintf("%s.%s.tmp", keyPath, RandomHex(4))
		if writeErr := os.WriteFile(tmpPath, []byte(hex.EncodeToString(generated)+"\n"), 0o600); writeErr == nil {
			if renameErr := os.Rename(tmpPath, keyPath); renameErr == nil {
				m.key = generated
				m.keyInfo = KeyInfo{Source: "file", Path: keyPath}
				return
			}
			_ = os.Remove(tmpPath)
		}
	}

	m.key = generated
	m.keyInfo = KeyInfo{Source: "ephemeral"}
}

// Info returns metadata about the active encryption key source.
func (m *Manager) Info() KeyInfo {
	m.mu.RLock()
	defer m.mu.RUnlock()
	return m.keyInfo
}

// Encrypt encodes plaintext using AES-256-GCM in exact v1:<iv>:<tag>:<ciphertext> format compatible with Node.js.
func (m *Manager) Encrypt(plaintext string) (string, error) {
	if plaintext == "" {
		return "", nil
	}
	m.mu.RLock()
	key := m.key
	m.mu.RUnlock()

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	iv := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(iv); err != nil {
		return "", err
	}
	sealed := gcm.Seal(nil, iv, []byte(plaintext), nil)
	tagSize := gcm.Overhead()
	ciphertext := sealed[:len(sealed)-tagSize]
	tag := sealed[len(sealed)-tagSize:]

	return fmt.Sprintf(
		"v1:%s:%s:%s",
		base64.StdEncoding.EncodeToString(iv),
		base64.StdEncoding.EncodeToString(tag),
		base64.StdEncoding.EncodeToString(ciphertext),
	), nil
}

// Decrypt decodes v1:<iv>:<tag>:<ciphertext> encrypted secrets.
func (m *Manager) Decrypt(encoded string) (string, error) {
	if encoded == "" {
		return "", nil
	}
	parts := strings.Split(encoded, ":")
	if len(parts) != 4 || parts[0] != "v1" {
		return "", errors.New("unsupported ciphertext format")
	}
	iv, err := base64.StdEncoding.DecodeString(parts[1])
	if err != nil {
		return "", err
	}
	tag, err := base64.StdEncoding.DecodeString(parts[2])
	if err != nil {
		return "", err
	}
	ciphertext, err := base64.StdEncoding.DecodeString(parts[3])
	if err != nil {
		return "", err
	}

	m.mu.RLock()
	key := m.key
	m.mu.RUnlock()

	block, err := aes.NewCipher(key)
	if err != nil {
		return "", err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return "", err
	}
	if len(iv) != gcm.NonceSize() {
		return "", errors.New("invalid ciphertext nonce length")
	}
	if len(tag) != gcm.Overhead() {
		return "", errors.New("invalid ciphertext auth tag length")
	}
	combined := append(ciphertext, tag...)
	plain, err := gcm.Open(nil, iv, combined, nil)
	if err != nil {
		return "", err
	}
	return string(plain), nil
}

// HashPassword derives a Node.js-compatible scrypt hash (scrypt:<saltHex>:<keyHex>, N=16384, r=8, p=1, keyLen=64).
func HashPassword(password string) (string, error) {
	salt := RandomHex(16)
	derived, err := scrypt.Key([]byte(password), []byte(salt), 16384, 8, 1, 64)
	if err != nil {
		return "", err
	}
	return fmt.Sprintf("scrypt:%s:%s", salt, hex.EncodeToString(derived)), nil
}

// VerifyPassword checks password against a stored scrypt hash in constant time.
func VerifyPassword(password, storedHash string) bool {
	parts := strings.Split(storedHash, ":")
	if len(parts) != 3 || parts[0] != "scrypt" {
		return false
	}
	salt := parts[1]
	expected, err := hex.DecodeString(parts[2])
	if err != nil {
		return false
	}
	derived, err := scrypt.Key([]byte(password), []byte(salt), 16384, 8, 1, len(expected))
	if err != nil {
		return false
	}
	return subtle.ConstantTimeCompare(derived, expected) == 1
}

// SafeEqual performs constant-time string comparison.
func SafeEqual(a, b string) bool {
	return subtle.ConstantTimeCompare([]byte(a), []byte(b)) == 1
}

// HMACSign returns a hex-encoded HMAC-SHA256 signature keyed by the master encryption key.
func (m *Manager) HMACSign(message string) string {
	m.mu.RLock()
	key := m.key
	m.mu.RUnlock()
	mac := hmac.New(sha256.New, key)
	_, _ = mac.Write([]byte(message))
	return hex.EncodeToString(mac.Sum(nil))
}

// HMACVerify verifies a hex-encoded HMAC-SHA256 signature in constant time.
func (m *Manager) HMACVerify(message, signature string) bool {
	if signature == "" {
		return false
	}
	expected := m.HMACSign(message)
	return SafeEqual(expected, signature)
}

// GenerateToken returns a URL-safe base64 random token.
func GenerateToken(numBytes int) string {
	buf := make([]byte, numBytes)
	_, _ = rand.Read(buf)
	return base64.RawURLEncoding.EncodeToString(buf)
}

// RandomHex returns a random hex string of 2*numBytes characters.
func RandomHex(numBytes int) string {
	buf := make([]byte, numBytes)
	_, _ = rand.Read(buf)
	return hex.EncodeToString(buf)
}

// MaskSecret returns a safe redacted preview of a secret value.
func MaskSecret(secret string) string {
	clean := strings.TrimSpace(secret)
	if clean == "" {
		return ""
	}
	if len(clean) <= 4 {
		return "••••"
	}
	return "••••" + clean[len(clean)-4:]
}

// ValidateSafeExternalURL blocks non-HTTP(S) schemes, localhost, loopback, link-local, and private RFC1918/ULA IPs.
func ValidateSafeExternalURL(rawURL string) error {
	parsed, err := url.Parse(strings.TrimSpace(rawURL))
	if err != nil {
		return errors.New("invalid URL syntax")
	}
	if parsed.Scheme != "http" && parsed.Scheme != "https" {
		return errors.New("only http and https schemes are allowed")
	}
	host := strings.ToLower(strings.TrimSpace(parsed.Hostname()))
	if host == "" {
		return errors.New("missing URL host")
	}
	if portStr := parsed.Port(); portStr != "" {
		p := 0
		for i := 0; i < len(portStr); i++ {
			ch := portStr[i]
			if ch < '0' || ch > '9' {
				return errors.New("invalid URL port")
			}
			p = p*10 + int(ch-'0')
			if p > 65535 {
				return errors.New("URL port out of range (1-65535)")
			}
		}
		if p < 1 {
			return errors.New("URL port out of range (1-65535)")
		}
	}
	if host == "localhost" || strings.HasSuffix(host, ".local") || strings.HasSuffix(host, ".internal") {
		return errors.New("loopback and local hostnames are blocked")
	}
	if ip := net.ParseIP(host); ip != nil {
		if IsBlockedIP(ip) {
			return errors.New("private, loopback, or metadata IP addresses are blocked")
		}
	}
	return nil
}

// IsBlockedIP reports whether ip belongs to loopback, RFC1918 private, link-local, metadata, or CGNAT space.
func IsBlockedIP(ip net.IP) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsPrivate() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	// Block CGNAT 100.64.0.0/10
	if v4 := ip.To4(); v4 != nil && v4[0] == 100 && v4[1] >= 64 && v4[1] <= 127 {
		return true
	}
	return false
}

// IsMetadataOrUnsafeIP reports whether an IP must be blocked during outbound HTTP requests.
// When allowPrivateLAN is true (e.g. self-hosted private container registries), RFC1918 LAN IPs
// are permitted while cloud metadata, link-local, loopback, multicast, and unspecified IPs remain blocked.
func IsMetadataOrUnsafeIP(ip net.IP, allowPrivateLAN bool) bool {
	if ip == nil {
		return true
	}
	if ip.IsLoopback() || ip.IsLinkLocalUnicast() || ip.IsLinkLocalMulticast() || ip.IsUnspecified() || ip.IsMulticast() {
		return true
	}
	if !allowPrivateLAN {
		return IsBlockedIP(ip)
	}
	return false
}

// NewSafeHTTPClient builds an HTTP client with DNS-rebinding-safe dialing and validated redirects.
func NewSafeHTTPClient(timeout time.Duration, allowPrivateLAN bool) *http.Client {
	if timeout <= 0 {
		timeout = 10 * time.Second
	}
	dialer := &net.Dialer{Timeout: timeout, KeepAlive: 30 * time.Second}
	transport := &http.Transport{
		Proxy: nil,
		DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			host, port, err := net.SplitHostPort(addr)
			if err != nil {
				return nil, err
			}
			lowerHost := strings.ToLower(strings.TrimSpace(host))
			if lowerHost == "metadata.google.internal" || lowerHost == "metadata" {
				return nil, errors.New("outbound connection to cloud metadata host is blocked")
			}
			ips, err := net.DefaultResolver.LookupIPAddr(ctx, host)
			if err != nil || len(ips) == 0 {
				return nil, fmt.Errorf("DNS lookup failed for %s", host)
			}
			var allowed net.IP
			for _, ipAddr := range ips {
				if IsMetadataOrUnsafeIP(ipAddr.IP, allowPrivateLAN) {
					return nil, fmt.Errorf("outbound connection to restricted IP %s is blocked", ipAddr.IP.String())
				}
				if allowed == nil {
					allowed = ipAddr.IP
				}
			}
			return dialer.DialContext(ctx, network, net.JoinHostPort(allowed.String(), port))
		},
	}
	return &http.Client{
		Timeout:   timeout,
		Transport: transport,
		CheckRedirect: func(req *http.Request, via []*http.Request) error {
			if len(via) >= 5 {
				return errors.New("too many redirects")
			}
			if req.URL.Scheme != "http" && req.URL.Scheme != "https" {
				return errors.New("redirect to non-HTTP(S) scheme blocked")
			}
			if !allowPrivateLAN {
				if err := ValidateSafeExternalURL(req.URL.String()); err != nil {
					return err
				}
			}
			return nil
		},
	}
}
