package config

import (
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
)

// Config holds validated runtime configuration loaded from environment variables.
type Config struct {
	Host                string
	HTTPPort            int  // Primary panel port (default 3000; shares HTTP & HTTPS on one port)
	HTTPSPort           int  // Optional legacy extra HTTPS port (default 0 = single-port mode)
	PanelHTTPS          bool // Optional boot override from PANEL_HTTPS env
	PanelHTTPSSet       bool
	DataDir             string
	TLSCertDir          string
	TLSStagedDir        string
	TLSCertFile         string
	TLSKeyFile          string
	TLSAutoSelfSigned   bool
	TLSSelfSignedCN     string
	TLSSelfSignedDays   int
	AdminUsername       string
	AdminPassword       string
	AppEncryptionKey    string
	AuditMaxSizeBytes   int64
	SecurityEntrance    string
	SecurityEntranceSet bool
}

// ParsePortSetting parses port env vars, supporting 0 / false / off / disabled to close the port.
func ParsePortSetting(raw string, defaultPort int) (int, error) {
	v := strings.TrimSpace(strings.ToLower(raw))
	if v == "" {
		return defaultPort, nil
	}
	switch v {
	case "0", "false", "off", "disabled":
		return 0, nil
	}
	p, err := strconv.Atoi(v)
	if err != nil || p < 1 || p > 65535 {
		return 0, fmt.Errorf("invalid port %q: must be 1-65535 or 0/false/off/disabled", raw)
	}
	return p, nil
}

// Load reads and validates configuration from environment variables.
func Load() (*Config, error) {
	host := strings.TrimSpace(os.Getenv("HOST"))
	if host == "" {
		host = "0.0.0.0"
	}

	rawHTTP := os.Getenv("HTTP_PORT")
	if strings.TrimSpace(rawHTTP) == "" {
		rawHTTP = os.Getenv("PORT")
	}
	httpPort, err := ParsePortSetting(rawHTTP, 3000)
	if err != nil {
		return nil, fmt.Errorf("HTTP_PORT/PORT: %w", err)
	}

	// Default 0 = single-port mode (HTTP & HTTPS share PORT).
	// Users can still set HTTPS_PORT explicitly if they want a legacy extra port.
	httpsPort, err := ParsePortSetting(os.Getenv("HTTPS_PORT"), 0)
	if err != nil {
		return nil, fmt.Errorf("HTTPS_PORT: %w", err)
	}

	if httpPort <= 0 && httpsPort <= 0 {
		return nil, errors.New("both PORT/HTTP_PORT and HTTPS_PORT are disabled; enable at least one port (1-65535)")
	}
	if httpPort <= 0 && httpsPort > 0 {
		httpPort = httpsPort
		httpsPort = 0
	}

	panelHTTPSRaw, panelHTTPSSet := os.LookupEnv("PANEL_HTTPS")
	panelHTTPS := false
	switch strings.ToLower(strings.TrimSpace(panelHTTPSRaw)) {
	case "1", "true", "yes", "on":
		panelHTTPS = true
	}

	dataDir := resolveWritableDataDir(strings.TrimSpace(os.Getenv("DATA_DIR")))

	tlsCertDir := strings.TrimSpace(os.Getenv("TLS_CERT_DIR"))
	if tlsCertDir == "" {
		tlsCertDir = "/opt/netpulse/certs"
	}

	autoSelfSigned := strings.ToLower(strings.TrimSpace(os.Getenv("TLS_AUTO_SELF_SIGNED"))) != "false"

	selfSignedCN := strings.TrimSpace(os.Getenv("TLS_SELF_SIGNED_CN"))
	switch strings.ToLower(selfSignedCN) {
	case "", "true", "false", "1", "0", "yes", "no":
		selfSignedCN = "netpulse.local"
	}

	selfSignedDays := 825
	if rawDays := strings.TrimSpace(os.Getenv("TLS_SELF_SIGNED_DAYS")); rawDays != "" {
		if parsed, convErr := strconv.Atoi(rawDays); convErr == nil && parsed >= 30 && parsed <= 3650 {
			selfSignedDays = parsed
		}
	}

	auditMax := int64(5 * 1024 * 1024)
	if rawMax := strings.TrimSpace(os.Getenv("AUDIT_MAX_SIZE_BYTES")); rawMax != "" {
		if parsed, convErr := strconv.ParseInt(rawMax, 10, 64); convErr == nil && parsed >= 65536 {
			auditMax = parsed
		}
	}

	secEntranceRaw, secEntranceSet := os.LookupEnv("SECURITY_ENTRANCE")
	secEntrance := strings.Trim(strings.TrimSpace(secEntranceRaw), "/")
	switch strings.ToLower(secEntrance) {
	case "off", "false", "none", "disabled":
		secEntrance = ""
	}

	return &Config{
		Host:                host,
		HTTPPort:            httpPort,
		HTTPSPort:           httpsPort,
		PanelHTTPS:          panelHTTPS,
		PanelHTTPSSet:       panelHTTPSSet,
		DataDir:             dataDir,
		TLSCertDir:          tlsCertDir,
		TLSStagedDir:        strings.TrimSpace(os.Getenv("TLS_STAGED_DIR")),
		TLSCertFile:         strings.TrimSpace(os.Getenv("TLS_CERT_FILE")),
		TLSKeyFile:          strings.TrimSpace(os.Getenv("TLS_KEY_FILE")),
		TLSAutoSelfSigned:   autoSelfSigned,
		TLSSelfSignedCN:     selfSignedCN,
		TLSSelfSignedDays:   selfSignedDays,
		AdminUsername:       strings.TrimSpace(os.Getenv("ADMIN_USERNAME")),
		AdminPassword:       os.Getenv("ADMIN_PASSWORD"),
		AppEncryptionKey:    strings.TrimSpace(os.Getenv("APP_ENCRYPTION_KEY")),
		AuditMaxSizeBytes:   auditMax,
		SecurityEntrance:    secEntrance,
		SecurityEntranceSet: secEntranceSet,
	}, nil
}

func resolveWritableDataDir(configured string) string {
	candidates := make([]string, 0, 4)
	if configured != "" {
		if abs, err := filepath.Abs(configured); err == nil {
			candidates = append(candidates, abs)
		}
	}
	candidates = append(candidates, "/opt/netpulse/data")
	if abs, err := filepath.Abs("./data"); err == nil {
		candidates = append(candidates, abs)
	}
	candidates = append(candidates, filepath.Join(os.TempDir(), "netpulse-data"))

	for _, dir := range candidates {
		if err := os.MkdirAll(dir, 0o700); err != nil {
			continue
		}
		probe := filepath.Join(dir, ".write-test")
		if err := os.WriteFile(probe, []byte("ok"), 0o600); err == nil {
			_ = os.Remove(probe)
			return dir
		}
	}
	return filepath.Join(os.TempDir(), "netpulse-data")
}
