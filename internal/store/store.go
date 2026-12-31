package store

import (
	"bufio"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
)

var validSecurityEntranceRe = regexp.MustCompile(`^[A-Za-z0-9_-]{4,64}$`)

var reservedEntrancePaths = map[string]struct{}{
	"api":      {},
	"ws":       {},
	"auth":     {},
	"assets":   {},
	"callback": {},
	"login":    {},
	"logout":   {},
	"health":   {},
	"static":   {},
	"public":   {},
	"favicon":  {},
}

// NormalizeSecurityEntrance validates and normalizes a Security Entrance path segment.
// Empty string disables the security entrance.
func NormalizeSecurityEntrance(raw string) (string, error) {
	cleaned := strings.Trim(strings.TrimSpace(raw), "/")
	if cleaned == "" {
		return "", nil
	}
	if !validSecurityEntranceRe.MatchString(cleaned) {
		return "", errors.New("安全入口须为 4-64 位字母、数字、下划线或连字符（不能包含斜杠或空格）")
	}
	if _, reserved := reservedEntrancePaths[strings.ToLower(cleaned)]; reserved {
		return "", fmt.Errorf("安全入口 %q 为系统保留路径，请更换其他名称", cleaned)
	}
	return cleaned, nil
}

// SecurityConfig controls login hardening, rate limits, sessions, security entrance, Turnstile, and audit log caps.
type SecurityConfig struct {
	CaptchaDifficulty        string `json:"captchaDifficulty"`
	PowDifficulty            int    `json:"powDifficulty"`
	RequireSliderVerify      bool   `json:"requireSliderVerify"`
	MinFormDwellMs           int    `json:"minFormDwellMs"`
	MaxLoginAttempts         int    `json:"maxLoginAttempts"`
	LockoutMinutes           int    `json:"lockoutMinutes"`
	RateLimitWindowSec       int    `json:"rateLimitWindowSeconds"`
	RateLimitMaxRequests     int    `json:"rateLimitMaxRequests"`
	SessionTimeoutMinutes    int    `json:"sessionTimeoutMinutes"`
	MaxAuditSizeBytes        int64  `json:"maxAuditSizeBytes"`
	SecurityEntrance         string `json:"securityEntrance"`
	TurnstileEnabled         bool   `json:"turnstileEnabled"`
	TurnstileSiteKey         string `json:"turnstileSiteKey,omitempty"`
	TurnstileSecretEncrypted string `json:"turnstileSecretEncrypted,omitempty"`
	TurnstileSecretPreview   string `json:"turnstileSecretPreview,omitempty"`
	TurnstileTheme           string `json:"turnstileTheme,omitempty"` // auto | light | dark
	TurnstileMode            string `json:"turnstileMode,omitempty"`  // always | after_failures
	HumanVerifyMode          string `json:"humanVerifyMode,omitempty"` // captcha | turnstile | both
	PanelPort                int    `json:"panelPort,omitempty"`       // 0 = inherit PORT env (default 3000)
	PanelHTTPSEnabled        bool   `json:"panelHttpsEnabled"`         // default false
	PanelHTTPSRedirect       *bool  `json:"panelHttpsRedirect,omitempty"` // nil/true = redirect HTTP->HTTPS on shared port
}

// SecurityConfigPublic redacts the encrypted Turnstile secret before sending to API clients.
type SecurityConfigPublic struct {
	CaptchaDifficulty      string `json:"captchaDifficulty"`
	PowDifficulty          int    `json:"powDifficulty"`
	RequireSliderVerify    bool   `json:"requireSliderVerify"`
	MinFormDwellMs         int    `json:"minFormDwellMs"`
	MaxLoginAttempts       int    `json:"maxLoginAttempts"`
	LockoutMinutes         int    `json:"lockoutMinutes"`
	RateLimitWindowSec     int    `json:"rateLimitWindowSeconds"`
	RateLimitMaxRequests   int    `json:"rateLimitMaxRequests"`
	SessionTimeoutMinutes  int    `json:"sessionTimeoutMinutes"`
	MaxAuditSizeBytes      int64  `json:"maxAuditSizeBytes"`
	SecurityEntrance       string `json:"securityEntrance"`
	TurnstileEnabled       bool   `json:"turnstileEnabled"`
	TurnstileSiteKey       string `json:"turnstileSiteKey,omitempty"`
	HasTurnstileSecret     bool   `json:"hasTurnstileSecret"`
	TurnstileSecretPreview string `json:"turnstileSecretPreview,omitempty"`
	TurnstileTheme         string `json:"turnstileTheme,omitempty"`
	TurnstileMode          string `json:"turnstileMode,omitempty"`
	HumanVerifyMode        string `json:"humanVerifyMode,omitempty"`
	PanelPort              int    `json:"panelPort,omitempty"`
	PanelHTTPSEnabled      bool   `json:"panelHttpsEnabled"`
	PanelHTTPSRedirect     bool   `json:"panelHttpsRedirect"`
}

func (c SecurityConfig) EffectivePanelHTTPSRedirect() bool {
	if c.PanelHTTPSRedirect == nil {
		return true
	}
	return *c.PanelHTTPSRedirect
}

func (c SecurityConfig) ToPublic() SecurityConfigPublic {
	theme := c.TurnstileTheme
	if theme == "" {
		theme = "auto"
	}
	mode := c.TurnstileMode
	if mode == "" {
		mode = "always"
	}
	verifyMode := c.HumanVerifyMode
	if verifyMode != "captcha" && verifyMode != "turnstile" && verifyMode != "both" {
		if c.TurnstileEnabled && strings.TrimSpace(c.TurnstileSiteKey) != "" && c.TurnstileSecretEncrypted != "" {
			verifyMode = "turnstile"
		} else {
			verifyMode = "captcha"
		}
	}
	return SecurityConfigPublic{
		CaptchaDifficulty:      c.CaptchaDifficulty,
		PowDifficulty:          c.PowDifficulty,
		RequireSliderVerify:    c.RequireSliderVerify,
		MinFormDwellMs:         c.MinFormDwellMs,
		MaxLoginAttempts:       c.MaxLoginAttempts,
		LockoutMinutes:         c.LockoutMinutes,
		RateLimitWindowSec:     c.RateLimitWindowSec,
		RateLimitMaxRequests:   c.RateLimitMaxRequests,
		SessionTimeoutMinutes:  c.SessionTimeoutMinutes,
		MaxAuditSizeBytes:      c.MaxAuditSizeBytes,
		SecurityEntrance:       c.SecurityEntrance,
		TurnstileEnabled:       c.TurnstileEnabled,
		TurnstileSiteKey:       c.TurnstileSiteKey,
		HasTurnstileSecret:     c.TurnstileSecretEncrypted != "",
		TurnstileSecretPreview: c.TurnstileSecretPreview,
		TurnstileTheme:         theme,
		TurnstileMode:          mode,
		HumanVerifyMode:        verifyMode,
		PanelPort:              c.PanelPort,
		PanelHTTPSEnabled:      c.PanelHTTPSEnabled,
		PanelHTTPSRedirect:     c.EffectivePanelHTTPSRedirect(),
	}
}

// EffectiveHumanVerifyMode returns the active anti-bot mode, safely falling back to "captcha"
// when "turnstile" is selected without complete Turnstile Site Key / Secret Key configuration.
func (c SecurityConfig) EffectiveHumanVerifyMode() string {
	turnstileReady := strings.TrimSpace(c.TurnstileSiteKey) != "" && c.TurnstileSecretEncrypted != ""
	switch c.HumanVerifyMode {
	case "turnstile":
		if turnstileReady {
			return "turnstile"
		}
		return "captcha"
	case "both":
		if turnstileReady {
			return "both"
		}
		return "captcha"
	case "captcha":
		return "captcha"
	default:
		if c.TurnstileEnabled && turnstileReady {
			return "turnstile"
		}
		return "captcha"
	}
}

// AdminCredentials holds the primary administrator scrypt hash and optional profile fields.
type AdminCredentials struct {
	Username      string `json:"username"`
	Email         string `json:"email,omitempty"`
	DisplayName   string `json:"displayName,omitempty"`
	EmailVerified bool   `json:"emailVerified,omitempty"`
	LastLoginAt   string `json:"lastLoginAt,omitempty"`
	PasswordHash  string `json:"passwordHash"`
	UpdatedAt     string `json:"updatedAt"`
}

// AuditLogEntry represents one NDJSON line in audit.ndjson.
type AuditLogEntry struct {
	ID        string `json:"id"`
	Timestamp string `json:"timestamp"`
	Category  string `json:"category"`
	Severity  string `json:"severity"`
	Action    string `json:"action"`
	Actor     string `json:"actor"`
	IP        string `json:"ip"`
	Target    string `json:"target,omitempty"`
	Details   string `json:"details"`
}

// AuditStats reports audit.ndjson storage usage and auto-prune telemetry.
type AuditStats struct {
	FileSizeBytes int64  `json:"fileSizeBytes"`
	MaxSizeBytes  int64  `json:"maxSizeBytes"`
	TotalEntries  int    `json:"totalEntries"`
	PruneCount    int    `json:"pruneCount"`
	LastPrunedAt  string `json:"lastPrunedAt,omitempty"`
}

// SessionRecord persists active sessions across restarts in sessions.json.
type SessionRecord struct {
	Token       string `json:"token"`
	UserID      string `json:"userId,omitempty"`
	Username    string `json:"username"`
	Email       string `json:"email,omitempty"`
	Role        string `json:"role,omitempty"`
	IP          string `json:"ip"`
	CreatedAt   int64  `json:"createdAt"`
	ExpiresAt   int64  `json:"expiresAt"`
	LoginMethod string `json:"loginMethod,omitempty"`
}

// AppState preserves full JSON compatibility with the Node.js state.json schema.
// Unknown/future Batch 4-6 top-level arrays are preserved losslessly via Extras.
type AppState struct {
	Admin            *AdminCredentials          `json:"admin,omitempty"`
	Security         SecurityConfig             `json:"security"`
	AuditPruneCount  int                        `json:"auditPruneCount"`
	LastPrunedAt     string                     `json:"lastPrunedAt,omitempty"`
	DnsProviders     []StoredDnsProvider        `json:"dnsProviders"`
	DnsRules         []DnsSyncRule              `json:"dnsRules"`
	DnsRecords       []ManagedDnsRecord         `json:"dnsRecords"`
	ManagedDomains   []ManagedDomain            `json:"managedDomains"`
	DnsPullPolicy    DnsPullPolicy              `json:"dnsPullPolicy"`
	DnsPullPolicies  map[string]DnsPullPolicy   `json:"dnsPullPolicies"`
	DnsPullSnapshots []DnsPullSnapshot          `json:"dnsPullSnapshots"`
	OciProfiles      []StoredOciProfile         `json:"ociProfiles"`
	OciSniperTasks   []StoredOciSniperTask      `json:"ociSniperTasks"`
	CloudAccounts    []StoredCloudAccount       `json:"cloudAccounts"`
	CloudHosts       []StoredCloudHost          `json:"cloudHosts"`
	ManagedIPs            []ManagedIPRecord               `json:"managedIps"`
	SshProfiles           []StoredSshProfile              `json:"sshProfiles"`
	SshKeys               []StoredSshKey                  `json:"sshKeys"`
	PanelStacks           []PanelComposeStack             `json:"panelStacks"`
	PanelOpenRestyConfigs map[string]PanelOpenRestyConfig `json:"panelOpenRestyConfigs"`
	PanelWebsites         []PanelWebsite                  `json:"panelWebsites"`
	PanelWebsiteGroups    []PanelWebsiteGroup             `json:"panelWebsiteGroups"`
	PanelWebsiteSnapshots []PanelWebsiteSnapshot          `json:"panelWebsiteSnapshots"`
	PanelWebsiteBackups   []PanelWebsiteBackup            `json:"panelWebsiteBackups"`
	PanelRuntimes         []PanelRuntimeEnvironment       `json:"panelRuntimes"`
	PanelContainerPrefs   map[string]PanelContainerPrefs  `json:"panelContainerPrefs"`
	DockerRepos           []StoredDockerRepo              `json:"dockerRepos"`
	ComposeTemplates      []ComposeTemplate               `json:"composeTemplates"`
	DockerSettings        map[string]DockerDaemonSettings `json:"dockerSettings"`
	Databases             []StoredDatabaseInstance        `json:"databases"`
	AcmeAccounts          []StoredAcmeAccount             `json:"acmeAccounts"`
	SslCertificates       []StoredSslCertificate          `json:"sslCertificates"`
	BackupArchives        []BackupArchiveRecord           `json:"backupArchives"`
	LocalUsers            []StoredLocalUser               `json:"localUsers"`
	PasswordResetTokens   []PasswordResetToken            `json:"passwordResetTokens"`
	RedisConfig           StoredRedisConfig               `json:"redisConfig"`
	OAuthProviders        []StoredOAuthProviderConfig     `json:"oauthProviders"`
	BoundOAuthAccounts    []BoundOAuthAccount             `json:"boundOAuthAccounts"`
	Monitors              []MonitorTarget                 `json:"monitors"`
	NotificationChannels  []StoredNotificationChannel     `json:"notificationChannels"`
	EventRules            []SystemEventRule               `json:"eventRules"`
	EventHistory          []SystemEventRecord             `json:"eventHistory"`
	BackupSchedules       []BackupSchedule                `json:"backupSchedules"`
	BackupSettings        BackupSettings                  `json:"backupSettings"`
	McpTokens             []StoredMcpToken                `json:"mcpTokens"`
	McpAccessLogs         []McpAccessLog                  `json:"mcpAccessLogs"`
	CronJobs              []CronJob                       `json:"cronJobs"`
	SMTPConfig            StoredSMTPConfig                `json:"smtpConfig"`
	AppStoreSettings      AppStoreSettings                `json:"appStoreSettings"`
	InstalledApps         []InstalledAppRecord            `json:"installedApps"`
	Extras                map[string]json.RawMessage      `json:"-"`
}

// AdminInitSummary reports how the administrator account was initialized.
type AdminInitSummary struct {
	Mode             string
	Username         string
	GeneratedInitial string
}

// Store provides thread-safe atomic persistence backed by SQLite3 WAL, MySQL, or legacy atomic JSON files.
type Store struct {
	mu               sync.RWMutex
	crypto           *crypto.Manager
	dataDir          string
	statePath        string
	sessionPath      string
	auditPath        string
	dbCfg            DBConfig
	sql              *sqlBackend
	lastSnapshotAt   string
	lastSnapshotFile string
	state            AppState
	sessions         map[string]SessionRecord
	adminInit        AdminInitSummary
}

func defaultSecurityConfig(maxAuditBytes int64) SecurityConfig {
	if maxAuditBytes < 65536 {
		maxAuditBytes = 5 * 1024 * 1024
	}
	return SecurityConfig{
		CaptchaDifficulty:     "high",
		PowDifficulty:         3,
		RequireSliderVerify:   true,
		MinFormDwellMs:        800,
		MaxLoginAttempts:      5,
		LockoutMinutes:        15,
		RateLimitWindowSec:    60,
		RateLimitMaxRequests:  30,
		SessionTimeoutMinutes: 720,
		MaxAuditSizeBytes:     maxAuditBytes,
		HumanVerifyMode:       "captcha",
	}
}

// Open initializes the store from dataDir using DB_DRIVER/DB_DSN env vars (default sqlite WAL).
func Open(dataDir, envAdminUser, envAdminPass string, maxAuditBytes int64, cm *crypto.Manager) (*Store, error) {
	return OpenWithConfig(dataDir, envAdminUser, envAdminPass, maxAuditBytes, cm, DefaultDBConfigFromEnv(dataDir))
}

// OpenWithConfig initializes the store with explicit dual-mode DB configuration (sqlite | mysql | json).
func OpenWithConfig(dataDir, envAdminUser, envAdminPass string, maxAuditBytes int64, cm *crypto.Manager, dbCfg DBConfig) (*Store, error) {
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, err
	}
	dbCfg = normalizeDBConfig(dataDir, dbCfg)

	s := &Store{
		crypto:      cm,
		dataDir:     dataDir,
		statePath:   filepath.Join(dataDir, "state.json"),
		sessionPath: filepath.Join(dataDir, "sessions.json"),
		auditPath:   filepath.Join(dataDir, "audit.ndjson"),
		dbCfg:       dbCfg,
		state: AppState{
			Security:        defaultSecurityConfig(maxAuditBytes),
			DnsProviders:    []StoredDnsProvider{},
			DnsRules:        []DnsSyncRule{},
			DnsRecords:      []ManagedDnsRecord{},
			ManagedDomains:  []ManagedDomain{},
			DnsPullPolicy:   DnsPullPolicy{FilterMode: "none", Patterns: []string{}, WhitelistPatterns: []string{}, BlacklistPatterns: []string{}, RecordTypes: []string{}},
			DnsPullPolicies: make(map[string]DnsPullPolicy),
			DnsPullSnapshots: []DnsPullSnapshot{},
			OciProfiles:     []StoredOciProfile{},
			OciSniperTasks:  []StoredOciSniperTask{},
			CloudAccounts:   []StoredCloudAccount{},
			CloudHosts:      []StoredCloudHost{},
			ManagedIPs:            []ManagedIPRecord{},
			SshProfiles:           []StoredSshProfile{},
			SshKeys:               []StoredSshKey{},
			PanelStacks:           []PanelComposeStack{},
			PanelOpenRestyConfigs: make(map[string]PanelOpenRestyConfig),
			PanelWebsites:         []PanelWebsite{},
			PanelWebsiteGroups:    defaultPanelWebsiteGroups(),
			PanelWebsiteSnapshots: []PanelWebsiteSnapshot{},
			PanelWebsiteBackups:   []PanelWebsiteBackup{},
			PanelRuntimes:         []PanelRuntimeEnvironment{},
			PanelContainerPrefs:   make(map[string]PanelContainerPrefs),
			DockerRepos:           []StoredDockerRepo{},
			ComposeTemplates:      []ComposeTemplate{},
			DockerSettings:        make(map[string]DockerDaemonSettings),
			Databases:             []StoredDatabaseInstance{},
			AcmeAccounts:          []StoredAcmeAccount{},
			SslCertificates:       []StoredSslCertificate{},
			BackupArchives:        []BackupArchiveRecord{},
			LocalUsers:            []StoredLocalUser{},
			PasswordResetTokens:   []PasswordResetToken{},
			RedisConfig:           DefaultRedisConfig(),
			OAuthProviders:        []StoredOAuthProviderConfig{},
			BoundOAuthAccounts:    []BoundOAuthAccount{},
			Monitors:              []MonitorTarget{},
			NotificationChannels:  []StoredNotificationChannel{},
			EventRules:            []SystemEventRule{},
			EventHistory:          []SystemEventRecord{},
			BackupSchedules:       []BackupSchedule{},
			BackupSettings:        BackupSettings{},
			McpTokens:             []StoredMcpToken{},
			McpAccessLogs:         []McpAccessLog{},
			CronJobs:              []CronJob{},
			SMTPConfig:            DefaultSMTPConfig(),
			AppStoreSettings:      DefaultAppStoreSettings(),
			InstalledApps:         []InstalledAppRecord{},
			Extras:                make(map[string]json.RawMessage),
		},
		sessions: make(map[string]SessionRecord),
	}

	if dbCfg.Driver == DriverSQLite || dbCfg.Driver == DriverMySQL {
		backend, err := openSQLBackend(dataDir, dbCfg)
		if err != nil {
			return nil, err
		}
		s.sql = backend
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		_, _ = backend.migrateLegacyJSON(ctx, s.statePath, s.sessionPath, s.auditPath)
		cancel()
	}

	if err := s.loadState(maxAuditBytes); err != nil {
		if s.sql != nil {
			_ = s.sql.Close()
		}
		return nil, err
	}
	s.loadSessions()
	if err := s.ensureAdmin(envAdminUser, envAdminPass); err != nil {
		if s.sql != nil {
			_ = s.sql.Close()
		}
		return nil, err
	}
	return s, nil
}

// Close releases underlying SQLite/MySQL connection pools cleanly.
func (s *Store) Close() error {
	s.mu.Lock()
	b := s.sql
	s.mu.Unlock()
	if b != nil {
		return b.Close()
	}
	return nil
}

// DBDriver returns the active control-plane database driver (sqlite | mysql | json).
func (s *Store) DBDriver() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.dbCfg.Driver == "" {
		return DriverJSON
	}
	return s.dbCfg.Driver
}

// DBConfig returns a copy of the active database configuration.
func (s *Store) DBConfig() DBConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.dbCfg
}

// DatabaseStatus returns live control-plane database status and snapshot list without exposing credentials.
func (s *Store) DatabaseStatus() DBStatus {
	s.mu.RLock()
	cfg := s.dbCfg
	b := s.sql
	lastSnapAt := s.lastSnapshotAt
	lastSnapFile := s.lastSnapshotFile
	s.mu.RUnlock()

	snaps := listDatabaseSnapshots(cfg.BackupDir)
	if lastSnapAt == "" && len(snaps) > 0 {
		lastSnapAt = snaps[0].CreatedAt
		lastSnapFile = snaps[0].Filename
	}

	st := DBStatus{
		Driver:               cfg.Driver,
		Mode:                 "dual-mode",
		Connected:            true,
		JournalMode:          "atomic-json",
		SchemaVersion:        currentSchemaVersion,
		BackupEnabled:        cfg.BackupEnabled,
		BackupDir:            cfg.BackupDir,
		BackupIntervalHours:  cfg.BackupIntervalHours,
		BackupRetentionCount: cfg.BackupRetentionCount,
		BackupRetentionDays:  cfg.BackupRetentionDays,
		LastSnapshotAt:       lastSnapAt,
		LastSnapshotFile:     lastSnapFile,
		SnapshotCount:        len(snaps),
		Snapshots:            snaps,
	}
	if b != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer cancel()
		st.Target = b.displayTarget
		st.JournalMode = b.journalMode
		st.WritePoolMax = b.writePoolMax
		st.ReadPoolMax = b.readPoolMax
		if b.driver == DriverSQLite {
			st.BusyTimeoutMs = defaultBusyTimeoutMs
		}
		st.MigratedFromJSON = b.migratedJSON
		st.StateKeys, st.AuditCount, st.SessionCount = b.counts(ctx)
		st.SizeBytes = b.fileSizeBytes(ctx)
	} else {
		st.Target = s.statePath
		st.WritePoolMax = 1
		st.ReadPoolMax = 1
		s.mu.RLock()
		st.StateKeys = len(s.buildStateMapLocked())
		st.SessionCount = len(s.sessions)
		audits := s.readAuditEntriesLocked()
		st.AuditCount = len(audits)
		s.mu.RUnlock()
		if info, err := os.Stat(s.statePath); err == nil {
			st.SizeBytes = info.Size()
		}
	}
	return st
}

// CreateDatabaseSnapshot creates an online consistent snapshot and enforces dual retention (count + days).
func (s *Store) CreateDatabaseSnapshot(ctx context.Context, keepCount, keepDays int) (DatabaseSnapshotInfo, error) {
	s.mu.RLock()
	cfg := s.dbCfg
	b := s.sql
	s.mu.RUnlock()

	if keepCount <= 0 {
		keepCount = cfg.BackupRetentionCount
	}
	if keepDays < 0 {
		keepDays = cfg.BackupRetentionDays
	}

	var (
		info DatabaseSnapshotInfo
		err  error
	)
	if b != nil {
		info, err = b.createOnlineSnapshot(ctx, cfg.BackupDir, keepCount, keepDays)
	} else {
		if mkErr := os.MkdirAll(cfg.BackupDir, 0o700); mkErr != nil {
			return DatabaseSnapshotInfo{}, mkErr
		}
		now := time.Now().UTC()
		filename := fmt.Sprintf("netpulse-json-%s-%s.json", now.Format("20060102-150405"), crypto.RandomHex(3))
		fullPath, _ := filepath.Abs(filepath.Join(cfg.BackupDir, filename))
		s.mu.RLock()
		out := s.buildStateMapLocked()
		s.mu.RUnlock()
		buf, mErr := json.MarshalIndent(map[string]any{
			"format":    "netpulse-db-snapshot-v1",
			"driver":    DriverJSON,
			"createdAt": now.Format(time.RFC3339),
			"documents": out,
		}, "", "  ")
		if mErr != nil {
			return DatabaseSnapshotInfo{}, mErr
		}
		if wErr := atomicWriteFile(fullPath, buf, 0o600); wErr != nil {
			return DatabaseSnapshotInfo{}, wErr
		}
		pruneDatabaseSnapshots(cfg.BackupDir, keepCount, keepDays)
		info = DatabaseSnapshotInfo{
			Filename:  filename,
			Path:      fullPath,
			Driver:    DriverJSON,
			SizeBytes: int64(len(buf)),
			CreatedAt: now.Format(time.RFC3339),
			Method:    "json_file_snapshot",
		}
	}
	if err != nil {
		return DatabaseSnapshotInfo{}, err
	}
	s.mu.Lock()
	s.lastSnapshotAt = info.CreatedAt
	s.lastSnapshotFile = info.Filename
	s.mu.Unlock()
	return info, nil
}

func (s *Store) loadState(maxAuditBytes int64) error {
	var all map[string]json.RawMessage
	if s.sql != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		loaded, err := s.sql.loadStateMap(ctx)
		cancel()
		if err != nil {
			return fmt.Errorf("load state from %s: %w", s.sql.driver, err)
		}
		if len(loaded) == 0 {
			return nil
		}
		all = loaded
	} else {
		raw, err := os.ReadFile(s.statePath)
		if err != nil {
			if errors.Is(err, os.ErrNotExist) {
				return nil
			}
			return err
		}
		if err := json.Unmarshal(raw, &all); err != nil {
			return fmt.Errorf("parse state.json: %w", err)
		}
	}
	if v, ok := all["admin"]; ok {
		var adm AdminCredentials
		if json.Unmarshal(v, &adm) == nil && adm.Username != "" {
			s.state.Admin = &adm
		}
		delete(all, "admin")
	}
	if v, ok := all["security"]; ok {
		sec := defaultSecurityConfig(maxAuditBytes)
		_ = json.Unmarshal(v, &sec)
		if sec.MaxAuditSizeBytes < 65536 {
			sec.MaxAuditSizeBytes = maxAuditBytes
		}
		s.state.Security = sec
		delete(all, "security")
	}
	if v, ok := all["auditPruneCount"]; ok {
		_ = json.Unmarshal(v, &s.state.AuditPruneCount)
		delete(all, "auditPruneCount")
	}
	if v, ok := all["lastPrunedAt"]; ok {
		_ = json.Unmarshal(v, &s.state.LastPrunedAt)
		delete(all, "lastPrunedAt")
	}
	if v, ok := all["dnsProviders"]; ok {
		var list []StoredDnsProvider
		if json.Unmarshal(v, &list) == nil {
			s.state.DnsProviders = list
		}
		delete(all, "dnsProviders")
	}
	if v, ok := all["dnsRules"]; ok {
		var list []DnsSyncRule
		if json.Unmarshal(v, &list) == nil {
			s.state.DnsRules = list
		}
		delete(all, "dnsRules")
	}
	if v, ok := all["dnsRecords"]; ok {
		var list []ManagedDnsRecord
		if json.Unmarshal(v, &list) == nil {
			s.state.DnsRecords = list
		}
		delete(all, "dnsRecords")
	}
	if v, ok := all["managedDomains"]; ok {
		var list []ManagedDomain
		if json.Unmarshal(v, &list) == nil {
			s.state.ManagedDomains = list
		}
		delete(all, "managedDomains")
	}
	if v, ok := all["dnsPullPolicy"]; ok {
		var pol DnsPullPolicy
		if json.Unmarshal(v, &pol) == nil {
			s.state.DnsPullPolicy = pol
		}
		delete(all, "dnsPullPolicy")
	}
	if v, ok := all["dnsPullPolicies"]; ok {
		var pols map[string]DnsPullPolicy
		if json.Unmarshal(v, &pols) == nil && pols != nil {
			s.state.DnsPullPolicies = pols
		}
		delete(all, "dnsPullPolicies")
	}
	if v, ok := all["dnsPullSnapshots"]; ok {
		var list []DnsPullSnapshot
		if json.Unmarshal(v, &list) == nil {
			s.state.DnsPullSnapshots = list
		}
		delete(all, "dnsPullSnapshots")
	}
	if v, ok := all["ociProfiles"]; ok {
		var list []StoredOciProfile
		if json.Unmarshal(v, &list) == nil {
			s.state.OciProfiles = list
		}
		delete(all, "ociProfiles")
	}
	if v, ok := all["ociSniperTasks"]; ok {
		var list []StoredOciSniperTask
		if json.Unmarshal(v, &list) == nil {
			s.state.OciSniperTasks = list
		}
		delete(all, "ociSniperTasks")
	}
	if v, ok := all["cloudAccounts"]; ok {
		var list []StoredCloudAccount
		if json.Unmarshal(v, &list) == nil {
			s.state.CloudAccounts = list
		}
		delete(all, "cloudAccounts")
	}
	if v, ok := all["cloudHosts"]; ok {
		var list []StoredCloudHost
		if json.Unmarshal(v, &list) == nil {
			s.state.CloudHosts = list
		}
		delete(all, "cloudHosts")
	}
	if v, ok := all["managedIps"]; ok {
		var list []ManagedIPRecord
		if json.Unmarshal(v, &list) == nil {
			s.state.ManagedIPs = list
		}
		delete(all, "managedIps")
	}
	if v, ok := all["sshProfiles"]; ok {
		var list []StoredSshProfile
		if json.Unmarshal(v, &list) == nil {
			s.state.SshProfiles = list
		}
		delete(all, "sshProfiles")
	}
	if v, ok := all["sshKeys"]; ok {
		var list []StoredSshKey
		if json.Unmarshal(v, &list) == nil {
			s.state.SshKeys = list
		}
		delete(all, "sshKeys")
	}
	if v, ok := all["panelStacks"]; ok {
		var list []PanelComposeStack
		if json.Unmarshal(v, &list) == nil {
			s.state.PanelStacks = list
		}
		delete(all, "panelStacks")
	}
	if v, ok := all["panelOpenRestyConfigs"]; ok {
		var m map[string]PanelOpenRestyConfig
		if json.Unmarshal(v, &m) == nil && m != nil {
			s.state.PanelOpenRestyConfigs = m
		}
		delete(all, "panelOpenRestyConfigs")
	}
	if v, ok := all["panelWebsites"]; ok {
		var list []PanelWebsite
		if json.Unmarshal(v, &list) == nil {
			s.state.PanelWebsites = list
		}
		delete(all, "panelWebsites")
	}
	if v, ok := all["panelWebsiteGroups"]; ok {
		var list []PanelWebsiteGroup
		if json.Unmarshal(v, &list) == nil && len(list) > 0 {
			s.state.PanelWebsiteGroups = list
		}
		delete(all, "panelWebsiteGroups")
	}
	if v, ok := all["panelWebsiteSnapshots"]; ok {
		var list []PanelWebsiteSnapshot
		if json.Unmarshal(v, &list) == nil {
			s.state.PanelWebsiteSnapshots = list
		}
		delete(all, "panelWebsiteSnapshots")
	}
	if v, ok := all["panelWebsiteBackups"]; ok {
		var list []PanelWebsiteBackup
		if json.Unmarshal(v, &list) == nil {
			s.state.PanelWebsiteBackups = list
		}
		delete(all, "panelWebsiteBackups")
	}
	if v, ok := all["panelRuntimes"]; ok {
		var list []PanelRuntimeEnvironment
		if json.Unmarshal(v, &list) == nil {
			s.state.PanelRuntimes = list
		}
		delete(all, "panelRuntimes")
	}
	if v, ok := all["panelContainerPrefs"]; ok {
		var m map[string]PanelContainerPrefs
		if json.Unmarshal(v, &m) == nil && m != nil {
			s.state.PanelContainerPrefs = m
		}
		delete(all, "panelContainerPrefs")
	}
	if v, ok := all["dockerRepos"]; ok {
		var list []StoredDockerRepo
		if json.Unmarshal(v, &list) == nil {
			s.state.DockerRepos = list
		}
		delete(all, "dockerRepos")
	}
	if v, ok := all["composeTemplates"]; ok {
		var list []ComposeTemplate
		if json.Unmarshal(v, &list) == nil {
			s.state.ComposeTemplates = list
		}
		delete(all, "composeTemplates")
	}
	if v, ok := all["dockerSettings"]; ok {
		var m map[string]DockerDaemonSettings
		if json.Unmarshal(v, &m) == nil {
			s.state.DockerSettings = m
		}
		delete(all, "dockerSettings")
	}
	if v, ok := all["databases"]; ok {
		var list []StoredDatabaseInstance
		if json.Unmarshal(v, &list) == nil {
			s.state.Databases = list
		}
		delete(all, "databases")
	}
	if v, ok := all["acmeAccounts"]; ok {
		var list []StoredAcmeAccount
		if json.Unmarshal(v, &list) == nil {
			s.state.AcmeAccounts = list
		}
		delete(all, "acmeAccounts")
	}
	if v, ok := all["sslCertificates"]; ok {
		var list []StoredSslCertificate
		if json.Unmarshal(v, &list) == nil {
			s.state.SslCertificates = list
		}
		delete(all, "sslCertificates")
	}
	if v, ok := all["backupArchives"]; ok {
		var list []BackupArchiveRecord
		if json.Unmarshal(v, &list) == nil {
			s.state.BackupArchives = list
		}
		delete(all, "backupArchives")
	}
	if v, ok := all["localUsers"]; ok {
		var list []StoredLocalUser
		if json.Unmarshal(v, &list) == nil {
			s.state.LocalUsers = list
		}
		delete(all, "localUsers")
	}
	if v, ok := all["passwordResetTokens"]; ok {
		var list []PasswordResetToken
		if json.Unmarshal(v, &list) == nil {
			s.state.PasswordResetTokens = list
		}
		delete(all, "passwordResetTokens")
	}
	if v, ok := all["redisConfig"]; ok {
		cfg := DefaultRedisConfig()
		if json.Unmarshal(v, &cfg) == nil {
			s.state.RedisConfig = cfg
		}
		delete(all, "redisConfig")
	}
	if v, ok := all["oauthProviders"]; ok {
		var list []StoredOAuthProviderConfig
		if json.Unmarshal(v, &list) == nil {
			s.state.OAuthProviders = list
		}
		delete(all, "oauthProviders")
	}
	if v, ok := all["boundOAuthAccounts"]; ok {
		var list []BoundOAuthAccount
		if json.Unmarshal(v, &list) == nil {
			s.state.BoundOAuthAccounts = list
		}
		delete(all, "boundOAuthAccounts")
	}
	if v, ok := all["monitors"]; ok {
		var list []MonitorTarget
		if json.Unmarshal(v, &list) == nil {
			s.state.Monitors = list
		}
		delete(all, "monitors")
	}
	if v, ok := all["notificationChannels"]; ok {
		var list []StoredNotificationChannel
		if json.Unmarshal(v, &list) == nil {
			s.state.NotificationChannels = list
		}
		delete(all, "notificationChannels")
	}
	if v, ok := all["eventRules"]; ok {
		var list []SystemEventRule
		if json.Unmarshal(v, &list) == nil {
			s.state.EventRules = list
		}
		delete(all, "eventRules")
	}
	if v, ok := all["eventHistory"]; ok {
		var list []SystemEventRecord
		if json.Unmarshal(v, &list) == nil {
			s.state.EventHistory = list
		}
		delete(all, "eventHistory")
	}
	if v, ok := all["backupSchedules"]; ok {
		var list []BackupSchedule
		if json.Unmarshal(v, &list) == nil {
			s.state.BackupSchedules = list
		}
		delete(all, "backupSchedules")
	}
	if v, ok := all["backupSettings"]; ok {
		var bs BackupSettings
		if json.Unmarshal(v, &bs) == nil {
			s.state.BackupSettings = bs
		}
		delete(all, "backupSettings")
	}
	if v, ok := all["mcpTokens"]; ok {
		var list []StoredMcpToken
		if json.Unmarshal(v, &list) == nil {
			s.state.McpTokens = list
		}
		delete(all, "mcpTokens")
	}
	if v, ok := all["mcpAccessLogs"]; ok {
		var list []McpAccessLog
		if json.Unmarshal(v, &list) == nil {
			s.state.McpAccessLogs = list
		}
		delete(all, "mcpAccessLogs")
	}
	if v, ok := all["cronJobs"]; ok {
		var list []CronJob
		if json.Unmarshal(v, &list) == nil {
			s.state.CronJobs = list
		}
		delete(all, "cronJobs")
	}
	if v, ok := all["smtpConfig"]; ok {
		var cfg StoredSMTPConfig
		if json.Unmarshal(v, &cfg) == nil {
			s.state.SMTPConfig = cfg
		}
		delete(all, "smtpConfig")
	}
	if v, ok := all["appStoreSettings"]; ok {
		var cfg AppStoreSettings
		if json.Unmarshal(v, &cfg) == nil {
			s.state.AppStoreSettings = cfg
		}
		delete(all, "appStoreSettings")
	}
	if v, ok := all["installedApps"]; ok {
		var list []InstalledAppRecord
		if json.Unmarshal(v, &list) == nil {
			s.state.InstalledApps = list
		}
		delete(all, "installedApps")
	}
	s.state.Extras = all
	return nil
}

func (s *Store) buildStateMapLocked() map[string]any {
	out := make(map[string]any, len(s.state.Extras)+32)
	for k, v := range s.state.Extras {
		out[k] = v
	}
	if s.state.Admin != nil {
		out["admin"] = s.state.Admin
	}
	out["security"] = s.state.Security
	out["auditPruneCount"] = s.state.AuditPruneCount
	if s.state.LastPrunedAt != "" {
		out["lastPrunedAt"] = s.state.LastPrunedAt
	}
	out["dnsProviders"] = nonNilSlice(s.state.DnsProviders)
	out["dnsRules"] = nonNilSlice(s.state.DnsRules)
	out["dnsRecords"] = nonNilSlice(s.state.DnsRecords)
	out["managedDomains"] = nonNilSlice(s.state.ManagedDomains)
	out["dnsPullPolicy"] = s.state.DnsPullPolicy
	if s.state.DnsPullPolicies == nil {
		out["dnsPullPolicies"] = map[string]DnsPullPolicy{}
	} else {
		out["dnsPullPolicies"] = s.state.DnsPullPolicies
	}
	out["dnsPullSnapshots"] = nonNilSlice(s.state.DnsPullSnapshots)
	out["ociProfiles"] = nonNilSlice(s.state.OciProfiles)
	out["ociSniperTasks"] = nonNilSlice(s.state.OciSniperTasks)
	out["cloudAccounts"] = nonNilSlice(s.state.CloudAccounts)
	out["cloudHosts"] = nonNilSlice(s.state.CloudHosts)
	out["managedIps"] = nonNilSlice(s.state.ManagedIPs)
	out["sshProfiles"] = nonNilSlice(s.state.SshProfiles)
	out["sshKeys"] = nonNilSlice(s.state.SshKeys)
	out["panelStacks"] = nonNilSlice(s.state.PanelStacks)
	if s.state.PanelOpenRestyConfigs == nil {
		out["panelOpenRestyConfigs"] = map[string]PanelOpenRestyConfig{}
	} else {
		out["panelOpenRestyConfigs"] = s.state.PanelOpenRestyConfigs
	}
	out["panelWebsites"] = nonNilSlice(s.state.PanelWebsites)
	out["panelWebsiteGroups"] = nonNilSlice(s.state.PanelWebsiteGroups)
	out["panelWebsiteSnapshots"] = nonNilSlice(s.state.PanelWebsiteSnapshots)
	out["panelWebsiteBackups"] = nonNilSlice(s.state.PanelWebsiteBackups)
	out["panelRuntimes"] = nonNilSlice(s.state.PanelRuntimes)
	if s.state.PanelContainerPrefs == nil {
		out["panelContainerPrefs"] = map[string]PanelContainerPrefs{}
	} else {
		out["panelContainerPrefs"] = s.state.PanelContainerPrefs
	}
	out["dockerRepos"] = nonNilSlice(s.state.DockerRepos)
	out["composeTemplates"] = nonNilSlice(s.state.ComposeTemplates)
	if s.state.DockerSettings == nil {
		out["dockerSettings"] = map[string]DockerDaemonSettings{}
	} else {
		out["dockerSettings"] = s.state.DockerSettings
	}
	out["databases"] = nonNilSlice(s.state.Databases)
	out["acmeAccounts"] = nonNilSlice(s.state.AcmeAccounts)
	out["sslCertificates"] = nonNilSlice(s.state.SslCertificates)
	out["backupArchives"] = nonNilSlice(s.state.BackupArchives)
	out["localUsers"] = nonNilSlice(s.state.LocalUsers)
	out["passwordResetTokens"] = nonNilSlice(s.state.PasswordResetTokens)
	out["redisConfig"] = s.state.RedisConfig
	out["oauthProviders"] = nonNilSlice(s.state.OAuthProviders)
	out["boundOAuthAccounts"] = nonNilSlice(s.state.BoundOAuthAccounts)
	out["monitors"] = nonNilSlice(s.state.Monitors)
	out["notificationChannels"] = nonNilSlice(s.state.NotificationChannels)
	out["eventRules"] = nonNilSlice(s.state.EventRules)
	out["eventHistory"] = nonNilSlice(s.state.EventHistory)
	out["backupSchedules"] = nonNilSlice(s.state.BackupSchedules)
	out["backupSettings"] = s.state.BackupSettings
	out["mcpTokens"] = nonNilSlice(s.state.McpTokens)
	out["mcpAccessLogs"] = nonNilSlice(s.state.McpAccessLogs)
	out["cronJobs"] = nonNilSlice(s.state.CronJobs)
	out["smtpConfig"] = s.state.SMTPConfig
	out["appStoreSettings"] = s.state.AppStoreSettings
	out["installedApps"] = nonNilSlice(s.state.InstalledApps)
	return out
}

func (s *Store) saveStateLocked() error {
	out := s.buildStateMapLocked()
	if s.sql != nil {
		rawMap := make(map[string]json.RawMessage, len(out))
		for k, v := range out {
			if raw, ok := v.(json.RawMessage); ok {
				rawMap[k] = raw
				continue
			}
			buf, err := json.Marshal(v)
			if err != nil {
				return err
			}
			rawMap[k] = json.RawMessage(buf)
		}
		ctx, cancel := context.WithTimeout(context.Background(), 15*time.Second)
		defer cancel()
		return s.sql.saveStateDiff(ctx, rawMap)
	}
	buf, err := json.MarshalIndent(out, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(s.statePath, buf, 0o600)
}

func (s *Store) saveRawStateMapLocked(rawMap map[string]json.RawMessage) error {
	if s.sql != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
		defer cancel()
		return s.sql.saveStateDiff(ctx, rawMap)
	}
	reBytes, err := json.MarshalIndent(rawMap, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(s.statePath, reBytes, 0o600)
}

// DataDir returns the configured persistent data directory.
func (s *Store) DataDir() string {
	return s.dataDir
}

func nonNilSlice[T any](in []T) []T {
	if in == nil {
		return []T{}
	}
	return in
}

func (s *Store) ensureAdmin(envUser, envPass string) error {
	s.mu.Lock()
	defer s.mu.Unlock()

	if s.state.Admin != nil && s.state.Admin.Username != "" && s.state.Admin.PasswordHash != "" {
		s.adminInit = AdminInitSummary{
			Mode:     "loaded",
			Username: s.state.Admin.Username,
		}
		return nil
	}

	username := strings.TrimSpace(envUser)
	if username == "" {
		username = "admin"
	}

	password := envPass
	mode := "env_seed"
	generated := ""
	if strings.TrimSpace(password) == "" {
		password = crypto.GenerateToken(12)
		mode = "auto_generated"
		generated = password
	}

	hash, err := crypto.HashPassword(password)
	if err != nil {
		return err
	}
	s.state.Admin = &AdminCredentials{
		Username:     username,
		PasswordHash: hash,
		UpdatedAt:    time.Now().UTC().Format(time.RFC3339),
	}
	s.adminInit = AdminInitSummary{
		Mode:             mode,
		Username:         username,
		GeneratedInitial: generated,
	}
	return s.saveStateLocked()
}

// ConsumeAdminInit returns initial admin bootstrap info and clears the one-time generated password from memory.
func (s *Store) ConsumeAdminInit() AdminInitSummary {
	s.mu.Lock()
	defer s.mu.Unlock()
	info := s.adminInit
	s.adminInit.GeneratedInitial = ""
	return info
}

// VerifyAdmin verifies username and password in constant time.
func (s *Store) VerifyAdmin(username, password string) (string, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state.Admin == nil {
		return "", false
	}
	if !crypto.SafeEqual(strings.ToLower(strings.TrimSpace(username)), strings.ToLower(s.state.Admin.Username)) {
		return "", false
	}
	if !crypto.VerifyPassword(password, s.state.Admin.PasswordHash) {
		return "", false
	}
	return s.state.Admin.Username, true
}

// UpdateAdminPassword updates administrator credentials securely.
func (s *Store) UpdateAdminPassword(newUsername, newPassword string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Admin == nil {
		return errors.New("admin not initialized")
	}
	if strings.TrimSpace(newUsername) != "" {
		s.state.Admin.Username = strings.TrimSpace(newUsername)
	}
	if newPassword != "" {
		hash, err := crypto.HashPassword(newPassword)
		if err != nil {
			return err
		}
		s.state.Admin.PasswordHash = hash
	}
	s.state.Admin.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	return s.saveStateLocked()
}

// Security returns a copy of current security configuration.
func (s *Store) Security() SecurityConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.Security
}

// UpdateSecurity persists updated security configuration, preserving Turnstile secret unless explicitly changed.
func (s *Store) UpdateSecurity(cfg SecurityConfig) error {
	cleanEntrance, err := NormalizeSecurityEntrance(cfg.SecurityEntrance)
	if err != nil {
		return err
	}
	cfg.SecurityEntrance = cleanEntrance
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg.MaxAuditSizeBytes < 65536 {
		cfg.MaxAuditSizeBytes = 65536
	}
	if cfg.SessionTimeoutMinutes < 10 {
		cfg.SessionTimeoutMinutes = 10
	}
	if cfg.TurnstileSecretEncrypted == "" {
		cfg.TurnstileSecretEncrypted = s.state.Security.TurnstileSecretEncrypted
		cfg.TurnstileSecretPreview = s.state.Security.TurnstileSecretPreview
	}
	if cfg.TurnstileTheme == "" {
		cfg.TurnstileTheme = "auto"
	}
	if cfg.TurnstileMode == "" {
		cfg.TurnstileMode = "always"
	}
	if cfg.HumanVerifyMode != "captcha" && cfg.HumanVerifyMode != "turnstile" && cfg.HumanVerifyMode != "both" {
		if cfg.TurnstileEnabled && strings.TrimSpace(cfg.TurnstileSiteKey) != "" && cfg.TurnstileSecretEncrypted != "" {
			cfg.HumanVerifyMode = "turnstile"
		} else {
			cfg.HumanVerifyMode = "captcha"
		}
	}
	if cfg.HumanVerifyMode == "turnstile" || cfg.HumanVerifyMode == "both" {
		cfg.TurnstileEnabled = true
	} else if cfg.HumanVerifyMode == "captcha" {
		cfg.TurnstileEnabled = false
	}
	// Preserve panel network settings (managed via dedicated UpdatePanelNetwork)
	cfg.PanelPort = s.state.Security.PanelPort
	cfg.PanelHTTPSEnabled = s.state.Security.PanelHTTPSEnabled
	cfg.PanelHTTPSRedirect = s.state.Security.PanelHTTPSRedirect
	s.state.Security = cfg
	return s.saveStateLocked()
}

// UpdatePanelNetwork persists the panel single-port listening configuration and HTTPS settings.
func (s *Store) UpdatePanelNetwork(port int, httpsEnabled, httpsRedirect bool) error {
	if port < 0 || port > 65535 {
		return fmt.Errorf("invalid panel port: %d", port)
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	if port > 0 {
		s.state.Security.PanelPort = port
	}
	s.state.Security.PanelHTTPSEnabled = httpsEnabled
	redir := httpsRedirect
	s.state.Security.PanelHTTPSRedirect = &redir
	return s.saveStateLocked()
}

// UpdateSecurityWithTurnstileSecret saves security config and optionally sets/clears the encrypted Turnstile secret key.
func (s *Store) UpdateSecurityWithTurnstileSecret(cfg SecurityConfig, plainTurnstileSecret *string) error {
	cleanEntrance, err := NormalizeSecurityEntrance(cfg.SecurityEntrance)
	if err != nil {
		return err
	}
	cfg.SecurityEntrance = cleanEntrance
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg.MaxAuditSizeBytes < 65536 {
		cfg.MaxAuditSizeBytes = 65536
	}
	if cfg.SessionTimeoutMinutes < 10 {
		cfg.SessionTimeoutMinutes = 10
	}
	if plainTurnstileSecret != nil {
		trimmed := strings.TrimSpace(*plainTurnstileSecret)
		if trimmed == "" {
			cfg.TurnstileSecretEncrypted = ""
			cfg.TurnstileSecretPreview = ""
		} else {
			enc, err := s.crypto.Encrypt(trimmed)
			if err != nil {
				return err
			}
			cfg.TurnstileSecretEncrypted = enc
			cfg.TurnstileSecretPreview = maskSecretPreview(trimmed)
		}
	} else {
		cfg.TurnstileSecretEncrypted = s.state.Security.TurnstileSecretEncrypted
		cfg.TurnstileSecretPreview = s.state.Security.TurnstileSecretPreview
	}
	if cfg.TurnstileTheme == "" {
		cfg.TurnstileTheme = "auto"
	}
	if cfg.TurnstileMode == "" {
		cfg.TurnstileMode = "always"
	}
	// Preserve panel network settings (managed via dedicated UpdatePanelNetwork)
	cfg.PanelPort = s.state.Security.PanelPort
	cfg.PanelHTTPSEnabled = s.state.Security.PanelHTTPSEnabled
	cfg.PanelHTTPSRedirect = s.state.Security.PanelHTTPSRedirect
	if cfg.HumanVerifyMode != "captcha" && cfg.HumanVerifyMode != "turnstile" && cfg.HumanVerifyMode != "both" {
		if cfg.TurnstileEnabled && strings.TrimSpace(cfg.TurnstileSiteKey) != "" && cfg.TurnstileSecretEncrypted != "" {
			cfg.HumanVerifyMode = "turnstile"
		} else {
			cfg.HumanVerifyMode = "captcha"
		}
	}
	if cfg.HumanVerifyMode == "turnstile" || cfg.HumanVerifyMode == "both" {
		cfg.TurnstileEnabled = true
	} else if cfg.HumanVerifyMode == "captcha" {
		cfg.TurnstileEnabled = false
	}
	s.state.Security = cfg
	return s.saveStateLocked()
}

// DecryptTurnstileSecret returns the plaintext Turnstile secret key for server-side verification only.
func (s *Store) DecryptTurnstileSecret() string {
	s.mu.RLock()
	enc := s.state.Security.TurnstileSecretEncrypted
	s.mu.RUnlock()
	if enc == "" {
		return ""
	}
	plain, err := s.crypto.Decrypt(enc)
	if err != nil {
		return ""
	}
	return plain
}

// SetSecurityEntrance updates only the security entrance setting (empty string disables it).
func (s *Store) SetSecurityEntrance(raw string) (string, error) {
	clean, err := NormalizeSecurityEntrance(raw)
	if err != nil {
		return "", err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.state.Security.SecurityEntrance = clean
	if err := s.saveStateLocked(); err != nil {
		return "", err
	}
	return clean, nil
}

// ClearAllSessions revokes every persisted session token.
func (s *Store) ClearAllSessions() error {
	s.mu.Lock()
	defer s.mu.Unlock()
	s.sessions = make(map[string]SessionRecord)
	if s.sql != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return s.sql.clearAllSessions(ctx)
	}
	return s.saveSessionsLocked()
}

// CreateSession generates and persists a new authenticated admin session.
func (s *Store) CreateSession(username, ip, method string) SessionRecord {
	return s.CreateSessionForUser("admin", username, "", "admin", ip, method)
}

// CreateSessionForUser generates and persists a new authenticated session tied to a user & role.
func (s *Store) CreateSessionForUser(userID, username, email, role, ip, method string) SessionRecord {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UnixMilli()
	timeoutMs := int64(max(10, s.state.Security.SessionTimeoutMinutes)) * 60_000
	if role == "" {
		if userID == "admin" {
			role = "admin"
		} else {
			role = "viewer"
		}
	}
	rec := SessionRecord{
		Token:       crypto.GenerateToken(36),
		UserID:      userID,
		Username:    username,
		Email:       email,
		Role:        role,
		IP:          ip,
		CreatedAt:   now,
		ExpiresAt:   now + timeoutMs,
		LoginMethod: method,
	}
	s.sessions[rec.Token] = rec
	if s.sql != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = s.sql.upsertSession(ctx, rec)
		cancel()
	} else {
		_ = s.saveSessionsLocked()
	}
	return rec
}

// DeleteSessionsForUser revokes all active sessions belonging to a specific user ID.
func (s *Store) DeleteSessionsForUser(userID string) {
	if userID == "" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	changed := false
	for tok, rec := range s.sessions {
		if rec.UserID == userID {
			delete(s.sessions, tok)
			changed = true
		}
	}
	if s.sql != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
		_ = s.sql.deleteSessionsByUser(ctx, userID)
		cancel()
		return
	}
	if changed {
		_ = s.saveSessionsLocked()
	}
}

// ValidateSession checks token validity and slides expiration when active.
func (s *Store) ValidateSession(token string) (SessionRecord, bool) {
	if token == "" {
		return SessionRecord{}, false
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	rec, ok := s.sessions[token]
	if !ok {
		return SessionRecord{}, false
	}
	now := time.Now().UnixMilli()
	if now > rec.ExpiresAt {
		delete(s.sessions, token)
		if s.sql != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = s.sql.deleteSession(ctx, token)
			cancel()
		} else {
			_ = s.saveSessionsLocked()
		}
		return SessionRecord{}, false
	}
	timeoutMs := int64(max(10, s.state.Security.SessionTimeoutMinutes)) * 60_000
	shouldPersist := float64(rec.ExpiresAt-now) < float64(timeoutMs)*0.85
	rec.ExpiresAt = now + timeoutMs
	s.sessions[token] = rec
	if shouldPersist {
		if s.sql != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = s.sql.upsertSession(ctx, rec)
			cancel()
		} else {
			_ = s.saveSessionsLocked()
		}
	}
	return rec, true
}

// DeleteSession invalidates a session token.
func (s *Store) DeleteSession(token string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if _, ok := s.sessions[token]; ok {
		delete(s.sessions, token)
		if s.sql != nil {
			ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
			_ = s.sql.deleteSession(ctx, token)
			cancel()
		} else {
			_ = s.saveSessionsLocked()
		}
	}
}

func (s *Store) loadSessions() {
	if s.sql != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		loaded, err := s.sql.loadSessions(ctx)
		cancel()
		if err == nil {
			s.sessions = loaded
		}
		return
	}
	raw, err := os.ReadFile(s.sessionPath)
	if err != nil {
		return
	}
	var list []SessionRecord
	if json.Unmarshal(raw, &list) != nil {
		return
	}
	now := time.Now().UnixMilli()
	for _, rec := range list {
		if rec.Token != "" && rec.ExpiresAt > now {
			s.sessions[rec.Token] = rec
		}
	}
}

func (s *Store) saveSessionsLocked() error {
	if s.sql != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		defer cancel()
		return s.sql.replaceSessions(ctx, s.sessions)
	}
	now := time.Now().UnixMilli()
	list := make([]SessionRecord, 0, len(s.sessions))
	for tok, rec := range s.sessions {
		if now > rec.ExpiresAt {
			delete(s.sessions, tok)
			continue
		}
		list = append(list, rec)
	}
	buf, err := json.Marshal(list)
	if err != nil {
		return err
	}
	return atomicWriteFile(s.sessionPath, buf, 0o600)
}

// AppendAudit appends an audit event to the active storage engine and enforces the configured size cap.
func (s *Store) AppendAudit(entry AuditLogEntry) {
	s.mu.Lock()
	defer s.mu.Unlock()

	if entry.ID == "" {
		entry.ID = "aud-" + crypto.RandomHex(5)
	}
	if entry.Timestamp == "" {
		entry.Timestamp = time.Now().UTC().Format(time.RFC3339)
	}
	if s.sql != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = s.sql.appendAudit(ctx, entry)
		if pruned, _, _ := s.sql.enforceAuditCap(ctx, s.state.Security.MaxAuditSizeBytes); pruned {
			s.state.AuditPruneCount++
			s.state.LastPrunedAt = time.Now().UTC().Format(time.RFC3339)
			_ = s.saveStateLocked()
		}
		cancel()
		return
	}
	line, err := json.Marshal(entry)
	if err != nil {
		return
	}
	f, err := os.OpenFile(s.auditPath, os.O_CREATE|os.O_APPEND|os.O_WRONLY, 0o600)
	if err == nil {
		_, _ = f.Write(append(line, '\n'))
		_ = f.Close()
	}
	s.enforceAuditCapLocked()
}

// ListAudit returns up to limit newest audit entries plus current quota stats.
func (s *Store) ListAudit(limit int, category, severity, query string) ([]AuditLogEntry, AuditStats) {
	s.mu.RLock()
	defer s.mu.RUnlock()

	if limit <= 0 || limit > 500 {
		limit = 100
	}
	if s.sql != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		entries, total, approxBytes, err := s.sql.listAudit(ctx, limit, category, severity, query)
		cancel()
		if err != nil {
			entries = []AuditLogEntry{}
		}
		stats := AuditStats{
			FileSizeBytes: approxBytes,
			MaxSizeBytes:  s.state.Security.MaxAuditSizeBytes,
			TotalEntries:  total,
			PruneCount:    s.state.AuditPruneCount,
			LastPrunedAt:  s.state.LastPrunedAt,
		}
		return entries, stats
	}
	all := s.readAuditEntriesLocked()
	stats := s.auditStatsLocked(len(all))

	q := strings.ToLower(strings.TrimSpace(query))
	filtered := make([]AuditLogEntry, 0, min(limit, len(all)))
	for i := len(all) - 1; i >= 0 && len(filtered) < limit; i-- {
		e := all[i]
		if category != "" && category != "all" && e.Category != category {
			continue
		}
		if severity != "" && severity != "all" && e.Severity != severity {
			continue
		}
		if q != "" {
			haystack := strings.ToLower(e.Action + " " + e.Actor + " " + e.IP + " " + e.Target + " " + e.Details)
			if !strings.Contains(haystack, q) {
				continue
			}
		}
		filtered = append(filtered, e)
	}
	return filtered, stats
}

// PurgeAudit clears audit history and records a fresh purge event.
func (s *Store) PurgeAudit(actor, ip string) {
	s.mu.Lock()
	if s.sql != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		_ = s.sql.purgeAudit(ctx)
		cancel()
	} else {
		_ = atomicWriteFile(s.auditPath, []byte{}, 0o600)
	}
	s.mu.Unlock()

	s.AppendAudit(AuditLogEntry{
		Category: "security",
		Severity: "warning",
		Action:   "AUDIT_LOGS_PURGED",
		Actor:    actor,
		IP:       ip,
		Details:  "Administrator cleared audit log history",
	})
}

// EnforceAuditCap manually enforces the audit storage ceiling.
func (s *Store) EnforceAuditCap() AuditStats {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.sql != nil {
		ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
		pruned, total, approxBytes := s.sql.enforceAuditCap(ctx, s.state.Security.MaxAuditSizeBytes)
		cancel()
		if pruned {
			s.state.AuditPruneCount++
			s.state.LastPrunedAt = time.Now().UTC().Format(time.RFC3339)
			_ = s.saveStateLocked()
		}
		return AuditStats{
			FileSizeBytes: approxBytes,
			MaxSizeBytes:  s.state.Security.MaxAuditSizeBytes,
			TotalEntries:  total,
			PruneCount:    s.state.AuditPruneCount,
			LastPrunedAt:  s.state.LastPrunedAt,
		}
	}
	s.enforceAuditCapLocked()
	return s.auditStatsLocked(len(s.readAuditEntriesLocked()))
}

func (s *Store) enforceAuditCapLocked() {
	info, err := os.Stat(s.auditPath)
	if err != nil || info.Size() <= s.state.Security.MaxAuditSizeBytes {
		return
	}
	raw, err := os.ReadFile(s.auditPath)
	if err != nil {
		return
	}
	lines := strings.Split(strings.TrimSpace(string(raw)), "\n")
	target := int64(float64(s.state.Security.MaxAuditSizeBytes) * 0.75)
	var kept []string
	var size int64
	for i := len(lines) - 1; i >= 0; i-- {
		ln := lines[i]
		if ln == "" {
			continue
		}
		if size+int64(len(ln))+1 > target && len(kept) > 0 {
			break
		}
		kept = append(kept, ln)
		size += int64(len(ln)) + 1
	}
	for i, j := 0, len(kept)-1; i < j; i, j = i+1, j-1 {
		kept[i], kept[j] = kept[j], kept[i]
	}
	out := strings.Join(kept, "\n")
	if out != "" {
		out += "\n"
	}
	if atomicWriteFile(s.auditPath, []byte(out), 0o600) == nil {
		s.state.AuditPruneCount++
		s.state.LastPrunedAt = time.Now().UTC().Format(time.RFC3339)
		_ = s.saveStateLocked()
	}
}

func (s *Store) readAuditEntriesLocked() []AuditLogEntry {
	f, err := os.Open(s.auditPath)
	if err != nil {
		return nil
	}
	defer f.Close()
	var entries []AuditLogEntry
	scanner := bufio.NewScanner(f)
	scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
	for scanner.Scan() {
		line := strings.TrimSpace(scanner.Text())
		if line == "" {
			continue
		}
		var e AuditLogEntry
		if json.Unmarshal([]byte(line), &e) == nil {
			entries = append(entries, e)
		}
	}
	return entries
}

func (s *Store) auditStatsLocked(totalEntries int) AuditStats {
	var fileSize int64
	if info, err := os.Stat(s.auditPath); err == nil {
		fileSize = info.Size()
	}
	return AuditStats{
		FileSizeBytes: fileSize,
		MaxSizeBytes:  s.state.Security.MaxAuditSizeBytes,
		TotalEntries:  totalEntries,
		PruneCount:    s.state.AuditPruneCount,
		LastPrunedAt:  s.state.LastPrunedAt,
	}
}

func atomicWriteFile(target string, data []byte, perm os.FileMode) error {
	tmp := fmt.Sprintf("%s.%s.tmp", target, crypto.RandomHex(4))
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}
