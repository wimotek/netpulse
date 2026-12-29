package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
)

// ---- Local Users (OAuth first-time registration) ----

type StoredLocalUser struct {
	ID           string            `json:"id"`
	Username     string            `json:"username"`
	Email        string            `json:"email,omitempty"`
	DisplayName  string            `json:"displayName,omitempty"`
	Role                 string            `json:"role"` // "admin" | "operator" | "viewer" | "custom"
	Enabled              *bool             `json:"enabled,omitempty"`
	Permissions          map[string]string `json:"permissions,omitempty"` // module -> none | read | write
	AllowedWebsiteGroups []string          `json:"allowedWebsiteGroups,omitempty"`
	PasswordHash         string            `json:"passwordHash,omitempty"`
	LastLoginAt          string            `json:"lastLoginAt,omitempty"`
	CreatedAt            string            `json:"createdAt"`
	UpdatedAt            string            `json:"updatedAt"`
}

func (u StoredLocalUser) IsEnabled() bool {
	if u.Enabled == nil {
		return true
	}
	return *u.Enabled
}

type LocalUserPublic struct {
	ID             string            `json:"id"`
	Username       string            `json:"username"`
	Email          string            `json:"email,omitempty"`
	EmailVerified  bool              `json:"emailVerified,omitempty"`
	DisplayName    string            `json:"displayName,omitempty"`
	Role           string            `json:"role"`
	Enabled        bool              `json:"enabled"`
	IsPrimaryAdmin       bool              `json:"isPrimaryAdmin,omitempty"`
	Permissions          map[string]string `json:"permissions,omitempty"`
	AllowedWebsiteGroups []string          `json:"allowedWebsiteGroups,omitempty"`
	HasPassword          bool              `json:"hasPassword"`
	LastLoginAt          string            `json:"lastLoginAt,omitempty"`
	CreatedAt            string            `json:"createdAt"`
	UpdatedAt            string            `json:"updatedAt"`
}

// PasswordResetToken stores only the SHA-256 hash of a one-time reset token.
type PasswordResetToken struct {
	UserID    string `json:"userId"`
	Username  string `json:"username"`
	TokenHash string `json:"tokenHash"`
	ExpiresAt int64  `json:"expiresAt"` // unix millis
}

var AllPermissionModules = []string{
	"overview", "appstore", "websites", "ssl", "runtimes", "databases",
	"containers", "files", "services", "terminal", "dns", "cloud",
	"monitors", "ops", "notifications", "mcp", "audit", "users", "security",
}

func DefaultPermissionsForRole(role string) map[string]string {
	out := make(map[string]string, len(AllPermissionModules))
	for _, m := range AllPermissionModules {
		switch role {
		case "admin":
			out[m] = "write"
		case "operator":
			if m == "users" || m == "security" || m == "notifications" {
				out[m] = "none"
			} else if m == "audit" {
				out[m] = "read"
			} else {
				out[m] = "write"
			}
		case "viewer":
			if m == "users" || m == "security" || m == "terminal" || m == "notifications" {
				out[m] = "none"
			} else {
				out[m] = "read"
			}
		default:
			if m == "overview" || m == "mcp" {
				out[m] = "read"
			} else {
				out[m] = "none"
			}
		}
	}
	return out
}

func AllowedMcpScopesForPerms(role string, perms map[string]string) []string {
	if role == "admin" {
		return []string{"read", "ops", "dns", "database", "backup", "events"}
	}
	if perms == nil {
		perms = DefaultPermissionsForRole(role)
	}
	scopes := []string{"read"}
	seen := map[string]bool{"read": true}
	add := func(s string) {
		if !seen[s] {
			seen[s] = true
			scopes = append(scopes, s)
		}
	}
	if perms["containers"] == "write" || perms["websites"] == "write" || perms["services"] == "write" || perms["ops"] == "write" {
		add("ops")
	}
	if perms["dns"] == "read" || perms["dns"] == "write" {
		add("dns")
	}
	if perms["databases"] == "read" || perms["databases"] == "write" {
		add("database")
	}
	if perms["ops"] == "write" {
		add("backup")
		add("events")
	}
	return scopes
}

func (u StoredLocalUser) ToPublic() LocalUserPublic {
	role := u.Role
	if role == "" {
		role = "operator"
	}
	perms := u.Permissions
	if len(perms) == 0 {
		perms = DefaultPermissionsForRole(role)
	}
	return LocalUserPublic{
		ID:                   u.ID,
		Username:             u.Username,
		Email:                u.Email,
		DisplayName:          u.DisplayName,
		Role:                 role,
		Enabled:              u.IsEnabled(),
		Permissions:          perms,
		AllowedWebsiteGroups: append([]string(nil), u.AllowedWebsiteGroups...),
		HasPassword:          strings.TrimSpace(u.PasswordHash) != "",
		LastLoginAt:          u.LastLoginAt,
		CreatedAt:            u.CreatedAt,
		UpdatedAt:            u.UpdatedAt,
	}
}

// ---- Optional Redis Backend Configuration ----

type StoredRedisConfig struct {
	Enabled           bool   `json:"enabled"`
	Host              string `json:"host"`
	Port              int    `json:"port"`
	DB                int    `json:"db"`
	Username          string `json:"username,omitempty"`
	TLS               bool   `json:"tls"`
	KeyPrefix         string `json:"keyPrefix"`
	UseForSessions    bool   `json:"useForSessions"`
	UseForCache       bool   `json:"useForCache"`
	UseForRateLimit   bool   `json:"useForRateLimit"`
	EncryptedPassword string `json:"encryptedPassword,omitempty"`
	PasswordPreview   string `json:"passwordPreview,omitempty"`
	UpdatedAt         string `json:"updatedAt,omitempty"`
}

type RedisConfigPublic struct {
	Enabled         bool   `json:"enabled"`
	Host            string `json:"host"`
	Port            int    `json:"port"`
	DB              int    `json:"db"`
	Username        string `json:"username,omitempty"`
	TLS             bool   `json:"tls"`
	KeyPrefix       string `json:"keyPrefix"`
	UseForSessions  bool   `json:"useForSessions"`
	UseForCache     bool   `json:"useForCache"`
	UseForRateLimit bool   `json:"useForRateLimit"`
	HasPassword     bool   `json:"hasPassword"`
	PasswordPreview string `json:"passwordPreview,omitempty"`
	UpdatedAt       string `json:"updatedAt,omitempty"`
}

func DefaultRedisConfig() StoredRedisConfig {
	return StoredRedisConfig{
		Enabled:         false,
		Host:            "127.0.0.1",
		Port:            6379,
		DB:              0,
		TLS:             false,
		KeyPrefix:       "netpulse:",
		UseForSessions:  true,
		UseForCache:     true,
		UseForRateLimit: true,
	}
}

func (c StoredRedisConfig) ToPublic() RedisConfigPublic {
	return RedisConfigPublic{
		Enabled:         c.Enabled,
		Host:            c.Host,
		Port:            c.Port,
		DB:              c.DB,
		Username:        c.Username,
		TLS:             c.TLS,
		KeyPrefix:       c.KeyPrefix,
		UseForSessions:  c.UseForSessions,
		UseForCache:     c.UseForCache,
		UseForRateLimit: c.UseForRateLimit,
		HasPassword:     c.EncryptedPassword != "",
		PasswordPreview: c.PasswordPreview,
		UpdatedAt:       c.UpdatedAt,
	}
}

// ---- OAuth / OIDC Providers & Bound Accounts ----

type StoredOAuthProviderConfig struct {
	Provider                 string `json:"provider"` // wimotek | microsoft | github | google | apple
	Enabled                  bool   `json:"enabled"`
	ClientID                 string `json:"clientId,omitempty"`
	IssuerURL                string `json:"issuerUrl,omitempty"`
	RedirectURI              string `json:"redirectUri,omitempty"`
	DirectLogin              bool   `json:"directLogin,omitempty"`
	AllowNewUserRegistration *bool  `json:"allowNewUserRegistration,omitempty"`
	AdminEmail               string `json:"adminEmail,omitempty"`
	RestrictToBoundOnly      *bool  `json:"restrictToBoundOnly,omitempty"`
	TenantID                 string `json:"tenantId,omitempty"`
	TeamID                   string `json:"teamId,omitempty"`
	KeyID                    string `json:"keyId,omitempty"`
	EncryptedClientSecret    string `json:"encryptedClientSecret,omitempty"`
	SecretPreview            string `json:"secretPreview,omitempty"`
	EncryptedPrivateKey      string `json:"encryptedPrivateKey,omitempty"`
	UpdatedAt                string `json:"updatedAt,omitempty"`
}

type OAuthProviderSecrets struct {
	ClientSecret string
	PrivateKey   string
}

type BoundOAuthAccount struct {
	ID             string `json:"id"`
	UserID         string `json:"userId,omitempty"`
	LinkedUsername string `json:"linkedUsername,omitempty"`
	Role           string `json:"role,omitempty"`
	Provider       string `json:"provider"`
	Subject        string `json:"subject"`
	Email          string `json:"email,omitempty"`
	DisplayName    string `json:"displayName,omitempty"`
	AvatarURL      string `json:"avatarUrl,omitempty"`
	BoundAt        string `json:"boundAt"`
	LastLoginAt    string `json:"lastLoginAt,omitempty"`
}

// ---- Service Availability Monitors ----

type MonitorCheckSample struct {
	Timestamp string `json:"timestamp"`
	Status    string `json:"status"` // "up" | "degraded" | "down"
	LatencyMs int64  `json:"latencyMs"`
	Message   string `json:"message"`
}

type MonitorTarget struct {
	ID                  string               `json:"id"`
	Name                string               `json:"name"`
	GroupName           string               `json:"groupName,omitempty"`
	Type                string               `json:"type"` // http | https | tcp | dns
	Target              string               `json:"target"`
	Port                int                  `json:"port,omitempty"`
	ExpectedIP          string               `json:"expectedIp,omitempty"`
	HTTPMethod          string               `json:"httpMethod,omitempty"`
	HTTPKeyword         string               `json:"httpKeyword,omitempty"`
	ExpectedStatusCodes string               `json:"expectedStatusCodes,omitempty"`
	IgnoreTLSErrors     bool                 `json:"ignoreTlsErrors,omitempty"`
	CheckTLSCert        *bool                `json:"checkTlsCert,omitempty"`
	TLSCertWarningDays  int                  `json:"tlsCertWarningDays,omitempty"`
	TLSCertExpiry       string               `json:"tlsCertExpiry,omitempty"`
	TLSDaysRemaining    *int                 `json:"tlsDaysRemaining,omitempty"`
	TLSCertIssuer       string               `json:"tlsCertIssuer,omitempty"`
	TLSCertSubject      string               `json:"tlsCertSubject,omitempty"`
	TLSCertCheckedAt    string               `json:"tlsCertCheckedAt,omitempty"`
	TLSCertError        string               `json:"tlsCertError,omitempty"`
	LastTLSAlertAt      string               `json:"lastTlsAlertAt,omitempty"`
	IntervalSeconds     int                  `json:"intervalSeconds"`
	TimeoutMs           int                  `json:"timeoutMs"`
	FailureThreshold    int                  `json:"failureThreshold"`
	Enabled             bool                 `json:"enabled"`
	NotifyOnAlert       bool                 `json:"notifyOnAlert"`
	NotifyOnDown        *bool                `json:"notifyOnDown,omitempty"`
	NotifyOnRecover     *bool                `json:"notifyOnRecover,omitempty"`
	NotifyChannelIDs    []string             `json:"notifyChannelIds,omitempty"`
	LinkedHostID        string               `json:"linkedHostId,omitempty"`
	LinkedIPID          string               `json:"linkedIpId,omitempty"`
	Status              string               `json:"status"` // up | degraded | down | pending
	ConsecutiveFailures int                  `json:"consecutiveFailures"`
	LastCheckedAt       string               `json:"lastCheckedAt,omitempty"`
	LastLatencyMs       int64                `json:"lastLatencyMs,omitempty"`
	LastMessage         string               `json:"lastMessage,omitempty"`
	UptimePercent       float64              `json:"uptimePercent"`
	History             []MonitorCheckSample `json:"history"`
	CreatedAt           string               `json:"createdAt"`
	UpdatedAt           string               `json:"updatedAt"`
}

// ---- Notification Channels ----

type StoredNotificationChannel struct {
	ID              string   `json:"id"`
	Name            string   `json:"name"`
	Type            string   `json:"type"` // email | notify | telegram | bark | discord | dingtalk | wecom | feishu | webhook
	Enabled         bool     `json:"enabled"`
	Events          []string `json:"events"`
	SMTPHost        string   `json:"smtpHost,omitempty"`
	SMTPPort        int      `json:"smtpPort,omitempty"`
	SMTPSecure      bool     `json:"smtpSecure,omitempty"`
	SMTPUser        string   `json:"smtpUser,omitempty"`
	EmailFrom       string   `json:"emailFrom,omitempty"`
	EmailTo         string   `json:"emailTo,omitempty"`
	Target          string   `json:"target,omitempty"`
	EncryptedSecret string   `json:"encryptedSecret,omitempty"`
	HasSecret       bool     `json:"hasSecret"`
	SecretPreview   string   `json:"secretPreview,omitempty"`
	LastSentAt      string   `json:"lastSentAt,omitempty"`
	LastStatus      string   `json:"lastStatus,omitempty"`
	LastMessage     string   `json:"lastMessage,omitempty"`
	CreatedAt       string   `json:"createdAt"`
	UpdatedAt       string   `json:"updatedAt"`
}

type NotificationChannelPublic struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	Type          string   `json:"type"`
	Enabled       bool     `json:"enabled"`
	Events        []string `json:"events"`
	SMTPHost      string   `json:"smtpHost,omitempty"`
	SMTPPort      int      `json:"smtpPort,omitempty"`
	SMTPSecure    bool     `json:"smtpSecure,omitempty"`
	SMTPUser      string   `json:"smtpUser,omitempty"`
	EmailFrom     string   `json:"emailFrom,omitempty"`
	EmailTo       string   `json:"emailTo,omitempty"`
	Target        string   `json:"target,omitempty"`
	HasSecret     bool     `json:"hasSecret"`
	SecretPreview string   `json:"secretPreview,omitempty"`
	LastSentAt    string   `json:"lastSentAt,omitempty"`
	LastStatus    string   `json:"lastStatus,omitempty"`
	LastMessage   string   `json:"lastMessage,omitempty"`
	CreatedAt     string   `json:"createdAt"`
	UpdatedAt     string   `json:"updatedAt"`
}

func (c StoredNotificationChannel) ToPublic() NotificationChannelPublic {
	events := c.Events
	if events == nil {
		events = []string{}
	}
	return NotificationChannelPublic{
		ID:            c.ID,
		Name:          c.Name,
		Type:          c.Type,
		Enabled:       c.Enabled,
		Events:        events,
		SMTPHost:      c.SMTPHost,
		SMTPPort:      c.SMTPPort,
		SMTPSecure:    c.SMTPSecure,
		SMTPUser:      c.SMTPUser,
		EmailFrom:     c.EmailFrom,
		EmailTo:       c.EmailTo,
		Target:        c.Target,
		HasSecret:     c.EncryptedSecret != "" || c.HasSecret,
		SecretPreview: c.SecretPreview,
		LastSentAt:    c.LastSentAt,
		LastStatus:    c.LastStatus,
		LastMessage:   c.LastMessage,
		CreatedAt:     c.CreatedAt,
		UpdatedAt:     c.UpdatedAt,
	}
}

// ---- System Event Notification Center ----

type SystemEventRule struct {
	ID               string   `json:"id"`
	Name             string   `json:"name"`
	Event            string   `json:"event"`
	Enabled          bool     `json:"enabled"`
	ChannelIDs       []string `json:"channelIds"`
	CooldownSeconds  int      `json:"cooldownSeconds"`
	SeverityFilter   []string `json:"severityFilter,omitempty"`
	TitleTemplate    string   `json:"titleTemplate,omitempty"`
	BodyTemplate     string   `json:"bodyTemplate,omitempty"`
	LastTriggeredAt  string   `json:"lastTriggeredAt,omitempty"`
	TriggerCount     int      `json:"triggerCount"`
	CreatedAt        string   `json:"createdAt"`
	UpdatedAt        string   `json:"updatedAt"`
}

type SystemEventRecord struct {
	ID                   string   `json:"id"`
	Event                string   `json:"event"`
	Severity             string   `json:"severity"` // info | warning | error | critical | success
	Title                string   `json:"title"`
	Message              string   `json:"message"`
	Source               string   `json:"source,omitempty"`
	Actor                string   `json:"actor,omitempty"`
	IP                   string   `json:"ip,omitempty"`
	NotifiedChannelIDs   []string `json:"notifiedChannelIds"`
	NotifiedChannelNames []string `json:"notifiedChannelNames"`
	DeliveryStatus       string   `json:"deliveryStatus"` // sent | partial | failed | suppressed | no_channel
	DeliverySummary      string   `json:"deliverySummary,omitempty"`
	Acknowledged         bool     `json:"acknowledged"`
	AcknowledgedAt       string   `json:"acknowledgedAt,omitempty"`
	AcknowledgedBy       string   `json:"acknowledgedBy,omitempty"`
	CreatedAt            string   `json:"createdAt"`
}

// ---- Cron Scheduler ----

type CronIpSyncPolicy struct {
	Scope            string   `json:"scope"` // all | group | hosts
	TargetGroups     []string `json:"targetGroups"`
	TargetHostIDs    []string `json:"targetHostIds"`
	Action           string   `json:"action"` // sync_dns_only | swap_ipv4 | add_ipv6 | swap_all_ipv6 | delete_excess_ipv6 | rotate_dual_stack
	IPv6Count        int      `json:"ipv6Count,omitempty"`
	SyncDnsAfter     bool     `json:"syncDnsAfter"`
	NotifyOnComplete bool     `json:"notifyOnComplete"`
}

type CronJob struct {
	ID              string            `json:"id"`
	Name            string            `json:"name"`
	Type            string            `json:"type"` // oci_ip_dns_policy | dns_batch_sync | oci_sniper_sweep | cloud_ip_refresh | monitor_sweep | audit_cleanup
	Expression      string            `json:"expression"`
	TargetIDs       []string          `json:"targetIds"`
	IPPolicy        *CronIpSyncPolicy `json:"ipPolicy,omitempty"`
	Enabled         bool              `json:"enabled"`
	SystemProtected bool              `json:"systemProtected,omitempty"`
	LastRunAt       string            `json:"lastRunAt,omitempty"`
	NextRunAt       string            `json:"nextRunAt,omitempty"`
	LastStatus      string            `json:"lastStatus,omitempty"` // success | partial | failed | running
	LastSummary     string            `json:"lastSummary,omitempty"`
	RunCount        int               `json:"runCount"`
	CreatedAt       string            `json:"createdAt"`
	UpdatedAt       string            `json:"updatedAt"`
}

// ---- Data Migration & Backup Schedules/Settings ----

type BackupSchedule struct {
	ID             string   `json:"id"`
	Name           string   `json:"name"`
	Enabled        bool     `json:"enabled"`
	CronExpression string   `json:"cronExpression"`
	Scopes         []string `json:"scopes"`
	IncludeSecrets bool     `json:"includeSecrets"`
	Encrypt        bool     `json:"encrypt"`
	EncryptedPass  string   `json:"encryptedPassphrase,omitempty"`
	RetentionCount int      `json:"retentionCount"`
	RetentionDays  int      `json:"retentionDays,omitempty"`
	LastRunAt      string   `json:"lastRunAt,omitempty"`
	LastStatus     string   `json:"lastStatus,omitempty"`
	LastMessage    string   `json:"lastMessage,omitempty"`
	CreatedAt      string   `json:"createdAt"`
	UpdatedAt      string   `json:"updatedAt"`
}

type BackupSettings struct {
	CustomDir string `json:"customDir,omitempty"`
	UpdatedAt string `json:"updatedAt,omitempty"`
}

// ---- MCP JSON-RPC 2.0 Tokens & Access Logs ----

type StoredMcpToken struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	TokenHash     string   `json:"tokenHash"`
	TokenPrefix   string   `json:"tokenPrefix"`
	Scopes        []string `json:"scopes"` // read | ops | dns | database | backup | events
	Enabled       bool     `json:"enabled"`
	OwnerUserID   string   `json:"ownerUserId,omitempty"`
	OwnerUsername string   `json:"ownerUsername,omitempty"`
	OwnerRole     string   `json:"ownerRole,omitempty"`
	ExpiresAt     string   `json:"expiresAt,omitempty"`
	LastUsedAt    string   `json:"lastUsedAt,omitempty"`
	LastUsedIP    string   `json:"lastUsedIp,omitempty"`
	CallCount     int      `json:"callCount"`
	CreatedAt     string   `json:"createdAt"`
	UpdatedAt     string   `json:"updatedAt"`
}

type McpTokenPublic struct {
	ID            string   `json:"id"`
	Name          string   `json:"name"`
	TokenPrefix   string   `json:"tokenPrefix"`
	Scopes        []string `json:"scopes"`
	Enabled       bool     `json:"enabled"`
	OwnerUserID   string   `json:"ownerUserId,omitempty"`
	OwnerUsername string   `json:"ownerUsername,omitempty"`
	OwnerRole     string   `json:"ownerRole,omitempty"`
	ExpiresAt     string   `json:"expiresAt,omitempty"`
	LastUsedAt    string   `json:"lastUsedAt,omitempty"`
	LastUsedIP    string   `json:"lastUsedIp,omitempty"`
	CallCount     int      `json:"callCount"`
	CreatedAt     string   `json:"createdAt"`
	UpdatedAt     string   `json:"updatedAt"`
}

func (t StoredMcpToken) ToPublic() McpTokenPublic {
	scopes := t.Scopes
	if scopes == nil {
		scopes = []string{}
	}
	return McpTokenPublic{
		ID:            t.ID,
		Name:          t.Name,
		TokenPrefix:   t.TokenPrefix,
		Scopes:        scopes,
		Enabled:       t.Enabled,
		OwnerUserID:   t.OwnerUserID,
		OwnerUsername: t.OwnerUsername,
		OwnerRole:     t.OwnerRole,
		ExpiresAt:     t.ExpiresAt,
		LastUsedAt:    t.LastUsedAt,
		LastUsedIP:    t.LastUsedIP,
		CallCount:     t.CallCount,
		CreatedAt:     t.CreatedAt,
		UpdatedAt:     t.UpdatedAt,
	}
}

type McpAccessLog struct {
	ID            string `json:"id"`
	TokenID       string `json:"tokenId"`
	TokenName     string `json:"tokenName"`
	OwnerUserID   string `json:"ownerUserId,omitempty"`
	OwnerUsername string `json:"ownerUsername,omitempty"`
	Method        string `json:"method"`
	ToolOrRes     string `json:"toolOrResource,omitempty"`
	Status        string `json:"status"` // ok | error | denied
	DurationMs    int64  `json:"durationMs"`
	IP            string `json:"ip"`
	Summary       string `json:"summary,omitempty"`
	CreatedAt     string `json:"createdAt"`
}

// ---- Overview Metrics Helper ----

type OpsOverview struct {
	MonitorsTotal        int
	MonitorsUp           int
	MonitorsDown         int
	NotificationChannels int
	ActiveCronJobs       int
}

func (s *Store) OpsOverview() OpsOverview {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := OpsOverview{
		MonitorsTotal: len(s.state.Monitors),
	}
	for _, m := range s.state.Monitors {
		switch m.Status {
		case "up":
			out.MonitorsUp++
		case "down":
			out.MonitorsDown++
		}
	}
	for _, c := range s.state.NotificationChannels {
		if c.Enabled {
			out.NotificationChannels++
		}
	}
	for _, j := range s.state.CronJobs {
		if j.Enabled {
			out.ActiveCronJobs++
		}
	}
	return out
}

// ---- Admin / Local Users Helpers ----

func (s *Store) AdminUsername() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state.Admin != nil && s.state.Admin.Username != "" {
		return s.state.Admin.Username
	}
	return "admin"
}

func (s *Store) VerifyUserOrAdmin(username, password string) (canonicalUsername, userID, role string, ok bool) {
	if u, valid := s.VerifyAdmin(username, password); valid {
		return u, "admin", "admin", true
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	lower := strings.ToLower(strings.TrimSpace(username))
	for _, lu := range s.state.LocalUsers {
		if lu.PasswordHash == "" || !lu.IsEnabled() {
			continue
		}
		if strings.ToLower(lu.Username) == lower || (lu.Email != "" && strings.ToLower(lu.Email) == lower) {
			if crypto.VerifyPassword(password, lu.PasswordHash) {
				r := lu.Role
				if r == "" {
					r = "operator"
				}
				return lu.Username, lu.ID, r, true
			}
		}
	}
	return "", "", "", false
}

func (s *Store) GetUserPermissions(userID, role string) map[string]string {
	if userID == "admin" || role == "admin" {
		return DefaultPermissionsForRole("admin")
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.state.LocalUsers {
		if u.ID == userID {
			if len(u.Permissions) > 0 {
				cp := make(map[string]string, len(u.Permissions))
				for k, v := range u.Permissions {
					cp[k] = v
				}
				return cp
			}
			return DefaultPermissionsForRole(u.Role)
		}
	}
	return DefaultPermissionsForRole(role)
}

func (s *Store) TouchLocalUserLogin(userID string) {
	if userID == "" || userID == "admin" {
		return
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	for i := range s.state.LocalUsers {
		if s.state.LocalUsers[i].ID == userID {
			s.state.LocalUsers[i].LastLoginAt = now
			_ = s.saveStateLocked()
			return
		}
	}
}

func (s *Store) FindLocalUserByIdentifier(identifier string) (StoredLocalUser, bool) {
	lower := strings.ToLower(strings.TrimSpace(identifier))
	if lower == "" {
		return StoredLocalUser{}, false
	}
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.state.LocalUsers {
		if strings.ToLower(u.Username) == lower || (u.Email != "" && strings.ToLower(u.Email) == lower) {
			return u, true
		}
	}
	return StoredLocalUser{}, false
}

func (s *Store) adminPublicLocked() LocalUserPublic {
	username := "admin"
	email := ""
	displayName := "超级管理员"
	emailVerified := false
	lastLogin := ""
	updatedAt := ""
	hasPass := false
	if s.state.Admin != nil {
		if s.state.Admin.Username != "" {
			username = s.state.Admin.Username
		}
		email = s.state.Admin.Email
		if strings.TrimSpace(s.state.Admin.DisplayName) != "" {
			displayName = s.state.Admin.DisplayName
		}
		emailVerified = s.state.Admin.EmailVerified
		lastLogin = s.state.Admin.LastLoginAt
		updatedAt = s.state.Admin.UpdatedAt
		hasPass = s.state.Admin.PasswordHash != ""
	}
	return LocalUserPublic{
		ID:             "admin",
		Username:       username,
		Email:          email,
		EmailVerified:  emailVerified,
		DisplayName:    displayName,
		Role:           "admin",
		Enabled:        true,
		IsPrimaryAdmin: true,
		Permissions:    DefaultPermissionsForRole("admin"),
		HasPassword:    hasPass,
		LastLoginAt:    lastLogin,
		CreatedAt:      updatedAt,
		UpdatedAt:      updatedAt,
	}
}

func (s *Store) AdminPublic() LocalUserPublic {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.adminPublicLocked()
}

func (s *Store) UpdatePrimaryAdmin(username, email, displayName *string, emailVerified *bool, plainPassword *string) (LocalUserPublic, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.Admin == nil {
		return LocalUserPublic{}, errors.New("ADMIN_NOT_INITIALIZED")
	}
	if username != nil {
		u := strings.TrimSpace(*username)
		if u != "" {
			s.state.Admin.Username = u
		}
	}
	if email != nil {
		s.state.Admin.Email = strings.ToLower(strings.TrimSpace(*email))
	}
	if displayName != nil {
		s.state.Admin.DisplayName = strings.TrimSpace(*displayName)
	}
	if emailVerified != nil {
		s.state.Admin.EmailVerified = *emailVerified
	}
	if plainPassword != nil && *plainPassword != "" {
		h, err := crypto.HashPassword(*plainPassword)
		if err != nil {
			return LocalUserPublic{}, err
		}
		s.state.Admin.PasswordHash = h
	}
	s.state.Admin.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if err := s.saveStateLocked(); err != nil {
		return LocalUserPublic{}, err
	}
	return s.adminPublicLocked(), nil
}

func (s *Store) ListLocalUsers() []LocalUserPublic {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]LocalUserPublic, 0, len(s.state.LocalUsers)+1)
	out = append(out, s.adminPublicLocked())
	for _, u := range s.state.LocalUsers {
		out = append(out, u.ToPublic())
	}
	return out
}

// ---- Global SMTP Settings ----

type StoredSMTPConfig struct {
	Enabled           bool   `json:"enabled"`
	Host              string `json:"host"`
	Port              int    `json:"port"`
	Secure            bool   `json:"secure"`
	Username          string `json:"username"`
	EncryptedPassword string `json:"encryptedPassword,omitempty"`
	PasswordPreview   string `json:"passwordPreview,omitempty"`
	FromAddress       string `json:"fromAddress"`
	FromName          string `json:"fromName"`
	UpdatedAt         string `json:"updatedAt,omitempty"`
}

type SMTPConfigPublic struct {
	Enabled         bool   `json:"enabled"`
	Host            string `json:"host"`
	Port            int    `json:"port"`
	Secure          bool   `json:"secure"`
	Username        string `json:"username"`
	HasPassword     bool   `json:"hasPassword"`
	PasswordPreview string `json:"passwordPreview,omitempty"`
	FromAddress     string `json:"fromAddress"`
	FromName        string `json:"fromName"`
	UpdatedAt       string `json:"updatedAt,omitempty"`
}

func DefaultSMTPConfig() StoredSMTPConfig {
	return StoredSMTPConfig{
		Enabled:  false,
		Port:     465,
		Secure:   true,
		FromName: "NetPulse",
	}
}

func (c StoredSMTPConfig) ToPublic() SMTPConfigPublic {
	return SMTPConfigPublic{
		Enabled:         c.Enabled,
		Host:            c.Host,
		Port:            c.Port,
		Secure:          c.Secure,
		Username:        c.Username,
		HasPassword:     c.EncryptedPassword != "",
		PasswordPreview: c.PasswordPreview,
		FromAddress:     c.FromAddress,
		FromName:        c.FromName,
		UpdatedAt:       c.UpdatedAt,
	}
}

func (c StoredSMTPConfig) IsReady() bool {
	if !c.Enabled || strings.TrimSpace(c.Host) == "" || c.Port <= 0 {
		return false
	}
	return strings.TrimSpace(c.FromAddress) != "" || strings.TrimSpace(c.Username) != ""
}

func (s *Store) GetSMTPConfig() StoredSMTPConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg := s.state.SMTPConfig
	if cfg.Port <= 0 {
		cfg.Port = 465
	}
	return cfg
}

func (s *Store) IsSMTPReady() bool {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.SMTPConfig.IsReady()
}

func (s *Store) GetSMTPPassword() string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.crypto == nil || s.state.SMTPConfig.EncryptedPassword == "" {
		return ""
	}
	plain, err := s.crypto.Decrypt(s.state.SMTPConfig.EncryptedPassword)
	if err != nil {
		return ""
	}
	return plain
}

func (s *Store) SaveSMTPConfig(cfg StoredSMTPConfig, newPassword *string, clearPassword bool) (StoredSMTPConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.state.SMTPConfig
	if cfg.Port <= 0 {
		cfg.Port = 465
	}
	if clearPassword {
		cfg.EncryptedPassword = ""
		cfg.PasswordPreview = ""
	} else if newPassword != nil && *newPassword != "" {
		if s.crypto == nil {
			return StoredSMTPConfig{}, errors.New("加密组件未初始化")
		}
		enc, err := s.crypto.Encrypt(*newPassword)
		if err != nil {
			return StoredSMTPConfig{}, err
		}
		cfg.EncryptedPassword = enc
		cfg.PasswordPreview = maskSecretPreview(*newPassword)
	} else {
		cfg.EncryptedPassword = prev.EncryptedPassword
		cfg.PasswordPreview = prev.PasswordPreview
	}
	cfg.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	s.state.SMTPConfig = cfg
	if err := s.saveStateLocked(); err != nil {
		return StoredSMTPConfig{}, err
	}
	return cfg, nil
}

// ---- App Store Settings & Installed Records ----

type AppStoreSettings struct {
	RepoURL           string `json:"repoUrl"`
	LocalDir          string `json:"localDir"`
	AutoSync          bool   `json:"autoSync"`
	SyncIntervalHours int    `json:"syncIntervalHours"`
	McpAutoEnabled    bool   `json:"mcpAutoEnabled"`
	LastSyncAt        string `json:"lastSyncAt,omitempty"`
}

func DefaultAppStoreSettings() AppStoreSettings {
	return AppStoreSettings{
		RepoURL:           "https://apps-assets.fit2cloud.com/stable/1panel.json.zip",
		LocalDir:          "/opt/netpulse/apps/local",
		AutoSync:          true,
		SyncIntervalHours: 12,
		McpAutoEnabled:    true,
	}
}

type InstalledAppRecord struct {
	AppID           string `json:"appId"`
	NodeID          string `json:"nodeId"`
	InstalledName   string `json:"installedName"`
	InstalledVer    string `json:"installedVersion"`
	InstalledStatus string `json:"installedStatus"`
	WorkDir         string `json:"workDir"`
	Port            int    `json:"port,omitempty"`
	ComposeYAML     string `json:"composeYaml,omitempty"`
	InstalledAt     string `json:"installedAt"`
	UpdatedAt       string `json:"updatedAt"`
}

func (s *Store) GetAppStoreSettings() AppStoreSettings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg := s.state.AppStoreSettings
	if strings.TrimSpace(cfg.RepoURL) == "" {
		cfg.RepoURL = DefaultAppStoreSettings().RepoURL
	}
	if strings.TrimSpace(cfg.LocalDir) == "" {
		cfg.LocalDir = DefaultAppStoreSettings().LocalDir
	}
	if cfg.SyncIntervalHours <= 0 {
		cfg.SyncIntervalHours = 12
	}
	return cfg
}

func (s *Store) SaveAppStoreSettings(cfg AppStoreSettings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if cfg.SyncIntervalHours <= 0 {
		cfg.SyncIntervalHours = 12
	}
	s.state.AppStoreSettings = cfg
	return s.saveStateLocked()
}

func (s *Store) ListInstalledApps(nodeID string) []InstalledAppRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]InstalledAppRecord, 0, len(s.state.InstalledApps))
	for _, rec := range s.state.InstalledApps {
		if nodeID == "" || rec.NodeID == "" || rec.NodeID == nodeID {
			out = append(out, rec)
		}
	}
	return out
}

func (s *Store) GetInstalledApp(appID, nodeID string) (InstalledAppRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, rec := range s.state.InstalledApps {
		if rec.AppID == appID && (nodeID == "" || rec.NodeID == "" || rec.NodeID == nodeID) {
			return rec, true
		}
	}
	return InstalledAppRecord{}, false
}

func (s *Store) UpsertInstalledApp(rec InstalledAppRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if rec.InstalledAt == "" {
		rec.InstalledAt = now
	}
	rec.UpdatedAt = now
	for i := range s.state.InstalledApps {
		if s.state.InstalledApps[i].AppID == rec.AppID && (s.state.InstalledApps[i].NodeID == rec.NodeID || (s.state.InstalledApps[i].NodeID == "" && rec.NodeID == "local")) {
			s.state.InstalledApps[i] = rec
			return s.saveStateLocked()
		}
	}
	s.state.InstalledApps = append(s.state.InstalledApps, rec)
	return s.saveStateLocked()
}

func (s *Store) DeleteInstalledApp(appID, nodeID string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.InstalledApps {
		if s.state.InstalledApps[i].AppID == appID && (nodeID == "" || s.state.InstalledApps[i].NodeID == nodeID) {
			s.state.InstalledApps = append(s.state.InstalledApps[:i], s.state.InstalledApps[i+1:]...)
			_ = s.saveStateLocked()
			return true
		}
	}
	return false
}

func (s *Store) GetLocalUser(id string) (StoredLocalUser, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, u := range s.state.LocalUsers {
		if u.ID == id {
			return u, true
		}
	}
	return StoredLocalUser{}, false
}

func (s *Store) CreateLocalUser(username, email, password, role string) (StoredLocalUser, error) {
	enabled := true
	return s.CreateLocalUserWithPerms(username, email, "", password, role, enabled, nil)
}

func (s *Store) CreateLocalUserWithPerms(username, email, displayName, password, role string, enabled bool, perms map[string]string) (StoredLocalUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	lower := strings.ToLower(strings.TrimSpace(username))
	if s.state.Admin != nil && strings.ToLower(s.state.Admin.Username) == lower {
		return StoredLocalUser{}, errors.New("USERNAME_ALREADY_EXISTS")
	}
	emailLower := strings.ToLower(strings.TrimSpace(email))
	for _, u := range s.state.LocalUsers {
		if strings.ToLower(u.Username) == lower {
			return StoredLocalUser{}, errors.New("USERNAME_ALREADY_EXISTS")
		}
		if emailLower != "" && strings.ToLower(u.Email) == emailLower {
			return StoredLocalUser{}, errors.New("EMAIL_ALREADY_EXISTS")
		}
	}
	var passHash string
	if password != "" {
		h, err := crypto.HashPassword(password)
		if err != nil {
			return StoredLocalUser{}, err
		}
		passHash = h
	}
	if role == "" {
		role = "operator"
	}
	if len(perms) == 0 || role != "custom" {
		perms = DefaultPermissionsForRole(role)
	}
	now := time.Now().UTC().Format(time.RFC3339)
	en := enabled
	u := StoredLocalUser{
		ID:           "usr-" + crypto.RandomHex(5),
		Username:     strings.TrimSpace(username),
		Email:        emailLower,
		DisplayName:  strings.TrimSpace(displayName),
		Role:         role,
		Enabled:      &en,
		Permissions:  perms,
		PasswordHash: passHash,
		CreatedAt:    now,
		UpdatedAt:    now,
	}
	s.state.LocalUsers = append(s.state.LocalUsers, u)
	if err := s.saveStateLocked(); err != nil {
		return StoredLocalUser{}, err
	}
	return u, nil
}

func (s *Store) UpdateLocalUser(id string, mutate func(u *StoredLocalUser), plainPassword *string) (StoredLocalUser, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.LocalUsers {
		if s.state.LocalUsers[i].ID == id {
			if mutate != nil {
				mutate(&s.state.LocalUsers[i])
			}
			if plainPassword != nil && *plainPassword != "" {
				h, err := crypto.HashPassword(*plainPassword)
				if err != nil {
					return StoredLocalUser{}, err
				}
				s.state.LocalUsers[i].PasswordHash = h
			}
			if s.state.LocalUsers[i].Role == "admin" {
				s.state.LocalUsers[i].Permissions = DefaultPermissionsForRole("admin")
			}
			s.state.LocalUsers[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			if err := s.saveStateLocked(); err != nil {
				return StoredLocalUser{}, err
			}
			return s.state.LocalUsers[i], nil
		}
	}
	return StoredLocalUser{}, errors.New("USER_NOT_FOUND")
}

func (s *Store) DeleteLocalUser(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.LocalUsers {
		if s.state.LocalUsers[i].ID == id {
			s.state.LocalUsers = append(s.state.LocalUsers[:i], s.state.LocalUsers[i+1:]...)
			_ = s.saveStateLocked()
			return true
		}
	}
	return false
}

// CreatePasswordResetToken stores a SHA-256 hash of a one-time reset token valid for ttl.
func (s *Store) CreatePasswordResetToken(userID, username, tokenHash string, ttl time.Duration) (int64, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	exp := time.Now().Add(ttl).UnixMilli()
	now := time.Now().UnixMilli()
	next := make([]PasswordResetToken, 0, len(s.state.PasswordResetTokens)+1)
	for _, rt := range s.state.PasswordResetTokens {
		if rt.ExpiresAt > now && rt.UserID != userID {
			next = append(next, rt)
		}
	}
	next = append(next, PasswordResetToken{
		UserID:    userID,
		Username:  username,
		TokenHash: tokenHash,
		ExpiresAt: exp,
	})
	s.state.PasswordResetTokens = next
	return exp, s.saveStateLocked()
}

// ConsumePasswordResetToken validates and removes a matching unexpired reset token for userID.
func (s *Store) ConsumePasswordResetToken(userID, tokenHash string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UnixMilli()
	matched := false
	next := make([]PasswordResetToken, 0, len(s.state.PasswordResetTokens))
	for _, rt := range s.state.PasswordResetTokens {
		if rt.ExpiresAt <= now {
			continue
		}
		if rt.UserID == userID && crypto.SafeEqual(rt.TokenHash, tokenHash) {
			matched = true
			continue
		}
		next = append(next, rt)
	}
	s.state.PasswordResetTokens = next
	if matched {
		_ = s.saveStateLocked()
	}
	return matched
}

// RevokeOtherSessions keeps keepToken active (updating its username) and removes all other sessions.
func (s *Store) RevokeOtherSessions(keepToken, updatedUsername string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for tok, rec := range s.sessions {
		if tok == keepToken {
			if updatedUsername != "" {
				rec.Username = updatedUsername
				s.sessions[tok] = rec
			}
		} else {
			delete(s.sessions, tok)
		}
	}
	_ = s.saveSessionsLocked()
}

// ---- Redis Config Store Methods ----

func (s *Store) GetRedisConfig() StoredRedisConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	cfg := s.state.RedisConfig
	if cfg.Host == "" {
		cfg = DefaultRedisConfig()
	}
	return cfg
}

func (s *Store) GetRedisPassword() string {
	s.mu.RLock()
	enc := s.state.RedisConfig.EncryptedPassword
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

func (s *Store) SaveRedisConfig(cfg StoredRedisConfig, newPassword *string, clearPassword bool) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	prev := s.state.RedisConfig
	if clearPassword {
		cfg.EncryptedPassword = ""
		cfg.PasswordPreview = ""
	} else if newPassword != nil && *newPassword != "" {
		enc, err := s.crypto.Encrypt(*newPassword)
		if err != nil {
			return err
		}
		cfg.EncryptedPassword = enc
		cfg.PasswordPreview = crypto.MaskSecret(*newPassword)
	} else {
		cfg.EncryptedPassword = prev.EncryptedPassword
		cfg.PasswordPreview = prev.PasswordPreview
	}
	if cfg.Port <= 0 {
		cfg.Port = 6379
	}
	if cfg.KeyPrefix == "" {
		cfg.KeyPrefix = "netpulse:"
	}
	cfg.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	s.state.RedisConfig = cfg
	return s.saveStateLocked()
}

// ---- OAuth Providers & Bindings Store Methods ----

func (s *Store) ListOAuthProviders() []StoredOAuthProviderConfig {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]StoredOAuthProviderConfig, len(s.state.OAuthProviders))
	copy(out, s.state.OAuthProviders)
	return out
}

func (s *Store) GetOAuthProvider(provider string) (StoredOAuthProviderConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, p := range s.state.OAuthProviders {
		if p.Provider == provider {
			return p, true
		}
	}
	return StoredOAuthProviderConfig{}, false
}

func (s *Store) GetOAuthProviderSecrets(provider string) OAuthProviderSecrets {
	p, ok := s.GetOAuthProvider(provider)
	if !ok {
		return OAuthProviderSecrets{}
	}
	var out OAuthProviderSecrets
	if p.EncryptedClientSecret != "" {
		out.ClientSecret, _ = s.crypto.Decrypt(p.EncryptedClientSecret)
	}
	if p.EncryptedPrivateKey != "" {
		out.PrivateKey, _ = s.crypto.Decrypt(p.EncryptedPrivateKey)
	}
	return out
}

func (s *Store) SaveOAuthProvider(cfg StoredOAuthProviderConfig, newClientSecret, newPrivateKey *string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i, p := range s.state.OAuthProviders {
		if p.Provider == cfg.Provider {
			idx = i
			break
		}
	}
	if idx >= 0 {
		prev := s.state.OAuthProviders[idx]
		if cfg.EncryptedClientSecret == "" {
			cfg.EncryptedClientSecret = prev.EncryptedClientSecret
			cfg.SecretPreview = prev.SecretPreview
		}
		if cfg.EncryptedPrivateKey == "" {
			cfg.EncryptedPrivateKey = prev.EncryptedPrivateKey
		}
	}
	if newClientSecret != nil {
		trimmed := strings.TrimSpace(*newClientSecret)
		if trimmed == "" {
			cfg.EncryptedClientSecret = ""
			cfg.SecretPreview = ""
		} else {
			enc, err := s.crypto.Encrypt(trimmed)
			if err != nil {
				return err
			}
			cfg.EncryptedClientSecret = enc
			cfg.SecretPreview = crypto.MaskSecret(trimmed)
		}
	}
	if newPrivateKey != nil {
		trimmed := strings.TrimSpace(*newPrivateKey)
		if trimmed == "" {
			cfg.EncryptedPrivateKey = ""
		} else {
			enc, err := s.crypto.Encrypt(trimmed)
			if err != nil {
				return err
			}
			cfg.EncryptedPrivateKey = enc
		}
	}
	cfg.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	if idx >= 0 {
		s.state.OAuthProviders[idx] = cfg
	} else {
		s.state.OAuthProviders = append(s.state.OAuthProviders, cfg)
	}
	return s.saveStateLocked()
}

func (s *Store) ListBoundOAuthAccounts() []BoundOAuthAccount {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]BoundOAuthAccount, len(s.state.BoundOAuthAccounts))
	copy(out, s.state.BoundOAuthAccounts)
	return out
}

func (s *Store) FindBoundOAuthAccount(provider, subject string) (BoundOAuthAccount, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, b := range s.state.BoundOAuthAccounts {
		if b.Provider == provider && b.Subject == subject {
			return b, true
		}
	}
	return BoundOAuthAccount{}, false
}

func (s *Store) UpsertBoundOAuthAccount(acc BoundOAuthAccount) (BoundOAuthAccount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	for i, b := range s.state.BoundOAuthAccounts {
		if b.Provider == acc.Provider && b.Subject == acc.Subject {
			if acc.UserID != "" {
				b.UserID = acc.UserID
			}
			if acc.LinkedUsername != "" {
				b.LinkedUsername = acc.LinkedUsername
			}
			if acc.Role != "" {
				b.Role = acc.Role
			}
			if acc.Email != "" {
				b.Email = acc.Email
			}
			if acc.DisplayName != "" {
				b.DisplayName = acc.DisplayName
			}
			if acc.AvatarURL != "" {
				b.AvatarURL = acc.AvatarURL
			}
			if acc.LastLoginAt != "" {
				b.LastLoginAt = acc.LastLoginAt
			}
			s.state.BoundOAuthAccounts[i] = b
			return b, s.saveStateLocked()
		}
	}
	if acc.ID == "" {
		acc.ID = "oauth-" + crypto.RandomHex(5)
	}
	if acc.BoundAt == "" {
		acc.BoundAt = now
	}
	s.state.BoundOAuthAccounts = append([]BoundOAuthAccount{acc}, s.state.BoundOAuthAccounts...)
	return acc, s.saveStateLocked()
}

func (s *Store) DeleteBoundOAuthAccount(id string) (BoundOAuthAccount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i, b := range s.state.BoundOAuthAccounts {
		if b.ID == id {
			idx = i
			break
		}
	}
	if idx < 0 {
		return BoundOAuthAccount{}, errors.New("NOT_FOUND")
	}
	target := s.state.BoundOAuthAccounts[idx]
	// Lockout safeguard: refuse unlinking a local user's sole remaining login method
	if target.UserID != "" && target.UserID != "admin" {
		for _, u := range s.state.LocalUsers {
			if u.ID == target.UserID && u.PasswordHash == "" {
				rem := 0
				for _, other := range s.state.BoundOAuthAccounts {
					if other.UserID == u.ID && other.ID != target.ID {
						rem++
					}
				}
				if rem == 0 {
					return BoundOAuthAccount{}, fmt.Errorf("CANNOT_UNLINK_SOLE_LOGIN_METHOD:%s", u.Username)
				}
			}
		}
	}
	s.state.BoundOAuthAccounts = append(s.state.BoundOAuthAccounts[:idx], s.state.BoundOAuthAccounts[idx+1:]...)
	return target, s.saveStateLocked()
}

// ---- Monitors Store Methods ----

func (s *Store) ListMonitors() []MonitorTarget {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]MonitorTarget, len(s.state.Monitors))
	copy(out, s.state.Monitors)
	return out
}

func (s *Store) GetMonitor(id string) (MonitorTarget, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, m := range s.state.Monitors {
		if m.ID == id {
			return m, true
		}
	}
	return MonitorTarget{}, false
}

func (s *Store) SaveMonitor(m MonitorTarget) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m.History == nil {
		m.History = []MonitorCheckSample{}
	}
	for i, existing := range s.state.Monitors {
		if existing.ID == m.ID {
			s.state.Monitors[i] = m
			return s.saveStateLocked()
		}
	}
	s.state.Monitors = append(s.state.Monitors, m)
	return s.saveStateLocked()
}

func (s *Store) DeleteMonitor(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, m := range s.state.Monitors {
		if m.ID == id {
			s.state.Monitors = append(s.state.Monitors[:i], s.state.Monitors[i+1:]...)
			_ = s.saveStateLocked()
			return true
		}
	}
	return false
}

// ---- Notification Channels Store Methods ----

func (s *Store) ListNotificationChannels() []NotificationChannelPublic {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]NotificationChannelPublic, 0, len(s.state.NotificationChannels))
	for _, c := range s.state.NotificationChannels {
		out = append(out, c.ToPublic())
	}
	return out
}

func (s *Store) ListRawNotificationChannels() []StoredNotificationChannel {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]StoredNotificationChannel, len(s.state.NotificationChannels))
	copy(out, s.state.NotificationChannels)
	return out
}

func (s *Store) GetNotificationChannel(id string) (StoredNotificationChannel, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, c := range s.state.NotificationChannels {
		if c.ID == id {
			return c, true
		}
	}
	return StoredNotificationChannel{}, false
}

func (s *Store) GetNotificationChannelSecret(id string) string {
	ch, ok := s.GetNotificationChannel(id)
	if !ok || ch.EncryptedSecret == "" {
		return ""
	}
	plain, _ := s.crypto.Decrypt(ch.EncryptedSecret)
	return plain
}

func (s *Store) SaveNotificationChannel(ch StoredNotificationChannel, newSecret *string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	idx := -1
	for i, existing := range s.state.NotificationChannels {
		if existing.ID == ch.ID {
			idx = i
			break
		}
	}
	if idx >= 0 && newSecret == nil {
		ch.EncryptedSecret = s.state.NotificationChannels[idx].EncryptedSecret
		ch.SecretPreview = s.state.NotificationChannels[idx].SecretPreview
		ch.HasSecret = ch.EncryptedSecret != ""
	}
	if newSecret != nil {
		trimmed := strings.TrimSpace(*newSecret)
		if trimmed == "" {
			ch.EncryptedSecret = ""
			ch.SecretPreview = ""
			ch.HasSecret = false
		} else {
			enc, err := s.crypto.Encrypt(trimmed)
			if err != nil {
				return err
			}
			ch.EncryptedSecret = enc
			ch.SecretPreview = crypto.MaskSecret(trimmed)
			ch.HasSecret = true
		}
	}
	if ch.Events == nil {
		ch.Events = []string{}
	}
	if idx >= 0 {
		s.state.NotificationChannels[idx] = ch
	} else {
		s.state.NotificationChannels = append(s.state.NotificationChannels, ch)
	}
	return s.saveStateLocked()
}

func (s *Store) UpdateNotificationChannelStatus(id, status, message string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	for i, c := range s.state.NotificationChannels {
		if c.ID == id {
			c.LastSentAt = now
			c.LastStatus = status
			c.LastMessage = message
			c.UpdatedAt = now
			s.state.NotificationChannels[i] = c
			_ = s.saveStateLocked()
			return
		}
	}
}

func (s *Store) DeleteNotificationChannel(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, c := range s.state.NotificationChannels {
		if c.ID == id {
			s.state.NotificationChannels = append(s.state.NotificationChannels[:i], s.state.NotificationChannels[i+1:]...)
			_ = s.saveStateLocked()
			return true
		}
	}
	return false
}

// UpdateEventRouting assigns which channels subscribe to a specific event type.
func (s *Store) UpdateEventRouting(eventType string, channelIDs []string) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	selected := make(map[string]bool, len(channelIDs))
	for _, id := range channelIDs {
		selected[id] = true
	}
	now := time.Now().UTC().Format(time.RFC3339)
	for i, ch := range s.state.NotificationChannels {
		has := false
		filtered := make([]string, 0, len(ch.Events)+1)
		for _, ev := range ch.Events {
			if ev == eventType {
				has = true
				if selected[ch.ID] {
					filtered = append(filtered, ev)
				}
			} else {
				filtered = append(filtered, ev)
			}
		}
		if selected[ch.ID] && !has {
			filtered = append(filtered, eventType)
		}
		ch.Events = filtered
		ch.UpdatedAt = now
		s.state.NotificationChannels[i] = ch
	}
	return s.saveStateLocked()
}

// ---- Event Center Rules & History Store Methods ----

func (s *Store) ListEventRules() []SystemEventRule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SystemEventRule, len(s.state.EventRules))
	copy(out, s.state.EventRules)
	return out
}

func (s *Store) SaveEventRule(rule SystemEventRule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rule.ChannelIDs == nil {
		rule.ChannelIDs = []string{}
	}
	for i, r := range s.state.EventRules {
		if r.ID == rule.ID {
			s.state.EventRules[i] = rule
			return s.saveStateLocked()
		}
	}
	s.state.EventRules = append([]SystemEventRule{rule}, s.state.EventRules...)
	return s.saveStateLocked()
}

func (s *Store) DeleteEventRule(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, r := range s.state.EventRules {
		if r.ID == id {
			s.state.EventRules = append(s.state.EventRules[:i], s.state.EventRules[i+1:]...)
			_ = s.saveStateLocked()
			return true
		}
	}
	return false
}

func (s *Store) ListEventHistory() []SystemEventRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]SystemEventRecord, len(s.state.EventHistory))
	copy(out, s.state.EventHistory)
	return out
}

func (s *Store) AppendEventRecord(rec SystemEventRecord) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.NotifiedChannelIDs == nil {
		rec.NotifiedChannelIDs = []string{}
	}
	if rec.NotifiedChannelNames == nil {
		rec.NotifiedChannelNames = []string{}
	}
	s.state.EventHistory = append([]SystemEventRecord{rec}, s.state.EventHistory...)
	if len(s.state.EventHistory) > 300 {
		s.state.EventHistory = s.state.EventHistory[:300]
	}
	_ = s.saveStateLocked()
}

func (s *Store) AckEventRecord(id, actor string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	for i, r := range s.state.EventHistory {
		if r.ID == id {
			r.Acknowledged = true
			r.AcknowledgedAt = now
			r.AcknowledgedBy = actor
			s.state.EventHistory[i] = r
			_ = s.saveStateLocked()
			return true
		}
	}
	return false
}

func (s *Store) AckAllEvents(actor string) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	count := 0
	for i, r := range s.state.EventHistory {
		if !r.Acknowledged {
			r.Acknowledged = true
			r.AcknowledgedAt = now
			r.AcknowledgedBy = actor
			s.state.EventHistory[i] = r
			count++
		}
	}
	if count > 0 {
		_ = s.saveStateLocked()
	}
	return count
}

func (s *Store) ClearEventHistory() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	count := len(s.state.EventHistory)
	s.state.EventHistory = []SystemEventRecord{}
	_ = s.saveStateLocked()
	return count
}

// ---- Cron Jobs Store Methods ----

func (s *Store) ListCronJobs() []CronJob {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]CronJob, len(s.state.CronJobs))
	copy(out, s.state.CronJobs)
	return out
}

func (s *Store) GetCronJob(id string) (CronJob, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, j := range s.state.CronJobs {
		if j.ID == id {
			return j, true
		}
	}
	return CronJob{}, false
}

func (s *Store) SaveCronJob(job CronJob) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if job.TargetIDs == nil {
		job.TargetIDs = []string{}
	}
	for i, existing := range s.state.CronJobs {
		if existing.ID == job.ID {
			s.state.CronJobs[i] = job
			return s.saveStateLocked()
		}
	}
	s.state.CronJobs = append(s.state.CronJobs, job)
	return s.saveStateLocked()
}

func (s *Store) DeleteCronJob(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, j := range s.state.CronJobs {
		if j.ID == id {
			if j.SystemProtected {
				return false, errors.New("SYSTEM_PROTECTED_JOB")
			}
			s.state.CronJobs = append(s.state.CronJobs[:i], s.state.CronJobs[i+1:]...)
			_ = s.saveStateLocked()
			return true, nil
		}
	}
	return false, nil
}

// ---- Backup Schedules, Settings & Archives Store Methods ----

func (s *Store) ListBackupSchedules() []BackupSchedule {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]BackupSchedule, len(s.state.BackupSchedules))
	copy(out, s.state.BackupSchedules)
	return out
}

func (s *Store) GetBackupSchedule(id string) (BackupSchedule, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, sc := range s.state.BackupSchedules {
		if sc.ID == id {
			return sc, true
		}
	}
	return BackupSchedule{}, false
}

func (s *Store) SaveBackupSchedule(sc BackupSchedule) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if sc.Scopes == nil {
		sc.Scopes = []string{}
	}
	for i, existing := range s.state.BackupSchedules {
		if existing.ID == sc.ID {
			s.state.BackupSchedules[i] = sc
			return s.saveStateLocked()
		}
	}
	s.state.BackupSchedules = append([]BackupSchedule{sc}, s.state.BackupSchedules...)
	return s.saveStateLocked()
}

func (s *Store) DeleteBackupSchedule(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, sc := range s.state.BackupSchedules {
		if sc.ID == id {
			s.state.BackupSchedules = append(s.state.BackupSchedules[:i], s.state.BackupSchedules[i+1:]...)
			_ = s.saveStateLocked()
			return true
		}
	}
	return false
}

func (s *Store) GetBackupSettings() BackupSettings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	return s.state.BackupSettings
}

func (s *Store) SaveBackupSettings(bs BackupSettings) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	bs.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	s.state.BackupSettings = bs
	return s.saveStateLocked()
}

func (s *Store) ListBackupArchives() []BackupArchiveRecord {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]BackupArchiveRecord, len(s.state.BackupArchives))
	copy(out, s.state.BackupArchives)
	return out
}

func (s *Store) GetBackupArchive(id string) (BackupArchiveRecord, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.state.BackupArchives {
		if a.ID == id {
			return a, true
		}
	}
	return BackupArchiveRecord{}, false
}

func (s *Store) SaveBackupArchive(rec BackupArchiveRecord) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, a := range s.state.BackupArchives {
		if a.ID == rec.ID {
			s.state.BackupArchives[i] = rec
			return s.saveStateLocked()
		}
	}
	s.state.BackupArchives = append([]BackupArchiveRecord{rec}, s.state.BackupArchives...)
	if len(s.state.BackupArchives) > 200 {
		s.state.BackupArchives = s.state.BackupArchives[:200]
	}
	return s.saveStateLocked()
}

func (s *Store) DeleteBackupArchive(id string) (BackupArchiveRecord, bool) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, a := range s.state.BackupArchives {
		if a.ID == id {
			s.state.BackupArchives = append(s.state.BackupArchives[:i], s.state.BackupArchives[i+1:]...)
			_ = s.saveStateLocked()
			return a, true
		}
	}
	return BackupArchiveRecord{}, false
}

// ---- MCP Tokens & Access Logs Store Methods ----

func (s *Store) ListMcpTokens() []McpTokenPublic {
	return s.ListMcpTokensByOwner("", true)
}

func (s *Store) ListMcpTokensByOwner(ownerUserID string, includeAll bool) []McpTokenPublic {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]McpTokenPublic, 0, len(s.state.McpTokens))
	for _, t := range s.state.McpTokens {
		if !includeAll && t.OwnerUserID != ownerUserID {
			continue
		}
		out = append(out, t.ToPublic())
	}
	return out
}

func (s *Store) FindMcpTokenByHash(hash string) (StoredMcpToken, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.state.McpTokens {
		if crypto.SafeEqual(t.TokenHash, hash) {
			return t, true
		}
	}
	return StoredMcpToken{}, false
}

func (s *Store) GetMcpToken(id string) (StoredMcpToken, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, t := range s.state.McpTokens {
		if t.ID == id {
			return t, true
		}
	}
	return StoredMcpToken{}, false
}

func (s *Store) SaveMcpToken(tok StoredMcpToken) error {
	s.mu.Lock()
	defer s.mu.Unlock()
	if tok.Scopes == nil {
		tok.Scopes = []string{}
	}
	for i, existing := range s.state.McpTokens {
		if existing.ID == tok.ID {
			s.state.McpTokens[i] = tok
			return s.saveStateLocked()
		}
	}
	s.state.McpTokens = append([]StoredMcpToken{tok}, s.state.McpTokens...)
	return s.saveStateLocked()
}

func (s *Store) TouchMcpToken(id, ip string) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	for i, t := range s.state.McpTokens {
		if t.ID == id {
			t.CallCount++
			t.LastUsedAt = now
			t.LastUsedIP = ip
			t.UpdatedAt = now
			s.state.McpTokens[i] = t
			_ = s.saveStateLocked()
			return
		}
	}
}

func (s *Store) DeleteMcpToken(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i, t := range s.state.McpTokens {
		if t.ID == id {
			s.state.McpTokens = append(s.state.McpTokens[:i], s.state.McpTokens[i+1:]...)
			_ = s.saveStateLocked()
			return true
		}
	}
	return false
}

func (s *Store) ListMcpAccessLogs(limit int) []McpAccessLog {
	return s.ListMcpAccessLogsByOwner(limit, "", true)
}

func (s *Store) ListMcpAccessLogsByOwner(limit int, ownerUserID string, includeAll bool) []McpAccessLog {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if limit <= 0 || limit > 300 {
		limit = 100
	}
	out := make([]McpAccessLog, 0, min(limit, len(s.state.McpAccessLogs)))
	for _, entry := range s.state.McpAccessLogs {
		if !includeAll && entry.OwnerUserID != ownerUserID {
			continue
		}
		out = append(out, entry)
		if len(out) >= limit {
			break
		}
	}
	return out
}

func (s *Store) AppendMcpAccessLog(entry McpAccessLog) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if entry.ID == "" {
		entry.ID = "mcplog-" + crypto.RandomHex(5)
	}
	if entry.CreatedAt == "" {
		entry.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	s.state.McpAccessLogs = append([]McpAccessLog{entry}, s.state.McpAccessLogs...)
	if len(s.state.McpAccessLogs) > 300 {
		s.state.McpAccessLogs = s.state.McpAccessLogs[:300]
	}
	_ = s.saveStateLocked()
}

func (s *Store) ClearMcpAccessLogs() int {
	return s.ClearMcpAccessLogsByOwner("", true)
}

func (s *Store) ClearMcpAccessLogsByOwner(ownerUserID string, clearAll bool) int {
	s.mu.Lock()
	defer s.mu.Unlock()
	if clearAll {
		n := len(s.state.McpAccessLogs)
		s.state.McpAccessLogs = []McpAccessLog{}
		_ = s.saveStateLocked()
		return n
	}
	kept := make([]McpAccessLog, 0, len(s.state.McpAccessLogs))
	cleared := 0
	for _, entry := range s.state.McpAccessLogs {
		if entry.OwnerUserID == ownerUserID {
			cleared++
		} else {
			kept = append(kept, entry)
		}
	}
	s.state.McpAccessLogs = kept
	_ = s.saveStateLocked()
	return cleared
}

// ---- Raw State Snapshot / Import for Data Migration & Backup Manager ----

// ExportRawStateMap returns a JSON-serialized map of the entire persisted state.
func (s *Store) ExportRawStateMap() (map[string]json.RawMessage, error) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := s.buildStateMapLocked()
	raw, err := json.Marshal(out)
	if err != nil {
		return nil, err
	}
	var m map[string]json.RawMessage
	if err := json.Unmarshal(raw, &m); err != nil {
		return nil, err
	}
	return m, nil
}

// ImportRawStateKeys replaces or merges specific top-level state keys and persists atomically.
func (s *Store) ImportRawStateKeys(updates map[string]json.RawMessage, mode string) (map[string]int, error) {
	s.mu.Lock()
	defer s.mu.Unlock()

	curMap := s.buildStateMapLocked()
	curBytes, err := json.Marshal(curMap)
	if err != nil {
		return nil, err
	}
	var merged map[string]json.RawMessage
	if err := json.Unmarshal(curBytes, &merged); err != nil {
		return nil, err
	}

	counts := make(map[string]int)
	for key, incomingRaw := range updates {
		if mode == "merge" {
			var incArr []map[string]any
			var curArr []map[string]any
			if json.Unmarshal(incomingRaw, &incArr) == nil {
				_ = json.Unmarshal(merged[key], &curArr)
				byID := make(map[string]int, len(curArr))
				for i, item := range curArr {
					if id, ok := item["id"].(string); ok && id != "" {
						byID[id] = i
					} else if prov, ok := item["provider"].(string); ok && prov != "" {
						byID["provider:"+prov] = i
					}
				}
				for _, item := range incArr {
					var k string
					if id, ok := item["id"].(string); ok && id != "" {
						k = id
					} else if prov, ok := item["provider"].(string); ok && prov != "" {
						k = "provider:" + prov
					}
					if k != "" {
						if pos, exists := byID[k]; exists {
							curArr[pos] = item
						} else {
							byID[k] = len(curArr)
							curArr = append(curArr, item)
						}
					} else {
						curArr = append(curArr, item)
					}
				}
				if b, mErr := json.Marshal(curArr); mErr == nil {
					merged[key] = b
				}
				counts[key] = len(incArr)
				continue
			}
			var incObj map[string]any
			var curObj map[string]any
			if json.Unmarshal(incomingRaw, &incObj) == nil && json.Unmarshal(merged[key], &curObj) == nil && curObj != nil {
				for k, v := range incObj {
					curObj[k] = v
				}
				if b, mErr := json.Marshal(curObj); mErr == nil {
					merged[key] = b
				}
				counts[key] = len(incObj)
				continue
			}
		}
		// overwrite mode or scalar/object fallback
		merged[key] = incomingRaw
		var arr []any
		if json.Unmarshal(incomingRaw, &arr) == nil {
			counts[key] = len(arr)
		} else {
			counts[key] = 1
		}
	}

	if err := s.saveRawStateMapLocked(merged); err != nil {
		return nil, err
	}
	// Reload in-memory state cleanly from the active storage engine
	maxAudit := s.state.Security.MaxAuditSizeBytes
	if err := s.loadState(maxAudit); err != nil {
		return nil, err
	}
	return counts, nil
}
