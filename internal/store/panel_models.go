package store

import (
	"errors"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
)

// ---- Batch 5: Host Panel, OpenResty/Websites, Container Prefs, SSL/ACME, Databases & Backups ----

// PanelComposeStack persists a Docker Compose stack definition per node.
type PanelComposeStack struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	NodeID      string `json:"nodeId"`
	WorkDir     string `json:"workDir"`
	ComposeFile string `json:"composeFile,omitempty"`
	ComposeYaml string `json:"composeYaml"`
	LastStatus  string `json:"lastStatus,omitempty"`
	CreatedAt   string `json:"createdAt"`
	UpdatedAt   string `json:"updatedAt"`
}

// PanelOpenRestyConfig persists unified single-directory OpenResty configuration per node.
type PanelOpenRestyConfig struct {
	NodeID        string `json:"nodeId"`
	BaseDir       string `json:"baseDir"`
	HTTPPort      int    `json:"httpPort"`
	HTTPSPort     int    `json:"httpsPort"`
	Image         string `json:"image"`
	ContainerName string `json:"containerName"`
	Mode          string `json:"mode"` // "docker" | "native"
	UpdatedAt     string `json:"updatedAt"`
}

// PanelWebsiteDomainEntry describes one domain/port listener row for a managed website.
type PanelWebsiteDomainEntry struct {
	Domain        string `json:"domain"`
	Hostname      string `json:"hostname,omitempty"`
	Port          int    `json:"port"`
	AllowFirewall bool   `json:"allowFirewall,omitempty"`
	SSL           bool   `json:"ssl,omitempty"`
}

// PanelWebsiteGroup organizes managed websites into custom categories.
type PanelWebsiteGroup struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Color     string `json:"color,omitempty"`
	Remark    string `json:"remark,omitempty"`
	CreatedAt string `json:"createdAt"`
}

// PanelWebsite persists a managed OpenResty/Nginx virtual host.
type PanelWebsite struct {
	ID              string                    `json:"id"`
	NodeID          string                    `json:"nodeId"`
	Name            string                    `json:"name"`
	PrimaryDomain   string                    `json:"primaryDomain"`
	Aliases         []string                  `json:"aliases"`
	DomainEntries   []PanelWebsiteDomainEntry `json:"domainEntries,omitempty"`
	Type            string                    `json:"type"` // "static" | "proxy" | "redirect" | "subsite" | "tcp_udp"
	ProjectType     string                    `json:"projectType,omitempty"`
	RuntimeLanguage string                    `json:"runtimeLanguage,omitempty"`
	RuntimeMode     string                    `json:"runtimeMode,omitempty"`
	RuntimeID       string                    `json:"runtimeId,omitempty"`
	RuntimeName     string                    `json:"runtimeName,omitempty"`
	AppID           string                    `json:"appId,omitempty"`
	AppName         string                    `json:"appName,omitempty"`
	AppSource       string                    `json:"appSource,omitempty"`
	GroupID         string                    `json:"groupId,omitempty"`
	GroupName       string                    `json:"groupName,omitempty"`
	Alias           string                    `json:"alias,omitempty"`
	Enabled         bool                      `json:"enabled"`
	ListenIPv6      bool                      `json:"listenIpv6,omitempty"`
	AllowFirewall   bool                      `json:"allowFirewall,omitempty"`
	HTTPPort        int                       `json:"httpPort"`
	HTTPSEnabled    bool                      `json:"httpsEnabled"`
	HTTPSPort       int                       `json:"httpsPort"`
	ForceHTTPS      bool                      `json:"forceHttps"`
	HTTP2           bool                      `json:"http2"`
	Gzip            bool                      `json:"gzip"`
	WebSocket       bool                      `json:"websocket"`
	RootDir         string                    `json:"rootDir"`
	ConfPath        string                    `json:"confPath"`
	CertDir         string                    `json:"certDir"`
	SslCertID       string                    `json:"sslCertId,omitempty"`
	ProxyPass       string                    `json:"proxyPass,omitempty"`
	RedirectURL     string                    `json:"redirectUrl,omitempty"`
	RedirectCode    int                       `json:"redirectCode,omitempty"`
	SubsitePath     string                    `json:"subsitePath,omitempty"`
	ParentSiteID    string                    `json:"parentSiteId,omitempty"`
	TcpProtocol     string                    `json:"tcpProtocol,omitempty"`
	TcpListenPort   int                       `json:"tcpListenPort,omitempty"`
	TcpTarget       string                    `json:"tcpTarget,omitempty"`
	IndexFiles         string                    `json:"indexFiles,omitempty"`
	RunSubDir          string                    `json:"runSubDir,omitempty"`
	RewritePreset      string                    `json:"rewritePreset,omitempty"`
	RewriteConf        string                    `json:"rewriteConf,omitempty"`
	FastcgiPass        string                    `json:"fastcgiPass,omitempty"`
	RunCommand         string                    `json:"runCommand,omitempty"`
	RunDir             string                    `json:"runDir,omitempty"`
	HSTS               bool                      `json:"hsts,omitempty"`
	ClientMaxBodySize  string                    `json:"clientMaxBodySize,omitempty"`
	AntiHotlinkEnabled bool                      `json:"antiHotlinkEnabled,omitempty"`
	AntiHotlinkDomains string                    `json:"antiHotlinkDomains,omitempty"`
	AntiHotlinkExts    string                    `json:"antiHotlinkExts,omitempty"`
	RateLimitEnabled   bool                      `json:"rateLimitEnabled,omitempty"`
	RateLimitConn      int                       `json:"rateLimitConn,omitempty"`
	RateLimitRate      string                    `json:"rateLimitRate,omitempty"`
	IpAccessMode       string                    `json:"ipAccessMode,omitempty"` // "" | "allow" | "deny"
	IpAccessList       string                    `json:"ipAccessList,omitempty"`
	WafEnabled         bool                      `json:"wafEnabled,omitempty"`
	WafMode            string                    `json:"wafMode,omitempty"` // "block" | "log"
	WafSqlInjection    bool                      `json:"wafSqlInjection,omitempty"`
	WafXss             bool                      `json:"wafXss,omitempty"`
	WafPathTraversal   bool                      `json:"wafPathTraversal,omitempty"`
	WafScannerBlock    bool                      `json:"wafScannerBlock,omitempty"`
	WafCcEnabled       bool                      `json:"wafCcEnabled,omitempty"`
	WafCcRate          int                       `json:"wafCcRate,omitempty"`
	WafCcBurst         int                       `json:"wafCcBurst,omitempty"`
	WafCcStatus        int                       `json:"wafCcStatus,omitempty"`
	WafIpWhitelist      string                    `json:"wafIpWhitelist,omitempty"`
	WafCustomRules      string                    `json:"wafCustomRules,omitempty"`
	ProxyRules          []PanelProxyRule          `json:"proxyRules,omitempty"`
	AlertEnabled        bool                      `json:"alertEnabled,omitempty"`
	AlertSslExpireDays  int                       `json:"alertSslExpireDays,omitempty"`
	AlertOnSiteDown     bool                      `json:"alertOnSiteDown,omitempty"`
	AlertHealthPath     string                    `json:"alertHealthPath,omitempty"`
	AlertExpectedStatus int                       `json:"alertExpectedStatus,omitempty"`
	AlertChannelIDs     []string                  `json:"alertChannelIds,omitempty"`
	AlertLastCheckAt    string                    `json:"alertLastCheckAt,omitempty"`
	AlertLastStatus     string                    `json:"alertLastStatus,omitempty"` // healthy | warning | critical | ""
	AlertLastMessage    string                    `json:"alertLastMessage,omitempty"`
	DatabaseID          string                    `json:"databaseId,omitempty"`
	DatabaseName        string                    `json:"databaseName,omitempty"`
	FtpAccount          string                    `json:"ftpAccount,omitempty"`
	Remark              string                    `json:"remark,omitempty"`
	CreatedAt           string                    `json:"createdAt"`
	UpdatedAt           string                    `json:"updatedAt"`
}

// PanelProxyHeader represents a custom HTTP request or response header for a reverse proxy location rule.
type PanelProxyHeader struct {
	Name  string `json:"name"`
	Value string `json:"value"`
}

// PanelProxyRule defines an advanced per-location reverse proxy rule (multi-path, caching, timeouts, headers).
type PanelProxyRule struct {
	ID              string             `json:"id"`
	Name            string             `json:"name,omitempty"`
	Path            string             `json:"path"`
	Target          string             `json:"target"`
	Host            string             `json:"host,omitempty"`
	StripPrefix     bool               `json:"stripPrefix,omitempty"`
	WebSocket       bool               `json:"websocket,omitempty"`
	CacheEnabled    bool               `json:"cacheEnabled,omitempty"`
	CacheTTL        string             `json:"cacheTtl,omitempty"`
	ConnectTimeout  int                `json:"connectTimeout,omitempty"`
	ReadTimeout     int                `json:"readTimeout,omitempty"`
	RequestHeaders  []PanelProxyHeader `json:"requestHeaders,omitempty"`
	ResponseHeaders []PanelProxyHeader `json:"responseHeaders,omitempty"`
	Enabled         bool               `json:"enabled"`
}

// PanelWebsiteSnapshot stores a point-in-time Nginx config snapshot for one-click rollback.
type PanelWebsiteSnapshot struct {
	ID            string `json:"id"`
	WebsiteID     string `json:"websiteId"`
	NodeID        string `json:"nodeId"`
	PrimaryDomain string `json:"primaryDomain"`
	ConfPath      string `json:"confPath"`
	Content       string `json:"content"`
	Reason        string `json:"reason"`
	Actor         string `json:"actor,omitempty"`
	CreatedAt     string `json:"createdAt"`
}

// PanelWebsiteBackup stores metadata for a website archive backup (files and/or Nginx config).
type PanelWebsiteBackup struct {
	ID            string `json:"id"`
	WebsiteID     string `json:"websiteId"`
	NodeID        string `json:"nodeId"`
	PrimaryDomain string `json:"primaryDomain"`
	Alias         string `json:"alias"`
	Filename      string `json:"filename"`
	FilePath      string `json:"filePath"`
	SizeBytes     int64  `json:"sizeBytes"`
	IncludeFiles  bool   `json:"includeFiles"`
	IncludeConf   bool   `json:"includeConf"`
	Remark        string `json:"remark,omitempty"`
	CreatedAt     string `json:"createdAt"`
}

// PanelRuntimeEnvironment persists a managed multi-language runtime environment (PHP/Java/Node.js/Go/Python/.NET).
type PanelRuntimeEnvironment struct {
	ID              string   `json:"id"`
	NodeID          string   `json:"nodeId"`
	Language        string   `json:"language"` // php | java | node | go | python | dotnet
	Name            string   `json:"name"`
	Directory       string   `json:"directory"`
	Source          string   `json:"source"` // appstore | local | build
	Version         string   `json:"version"`
	Image           string   `json:"image"`
	Port            string   `json:"port"`
	RuntimeMode     string   `json:"runtimeMode,omitempty"`     // traditional | swoole | thinkphp | async
	UpstreamAddress string   `json:"upstreamAddress,omitempty"` // e.g. 127.0.0.1:9000 or http://127.0.0.1:3000
	RunCommand      string   `json:"runCommand,omitempty"`      // default startup command for app runtimes
	ContainerName   string   `json:"containerName,omitempty"`
	Status          string   `json:"status"` // running | stopped | building | error
	Extensions      []string `json:"extensions"`
	Logs            string   `json:"logs,omitempty"`
	Remark          string   `json:"remark,omitempty"`
	CreatedAt       string   `json:"createdAt"`
	UpdatedAt       string   `json:"updatedAt"`
}

// PanelAutoUpdateResult records the outcome of pulling and rebuilding a single container.
type PanelAutoUpdateResult struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	Image      string `json:"image"`
	Mode       string `json:"mode,omitempty"`       // compose | recreate
	Status     string `json:"status"`               // updated | up_to_date | skipped | error
	OldImageID string `json:"oldImageId,omitempty"` // short sha256
	NewImageID string `json:"newImageId,omitempty"` // short sha256
	Message    string `json:"message"`
	UpdatedAt  string `json:"updatedAt,omitempty"`
}

// PanelAutoUpdateConfig configures scheduled automatic image pulling and container rebuilding per node.
type PanelAutoUpdateConfig struct {
	Enabled        bool                    `json:"enabled"`
	CronExpression string                  `json:"cronExpression"`
	OnlyIfChanged  bool                    `json:"onlyIfChanged"`
	CleanupOld     bool                    `json:"cleanupOld"`
	LastRunAt      string                  `json:"lastRunAt,omitempty"`
	LastStatus     string                  `json:"lastStatus,omitempty"` // success | partial | error | skipped
	LastSummary    string                  `json:"lastSummary,omitempty"`
	LastResults    []PanelAutoUpdateResult `json:"lastResults,omitempty"`
}

// DefaultPanelAutoUpdateConfig returns safe defaults for per-node scheduled container updates.
func DefaultPanelAutoUpdateConfig() PanelAutoUpdateConfig {
	return PanelAutoUpdateConfig{
		Enabled:        false,
		CronExpression: "0 4 * * *",
		OnlyIfChanged:  true,
		CleanupOld:     false,
		LastResults:    []PanelAutoUpdateResult{},
	}
}

// PanelContainerPrefs persists per-node container pinning, hiding, auto-update flags, schedule config, and custom remarks.
type PanelContainerPrefs struct {
	Pinned           []string              `json:"pinned"`
	Hidden           []string              `json:"hidden"`
	AutoUpdate       []string              `json:"autoUpdate"`
	AutoUpdateConfig PanelAutoUpdateConfig `json:"autoUpdateConfig"`
	Remarks          map[string]string     `json:"remarks"`
	UpdatedAt        string                `json:"updatedAt,omitempty"`
}

// StoredDockerRepo persists a Docker image registry configuration with encrypted password.
type StoredDockerRepo struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Type              string `json:"type"` // dockerhub | ghcr | aliyun | harbor | quay | custom
	URL               string `json:"url"`
	Namespace         string `json:"namespace,omitempty"`
	AuthRequired      bool   `json:"authRequired"`
	Username          string `json:"username,omitempty"`
	PasswordEncrypted string `json:"passwordEncrypted,omitempty"`
	PasswordPreview   string `json:"passwordPreview,omitempty"`
	IsDefault         bool   `json:"isDefault"`
	Enabled           bool   `json:"enabled"`
	Status            string `json:"status,omitempty"` // online | error | unknown
	LastCheckedAt     string `json:"lastCheckedAt,omitempty"`
	Remark            string `json:"remark,omitempty"`
	CreatedAt         string `json:"createdAt"`
	UpdatedAt         string `json:"updatedAt"`
}

// PublicDockerRepo redacts the encrypted password for API responses.
type PublicDockerRepo struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Type            string `json:"type"`
	URL             string `json:"url"`
	Namespace       string `json:"namespace,omitempty"`
	AuthRequired    bool   `json:"authRequired"`
	Username        string `json:"username,omitempty"`
	HasPassword     bool   `json:"hasPassword"`
	PasswordPreview string `json:"passwordPreview,omitempty"`
	IsDefault       bool   `json:"isDefault"`
	Enabled         bool   `json:"enabled"`
	Status          string `json:"status,omitempty"`
	LastCheckedAt   string `json:"lastCheckedAt,omitempty"`
	Remark          string `json:"remark,omitempty"`
	CreatedAt       string `json:"createdAt"`
	UpdatedAt       string `json:"updatedAt"`
}

func (r StoredDockerRepo) ToPublic() PublicDockerRepo {
	return PublicDockerRepo{
		ID:              r.ID,
		Name:            r.Name,
		Type:            r.Type,
		URL:             r.URL,
		Namespace:       r.Namespace,
		AuthRequired:    r.AuthRequired,
		Username:        r.Username,
		HasPassword:     r.PasswordEncrypted != "",
		PasswordPreview: r.PasswordPreview,
		IsDefault:       r.IsDefault,
		Enabled:         r.Enabled,
		Status:          r.Status,
		LastCheckedAt:   r.LastCheckedAt,
		Remark:          r.Remark,
		CreatedAt:       r.CreatedAt,
		UpdatedAt:       r.UpdatedAt,
	}
}

// ComposeTemplate stores a user-created Docker Compose template.
type ComposeTemplate struct {
	ID          string `json:"id"`
	Name        string `json:"name"`
	Category    string `json:"category"`
	Description string `json:"description,omitempty"`
	EnvHint     string `json:"envHint,omitempty"`
	ComposeYaml string `json:"composeYaml"`
	Builtin     bool   `json:"builtin"`
	CreatedBy   string `json:"createdBy,omitempty"`
	CreatedAt   string `json:"createdAt"`
	UpdatedAt   string `json:"updatedAt"`
}

// DockerDaemonSettings stores per-node Docker daemon configuration (daemon.json fields).
type DockerDaemonSettings struct {
	Enabled             bool     `json:"enabled"`
	Running             bool     `json:"running"`
	Version             string   `json:"version,omitempty"`
	RegistryMirrors     []string `json:"registryMirrors"`
	InsecureRegistries  []string `json:"insecureRegistries"`
	IPv6                bool     `json:"ipv6"`
	LogOptionEnabled    bool     `json:"logOptionEnabled"`
	LogDriver           string   `json:"logDriver,omitempty"`
	LogMaxSize          string   `json:"logMaxSize,omitempty"`
	LogMaxFile          string   `json:"logMaxFile,omitempty"`
	Iptables            bool     `json:"iptables"`
	NvidiaGpuSupport    bool     `json:"nvidiaGpuSupport"`
	LiveRestore         bool     `json:"liveRestore"`
	CgroupDriver        string   `json:"cgroupDriver"` // cgroupfs | systemd
	UnixSocket          string   `json:"unixSocket"`
	DataRoot            string   `json:"dataRoot,omitempty"`
	StorageDriver       string   `json:"storageDriver,omitempty"`
	DNS                 []string `json:"dns"`
	DefaultAddressPools []string `json:"defaultAddressPools"`
	RawDaemonJSON       string   `json:"rawDaemonJson,omitempty"`
	UpdatedAt           string   `json:"updatedAt,omitempty"`
}

func DefaultDockerDaemonSettings() DockerDaemonSettings {
	return DockerDaemonSettings{
		Enabled:             true,
		Running:             true,
		RegistryMirrors:     []string{},
		InsecureRegistries:  []string{},
		Iptables:            true,
		LogDriver:           "json-file",
		LogMaxSize:          "100m",
		LogMaxFile:          "3",
		CgroupDriver:        "cgroupfs",
		UnixSocket:          "unix:///var/run/docker.sock",
		DataRoot:            "/var/lib/docker",
		StorageDriver:       "overlay2",
		DNS:                 []string{},
		DefaultAddressPools: []string{},
	}
}

// StoredAcmeAccount persists an ACME CA account with encrypted EAB HMAC key.
type StoredAcmeAccount struct {
	ID                  string `json:"id"`
	Name                string `json:"name"`
	Email               string `json:"email"`
	Provider            string `json:"provider"` // letsencrypt | letsencrypt_staging | zerossl | google | buypass | custom
	DirectoryURL        string `json:"directoryUrl,omitempty"`
	KeyAlgorithm        string `json:"keyAlgorithm"` // EC-256 | EC-384 | RSA-2048 | RSA-4096
	EabKid              string `json:"eabKid,omitempty"`
	EabHmacKeyEncrypted string `json:"eabHmacKeyEncrypted,omitempty"`
	IsDefault           bool   `json:"isDefault"`
	Status              string `json:"status"` // active | pending | error
	LastError           string `json:"lastError,omitempty"`
	CreatedAt           string `json:"createdAt"`
	UpdatedAt           string `json:"updatedAt"`
}

// PublicAcmeAccount is the redacted API projection of StoredAcmeAccount.
type PublicAcmeAccount struct {
	ID            string `json:"id"`
	Name          string `json:"name"`
	Email         string `json:"email"`
	Provider      string `json:"provider"`
	DirectoryURL  string `json:"directoryUrl,omitempty"`
	KeyAlgorithm  string `json:"keyAlgorithm"`
	EabKid        string `json:"eabKid,omitempty"`
	HasEabHmacKey bool   `json:"hasEabHmacKey"`
	IsDefault     bool   `json:"isDefault"`
	Status        string `json:"status"`
	LastError     string `json:"lastError,omitempty"`
	CreatedAt     string `json:"createdAt"`
	UpdatedAt     string `json:"updatedAt"`
}

// ToPublic redacts EAB HMAC key material.
func (a StoredAcmeAccount) ToPublic() PublicAcmeAccount {
	return PublicAcmeAccount{
		ID:            a.ID,
		Name:          a.Name,
		Email:         a.Email,
		Provider:      a.Provider,
		DirectoryURL:  a.DirectoryURL,
		KeyAlgorithm:  a.KeyAlgorithm,
		EabKid:        a.EabKid,
		HasEabHmacKey: a.EabHmacKeyEncrypted != "",
		IsDefault:     a.IsDefault,
		Status:        a.Status,
		LastError:     a.LastError,
		CreatedAt:     a.CreatedAt,
		UpdatedAt:     a.UpdatedAt,
	}
}

// SslCertDeployment tracks where a managed SSL certificate has been pushed.
type SslCertDeployment struct {
	ID            string `json:"id"`
	Kind          string `json:"kind"` // website | panel_https | custom_path
	NodeID        string `json:"nodeId"`
	WebsiteID     string `json:"websiteId,omitempty"`
	WebsiteDomain string `json:"websiteDomain,omitempty"`
	TargetDir     string `json:"targetDir,omitempty"`
	Remark        string `json:"remark,omitempty"`
	DeployedAt    string `json:"deployedAt"`
	Status        string `json:"status"` // synced | error
	Message       string `json:"message,omitempty"`
}

// StoredSslCertificate persists a managed SSL certificate with AES-256-GCM encrypted private key PEM.
type StoredSslCertificate struct {
	ID                string              `json:"id"`
	Name              string              `json:"name"`
	PrimaryDomain     string              `json:"primaryDomain"`
	Domains           []string            `json:"domains"`
	Source            string              `json:"source"` // acme_dns | acme_http | manual_upload | self_signed | node_imported
	Status            string              `json:"status"` // valid | expiring | expired | pending | issuing | failed
	AcmeAccountID     string              `json:"acmeAccountId,omitempty"`
	DnsProviderID     string              `json:"dnsProviderId,omitempty"`
	WebrootNodeID     string              `json:"webrootNodeId,omitempty"`
	WebrootPath       string              `json:"webrootPath,omitempty"`
	KeyAlgorithm      string              `json:"keyAlgorithm"`
	Issuer            string              `json:"issuer,omitempty"`
	Subject           string              `json:"subject,omitempty"`
	SerialNumber      string              `json:"serialNumber,omitempty"`
	FingerprintSha256 string              `json:"fingerprintSha256,omitempty"`
	ValidFrom         string              `json:"validFrom,omitempty"`
	ValidTo           string              `json:"validTo,omitempty"`
	DaysRemaining     *int                `json:"daysRemaining,omitempty"`
	CertPem           string              `json:"certPem,omitempty"`
	KeyPemEncrypted   string              `json:"keyPemEncrypted,omitempty"`
	AutoRenew         bool                `json:"autoRenew"`
	RenewBeforeDays   int                 `json:"renewBeforeDays"`
	AutoPushOnRenew   bool                `json:"autoPushOnRenew"`
	Deployments       []SslCertDeployment `json:"deployments"`
	LastIssuedAt      string              `json:"lastIssuedAt,omitempty"`
	LastRenewedAt     string              `json:"lastRenewedAt,omitempty"`
	LastError         string              `json:"lastError,omitempty"`
	LastLog           string              `json:"lastLog,omitempty"`
	Remark            string              `json:"remark,omitempty"`
	CreatedAt         string              `json:"createdAt"`
	UpdatedAt         string              `json:"updatedAt"`
}

// PublicSslCertificate is the redacted API projection of StoredSslCertificate (omits certPem and encrypted key).
type PublicSslCertificate struct {
	ID                string              `json:"id"`
	Name              string              `json:"name"`
	PrimaryDomain     string              `json:"primaryDomain"`
	Domains           []string            `json:"domains"`
	Source            string              `json:"source"`
	Status            string              `json:"status"`
	AcmeAccountID     string              `json:"acmeAccountId,omitempty"`
	DnsProviderID     string              `json:"dnsProviderId,omitempty"`
	WebrootNodeID     string              `json:"webrootNodeId,omitempty"`
	WebrootPath       string              `json:"webrootPath,omitempty"`
	KeyAlgorithm      string              `json:"keyAlgorithm"`
	Issuer            string              `json:"issuer,omitempty"`
	Subject           string              `json:"subject,omitempty"`
	SerialNumber      string              `json:"serialNumber,omitempty"`
	FingerprintSha256 string              `json:"fingerprintSha256,omitempty"`
	ValidFrom         string              `json:"validFrom,omitempty"`
	ValidTo           string              `json:"validTo,omitempty"`
	DaysRemaining     *int                `json:"daysRemaining,omitempty"`
	HasCert           bool                `json:"hasCert"`
	HasKey            bool                `json:"hasKey"`
	AutoRenew         bool                `json:"autoRenew"`
	RenewBeforeDays   int                 `json:"renewBeforeDays"`
	AutoPushOnRenew   bool                `json:"autoPushOnRenew"`
	Deployments       []SslCertDeployment `json:"deployments"`
	LastIssuedAt      string              `json:"lastIssuedAt,omitempty"`
	LastRenewedAt     string              `json:"lastRenewedAt,omitempty"`
	LastError         string              `json:"lastError,omitempty"`
	LastLog           string              `json:"lastLog,omitempty"`
	Remark            string              `json:"remark,omitempty"`
	CreatedAt         string              `json:"createdAt"`
	UpdatedAt         string              `json:"updatedAt"`
}

// ToPublic recomputes live daysRemaining/status and strips private key / full PEM payload.
func (c StoredSslCertificate) ToPublic() PublicSslCertificate {
	status := c.Status
	days := c.DaysRemaining
	if c.ValidTo != "" {
		if t, err := time.Parse(time.RFC3339, c.ValidTo); err == nil {
			rem := int(time.Until(t).Hours() / 24)
			days = &rem
			if status != "issuing" && status != "pending" {
				if rem <= 0 {
					status = "expired"
				} else if rem <= max(1, c.RenewBeforeDays) {
					status = "expiring"
				} else if c.CertPem != "" {
					status = "valid"
				}
			}
		}
	}
	domains := c.Domains
	if domains == nil {
		domains = []string{}
	}
	deployments := c.Deployments
	if deployments == nil {
		deployments = []SslCertDeployment{}
	}
	return PublicSslCertificate{
		ID:                c.ID,
		Name:              c.Name,
		PrimaryDomain:     c.PrimaryDomain,
		Domains:           domains,
		Source:            c.Source,
		Status:            status,
		AcmeAccountID:     c.AcmeAccountID,
		DnsProviderID:     c.DnsProviderID,
		WebrootNodeID:     c.WebrootNodeID,
		WebrootPath:       c.WebrootPath,
		KeyAlgorithm:      c.KeyAlgorithm,
		Issuer:            c.Issuer,
		Subject:           c.Subject,
		SerialNumber:      c.SerialNumber,
		FingerprintSha256: c.FingerprintSha256,
		ValidFrom:         c.ValidFrom,
		ValidTo:           c.ValidTo,
		DaysRemaining:     days,
		HasCert:           c.CertPem != "",
		HasKey:            c.KeyPemEncrypted != "",
		AutoRenew:         c.AutoRenew,
		RenewBeforeDays:   c.RenewBeforeDays,
		AutoPushOnRenew:   c.AutoPushOnRenew,
		Deployments:       deployments,
		LastIssuedAt:      c.LastIssuedAt,
		LastRenewedAt:     c.LastRenewedAt,
		LastError:         c.LastError,
		LastLog:           c.LastLog,
		Remark:            c.Remark,
		CreatedAt:         c.CreatedAt,
		UpdatedAt:         c.UpdatedAt,
	}
}

// StoredDatabaseInstance persists a managed database connection with encrypted password.
type StoredDatabaseInstance struct {
	ID                string `json:"id"`
	Name              string `json:"name"`
	Engine            string `json:"engine"` // mysql | mariadb | postgresql | redis | sqlite | mongodb
	Mode              string `json:"mode"`   // docker | remote | local_file
	NodeID            string `json:"nodeId"`
	ContainerName     string `json:"containerName,omitempty"`
	Host              string `json:"host"`
	Port              int    `json:"port"`
	Username          string `json:"username,omitempty"`
	DefaultDatabase   string `json:"defaultDatabase,omitempty"`
	FilePath          string `json:"filePath,omitempty"`
	Charset           string `json:"charset,omitempty"`
	PasswordEncrypted string `json:"passwordEncrypted,omitempty"`
	PasswordPreview   string `json:"passwordPreview,omitempty"`
	Version           string `json:"version,omitempty"`
	Status            string `json:"status"` // online | offline | unverified
	LastLatencyMs     *int   `json:"lastLatencyMs,omitempty"`
	LastCheckedAt     string `json:"lastCheckedAt,omitempty"`
	LastBackupAt      string `json:"lastBackupAt,omitempty"`
	LastError         string `json:"lastError,omitempty"`
	Notes             string `json:"notes,omitempty"`
	CreatedAt         string `json:"createdAt"`
	UpdatedAt         string `json:"updatedAt"`
}

// PublicDatabaseInstance is the redacted API projection of StoredDatabaseInstance.
type PublicDatabaseInstance struct {
	ID              string `json:"id"`
	Name            string `json:"name"`
	Engine          string `json:"engine"`
	Mode            string `json:"mode"`
	NodeID          string `json:"nodeId"`
	ContainerName   string `json:"containerName,omitempty"`
	Host            string `json:"host"`
	Port            int    `json:"port"`
	Username        string `json:"username,omitempty"`
	DefaultDatabase string `json:"defaultDatabase,omitempty"`
	FilePath        string `json:"filePath,omitempty"`
	Charset         string `json:"charset,omitempty"`
	HasPassword     bool   `json:"hasPassword"`
	PasswordPreview string `json:"passwordPreview,omitempty"`
	Version         string `json:"version,omitempty"`
	Status          string `json:"status"`
	LastLatencyMs   *int   `json:"lastLatencyMs,omitempty"`
	LastCheckedAt   string `json:"lastCheckedAt,omitempty"`
	LastBackupAt    string `json:"lastBackupAt,omitempty"`
	LastError       string `json:"lastError,omitempty"`
	Notes           string `json:"notes,omitempty"`
	CreatedAt       string `json:"createdAt"`
	UpdatedAt       string `json:"updatedAt"`
}

// ToPublic strips the encrypted database password.
func (d StoredDatabaseInstance) ToPublic() PublicDatabaseInstance {
	return PublicDatabaseInstance{
		ID:              d.ID,
		Name:            d.Name,
		Engine:          d.Engine,
		Mode:            d.Mode,
		NodeID:          d.NodeID,
		ContainerName:   d.ContainerName,
		Host:            d.Host,
		Port:            d.Port,
		Username:        d.Username,
		DefaultDatabase: d.DefaultDatabase,
		FilePath:        d.FilePath,
		Charset:         d.Charset,
		HasPassword:     d.PasswordEncrypted != "",
		PasswordPreview: d.PasswordPreview,
		Version:         d.Version,
		Status:          d.Status,
		LastLatencyMs:   d.LastLatencyMs,
		LastCheckedAt:   d.LastCheckedAt,
		LastBackupAt:    d.LastBackupAt,
		LastError:       d.LastError,
		Notes:           d.Notes,
		CreatedAt:       d.CreatedAt,
		UpdatedAt:       d.UpdatedAt,
	}
}

// BackupArchiveRecord tracks state & database backup archives stored under <dataDir>/backups/.
type BackupArchiveRecord struct {
	ID             string         `json:"id"`
	Name           string         `json:"name"`
	Kind           string         `json:"kind"` // full_state | selective_state | database_dump | pre_restore_guard
	Scopes         []string       `json:"scopes"`
	Filename       string         `json:"filename"`
	FilePath       string         `json:"filePath,omitempty"`
	StorageDir     string         `json:"storageDir,omitempty"`
	SizeBytes      int64          `json:"sizeBytes"`
	Sha256         string         `json:"sha256"`
	Encrypted      bool           `json:"encrypted"`
	IncludeSecrets bool           `json:"includeSecrets"`
	Trigger        string         `json:"trigger,omitempty"`
	SourceHost     string         `json:"sourceHost"`
	DatabaseID     string         `json:"databaseId,omitempty"`
	DatabaseName   string         `json:"databaseName,omitempty"`
	ItemCounts     map[string]int `json:"itemCounts"`
	Notes          string         `json:"notes,omitempty"`
	CreatedBy      string         `json:"createdBy"`
	CreatedAt      string         `json:"createdAt"`
}

// =========================================================================
// Panel Compose Stacks CRUD
// =========================================================================

// ListPanelStacks returns Compose stacks, optionally filtered by nodeId.
func (s *Store) ListPanelStacks(nodeID string) []PanelComposeStack {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PanelComposeStack, 0, len(s.state.PanelStacks))
	for _, st := range s.state.PanelStacks {
		if nodeID != "" && st.NodeID != nodeID {
			continue
		}
		out = append(out, st)
	}
	return out
}

// GetPanelStack retrieves a single Compose stack by ID.
func (s *Store) GetPanelStack(id string) (PanelComposeStack, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, st := range s.state.PanelStacks {
		if st.ID == id {
			return st, true
		}
	}
	return PanelComposeStack{}, false
}

// UpsertPanelStack creates or updates a Compose stack.
func (s *Store) UpsertPanelStack(stack PanelComposeStack) (PanelComposeStack, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if stack.ID == "" {
		stack.ID = "stk-" + crypto.RandomHex(5)
	}
	if stack.CreatedAt == "" {
		stack.CreatedAt = now
	}
	stack.UpdatedAt = now
	for i := range s.state.PanelStacks {
		if s.state.PanelStacks[i].ID == stack.ID {
			stack.CreatedAt = s.state.PanelStacks[i].CreatedAt
			s.state.PanelStacks[i] = stack
			return stack, s.saveStateLocked()
		}
	}
	s.state.PanelStacks = append(s.state.PanelStacks, stack)
	return stack, s.saveStateLocked()
}

// DeletePanelStack removes a Compose stack by ID.
func (s *Store) DeletePanelStack(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.PanelStacks {
		if s.state.PanelStacks[i].ID == id {
			s.state.PanelStacks = append(s.state.PanelStacks[:i], s.state.PanelStacks[i+1:]...)
			return true, s.saveStateLocked()
		}
	}
	return false, nil
}

// =========================================================================
// OpenResty Config & Websites CRUD
// =========================================================================

// GetPanelOpenRestyConfig returns the OpenResty config for a node, if configured.
func (s *Store) GetPanelOpenRestyConfig(nodeID string) (PanelOpenRestyConfig, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if s.state.PanelOpenRestyConfigs == nil {
		return PanelOpenRestyConfig{}, false
	}
	cfg, ok := s.state.PanelOpenRestyConfigs[nodeID]
	return cfg, ok
}

// SavePanelOpenRestyConfig persists a node's OpenResty configuration.
func (s *Store) SavePanelOpenRestyConfig(cfg PanelOpenRestyConfig) (PanelOpenRestyConfig, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if s.state.PanelOpenRestyConfigs == nil {
		s.state.PanelOpenRestyConfigs = make(map[string]PanelOpenRestyConfig)
	}
	cfg.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	s.state.PanelOpenRestyConfigs[cfg.NodeID] = cfg
	return cfg, s.saveStateLocked()
}

// ListPanelWebsites returns managed websites, optionally filtered by nodeId.
func (s *Store) ListPanelWebsites(nodeID string) []PanelWebsite {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PanelWebsite, 0, len(s.state.PanelWebsites))
	for _, w := range s.state.PanelWebsites {
		if nodeID != "" && w.NodeID != nodeID {
			continue
		}
		if w.Aliases == nil {
			w.Aliases = []string{}
		}
		out = append(out, w)
	}
	return out
}

// GetPanelWebsite retrieves a website by ID.
func (s *Store) GetPanelWebsite(id string) (PanelWebsite, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, w := range s.state.PanelWebsites {
		if w.ID == id {
			if w.Aliases == nil {
				w.Aliases = []string{}
			}
			return w, true
		}
	}
	return PanelWebsite{}, false
}

// UpsertPanelWebsite creates or updates a managed website.
func (s *Store) UpsertPanelWebsite(site PanelWebsite) (PanelWebsite, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if site.ID == "" {
		site.ID = "web-" + crypto.RandomHex(5)
	}
	if site.Aliases == nil {
		site.Aliases = []string{}
	}
	if site.CreatedAt == "" {
		site.CreatedAt = now
	}
	site.UpdatedAt = now
	for i := range s.state.PanelWebsites {
		if s.state.PanelWebsites[i].ID == site.ID {
			site.CreatedAt = s.state.PanelWebsites[i].CreatedAt
			s.state.PanelWebsites[i] = site
			return site, s.saveStateLocked()
		}
	}
	s.state.PanelWebsites = append(s.state.PanelWebsites, site)
	return site, s.saveStateLocked()
}

// DeletePanelWebsite removes a website by ID.
func (s *Store) DeletePanelWebsite(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.PanelWebsites {
		if s.state.PanelWebsites[i].ID == id {
			s.state.PanelWebsites = append(s.state.PanelWebsites[:i], s.state.PanelWebsites[i+1:]...)
			return true, s.saveStateLocked()
		}
	}
	return false, nil
}

func defaultPanelWebsiteGroups() []PanelWebsiteGroup {
	return []PanelWebsiteGroup{
		{ID: "grp-default", Name: "默认分组", Color: "slate", CreatedAt: time.Now().UTC().Format(time.RFC3339)},
	}
}

// ListPanelWebsiteGroups returns all website groups, always ensuring the default group exists.
func (s *Store) ListPanelWebsiteGroups() []PanelWebsiteGroup {
	s.mu.RLock()
	defer s.mu.RUnlock()
	if len(s.state.PanelWebsiteGroups) == 0 {
		return defaultPanelWebsiteGroups()
	}
	out := make([]PanelWebsiteGroup, len(s.state.PanelWebsiteGroups))
	copy(out, s.state.PanelWebsiteGroups)
	return out
}

// GetPanelWebsiteGroup returns a single website group by ID.
func (s *Store) GetPanelWebsiteGroup(id string) (PanelWebsiteGroup, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, g := range s.state.PanelWebsiteGroups {
		if g.ID == id {
			return g, true
		}
	}
	if id == "grp-default" {
		return PanelWebsiteGroup{ID: "grp-default", Name: "默认分组", Color: "slate"}, true
	}
	return PanelWebsiteGroup{}, false
}

// UpsertPanelWebsiteGroup creates or updates a website group.
func (s *Store) UpsertPanelWebsiteGroup(group PanelWebsiteGroup) (PanelWebsiteGroup, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if len(s.state.PanelWebsiteGroups) == 0 {
		s.state.PanelWebsiteGroups = defaultPanelWebsiteGroups()
	}
	now := time.Now().UTC().Format(time.RFC3339)
	group.Name = strings.TrimSpace(group.Name)
	if group.ID == "" {
		group.ID = "grp-" + crypto.RandomHex(4)
	}
	if strings.TrimSpace(group.Color) == "" {
		group.Color = "blue"
	}
	if group.CreatedAt == "" {
		group.CreatedAt = now
	}
	for i := range s.state.PanelWebsiteGroups {
		if s.state.PanelWebsiteGroups[i].ID == group.ID {
			group.CreatedAt = s.state.PanelWebsiteGroups[i].CreatedAt
			s.state.PanelWebsiteGroups[i] = group
			return group, s.saveStateLocked()
		}
	}
	s.state.PanelWebsiteGroups = append(s.state.PanelWebsiteGroups, group)
	return group, s.saveStateLocked()
}

// DeletePanelWebsiteGroup deletes a custom website group and reassigns its websites to grp-default.
func (s *Store) DeletePanelWebsiteGroup(id string) (bool, error) {
	if id == "grp-default" {
		return false, nil
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	removed := false
	for i := range s.state.PanelWebsiteGroups {
		if s.state.PanelWebsiteGroups[i].ID == id {
			s.state.PanelWebsiteGroups = append(s.state.PanelWebsiteGroups[:i], s.state.PanelWebsiteGroups[i+1:]...)
			removed = true
			break
		}
	}
	if !removed {
		return false, nil
	}
	for i := range s.state.PanelWebsites {
		if s.state.PanelWebsites[i].GroupID == id {
			s.state.PanelWebsites[i].GroupID = "grp-default"
			s.state.PanelWebsites[i].GroupName = "默认分组"
		}
	}
	return true, s.saveStateLocked()
}

// =========================================================================
// Website Config Snapshots (History & Rollback)
// =========================================================================

// ListPanelWebsiteSnapshots returns config snapshots for a website, newest first.
func (s *Store) ListPanelWebsiteSnapshots(websiteID string) []PanelWebsiteSnapshot {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PanelWebsiteSnapshot, 0)
	for i := len(s.state.PanelWebsiteSnapshots) - 1; i >= 0; i-- {
		snap := s.state.PanelWebsiteSnapshots[i]
		if websiteID == "" || snap.WebsiteID == websiteID {
			out = append(out, snap)
		}
	}
	return out
}

// GetPanelWebsiteSnapshot returns a single website config snapshot by ID.
func (s *Store) GetPanelWebsiteSnapshot(id string) (PanelWebsiteSnapshot, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, snap := range s.state.PanelWebsiteSnapshots {
		if snap.ID == id {
			return snap, true
		}
	}
	return PanelWebsiteSnapshot{}, false
}

// AddPanelWebsiteSnapshot records a config snapshot and retains at most 20 revisions per website.
func (s *Store) AddPanelWebsiteSnapshot(snap PanelWebsiteSnapshot) (PanelWebsiteSnapshot, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if snap.ID == "" {
		snap.ID = "snap-" + crypto.RandomHex(5)
	}
	if snap.CreatedAt == "" {
		snap.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	s.state.PanelWebsiteSnapshots = append(s.state.PanelWebsiteSnapshots, snap)

	// Retain at most 20 newest snapshots per website
	const maxPerSite = 20
	countForSite := 0
	for i := len(s.state.PanelWebsiteSnapshots) - 1; i >= 0; i-- {
		if s.state.PanelWebsiteSnapshots[i].WebsiteID == snap.WebsiteID {
			countForSite++
		}
	}
	if countForSite > maxPerSite {
		toDrop := countForSite - maxPerSite
		filtered := make([]PanelWebsiteSnapshot, 0, len(s.state.PanelWebsiteSnapshots)-toDrop)
		for _, item := range s.state.PanelWebsiteSnapshots {
			if item.WebsiteID == snap.WebsiteID && toDrop > 0 {
				toDrop--
				continue
			}
			filtered = append(filtered, item)
		}
		s.state.PanelWebsiteSnapshots = filtered
	}
	return snap, s.saveStateLocked()
}

// DeletePanelWebsiteSnapshot deletes a single config snapshot by ID.
func (s *Store) DeletePanelWebsiteSnapshot(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.PanelWebsiteSnapshots {
		if s.state.PanelWebsiteSnapshots[i].ID == id {
			s.state.PanelWebsiteSnapshots = append(s.state.PanelWebsiteSnapshots[:i], s.state.PanelWebsiteSnapshots[i+1:]...)
			return true, s.saveStateLocked()
		}
	}
	return false, nil
}

// =========================================================================
// Website Backups (Files & Config Archives)
// =========================================================================

// ListPanelWebsiteBackups returns backups for a website, newest first.
func (s *Store) ListPanelWebsiteBackups(websiteID string) []PanelWebsiteBackup {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PanelWebsiteBackup, 0)
	for i := len(s.state.PanelWebsiteBackups) - 1; i >= 0; i-- {
		bk := s.state.PanelWebsiteBackups[i]
		if websiteID == "" || bk.WebsiteID == websiteID {
			out = append(out, bk)
		}
	}
	return out
}

// GetPanelWebsiteBackup returns a single website backup record by ID.
func (s *Store) GetPanelWebsiteBackup(id string) (PanelWebsiteBackup, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, bk := range s.state.PanelWebsiteBackups {
		if bk.ID == id {
			return bk, true
		}
	}
	return PanelWebsiteBackup{}, false
}

// AddPanelWebsiteBackup stores a website backup metadata record.
func (s *Store) AddPanelWebsiteBackup(bk PanelWebsiteBackup) (PanelWebsiteBackup, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if bk.ID == "" {
		bk.ID = "wbk-" + crypto.RandomHex(5)
	}
	if bk.CreatedAt == "" {
		bk.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	s.state.PanelWebsiteBackups = append(s.state.PanelWebsiteBackups, bk)
	return bk, s.saveStateLocked()
}

// DeletePanelWebsiteBackup deletes a website backup metadata record by ID.
func (s *Store) DeletePanelWebsiteBackup(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.PanelWebsiteBackups {
		if s.state.PanelWebsiteBackups[i].ID == id {
			s.state.PanelWebsiteBackups = append(s.state.PanelWebsiteBackups[:i], s.state.PanelWebsiteBackups[i+1:]...)
			return true, s.saveStateLocked()
		}
	}
	return false, nil
}

// =========================================================================
// Container List Preferences (Pin / Hide / Remarks)
// =========================================================================

// GetContainerPrefs returns the container prefs for a node (empty defaults if unset).
func (s *Store) GetContainerPrefs(nodeID string) PanelContainerPrefs {
	s.mu.RLock()
	defer s.mu.RUnlock()
	key := strings.TrimSpace(nodeID)
	if key == "" {
		key = "local"
	}
	if s.state.PanelContainerPrefs != nil {
		if p, ok := s.state.PanelContainerPrefs[key]; ok {
			pinned := append([]string{}, p.Pinned...)
			hidden := append([]string{}, p.Hidden...)
			autoUpdate := append([]string{}, p.AutoUpdate...)
			remarks := make(map[string]string, len(p.Remarks))
			for k, v := range p.Remarks {
				remarks[k] = v
			}
			cfg := p.AutoUpdateConfig
			if strings.TrimSpace(cfg.CronExpression) == "" {
				cfg = DefaultPanelAutoUpdateConfig()
			} else if cfg.LastResults == nil {
				cfg.LastResults = []PanelAutoUpdateResult{}
			} else {
				cfg.LastResults = append([]PanelAutoUpdateResult{}, cfg.LastResults...)
			}
			return PanelContainerPrefs{
				Pinned:           pinned,
				Hidden:           hidden,
				AutoUpdate:       autoUpdate,
				AutoUpdateConfig: cfg,
				Remarks:          remarks,
				UpdatedAt:        p.UpdatedAt,
			}
		}
	}
	return PanelContainerPrefs{
		Pinned:           []string{},
		Hidden:           []string{},
		AutoUpdate:       []string{},
		AutoUpdateConfig: DefaultPanelAutoUpdateConfig(),
		Remarks:          map[string]string{},
	}
}

// ListContainerPrefsNodeIDs returns all node IDs that have stored container preferences.
func (s *Store) ListContainerPrefsNodeIDs() []string {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]string, 0, len(s.state.PanelContainerPrefs))
	for nodeID := range s.state.PanelContainerPrefs {
		out = append(out, nodeID)
	}
	return out
}

// SaveContainerPrefs merges and persists container pin/hide/auto-update/remark preferences for a node.
func (s *Store) SaveContainerPrefs(nodeID string, pinned *[]string, hidden *[]string, remarks map[string]string) (PanelContainerPrefs, error) {
	return s.SaveContainerPrefsFull(nodeID, pinned, hidden, nil, remarks)
}

// SaveContainerPrefsFull merges and persists container pin/hide/auto-update/remark preferences for a node.
func (s *Store) SaveContainerPrefsFull(nodeID string, pinned *[]string, hidden *[]string, autoUpdate *[]string, remarks map[string]string) (PanelContainerPrefs, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.TrimSpace(nodeID)
	if key == "" {
		key = "local"
	}
	if s.state.PanelContainerPrefs == nil {
		s.state.PanelContainerPrefs = make(map[string]PanelContainerPrefs)
	}
	cur := s.state.PanelContainerPrefs[key]
	if cur.Pinned == nil {
		cur.Pinned = []string{}
	}
	if cur.Hidden == nil {
		cur.Hidden = []string{}
	}
	if cur.AutoUpdate == nil {
		cur.AutoUpdate = []string{}
	}
	if strings.TrimSpace(cur.AutoUpdateConfig.CronExpression) == "" {
		cur.AutoUpdateConfig = DefaultPanelAutoUpdateConfig()
	} else if cur.AutoUpdateConfig.LastResults == nil {
		cur.AutoUpdateConfig.LastResults = []PanelAutoUpdateResult{}
	}
	if cur.Remarks == nil {
		cur.Remarks = map[string]string{}
	}
	if pinned != nil {
		cur.Pinned = dedupeTrimmed(*pinned)
	}
	if hidden != nil {
		cur.Hidden = dedupeTrimmed(*hidden)
	}
	if autoUpdate != nil {
		cur.AutoUpdate = dedupeTrimmed(*autoUpdate)
	}
	if remarks != nil {
		nextRemarks := make(map[string]string, len(remarks))
		for k, v := range remarks {
			ck := strings.TrimSpace(k)
			cv := strings.TrimSpace(v)
			if ck != "" && cv != "" {
				nextRemarks[ck] = cv
			}
		}
		cur.Remarks = nextRemarks
	}
	cur.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	s.state.PanelContainerPrefs[key] = cur
	return cur, s.saveStateLocked()
}

// SaveContainerAutoUpdateConfig updates and persists a node's scheduled container auto-update configuration.
func (s *Store) SaveContainerAutoUpdateConfig(nodeID string, cfg PanelAutoUpdateConfig) (PanelContainerPrefs, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.TrimSpace(nodeID)
	if key == "" {
		key = "local"
	}
	if s.state.PanelContainerPrefs == nil {
		s.state.PanelContainerPrefs = make(map[string]PanelContainerPrefs)
	}
	cur := s.state.PanelContainerPrefs[key]
	if cur.Pinned == nil {
		cur.Pinned = []string{}
	}
	if cur.Hidden == nil {
		cur.Hidden = []string{}
	}
	if cur.AutoUpdate == nil {
		cur.AutoUpdate = []string{}
	}
	if cur.Remarks == nil {
		cur.Remarks = map[string]string{}
	}
	if strings.TrimSpace(cfg.CronExpression) == "" {
		cfg.CronExpression = "0 4 * * *"
	} else {
		cfg.CronExpression = strings.TrimSpace(cfg.CronExpression)
	}
	if cfg.LastResults == nil {
		cfg.LastResults = []PanelAutoUpdateResult{}
	}
	cur.AutoUpdateConfig = cfg
	cur.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	s.state.PanelContainerPrefs[key] = cur
	return cur, s.saveStateLocked()
}

// =========================================================================
// Docker Repositories CRUD
// =========================================================================

func (s *Store) ListDockerRepos() []PublicDockerRepo {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PublicDockerRepo, 0, len(s.state.DockerRepos))
	for _, r := range s.state.DockerRepos {
		out = append(out, r.ToPublic())
	}
	return out
}

func (s *Store) GetDockerRepo(id string) (StoredDockerRepo, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, r := range s.state.DockerRepos {
		if r.ID == id {
			return r, true
		}
	}
	return StoredDockerRepo{}, false
}

func (s *Store) UpsertDockerRepo(repo StoredDockerRepo, plainPassword *string) (StoredDockerRepo, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if repo.ID == "" {
		repo.ID = "repo-" + crypto.RandomHex(5)
	}
	if repo.IsDefault {
		for i := range s.state.DockerRepos {
			s.state.DockerRepos[i].IsDefault = false
		}
	}
	if plainPassword != nil && strings.TrimSpace(*plainPassword) != "" {
		enc, err := s.crypto.Encrypt(strings.TrimSpace(*plainPassword))
		if err != nil {
			return StoredDockerRepo{}, err
		}
		repo.PasswordEncrypted = enc
		repo.PasswordPreview = maskSecretPreview(strings.TrimSpace(*plainPassword))
	}
	repo.UpdatedAt = now
	for i := range s.state.DockerRepos {
		if s.state.DockerRepos[i].ID == repo.ID {
			if repo.CreatedAt == "" {
				repo.CreatedAt = s.state.DockerRepos[i].CreatedAt
			}
			if repo.PasswordEncrypted == "" && plainPassword == nil {
				repo.PasswordEncrypted = s.state.DockerRepos[i].PasswordEncrypted
				repo.PasswordPreview = s.state.DockerRepos[i].PasswordPreview
			}
			s.state.DockerRepos[i] = repo
			return repo, s.saveStateLocked()
		}
	}
	if repo.CreatedAt == "" {
		repo.CreatedAt = now
	}
	if repo.Status == "" {
		repo.Status = "unknown"
	}
	s.state.DockerRepos = append(s.state.DockerRepos, repo)
	return repo, s.saveStateLocked()
}

func (s *Store) DeleteDockerRepo(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.DockerRepos {
		if s.state.DockerRepos[i].ID == id {
			s.state.DockerRepos = append(s.state.DockerRepos[:i], s.state.DockerRepos[i+1:]...)
			_ = s.saveStateLocked()
			return true
		}
	}
	return false
}

// =========================================================================
// Custom Compose Templates CRUD
// =========================================================================

func (s *Store) ListComposeTemplates() []ComposeTemplate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]ComposeTemplate, len(s.state.ComposeTemplates))
	copy(out, s.state.ComposeTemplates)
	return out
}

func (s *Store) UpsertComposeTemplate(tpl ComposeTemplate) (ComposeTemplate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if tpl.ID == "" {
		tpl.ID = "tpl-" + crypto.RandomHex(5)
	}
	tpl.Builtin = false
	tpl.UpdatedAt = now
	for i := range s.state.ComposeTemplates {
		if s.state.ComposeTemplates[i].ID == tpl.ID {
			if tpl.CreatedAt == "" {
				tpl.CreatedAt = s.state.ComposeTemplates[i].CreatedAt
			}
			if tpl.CreatedBy == "" {
				tpl.CreatedBy = s.state.ComposeTemplates[i].CreatedBy
			}
			s.state.ComposeTemplates[i] = tpl
			return tpl, s.saveStateLocked()
		}
	}
	if tpl.CreatedAt == "" {
		tpl.CreatedAt = now
	}
	s.state.ComposeTemplates = append([]ComposeTemplate{tpl}, s.state.ComposeTemplates...)
	return tpl, s.saveStateLocked()
}

func (s *Store) DeleteComposeTemplate(id string) bool {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.ComposeTemplates {
		if s.state.ComposeTemplates[i].ID == id {
			s.state.ComposeTemplates = append(s.state.ComposeTemplates[:i], s.state.ComposeTemplates[i+1:]...)
			_ = s.saveStateLocked()
			return true
		}
	}
	return false
}

// =========================================================================
// Docker Daemon Settings CRUD
// =========================================================================

func (s *Store) GetDockerDaemonSettings(nodeID string) DockerDaemonSettings {
	s.mu.RLock()
	defer s.mu.RUnlock()
	key := strings.TrimSpace(nodeID)
	if key == "" {
		key = "local"
	}
	if s.state.DockerSettings != nil {
		if cfg, ok := s.state.DockerSettings[key]; ok {
			if cfg.RegistryMirrors == nil {
				cfg.RegistryMirrors = []string{}
			}
			if cfg.InsecureRegistries == nil {
				cfg.InsecureRegistries = []string{}
			}
			if cfg.DNS == nil {
				cfg.DNS = []string{}
			}
			if cfg.DefaultAddressPools == nil {
				cfg.DefaultAddressPools = []string{}
			}
			return cfg
		}
	}
	return DefaultDockerDaemonSettings()
}

func (s *Store) SaveDockerDaemonSettings(nodeID string, cfg DockerDaemonSettings) (DockerDaemonSettings, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	key := strings.TrimSpace(nodeID)
	if key == "" {
		key = "local"
	}
	if s.state.DockerSettings == nil {
		s.state.DockerSettings = make(map[string]DockerDaemonSettings)
	}
	cfg.RegistryMirrors = dedupeTrimmed(cfg.RegistryMirrors)
	cfg.InsecureRegistries = dedupeTrimmed(cfg.InsecureRegistries)
	cfg.DNS = dedupeTrimmed(cfg.DNS)
	cfg.DefaultAddressPools = dedupeTrimmed(cfg.DefaultAddressPools)
	if cfg.CgroupDriver != "systemd" {
		cfg.CgroupDriver = "cgroupfs"
	}
	if strings.TrimSpace(cfg.UnixSocket) == "" {
		cfg.UnixSocket = "unix:///var/run/docker.sock"
	}
	cfg.UpdatedAt = time.Now().UTC().Format(time.RFC3339)
	s.state.DockerSettings[key] = cfg
	return cfg, s.saveStateLocked()
}

func dedupeTrimmed(items []string) []string {
	seen := make(map[string]struct{}, len(items))
	out := make([]string, 0, len(items))
	for _, raw := range items {
		t := strings.TrimSpace(raw)
		if t == "" {
			continue
		}
		if _, ok := seen[t]; ok {
			continue
		}
		seen[t] = struct{}{}
		out = append(out, t)
	}
	return out
}

// =========================================================================
// ACME Accounts CRUD
// =========================================================================

// ListAcmeAccounts returns all stored ACME accounts.
func (s *Store) ListAcmeAccounts() []StoredAcmeAccount {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]StoredAcmeAccount, len(s.state.AcmeAccounts))
	copy(out, s.state.AcmeAccounts)
	return out
}

// GetAcmeAccount retrieves an ACME account by ID.
func (s *Store) GetAcmeAccount(id string) (StoredAcmeAccount, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, a := range s.state.AcmeAccounts {
		if a.ID == id {
			return a, true
		}
	}
	return StoredAcmeAccount{}, false
}

// CreateAcmeAccount encrypts optional EAB HMAC key and stores a new ACME account.
func (s *Store) CreateAcmeAccount(acc StoredAcmeAccount, plainEabHmacKey string) (StoredAcmeAccount, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if acc.ID == "" {
		acc.ID = "acme-" + crypto.RandomHex(5)
	}
	if strings.TrimSpace(plainEabHmacKey) != "" {
		enc, err := s.crypto.Encrypt(strings.TrimSpace(plainEabHmacKey))
		if err != nil {
			return StoredAcmeAccount{}, err
		}
		acc.EabHmacKeyEncrypted = enc
	}
	if len(s.state.AcmeAccounts) == 0 {
		acc.IsDefault = true
	}
	if acc.IsDefault {
		for i := range s.state.AcmeAccounts {
			s.state.AcmeAccounts[i].IsDefault = false
		}
	}
	acc.CreatedAt = now
	acc.UpdatedAt = now
	s.state.AcmeAccounts = append(s.state.AcmeAccounts, acc)
	return acc, s.saveStateLocked()
}

// DeleteAcmeAccount deletes an ACME account by ID.
func (s *Store) DeleteAcmeAccount(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.AcmeAccounts {
		if s.state.AcmeAccounts[i].ID == id {
			wasDefault := s.state.AcmeAccounts[i].IsDefault
			s.state.AcmeAccounts = append(s.state.AcmeAccounts[:i], s.state.AcmeAccounts[i+1:]...)
			if wasDefault && len(s.state.AcmeAccounts) > 0 {
				s.state.AcmeAccounts[0].IsDefault = true
			}
			return true, s.saveStateLocked()
		}
	}
	return false, nil
}

// DecryptAcmeEabKey decrypts the stored EAB HMAC key for an ACME account.
func (s *Store) DecryptAcmeEabKey(acc StoredAcmeAccount) (string, error) {
	if acc.EabHmacKeyEncrypted == "" {
		return "", nil
	}
	return s.crypto.Decrypt(acc.EabHmacKeyEncrypted)
}

// =========================================================================
// SSL Certificates CRUD
// =========================================================================

// ListSslCertificates returns all stored SSL certificates.
func (s *Store) ListSslCertificates() []StoredSslCertificate {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]StoredSslCertificate, len(s.state.SslCertificates))
	copy(out, s.state.SslCertificates)
	return out
}

// GetSslCertificate retrieves an SSL certificate by ID.
func (s *Store) GetSslCertificate(id string) (StoredSslCertificate, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, c := range s.state.SslCertificates {
		if c.ID == id {
			return c, true
		}
	}
	return StoredSslCertificate{}, false
}

// UpsertSslCertificate encrypts optional private key PEM and persists a certificate record.
func (s *Store) UpsertSslCertificate(cert StoredSslCertificate, plainKeyPem string) (StoredSslCertificate, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if cert.ID == "" {
		cert.ID = "ssl-" + crypto.RandomHex(5)
	}
	if cert.Domains == nil {
		cert.Domains = []string{}
	}
	if cert.Deployments == nil {
		cert.Deployments = []SslCertDeployment{}
	}
	if plainKeyPem != "" {
		enc, err := s.crypto.Encrypt(plainKeyPem)
		if err != nil {
			return StoredSslCertificate{}, err
		}
		cert.KeyPemEncrypted = enc
	}
	cert.UpdatedAt = now
	for i := range s.state.SslCertificates {
		if s.state.SslCertificates[i].ID == cert.ID {
			if cert.CreatedAt == "" {
				cert.CreatedAt = s.state.SslCertificates[i].CreatedAt
			}
			if cert.KeyPemEncrypted == "" {
				cert.KeyPemEncrypted = s.state.SslCertificates[i].KeyPemEncrypted
			}
			s.state.SslCertificates[i] = cert
			return cert, s.saveStateLocked()
		}
	}
	if cert.CreatedAt == "" {
		cert.CreatedAt = now
	}
	s.state.SslCertificates = append(s.state.SslCertificates, cert)
	return cert, s.saveStateLocked()
}

// DeleteSslCertificate removes an SSL certificate by ID.
func (s *Store) DeleteSslCertificate(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.SslCertificates {
		if s.state.SslCertificates[i].ID == id {
			s.state.SslCertificates = append(s.state.SslCertificates[:i], s.state.SslCertificates[i+1:]...)
			return true, s.saveStateLocked()
		}
	}
	return false, nil
}

// DecryptSslPrivateKey decrypts the private key PEM for a managed certificate.
func (s *Store) DecryptSslPrivateKey(cert StoredSslCertificate) (string, error) {
	if cert.KeyPemEncrypted == "" {
		return "", errors.New("certificate has no stored private key")
	}
	return s.crypto.Decrypt(cert.KeyPemEncrypted)
}

// =========================================================================
// Managed Databases CRUD
// =========================================================================

// ListDatabases returns managed database instances, optionally filtered by nodeId.
func (s *Store) ListDatabases(nodeID string) []StoredDatabaseInstance {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]StoredDatabaseInstance, 0, len(s.state.Databases))
	for _, db := range s.state.Databases {
		if nodeID != "" && db.NodeID != nodeID {
			continue
		}
		out = append(out, db)
	}
	return out
}

// GetDatabase retrieves a managed database instance by ID.
func (s *Store) GetDatabase(id string) (StoredDatabaseInstance, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, db := range s.state.Databases {
		if db.ID == id {
			return db, true
		}
	}
	return StoredDatabaseInstance{}, false
}

// CreateDatabase encrypts optional password and stores a new managed database instance.
func (s *Store) CreateDatabase(db StoredDatabaseInstance, plainPassword string) (StoredDatabaseInstance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if db.ID == "" {
		db.ID = "db-" + crypto.RandomHex(5)
	}
	if plainPassword != "" {
		enc, err := s.crypto.Encrypt(plainPassword)
		if err != nil {
			return StoredDatabaseInstance{}, err
		}
		db.PasswordEncrypted = enc
		db.PasswordPreview = maskSecretPreview(plainPassword)
	}
	if db.Status == "" {
		db.Status = "unverified"
	}
	db.CreatedAt = now
	db.UpdatedAt = now
	s.state.Databases = append(s.state.Databases, db)
	return db, s.saveStateLocked()
}

// UpdateDatabase modifies an existing database instance and optionally updates/clears its password.
func (s *Store) UpdateDatabase(id string, mutate func(d *StoredDatabaseInstance), plainPassword *string, clearPassword bool) (StoredDatabaseInstance, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Databases {
		if s.state.Databases[i].ID == id {
			if mutate != nil {
				mutate(&s.state.Databases[i])
			}
			if clearPassword {
				s.state.Databases[i].PasswordEncrypted = ""
				s.state.Databases[i].PasswordPreview = ""
			} else if plainPassword != nil && *plainPassword != "" {
				enc, err := s.crypto.Encrypt(*plainPassword)
				if err != nil {
					return StoredDatabaseInstance{}, err
				}
				s.state.Databases[i].PasswordEncrypted = enc
				s.state.Databases[i].PasswordPreview = maskSecretPreview(*plainPassword)
			}
			s.state.Databases[i].UpdatedAt = time.Now().UTC().Format(time.RFC3339)
			return s.state.Databases[i], s.saveStateLocked()
		}
	}
	return StoredDatabaseInstance{}, errors.New("database instance not found")
}

// DeleteDatabase deletes a managed database instance by ID.
func (s *Store) DeleteDatabase(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.Databases {
		if s.state.Databases[i].ID == id {
			s.state.Databases = append(s.state.Databases[:i], s.state.Databases[i+1:]...)
			return true, s.saveStateLocked()
		}
	}
	return false, nil
}

// DecryptDatabasePassword decrypts the stored password for a managed database instance.
func (s *Store) DecryptDatabasePassword(db StoredDatabaseInstance) (string, error) {
	if db.PasswordEncrypted == "" {
		return "", nil
	}
	return s.crypto.Decrypt(db.PasswordEncrypted)
}

// =========================================================================
// Backup Archives (shared with Batch 6 Backup Manager)
// =========================================================================

// AddBackupArchive prepends a backup archive record to state.json.
func (s *Store) AddBackupArchive(rec BackupArchiveRecord) (BackupArchiveRecord, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if rec.ID == "" {
		rec.ID = "bkp-" + crypto.RandomHex(5)
	}
	if rec.CreatedAt == "" {
		rec.CreatedAt = time.Now().UTC().Format(time.RFC3339)
	}
	if rec.Scopes == nil {
		rec.Scopes = []string{}
	}
	if rec.ItemCounts == nil {
		rec.ItemCounts = map[string]int{}
	}
	s.state.BackupArchives = append([]BackupArchiveRecord{rec}, s.state.BackupArchives...)
	if len(s.state.BackupArchives) > 200 {
		s.state.BackupArchives = s.state.BackupArchives[:200]
	}
	return rec, s.saveStateLocked()
}

func maskSecretPreview(secret string) string {
	if len(secret) <= 4 {
		return "****"
	}
	return secret[:2] + "****" + secret[len(secret)-2:]
}

// =========================================================================
// Multi-language Runtime Environments
// =========================================================================

// ListPanelRuntimes returns persisted runtime environments, optionally filtered by nodeId.
func (s *Store) ListPanelRuntimes(nodeID string) []PanelRuntimeEnvironment {
	s.mu.RLock()
	defer s.mu.RUnlock()
	out := make([]PanelRuntimeEnvironment, 0, len(s.state.PanelRuntimes))
	for _, rt := range s.state.PanelRuntimes {
		if nodeID != "" && rt.NodeID != nodeID {
			continue
		}
		if rt.Extensions == nil {
			rt.Extensions = []string{}
		}
		out = append(out, rt)
	}
	return out
}

// GetPanelRuntime retrieves a runtime environment by ID.
func (s *Store) GetPanelRuntime(id string) (PanelRuntimeEnvironment, bool) {
	s.mu.RLock()
	defer s.mu.RUnlock()
	for _, rt := range s.state.PanelRuntimes {
		if rt.ID == id {
			if rt.Extensions == nil {
				rt.Extensions = []string{}
			}
			return rt, true
		}
	}
	return PanelRuntimeEnvironment{}, false
}

// UpsertPanelRuntime creates or updates a runtime environment record.
func (s *Store) UpsertPanelRuntime(rt PanelRuntimeEnvironment) (PanelRuntimeEnvironment, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now().UTC().Format(time.RFC3339)
	if rt.ID == "" {
		rt.ID = "rt-" + crypto.RandomHex(5)
	}
	if rt.Extensions == nil {
		rt.Extensions = []string{}
	}
	if rt.CreatedAt == "" {
		rt.CreatedAt = now
	}
	rt.UpdatedAt = now
	for i := range s.state.PanelRuntimes {
		if s.state.PanelRuntimes[i].ID == rt.ID {
			rt.CreatedAt = s.state.PanelRuntimes[i].CreatedAt
			s.state.PanelRuntimes[i] = rt
			return rt, s.saveStateLocked()
		}
	}
	s.state.PanelRuntimes = append([]PanelRuntimeEnvironment{rt}, s.state.PanelRuntimes...)
	return rt, s.saveStateLocked()
}

// DeletePanelRuntime deletes a runtime environment record by ID.
func (s *Store) DeletePanelRuntime(id string) (bool, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for i := range s.state.PanelRuntimes {
		if s.state.PanelRuntimes[i].ID == id {
			s.state.PanelRuntimes = append(s.state.PanelRuntimes[:i], s.state.PanelRuntimes[i+1:]...)
			return true, s.saveStateLocked()
		}
	}
	return false, nil
}
