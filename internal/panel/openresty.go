package panel

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"os"
	"path"
	"regexp"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/store"
)

const (
	defaultOpenRestyBaseDir   = "/opt/netpulse/data/openresty"
	defaultOpenRestyImage     = "openresty/openresty:alpine"
	defaultOpenRestyContainer = "netpulse-openresty"
)

var reHexContainerID = regexp.MustCompile(`^[a-f0-9]{12,64}$`)

// DefaultDataDir returns the configured or default unified NetPulse data directory (/opt/netpulse/data).
func DefaultDataDir() string {
	return configuredDataDir()
}

// DefaultOpenRestyBaseDir returns the configured or default OpenResty directory (/opt/netpulse/data/openresty).
func DefaultOpenRestyBaseDir() string {
	return resolveDefaultOpenRestyBaseDir()
}

func configuredDataDir() string {
	d := strings.TrimSpace(os.Getenv("DATA_DIR"))
	if d == "" {
		return "/opt/netpulse/data"
	}
	clean, err := SanitizePosixPath(d)
	if err != nil || clean == "/" {
		return "/opt/netpulse/data"
	}
	return clean
}

func resolveDefaultOpenRestyBaseDir() string {
	if env := strings.TrimSpace(os.Getenv("OPENRESTY_BASE_DIR")); env != "" {
		if clean, err := SanitizePosixPath(env); err == nil && clean != "/" && !isProtectedSystemPath(clean) {
			return clean
		}
	}
	return path.Join(configuredDataDir(), "openresty")
}

func isRunningInContainer() bool {
	if _, err := os.Stat("/.dockerenv"); err == nil {
		return true
	}
	if _, err := os.Stat("/run/.containerenv"); err == nil {
		return true
	}
	return false
}

func selfContainerID() string {
	if h, err := os.Hostname(); err == nil {
		h = strings.TrimSpace(h)
		if reHexContainerID.MatchString(h) {
			return h
		}
	}
	if raw, err := os.ReadFile("/proc/self/cgroup"); err == nil {
		re := regexp.MustCompile(`([a-f0-9]{64})`)
		if m := re.FindStringSubmatch(string(raw)); len(m) == 2 {
			return m[1]
		}
	}
	if h, err := os.Hostname(); err == nil {
		if _, err := ValidateContainerID(h); err == nil {
			return strings.TrimSpace(h)
		}
	}
	return ""
}

type dockerAccessCheck struct {
	available    bool
	permissionOk bool
	version      string
	errMsg       string
	fixSteps     []string
}

func (m *Manager) checkDockerAccess(ctx context.Context, nodeID string) dockerAccessCheck {
	res, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"info", "--format", "{{.ServerVersion}}"}, "", 8*time.Second)
	combined := strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout))
	if err != nil && combined == "" {
		combined = err.Error()
	}
	if err == nil && res.ExitCode == 0 && combined != "" && !strings.Contains(strings.ToLower(combined), "permission denied") {
		return dockerAccessCheck{
			available:    true,
			permissionOk: true,
			version:      combined,
		}
	}

	low := strings.ToLower(combined)
	isLocal := IsLocalNode(nodeID)
	inContainer := isLocal && isRunningInContainer()

	check := dockerAccessCheck{
		available:    !strings.Contains(low, "not found") && !strings.Contains(low, "executable file not found"),
		permissionOk: false,
		errMsg:       firstNonEmpty(combined, "无法连接到 Docker 守护进程"),
	}

	if !check.available {
		check.fixSteps = []string{
			"当前运行环境未检测到 docker 客户端命令。",
			"如为 Docker 部署，请确认使用官方镜像（已内置 docker-cli 与 docker-cli-compose）。",
			"如为宿主机原生部署，请先安装 Docker Engine 与 Docker Compose 插件后再试。",
		}
		return check
	}

	if strings.Contains(low, "permission denied") {
		if inContainer {
			check.fixSteps = []string{
				"确认 docker-compose.yml 已挂载 /var/run/docker.sock:/var/run/docker.sock。",
				"在宿主机执行 stat -c '%g' /var/run/docker.sock 查看 socket 的 GID，并在环境变量或 compose 中配置对应用户组（如 group_add: [\"<GID>\"] 或重启 NetPulse 让其自动加入附加组）。",
				"不要直接挂载只读 :ro 的 docker.sock，Docker Compose 需要写入权限。",
			}
		} else {
			check.fixSteps = []string{
				"在宿主机执行：sudo usermod -aG docker <运行用户>（默认用户为 netpulse）。",
				"执行 sudo systemctl restart netpulse 使新的 docker 用户组生效。",
				"也可临时验证：sudo -u netpulse docker info。",
			}
		}
		return check
	}

	if strings.Contains(low, "no such file or directory") || strings.Contains(low, "cannot connect to the docker daemon") || strings.Contains(low, "connection refused") {
		if inContainer {
			check.fixSteps = []string{
				"在 NetPulse 的 docker-compose.yml volumes 中添加：- /var/run/docker.sock:/var/run/docker.sock。",
				"确认宿主机 Docker 服务正常运行：sudo systemctl status docker。",
				"修改后执行 docker compose up -d 重建 NetPulse 容器，然后点击「重新检测」。",
			}
		} else {
			check.fixSteps = []string{
				"请确认宿主机已安装并启动 Docker：sudo systemctl enable --now docker。",
				"确认 /var/run/docker.sock 存在且当前运行用户已加入 docker 组。",
			}
		}
		return check
	}

	check.fixSteps = []string{
		"检查目标节点 Docker 服务状态：docker info。",
		"若通过 SSH 管理远程节点，请确认 SSH 用户具备 docker 执行权限。",
	}
	return check
}

func (m *Manager) detectLocalHostDataDir(ctx context.Context, dataDir string, dockerOk bool) string {
	if override := strings.TrimSpace(os.Getenv("HOST_DATA_DIR")); override != "" {
		if clean, err := SanitizePosixPath(override); err == nil && clean != "/" && !isProtectedSystemPath(clean) {
			return clean
		}
	}
	if !isRunningInContainer() {
		return dataDir
	}
	if !dockerOk {
		return ""
	}
	cid := selfContainerID()
	if cid == "" {
		return ""
	}
	res := m.RunLocalBin(ctx, "docker", []string{"inspect", "--format", `{{range .Mounts}}{{println .Destination "|" .Source}}{{end}}`, cid}, "", nil, 6*time.Second)
	if res.ExitCode != 0 {
		return ""
	}
	bestDest := ""
	bestHost := ""
	cleanData := strings.TrimSuffix(dataDir, "/")
	for _, line := range strings.Split(res.Stdout, "\n") {
		parts := strings.SplitN(line, "|", 2)
		if len(parts) != 2 {
			continue
		}
		dest := strings.TrimSuffix(strings.TrimSpace(parts[0]), "/")
		src := strings.TrimSpace(parts[1])
		if dest == "" || src == "" {
			continue
		}
		if dest == cleanData {
			if clean, err := SanitizePosixPath(src); err == nil && clean != "/" && !isProtectedSystemPath(clean) {
				return clean
			}
		}
		// Support 1:1 parent mount (e.g. /opt/netpulse:/opt/netpulse for /opt/netpulse/data)
		if strings.HasPrefix(cleanData, dest+"/") && len(dest) > len(bestDest) {
			rel := strings.TrimPrefix(cleanData, dest+"/")
			if rel != "" && !strings.Contains(rel, "..") {
				if cleanSrc, err := SanitizePosixPath(src); err == nil && cleanSrc != "/" && !isProtectedSystemPath(cleanSrc) {
					bestDest = dest
					bestHost = path.Join(cleanSrc, rel)
				}
			}
		}
	}
	return bestHost
}

func resolveOpenRestyHostMountDir(cleanBase, dataDir, hostDataDir string) string {
	if hostDataDir == "" {
		return ""
	}
	// When 1:1 mounted (hostDataDir == dataDir), panel path == host path
	if hostDataDir == dataDir {
		return cleanBase
	}
	prefix := strings.TrimSuffix(dataDir, "/") + "/"
	if cleanBase == dataDir {
		return hostDataDir
	}
	if strings.HasPrefix(cleanBase, prefix) {
		rel := strings.TrimPrefix(cleanBase, prefix)
		if rel != "" && !strings.Contains(rel, "..") {
			return path.Join(hostDataDir, rel)
		}
	}
	return ""
}

// BuildOpenRestyPaths computes the unified single-directory layout under baseDir.
func BuildOpenRestyPaths(baseDir string) OpenRestyPaths {
	clean, err := SanitizePosixPath(baseDir)
	if err != nil || clean == "/" {
		clean = resolveDefaultOpenRestyBaseDir()
	}
	return OpenRestyPaths{
		BaseDir:        clean,
		ConfDir:        path.Join(clean, "conf"),
		HttpConfDir:    path.Join(clean, "conf", "http.d"),
		ConfDDir:       path.Join(clean, "conf", "conf.d"),
		DefaultConfDir: path.Join(clean, "conf", "default"),
		SitesConfDir:   path.Join(clean, "conf", "sites"),
		SitesRootDir:   path.Join(clean, "sites"),
		StreamConfDir:  path.Join(clean, "conf", "stream.d"),
		StreamSniFile:  path.Join(clean, "conf", "stream.d", "443-sni.conf"),
		CertsDir:       path.Join(clean, "certs"),
		LogsDir:        path.Join(clean, "logs"),
		ComposeFile:    path.Join(clean, "docker-compose.yml"),
		MainConfFile:   path.Join(clean, "conf", "nginx.conf"),
	}
}

func (m *Manager) resolveOpenRestyConfig(nodeID string) store.PanelOpenRestyConfig {
	if cfg, ok := m.store.GetPanelOpenRestyConfig(nodeID); ok {
		return cfg
	}
	return store.PanelOpenRestyConfig{
		NodeID:        nodeID,
		BaseDir:       resolveDefaultOpenRestyBaseDir(),
		HTTPPort:      80,
		HTTPSPort:     443,
		Image:         defaultOpenRestyImage,
		ContainerName: defaultOpenRestyContainer,
		Mode:          "docker",
	}
}

// GetOpenRestyStatus checks unified OpenResty initialization, Docker permission/daemon state, host mount path, and site count.
func (m *Manager) GetOpenRestyStatus(ctx context.Context, nodeID string) (OpenRestyStatus, error) {
	cfg := m.resolveOpenRestyConfig(nodeID)
	paths := BuildOpenRestyPaths(cfg.BaseDir)
	sites := m.store.ListPanelWebsites(nodeID)
	isLocal := IsLocalNode(nodeID)
	inContainer := isLocal && isRunningInContainer()
	dataDir := configuredDataDir()
	suggestedBaseDir := resolveDefaultOpenRestyBaseDir()
	dockerCheck := m.checkDockerAccess(ctx, nodeID)

	hostDataDir := ""
	hostMountDir := ""
	if isLocal {
		hostDataDir = m.detectLocalHostDataDir(ctx, dataDir, dockerCheck.permissionOk)
		hostMountDir = resolveOpenRestyHostMountDir(paths.BaseDir, dataDir, hostDataDir)
	}
	mountSpec := "./{conf:ro,certs:ro,sites,logs} → /opt/netpulse/data/openresty/*"
	if hostMountDir != "" {
		mountSpec = strings.TrimSuffix(hostMountDir, "/") + "/{conf:ro,certs:ro,sites,logs} → /opt/netpulse/data/openresty/*"
	}

	status := OpenRestyStatus{
		Config:             cfg,
		Mode:               "uninitialized",
		NetworkMode:        "host",
		ContainerName:      cfg.ContainerName,
		BaseDir:            paths.BaseDir,
		DataDir:            dataDir,
		HostDataDir:        hostDataDir,
		HostMountDir:       hostMountDir,
		SuggestedBaseDir:   suggestedBaseDir,
		IsLocalContainer:   inContainer,
		DockerAvailable:    dockerCheck.available,
		DockerPermissionOk: dockerCheck.permissionOk,
		DockerVersion:      dockerCheck.version,
		DockerError:        dockerCheck.errMsg,
		DockerFixSteps:     dockerCheck.fixSteps,
		HTTPPort:           cfg.HTTPPort,
		HTTPSPort:          cfg.HTTPSPort,
		Image:              cfg.Image,
		MountSpec:          mountSpec,
		Paths:              paths,
		SiteCount:          len(sites),
		WebsiteCount:       len(sites),
	}

	// Check if mainConfFile exists
	if _, _, _, err := m.ReadFile(ctx, nodeID, paths.MainConfFile); err == nil {
		status.Initialized = true
		status.Installed = true
	}

	// Check Docker container status (only if Docker is accessible)
	if dockerCheck.permissionOk {
		inspectRes, _ := m.RunNodeBin(ctx, nodeID, "docker", []string{"inspect", "--format", "{{.State.Status}}", cfg.ContainerName}, "", 10*time.Second)
		if inspectRes.ExitCode == 0 && strings.TrimSpace(inspectRes.Stdout) != "" {
			cs := strings.TrimSpace(inspectRes.Stdout)
			status.ContainerStatus = cs
			status.Mode = "docker"
			status.Installed = true
			status.Running = cs == "running"
			if status.Running {
				if verRes, _ := m.RunNodeBin(ctx, nodeID, "docker", []string{"exec", cfg.ContainerName, "openresty", "-v"}, "", 8*time.Second); verRes.ExitCode == 0 {
					status.Version = strings.TrimSpace(firstNonEmpty(verRes.Stderr, verRes.Stdout))
				}
			}
			return status, nil
		}
	}

	// Check native openresty / nginx
	if cfg.Mode == "native" || status.Initialized {
		nativeRes, _ := m.RunNodeShell(ctx, nodeID, "if command -v openresty >/dev/null 2>&1; then openresty -v 2>&1; elif command -v nginx >/dev/null 2>&1; then nginx -v 2>&1; fi", 8*time.Second)
		if strings.TrimSpace(nativeRes.Stdout) != "" {
			status.Mode = "native"
			status.Installed = true
			status.Version = strings.TrimSpace(nativeRes.Stdout)
			pgrepRes, _ := m.RunNodeShell(ctx, nodeID, "pgrep -x nginx >/dev/null 2>&1 && echo RUNNING || echo STOPPED", 5*time.Second)
			status.Running = strings.TrimSpace(pgrepRes.Stdout) == "RUNNING"
		}
	}
	return status, nil
}

// InitOpenRestyInput configures OpenResty unified directory bootstrap.
type InitOpenRestyInput struct {
	BaseDir       string `json:"baseDir"`
	HostMountDir  string `json:"hostMountDir"`
	HTTPPort      int    `json:"httpPort"`
	HTTPSPort     int    `json:"httpsPort"`
	Image         string `json:"image"`
	ContainerName string `json:"containerName"`
	StartNow      *bool  `json:"startNow"`
}

// InitOpenResty creates the single-directory OpenResty tree, main nginx.conf, docker-compose.yml, and starts the container.
func (m *Manager) InitOpenResty(ctx context.Context, nodeID string, input InitOpenRestyInput) (OpenRestyStatus, string, error) {
	baseDir := strings.TrimSpace(input.BaseDir)
	if baseDir == "" {
		baseDir = resolveDefaultOpenRestyBaseDir()
	}
	cleanBase, err := SanitizePosixPath(baseDir)
	if err != nil || isProtectedSystemPath(cleanBase) {
		return OpenRestyStatus{}, "", errors.New("无效的 OpenResty 数据目录")
	}
	httpPort := input.HTTPPort
	if httpPort <= 0 || httpPort > 65535 {
		httpPort = 80
	}
	httpsPort := input.HTTPSPort
	if httpsPort <= 0 || httpsPort > 65535 {
		httpsPort = 443
	}
	image := strings.TrimSpace(input.Image)
	if image == "" {
		image = defaultOpenRestyImage
	}
	if _, err := ValidateImageRef(image); err != nil {
		return OpenRestyStatus{}, "", err
	}
	containerName := strings.TrimSpace(input.ContainerName)
	if containerName == "" {
		containerName = defaultOpenRestyContainer
	}
	if _, err := ValidateContainerID(containerName); err != nil {
		return OpenRestyStatus{}, "", errors.New("无效的 OpenResty 容器名称")
	}

	startNow := input.StartNow == nil || *input.StartNow
	dockerCheck := m.checkDockerAccess(ctx, nodeID)
	if startNow && !dockerCheck.permissionOk {
		detail := dockerCheck.errMsg
		if len(dockerCheck.fixSteps) > 0 {
			detail = detail + "；处理建议：" + strings.Join(dockerCheck.fixSteps, " ")
		}
		return OpenRestyStatus{}, detail, errors.New("宿主机 Docker 权限检测未通过：" + firstNonEmpty(dockerCheck.errMsg, "无法访问 Docker"))
	}

	hostMountDir := ""
	if rawHost := strings.TrimSpace(input.HostMountDir); rawHost != "" {
		cleanHost, hErr := SanitizePosixPath(rawHost)
		if hErr != nil || isProtectedSystemPath(cleanHost) {
			return OpenRestyStatus{}, "", errors.New("无效的宿主机挂载路径")
		}
		hostMountDir = cleanHost
	} else if IsLocalNode(nodeID) && isRunningInContainer() {
		dataDir := configuredDataDir()
		hostDataDir := m.detectLocalHostDataDir(ctx, dataDir, dockerCheck.permissionOk)
		hostMountDir = resolveOpenRestyHostMountDir(cleanBase, dataDir, hostDataDir)
		if hostMountDir == "" && strings.HasPrefix(cleanBase, strings.TrimSuffix(dataDir, "/")+"/") {
			return OpenRestyStatus{}, "", errors.New("未能自动识别宿主机挂载目录，推荐使用 1:1 挂载 /opt/netpulse:/opt/netpulse，或在「宿主机挂载路径」中填写（如 /opt/netpulse/data/openresty）或设置 HOST_DATA_DIR")
		}
	}

	paths := BuildOpenRestyPaths(cleanBase)
	for _, dir := range []string{paths.BaseDir, paths.ConfDir, paths.HttpConfDir, paths.ConfDDir, paths.DefaultConfDir, paths.SitesConfDir, paths.SitesRootDir, paths.StreamConfDir, paths.CertsDir, paths.LogsDir} {
		if err := m.MakeDirectory(ctx, nodeID, dir); err != nil {
			return OpenRestyStatus{}, "", err
		}
	}

	mainConf := buildMainNginxConf()
	if err := m.WriteFile(ctx, nodeID, paths.MainConfFile, mainConf); err != nil {
		return OpenRestyStatus{}, "", err
	}
	_ = m.writeDefaultAcmeChallengeConf(ctx, nodeID, paths, httpPort)
	composeYaml := buildOpenRestyComposeYaml(containerName, image, httpPort, httpsPort, hostMountDir)
	if err := m.WriteFile(ctx, nodeID, paths.ComposeFile, composeYaml); err != nil {
		return OpenRestyStatus{}, "", err
	}

	cfg := store.PanelOpenRestyConfig{
		NodeID:        nodeID,
		BaseDir:       cleanBase,
		HTTPPort:      httpPort,
		HTTPSPort:     httpsPort,
		Image:         image,
		ContainerName: containerName,
		Mode:          "docker",
	}
	if _, err := m.store.SavePanelOpenRestyConfig(cfg); err != nil {
		return OpenRestyStatus{}, "", err
	}

	var output string
	if startNow {
		res, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"compose", "-f", paths.ComposeFile, "up", "-d"}, paths.BaseDir, 3*time.Minute)
		if err != nil {
			return OpenRestyStatus{}, "", err
		}
		output = strings.TrimSpace(res.Stdout + "\n" + res.Stderr)
		if res.ExitCode != 0 {
			return OpenRestyStatus{}, output, errors.New(firstNonEmpty(output, "启动 OpenResty 容器失败"))
		}
	}
	st, err := m.GetOpenRestyStatus(ctx, nodeID)
	return st, output, err
}

// ReloadOpenResty tests nginx configuration (`-t`) and reloads OpenResty/Nginx cleanly.
func (m *Manager) ReloadOpenResty(ctx context.Context, nodeID string) (string, error) {
	cfg := m.resolveOpenRestyConfig(nodeID)
	if cfg.Mode != "native" {
		testRes, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"exec", cfg.ContainerName, "openresty", "-t"}, "", 15*time.Second)
		if err == nil && testRes.ExitCode == 0 {
			relRes, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"exec", cfg.ContainerName, "openresty", "-s", "reload"}, "", 15*time.Second)
			if err != nil {
				return "", err
			}
			if relRes.ExitCode != 0 {
				return "", errors.New(strings.TrimSpace(firstNonEmpty(relRes.Stderr, relRes.Stdout, "OpenResty 重载失败")))
			}
			return strings.TrimSpace(firstNonEmpty(testRes.Stderr, testRes.Stdout, "OpenResty 配置校验通过并已热重载")), nil
		}
		if err == nil && testRes.ExitCode != 0 && !strings.Contains(strings.ToLower(testRes.Stderr), "no such container") {
			return "", errors.New("Nginx 配置语法错误: " + strings.TrimSpace(firstNonEmpty(testRes.Stderr, testRes.Stdout)))
		}
	}
	// Fallback to native openresty / nginx
	res, err := m.RunNodeShell(ctx, nodeID, "if command -v openresty >/dev/null 2>&1; then openresty -t && openresty -s reload; elif command -v nginx >/dev/null 2>&1; then nginx -t && nginx -s reload; else echo '未检测到运行中的 OpenResty 或 Nginx' >&2; exit 1; fi", 15*time.Second)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "重载失败")))
	}
	return strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "重载成功")), nil
}

func buildDefaultAcmeChallengeConf(httpPort int) string {
	if httpPort <= 0 || httpPort > 65535 {
		httpPort = 80
	}
	return fmt.Sprintf(`# Managed by NetPulse — default HTTP-01 ACME challenge fallback server
server {
    listen %d default_server;
    server_name _;

    location ^~ /.well-known/acme-challenge/ {
        root /opt/netpulse/data/openresty/sites;
        default_type "text/plain";
        try_files $uri =404;
    }

    location / {
        return 404;
    }
}
`, httpPort)
}

func (m *Manager) writeDefaultAcmeChallengeConf(ctx context.Context, nodeID string, paths OpenRestyPaths, httpPort int) error {
	if err := m.MakeDirectory(ctx, nodeID, paths.DefaultConfDir); err != nil {
		return err
	}
	target := path.Join(paths.DefaultConfDir, "00-acme-challenge.conf")
	return m.WriteFile(ctx, nodeID, target, buildDefaultAcmeChallengeConf(httpPort))
}

// EnsureDefaultAcmeChallengeConf ensures the fallback HTTP-01 challenge server conf exists
// in conf/default/ and reloads OpenResty if it was newly added, rolling back on syntax conflict.
func (m *Manager) EnsureDefaultAcmeChallengeConf(ctx context.Context, nodeID string) error {
	if strings.TrimSpace(nodeID) == "" {
		nodeID = "local"
	}
	cfg := m.resolveOpenRestyConfig(nodeID)
	paths := BuildOpenRestyPaths(cfg.BaseDir)
	target := path.Join(paths.DefaultConfDir, "00-acme-challenge.conf")

	if IsLocalNode(nodeID) {
		if _, err := os.Stat(paths.MainConfFile); err != nil {
			// OpenResty has not been initialized on this node yet.
			return nil
		}
		if _, err := os.Stat(target); err == nil {
			return nil
		}
	}

	if err := m.writeDefaultAcmeChallengeConf(ctx, nodeID, paths, cfg.HTTPPort); err != nil {
		return err
	}
	if _, err := m.ReloadOpenResty(ctx, nodeID); err != nil {
		if strings.Contains(err.Error(), "Nginx 配置语法错误") && IsLocalNode(nodeID) {
			// Roll back if another custom server block already claims default_server on this port.
			_ = os.Remove(target)
			return err
		}
	}
	return nil
}

// SaveWebsiteInput carries frontend website create/update payload.
type SaveWebsiteInput struct {
	ID              string                          `json:"id"`
	NodeID          string                          `json:"nodeId"`
	Name            string                          `json:"name"`
	PrimaryDomain   string                          `json:"primaryDomain"`
	Aliases         []string                        `json:"aliases"`
	DomainEntries   []store.PanelWebsiteDomainEntry `json:"domainEntries,omitempty"`
	Type            string                          `json:"type"`
	ProjectType     string                          `json:"projectType,omitempty"`
	RuntimeLanguage string                          `json:"runtimeLanguage,omitempty"`
	RuntimeMode     string                          `json:"runtimeMode,omitempty"`
	RuntimeID       string                          `json:"runtimeId,omitempty"`
	RuntimeName     string                          `json:"runtimeName,omitempty"`
	AppID           string                          `json:"appId,omitempty"`
	AppName         string                          `json:"appName,omitempty"`
	AppSource       string                          `json:"appSource,omitempty"`
	GroupID         string                          `json:"groupId,omitempty"`
	GroupName       string                          `json:"groupName,omitempty"`
	Alias           string                          `json:"alias,omitempty"`
	Enabled         *bool                           `json:"enabled"`
	ListenIPv6      *bool                           `json:"listenIpv6,omitempty"`
	AllowFirewall   bool                            `json:"allowFirewall,omitempty"`
	HTTPPort        int                             `json:"httpPort"`
	HTTPSEnabled    bool                            `json:"httpsEnabled"`
	HTTPSPort       int                             `json:"httpsPort"`
	ForceHTTPS      bool                            `json:"forceHttps"`
	HTTP2           *bool                           `json:"http2"`
	Gzip            *bool                           `json:"gzip"`
	WebSocket       *bool                           `json:"websocket"`
	SslCertID       string                          `json:"sslCertId"`
	ProxyPass       string                          `json:"proxyPass"`
	RedirectURL     string                          `json:"redirectUrl"`
	RedirectCode    int                             `json:"redirectCode"`
	SubsitePath     string                          `json:"subsitePath,omitempty"`
	ParentSiteID    string                          `json:"parentSiteId,omitempty"`
	TcpProtocol     string                          `json:"tcpProtocol,omitempty"`
	TcpListenPort   int                             `json:"tcpListenPort,omitempty"`
	TcpTarget       string                          `json:"tcpTarget,omitempty"`
	RootDir         string                          `json:"rootDir,omitempty"`
	IndexFiles        string                          `json:"indexFiles"`
	RewritePreset     string                          `json:"rewritePreset,omitempty"`
	RewriteConf       string                          `json:"rewriteConf,omitempty"`
	FastcgiPass       string                          `json:"fastcgiPass,omitempty"`
	RunCommand        string                          `json:"runCommand,omitempty"`
	RunDir            string                          `json:"runDir,omitempty"`
	HSTS              bool                            `json:"hsts,omitempty"`
	ClientMaxBodySize string                          `json:"clientMaxBodySize,omitempty"`
	DatabaseID        string                          `json:"databaseId,omitempty"`
	DatabaseName      string                          `json:"databaseName,omitempty"`
	FtpAccount        string                          `json:"ftpAccount,omitempty"`
	Remark            string                          `json:"remark"`
}

// SaveWebsite validates inputs against Nginx directive injection, writes site conf, and reloads OpenResty.
func (m *Manager) SaveWebsite(ctx context.Context, input SaveWebsiteInput) (store.PanelWebsite, string, error) {
	nodeID := strings.TrimSpace(input.NodeID)
	if nodeID == "" {
		nodeID = "local"
	}
	primaryDomain, err := ValidateDomain(input.PrimaryDomain)
	if err != nil {
		return store.PanelWebsite{}, "", err
	}
	aliases := make([]string, 0, len(input.Aliases))
	for _, a := range input.Aliases {
		if strings.TrimSpace(a) == "" {
			continue
		}
		valid, err := ValidateDomain(a)
		if err != nil {
			return store.PanelWebsite{}, "", err
		}
		aliases = append(aliases, valid)
	}

	siteType := strings.TrimSpace(input.Type)
	if siteType == "" {
		siteType = "proxy"
	}
	switch siteType {
	case "static", "proxy", "redirect", "subsite", "tcp_udp":
	default:
		return store.PanelWebsite{}, "", errors.New("站点类型仅支持 static / proxy / redirect / subsite / tcp_udp")
	}

	isPhpFpm := input.ProjectType == "runtime" && input.RuntimeLanguage == "php" && (input.RuntimeMode == "" || input.RuntimeMode == "traditional")
	if siteType == "proxy" && !isPhpFpm {
		if err := validateNginxURL(input.ProxyPass); err != nil {
			return store.PanelWebsite{}, "", fmt.Errorf("反向代理地址无效: %w", err)
		}
	}
	if siteType == "redirect" {
		if err := validateNginxURL(input.RedirectURL); err != nil {
			return store.PanelWebsite{}, "", fmt.Errorf("重定向目标地址无效: %w", err)
		}
	}
	indexFiles := strings.TrimSpace(input.IndexFiles)
	if indexFiles == "" {
		indexFiles = "index.html index.htm"
	}
	if strings.ContainsAny(indexFiles, ";{}\r\n") {
		return store.PanelWebsite{}, "", errors.New("默认索引文件包含非法字符")
	}

	cfg := m.resolveOpenRestyConfig(nodeID)
	paths := BuildOpenRestyPaths(cfg.BaseDir)
	safeDirName := strings.ReplaceAll(primaryDomain, "*", "_wildcard_")
	rootDir := path.Join(paths.SitesRootDir, safeDirName)
	if customRoot := strings.TrimSpace(input.RootDir); customRoot != "" {
		if sanitized, rErr := SanitizePosixPath(customRoot); rErr == nil && sanitized != "/" && !isProtectedSystemPath(sanitized) {
			rootDir = sanitized
		}
	}
	certDir := path.Join(paths.CertsDir, safeDirName)
	confPath := path.Join(paths.SitesConfDir, safeDirName+".conf")

	enabled := input.Enabled == nil || *input.Enabled
	http2 := input.HTTP2 == nil || *input.HTTP2
	gzip := input.Gzip == nil || *input.Gzip
	ws := input.WebSocket == nil || *input.WebSocket
	httpPort := input.HTTPPort
	if httpPort <= 0 || httpPort > 65535 {
		if cfg.HTTPPort > 0 && cfg.HTTPPort <= 65535 {
			httpPort = cfg.HTTPPort
		} else {
			httpPort = 80
		}
	}
	httpsPort := input.HTTPSPort
	if httpsPort <= 0 || httpsPort > 65535 {
		if cfg.HTTPSPort > 0 && cfg.HTTPSPort <= 65535 {
			httpsPort = cfg.HTTPSPort
		} else {
			httpsPort = 443
		}
	}
	redirectCode := input.RedirectCode
	if redirectCode != 301 && redirectCode != 302 {
		redirectCode = 301
	}

	name := strings.TrimSpace(input.Name)
	if name == "" {
		name = primaryDomain
	}

	listenIPv6 := input.ListenIPv6 == nil || *input.ListenIPv6
	site := store.PanelWebsite{
		ID:              input.ID,
		NodeID:          nodeID,
		Name:            name,
		PrimaryDomain:   primaryDomain,
		Aliases:         aliases,
		DomainEntries:   input.DomainEntries,
		Type:            siteType,
		ProjectType:     strings.TrimSpace(input.ProjectType),
		RuntimeLanguage: strings.TrimSpace(input.RuntimeLanguage),
		RuntimeMode:     strings.TrimSpace(input.RuntimeMode),
		RuntimeID:       strings.TrimSpace(input.RuntimeID),
		RuntimeName:     strings.TrimSpace(input.RuntimeName),
		AppID:           strings.TrimSpace(input.AppID),
		AppName:         strings.TrimSpace(input.AppName),
		AppSource:       strings.TrimSpace(input.AppSource),
		GroupID:         strings.TrimSpace(input.GroupID),
		GroupName:       strings.TrimSpace(input.GroupName),
		Alias:           strings.TrimSpace(input.Alias),
		Enabled:         enabled,
		ListenIPv6:      listenIPv6,
		AllowFirewall:   input.AllowFirewall,
		HTTPPort:        httpPort,
		HTTPSEnabled:    input.HTTPSEnabled,
		HTTPSPort:       httpsPort,
		ForceHTTPS:      input.ForceHTTPS,
		HTTP2:           http2,
		Gzip:            gzip,
		WebSocket:       ws,
		RootDir:         rootDir,
		ConfPath:        confPath,
		CertDir:         certDir,
		SslCertID:       strings.TrimSpace(input.SslCertID),
		ProxyPass:       strings.TrimSpace(input.ProxyPass),
		RedirectURL:     strings.TrimSpace(input.RedirectURL),
		RedirectCode:    redirectCode,
		SubsitePath:     strings.TrimSpace(input.SubsitePath),
		ParentSiteID:    strings.TrimSpace(input.ParentSiteID),
		TcpProtocol:     strings.TrimSpace(input.TcpProtocol),
		TcpListenPort:   input.TcpListenPort,
		TcpTarget:       strings.TrimSpace(input.TcpTarget),
		IndexFiles:        indexFiles,
		RewritePreset:     strings.TrimSpace(input.RewritePreset),
		RewriteConf:       strings.TrimSpace(input.RewriteConf),
		FastcgiPass:       strings.TrimSpace(input.FastcgiPass),
		RunCommand:        strings.TrimSpace(input.RunCommand),
		RunDir:            strings.TrimSpace(input.RunDir),
		HSTS:              input.HSTS,
		ClientMaxBodySize: strings.TrimSpace(input.ClientMaxBodySize),
		DatabaseID:        strings.TrimSpace(input.DatabaseID),
		DatabaseName:      strings.TrimSpace(input.DatabaseName),
		FtpAccount:        strings.TrimSpace(input.FtpAccount),
		Remark:            strings.TrimSpace(input.Remark),
	}

	if err := m.MakeDirectory(ctx, nodeID, paths.SitesConfDir); err != nil {
		return store.PanelWebsite{}, "", err
	}
	if err := m.MakeDirectory(ctx, nodeID, rootDir); err != nil {
		return store.PanelWebsite{}, "", err
	}
	if err := m.MakeDirectory(ctx, nodeID, certDir); err != nil {
		return store.PanelWebsite{}, "", err
	}
	if site.Type == "static" {
		idxPath := path.Join(rootDir, "index.html")
		if _, _, _, err := m.ReadFile(ctx, nodeID, idxPath); err != nil {
			_ = m.WriteFile(ctx, nodeID, idxPath, fmt.Sprintf("<!doctype html><html><head><meta charset=\"utf-8\"><title>%s</title></head><body><h1>%s</h1><p>Hosted by NetPulse OpenResty</p></body></html>\n", primaryDomain, primaryDomain))
		}
	}

	if site.Enabled {
		confContent := renderWebsiteConf(site, paths)
		if err := m.WriteFile(ctx, nodeID, site.ConfPath, confContent); err != nil {
			return store.PanelWebsite{}, "", err
		}
	} else {
		_ = m.WriteFile(ctx, nodeID, site.ConfPath, "# Site disabled via NetPulse\n")
	}

	saved, err := m.store.UpsertPanelWebsite(site)
	if err != nil {
		return store.PanelWebsite{}, "", err
	}

	reloadMsg, relErr := m.ReloadOpenResty(ctx, nodeID)
	if relErr != nil {
		reloadMsg = "站点配置已保存，但重载 OpenResty 提示: " + relErr.Error()
	}
	return saved, reloadMsg, nil
}

// ToggleWebsite enables or disables a managed website and reloads OpenResty.
func (m *Manager) ToggleWebsite(ctx context.Context, websiteID string, enabled bool) (store.PanelWebsite, string, error) {
	site, ok := m.store.GetPanelWebsite(websiteID)
	if !ok {
		return store.PanelWebsite{}, "", errors.New("站点不存在")
	}
	site.Enabled = enabled
	cfg := m.resolveOpenRestyConfig(site.NodeID)
	paths := BuildOpenRestyPaths(cfg.BaseDir)
	if enabled {
		if err := m.WriteFile(ctx, site.NodeID, site.ConfPath, renderWebsiteConf(site, paths)); err != nil {
			return store.PanelWebsite{}, "", err
		}
	} else {
		if err := m.WriteFile(ctx, site.NodeID, site.ConfPath, "# Site disabled via NetPulse\n"); err != nil {
			return store.PanelWebsite{}, "", err
		}
	}
	saved, err := m.store.UpsertPanelWebsite(site)
	if err != nil {
		return store.PanelWebsite{}, "", err
	}
	reloadMsg, relErr := m.ReloadOpenResty(ctx, site.NodeID)
	if relErr != nil {
		reloadMsg = "状态已切换，但重载提示: " + relErr.Error()
	}
	return saved, reloadMsg, nil
}

// DeleteWebsite removes the site's Nginx config file, deletes state record, and reloads OpenResty.
func (m *Manager) DeleteWebsite(ctx context.Context, websiteID string) (string, error) {
	site, ok := m.store.GetPanelWebsite(websiteID)
	if !ok {
		return "", errors.New("站点不存在")
	}
	if site.ConfPath != "" {
		_ = m.DeleteFile(ctx, site.NodeID, site.ConfPath)
	}
	if _, err := m.store.DeletePanelWebsite(websiteID); err != nil {
		return "", err
	}
	reloadMsg, relErr := m.ReloadOpenResty(ctx, site.NodeID)
	if relErr != nil {
		reloadMsg = "站点已删除，但重载提示: " + relErr.Error()
	}
	return reloadMsg, nil
}

// GetWebsiteLogPath returns the normalized OpenResty access or error log file path for a site.
func (m *Manager) GetWebsiteLogPath(site store.PanelWebsite, kind string) string {
	cfg := m.resolveOpenRestyConfig(site.NodeID)
	paths := BuildOpenRestyPaths(cfg.BaseDir)
	safeAlias := strings.TrimSpace(site.Alias)
	if safeAlias == "" {
		safeAlias = strings.TrimSpace(site.PrimaryDomain)
	}
	if safeAlias == "" {
		safeAlias = "site"
	}
	safeAlias = strings.ReplaceAll(safeAlias, "*", "_wildcard_")
	safeAlias = strings.ReplaceAll(safeAlias, "/", "_")
	logKind := "access"
	if kind == "error" {
		logKind = "error"
	}
	return path.Join(paths.LogsDir, safeAlias+"."+logKind+".log")
}

func validateNginxURL(raw string) error {
	t := strings.TrimSpace(raw)
	if t == "" {
		return errors.New("URL 不能为空")
	}
	if strings.ContainsAny(t, " \t\r\n;{}\x00") {
		return errors.New("URL 包含非法空白或配置指令字符")
	}
	u, err := url.Parse(t)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || u.Host == "" {
		return errors.New("仅支持有效的 http:// 或 https:// 地址")
	}
	return nil
}

func buildMainNginxConf() string {
	return `user  root;
worker_processes  auto;
error_log  /opt/netpulse/data/openresty/logs/error.log notice;
error_log  /dev/stdout notice;
pid        /var/run/nginx.pid;
worker_rlimit_nofile 51200;

include /usr/local/openresty/nginx/conf/modules-enabled/*.conf;

events {
    use epoll;
    worker_connections 5120;
    multi_accept on;
}

http {
    include       /usr/local/openresty/nginx/conf/mime.types;
    default_type  application/octet-stream;
    log_format  main  '$remote_addr - $remote_user [$time_local] "$request" '
                      '$status $body_bytes_sent "$http_referer" '
                      '"$http_user_agent" "$http_x_forwarded_for"';
    access_log  /opt/netpulse/data/openresty/logs/access.log  main;
    access_log  /dev/stdout main;

    server_tokens off;
    sendfile   on;
    tcp_nopush on;
    tcp_nodelay on;

    server_names_hash_bucket_size 512;
    client_header_buffer_size 32k;
    client_max_body_size 50m;
    keepalive_timeout 60;
    keepalive_requests 5000;

    gzip on;
    gzip_min_length  1k;
    gzip_buffers     4 16k;
    gzip_http_version 1.1;
    gzip_comp_level 5;
    gzip_types     text/plain text/css text/xml text/javascript application/json application/ld+json application/javascript application/x-javascript application/xml application/xhtml+xml application/rss+xml application/atom+xml application/wasm image/svg+xml font/ttf font/otf;
    gzip_vary on;
    gzip_proxied   any;

    limit_conn_zone $binary_remote_addr zone=perip:10m;
    limit_conn_zone $server_name zone=perserver:10m;

    include /opt/netpulse/data/openresty/conf/http.d/*.conf;
    include /opt/netpulse/data/openresty/conf/conf.d/*.conf;
    include /opt/netpulse/data/openresty/conf/sites/*.conf;
    include /opt/netpulse/data/openresty/conf/default/*.conf;
}

stream {
    log_format streamlog '$remote_addr[$time_local] '
                         '$protocol $status $bytes_sent $bytes_received '
                         '$session_time';
    access_log /opt/netpulse/data/openresty/logs/stream-access.log streamlog;
    access_log /dev/stdout streamlog;

    include /opt/netpulse/data/openresty/conf/stream.d/*.conf;
}
`
}

func buildOpenRestyComposeYaml(containerName, image string, httpPort, httpsPort int, hostMountDir string) string {
	// Per-subdirectory mounts under the unified /opt/netpulse/data/openresty root:
	// - conf/ and certs/ are read-only (:ro) inside OpenResty for least-privilege isolation
	// - sites/ and logs/ are independently mountable (e.g., can be moved to another disk later)
	volumeSrc := "."
	if strings.TrimSpace(hostMountDir) != "" {
		volumeSrc = strings.ReplaceAll(strings.TrimSuffix(strings.TrimSpace(hostMountDir), "/"), "'", "''")
	}
	return fmt.Sprintf(`services:
  openresty:
    image: %s
    container_name: %s
    restart: unless-stopped
    network_mode: host
    # Default site listen ports: HTTP %d / HTTPS %d (configured in /opt/netpulse/data/openresty/conf/sites/*.conf)
    volumes:
      - '%s/conf:/opt/netpulse/data/openresty/conf:ro'
      - '%s/certs:/opt/netpulse/data/openresty/certs:ro'
      - '%s/sites:/opt/netpulse/data/openresty/sites'
      - '%s/logs:/opt/netpulse/data/openresty/logs'
    command: ["openresty", "-c", "/opt/netpulse/data/openresty/conf/nginx.conf", "-g", "daemon off;"]
`, image, containerName, httpPort, httpsPort, volumeSrc, volumeSrc, volumeSrc, volumeSrc)
}

func rewriteSnippetForPreset(preset string) string {
	switch strings.ToLower(strings.TrimSpace(preset)) {
	case "spa":
		return "location / {\n        try_files $uri $uri/ /index.html;\n    }\n"
	case "wordpress":
		return "location / {\n        try_files $uri $uri/ /index.php?$args;\n    }\n    rewrite /wp-admin$ $scheme://$host$uri/ permanent;\n"
	case "laravel":
		return "location / {\n        try_files $uri $uri/ /index.php?$query_string;\n    }\n"
	case "thinkphp":
		return "location / {\n        if (!-e $request_filename) {\n            rewrite ^(.*)$ /index.php?s=/$1 last;\n            break;\n        }\n    }\n"
	default:
		return "location / {\n        try_files $uri $uri/ =404;\n    }\n"
	}
}

func renderWebsiteConf(site store.PanelWebsite, paths OpenRestyPaths) string {
	_ = paths
	if site.Type == "tcp_udp" || site.ProjectType == "tcp_udp" {
		port := site.TcpListenPort
		if port <= 0 {
			port = 3306
		}
		target := firstNonEmpty(strings.TrimSpace(site.TcpTarget), "127.0.0.1:3306")
		proto := ""
		if site.TcpProtocol == "udp" {
			proto = " udp"
		}
		var sb strings.Builder
		sb.WriteString(fmt.Sprintf("# Managed by NetPulse Stream — %s\n", firstNonEmpty(site.Name, site.PrimaryDomain)))
		sb.WriteString("server {\n")
		sb.WriteString(fmt.Sprintf("    listen %d%s;\n", port, proto))
		if site.ListenIPv6 {
			sb.WriteString(fmt.Sprintf("    listen [::]:%d%s;\n", port, proto))
		}
		if site.TcpProtocol == "tcp_udp" {
			sb.WriteString(fmt.Sprintf("    listen %d udp;\n", port))
			if site.ListenIPv6 {
				sb.WriteString(fmt.Sprintf("    listen [::]:%d udp;\n", port))
			}
		}
		sb.WriteString(fmt.Sprintf("    proxy_pass %s;\n", target))
		sb.WriteString("    proxy_connect_timeout 5s;\n")
		sb.WriteString("    proxy_timeout 600s;\n")
		sb.WriteString("}\n")
		return sb.String()
	}

	serverNames := append([]string{site.PrimaryDomain}, site.Aliases...)
	safeName := firstNonEmpty(strings.TrimSpace(site.Alias), strings.ReplaceAll(site.PrimaryDomain, "*", "_wildcard_"))
	containerRoot := firstNonEmpty(strings.TrimSpace(site.RootDir), "/opt/netpulse/data/openresty/sites/"+safeName)
	containerCertDir := "/opt/netpulse/data/openresty/certs/" + safeName

	// Collect distinct HTTP listen ports from DomainEntries
	portSeen := map[int]bool{}
	httpPorts := []int{}
	for _, entry := range site.DomainEntries {
		p := entry.Port
		if p <= 0 || p > 65535 {
			p = 80
		}
		if site.HTTPSEnabled && p == site.HTTPSPort {
			continue
		}
		if !portSeen[p] {
			portSeen[p] = true
			httpPorts = append(httpPorts, p)
		}
	}
	if len(httpPorts) == 0 {
		p := site.HTTPPort
		if p <= 0 {
			p = 80
		}
		httpPorts = append(httpPorts, p)
	}

	var b strings.Builder
	b.WriteString(fmt.Sprintf("# Managed by NetPulse OpenResty — %s\n", site.PrimaryDomain))
	b.WriteString("server {\n")
	for _, p := range httpPorts {
		b.WriteString(fmt.Sprintf("    listen %d;\n", p))
		if site.ListenIPv6 {
			b.WriteString(fmt.Sprintf("    listen [::]:%d;\n", p))
		}
	}
	b.WriteString(fmt.Sprintf("    server_name %s;\n", strings.Join(serverNames, " ")))
	b.WriteString(fmt.Sprintf("    access_log /opt/netpulse/data/openresty/logs/%s.access.log;\n", safeName))
	b.WriteString(fmt.Sprintf("    error_log  /opt/netpulse/data/openresty/logs/%s.error.log;\n", safeName))
	b.WriteString("    location ^~ /.well-known/acme-challenge/ {\n")
	b.WriteString("        root /opt/netpulse/data/openresty/sites;\n")
	b.WriteString("        default_type \"text/plain\";\n")
	b.WriteString("        try_files $uri @site_acme_challenge;\n")
	b.WriteString("    }\n")
	b.WriteString("    location @site_acme_challenge {\n")
	b.WriteString(fmt.Sprintf("        root %s;\n", containerRoot))
	b.WriteString("    }\n")

	if site.HTTPSEnabled && site.ForceHTTPS {
		b.WriteString("    location / {\n")
		b.WriteString("        return 301 https://$host$request_uri;\n")
		b.WriteString("    }\n")
		b.WriteString("}\n\n")
	} else {
		writeWebsiteBody(&b, site, containerRoot)
		b.WriteString("}\n\n")
	}

	if site.HTTPSEnabled {
		http2Token := ""
		if site.HTTP2 {
			http2Token = " http2"
		}
		b.WriteString("server {\n")
		b.WriteString(fmt.Sprintf("    listen %d ssl%s;\n", site.HTTPSPort, http2Token))
		if site.ListenIPv6 {
			b.WriteString(fmt.Sprintf("    listen [::]:%d ssl%s;\n", site.HTTPSPort, http2Token))
		}
		b.WriteString(fmt.Sprintf("    server_name %s;\n", strings.Join(serverNames, " ")))
		b.WriteString(fmt.Sprintf("    access_log /opt/netpulse/data/openresty/logs/%s.access.log;\n", safeName))
		b.WriteString(fmt.Sprintf("    error_log  /opt/netpulse/data/openresty/logs/%s.error.log;\n", safeName))
		b.WriteString(fmt.Sprintf("    ssl_certificate %s/fullchain.pem;\n", containerCertDir))
		b.WriteString(fmt.Sprintf("    ssl_certificate_key %s/privkey.pem;\n", containerCertDir))
		b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
		b.WriteString("    ssl_ciphers HIGH:!aNULL:!MD5;\n")
		b.WriteString("    ssl_prefer_server_ciphers on;\n")
		if site.HSTS {
			b.WriteString("    add_header Strict-Transport-Security \"max-age=31536000; includeSubDomains\" always;\n")
		}
		writeWebsiteBody(&b, site, containerRoot)
		b.WriteString("}\n")
	}
	return b.String()
}

func writeWebsiteBody(b *strings.Builder, site store.PanelWebsite, containerRoot string) {
	maxBody := firstNonEmpty(strings.TrimSpace(site.ClientMaxBodySize), "50m")
	b.WriteString(fmt.Sprintf("    client_max_body_size %s;\n", maxBody))
	if site.Gzip {
		b.WriteString("    gzip on;\n")
	} else {
		b.WriteString("    gzip off;\n")
	}

	isPhpFpm := site.ProjectType == "runtime" && site.RuntimeLanguage == "php" && (site.RuntimeMode == "" || site.RuntimeMode == "traditional")
	isAsync := site.ProjectType == "runtime" && !isPhpFpm

	if site.Type == "redirect" {
		code := site.RedirectCode
		if code != 301 && code != 302 {
			code = 301
		}
		b.WriteString(fmt.Sprintf("    return %d %s$request_uri;\n", code, site.RedirectURL))
		return
	}

	if site.Type == "subsite" {
		subPath := firstNonEmpty(strings.TrimSpace(site.SubsitePath), "/app/")
		if !strings.HasPrefix(subPath, "/") {
			subPath = "/" + subPath
		}
		b.WriteString(fmt.Sprintf("    location %s {\n", subPath))
		b.WriteString(fmt.Sprintf("        proxy_pass %s;\n", site.ProxyPass))
		b.WriteString("        proxy_set_header Host $host;\n")
		b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
		b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
		b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
		if site.WebSocket {
			b.WriteString("        proxy_http_version 1.1;\n")
			b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
			b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
		}
		b.WriteString("    }\n")
		return
	}

	if isPhpFpm {
		idxFiles := firstNonEmpty(strings.TrimSpace(site.IndexFiles), "index.php index.html index.htm")
		fpm := firstNonEmpty(strings.TrimSpace(site.FastcgiPass), strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(site.ProxyPass), "http://"), "https://"), "127.0.0.1:9000")
		rewrite := strings.TrimSpace(site.RewriteConf)
		if rewrite == "" {
			rewrite = rewriteSnippetForPreset(site.RewritePreset)
		}
		b.WriteString(fmt.Sprintf("    root %s;\n", containerRoot))
		b.WriteString(fmt.Sprintf("    index %s;\n", idxFiles))
		b.WriteString("    " + rewrite)
		b.WriteString("    location ~ \\.php$ {\n")
		b.WriteString(fmt.Sprintf("        fastcgi_pass %s;\n", fpm))
		b.WriteString("        fastcgi_index index.php;\n")
		b.WriteString("        include fastcgi_params;\n")
		b.WriteString("        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;\n")
		b.WriteString("    }\n")
		b.WriteString("    location ~ /\\.(?!well-known) {\n        deny all;\n    }\n")
		return
	}

	if site.Type == "static" {
		rewrite := strings.TrimSpace(site.RewriteConf)
		if rewrite == "" {
			rewrite = rewriteSnippetForPreset(site.RewritePreset)
		}
		b.WriteString(fmt.Sprintf("    root %s;\n", containerRoot))
		b.WriteString(fmt.Sprintf("    index %s;\n", firstNonEmpty(strings.TrimSpace(site.IndexFiles), "index.html index.htm")))
		b.WriteString("    " + rewrite)
		b.WriteString("    location ~* \\.(js|css|png|jpg|jpeg|gif|ico|svg|webp|woff2?)$ {\n        expires 30d;\n        access_log off;\n    }\n")
		return
	}

	if isAsync {
		b.WriteString(fmt.Sprintf("    root %s;\n", containerRoot))
		b.WriteString("    location ~* \\.(js|css|png|jpg|jpeg|gif|ico|svg|webp|woff2?)$ {\n        try_files $uri @backend;\n        expires 7d;\n        access_log off;\n    }\n")
		b.WriteString("    location / {\n        try_files $uri @backend;\n    }\n")
		b.WriteString("    location @backend {\n")
	} else {
		b.WriteString("    location / {\n")
	}
	b.WriteString(fmt.Sprintf("        proxy_pass %s;\n", site.ProxyPass))
	b.WriteString("        proxy_set_header Host $host;\n")
	b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
	b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
	b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
	if site.WebSocket {
		b.WriteString("        proxy_http_version 1.1;\n")
		b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
		b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
		b.WriteString("        proxy_read_timeout 300s;\n")
	}
	b.WriteString("    }\n")
}

// =========================================================================
// App Store Templates (8 Curated Single-Mount Compose Apps)
// =========================================================================

// AppStoreTemplates returns the curated 1Panel-inspired one-click Docker Compose app catalog.
func AppStoreTemplates() []AppTemplate {
	return []AppTemplate{
		{
			ID:                 "openresty",
			Name:               "OpenResty",
			Category:           "webserver",
			Description:        "高性能 Web 服务器与反向代理（Host 网络模式，统一 /opt/netpulse/data/openresty 目录分卷挂载，conf/certs 只读隔离）",
			Image:              "openresty/openresty:alpine",
			DefaultPort:        "80 / 443 (Host)",
			SingleMountSummary: "./{conf:ro,certs:ro,sites,logs} → /opt/netpulse/data/openresty/*",
			DefaultName:        "openresty",
			ComposeTemplate: `services:
  openresty:
    image: openresty/openresty:alpine
    restart: unless-stopped
    network_mode: host
    volumes:
      - ./conf:/opt/netpulse/data/openresty/conf:ro
      - ./certs:/opt/netpulse/data/openresty/certs:ro
      - ./sites:/opt/netpulse/data/openresty/sites
      - ./logs:/opt/netpulse/data/openresty/logs
    command: ["openresty", "-c", "/opt/netpulse/data/openresty/conf/nginx.conf", "-g", "daemon off;"]
`,
		},
		{
			ID:                 "mysql",
			Name:               "MySQL 8.4",
			Category:           "database",
			Description:        "企业级关系型数据库 LTS 版本",
			Image:              "mysql:8.4",
			DefaultPort:        "3306",
			SingleMountSummary: "./data:/var/lib/mysql",
			DefaultName:        "mysql",
			ComposeTemplate: `services:
  mysql:
    image: mysql:8.4
    restart: unless-stopped
    environment:
      MYSQL_ROOT_PASSWORD: ChangeMeStrong!2025
    ports:
      - "127.0.0.1:3306:3306"
    volumes:
      - ./data:/var/lib/mysql
`,
		},
		{
			ID:                 "postgresql",
			Name:               "PostgreSQL 16",
			Category:           "database",
			Description:        "高可靠开源对象关系型数据库",
			Image:              "postgres:16-alpine",
			DefaultPort:        "5432",
			SingleMountSummary: "./data:/var/lib/postgresql/data",
			DefaultName:        "postgres",
			ComposeTemplate: `services:
  postgres:
    image: postgres:16-alpine
    restart: unless-stopped
    environment:
      POSTGRES_USER: postgres
      POSTGRES_PASSWORD: ChangeMeStrong!2025
    ports:
      - "127.0.0.1:5432:5432"
    volumes:
      - ./data:/var/lib/postgresql/data
`,
		},
		{
			ID:                 "redis",
			Name:               "Redis 7",
			Category:           "cache",
			Description:        "高性能内存缓存与消息队列（开启 AOF 持久化）",
			Image:              "redis:7-alpine",
			DefaultPort:        "6379",
			SingleMountSummary: "./data:/data",
			DefaultName:        "redis",
			ComposeTemplate: `services:
  redis:
    image: redis:7-alpine
    restart: unless-stopped
    command: ["redis-server", "--appendonly", "yes", "--requirepass", "ChangeMeStrong!2025"]
    ports:
      - "127.0.0.1:6379:6379"
    volumes:
      - ./data:/data
`,
		},
		{
			ID:                 "uptime-kuma",
			Name:               "Uptime Kuma",
			Category:           "monitoring",
			Description:        "简洁美观的自托管服务可用性监控面板",
			Image:              "louislam/uptime-kuma:1",
			DefaultPort:        "3001",
			SingleMountSummary: "./data:/app/data",
			DefaultName:        "uptime-kuma",
			ComposeTemplate: `services:
  uptime-kuma:
    image: louislam/uptime-kuma:1
    restart: unless-stopped
    ports:
      - "3001:3001"
    volumes:
      - ./data:/app/data
`,
		},
		{
			ID:                 "gitea",
			Name:               "Gitea",
			Category:           "devops",
			Description:        "轻量级自托管 Git 代码托管与 CI/CD 平台",
			Image:              "gitea/gitea:latest",
			DefaultPort:        "3000 / 2222",
			SingleMountSummary: "./data:/data",
			DefaultName:        "gitea",
			ComposeTemplate: `services:
  gitea:
    image: gitea/gitea:latest
    restart: unless-stopped
    ports:
      - "3000:3000"
      - "2222:22"
    volumes:
      - ./data:/data
`,
		},
		{
			ID:                 "vaultwarden",
			Name:               "Vaultwarden",
			Category:           "tools",
			Description:        "Bitwarden 兼容的轻量级自托管密码保险库",
			Image:              "vaultwarden/server:latest",
			DefaultPort:        "8080",
			SingleMountSummary: "./data:/data",
			DefaultName:        "vaultwarden",
			ComposeTemplate: `services:
  vaultwarden:
    image: vaultwarden/server:latest
    restart: unless-stopped
    ports:
      - "127.0.0.1:8080:80"
    volumes:
      - ./data:/data
`,
		},
		{
			ID:                 "portainer-agent",
			Name:               "Portainer Agent",
			Category:           "devops",
			Description:        "多主机 Docker 容器管理代理",
			Image:              "portainer/agent:latest",
			DefaultPort:        "9001",
			SingleMountSummary: "/var/run/docker.sock",
			DefaultName:        "portainer-agent",
			ComposeTemplate: `services:
  agent:
    image: portainer/agent:latest
    restart: unless-stopped
    ports:
      - "9001:9001"
    volumes:
      - /var/run/docker.sock:/var/run/docker.sock
      - /var/lib/docker/volumes:/var/lib/docker/volumes
`,
		},
	}
}
