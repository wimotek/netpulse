package panel

import (
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"os"
	"path"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/crypto"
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
	if raw, err := os.ReadFile("/proc/self/mountinfo"); err == nil {
		re := regexp.MustCompile(`/containers/([a-f0-9]{64})/`)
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

// ControlOpenResty starts, stops, or restarts OpenResty/Nginx on the target node.
func (m *Manager) ControlOpenResty(ctx context.Context, nodeID, action string) (OpenRestyStatus, string, error) {
	if strings.TrimSpace(nodeID) == "" {
		nodeID = "local"
	}
	act := strings.ToLower(strings.TrimSpace(action))
	if act != "start" && act != "stop" && act != "restart" {
		return OpenRestyStatus{}, "", errors.New("仅支持 start / stop / restart 操作")
	}
	cfg := m.resolveOpenRestyConfig(nodeID)
	paths := BuildOpenRestyPaths(cfg.BaseDir)
	var output string
	if cfg.Mode != "native" {
		var args []string
		switch act {
		case "start":
			args = []string{"start", cfg.ContainerName}
		case "stop":
			args = []string{"stop", cfg.ContainerName}
		case "restart":
			args = []string{"restart", cfg.ContainerName}
		}
		res, err := m.RunNodeBin(ctx, nodeID, "docker", args, paths.BaseDir, 45*time.Second)
		if err != nil {
			return OpenRestyStatus{}, "", err
		}
		output = strings.TrimSpace(firstNonEmpty(res.Stdout, res.Stderr))
		if res.ExitCode != 0 {
			// Fallback to docker compose up -d on start if container does not exist yet
			if act == "start" {
				upRes, upErr := m.RunNodeBin(ctx, nodeID, "docker", []string{"compose", "-f", paths.ComposeFile, "up", "-d"}, paths.BaseDir, 2*time.Minute)
				if upErr == nil && upRes.ExitCode == 0 {
					st, stErr := m.GetOpenRestyStatus(ctx, nodeID)
					return st, strings.TrimSpace(firstNonEmpty(upRes.Stdout, upRes.Stderr, "OpenResty 已启动")), stErr
				}
			}
			return OpenRestyStatus{}, output, errors.New(firstNonEmpty(output, "OpenResty 控制操作失败"))
		}
	} else {
		cmd := fmt.Sprintf("if systemctl list-unit-files | grep -q '^openresty'; then systemctl %s openresty; elif systemctl list-unit-files | grep -q '^nginx'; then systemctl %s nginx; else echo '未找到系统 openresty/nginx 服务' >&2; exit 1; fi", act, act)
		res, err := m.RunNodeShell(ctx, nodeID, cmd, 30*time.Second)
		if err != nil {
			return OpenRestyStatus{}, "", err
		}
		output = strings.TrimSpace(firstNonEmpty(res.Stdout, res.Stderr))
		if res.ExitCode != 0 {
			return OpenRestyStatus{}, output, errors.New(firstNonEmpty(output, "原生 OpenResty/Nginx 控制操作失败"))
		}
	}
	st, err := m.GetOpenRestyStatus(ctx, nodeID)
	return st, firstNonEmpty(output, "OpenResty "+act+" 完成"), err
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
	IndexFiles         string                          `json:"indexFiles"`
	RunSubDir          string                          `json:"runSubDir,omitempty"`
	RewritePreset      string                          `json:"rewritePreset,omitempty"`
	RewriteConf        string                          `json:"rewriteConf,omitempty"`
	FastcgiPass        string                          `json:"fastcgiPass,omitempty"`
	RunCommand         string                          `json:"runCommand,omitempty"`
	RunDir             string                          `json:"runDir,omitempty"`
	HSTS               bool                            `json:"hsts,omitempty"`
	ClientMaxBodySize  string                          `json:"clientMaxBodySize,omitempty"`
	AntiHotlinkEnabled bool                            `json:"antiHotlinkEnabled,omitempty"`
	AntiHotlinkDomains string                          `json:"antiHotlinkDomains,omitempty"`
	AntiHotlinkExts    string                          `json:"antiHotlinkExts,omitempty"`
	RateLimitEnabled   bool                            `json:"rateLimitEnabled,omitempty"`
	RateLimitConn      int                             `json:"rateLimitConn,omitempty"`
	RateLimitRate      string                          `json:"rateLimitRate,omitempty"`
	IpAccessMode       string                          `json:"ipAccessMode,omitempty"`
	IpAccessList       string                          `json:"ipAccessList,omitempty"`
	WafEnabled         bool                            `json:"wafEnabled,omitempty"`
	WafMode            string                          `json:"wafMode,omitempty"`
	WafSqlInjection    bool                            `json:"wafSqlInjection,omitempty"`
	WafXss             bool                            `json:"wafXss,omitempty"`
	WafPathTraversal   bool                            `json:"wafPathTraversal,omitempty"`
	WafScannerBlock    bool                            `json:"wafScannerBlock,omitempty"`
	WafCcEnabled       bool                            `json:"wafCcEnabled,omitempty"`
	WafCcRate          int                             `json:"wafCcRate,omitempty"`
	WafCcBurst         int                             `json:"wafCcBurst,omitempty"`
	WafCcStatus        int                             `json:"wafCcStatus,omitempty"`
	WafIpWhitelist      string                    `json:"wafIpWhitelist,omitempty"`
	WafCustomRules      string                    `json:"wafCustomRules,omitempty"`
	ProxyRules          []store.PanelProxyRule    `json:"proxyRules,omitempty"`
	AlertEnabled        bool                      `json:"alertEnabled,omitempty"`
	AlertSslExpireDays  int                       `json:"alertSslExpireDays,omitempty"`
	AlertOnSiteDown     bool                      `json:"alertOnSiteDown,omitempty"`
	AlertHealthPath     string                    `json:"alertHealthPath,omitempty"`
	AlertExpectedStatus int                       `json:"alertExpectedStatus,omitempty"`
	AlertChannelIDs     []string                  `json:"alertChannelIds,omitempty"`
	DatabaseID          string                    `json:"databaseId,omitempty"`
	DatabaseName        string                    `json:"databaseName,omitempty"`
	FtpAccount          string                    `json:"ftpAccount,omitempty"`
	Remark              string                    `json:"remark"`
}

func sanitizeSiteAlias(raw string) string {
	t := strings.TrimSpace(raw)
	if t == "" {
		return ""
	}
	var b strings.Builder
	for _, r := range t {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '.' || r == '_' || r == '-' {
			b.WriteRune(r)
		} else {
			b.WriteByte('_')
		}
	}
	out := strings.Trim(b.String(), ".")
	return out
}

func sanitizeRunSubDir(raw string) (string, error) {
	t := strings.TrimSpace(raw)
	if t == "" || t == "/" {
		return "", nil
	}
	if strings.ContainsAny(t, ";{}\r\n\x00 ") || strings.Contains(t, "..") {
		return "", errors.New("运行子目录包含非法字符")
	}
	if !strings.HasPrefix(t, "/") {
		t = "/" + t
	}
	return strings.TrimRight(t, "/"), nil
}

// SaveWebsite validates inputs against Nginx directive injection, writes site conf, and reloads OpenResty.
func (m *Manager) SaveWebsite(ctx context.Context, input SaveWebsiteInput) (store.PanelWebsite, string, error) {
	nodeID := strings.TrimSpace(input.NodeID)
	if nodeID == "" {
		nodeID = "local"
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

	isTcp := siteType == "tcp_udp" || strings.TrimSpace(input.ProjectType) == "tcp_udp"
	var primaryDomain string
	if isTcp {
		primaryDomain = strings.TrimSpace(input.PrimaryDomain)
		if primaryDomain == "" {
			port := input.TcpListenPort
			if port <= 0 {
				port = 3306
			}
			primaryDomain = fmt.Sprintf("tcp-%d", port)
		}
		if strings.ContainsAny(primaryDomain, " \t\r\n;{}\x00/") {
			return store.PanelWebsite{}, "", errors.New("TCP/UDP 代理名称包含非法字符")
		}
		if input.TcpListenPort <= 0 || input.TcpListenPort > 65535 {
			return store.PanelWebsite{}, "", errors.New("TCP/UDP 监听端口必须在 1-65535 之间")
		}
		tcpTarget := strings.TrimSpace(input.TcpTarget)
		if tcpTarget == "" || strings.ContainsAny(tcpTarget, " \t\r\n;{}\x00") {
			return store.PanelWebsite{}, "", errors.New("TCP/UDP 上游目标地址无效")
		}
	} else {
		var err error
		primaryDomain, err = ValidateDomain(input.PrimaryDomain)
		if err != nil {
			return store.PanelWebsite{}, "", err
		}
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
		if isPhpFpm {
			indexFiles = "index.php index.html index.htm"
		} else {
			indexFiles = "index.html index.htm"
		}
	}
	if strings.ContainsAny(indexFiles, ";{}\r\n\x00") {
		return store.PanelWebsite{}, "", errors.New("默认索引文件包含非法字符")
	}
	runSubDir, err := sanitizeRunSubDir(input.RunSubDir)
	if err != nil {
		return store.PanelWebsite{}, "", err
	}
	maxBody := strings.TrimSpace(input.ClientMaxBodySize)
	if maxBody != "" && strings.ContainsAny(maxBody, " \t\r\n;{}\x00") {
		return store.PanelWebsite{}, "", errors.New("最大上传大小格式非法")
	}
	rateLimitRate := strings.TrimSpace(input.RateLimitRate)
	if rateLimitRate != "" && strings.ContainsAny(rateLimitRate, " \t\r\n;{}\x00") {
		return store.PanelWebsite{}, "", errors.New("单连接限速值包含非法字符")
	}
	if strings.ContainsAny(input.AntiHotlinkDomains, ";{}\r\n\x00") || strings.ContainsAny(input.AntiHotlinkExts, ";{}\r\n\x00") {
		return store.PanelWebsite{}, "", errors.New("防盗链配置包含非法字符")
	}
	ipAccessMode := strings.ToLower(strings.TrimSpace(input.IpAccessMode))
	if ipAccessMode != "" && ipAccessMode != "allow" && ipAccessMode != "deny" {
		return store.PanelWebsite{}, "", errors.New("IP 访问控制模式仅支持 allow 或 deny")
	}
	if strings.ContainsAny(input.IpAccessList, ";{}\x00") {
		return store.PanelWebsite{}, "", errors.New("IP 访问控制列表包含非法字符")
	}
	wafMode := strings.ToLower(strings.TrimSpace(input.WafMode))
	if wafMode == "" {
		wafMode = "block"
	}
	if wafMode != "block" && wafMode != "log" {
		return store.PanelWebsite{}, "", errors.New("WAF 模式仅支持 block（拦截）或 log（观察记录）")
	}
	wafCcRate := input.WafCcRate
	if wafCcRate < 0 {
		wafCcRate = 0
	}
	if wafCcRate > 10000 {
		wafCcRate = 10000
	}
	if input.WafCcEnabled && wafCcRate == 0 {
		wafCcRate = 20
	}
	wafCcBurst := input.WafCcBurst
	if wafCcBurst < 0 {
		wafCcBurst = 0
	}
	if wafCcBurst > 20000 {
		wafCcBurst = 20000
	}
	if input.WafCcEnabled && wafCcBurst == 0 {
		wafCcBurst = 40
	}
	wafCcStatus := input.WafCcStatus
	if wafCcStatus != 429 && wafCcStatus != 503 && wafCcStatus != 444 {
		wafCcStatus = 429
	}
	if err := validateWafWhitelist(input.WafIpWhitelist); err != nil {
		return store.PanelWebsite{}, "", err
	}
	if err := validateWafCustomRules(input.WafCustomRules); err != nil {
		return store.PanelWebsite{}, "", err
	}
	proxyRules, err := validateAndNormalizeProxyRules(input.ProxyRules)
	if err != nil {
		return store.PanelWebsite{}, "", err
	}
	alertSslDays := input.AlertSslExpireDays
	if alertSslDays <= 0 {
		alertSslDays = 14
	}
	if alertSslDays > 90 {
		alertSslDays = 90
	}
	alertHealthPath := strings.TrimSpace(input.AlertHealthPath)
	if alertHealthPath == "" {
		alertHealthPath = "/"
	}
	if !strings.HasPrefix(alertHealthPath, "/") || strings.ContainsAny(alertHealthPath, " \t\r\n\x00#") || len(alertHealthPath) > 256 {
		return store.PanelWebsite{}, "", errors.New("站点健康检测路径必须以 / 开头且不能包含空白或非法字符")
	}
	alertExpectedStatus := input.AlertExpectedStatus
	if alertExpectedStatus < 0 || alertExpectedStatus > 599 {
		alertExpectedStatus = 200
	}

	cfg := m.resolveOpenRestyConfig(nodeID)
	paths := BuildOpenRestyPaths(cfg.BaseDir)

	// Consistent directory / conf / cert naming: honor sanitized Alias if given, otherwise sanitized primaryDomain.
	safeAlias := sanitizeSiteAlias(input.Alias)
	if safeAlias == "" {
		if isTcp {
			safeAlias = fmt.Sprintf("tcp_%d", input.TcpListenPort)
		} else {
			safeAlias = strings.ReplaceAll(primaryDomain, "*", "_wildcard_")
		}
	}

	rootDir := path.Join(paths.SitesRootDir, safeAlias)
	if customRoot := strings.TrimSpace(input.RootDir); customRoot != "" {
		if sanitized, rErr := SanitizePosixPath(customRoot); rErr == nil && sanitized != "/" && !isProtectedSystemPath(sanitized) {
			rootDir = sanitized
		}
	}
	certDir := path.Join(paths.CertsDir, safeAlias)
	confPath := path.Join(paths.SitesConfDir, safeAlias+".conf")
	if isTcp {
		confPath = path.Join(paths.StreamConfDir, safeAlias+".conf")
	}

	// Preserve previous conf and last alert status when editing an existing site
	var prevConfContent string
	var hasPrevSite bool
	var prevAlertCheckAt, prevAlertStatus, prevAlertMessage string
	if input.ID != "" {
		if prev, ok := m.store.GetPanelWebsite(input.ID); ok {
			hasPrevSite = true
			prevAlertCheckAt = prev.AlertLastCheckAt
			prevAlertStatus = prev.AlertLastStatus
			prevAlertMessage = prev.AlertLastMessage
			if prev.ConfPath != "" {
				if _, c, _, rErr := m.ReadFile(ctx, nodeID, prev.ConfPath); rErr == nil {
					prevConfContent = c
				}
				if prev.ConfPath != confPath {
					_ = m.DeleteFile(ctx, nodeID, prev.ConfPath)
				}
			}
		}
	}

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

	groupID := strings.TrimSpace(input.GroupID)
	groupName := strings.TrimSpace(input.GroupName)
	if groupID == "" {
		groupID = "grp-default"
	}
	if groupName == "" {
		if g, ok := m.store.GetPanelWebsiteGroup(groupID); ok {
			groupName = g.Name
		} else {
			groupName = "默认分组"
		}
	}

	listenIPv6 := input.ListenIPv6 == nil || *input.ListenIPv6
	site := store.PanelWebsite{
		ID:                 input.ID,
		NodeID:             nodeID,
		Name:               name,
		PrimaryDomain:      primaryDomain,
		Aliases:            aliases,
		DomainEntries:      input.DomainEntries,
		Type:               siteType,
		ProjectType:        strings.TrimSpace(input.ProjectType),
		RuntimeLanguage:    strings.TrimSpace(input.RuntimeLanguage),
		RuntimeMode:        strings.TrimSpace(input.RuntimeMode),
		RuntimeID:          strings.TrimSpace(input.RuntimeID),
		RuntimeName:        strings.TrimSpace(input.RuntimeName),
		AppID:              strings.TrimSpace(input.AppID),
		AppName:            strings.TrimSpace(input.AppName),
		AppSource:          strings.TrimSpace(input.AppSource),
		GroupID:            groupID,
		GroupName:          groupName,
		Alias:              safeAlias,
		Enabled:            enabled,
		ListenIPv6:         listenIPv6,
		AllowFirewall:      input.AllowFirewall,
		HTTPPort:           httpPort,
		HTTPSEnabled:       input.HTTPSEnabled,
		HTTPSPort:          httpsPort,
		ForceHTTPS:         input.ForceHTTPS,
		HTTP2:              http2,
		Gzip:               gzip,
		WebSocket:          ws,
		RootDir:            rootDir,
		ConfPath:           confPath,
		CertDir:            certDir,
		SslCertID:          strings.TrimSpace(input.SslCertID),
		ProxyPass:          strings.TrimSpace(input.ProxyPass),
		RedirectURL:        strings.TrimSpace(input.RedirectURL),
		RedirectCode:       redirectCode,
		SubsitePath:        strings.TrimSpace(input.SubsitePath),
		ParentSiteID:       strings.TrimSpace(input.ParentSiteID),
		TcpProtocol:        strings.TrimSpace(input.TcpProtocol),
		TcpListenPort:      input.TcpListenPort,
		TcpTarget:          strings.TrimSpace(input.TcpTarget),
		IndexFiles:         indexFiles,
		RunSubDir:          runSubDir,
		RewritePreset:      strings.TrimSpace(input.RewritePreset),
		RewriteConf:        strings.TrimSpace(input.RewriteConf),
		FastcgiPass:        strings.TrimSpace(input.FastcgiPass),
		RunCommand:         strings.TrimSpace(input.RunCommand),
		RunDir:             strings.TrimSpace(input.RunDir),
		HSTS:               input.HSTS,
		ClientMaxBodySize:  maxBody,
		AntiHotlinkEnabled: input.AntiHotlinkEnabled,
		AntiHotlinkDomains: strings.TrimSpace(input.AntiHotlinkDomains),
		AntiHotlinkExts:    strings.TrimSpace(input.AntiHotlinkExts),
		RateLimitEnabled:   input.RateLimitEnabled,
		RateLimitConn:      input.RateLimitConn,
		RateLimitRate:      rateLimitRate,
		IpAccessMode:       ipAccessMode,
		IpAccessList:       strings.TrimSpace(input.IpAccessList),
		WafEnabled:         input.WafEnabled,
		WafMode:            wafMode,
		WafSqlInjection:    input.WafSqlInjection,
		WafXss:             input.WafXss,
		WafPathTraversal:   input.WafPathTraversal,
		WafScannerBlock:    input.WafScannerBlock,
		WafCcEnabled:       input.WafCcEnabled,
		WafCcRate:          wafCcRate,
		WafCcBurst:         wafCcBurst,
		WafCcStatus:        wafCcStatus,
		WafIpWhitelist:      strings.TrimSpace(input.WafIpWhitelist),
		WafCustomRules:      strings.TrimSpace(input.WafCustomRules),
		ProxyRules:          proxyRules,
		AlertEnabled:        input.AlertEnabled,
		AlertSslExpireDays:  alertSslDays,
		AlertOnSiteDown:     input.AlertOnSiteDown,
		AlertHealthPath:     alertHealthPath,
		AlertExpectedStatus: alertExpectedStatus,
		AlertChannelIDs:     input.AlertChannelIDs,
		AlertLastCheckAt:    prevAlertCheckAt,
		AlertLastStatus:     prevAlertStatus,
		AlertLastMessage:    prevAlertMessage,
		DatabaseID:          strings.TrimSpace(input.DatabaseID),
		DatabaseName:        strings.TrimSpace(input.DatabaseName),
		FtpAccount:          strings.TrimSpace(input.FtpAccount),
		Remark:              strings.TrimSpace(input.Remark),
	}

	if isTcp {
		if err := m.MakeDirectory(ctx, nodeID, paths.StreamConfDir); err != nil {
			return store.PanelWebsite{}, "", err
		}
	} else {
		if err := m.MakeDirectory(ctx, nodeID, paths.SitesConfDir); err != nil {
			return store.PanelWebsite{}, "", err
		}
		if err := m.MakeDirectory(ctx, nodeID, rootDir); err != nil {
			return store.PanelWebsite{}, "", err
		}
		if runSubDir != "" {
			_ = m.MakeDirectory(ctx, nodeID, path.Join(rootDir, strings.TrimPrefix(runSubDir, "/")))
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
	}

	newConfContent := "# Site disabled via NetPulse\n"
	if site.Enabled {
		newConfContent = renderWebsiteConf(site, paths)
	}
	if err := m.WriteFile(ctx, nodeID, site.ConfPath, newConfContent); err != nil {
		return store.PanelWebsite{}, "", err
	}

	// Snapshot previous config before persisting updated site
	if hasPrevSite && strings.TrimSpace(prevConfContent) != "" && prevConfContent != newConfContent {
		_, _ = m.store.AddPanelWebsiteSnapshot(store.PanelWebsiteSnapshot{
			WebsiteID:     site.ID,
			NodeID:        nodeID,
			PrimaryDomain: site.PrimaryDomain,
			ConfPath:      site.ConfPath,
			Content:       prevConfContent,
			Reason:        "修改配置前自动备份",
		})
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

// SaveWebsiteRawConfig saves manually edited Nginx config with automatic pre-save snapshot and rollback on syntax error.
func (m *Manager) SaveWebsiteRawConfig(ctx context.Context, websiteID, content, actor string) (string, error) {
	site, ok := m.store.GetPanelWebsite(websiteID)
	if !ok {
		return "", errors.New("站点不存在")
	}
	if strings.TrimSpace(content) == "" {
		return "", errors.New("配置文件内容不能为空")
	}
	if strings.ContainsRune(content, '\x00') {
		return "", errors.New("配置文件包含非法空字节")
	}
	var prevContent string
	if site.ConfPath != "" {
		if _, c, _, err := m.ReadFile(ctx, site.NodeID, site.ConfPath); err == nil {
			prevContent = c
		}
	}
	if strings.TrimSpace(prevContent) != "" && prevContent != content {
		_, _ = m.store.AddPanelWebsiteSnapshot(store.PanelWebsiteSnapshot{
			WebsiteID:     site.ID,
			NodeID:        site.NodeID,
			PrimaryDomain: site.PrimaryDomain,
			ConfPath:      site.ConfPath,
			Content:       prevContent,
			Reason:        "手工编辑前自动备份",
			Actor:         actor,
		})
	}
	if err := m.WriteFile(ctx, site.NodeID, site.ConfPath, content); err != nil {
		return "", err
	}
	reloadMsg, relErr := m.ReloadOpenResty(ctx, site.NodeID)
	if relErr != nil {
		// Auto-rollback to previous known-good config
		if prevContent != "" {
			_ = m.WriteFile(ctx, site.NodeID, site.ConfPath, prevContent)
			_, _ = m.ReloadOpenResty(ctx, site.NodeID)
		}
		return "", fmt.Errorf("Nginx 配置校验失败，已自动回滚至上一版本：%v", relErr)
	}
	return firstNonEmpty(reloadMsg, "配置文件已保存、校验通过并热重载 OpenResty"), nil
}

// RestoreWebsiteSnapshot rolls back a website's Nginx config to a historical snapshot with auto-rollback protection.
func (m *Manager) RestoreWebsiteSnapshot(ctx context.Context, websiteID, snapshotID, actor string) (string, error) {
	site, ok := m.store.GetPanelWebsite(websiteID)
	if !ok {
		return "", errors.New("站点不存在")
	}
	snap, ok := m.store.GetPanelWebsiteSnapshot(snapshotID)
	if !ok || snap.WebsiteID != site.ID {
		return "", errors.New("历史快照不存在")
	}
	var currentContent string
	if site.ConfPath != "" {
		if _, c, _, err := m.ReadFile(ctx, site.NodeID, site.ConfPath); err == nil {
			currentContent = c
		}
	}
	if strings.TrimSpace(currentContent) != "" && currentContent != snap.Content {
		_, _ = m.store.AddPanelWebsiteSnapshot(store.PanelWebsiteSnapshot{
			WebsiteID:     site.ID,
			NodeID:        site.NodeID,
			PrimaryDomain: site.PrimaryDomain,
			ConfPath:      site.ConfPath,
			Content:       currentContent,
			Reason:        "回滚前自动备份",
			Actor:         actor,
		})
	}
	if err := m.WriteFile(ctx, site.NodeID, site.ConfPath, snap.Content); err != nil {
		return "", err
	}
	reloadMsg, relErr := m.ReloadOpenResty(ctx, site.NodeID)
	if relErr != nil {
		if currentContent != "" {
			_ = m.WriteFile(ctx, site.NodeID, site.ConfPath, currentContent)
			_, _ = m.ReloadOpenResty(ctx, site.NodeID)
		}
		return "", fmt.Errorf("快照配置校验失败，已恢复原配置：%v", relErr)
	}
	return firstNonEmpty(reloadMsg, "已回滚至选定历史配置并热重载 OpenResty"), nil
}

// CreateWebsiteBackup archives a website's files and/or Nginx config into a confined .tar.gz archive.
func (m *Manager) CreateWebsiteBackup(ctx context.Context, websiteID string, includeFiles, includeConf bool, maxKeep int, remark string) (store.PanelWebsiteBackup, error) {
	site, ok := m.store.GetPanelWebsite(websiteID)
	if !ok {
		return store.PanelWebsiteBackup{}, errors.New("站点不存在")
	}
	if !includeFiles && !includeConf {
		return store.PanelWebsiteBackup{}, errors.New("请至少选择备份站点文件或 Nginx 配置")
	}
	cfg := m.resolveOpenRestyConfig(site.NodeID)
	paths := BuildOpenRestyPaths(cfg.BaseDir)
	safeAlias := sanitizeSiteAlias(firstNonEmpty(site.Alias, site.PrimaryDomain, "site"))
	if safeAlias == "" {
		safeAlias = "site"
	}
	backupDir := path.Join(paths.BaseDir, "backups", safeAlias)
	if err := m.MakeDirectory(ctx, site.NodeID, backupDir); err != nil {
		return store.PanelWebsiteBackup{}, fmt.Errorf("创建备份目录失败: %w", err)
	}

	now := time.Now().UTC()
	filename := fmt.Sprintf("%s-%s-%s.tar.gz", safeAlias, now.Format("20060102-150405"), crypto.RandomHex(3))
	archivePath := path.Join(backupDir, filename)
	stageDir := path.Join(backupDir, ".stage-"+crypto.RandomHex(4))

	if err := m.MakeDirectory(ctx, site.NodeID, stageDir); err != nil {
		return store.PanelWebsiteBackup{}, err
	}
	defer func() {
		_, _ = m.RunNodeBin(ctx, site.NodeID, "rm", []string{"-rf", stageDir}, "", 15*time.Second)
	}()

	if includeFiles && site.RootDir != "" && site.Type != "tcp_udp" {
		stageFiles := path.Join(stageDir, "files")
		if err := m.MakeDirectory(ctx, site.NodeID, stageFiles); err != nil {
			return store.PanelWebsiteBackup{}, err
		}
		_, _ = m.RunNodeBin(ctx, site.NodeID, "cp", []string{"-a", site.RootDir + "/.", stageFiles}, "", 90*time.Second)
	}
	if includeConf && site.ConfPath != "" {
		_, _ = m.RunNodeBin(ctx, site.NodeID, "cp", []string{"-a", site.ConfPath, path.Join(stageDir, "site.conf")}, "", 15*time.Second)
	}

	tarRes, tarErr := m.RunNodeBin(ctx, site.NodeID, "tar", []string{"-czf", archivePath, "-C", stageDir, "."}, "", 120*time.Second)
	if tarErr != nil || tarRes.ExitCode != 0 {
		return store.PanelWebsiteBackup{}, fmt.Errorf("打包站点备份失败: %s", firstNonEmpty(tarRes.Stderr, tarRes.Stdout, fmt.Sprint(tarErr)))
	}

	var sizeBytes int64
	if stRes, err := m.RunNodeBin(ctx, site.NodeID, "stat", []string{"-c", "%s", archivePath}, "", 10*time.Second); err == nil && stRes.ExitCode == 0 {
		if n, pErr := strconv.ParseInt(strings.TrimSpace(stRes.Stdout), 10, 64); pErr == nil {
			sizeBytes = n
		}
	}

	bk, err := m.store.AddPanelWebsiteBackup(store.PanelWebsiteBackup{
		WebsiteID:     site.ID,
		NodeID:        site.NodeID,
		PrimaryDomain: site.PrimaryDomain,
		Alias:         safeAlias,
		Filename:      filename,
		FilePath:      archivePath,
		SizeBytes:     sizeBytes,
		IncludeFiles:  includeFiles,
		IncludeConf:   includeConf,
		Remark:        strings.TrimSpace(remark),
	})
	if err != nil {
		return store.PanelWebsiteBackup{}, err
	}

	// Retention pruning if maxKeep > 0
	if maxKeep > 0 {
		existing := m.store.ListPanelWebsiteBackups(site.ID)
		if len(existing) > maxKeep {
			for _, old := range existing[maxKeep:] {
				if strings.HasPrefix(old.FilePath, backupDir+"/") {
					_ = m.DeleteFile(ctx, site.NodeID, old.FilePath)
				}
				_, _ = m.store.DeletePanelWebsiteBackup(old.ID)
			}
		}
	}
	return bk, nil
}

// RestoreWebsiteBackup restores a website's files and/or Nginx config from a confined backup archive.
func (m *Manager) RestoreWebsiteBackup(ctx context.Context, websiteID, backupID, actor string) (string, error) {
	site, ok := m.store.GetPanelWebsite(websiteID)
	if !ok {
		return "", errors.New("站点不存在")
	}
	bk, ok := m.store.GetPanelWebsiteBackup(backupID)
	if !ok || bk.WebsiteID != site.ID {
		return "", errors.New("备份记录不存在")
	}
	cfg := m.resolveOpenRestyConfig(site.NodeID)
	paths := BuildOpenRestyPaths(cfg.BaseDir)
	safeAlias := sanitizeSiteAlias(firstNonEmpty(bk.Alias, site.Alias, site.PrimaryDomain, "site"))
	backupDir := path.Join(paths.BaseDir, "backups", safeAlias)
	if !strings.HasPrefix(bk.FilePath, backupDir+"/") || strings.Contains(bk.FilePath, "..") {
		return "", errors.New("备份文件路径越界，已拒绝还原")
	}

	restoreDir := path.Join(backupDir, ".restore-"+crypto.RandomHex(4))
	if err := m.MakeDirectory(ctx, site.NodeID, restoreDir); err != nil {
		return "", err
	}
	defer func() {
		_, _ = m.RunNodeBin(ctx, site.NodeID, "rm", []string{"-rf", restoreDir}, "", 15*time.Second)
	}()

	tarRes, tarErr := m.RunNodeBin(ctx, site.NodeID, "tar", []string{"-xzf", bk.FilePath, "-C", restoreDir}, "", 120*time.Second)
	if tarErr != nil || tarRes.ExitCode != 0 {
		return "", fmt.Errorf("解压备份失败: %s", firstNonEmpty(tarRes.Stderr, tarRes.Stdout, fmt.Sprint(tarErr)))
	}

	if bk.IncludeFiles && site.RootDir != "" && site.Type != "tcp_udp" {
		_ = m.MakeDirectory(ctx, site.NodeID, site.RootDir)
		_, _ = m.RunNodeBin(ctx, site.NodeID, "cp", []string{"-a", path.Join(restoreDir, "files") + "/.", site.RootDir}, "", 90*time.Second)
	}
	if bk.IncludeConf && site.ConfPath != "" {
		if _, confContent, _, rErr := m.ReadFile(ctx, site.NodeID, path.Join(restoreDir, "site.conf")); rErr == nil && strings.TrimSpace(confContent) != "" {
			if _, sErr := m.SaveWebsiteRawConfig(ctx, site.ID, confContent, actor); sErr != nil {
				return "", sErr
			}
		}
	}
	return fmt.Sprintf("已从备份 %s 还原站点并重载 OpenResty", bk.Filename), nil
}

// DeleteWebsiteBackup removes a confined backup archive file and its metadata record.
func (m *Manager) DeleteWebsiteBackup(ctx context.Context, websiteID, backupID string) error {
	site, ok := m.store.GetPanelWebsite(websiteID)
	if !ok {
		return errors.New("站点不存在")
	}
	bk, ok := m.store.GetPanelWebsiteBackup(backupID)
	if !ok || bk.WebsiteID != site.ID {
		return errors.New("备份记录不存在")
	}
	cfg := m.resolveOpenRestyConfig(site.NodeID)
	paths := BuildOpenRestyPaths(cfg.BaseDir)
	safeAlias := sanitizeSiteAlias(firstNonEmpty(bk.Alias, site.Alias, site.PrimaryDomain, "site"))
	backupDir := path.Join(paths.BaseDir, "backups", safeAlias)
	if strings.HasPrefix(bk.FilePath, backupDir+"/") && !strings.Contains(bk.FilePath, "..") {
		_ = m.DeleteFile(ctx, site.NodeID, bk.FilePath)
	}
	_, err := m.store.DeletePanelWebsiteBackup(bk.ID)
	return err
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
    lua_shared_dict np_waf_cc 10m;
    proxy_cache_path /tmp/np_proxy_cache levels=1:2 keys_zone=np_proxy_cache:10m max_size=512m inactive=60m use_temp_path=off;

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
	case "typecho":
		return "location / {\n        if (!-e $request_filename) {\n            rewrite ^(.*)$ /index.php$1 last;\n        }\n    }\n"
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
	effectiveRoot := containerRoot
	if sub := strings.TrimSpace(site.RunSubDir); sub != "" && sub != "/" {
		effectiveRoot = path.Join(containerRoot, strings.TrimPrefix(sub, "/"))
	}
	maxBody := firstNonEmpty(strings.TrimSpace(site.ClientMaxBodySize), "50m")
	b.WriteString(fmt.Sprintf("    client_max_body_size %s;\n", maxBody))
	if site.Gzip {
		b.WriteString("    gzip on;\n")
	} else {
		b.WriteString("    gzip off;\n")
	}

	// OpenResty Lua WAF & CC Protection
	if site.WafEnabled {
		writeWebsiteWafBlock(b, site)
	}

	// Rate & Concurrency Limiting (reuses perip zone defined in main nginx.conf)
	if site.RateLimitEnabled {
		if site.RateLimitConn > 0 {
			b.WriteString(fmt.Sprintf("    limit_conn perip %d;\n", site.RateLimitConn))
		}
		if rl := strings.TrimSpace(site.RateLimitRate); rl != "" {
			b.WriteString(fmt.Sprintf("    limit_rate %s;\n", rl))
		}
	}

	// IP Access Control (Allowlist / Denylist)
	if mode := strings.ToLower(strings.TrimSpace(site.IpAccessMode)); mode == "allow" || mode == "deny" {
		rawLines := strings.FieldsFunc(site.IpAccessList, func(r rune) bool {
			return r == '\n' || r == '\r' || r == ',' || r == ' ' || r == '\t'
		})
		validEntries := make([]string, 0, len(rawLines))
		for _, entry := range rawLines {
			e := strings.TrimSpace(entry)
			if e != "" && !strings.ContainsAny(e, ";{}\r\n\x00") {
				validEntries = append(validEntries, e)
			}
		}
		if len(validEntries) > 0 {
			for _, ip := range validEntries {
				b.WriteString(fmt.Sprintf("    %s %s;\n", mode, ip))
			}
			if mode == "allow" {
				b.WriteString("    deny all;\n")
			}
		}
	}

	// Anti-Hotlink Protection
	if site.AntiHotlinkEnabled {
		exts := firstNonEmpty(strings.TrimSpace(site.AntiHotlinkExts), "jpg|jpeg|gif|png|webp|svg|bmp|flv|mp4|mp3")
		domains := strings.TrimSpace(site.AntiHotlinkDomains)
		validRef := "none blocked server_names"
		if domains != "" {
			validRef += " " + domains
		}
		b.WriteString(fmt.Sprintf("    location ~* \\.(%s)$ {\n", exts))
		b.WriteString(fmt.Sprintf("        valid_referers %s;\n", validRef))
		b.WriteString("        if ($invalid_referer) {\n")
		b.WriteString("            return 403;\n")
		b.WriteString("        }\n")
		b.WriteString("        expires 30d;\n")
		b.WriteString("        access_log off;\n")
		b.WriteString("    }\n")
	}

	isPhpFpm := site.ProjectType == "runtime" && site.RuntimeLanguage == "php" && (site.RuntimeMode == "" || site.RuntimeMode == "traditional")
	isAsync := site.ProjectType == "runtime" && !isPhpFpm

	// Use effectiveRoot for static/PHP/async sites below
	containerRoot = effectiveRoot

	if site.Type == "redirect" {
		code := site.RedirectCode
		if code != 301 && code != 302 {
			code = 301
		}
		b.WriteString(fmt.Sprintf("    return %d %s$request_uri;\n", code, site.RedirectURL))
		return
	}

	// Advanced multi-path reverse proxy rules (location / cache / custom request & response headers)
	if len(site.ProxyRules) > 0 {
		writeWebsiteProxyRules(b, site.ProxyRules)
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

var reWafWhitelistToken = regexp.MustCompile(`^[0-9a-fA-F:./]+$`)

func validateWafWhitelist(raw string) error {
	for _, tok := range strings.FieldsFunc(raw, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ' ' || r == '\t'
	}) {
		t := strings.TrimSpace(tok)
		if t == "" {
			continue
		}
		if len(t) > 64 || !reWafWhitelistToken.MatchString(t) {
			return fmt.Errorf("WAF 白名单条目 %q 格式非法（仅允许 IPv4/IPv6/CIDR）", t)
		}
	}
	return nil
}

func validateWafCustomRules(raw string) error {
	lines := strings.Split(raw, "\n")
	count := 0
	for _, ln := range lines {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") {
			continue
		}
		count++
		if count > 50 {
			return errors.New("WAF 自定义规则最多支持 50 条")
		}
		if len(t) > 200 {
			return errors.New("单条 WAF 自定义规则长度不能超过 200 字符")
		}
		if strings.ContainsAny(t, ";{}\r\n\x00") || strings.Contains(t, "]]") {
			return errors.New("WAF 自定义规则包含非法字符（不允许分号、花括号或 ]])")
		}
	}
	return nil
}

func escapeLuaString(s string) string {
	r := strings.NewReplacer(`\`, `\\`, `"`, `\"`, "\n", "", "\r", "", "\x00", "")
	return r.Replace(s)
}

func writeWebsiteWafBlock(b *strings.Builder, site store.PanelWebsite) {
	mode := strings.ToLower(strings.TrimSpace(site.WafMode))
	if mode != "log" {
		mode = "block"
	}
	ccRate := site.WafCcRate
	if ccRate <= 0 {
		ccRate = 20
	}
	ccBurst := site.WafCcBurst
	if ccBurst < 0 {
		ccBurst = 0
	}
	ccLimit := ccRate + ccBurst
	ccStatus := site.WafCcStatus
	if ccStatus != 429 && ccStatus != 503 && ccStatus != 444 {
		ccStatus = 429
	}

	b.WriteString("    # NetPulse OpenResty WAF & CC Protection\n")
	b.WriteString("    access_by_lua_block {\n")
	b.WriteString("        local ip = ngx.var.remote_addr or \"\"\n")
	// Whitelist table
	wlTokens := strings.FieldsFunc(site.WafIpWhitelist, func(r rune) bool {
		return r == '\n' || r == '\r' || r == ',' || r == ' ' || r == '\t'
	})
	b.WriteString("        local wl = { [\"127.0.0.1\"] = true, [\"::1\"] = true")
	for _, tok := range wlTokens {
		t := strings.TrimSpace(tok)
		if t != "" && reWafWhitelistToken.MatchString(t) {
			b.WriteString(fmt.Sprintf(", [\"%s\"] = true", escapeLuaString(t)))
		}
	}
	b.WriteString(" }\n")
	b.WriteString("        if wl[ip] then return end\n")
	b.WriteString(fmt.Sprintf("        local site_name = \"%s\"\n", escapeLuaString(site.PrimaryDomain)))
	b.WriteString(fmt.Sprintf("        local waf_mode = \"%s\"\n", mode))
	b.WriteString("        local uri = ngx.var.request_uri or \"\"\n")
	b.WriteString("        local ua = ngx.var.http_user_agent or \"\"\n")
	b.WriteString("        local function hit(rule, status_code)\n")
	b.WriteString("            ngx.log(ngx.WARN, \"[NP-WAF] site=\", site_name, \" ip=\", ip, \" mode=\", waf_mode, \" rule=\", rule, \" uri=\", uri)\n")
	b.WriteString("            if waf_mode == \"block\" then\n")
	b.WriteString("                if status_code == 444 then return ngx.exit(444) end\n")
	b.WriteString("                ngx.status = status_code or 403\n")
	b.WriteString("                ngx.header[\"Content-Type\"] = \"application/json; charset=utf-8\"\n")
	b.WriteString("                ngx.say('{\"error\":\"Blocked by NetPulse WAF\",\"rule\":\"' .. rule .. '\"}')\n")
	b.WriteString("                return ngx.exit(ngx.status)\n")
	b.WriteString("            end\n")
	b.WriteString("        end\n")

	if site.WafCcEnabled {
		b.WriteString("        local cc_dict = ngx.shared.np_waf_cc\n")
		b.WriteString("        if cc_dict then\n")
		b.WriteString("            local key = \"cc:\" .. site_name .. \":\" .. ip\n")
		b.WriteString("            local count = cc_dict:incr(key, 1, 0, 1)\n")
		b.WriteString(fmt.Sprintf("            if count and count > %d then hit(\"CC_RATE_LIMIT\", %d) end\n", ccLimit, ccStatus))
		b.WriteString("        end\n")
	}
	if site.WafPathTraversal {
		b.WriteString("        if ngx.re.find(uri, \"(\\\\.\\\\./|\\\\.\\\\.%2f|%2e%2e/|/\\\\.git/|/\\\\.env|/\\\\.svn/|wp-config\\\\.php|/etc/passwd)\", \"ijo\") then\n")
		b.WriteString("            hit(\"PATH_TRAVERSAL\", 403)\n")
		b.WriteString("        end\n")
	}
	if site.WafSqlInjection {
		b.WriteString("        if ngx.re.find(uri, \"(union\\\\s+select|select\\\\s+.+from|insert\\\\s+into|drop\\\\s+table|information_schema|sleep\\\\(|benchmark\\\\(|or\\\\s+1=1|and\\\\s+1=1)\", \"ijo\") then\n")
		b.WriteString("            hit(\"SQL_INJECTION\", 403)\n")
		b.WriteString("        end\n")
	}
	if site.WafXss {
		b.WriteString("        if ngx.re.find(uri, \"(<script|%3cscript|javascript:|onerror=|onload=|document\\\\.cookie)\", \"ijo\") then\n")
		b.WriteString("            hit(\"XSS_ATTACK\", 403)\n")
		b.WriteString("        end\n")
	}
	if site.WafScannerBlock {
		b.WriteString("        if ua ~= \"\" and ngx.re.find(ua, \"(sqlmap|nikto|acunetix|masscan|nmap|dirbuster|gobuster|wpscan|havij|zgrab|nessus)\", \"ijo\") then\n")
		b.WriteString("            hit(\"SCANNER_UA\", 403)\n")
		b.WriteString("        end\n")
	}
	customLines := strings.Split(site.WafCustomRules, "\n")
	customIdx := 0
	for _, ln := range customLines {
		t := strings.TrimSpace(ln)
		if t == "" || strings.HasPrefix(t, "#") || strings.ContainsAny(t, ";{}\r\n\x00") || strings.Contains(t, "]]") {
			continue
		}
		customIdx++
		if customIdx > 50 {
			break
		}
		b.WriteString(fmt.Sprintf("        do local ok, m = pcall(ngx.re.find, uri, \"%s\", \"ijo\"); if ok and m then hit(\"CUSTOM_RULE_%d\", 403) end end\n", escapeLuaString(t), customIdx))
	}
	b.WriteString("    }\n")
}

var (
	reProxyHeaderName = regexp.MustCompile(`^[A-Za-z0-9-]+$`)
	reProxyCacheTTL   = regexp.MustCompile(`^[0-9]+[smhd]$`)
	reProxyLocPath    = regexp.MustCompile(`^((=|~\*|~|\^~)\s+)?/[^\s;{}\r\n"'#]*$`)
)

func validateAndNormalizeProxyRules(rules []store.PanelProxyRule) ([]store.PanelProxyRule, error) {
	if len(rules) == 0 {
		return nil, nil
	}
	if len(rules) > 30 {
		return nil, errors.New("单个站点最多配置 30 条高级反向代理规则")
	}
	out := make([]store.PanelProxyRule, 0, len(rules))
	for i, r := range rules {
		p := strings.TrimSpace(r.Path)
		if p == "" {
			return nil, fmt.Errorf("第 %d 条代理规则缺少路径 (location)", i+1)
		}
		if len(p) > 256 || !reProxyLocPath.MatchString(p) {
			return nil, fmt.Errorf("第 %d 条代理规则路径格式非法: %s", i+1, p)
		}
		target := strings.TrimSpace(r.Target)
		if err := validateNginxURL(target); err != nil {
			return nil, fmt.Errorf("第 %d 条代理规则上游地址无效: %w", i+1, err)
		}
		host := strings.TrimSpace(r.Host)
		if host != "" && (len(host) > 256 || strings.ContainsAny(host, " \t\r\n;{}\x00\"'#")) {
			return nil, fmt.Errorf("第 %d 条代理规则 Host 头包含非法字符", i+1)
		}
		ttl := strings.TrimSpace(r.CacheTTL)
		if ttl == "" {
			ttl = "10m"
		}
		if !reProxyCacheTTL.MatchString(ttl) {
			return nil, fmt.Errorf("第 %d 条代理规则缓存有效期格式非法（示例：10m、1h、7d）", i+1)
		}
		ct := r.ConnectTimeout
		if ct < 0 {
			ct = 0
		}
		if ct > 300 {
			ct = 300
		}
		rt := r.ReadTimeout
		if rt < 0 {
			rt = 0
		}
		if rt > 3600 {
			rt = 3600
		}
		if len(r.RequestHeaders) > 20 || len(r.ResponseHeaders) > 20 {
			return nil, fmt.Errorf("第 %d 条代理规则自定义请求/响应头不能超过 20 项", i+1)
		}
		reqHeaders := make([]store.PanelProxyHeader, 0, len(r.RequestHeaders))
		for _, h := range r.RequestHeaders {
			hn := strings.TrimSpace(h.Name)
			hv := strings.TrimSpace(h.Value)
			if hn == "" && hv == "" {
				continue
			}
			if len(hn) > 64 || !reProxyHeaderName.MatchString(hn) {
				return nil, fmt.Errorf("第 %d 条代理规则请求头名称非法: %s", i+1, hn)
			}
			if len(hv) > 512 || strings.ContainsAny(hv, "\r\n\x00;{}\"") {
				return nil, fmt.Errorf("第 %d 条代理规则请求头 %s 的值包含非法字符", i+1, hn)
			}
			reqHeaders = append(reqHeaders, store.PanelProxyHeader{Name: hn, Value: hv})
		}
		respHeaders := make([]store.PanelProxyHeader, 0, len(r.ResponseHeaders))
		for _, h := range r.ResponseHeaders {
			hn := strings.TrimSpace(h.Name)
			hv := strings.TrimSpace(h.Value)
			if hn == "" && hv == "" {
				continue
			}
			if len(hn) > 64 || !reProxyHeaderName.MatchString(hn) {
				return nil, fmt.Errorf("第 %d 条代理规则响应头名称非法: %s", i+1, hn)
			}
			if len(hv) > 512 || strings.ContainsAny(hv, "\r\n\x00;{}\"") {
				return nil, fmt.Errorf("第 %d 条代理规则响应头 %s 的值包含非法字符", i+1, hn)
			}
			respHeaders = append(respHeaders, store.PanelProxyHeader{Name: hn, Value: hv})
		}
		id := strings.TrimSpace(r.ID)
		if id == "" {
			id = "pr-" + crypto.RandomHex(4)
		}
		out = append(out, store.PanelProxyRule{
			ID:              id,
			Name:            strings.TrimSpace(r.Name),
			Path:            p,
			Target:          target,
			Host:            host,
			StripPrefix:     r.StripPrefix,
			WebSocket:       r.WebSocket,
			CacheEnabled:    r.CacheEnabled,
			CacheTTL:        ttl,
			ConnectTimeout:  ct,
			ReadTimeout:     rt,
			RequestHeaders:  reqHeaders,
			ResponseHeaders: respHeaders,
			Enabled:         r.Enabled,
		})
	}
	return out, nil
}

func writeWebsiteProxyRules(b *strings.Builder, rules []store.PanelProxyRule) {
	for _, r := range rules {
		if !r.Enabled {
			continue
		}
		if r.Name != "" {
			safeComment := strings.ReplaceAll(strings.ReplaceAll(r.Name, "\r", ""), "\n", " ")
			b.WriteString(fmt.Sprintf("    # Proxy Rule: %s\n", safeComment))
		}
		target := r.Target
		// StripPrefix appends a trailing slash to simple prefix locations when target has no URI path
		if r.StripPrefix && strings.HasPrefix(r.Path, "/") && !strings.HasSuffix(target, "/") {
			if parsed, err := url.Parse(target); err == nil && (parsed.Path == "" || parsed.Path == "/") {
				target = strings.TrimRight(target, "/") + "/"
			}
		}
		hostVal := firstNonEmpty(r.Host, "$host")
		b.WriteString(fmt.Sprintf("    location %s {\n", r.Path))
		b.WriteString(fmt.Sprintf("        proxy_pass %s;\n", target))
		b.WriteString(fmt.Sprintf("        proxy_set_header Host %s;\n", hostVal))
		b.WriteString("        proxy_set_header X-Real-IP $remote_addr;\n")
		b.WriteString("        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;\n")
		b.WriteString("        proxy_set_header X-Forwarded-Proto $scheme;\n")
		if r.WebSocket {
			b.WriteString("        proxy_http_version 1.1;\n")
			b.WriteString("        proxy_set_header Upgrade $http_upgrade;\n")
			b.WriteString("        proxy_set_header Connection \"upgrade\";\n")
		}
		if r.ConnectTimeout > 0 {
			b.WriteString(fmt.Sprintf("        proxy_connect_timeout %ds;\n", r.ConnectTimeout))
		}
		if r.ReadTimeout > 0 {
			b.WriteString(fmt.Sprintf("        proxy_read_timeout %ds;\n", r.ReadTimeout))
		}
		if r.CacheEnabled {
			ttl := firstNonEmpty(r.CacheTTL, "10m")
			b.WriteString("        proxy_cache np_proxy_cache;\n")
			b.WriteString(fmt.Sprintf("        proxy_cache_valid 200 302 %s;\n", ttl))
			b.WriteString("        proxy_cache_valid 404 1m;\n")
			b.WriteString("        add_header X-NP-Cache $upstream_cache_status always;\n")
		}
		for _, h := range r.RequestHeaders {
			b.WriteString(fmt.Sprintf("        proxy_set_header %s \"%s\";\n", h.Name, h.Value))
		}
		for _, h := range r.ResponseHeaders {
			b.WriteString(fmt.Sprintf("        add_header %s \"%s\" always;\n", h.Name, h.Value))
		}
		b.WriteString("    }\n")
	}
}

// WebsiteAlertCheckResult summarizes an SSL expiry and local OpenResty HTTP health check for one website.
type WebsiteAlertCheckResult struct {
	WebsiteID         string `json:"websiteId"`
	PrimaryDomain     string `json:"primaryDomain"`
	Status            string `json:"status"` // healthy | warning | critical
	SslDaysRemaining  *int   `json:"sslDaysRemaining,omitempty"`
	SslAlertTriggered bool   `json:"sslAlertTriggered"`
	HTTPStatusCode    int    `json:"httpStatusCode,omitempty"`
	LatencyMs         int64  `json:"latencyMs,omitempty"`
	SiteDownTriggered bool   `json:"siteDownTriggered"`
	Message           string `json:"message"`
	CheckedAt         string `json:"checkedAt"`
}

// CheckWebsiteAlert verifies SSL certificate expiry and probes the managed site strictly via local OpenResty loopback.
func (m *Manager) CheckWebsiteAlert(ctx context.Context, websiteID string) (WebsiteAlertCheckResult, store.PanelWebsite, error) {
	site, ok := m.store.GetPanelWebsite(websiteID)
	if !ok {
		return WebsiteAlertCheckResult{}, store.PanelWebsite{}, errors.New("站点不存在")
	}
	nowISO := time.Now().UTC().Format(time.RFC3339)
	res := WebsiteAlertCheckResult{
		WebsiteID:     site.ID,
		PrimaryDomain: site.PrimaryDomain,
		Status:        "healthy",
		CheckedAt:     nowISO,
	}
	var notes []string

	// 1. SSL Certificate Expiry Check (against linked cert or matching domain cert in SSL Vault)
	threshold := site.AlertSslExpireDays
	if threshold <= 0 {
		threshold = 14
	}
	if site.HTTPSEnabled {
		var matchedCert *store.SslCertificatePublic
		if site.SslCertID != "" {
			if c, found := m.store.GetSslCertificate(site.SslCertID); found {
				pub := c.ToPublic()
				matchedCert = &pub
			}
		}
		if matchedCert == nil {
			for _, c := range m.store.ListSslCertificates() {
				pub := c.ToPublic()
				if strings.EqualFold(pub.PrimaryDomain, site.PrimaryDomain) {
					matchedCert = &pub
					break
				}
			}
		}
		if matchedCert != nil && matchedCert.DaysRemaining != nil {
			days := *matchedCert.DaysRemaining
			res.SslDaysRemaining = &days
			if days <= 0 {
				res.SslAlertTriggered = true
				res.Status = "critical"
				notes = append(notes, fmt.Sprintf("SSL 证书已过期（%d 天）", days))
			} else if days <= threshold {
				res.SslAlertTriggered = true
				if res.Status == "healthy" {
					res.Status = "warning"
				}
				notes = append(notes, fmt.Sprintf("SSL 证书即将过期（剩余 %d 天 ≤ 阈值 %d 天）", days, threshold))
			} else {
				notes = append(notes, fmt.Sprintf("SSL 证书正常（剩余 %d 天）", days))
			}
		} else {
			notes = append(notes, "已启用 HTTPS（未在证书库匹配到有效期记录）")
		}
	}

	// 2. Local OpenResty Loopback HTTP/HTTPS Health Check (SSRF-safe: strictly 127.0.0.1 + Host header)
	if site.Enabled && site.Type != "tcp_udp" && (site.AlertOnSiteDown || !site.HTTPSEnabled) {
		healthPath := strings.TrimSpace(site.AlertHealthPath)
		if healthPath == "" || !strings.HasPrefix(healthPath, "/") || strings.ContainsAny(healthPath, " \t\r\n\x00#") {
			healthPath = "/"
		}
		scheme := "http"
		port := site.HTTPPort
		if port <= 0 {
			port = 80
		}
		if site.HTTPSEnabled && site.ForceHTTPS {
			scheme = "https"
			port = site.HTTPSPort
			if port <= 0 {
				port = 443
			}
		}
		probeURL := fmt.Sprintf("%s://127.0.0.1:%d%s", scheme, port, healthPath)
		client := &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
			Transport: &http.Transport{
				TLSClientConfig: &tls.Config{
					ServerName:         site.PrimaryDomain,
					InsecureSkipVerify: true, // Loopback virtual-host health probe
				},
			},
		}
		req, reqErr := http.NewRequestWithContext(ctx, http.MethodGet, probeURL, nil)
		if reqErr == nil {
			req.Host = site.PrimaryDomain
			req.Header.Set("User-Agent", "NetPulse-SiteHealthProbe/1.0")
			start := time.Now()
			resp, err := client.Do(req)
			res.LatencyMs = time.Since(start).Milliseconds()
			if err != nil {
				res.SiteDownTriggered = true
				res.Status = "critical"
				notes = append(notes, fmt.Sprintf("站点探活失败 (%s): %v", healthPath, err))
			} else {
				_ = resp.Body.Close()
				res.HTTPStatusCode = resp.StatusCode
				expected := site.AlertExpectedStatus
				okCode := (expected > 0 && resp.StatusCode == expected) || (expected == 0 && resp.StatusCode >= 200 && resp.StatusCode < 400)
				if !okCode {
					res.SiteDownTriggered = true
					res.Status = "critical"
					notes = append(notes, fmt.Sprintf("HTTP 响应状态异常: %d（期望 %d，耗时 %dms）", resp.StatusCode, expected, res.LatencyMs))
				} else {
					notes = append(notes, fmt.Sprintf("HTTP %d 正常（%dms）", resp.StatusCode, res.LatencyMs))
				}
			}
		}
	}

	if len(notes) == 0 {
		res.Message = "站点状态正常"
	} else {
		res.Message = strings.Join(notes, "；")
	}

	site.AlertLastCheckAt = nowISO
	site.AlertLastStatus = res.Status
	site.AlertLastMessage = res.Message
	_, _ = m.store.UpsertPanelWebsite(site)
	return res, site, nil
}

// WebsiteAnalyticsBucket aggregates requests/errors/bytes within a time bucket.
type WebsiteAnalyticsBucket struct {
	Label    string `json:"label"`
	Requests int    `json:"requests"`
	Errors   int    `json:"errors"`
	Bytes    int64  `json:"bytes"`
}

// WebsiteAnalyticsTopItem represents a ranked URL, IP, or HTTP method entry.
type WebsiteAnalyticsTopItem struct {
	Key    string `json:"key"`
	Hits   int    `json:"hits"`
	Bytes  int64  `json:"bytes"`
	Errors int    `json:"errors"`
}

// WebsiteAccessAnalytics summarizes OpenResty access.log traffic without spawning external shells.
type WebsiteAccessAnalytics struct {
	WebsiteID     string                    `json:"websiteId"`
	PrimaryDomain string                    `json:"primaryDomain"`
	LogPath       string                    `json:"logPath"`
	ParsedLines   int                       `json:"parsedLines"`
	TotalRequests int                       `json:"totalRequests"`
	UniqueIPs     int                       `json:"uniqueIps"`
	TotalBytes    int64                     `json:"totalBytes"`
	AvgBytes      int64                     `json:"avgBytes"`
	ErrorRate     float64                   `json:"errorRate"`
	PeakRPM       int                       `json:"peakRpm"`
	StatusCodes   struct {
		S2xx  int `json:"s2xx"`
		S3xx  int `json:"s3xx"`
		S4xx  int `json:"s4xx"`
		S5xx  int `json:"s5xx"`
		Other int `json:"other"`
	} `json:"statusCodes"`
	Timeline    []WebsiteAnalyticsBucket  `json:"timeline"`
	TopURLs     []WebsiteAnalyticsTopItem `json:"topUrls"`
	TopIPs      []WebsiteAnalyticsTopItem `json:"topIps"`
	TopMethods  []WebsiteAnalyticsTopItem `json:"topMethods"`
	GeneratedAt string                    `json:"generatedAt"`
}

var reNginxAccessLine = regexp.MustCompile(`^(\S+)\s+\S+\s+\S+\s+\[([^\]]+)\]\s+"([A-Z]+)\s+([^\s"]+)[^"]*"\s+(\d{3})\s+(\d+|-)`)

// AnalyzeWebsiteAccessLog parses a website's OpenResty access.log directly in memory.
func (m *Manager) AnalyzeWebsiteAccessLog(ctx context.Context, websiteID string, maxLines int) (WebsiteAccessAnalytics, error) {
	site, ok := m.store.GetPanelWebsite(websiteID)
	if !ok {
		return WebsiteAccessAnalytics{}, errors.New("站点不存在")
	}
	if maxLines < 100 {
		maxLines = 100
	}
	if maxLines > 5000 {
		maxLines = 5000
	}
	logPath := m.GetWebsiteLogPath(site, "access")
	out := WebsiteAccessAnalytics{
		WebsiteID:     site.ID,
		PrimaryDomain: site.PrimaryDomain,
		LogPath:       logPath,
		Timeline:      []WebsiteAnalyticsBucket{},
		TopURLs:       []WebsiteAnalyticsTopItem{},
		TopIPs:        []WebsiteAnalyticsTopItem{},
		TopMethods:    []WebsiteAnalyticsTopItem{},
		GeneratedAt:   time.Now().UTC().Format(time.RFC3339),
	}

	_, content, _, err := m.ReadFile(ctx, site.NodeID, logPath)
	if err != nil || strings.TrimSpace(content) == "" {
		return out, nil
	}
	if len(content) > 512*1024 {
		content = content[len(content)-512*1024:]
		if nl := strings.IndexByte(content, '\n'); nl >= 0 {
			content = content[nl+1:]
		}
	}

	lines := strings.Split(strings.TrimSpace(content), "\n")
	if len(lines) > maxLines {
		lines = lines[len(lines)-maxLines:]
	}

	type agg struct {
		hits   int
		bytes  int64
		errors int
	}
	ipMap := map[string]*agg{}
	urlMap := map[string]*agg{}
	methodMap := map[string]*agg{}
	bucketMap := map[string]*WebsiteAnalyticsBucket{}
	bucketOrder := []string{}
	minuteCounts := map[string]int{}
	errorCount := 0

	for _, raw := range lines {
		line := strings.TrimSpace(raw)
		if line == "" {
			continue
		}
		mRes := reNginxAccessLine.FindStringSubmatch(line)
		if len(mRes) < 7 {
			continue
		}
		ip := mRes[1]
		tsRaw := mRes[2]
		method := mRes[3]
		reqPath := mRes[4]
		if q := strings.IndexByte(reqPath, '?'); q >= 0 {
			reqPath = reqPath[:q]
		}
		if len(reqPath) > 120 {
			reqPath = reqPath[:120]
		}
		status, _ := strconv.Atoi(mRes[5])
		var sent int64
		if mRes[6] != "-" {
			sent, _ = strconv.ParseInt(mRes[6], 10, 64)
		}

		out.ParsedLines++
		out.TotalRequests++
		out.TotalBytes += sent
		isErr := status >= 400
		if isErr {
			errorCount++
		}
		switch {
		case status >= 200 && status < 300:
			out.StatusCodes.S2xx++
		case status >= 300 && status < 400:
			out.StatusCodes.S3xx++
		case status >= 400 && status < 500:
			out.StatusCodes.S4xx++
		case status >= 500 && status < 600:
			out.StatusCodes.S5xx++
		default:
			out.StatusCodes.Other++
		}

		addAgg := func(mp map[string]*agg, k string) {
			cur := mp[k]
			if cur == nil {
				cur = &agg{}
				mp[k] = cur
			}
			cur.hits++
			cur.bytes += sent
			if isErr {
				cur.errors++
			}
		}
		addAgg(ipMap, ip)
		addAgg(urlMap, reqPath)
		addAgg(methodMap, method)

		bucketLabel := "未知"
		minuteKey := ""
		if t, parseErr := time.Parse("02/Jan/2006:15:04:05 -0700", tsRaw); parseErr == nil {
			bucketLabel = t.Format("15:00")
			minuteKey = t.Format("2006-01-02 15:04")
		} else if len(tsRaw) >= 17 {
			bucketLabel = tsRaw[12:17]
			minuteKey = tsRaw[:17]
		}
		if minuteKey != "" {
			minuteCounts[minuteKey]++
			if minuteCounts[minuteKey] > out.PeakRPM {
				out.PeakRPM = minuteCounts[minuteKey]
			}
		}
		b := bucketMap[bucketLabel]
		if b == nil {
			b = &WebsiteAnalyticsBucket{Label: bucketLabel}
			bucketMap[bucketLabel] = b
			bucketOrder = append(bucketOrder, bucketLabel)
		}
		b.Requests++
		b.Bytes += sent
		if isErr {
			b.Errors++
		}
	}

	out.UniqueIPs = len(ipMap)
	if out.TotalRequests > 0 {
		out.AvgBytes = out.TotalBytes / int64(out.TotalRequests)
		out.ErrorRate = float64(int((float64(errorCount)*10000)/float64(out.TotalRequests))) / 100.0
	}
	if len(bucketOrder) > 16 {
		bucketOrder = bucketOrder[len(bucketOrder)-16:]
	}
	for _, lbl := range bucketOrder {
		out.Timeline = append(out.Timeline, *bucketMap[lbl])
	}

	toTop := func(mp map[string]*agg, limit int) []WebsiteAnalyticsTopItem {
		list := make([]WebsiteAnalyticsTopItem, 0, len(mp))
		for k, v := range mp {
			list = append(list, WebsiteAnalyticsTopItem{Key: k, Hits: v.hits, Bytes: v.bytes, Errors: v.errors})
		}
		sort.Slice(list, func(i, j int) bool {
			if list[i].Hits != list[j].Hits {
				return list[i].Hits > list[j].Hits
			}
			return list[i].Bytes > list[j].Bytes
		})
		if len(list) > limit {
			list = list[:limit]
		}
		return list
	}
	out.TopURLs = toTop(urlMap, 10)
	out.TopIPs = toTop(ipMap, 10)
	out.TopMethods = toTop(methodMap, 6)
	return out, nil
}

// SyncWebsiteNodeInput controls cross-node website synchronization or migration.
type SyncWebsiteNodeInput struct {
	TargetNodeID  string `json:"targetNodeId"`
	Mode          string `json:"mode"` // "sync" | "migrate"
	IncludeSsl    bool   `json:"includeSsl"`
	DisableSource bool   `json:"disableSource"`
	TargetGroupID string `json:"targetGroupId"`
}

// SyncWebsiteNodeResult summarizes a cross-node website sync/migration operation.
type SyncWebsiteNodeResult struct {
	OK              bool               `json:"ok"`
	Mode            string             `json:"mode"`
	SourceNodeID    string             `json:"sourceNodeId"`
	TargetNodeID    string             `json:"targetNodeId"`
	SourceWebsiteID string             `json:"sourceWebsiteId"`
	TargetWebsite   store.PanelWebsite `json:"targetWebsite"`
	SslSynced       bool               `json:"sslSynced"`
	SslCertID       string             `json:"sslCertId,omitempty"`
	SourceDisabled  bool               `json:"sourceDisabled,omitempty"`
	Message         string             `json:"message"`
}

// SyncWebsiteToNode clones or migrates a website definition onto another configured NetPulse node.
func (m *Manager) SyncWebsiteToNode(ctx context.Context, websiteID string, input SyncWebsiteNodeInput) (SyncWebsiteNodeResult, error) {
	source, ok := m.store.GetPanelWebsite(websiteID)
	if !ok {
		return SyncWebsiteNodeResult{}, errors.New("源站点不存在")
	}
	targetNodeID := strings.TrimSpace(input.TargetNodeID)
	if targetNodeID == "" {
		return SyncWebsiteNodeResult{}, errors.New("请选择目标节点")
	}
	if targetNodeID == source.NodeID {
		return SyncWebsiteNodeResult{}, errors.New("目标节点不能与源节点相同")
	}
	knownNode := false
	for _, n := range m.ListNodes() {
		if n.ID == targetNodeID {
			knownNode = true
			break
		}
	}
	if !knownNode {
		return SyncWebsiteNodeResult{}, errors.New("目标节点不存在或未配置")
	}
	mode := strings.ToLower(strings.TrimSpace(input.Mode))
	if mode != "migrate" {
		mode = "sync"
	}

	// Check if target node already hosts a site with the same primary domain
	existingTargetID := ""
	for _, w := range m.store.ListPanelWebsites(targetNodeID) {
		if strings.EqualFold(w.PrimaryDomain, source.PrimaryDomain) {
			existingTargetID = w.ID
			break
		}
	}

	groupID := strings.TrimSpace(input.TargetGroupID)
	if groupID == "" {
		groupID = source.GroupID
	}
	httpsEnabled := source.HTTPSEnabled && input.IncludeSsl
	sslCertID := ""
	if input.IncludeSsl {
		sslCertID = source.SslCertID
	}

	saveIn := SaveWebsiteInput{
		ID:                  existingTargetID,
		NodeID:              targetNodeID,
		Name:                source.Name,
		PrimaryDomain:       source.PrimaryDomain,
		Aliases:             append([]string(nil), source.Aliases...),
		DomainEntries:       append([]store.PanelWebsiteDomainEntry(nil), source.DomainEntries...),
		Type:                source.Type,
		ProjectType:         source.ProjectType,
		GroupID:             groupID,
		GroupName:           source.GroupName,
		Alias:               source.Alias,
		RootDir:             source.RootDir,
		IndexFiles:          source.IndexFiles,
		ProxyTarget:         source.ProxyTarget,
		ProxyHost:           source.ProxyHost,
		ProxyWebsocket:      source.ProxyWebsocket,
		RedirectTarget:      source.RedirectTarget,
		RedirectCode:        source.RedirectCode,
		StreamProtocol:      source.StreamProtocol,
		StreamListenPort:    source.StreamListenPort,
		StreamUpstream:      source.StreamUpstream,
		RuntimeID:           source.RuntimeID,
		RuntimeName:         source.RuntimeName,
		RuntimeLanguage:     source.RuntimeLanguage,
		RuntimeMode:         source.RuntimeMode,
		RuntimeUpstream:     source.RuntimeUpstream,
		AppID:               source.AppID,
		AppName:             source.AppName,
		HTTPPort:            source.HTTPPort,
		HTTPSPort:           source.HTTPSPort,
		ListenIPv6:          source.ListenIPv6,
		AllowFirewall:       source.AllowFirewall,
		HTTPSEnabled:        httpsEnabled,
		ForceHTTPS:          httpsEnabled && source.ForceHTTPS,
		HstsEnabled:         httpsEnabled && source.HstsEnabled,
		HTTP2Enabled:        source.HTTP2Enabled,
		HTTP3Enabled:        source.HTTP3Enabled,
		SslCertID:           sslCertID,
		GzipEnabled:         source.GzipEnabled,
		ClientMaxBodyMB:     source.ClientMaxBodyMB,
		AccessLogEnabled:    source.AccessLogEnabled,
		RewritePreset:       source.RewritePreset,
		RewriteRules:        source.RewriteRules,
		BasicAuthEnabled:    source.BasicAuthEnabled,
		BasicAuthUser:       source.BasicAuthUser,
		BasicAuthPass:       source.BasicAuthPass,
		HotlinkEnabled:      source.HotlinkEnabled,
		HotlinkAllowDomains: source.HotlinkAllowDomains,
		RateLimitEnabled:    source.RateLimitEnabled,
		RateLimitRate:       source.RateLimitRate,
		IPAccessMode:        source.IPAccessMode,
		IPAccessList:        source.IPAccessList,
		WafEnabled:          source.WafEnabled,
		WafMode:             source.WafMode,
		WafSqlInjection:     source.WafSqlInjection,
		WafXss:              source.WafXss,
		WafPathTraversal:    source.WafPathTraversal,
		WafScannerBlock:     source.WafScannerBlock,
		WafCcEnabled:        source.WafCcEnabled,
		WafCcRate:           source.WafCcRate,
		WafCcBurst:          source.WafCcBurst,
		WafCcStatus:         source.WafCcStatus,
		WafIpWhitelist:      source.WafIpWhitelist,
		WafCustomRules:      source.WafCustomRules,
		ProxyRules:          append([]store.PanelProxyRule(nil), source.ProxyRules...),
		AlertEnabled:        source.AlertEnabled,
		AlertSslExpireDays:  source.AlertSslExpireDays,
		AlertOnSiteDown:     source.AlertOnSiteDown,
		AlertHealthPath:     source.AlertHealthPath,
		AlertExpectedStatus: source.AlertExpectedStatus,
		AlertChannelIDs:     append([]string(nil), source.AlertChannelIDs...),
		Remark:              source.Remark,
		Enabled:             true,
	}

	targetSite, _, err := m.SaveWebsite(ctx, saveIn)
	if err != nil {
		return SyncWebsiteNodeResult{}, fmt.Errorf("同步到目标节点失败: %w", err)
	}

	sourceDisabled := false
	if mode == "migrate" && input.DisableSource && source.Enabled {
		if _, _, toggleErr := m.ToggleWebsite(ctx, source.ID, false); toggleErr == nil {
			sourceDisabled = true
		}
	}

	actionText := "已同步站点配置至目标节点"
	if mode == "migrate" {
		if sourceDisabled {
			actionText = "已完成站点迁移并停用源节点站点"
		} else {
			actionText = "已完成站点主备迁移（源节点保持运行）"
		}
	}

	return SyncWebsiteNodeResult{
		OK:              true,
		Mode:            mode,
		SourceNodeID:    source.NodeID,
		TargetNodeID:    targetNodeID,
		SourceWebsiteID: source.ID,
		TargetWebsite:   targetSite,
		SslSynced:       httpsEnabled && sslCertID != "",
		SslCertID:       sslCertID,
		SourceDisabled:  sourceDisabled,
		Message:         fmt.Sprintf("%s：%s (%s → %s)", actionText, source.PrimaryDomain, source.NodeID, targetNodeID),
	}, nil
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
