package panel

import (
	"context"
	"errors"
	"fmt"
	"path"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/store"
)

var (
	reRuntimeName = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9._-]{0,62}$`)
	reRuntimeExt  = regexp.MustCompile(`^[a-zA-Z0-9_.-]{1,40}$`)
	reReclaimed   = regexp.MustCompile(`(?i)Total reclaimed space:\s*([^\r\n]+)`)
)

// RuntimeExtensionTemplate describes a preset extension bundle for a runtime language.
type RuntimeExtensionTemplate struct {
	ID          string   `json:"id"`
	Language    string   `json:"language"`
	Name        string   `json:"name"`
	Extensions  []string `json:"extensions"`
	Description string   `json:"description"`
}

// CreateRuntimeInput contains the parameters to provision or update a language runtime container.
type CreateRuntimeInput struct {
	Language        string   `json:"language"`
	Name            string   `json:"name"`
	Source          string   `json:"source"`
	Version         string   `json:"version"`
	Image           string   `json:"image"`
	Directory       string   `json:"directory"`
	Port            string   `json:"port"`
	RuntimeMode     string   `json:"runtimeMode"`
	UpstreamAddress string   `json:"upstreamAddress"`
	RunCommand      string   `json:"runCommand"`
	Extensions      []string `json:"extensions"`
	Remark          string   `json:"remark"`
}

// RuntimeDefaultMeta holds safe defaults for each supported runtime language.
type runtimeDefaultMeta struct {
	version  string
	image    string
	port     string
	keepLive bool
}

var supportedRuntimes = map[string]runtimeDefaultMeta{
	"php":    {version: "8.3", image: "php:8.3-fpm-alpine", port: "9000", keepLive: false},
	"java":   {version: "21", image: "eclipse-temurin:21-jre-alpine", port: "8080", keepLive: true},
	"node":   {version: "22", image: "node:22-alpine", port: "3000", keepLive: true},
	"go":     {version: "1.23", image: "golang:1.23-alpine", port: "8080", keepLive: true},
	"python": {version: "3.12", image: "python:3.12-alpine", port: "8000", keepLive: true},
	"dotnet": {version: "8.0", image: "mcr.microsoft.com/dotnet/aspnet:8.0", port: "5000", keepLive: false},
}

// ListRuntimeExtensionTemplates returns curated extension presets for supported languages.
func ListRuntimeExtensionTemplates() []RuntimeExtensionTemplate {
	return []RuntimeExtensionTemplate{
		{
			ID:          "ext-php-wp",
			Language:    "php",
			Name:        "WordPress 标准扩展",
			Extensions:  []string{"bcmath", "exif", "gd", "imagick", "intl", "mysqli", "opcache", "pdo_mysql", "zip"},
			Description: "覆盖 WordPress 主题、缩略图处理与对象缓存所需全部常用扩展",
		},
		{
			ID:          "ext-php-laravel",
			Language:    "php",
			Name:        "Laravel / ThinkPHP",
			Extensions:  []string{"bcmath", "curl", "gd", "mbstring", "opcache", "pdo_mysql", "pdo_pgsql", "redis", "zip"},
			Description: "现代 PHP 框架标准运行扩展集，含 Redis 队列与多数据库驱动",
		},
		{
			ID:          "ext-php-swoole",
			Language:    "php",
			Name:        "Swoole 高并发",
			Extensions:  []string{"bcmath", "opcache", "pdo_mysql", "redis", "swoole", "pcntl"},
			Description: "适用于 Hyperf / Octane 等常驻内存协程框架",
		},
		{
			ID:          "ext-node-ssr",
			Language:    "node",
			Name:        "Node SSR / PM2",
			Extensions:  []string{"pm2", "pnpm", "yarn"},
			Description: "适用于前端 SSR / API 服务常驻进程与包管理工具链",
		},
		{
			ID:          "ext-python-web",
			Language:    "python",
			Name:        "FastAPI / Gunicorn",
			Extensions:  []string{"uvicorn", "gunicorn", "fastapi", "pydantic", "httpx"},
			Description: "适用于 Python Web / API 服务生产部署常用依赖清单",
		},
	}
}

func runtimeContainerName(lang, name string) string {
	raw := fmt.Sprintf("netpulse-rt-%s-%s", lang, strings.ToLower(name))
	if len(raw) > 63 {
		raw = raw[:63]
	}
	return strings.TrimRight(raw, "-._")
}

func resolveRuntimeDefaults(lang, port, mode, upstream string) (string, string) {
	cleanMode := strings.ToLower(strings.TrimSpace(mode))
	if cleanMode == "" {
		if lang == "php" {
			cleanMode = "traditional"
		} else {
			cleanMode = "async"
		}
	}
	cleanUpstream := strings.TrimSpace(upstream)
	if cleanUpstream == "" {
		p := strings.TrimSpace(port)
		if p == "" {
			if m, ok := supportedRuntimes[lang]; ok {
				p = m.port
			} else {
				p = "8080"
			}
		}
		if lang == "php" && cleanMode == "traditional" {
			cleanUpstream = "127.0.0.1:" + p
		} else {
			cleanUpstream = "http://127.0.0.1:" + p
		}
	}
	return cleanMode, cleanUpstream
}

func buildRuntimeComposeYaml(containerName, image, port, hostMountDir, hostOpenRestySitesDir, lang string, keepLive bool, extensions []string) string {
	var b strings.Builder
	b.WriteString("services:\n")
	b.WriteString("  runtime:\n")
	fmt.Fprintf(&b, "    image: '%s'\n", strings.ReplaceAll(image, "'", "''"))
	fmt.Fprintf(&b, "    container_name: '%s'\n", strings.ReplaceAll(containerName, "'", "''"))
	b.WriteString("    restart: unless-stopped\n")
	b.WriteString("    working_dir: /app\n")
	if port != "" {
		b.WriteString("    ports:\n")
		fmt.Fprintf(&b, "      - '127.0.0.1:%s:%s'\n", port, port)
	}
	if keepLive {
		b.WriteString("    command: [\"sh\", \"-c\", \"exec tail -f /dev/null\"]\n")
	}
	b.WriteString("    environment:\n")
	fmt.Fprintf(&b, "      - 'NETPULSE_RUNTIME_LANG=%s'\n", lang)
	if len(extensions) > 0 {
		fmt.Fprintf(&b, "      - 'NETPULSE_RUNTIME_EXTENSIONS=%s'\n", strings.ReplaceAll(strings.Join(extensions, ","), "'", "''"))
	}
	mountSrc := "."
	if hostMountDir != "" {
		mountSrc = hostMountDir
	}
	b.WriteString("    volumes:\n")
	fmt.Fprintf(&b, "      - '%s:/app'\n", strings.ReplaceAll(mountSrc, "'", "''"))
	// Mount OpenResty sites directory 1:1 into PHP containers so FastCGI SCRIPT_FILENAME matches directly.
	if lang == "php" && strings.TrimSpace(hostOpenRestySitesDir) != "" {
		fmt.Fprintf(&b, "      - '%s:/opt/netpulse/data/openresty/sites'\n", strings.ReplaceAll(hostOpenRestySitesDir, "'", "''"))
	}
	return b.String()
}

func appendRuntimeLog(existing, line string) string {
	ts := time.Now().UTC().Format(time.RFC3339)
	entry := fmt.Sprintf("[%s] %s\n", ts, strings.TrimSpace(line))
	combined := existing + entry
	const maxLogBytes = 32 * 1024
	if len(combined) > maxLogBytes {
		combined = combined[len(combined)-maxLogBytes:]
	}
	return combined
}

func mapDockerStateToRuntime(state string) string {
	switch strings.ToLower(strings.TrimSpace(state)) {
	case "running":
		return "running"
	case "created", "exited", "paused", "stopped":
		return "stopped"
	case "restarting":
		return "building"
	case "dead":
		return "error"
	default:
		return ""
	}
}

// ListRuntimes returns persisted runtimes for a node, refreshing live Docker container state when accessible.
func (m *Manager) ListRuntimes(ctx context.Context, nodeID string) []store.PanelRuntimeEnvironment {
	items := m.store.ListPanelRuntimes(nodeID)
	if len(items) == 0 {
		return items
	}
	res, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"ps", "-a", "--format", "{{.Names}}|{{.State}}"}, "", 8*time.Second)
	if err != nil || res.ExitCode != 0 {
		return items
	}
	states := make(map[string]string)
	for _, line := range strings.Split(res.Stdout, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		parts := strings.SplitN(line, "|", 2)
		if len(parts) == 2 {
			states[strings.TrimPrefix(strings.TrimSpace(parts[0]), "/")] = strings.TrimSpace(parts[1])
		}
	}
	for i := range items {
		cName := items[i].ContainerName
		if cName == "" {
			cName = runtimeContainerName(items[i].Language, items[i].Name)
		}
		if rawState, ok := states[cName]; ok {
			if mapped := mapDockerStateToRuntime(rawState); mapped != "" {
				items[i].Status = mapped
			}
		}
	}
	return items
}

// CreateRuntime validates input, generates a unified single-directory docker-compose.yml, starts the container, and persists state.
func (m *Manager) CreateRuntime(ctx context.Context, nodeID string, input CreateRuntimeInput) (store.PanelRuntimeEnvironment, error) {
	lang := strings.ToLower(strings.TrimSpace(input.Language))
	meta, ok := supportedRuntimes[lang]
	if !ok {
		return store.PanelRuntimeEnvironment{}, errors.New("不支持的运行环境语言，仅支持 php / java / node / go / python / dotnet")
	}

	name := strings.TrimSpace(input.Name)
	if !reRuntimeName.MatchString(name) {
		return store.PanelRuntimeEnvironment{}, errors.New("运行环境名称仅支持字母、数字、点、下划线与连字符（1-63 位）")
	}

	source := strings.ToLower(strings.TrimSpace(input.Source))
	if source != "appstore" && source != "local" && source != "build" {
		source = "appstore"
	}

	version := strings.TrimSpace(input.Version)
	if version == "" {
		version = meta.version
	}

	rawImage := strings.TrimSpace(input.Image)
	if rawImage == "" {
		rawImage = meta.image
	}
	image, err := ValidateImageRef(rawImage)
	if err != nil {
		return store.PanelRuntimeEnvironment{}, errors.New("容器镜像名称格式无效: " + err.Error())
	}

	port := strings.TrimSpace(input.Port)
	if port != "" {
		pNum, pErr := strconv.Atoi(port)
		if pErr != nil || pNum < 1 || pNum > 65535 {
			return store.PanelRuntimeEnvironment{}, errors.New("监听端口必须在 1-65535 之间")
		}
		port = strconv.Itoa(pNum)
	}

	rawDir := strings.TrimSpace(input.Directory)
	if rawDir == "" {
		rawDir = path.Join(configuredDataDir(), "runtimes", lang, name)
	}
	cleanDir, err := SanitizePosixPath(rawDir)
	if err != nil || cleanDir == "/" || isProtectedSystemPath(cleanDir) {
		return store.PanelRuntimeEnvironment{}, errors.New("运行环境目录路径无效或为受保护系统目录")
	}

	cleanExts := make([]string, 0, len(input.Extensions))
	for _, ext := range input.Extensions {
		e := strings.TrimSpace(ext)
		if e == "" {
			continue
		}
		if !reRuntimeExt.MatchString(e) {
			return store.PanelRuntimeEnvironment{}, fmt.Errorf("扩展名格式无效: %s", e)
		}
		cleanExts = append(cleanExts, e)
	}

	dockerCheck := m.checkDockerAccess(ctx, nodeID)
	if !dockerCheck.permissionOk {
		detail := firstNonEmpty(dockerCheck.errMsg, "无法访问 Docker")
		if len(dockerCheck.fixSteps) > 0 {
			detail = detail + "；处理建议：" + strings.Join(dockerCheck.fixSteps, " ")
		}
		return store.PanelRuntimeEnvironment{}, errors.New("宿主机 Docker 权限检测未通过：" + detail)
	}

	hostMountDir := ""
	hostOpenRestySitesDir := ""
	orCfg := m.resolveOpenRestyConfig(nodeID)
	orSitesDir := BuildOpenRestyPaths(orCfg.BaseDir).SitesRootDir
	if IsLocalNode(nodeID) && isRunningInContainer() {
		dataDir := configuredDataDir()
		hostDataDir := m.detectLocalHostDataDir(ctx, dataDir, dockerCheck.permissionOk)
		hostMountDir = resolveOpenRestyHostMountDir(cleanDir, dataDir, hostDataDir)
		hostOpenRestySitesDir = resolveOpenRestyHostMountDir(orSitesDir, dataDir, hostDataDir)
		if hostMountDir == "" && strings.HasPrefix(cleanDir, strings.TrimSuffix(dataDir, "/")+"/") {
			return store.PanelRuntimeEnvironment{}, errors.New("未能自动识别宿主机 ./data 的绝对路径，请设置环境变量 HOST_DATA_DIR")
		}
	} else {
		hostOpenRestySitesDir = orSitesDir
	}

	if port == "" {
		port = meta.port
	}
	runtimeMode, upstreamAddress := resolveRuntimeDefaults(lang, port, input.RuntimeMode, input.UpstreamAddress)

	cName := runtimeContainerName(lang, name)
	if err := m.MakeDirectory(ctx, nodeID, cleanDir); err != nil {
		return store.PanelRuntimeEnvironment{}, err
	}
	composeFile := path.Join(cleanDir, "docker-compose.yml")
	composeYaml := buildRuntimeComposeYaml(cName, image, port, hostMountDir, hostOpenRestySitesDir, lang, meta.keepLive, cleanExts)
	if err := m.WriteFile(ctx, nodeID, composeFile, composeYaml); err != nil {
		return store.PanelRuntimeEnvironment{}, err
	}

	now := time.Now().UTC().Format(time.RFC3339)
	logs := appendRuntimeLog("", fmt.Sprintf("已生成 %s 运行环境配置: %s (%s)", lang, composeFile, image))

	res, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"compose", "-f", composeFile, "up", "-d"}, cleanDir, 3*time.Minute)
	output := strings.TrimSpace(res.Stdout + "\n" + res.Stderr)
	status := "running"
	if err != nil {
		status = "error"
		logs = appendRuntimeLog(logs, "启动失败: "+err.Error())
	} else if res.ExitCode != 0 {
		status = "error"
		if output != "" {
			logs = appendRuntimeLog(logs, output)
		}
	} else if output != "" {
		logs = appendRuntimeLog(logs, output)
	} else {
		logs = appendRuntimeLog(logs, "容器已启动: "+cName)
	}

	rt := store.PanelRuntimeEnvironment{
		NodeID:          nodeID,
		Language:        lang,
		Name:            name,
		Directory:       cleanDir,
		Source:          source,
		Version:         version,
		Image:           image,
		Port:            port,
		RuntimeMode:     runtimeMode,
		UpstreamAddress: upstreamAddress,
		RunCommand:      strings.TrimSpace(input.RunCommand),
		ContainerName:   cName,
		Status:          status,
		Extensions:      cleanExts,
		Logs:            logs,
		Remark:          strings.TrimSpace(input.Remark),
		CreatedAt:       now,
		UpdatedAt:       now,
	}
	saved, saveErr := m.store.UpsertPanelRuntime(rt)
	if saveErr != nil {
		return saved, saveErr
	}
	if status == "error" {
		if err != nil {
			return saved, err
		}
		return saved, errors.New(firstNonEmpty(output, "启动运行环境容器失败"))
	}
	return saved, nil
}

// UpdateRuntime updates a persisted runtime definition (mode, upstream, port, image, extensions, remark) and optionally refreshes compose config.
func (m *Manager) UpdateRuntime(ctx context.Context, nodeID, id string, input CreateRuntimeInput) (store.PanelRuntimeEnvironment, error) {
	rt, ok := m.store.GetPanelRuntime(id)
	if !ok {
		return store.PanelRuntimeEnvironment{}, errors.New("运行环境不存在")
	}
	if strings.TrimSpace(input.Name) != "" {
		name := strings.TrimSpace(input.Name)
		if !reRuntimeName.MatchString(name) {
			return store.PanelRuntimeEnvironment{}, errors.New("运行环境名称仅支持字母、数字、点、下划线与连字符（1-63 位）")
		}
		rt.Name = name
	}
	if strings.TrimSpace(input.Version) != "" {
		rt.Version = strings.TrimSpace(input.Version)
	}
	if strings.TrimSpace(input.Image) != "" {
		image, err := ValidateImageRef(strings.TrimSpace(input.Image))
		if err != nil {
			return store.PanelRuntimeEnvironment{}, errors.New("容器镜像名称格式无效: " + err.Error())
		}
		rt.Image = image
	}
	if strings.TrimSpace(input.Port) != "" {
		pNum, pErr := strconv.Atoi(strings.TrimSpace(input.Port))
		if pErr != nil || pNum < 1 || pNum > 65535 {
			return store.PanelRuntimeEnvironment{}, errors.New("监听端口必须在 1-65535 之间")
		}
		rt.Port = strconv.Itoa(pNum)
	}
	if input.Extensions != nil {
		cleanExts := make([]string, 0, len(input.Extensions))
		for _, ext := range input.Extensions {
			e := strings.TrimSpace(ext)
			if e == "" {
				continue
			}
			if !reRuntimeExt.MatchString(e) {
				return store.PanelRuntimeEnvironment{}, fmt.Errorf("扩展名格式无效: %s", e)
			}
			cleanExts = append(cleanExts, e)
		}
		rt.Extensions = cleanExts
	}
	rt.RuntimeMode, rt.UpstreamAddress = resolveRuntimeDefaults(rt.Language, rt.Port, firstNonEmpty(input.RuntimeMode, rt.RuntimeMode), input.UpstreamAddress)
	rt.RunCommand = strings.TrimSpace(input.RunCommand)
	rt.Remark = strings.TrimSpace(input.Remark)
	rt.Logs = appendRuntimeLog(rt.Logs, fmt.Sprintf("已更新运行环境配置: version=%s mode=%s upstream=%s", rt.Version, rt.RuntimeMode, rt.UpstreamAddress))

	// Refresh docker-compose.yml if directory exists
	targetNode := firstNonEmpty(rt.NodeID, nodeID, "local")
	if rt.Directory != "" {
		meta := supportedRuntimes[rt.Language]
		cName := firstNonEmpty(rt.ContainerName, runtimeContainerName(rt.Language, rt.Name))
		orCfg := m.resolveOpenRestyConfig(targetNode)
		orSitesDir := BuildOpenRestyPaths(orCfg.BaseDir).SitesRootDir
		composeYaml := buildRuntimeComposeYaml(cName, rt.Image, rt.Port, "", orSitesDir, rt.Language, meta.keepLive, rt.Extensions)
		_ = m.WriteFile(ctx, targetNode, path.Join(rt.Directory, "docker-compose.yml"), composeYaml)
	}
	return m.store.UpsertPanelRuntime(rt)
}

// ControlRuntime starts, stops, or restarts a persisted runtime environment container.
func (m *Manager) ControlRuntime(ctx context.Context, nodeID, id, action string) (store.PanelRuntimeEnvironment, error) {
	action = strings.ToLower(strings.TrimSpace(action))
	if action != "start" && action != "stop" && action != "restart" {
		return store.PanelRuntimeEnvironment{}, errors.New("仅支持 start / stop / restart 操作")
	}
	rt, ok := m.store.GetPanelRuntime(id)
	if !ok {
		return store.PanelRuntimeEnvironment{}, errors.New("运行环境不存在")
	}
	targetNode := firstNonEmpty(nodeID, rt.NodeID, "local")
	cName := rt.ContainerName
	if cName == "" {
		cName = runtimeContainerName(rt.Language, rt.Name)
		rt.ContainerName = cName
	}
	if _, err := ValidateContainerID(cName); err != nil {
		return store.PanelRuntimeEnvironment{}, err
	}

	res, err := m.RunNodeBin(ctx, targetNode, "docker", []string{action, cName}, "", 45*time.Second)
	if err != nil {
		return store.PanelRuntimeEnvironment{}, err
	}
	output := strings.TrimSpace(res.Stdout + "\n" + res.Stderr)

	// If starting and the container was removed externally, recreate via compose file.
	if action == "start" && res.ExitCode != 0 && strings.Contains(strings.ToLower(output), "no such container") && rt.Directory != "" {
		composeFile := path.Join(rt.Directory, "docker-compose.yml")
		res, err = m.RunNodeBin(ctx, targetNode, "docker", []string{"compose", "-f", composeFile, "up", "-d"}, rt.Directory, 3*time.Minute)
		if err != nil {
			return store.PanelRuntimeEnvironment{}, err
		}
		output = strings.TrimSpace(res.Stdout + "\n" + res.Stderr)
	}

	if res.ExitCode != 0 {
		rt.Status = "error"
		rt.Logs = appendRuntimeLog(rt.Logs, fmt.Sprintf("执行 %s 失败: %s", action, firstNonEmpty(output, "unknown error")))
		_, _ = m.store.UpsertPanelRuntime(rt)
		return rt, errors.New(firstNonEmpty(output, fmt.Sprintf("执行 %s 失败", action)))
	}

	if action == "stop" {
		rt.Status = "stopped"
	} else {
		rt.Status = "running"
	}
	rt.Logs = appendRuntimeLog(rt.Logs, fmt.Sprintf("已执行 %s -> %s", action, rt.Status))

	if logRes, logErr := m.RunNodeBin(ctx, targetNode, "docker", []string{"logs", "--tail", "40", cName}, "", 10*time.Second); logErr == nil && logRes.ExitCode == 0 {
		tail := strings.TrimSpace(logRes.Stdout + "\n" + logRes.Stderr)
		if tail != "" {
			rt.Logs = appendRuntimeLog(rt.Logs, "--- 容器日志 ---\n"+tail)
		}
	}

	return m.store.UpsertPanelRuntime(rt)
}

// DeleteRuntime removes the runtime container (if present) and deletes the persisted record without removing user files.
func (m *Manager) DeleteRuntime(ctx context.Context, nodeID, id string) error {
	rt, ok := m.store.GetPanelRuntime(id)
	if !ok {
		return errors.New("运行环境不存在")
	}
	targetNode := firstNonEmpty(rt.NodeID, nodeID, "local")
	cName := rt.ContainerName
	if cName == "" {
		cName = runtimeContainerName(rt.Language, rt.Name)
	}
	if _, err := ValidateContainerID(cName); err == nil {
		res, runErr := m.RunNodeBin(ctx, targetNode, "docker", []string{"rm", "-f", cName}, "", 30*time.Second)
		if runErr == nil && res.ExitCode != 0 {
			low := strings.ToLower(res.Stderr + " " + res.Stdout)
			if !strings.Contains(low, "no such container") && !strings.Contains(low, "cannot connect") {
				return errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "移除容器失败")))
			}
		}
	}
	_, err := m.store.DeletePanelRuntime(id)
	return err
}

// CleanRuntimeBuildCache prunes unused Docker build cache layers on the target node.
func (m *Manager) CleanRuntimeBuildCache(ctx context.Context, nodeID string) (string, error) {
	dockerCheck := m.checkDockerAccess(ctx, nodeID)
	if !dockerCheck.permissionOk {
		return "", errors.New("无法访问 Docker：" + firstNonEmpty(dockerCheck.errMsg, "权限不足"))
	}
	res, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"builder", "prune", "-f"}, "", 2*time.Minute)
	if err != nil {
		return "", err
	}
	output := strings.TrimSpace(res.Stdout + "\n" + res.Stderr)
	if res.ExitCode != 0 {
		return "", errors.New(firstNonEmpty(output, "清理 Docker 构建缓存失败"))
	}
	if match := reReclaimed.FindStringSubmatch(output); len(match) == 2 {
		return fmt.Sprintf("已清理运行环境构建缓存，释放 %s 磁盘空间", strings.TrimSpace(match[1])), nil
	}
	return "已执行构建缓存清理", nil
}
