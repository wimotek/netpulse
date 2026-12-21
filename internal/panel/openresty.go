package panel

import (
	"context"
	"errors"
	"fmt"
	"net/url"
	"path"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/store"
)

const (
	defaultOpenRestyBaseDir   = "/opt/netpulse-openresty"
	defaultOpenRestyImage     = "openresty/openresty:alpine"
	defaultOpenRestyContainer = "netpulse-openresty"
)

// BuildOpenRestyPaths computes the unified single-directory layout under baseDir.
func BuildOpenRestyPaths(baseDir string) OpenRestyPaths {
	clean, err := SanitizePosixPath(baseDir)
	if err != nil || clean == "/" {
		clean = defaultOpenRestyBaseDir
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
		BaseDir:       defaultOpenRestyBaseDir,
		HTTPPort:      80,
		HTTPSPort:     443,
		Image:         defaultOpenRestyImage,
		ContainerName: defaultOpenRestyContainer,
		Mode:          "docker",
	}
}

// GetOpenRestyStatus checks unified OpenResty initialization, Docker container or native binary state, and site count.
func (m *Manager) GetOpenRestyStatus(ctx context.Context, nodeID string) (OpenRestyStatus, error) {
	cfg := m.resolveOpenRestyConfig(nodeID)
	paths := BuildOpenRestyPaths(cfg.BaseDir)
	sites := m.store.ListPanelWebsites(nodeID)

	status := OpenRestyStatus{
		Config:        cfg,
		Mode:          "uninitialized",
		NetworkMode:   "host",
		ContainerName: cfg.ContainerName,
		BaseDir:       paths.BaseDir,
		HTTPPort:      cfg.HTTPPort,
		HTTPSPort:     cfg.HTTPSPort,
		Image:         cfg.Image,
		MountSpec:     ".:/data/openresty",
		Paths:         paths,
		SiteCount:     len(sites),
		WebsiteCount:  len(sites),
	}

	// Check if mainConfFile exists
	if _, _, _, err := m.ReadFile(ctx, nodeID, paths.MainConfFile); err == nil {
		status.Initialized = true
		status.Installed = true
	}

	// Check Docker container status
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
		baseDir = defaultOpenRestyBaseDir
	}
	cleanBase, err := SanitizePosixPath(baseDir)
	if err != nil || isProtectedSystemPath(cleanBase) {
		return OpenRestyStatus{}, "", errors.New("无效的 OpenResty 根目录")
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
	composeYaml := buildOpenRestyComposeYaml(containerName, image, httpPort, httpsPort)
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
	startNow := input.StartNow == nil || *input.StartNow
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

// SaveWebsiteInput carries frontend website create/update payload.
type SaveWebsiteInput struct {
	ID            string   `json:"id"`
	NodeID        string   `json:"nodeId"`
	Name          string   `json:"name"`
	PrimaryDomain string   `json:"primaryDomain"`
	Aliases       []string `json:"aliases"`
	Type          string   `json:"type"`
	Enabled       *bool    `json:"enabled"`
	HTTPPort      int      `json:"httpPort"`
	HTTPSEnabled  bool     `json:"httpsEnabled"`
	HTTPSPort     int      `json:"httpsPort"`
	ForceHTTPS    bool     `json:"forceHttps"`
	HTTP2         *bool    `json:"http2"`
	Gzip          *bool    `json:"gzip"`
	WebSocket     *bool    `json:"websocket"`
	SslCertID     string   `json:"sslCertId"`
	ProxyPass     string   `json:"proxyPass"`
	RedirectURL   string   `json:"redirectUrl"`
	RedirectCode  int      `json:"redirectCode"`
	IndexFiles    string   `json:"indexFiles"`
	Remark        string   `json:"remark"`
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
	case "static", "proxy", "redirect":
	default:
		return store.PanelWebsite{}, "", errors.New("站点类型仅支持 static / proxy / redirect")
	}

	if siteType == "proxy" {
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

	site := store.PanelWebsite{
		ID:            input.ID,
		NodeID:        nodeID,
		Name:          name,
		PrimaryDomain: primaryDomain,
		Aliases:       aliases,
		Type:          siteType,
		Enabled:       enabled,
		HTTPPort:      httpPort,
		HTTPSEnabled:  input.HTTPSEnabled,
		HTTPSPort:     httpsPort,
		ForceHTTPS:    input.ForceHTTPS,
		HTTP2:         http2,
		Gzip:          gzip,
		WebSocket:     ws,
		RootDir:       rootDir,
		ConfPath:      confPath,
		CertDir:       certDir,
		SslCertID:     strings.TrimSpace(input.SslCertID),
		ProxyPass:     strings.TrimSpace(input.ProxyPass),
		RedirectURL:   strings.TrimSpace(input.RedirectURL),
		RedirectCode:  redirectCode,
		IndexFiles:    indexFiles,
		Remark:        strings.TrimSpace(input.Remark),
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
error_log  /data/openresty/logs/error.log notice;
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
    access_log  /data/openresty/logs/access.log  main;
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

    include /data/openresty/conf/http.d/*.conf;
    include /data/openresty/conf/conf.d/*.conf;
    include /data/openresty/conf/sites/*.conf;
    include /data/openresty/conf/default/*.conf;
}

stream {
    log_format streamlog '$remote_addr[$time_local] '
                         '$protocol $status $bytes_sent $bytes_received '
                         '$session_time';
    access_log /data/openresty/logs/stream-access.log streamlog;
    access_log /dev/stdout streamlog;

    include /data/openresty/conf/stream.d/*.conf;
}
`
}

func buildOpenRestyComposeYaml(containerName, image string, httpPort, httpsPort int) string {
	// Single-directory OpenResty mount (.:/data/openresty) consolidating conf/, sites/, certs/, logs/, and docker-compose.yml.
	// Host networking preserves real client IPs and enables direct proxying to 127.0.0.1 host services.
	return fmt.Sprintf(`services:
  openresty:
    image: %s
    container_name: %s
    restart: unless-stopped
    network_mode: host
    # Default site listen ports: HTTP %d / HTTPS %d (configured in /data/openresty/conf/sites/*.conf)
    volumes:
      - .:/data/openresty
    command: ["openresty", "-c", "/data/openresty/conf/nginx.conf", "-g", "daemon off;"]
`, image, containerName, httpPort, httpsPort)
}

func renderWebsiteConf(site store.PanelWebsite, paths OpenRestyPaths) string {
	serverNames := append([]string{site.PrimaryDomain}, site.Aliases...)
	safeName := strings.ReplaceAll(site.PrimaryDomain, "*", "_wildcard_")
	containerRoot := "/data/openresty/sites/" + safeName
	containerCertDir := "/data/openresty/certs/" + safeName
	_ = paths

	var b strings.Builder
	b.WriteString(fmt.Sprintf("# Managed by NetPulse OpenResty — %s\n", site.PrimaryDomain))
	b.WriteString("server {\n")
	b.WriteString(fmt.Sprintf("    listen %d;\n", site.HTTPPort))
	b.WriteString(fmt.Sprintf("    listen [::]:%d;\n", site.HTTPPort))
	b.WriteString(fmt.Sprintf("    server_name %s;\n", strings.Join(serverNames, " ")))
	b.WriteString("    location /.well-known/acme-challenge/ {\n")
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
		b.WriteString(fmt.Sprintf("    listen [::]:%d ssl%s;\n", site.HTTPSPort, http2Token))
		b.WriteString(fmt.Sprintf("    server_name %s;\n", strings.Join(serverNames, " ")))
		b.WriteString(fmt.Sprintf("    ssl_certificate %s/fullchain.pem;\n", containerCertDir))
		b.WriteString(fmt.Sprintf("    ssl_certificate_key %s/privkey.pem;\n", containerCertDir))
		b.WriteString("    ssl_protocols TLSv1.2 TLSv1.3;\n")
		b.WriteString("    ssl_ciphers HIGH:!aNULL:!MD5;\n")
		b.WriteString("    ssl_prefer_server_ciphers on;\n")
		writeWebsiteBody(&b, site, containerRoot)
		b.WriteString("}\n")
	}
	return b.String()
}

func writeWebsiteBody(b *strings.Builder, site store.PanelWebsite, containerRoot string) {
	if site.Gzip {
		b.WriteString("    gzip on;\n")
	} else {
		b.WriteString("    gzip off;\n")
	}
	switch site.Type {
	case "static":
		b.WriteString(fmt.Sprintf("    root %s;\n", containerRoot))
		b.WriteString(fmt.Sprintf("    index %s;\n", site.IndexFiles))
		b.WriteString("    location / {\n")
		b.WriteString("        try_files $uri $uri/ /index.html;\n")
		b.WriteString("    }\n")
	case "redirect":
		code := site.RedirectCode
		if code != 301 && code != 302 {
			code = 301
		}
		b.WriteString("    location / {\n")
		b.WriteString(fmt.Sprintf("        return %d %s;\n", code, site.RedirectURL))
		b.WriteString("    }\n")
	default: // proxy
		b.WriteString("    location / {\n")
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
	}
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
			Description:        "高性能 Web 服务器与反向代理（Host 网络模式 + 单目录挂载 .:/data/openresty）",
			Image:              "openresty/openresty:alpine",
			DefaultPort:        "80 / 443 (Host)",
			SingleMountSummary: ".:/data/openresty",
			DefaultName:        "openresty",
			ComposeTemplate: `services:
  openresty:
    image: openresty/openresty:alpine
    restart: unless-stopped
    network_mode: host
    volumes:
      - .:/data/openresty
    command: ["openresty", "-c", "/data/openresty/conf/nginx.conf", "-g", "daemon off;"]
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
