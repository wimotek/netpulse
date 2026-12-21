package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"strings"
	"time"
)

// StreamSniRule maps an SNI hostname to a TCP backend address inside 443-sni.conf.
type StreamSniRule struct {
	ID      string `json:"id"`
	Domain  string `json:"domain"`
	Target  string `json:"target"`
	Remark  string `json:"remark,omitempty"`
	Enabled bool   `json:"enabled"`
}

// StreamSniConflictSite reports a managed HTTPS website colliding with the Stream listen port.
type StreamSniConflictSite struct {
	ID            string `json:"id"`
	PrimaryDomain string `json:"primaryDomain"`
	HTTPSPort     int    `json:"httpsPort"`
	HTTPPort      int    `json:"httpPort"`
	HTTPSEnabled  bool   `json:"httpsEnabled"`
}

// StreamSniConfig represents the visual configuration for stream.d/443-sni.conf.
type StreamSniConfig struct {
	NodeID               string                  `json:"nodeId"`
	Enabled              bool                    `json:"enabled"`
	ListenPort           int                     `json:"listenPort"`
	IPv6                 bool                    `json:"ipv6"`
	ReusePort            bool                    `json:"reuseport"`
	RejectEmptySni       bool                    `json:"rejectEmptySni"`
	EmptyTarget          string                  `json:"emptyTarget"`
	DefaultPort          int                     `json:"defaultPort"`
	DefaultTarget        string                  `json:"defaultTarget"`
	ProxyTimeout         string                  `json:"proxyTimeout"`
	ProxyConnectTimeout  string                  `json:"proxyConnectTimeout"`
	Rules                []StreamSniRule         `json:"rules"`
	ConfPath             string                  `json:"confPath"`
	MainConfPath         string                  `json:"mainConfPath"`
	NginxStreamIncludeOK bool                    `json:"nginxStreamIncludeOk"`
	OpenRestyHTTPSPort   int                     `json:"openrestyHttpsPort"`
	ConflictingWebsites  []StreamSniConflictSite `json:"conflictingWebsites"`
	RenderedConf         string                  `json:"renderedConf"`
	UpdatedAt            string                  `json:"updatedAt,omitempty"`
}

// SaveStreamSniInput configures stream.d/443-sni.conf and optional automatic port migration.
type SaveStreamSniInput struct {
	NodeID              string          `json:"nodeId"`
	Enabled             bool            `json:"enabled"`
	ListenPort          int             `json:"listenPort"`
	IPv6                bool            `json:"ipv6"`
	ReusePort           bool            `json:"reuseport"`
	RejectEmptySni      bool            `json:"rejectEmptySni"`
	EmptyTarget         string          `json:"emptyTarget"`
	DefaultPort         int             `json:"defaultPort"`
	DefaultTarget       string          `json:"defaultTarget"`
	ProxyTimeout        string          `json:"proxyTimeout"`
	ProxyConnectTimeout string          `json:"proxyConnectTimeout"`
	Rules               []StreamSniRule `json:"rules"`
	AutoMigrate443      bool            `json:"autoMigrate443"`
	EnsureStreamInclude bool            `json:"ensureStreamInclude"`
}

// RenderStreamSniConf generates a clean nginx stream SNI routing file (443-sni.conf).
func RenderStreamSniConf(cfg StreamSniConfig) string {
	var b strings.Builder
	b.WriteString("# Managed by NetPulse Stream 443 SNI Router (stream.d/443-sni.conf)\n")
	b.WriteString("map $ssl_preread_server_name $backend {\n")
	if cfg.RejectEmptySni {
		target := strings.TrimSpace(cfg.EmptyTarget)
		if target == "" {
			target = "127.0.0.1:1"
		}
		b.WriteString(fmt.Sprintf("    %-22s %s;       # 无SNI  直接拒绝\n", `""`, target))
	}
	for _, r := range cfg.Rules {
		dom := strings.TrimSpace(r.Domain)
		tgt := strings.TrimSpace(r.Target)
		if !r.Enabled || dom == "" || tgt == "" {
			continue
		}
		comment := ""
		if strings.TrimSpace(r.Remark) != "" {
			comment = "   # " + strings.TrimSpace(r.Remark)
		}
		b.WriteString(fmt.Sprintf("    %-22s %s;%s\n", dom, tgt, comment))
	}
	defTarget := strings.TrimSpace(cfg.DefaultTarget)
	if defTarget == "" {
		defPort := cfg.DefaultPort
		if defPort <= 0 || defPort > 65535 {
			defPort = 9443
		}
		defTarget = fmt.Sprintf("127.0.0.1:%d", defPort)
	}
	b.WriteString(fmt.Sprintf("    %-22s %s;   # 兜底（如交给HTTP模块）\n", "default", defTarget))
	b.WriteString("}\n\n")
	b.WriteString("server {\n")
	rp := ""
	if cfg.ReusePort {
		rp = " reuseport"
	}
	lp := cfg.ListenPort
	if lp <= 0 || lp > 65535 {
		lp = 443
	}
	b.WriteString(fmt.Sprintf("    listen %d%s;\n", lp, rp))
	if cfg.IPv6 {
		b.WriteString(fmt.Sprintf("    listen [::]:%d%s;\n", lp, rp))
	}
	b.WriteString("    ssl_preread on;                    # 关键：只读SNI，不解密TLS\n")
	b.WriteString("    proxy_pass $backend;\n")
	b.WriteString(fmt.Sprintf("    proxy_timeout %s;\n", firstNonEmpty(strings.TrimSpace(cfg.ProxyTimeout), "30s")))
	b.WriteString(fmt.Sprintf("    proxy_connect_timeout %s;\n", firstNonEmpty(strings.TrimSpace(cfg.ProxyConnectTimeout), "10s")))
	b.WriteString("}\n")
	return b.String()
}

// GetStreamSniConfig loads the stream SNI state and checks nginx.conf include and 443 port conflicts.
func (m *Manager) GetStreamSniConfig(ctx context.Context, nodeID string) StreamSniConfig {
	orCfg := m.resolveOpenRestyConfig(nodeID)
	paths := BuildOpenRestyPaths(orCfg.BaseDir)
	statePath := path.Join(paths.StreamConfDir, "443-sni.meta.json")

	cfg := StreamSniConfig{
		NodeID:              nodeID,
		Enabled:             false,
		ListenPort:          443,
		IPv6:                true,
		ReusePort:           true,
		RejectEmptySni:      true,
		EmptyTarget:         "127.0.0.1:1",
		DefaultPort:         9443,
		DefaultTarget:       "127.0.0.1:9443",
		ProxyTimeout:        "30s",
		ProxyConnectTimeout: "10s",
		Rules: []StreamSniRule{
			{ID: "sni-example-1", Domain: "us2.wimotek.com", Target: "127.0.0.1:8443", Remark: "服务A", Enabled: true},
			{ID: "sni-example-2", Domain: "ntfy.wimotek.com", Target: "127.0.0.1:8443", Remark: "notify", Enabled: true},
		},
		ConfPath:           paths.StreamSniFile,
		MainConfPath:       paths.MainConfFile,
		OpenRestyHTTPSPort: orCfg.HTTPSPort,
	}

	if raw, _, _, err := m.ReadFile(ctx, nodeID, statePath); err == nil && strings.TrimSpace(raw) != "" {
		_ = json.Unmarshal([]byte(raw), &cfg)
		cfg.NodeID = nodeID
		cfg.ConfPath = paths.StreamSniFile
		cfg.MainConfPath = paths.MainConfFile
		cfg.OpenRestyHTTPSPort = orCfg.HTTPSPort
	}

	if mainRaw, _, _, err := m.ReadFile(ctx, nodeID, paths.MainConfFile); err == nil {
		cfg.NginxStreamIncludeOK = strings.Contains(mainRaw, "stream.d/*.conf")
	}

	conflicts := make([]StreamSniConflictSite, 0)
	for _, s := range m.store.ListPanelWebsites(nodeID) {
		hp := s.HTTPSPort
		if hp <= 0 {
			hp = 443
		}
		if s.Enabled && s.HTTPSEnabled && hp == cfg.ListenPort {
			conflicts = append(conflicts, StreamSniConflictSite{
				ID:            s.ID,
				PrimaryDomain: s.PrimaryDomain,
				HTTPSPort:     hp,
				HTTPPort:      s.HTTPPort,
				HTTPSEnabled:  s.HTTPSEnabled,
			})
		}
	}
	cfg.ConflictingWebsites = conflicts
	cfg.RenderedConf = RenderStreamSniConf(cfg)
	return cfg
}

// SaveStreamSniConfig validates rules, optionally migrates 443 HTTP sites to defaultPort, writes 443-sni.conf, and reloads OpenResty.
func (m *Manager) SaveStreamSniConfig(ctx context.Context, input SaveStreamSniInput) (StreamSniConfig, int, string, error) {
	nodeID := strings.TrimSpace(input.NodeID)
	if nodeID == "" {
		nodeID = "local"
	}
	if input.ListenPort <= 0 || input.ListenPort > 65535 {
		input.ListenPort = 443
	}
	if input.DefaultPort <= 0 || input.DefaultPort > 65535 {
		input.DefaultPort = 9443
	}
	if input.DefaultPort == input.ListenPort {
		return StreamSniConfig{}, 0, "", errors.New("兜底 default 端口不能与入口共享端口相同")
	}

	for _, r := range input.Rules {
		if strings.ContainsAny(r.Domain+r.Target+r.Remark, ";{}\r\n") {
			return StreamSniConfig{}, 0, "", errors.New("SNI 规则包含非法 Nginx 配置字符")
		}
	}

	orCfg := m.resolveOpenRestyConfig(nodeID)
	paths := BuildOpenRestyPaths(orCfg.BaseDir)
	_ = m.MakeDirectory(ctx, nodeID, paths.StreamConfDir)

	migrated := 0
	if input.AutoMigrate443 {
		if orCfg.HTTPSPort == input.ListenPort {
			orCfg.HTTPSPort = input.DefaultPort
			_, _ = m.store.SavePanelOpenRestyConfig(orCfg)
		}
		for _, site := range m.store.ListPanelWebsites(nodeID) {
			hp := site.HTTPSPort
			if hp <= 0 {
				hp = 443
			}
			if site.HTTPSEnabled && hp == input.ListenPort {
				site.HTTPSPort = input.DefaultPort
				if _, err := m.store.UpsertPanelWebsite(site); err == nil {
					if site.Enabled && site.ConfPath != "" {
						_ = m.WriteFile(ctx, nodeID, site.ConfPath, renderWebsiteConf(site, paths))
					}
					migrated++
				}
			}
		}
	}

	if input.EnsureStreamInclude {
		if mainRaw, _, _, err := m.ReadFile(ctx, nodeID, paths.MainConfFile); err != nil || !strings.Contains(mainRaw, "stream.d/*.conf") {
			_ = m.WriteFile(ctx, nodeID, paths.MainConfFile, buildMainNginxConf())
		}
	}

	cfg := StreamSniConfig{
		NodeID:               nodeID,
		Enabled:              input.Enabled,
		ListenPort:           input.ListenPort,
		IPv6:                 input.IPv6,
		ReusePort:            input.ReusePort,
		RejectEmptySni:       input.RejectEmptySni,
		EmptyTarget:          firstNonEmpty(strings.TrimSpace(input.EmptyTarget), "127.0.0.1:1"),
		DefaultPort:          input.DefaultPort,
		DefaultTarget:        fmt.Sprintf("127.0.0.1:%d", input.DefaultPort),
		ProxyTimeout:         firstNonEmpty(strings.TrimSpace(input.ProxyTimeout), "30s"),
		ProxyConnectTimeout:  firstNonEmpty(strings.TrimSpace(input.ProxyConnectTimeout), "10s"),
		Rules:                input.Rules,
		ConfPath:             paths.StreamSniFile,
		MainConfPath:         paths.MainConfFile,
		NginxStreamIncludeOK: true,
		OpenRestyHTTPSPort:   orCfg.HTTPSPort,
		UpdatedAt:            time.Now().UTC().Format(time.RFC3339),
	}
	cfg.RenderedConf = RenderStreamSniConf(cfg)

	disabledPath := paths.StreamSniFile + ".disabled"
	if cfg.Enabled {
		if err := m.WriteFile(ctx, nodeID, paths.StreamSniFile, cfg.RenderedConf); err != nil {
			return cfg, migrated, "", err
		}
		_ = m.DeleteFile(ctx, nodeID, disabledPath)
	} else {
		_ = m.WriteFile(ctx, nodeID, disabledPath, cfg.RenderedConf)
		_ = m.DeleteFile(ctx, nodeID, paths.StreamSniFile)
	}

	if metaBytes, err := json.MarshalIndent(cfg, "", "  "); err == nil {
		_ = m.WriteFile(ctx, nodeID, path.Join(paths.StreamConfDir, "443-sni.meta.json"), string(metaBytes))
	}

	reloadMsg, relErr := m.ReloadOpenResty(ctx, nodeID)
	if relErr != nil {
		reloadMsg = "配置已写入，重载提示: " + relErr.Error()
	}
	return m.GetStreamSniConfig(ctx, nodeID), migrated, reloadMsg, nil
}
