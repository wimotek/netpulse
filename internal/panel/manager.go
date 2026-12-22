package panel

import (
	"bytes"
	"context"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"os/exec"
	"path"
	"path/filepath"
	"regexp"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/pkg/sftp"
	"github.com/wimotek/netpulse/internal/store"
	"golang.org/x/crypto/ssh"
)

const (
	sshPoolIdleTTL      = 10 * time.Minute
	maxFileEditBytes    = 2 * 1024 * 1024
	maxFileUploadBytes  = 10 * 1024 * 1024
	maxFileDownloadSize = 20 * 1024 * 1024
)

var (
	reContainerID   = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_.:-]{0,127}$`)
	reImageRef      = regexp.MustCompile(`^[a-zA-Z0-9._/:@-]{1,256}$`)
	reStackName     = regexp.MustCompile(`^[a-zA-Z0-9][a-zA-Z0-9_-]{0,63}$`)
	reServiceName   = regexp.MustCompile(`^[a-zA-Z0-9@._-]{1,128}$`)
	reDomainPattern = regexp.MustCompile(`^(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)
	rePortMapping   = regexp.MustCompile(`^([0-9a-fA-F.:]+:)?[0-9]{1,5}:[0-9]{1,5}(/(tcp|udp))?$`)
	reEnvKey        = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_]*$`)
)

// NodeSummary describes a manageable local or SSH remote host node.
type NodeSummary struct {
	ID        string `json:"id"`
	Name      string `json:"name"`
	Kind      string `json:"kind"` // "local" | "ssh"
	Host      string `json:"host,omitempty"`
	Port      int    `json:"port,omitempty"`
	Username  string `json:"username,omitempty"`
	GroupName string `json:"groupName,omitempty"`
	AuthType  string `json:"authType,omitempty"`
}

// DiskEntry describes one mounted filesystem entry.
type DiskEntry struct {
	Filesystem string `json:"filesystem"`
	Size       string `json:"size"`
	Used       string `json:"used"`
	Avail      string `json:"avail"`
	UsePercent string `json:"usePercent"`
	Mount      string `json:"mount"`
}

// NetInterface describes one host network interface.
type NetInterface struct {
	Name string `json:"name"`
	IPv4 string `json:"ipv4,omitempty"`
	IPv6 string `json:"ipv6,omitempty"`
	MAC  string `json:"mac,omitempty"`
}

// ProcessEntry describes one top CPU process entry.
type ProcessEntry struct {
	PID     string `json:"pid"`
	User    string `json:"user"`
	CPU     string `json:"cpu"`
	Mem     string `json:"mem"`
	Command string `json:"command"`
}

// SystemMetrics matches frontend PanelSystemMetrics.
type SystemMetrics struct {
	NodeID            string         `json:"nodeId"`
	Hostname          string         `json:"hostname"`
	Platform          string         `json:"platform"`
	Distro            string         `json:"distro"`
	Kernel            string         `json:"kernel"`
	Arch              string         `json:"arch"`
	UptimeSeconds     int64          `json:"uptimeSeconds"`
	LoadAvg           [3]float64     `json:"loadAvg"`
	CPUModel          string         `json:"cpuModel"`
	CPUCores          int            `json:"cpuCores"`
	CPUUsagePercent   float64        `json:"cpuUsagePercent"`
	MemTotalBytes     int64          `json:"memTotalBytes"`
	MemUsedBytes      int64          `json:"memUsedBytes"`
	MemFreeBytes      int64          `json:"memFreeBytes"`
	SwapTotalBytes    int64          `json:"swapTotalBytes"`
	SwapUsedBytes     int64          `json:"swapUsedBytes"`
	Disks             []DiskEntry    `json:"disks"`
	NetworkInterfaces []NetInterface `json:"networkInterfaces"`
	TopProcesses      []ProcessEntry `json:"topProcesses"`
	DockerAvailable   bool           `json:"dockerAvailable"`
	DockerVersion     string         `json:"dockerVersion,omitempty"`
	DockerHint        string         `json:"dockerHint,omitempty"`
	CollectedAt       string         `json:"collectedAt"`
}

// DockerContainer matches frontend PanelDockerContainer.
type DockerContainer struct {
	ID        string   `json:"id"`
	ShortID   string   `json:"shortId"`
	Name      string   `json:"name"`
	Image     string   `json:"image"`
	Status    string   `json:"status"`
	State     string   `json:"state"`
	Ports     string   `json:"ports"`
	CreatedAt string   `json:"createdAt"`
	Networks  []string `json:"networks"`
}

// DockerImage matches frontend PanelDockerImage.
type DockerImage struct {
	ID         string `json:"id"`
	Repository string `json:"repository"`
	Tag        string `json:"tag"`
	Size       string `json:"size"`
	Created    string `json:"created"`
}

// DockerVolume matches frontend PanelDockerVolume.
type DockerVolume struct {
	Name       string `json:"name"`
	Driver     string `json:"driver"`
	Mountpoint string `json:"mountpoint"`
}

// DockerNetwork matches frontend PanelDockerNetwork.
type DockerNetwork struct {
	ID     string `json:"id"`
	Name   string `json:"name"`
	Driver string `json:"driver"`
	Scope  string `json:"scope"`
}

// FileEntry matches frontend PanelFileEntry.
type FileEntry struct {
	Name        string `json:"name"`
	Path        string `json:"path"`
	IsDir       bool   `json:"isDir"`
	IsSymlink   bool   `json:"isSymlink"`
	Size        int64  `json:"size"`
	Permissions string `json:"permissions"`
	Owner       string `json:"owner,omitempty"`
	Group       string `json:"group,omitempty"`
	ModifiedAt  string `json:"modifiedAt"`
}

// ServiceEntry matches frontend PanelServiceEntry.
type ServiceEntry struct {
	Name        string `json:"name"`
	Load        string `json:"load"`
	Active      string `json:"active"`
	Sub         string `json:"sub"`
	Description string `json:"description"`
}

// PortEntry matches frontend PanelPortEntry.
type PortEntry struct {
	Protocol     string `json:"protocol"`
	LocalAddress string `json:"localAddress"`
	Port         string `json:"port"`
	State        string `json:"state"`
	Process      string `json:"process"`
}

// FirewallRuleItem represents a single parsed firewall rule entry.
type FirewallRuleItem struct {
	ID        string `json:"id"`
	Number    int    `json:"number,omitempty"`
	Port      string `json:"port"`
	Protocol  string `json:"protocol"`
	Action    string `json:"action"`    // "allow" | "deny" | "reject" | "limit"
	Source    string `json:"source"`    // "Anywhere" | IP | CIDR
	Direction string `json:"direction"` // "IN" | "OUT"
	Comment   string `json:"comment,omitempty"`
	Raw       string `json:"raw,omitempty"`
}

// FirewallRuleInput is the validated payload for adding a firewall rule.
type FirewallRuleInput struct {
	Port     string `json:"port"`
	Protocol string `json:"protocol"`
	Action   string `json:"action"`
	Source   string `json:"source"`
	Comment  string `json:"comment"`
}

// FirewallDeleteInput identifies a firewall rule to delete.
type FirewallDeleteInput struct {
	ID       string `json:"id"`
	Number   int    `json:"number"`
	Port     string `json:"port"`
	Protocol string `json:"protocol"`
	Action   string `json:"action"`
	Source   string `json:"source"`
}

// FirewallStatus matches frontend PanelFirewallStatus.
type FirewallStatus struct {
	Backend         string             `json:"backend"` // "ufw" | "firewalld" | "iptables" | "none"
	Active          bool               `json:"active"`
	DefaultIncoming string             `json:"defaultIncoming,omitempty"`
	DefaultOutgoing string             `json:"defaultOutgoing,omitempty"`
	Rules           []string           `json:"rules,omitempty"`
	RawRules        string             `json:"rawRules"`
	ParsedRules     []FirewallRuleItem `json:"parsedRules"`
}

// OpenRestyPaths matches frontend PanelOpenRestyPaths.
type OpenRestyPaths struct {
	BaseDir        string `json:"baseDir"`
	ConfDir        string `json:"confDir"`
	HttpConfDir    string `json:"httpConfDir,omitempty"`
	ConfDDir       string `json:"confDDir,omitempty"`
	DefaultConfDir string `json:"defaultConfDir,omitempty"`
	SitesConfDir   string `json:"sitesConfDir"`
	SitesRootDir   string `json:"sitesRootDir"`
	StreamConfDir  string `json:"streamConfDir,omitempty"`
	StreamSniFile  string `json:"streamSniFile,omitempty"`
	CertsDir       string `json:"certsDir"`
	LogsDir        string `json:"logsDir"`
	ComposeFile    string `json:"composeFile"`
	MainConfFile   string `json:"mainConfFile"`
}

// OpenRestyStatus matches frontend OpenRestyStatus (both flat and nested config/paths fields).
type OpenRestyStatus struct {
	Config             store.PanelOpenRestyConfig `json:"config"`
	Initialized        bool                       `json:"initialized"`
	Installed          bool                       `json:"installed"`
	Running            bool                       `json:"running"`
	Mode               string                     `json:"mode"` // "docker" | "native" | "uninitialized"
	NetworkMode        string                     `json:"networkMode,omitempty"`
	Version            string                     `json:"version,omitempty"`
	ContainerStatus    string                     `json:"containerStatus,omitempty"`
	ContainerName      string                     `json:"containerName"`
	BaseDir            string                     `json:"baseDir"`
	DataDir            string                     `json:"dataDir,omitempty"`
	HostDataDir        string                     `json:"hostDataDir,omitempty"`
	HostMountDir       string                     `json:"hostMountDir,omitempty"`
	SuggestedBaseDir   string                     `json:"suggestedBaseDir,omitempty"`
	IsLocalContainer   bool                       `json:"isLocalContainer,omitempty"`
	DockerAvailable    bool                       `json:"dockerAvailable"`
	DockerPermissionOk bool                       `json:"dockerPermissionOk"`
	DockerVersion      string                     `json:"dockerVersion,omitempty"`
	DockerError        string                     `json:"dockerError,omitempty"`
	DockerFixSteps     []string                   `json:"dockerFixSteps,omitempty"`
	HTTPPort           int                        `json:"httpPort"`
	HTTPSPort          int                        `json:"httpsPort"`
	Image              string                     `json:"image"`
	MountSpec          string                     `json:"mountSpec"`
	Paths              OpenRestyPaths             `json:"paths"`
	SiteCount          int                        `json:"siteCount"`
	WebsiteCount       int                        `json:"websiteCount"`
}

// AppTemplate matches frontend PanelAppTemplate.
type AppTemplate struct {
	ID                 string `json:"id"`
	Name               string `json:"name"`
	Category           string `json:"category"`
	Description        string `json:"description"`
	Image              string `json:"image"`
	DefaultPort        string `json:"defaultPort"`
	SingleMountSummary string `json:"singleMountSummary"`
	DefaultName        string `json:"defaultName"`
	ComposeTemplate    string `json:"composeTemplate"`
}

// CmdResult encapsulates stdout/stderr/exitCode from a local or remote command.
type CmdResult struct {
	Stdout   string
	Stderr   string
	ExitCode int
}

type pooledSSH struct {
	client   *ssh.Client
	lastUsed time.Time
}

// Manager provides local and remote SSH host operations, Docker, Files, OpenResty, Services & Firewall.
type Manager struct {
	store     *store.Store
	mu        sync.Mutex
	sshPool   map[string]*pooledSSH
	stopCh    chan struct{}
	closeOnce sync.Once
}

// NewManager creates a host operations panel manager with automatic idle SSH connection eviction.
func NewManager(st *store.Store) *Manager {
	m := &Manager{
		store:   st,
		sshPool: make(map[string]*pooledSSH),
		stopCh:  make(chan struct{}),
	}
	go m.reapIdleLoop()
	return m
}

func (m *Manager) reapIdleLoop() {
	ticker := time.NewTicker(1 * time.Minute)
	defer ticker.Stop()
	for {
		select {
		case <-m.stopCh:
			return
		case <-ticker.C:
			m.mu.Lock()
			now := time.Now()
			for id, entry := range m.sshPool {
				if now.Sub(entry.lastUsed) > sshPoolIdleTTL {
					_ = entry.client.Close()
					delete(m.sshPool, id)
				}
			}
			m.mu.Unlock()
		}
	}
}

// InvalidateSshProfile evicts any cached SSH client for a modified/deleted SSH profile.
func (m *Manager) InvalidateSshProfile(profileID string) {
	m.mu.Lock()
	defer m.mu.Unlock()
	if entry, ok := m.sshPool[profileID]; ok {
		_ = entry.client.Close()
		delete(m.sshPool, profileID)
	}
}

// CloseAll closes all pooled SSH connections cleanly during graceful shutdown.
func (m *Manager) CloseAll() {
	m.closeOnce.Do(func() {
		close(m.stopCh)
		m.mu.Lock()
		defer m.mu.Unlock()
		for id, entry := range m.sshPool {
			_ = entry.client.Close()
			delete(m.sshPool, id)
		}
	})
}

// ListNodes returns the local node followed by all saved SSH profiles.
func (m *Manager) ListNodes() []NodeSummary {
	host, _ := os.Hostname()
	if host == "" {
		host = "localhost"
	}
	nodes := []NodeSummary{
		{
			ID:        "local",
			Name:      fmt.Sprintf("本机节点 (%s)", host),
			Kind:      "local",
			Host:      "127.0.0.1",
			GroupName: "Local",
		},
	}
	for _, p := range m.store.ListSshProfiles() {
		nodes = append(nodes, NodeSummary{
			ID:        p.ID,
			Name:      p.Name,
			Kind:      "ssh",
			Host:      p.Host,
			Port:      p.Port,
			Username:  p.Username,
			GroupName: p.GroupName,
			AuthType:  p.AuthType,
		})
	}
	return nodes
}

// IsLocalNode checks whether a nodeId refers to the local host.
func IsLocalNode(nodeID string) bool {
	t := strings.TrimSpace(nodeID)
	return t == "" || t == "local"
}

// ShellQuote safely wraps a string in POSIX single quotes for remote SSH execution.
func ShellQuote(s string) string {
	return "'" + strings.ReplaceAll(s, "'", "'\\''") + "'"
}

func joinShellArgs(bin string, args []string) string {
	parts := make([]string, 0, len(args)+1)
	parts = append(parts, ShellQuote(bin))
	for _, a := range args {
		parts = append(parts, ShellQuote(a))
	}
	return strings.Join(parts, " ")
}

func (m *Manager) getSSHClient(nodeID string) (*ssh.Client, error) {
	m.mu.Lock()
	if entry, ok := m.sshPool[nodeID]; ok {
		entry.lastUsed = time.Now()
		client := entry.client
		m.mu.Unlock()
		// Fast liveness probe via keepalive request
		if _, _, err := client.SendRequest("keepalive@openssh.com", true, nil); err == nil {
			return client, nil
		}
		m.InvalidateSshProfile(nodeID)
	} else {
		m.mu.Unlock()
	}

	profile, ok := m.store.GetSshProfile(nodeID)
	if !ok {
		return nil, fmt.Errorf("SSH 节点不存在: %s", nodeID)
	}
	sec := m.store.GetSshProfileSecrets(nodeID)

	var authMethods []ssh.AuthMethod
	if profile.AuthType == "privateKey" && strings.TrimSpace(sec.PrivateKey) != "" {
		var signer ssh.Signer
		var err error
		if sec.Passphrase != "" {
			signer, err = ssh.ParsePrivateKeyWithPassphrase([]byte(sec.PrivateKey), []byte(sec.Passphrase))
		} else {
			signer, err = ssh.ParsePrivateKey([]byte(sec.PrivateKey))
		}
		if err != nil {
			return nil, fmt.Errorf("解析 SSH 私钥失败: %w", err)
		}
		authMethods = append(authMethods, ssh.PublicKeys(signer))
	}
	if sec.Password != "" {
		authMethods = append(authMethods, ssh.Password(sec.Password))
		authMethods = append(authMethods, ssh.KeyboardInteractive(func(_, _ string, questions []string, _ []bool) ([]string, error) {
			ans := make([]string, len(questions))
			for i := range questions {
				ans[i] = sec.Password
			}
			return ans, nil
		}))
	}
	if len(authMethods) == 0 {
		return nil, errors.New("SSH 节点未配置有效的密码或私钥")
	}

	port := profile.Port
	if port <= 0 {
		port = 22
	}
	cfg := &ssh.ClientConfig{
		User:            profile.Username,
		Auth:            authMethods,
		HostKeyCallback: ssh.InsecureIgnoreHostKey(),
		Timeout:         15 * time.Second,
	}
	addr := net.JoinHostPort(profile.Host, strconv.Itoa(port))
	client, err := ssh.Dial("tcp", addr, cfg)
	if err != nil {
		return nil, fmt.Errorf("连接 SSH 节点 %s 失败: %w", addr, err)
	}

	m.mu.Lock()
	if prev, exists := m.sshPool[nodeID]; exists {
		_ = prev.client.Close()
	}
	m.sshPool[nodeID] = &pooledSSH{client: client, lastUsed: time.Now()}
	m.mu.Unlock()
	return client, nil
}

func (m *Manager) getSFTPClient(nodeID string) (*sftp.Client, error) {
	sshCli, err := m.getSSHClient(nodeID)
	if err != nil {
		return nil, err
	}
	return sftp.NewClient(sshCli)
}

// RunLocalBin executes a local binary directly via exec.CommandContext (no shell interpolation).
func (m *Manager) RunLocalBin(ctx context.Context, bin string, args []string, cwd string, extraEnv []string, timeout time.Duration) CmdResult {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	runCtx, cancel := context.WithTimeout(ctx, timeout)
	defer cancel()

	cmd := exec.CommandContext(runCtx, bin, args...)
	if cwd != "" {
		cmd.Dir = cwd
	}
	if len(extraEnv) > 0 {
		cmd.Env = append(os.Environ(), extraEnv...)
	}
	var stdout, stderr bytes.Buffer
	cmd.Stdout = &stdout
	cmd.Stderr = &stderr
	err := cmd.Run()
	exitCode := 0
	if err != nil {
		var exitErr *exec.ExitError
		if errors.As(err, &exitErr) {
			exitCode = exitErr.ExitCode()
		} else {
			exitCode = 1
			if stderr.Len() == 0 {
				stderr.WriteString(err.Error())
			}
		}
	}
	return CmdResult{
		Stdout:   stdout.String(),
		Stderr:   stderr.String(),
		ExitCode: exitCode,
	}
}

// RunNodeBin runs a binary + argv locally without shell, or over SSH with POSIX single-quoting.
func (m *Manager) RunNodeBin(ctx context.Context, nodeID, bin string, args []string, cwd string, timeout time.Duration) (CmdResult, error) {
	if IsLocalNode(nodeID) {
		return m.RunLocalBin(ctx, bin, args, cwd, nil, timeout), nil
	}
	command := joinShellArgs(bin, args)
	if cwd != "" {
		command = fmt.Sprintf("cd %s && %s", ShellQuote(cwd), command)
	}
	return m.RunSSHCommand(ctx, nodeID, command, timeout)
}

// RunNodeShell runs a fixed internal diagnostic script (never interpolated with untrusted input) on local or remote node.
func (m *Manager) RunNodeShell(ctx context.Context, nodeID, script string, timeout time.Duration) (CmdResult, error) {
	if IsLocalNode(nodeID) {
		return m.RunLocalBin(ctx, "sh", []string{"-lc", script}, "", nil, timeout), nil
	}
	return m.RunSSHCommand(ctx, nodeID, script, timeout)
}

// RunSSHCommand executes a command string over the pooled SSH connection with timeout enforcement.
func (m *Manager) RunSSHCommand(ctx context.Context, nodeID, command string, timeout time.Duration) (CmdResult, error) {
	if timeout <= 0 {
		timeout = 30 * time.Second
	}
	client, err := m.getSSHClient(nodeID)
	if err != nil {
		return CmdResult{ExitCode: 1, Stderr: err.Error()}, err
	}
	sess, err := client.NewSession()
	if err != nil {
		// Retry once on stale pooled connection
		m.InvalidateSshProfile(nodeID)
		client, err = m.getSSHClient(nodeID)
		if err != nil {
			return CmdResult{ExitCode: 1, Stderr: err.Error()}, err
		}
		sess, err = client.NewSession()
		if err != nil {
			return CmdResult{ExitCode: 1, Stderr: err.Error()}, err
		}
	}
	defer sess.Close()

	var stdout, stderr bytes.Buffer
	sess.Stdout = &stdout
	sess.Stderr = &stderr

	done := make(chan error, 1)
	go func() {
		done <- sess.Run(command)
	}()

	timer := time.NewTimer(timeout)
	defer timer.Stop()

	select {
	case <-ctx.Done():
		_ = sess.Close()
		return CmdResult{ExitCode: 124, Stdout: stdout.String(), Stderr: "command cancelled"}, ctx.Err()
	case <-timer.C:
		_ = sess.Close()
		return CmdResult{ExitCode: 124, Stdout: stdout.String(), Stderr: "SSH command timed out"}, errors.New("SSH command timed out")
	case runErr := <-done:
		exitCode := 0
		if runErr != nil {
			var exitErr *ssh.ExitError
			if errors.As(runErr, &exitErr) {
				exitCode = exitErr.ExitStatus()
			} else {
				exitCode = 1
				if stderr.Len() == 0 {
					stderr.WriteString(runErr.Error())
				}
			}
		}
		return CmdResult{
			Stdout:   stdout.String(),
			Stderr:   stderr.String(),
			ExitCode: exitCode,
		}, nil
	}
}

// =========================================================================
// System Metrics (Local & Remote)
// =========================================================================

// GetSystemMetrics collects host CPU, RAM, swap, disks, network interfaces, top processes, and Docker availability.
func (m *Manager) GetSystemMetrics(ctx context.Context, nodeID string) (SystemMetrics, error) {
	if IsLocalNode(nodeID) {
		return m.collectLocalMetrics(ctx), nil
	}
	return m.collectRemoteMetrics(ctx, nodeID)
}

func (m *Manager) collectLocalMetrics(ctx context.Context) SystemMetrics {
	hostname, _ := os.Hostname()
	metrics := SystemMetrics{
		NodeID:            "local",
		Hostname:          hostname,
		Platform:          runtime.GOOS,
		Distro:            readLocalDistro(),
		Kernel:            strings.TrimSpace(m.RunLocalBin(ctx, "uname", []string{"-r"}, "", nil, 4*time.Second).Stdout),
		Arch:              runtime.GOARCH,
		UptimeSeconds:     readLocalUptime(),
		LoadAvg:           readLocalLoadAvg(),
		CPUModel:          readLocalCPUModel(),
		CPUCores:          runtime.NumCPU(),
		CPUUsagePercent:   sampleLocalCPUUsage(),
		Disks:             []DiskEntry{},
		NetworkInterfaces: collectLocalNetInterfaces(),
		TopProcesses:      []ProcessEntry{},
		CollectedAt:       time.Now().UTC().Format(time.RFC3339),
	}

	memTot, memAvail, swapTot, swapFree := readLocalMeminfo()
	metrics.MemTotalBytes = memTot
	metrics.MemFreeBytes = memAvail
	if memTot >= memAvail {
		metrics.MemUsedBytes = memTot - memAvail
	}
	metrics.SwapTotalBytes = swapTot
	if swapTot >= swapFree {
		metrics.SwapUsedBytes = swapTot - swapFree
	}

	if dfRes := m.RunLocalBin(ctx, "df", []string{"-hP", "-x", "tmpfs", "-x", "devtmpfs", "-x", "overlay"}, "", nil, 5*time.Second); dfRes.ExitCode == 0 {
		metrics.Disks = parseDfOutput(dfRes.Stdout)
	} else if dfFallback := m.RunLocalBin(ctx, "df", []string{"-hP"}, "", nil, 5*time.Second); dfFallback.ExitCode == 0 {
		metrics.Disks = parseDfOutput(dfFallback.Stdout)
	}

	if psRes := m.RunLocalBin(ctx, "ps", []string{"-eo", "pid,user,%cpu,%mem,comm", "--sort=-%cpu"}, "", nil, 5*time.Second); psRes.ExitCode == 0 {
		metrics.TopProcesses = parsePsOutput(psRes.Stdout, 12)
	}

	docVer := m.RunLocalBin(ctx, "docker", []string{"version", "--format", "{{.Server.Version}}"}, "", nil, 4*time.Second)
	if docVer.ExitCode == 0 && strings.TrimSpace(docVer.Stdout) != "" {
		metrics.DockerAvailable = true
		metrics.DockerVersion = strings.TrimSpace(docVer.Stdout)
	} else {
		metrics.DockerAvailable = false
		metrics.DockerHint = dockerUnavailableHint(docVer.Stderr)
	}

	return metrics
}

func (m *Manager) collectRemoteMetrics(ctx context.Context, nodeID string) (SystemMetrics, error) {
	script := `
echo "===HOST==="; hostname 2>/dev/null || echo unknown
echo "===UNAME==="; uname -srm 2>/dev/null || echo "Linux unknown x86_64"
echo "===DISTRO==="; (grep -E '^PRETTY_NAME=' /etc/os-release 2>/dev/null | head -n1 | cut -d= -f2- | tr -d '"') || uname -s
echo "===UPTIME==="; awk '{print int($1)}' /proc/uptime 2>/dev/null || echo 0
echo "===LOAD==="; awk '{print $1, $2, $3}' /proc/loadavg 2>/dev/null || echo "0 0 0"
echo "===CPUMODEL==="; (grep -m1 'model name' /proc/cpuinfo 2>/dev/null | cut -d: -f2- | xargs) || uname -m
echo "===CPUCORES==="; nproc 2>/dev/null || grep -c ^processor /proc/cpuinfo 2>/dev/null || echo 1
echo "===CPUUSAGE==="; awk '/^cpu /{t=$2+$3+$4+$5+$6+$7+$8; i=$5+$6; print t, i}' /proc/stat 2>/dev/null; sleep 0.25; awk '/^cpu /{t=$2+$3+$4+$5+$6+$7+$8; i=$5+$6; print t, i}' /proc/stat 2>/dev/null
echo "===MEM==="; awk '/MemTotal|MemAvailable|MemFree|SwapTotal|SwapFree/{print $1, $2}' /proc/meminfo 2>/dev/null
echo "===DF==="; df -hP -x tmpfs -x devtmpfs -x overlay 2>/dev/null || df -hP 2>/dev/null
echo "===NET==="; ip -o addr show 2>/dev/null | awk '{print $2, $3, $4}' | head -n 40
echo "===PS==="; ps -eo pid,user,%cpu,%mem,comm --sort=-%cpu 2>/dev/null | head -n 13
echo "===DOCKER==="; docker version --format '{{.Server.Version}}' 2>&1 || true
`
	res, err := m.RunSSHCommand(ctx, nodeID, script, 20*time.Second)
	if err != nil {
		return SystemMetrics{}, err
	}
	sections := splitSections(res.Stdout)

	unameParts := strings.Fields(sections["UNAME"])
	platform := "linux"
	kernel := ""
	arch := ""
	if len(unameParts) >= 1 {
		platform = strings.ToLower(unameParts[0])
	}
	if len(unameParts) >= 2 {
		kernel = unameParts[1]
	}
	if len(unameParts) >= 3 {
		arch = unameParts[2]
	}

	uptime, _ := strconv.ParseInt(strings.TrimSpace(sections["UPTIME"]), 10, 64)
	cores, _ := strconv.Atoi(strings.TrimSpace(sections["CPUCORES"]))
	if cores <= 0 {
		cores = 1
	}

	var load [3]float64
	loadParts := strings.Fields(sections["LOAD"])
	for i := 0; i < 3 && i < len(loadParts); i++ {
		load[i], _ = strconv.ParseFloat(loadParts[i], 64)
	}

	cpuPct := parseDualStatCPU(sections["CPUUSAGE"])
	memTot, memAvail, swapTot, swapFree := parseMeminfoText(sections["MEM"])

	docOut := strings.TrimSpace(sections["DOCKER"])
	docOK := docOut != "" && !strings.Contains(strings.ToLower(docOut), "not found") &&
		!strings.Contains(strings.ToLower(docOut), "cannot connect") &&
		!strings.Contains(strings.ToLower(docOut), "permission denied") &&
		!strings.Contains(strings.ToLower(docOut), "error")
	var docVer, docHint string
	if docOK {
		docVer = strings.Split(docOut, "\n")[0]
	} else {
		docHint = dockerUnavailableHint(docOut)
	}

	metrics := SystemMetrics{
		NodeID:            nodeID,
		Hostname:          strings.TrimSpace(sections["HOST"]),
		Platform:          platform,
		Distro:            strings.TrimSpace(sections["DISTRO"]),
		Kernel:            kernel,
		Arch:              arch,
		UptimeSeconds:     uptime,
		LoadAvg:           load,
		CPUModel:          strings.TrimSpace(sections["CPUMODEL"]),
		CPUCores:          cores,
		CPUUsagePercent:   cpuPct,
		MemTotalBytes:     memTot,
		MemFreeBytes:      memAvail,
		SwapTotalBytes:    swapTot,
		Disks:             parseDfOutput(sections["DF"]),
		NetworkInterfaces: parseRemoteNetOutput(sections["NET"]),
		TopProcesses:      parsePsOutput(sections["PS"], 12),
		DockerAvailable:   docOK,
		DockerVersion:     docVer,
		DockerHint:        docHint,
		CollectedAt:       time.Now().UTC().Format(time.RFC3339),
	}
	if memTot >= memAvail {
		metrics.MemUsedBytes = memTot - memAvail
	}
	if swapTot >= swapFree {
		metrics.SwapUsedBytes = swapTot - swapFree
	}
	return metrics, nil
}

func dockerUnavailableHint(rawErr string) string {
	lower := strings.ToLower(rawErr)
	if strings.Contains(lower, "permission denied") {
		return "无权访问 /var/run/docker.sock，请将运行用户加入 docker 组或调整 socket 权限"
	}
	if strings.Contains(lower, "cannot connect") || strings.Contains(lower, "no such file") {
		return "未检测到运行中的 Docker Daemon，请确认容器已挂载 /var/run/docker.sock 或宿主机 Docker 服务已启动"
	}
	return "Docker CLI 不可用或未安装"
}

func splitSections(raw string) map[string]string {
	out := make(map[string]string)
	var curKey string
	var buf []string
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "===") && strings.HasSuffix(trimmed, "===") && len(trimmed) > 6 {
			if curKey != "" {
				out[curKey] = strings.Join(buf, "\n")
			}
			curKey = strings.TrimSuffix(strings.TrimPrefix(trimmed, "==="), "===")
			buf = nil
			continue
		}
		if curKey != "" {
			buf = append(buf, line)
		}
	}
	if curKey != "" {
		out[curKey] = strings.Join(buf, "\n")
	}
	return out
}

func readLocalDistro() string {
	data, err := os.ReadFile("/etc/os-release")
	if err != nil {
		return runtime.GOOS
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "PRETTY_NAME=") {
			return strings.Trim(strings.TrimPrefix(line, "PRETTY_NAME="), "\"'\r ")
		}
	}
	return runtime.GOOS
}

func readLocalUptime() int64 {
	data, err := os.ReadFile("/proc/uptime")
	if err != nil {
		return 0
	}
	fields := strings.Fields(string(data))
	if len(fields) == 0 {
		return 0
	}
	f, _ := strconv.ParseFloat(fields[0], 64)
	return int64(f)
}

func readLocalLoadAvg() [3]float64 {
	var out [3]float64
	data, err := os.ReadFile("/proc/loadavg")
	if err != nil {
		return out
	}
	fields := strings.Fields(string(data))
	for i := 0; i < 3 && i < len(fields); i++ {
		out[i], _ = strconv.ParseFloat(fields[i], 64)
	}
	return out
}

func readLocalCPUModel() string {
	data, err := os.ReadFile("/proc/cpuinfo")
	if err != nil {
		return runtime.GOARCH
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "model name") {
			if idx := strings.Index(line, ":"); idx >= 0 {
				return strings.TrimSpace(line[idx+1:])
			}
		}
	}
	return runtime.GOARCH
}

func readProcStatTotalIdle() (int64, int64, bool) {
	data, err := os.ReadFile("/proc/stat")
	if err != nil {
		return 0, 0, false
	}
	for _, line := range strings.Split(string(data), "\n") {
		if strings.HasPrefix(line, "cpu ") {
			fields := strings.Fields(line)
			if len(fields) < 5 {
				return 0, 0, false
			}
			var total, idle int64
			for i := 1; i < len(fields) && i <= 8; i++ {
				v, _ := strconv.ParseInt(fields[i], 10, 64)
				total += v
				if i == 4 || i == 5 {
					idle += v
				}
			}
			return total, idle, true
		}
	}
	return 0, 0, false
}

func sampleLocalCPUUsage() float64 {
	t1, i1, ok1 := readProcStatTotalIdle()
	if !ok1 {
		return 0
	}
	time.Sleep(150 * time.Millisecond)
	t2, i2, ok2 := readProcStatTotalIdle()
	if !ok2 || t2 <= t1 {
		return 0
	}
	dt := float64(t2 - t1)
	di := float64(i2 - i1)
	pct := ((dt - di) / dt) * 100
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return float64(int(pct*10+0.5)) / 10
}

func parseDualStatCPU(raw string) float64 {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	if len(lines) < 2 {
		return 0
	}
	f1 := strings.Fields(lines[0])
	f2 := strings.Fields(lines[len(lines)-1])
	if len(f1) < 2 || len(f2) < 2 {
		return 0
	}
	t1, _ := strconv.ParseFloat(f1[0], 64)
	i1, _ := strconv.ParseFloat(f1[1], 64)
	t2, _ := strconv.ParseFloat(f2[0], 64)
	i2, _ := strconv.ParseFloat(f2[1], 64)
	if t2 <= t1 {
		return 0
	}
	pct := ((t2 - t1 - (i2 - i1)) / (t2 - t1)) * 100
	if pct < 0 {
		pct = 0
	}
	if pct > 100 {
		pct = 100
	}
	return float64(int(pct*10+0.5)) / 10
}

func readLocalMeminfo() (memTotal, memAvail, swapTotal, swapFree int64) {
	data, err := os.ReadFile("/proc/meminfo")
	if err != nil {
		return 0, 0, 0, 0
	}
	return parseMeminfoText(string(data))
}

func parseMeminfoText(text string) (memTotal, memAvail, swapTotal, swapFree int64) {
	var memFree int64
	for _, line := range strings.Split(text, "\n") {
		fields := strings.Fields(line)
		if len(fields) < 2 {
			continue
		}
		key := strings.TrimSuffix(fields[0], ":")
		kb, _ := strconv.ParseInt(fields[1], 10, 64)
		bytesVal := kb * 1024
		switch key {
		case "MemTotal":
			memTotal = bytesVal
		case "MemAvailable":
			memAvail = bytesVal
		case "MemFree":
			memFree = bytesVal
		case "SwapTotal":
			swapTotal = bytesVal
		case "SwapFree":
			swapFree = bytesVal
		}
	}
	if memAvail == 0 {
		memAvail = memFree
	}
	return memTotal, memAvail, swapTotal, swapFree
}

func parseDfOutput(raw string) []DiskEntry {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	out := make([]DiskEntry, 0, max(0, len(lines)-1))
	for i, line := range lines {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		fields := strings.Fields(line)
		if len(fields) < 6 {
			continue
		}
		out = append(out, DiskEntry{
			Filesystem: fields[0],
			Size:       fields[1],
			Used:       fields[2],
			Avail:      fields[3],
			UsePercent: fields[4],
			Mount:      strings.Join(fields[5:], " "),
		})
	}
	return out
}

func parsePsOutput(raw string, limit int) []ProcessEntry {
	lines := strings.Split(strings.TrimSpace(raw), "\n")
	out := make([]ProcessEntry, 0, limit)
	for i, line := range lines {
		if i == 0 || strings.TrimSpace(line) == "" {
			continue
		}
		if len(out) >= limit {
			break
		}
		fields := strings.Fields(line)
		if len(fields) < 5 {
			continue
		}
		out = append(out, ProcessEntry{
			PID:     fields[0],
			User:    fields[1],
			CPU:     fields[2],
			Mem:     fields[3],
			Command: strings.Join(fields[4:], " "),
		})
	}
	return out
}

func collectLocalNetInterfaces() []NetInterface {
	ifaces, err := net.Interfaces()
	if err != nil {
		return []NetInterface{}
	}
	out := make([]NetInterface, 0, len(ifaces))
	for _, iface := range ifaces {
		if iface.Flags&net.FlagLoopback != 0 {
			continue
		}
		entry := NetInterface{
			Name: iface.Name,
			MAC:  iface.HardwareAddr.String(),
		}
		addrs, _ := iface.Addrs()
		for _, a := range addrs {
			ipNet, ok := a.(*net.IPNet)
			if !ok {
				continue
			}
			if v4 := ipNet.IP.To4(); v4 != nil {
				if entry.IPv4 == "" {
					entry.IPv4 = v4.String()
				}
			} else if !ipNet.IP.IsLinkLocalUnicast() && entry.IPv6 == "" {
				entry.IPv6 = ipNet.IP.String()
			}
		}
		if entry.IPv4 != "" || entry.IPv6 != "" {
			out = append(out, entry)
		}
	}
	return out
}

func parseRemoteNetOutput(raw string) []NetInterface {
	byName := make(map[string]*NetInterface)
	var order []string
	for _, line := range strings.Split(strings.TrimSpace(raw), "\n") {
		fields := strings.Fields(line)
		if len(fields) < 3 {
			continue
		}
		name := fields[0]
		if name == "lo" {
			continue
		}
		family := fields[1]
		ip := strings.Split(fields[2], "/")[0]
		entry, ok := byName[name]
		if !ok {
			entry = &NetInterface{Name: name}
			byName[name] = entry
			order = append(order, name)
		}
		if family == "inet" && entry.IPv4 == "" {
			entry.IPv4 = ip
		} else if family == "inet6" && !strings.HasPrefix(ip, "fe80:") && entry.IPv6 == "" {
			entry.IPv6 = ip
		}
	}
	out := make([]NetInterface, 0, len(order))
	for _, name := range order {
		e := byName[name]
		if e.IPv4 != "" || e.IPv6 != "" {
			out = append(out, *e)
		}
	}
	return out
}

// SanitizePosixPath cleans an absolute POSIX path and rejects NUL bytes.
func SanitizePosixPath(p string) (string, error) {
	trimmed := strings.TrimSpace(p)
	if trimmed == "" {
		return "/", nil
	}
	if strings.ContainsRune(trimmed, '\x00') {
		return "", errors.New("文件路径包含非法空字符")
	}
	if !strings.HasPrefix(trimmed, "/") {
		trimmed = "/" + trimmed
	}
	cleaned := path.Clean(trimmed)
	if !strings.HasPrefix(cleaned, "/") {
		cleaned = "/" + cleaned
	}
	return cleaned, nil
}

func isProtectedSystemPath(cleaned string) bool {
	switch cleaned {
	case "/", "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/root", "/sbin", "/sys", "/usr", "/var":
		return true
	}
	return false
}

// ValidateContainerID ensures a Docker container ID/name cannot inject flags or shell tokens.
func ValidateContainerID(id string) (string, error) {
	t := strings.TrimSpace(id)
	if !reContainerID.MatchString(t) {
		return "", errors.New("无效的容器 ID 或名称")
	}
	return t, nil
}

// ValidateImageRef validates a Docker image reference.
func ValidateImageRef(ref string) (string, error) {
	t := strings.TrimSpace(ref)
	if !reImageRef.MatchString(t) || strings.HasPrefix(t, "-") {
		return "", errors.New("无效的镜像名称")
	}
	return t, nil
}

// ValidateStackName validates a Compose stack directory/project name.
func ValidateStackName(name string) (string, error) {
	t := strings.TrimSpace(name)
	if !reStackName.MatchString(t) {
		return "", errors.New("Stack 名称仅允许字母、数字、下划线和连字符")
	}
	return t, nil
}

// ValidateDomain validates a domain name (supports leading wildcard *.example.com).
func ValidateDomain(d string) (string, error) {
	t := strings.ToLower(strings.TrimSpace(d))
	if t == "" || len(t) > 253 || !reDomainPattern.MatchString(t) {
		return "", fmt.Errorf("无效的域名: %s", d)
	}
	return t, nil
}

// EnsureLocalDir ensures a local directory exists with safe permissions.
func EnsureLocalDir(dir string, perm os.FileMode) error {
	return os.MkdirAll(filepath.Clean(dir), perm)
}

// WriteFileAtomic writes bytes to a local file via temp+rename.
func WriteFileAtomic(target string, data []byte, perm os.FileMode) error {
	if err := os.MkdirAll(filepath.Dir(target), 0o755); err != nil {
		return err
	}
	tmp := fmt.Sprintf("%s.%d.tmp", target, time.Now().UnixNano())
	if err := os.WriteFile(tmp, data, perm); err != nil {
		return err
	}
	if err := os.Rename(tmp, target); err != nil {
		_ = os.Remove(tmp)
		return err
	}
	return nil
}

func sortFileEntries(entries []FileEntry) {
	sort.Slice(entries, func(i, j int) bool {
		if entries[i].IsDir != entries[j].IsDir {
			return entries[i].IsDir
		}
		return strings.ToLower(entries[i].Name) < strings.ToLower(entries[j].Name)
	})
}

func readAllCapped(r io.Reader, limit int64) ([]byte, error) {
	lr := io.LimitReader(r, limit+1)
	data, err := io.ReadAll(lr)
	if err != nil {
		return nil, err
	}
	if int64(len(data)) > limit {
		return nil, fmt.Errorf("文件大小超过限制 (%d MB)", limit/(1024*1024))
	}
	return data, nil
}
