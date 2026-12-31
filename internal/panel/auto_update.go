package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"path"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wimotek/netpulse/internal/store"
)

var (
	nodeAutoUpdateLocks  sync.Map // map[string]*sync.Mutex
	nodeAutoUpdateStates sync.Map // map[string]*autoUpdateLiveTracker
)

func normalizeAutoUpdateNodeKey(nodeID string) string {
	key := strings.TrimSpace(nodeID)
	if key == "" {
		return "local"
	}
	return key
}

func getNodeAutoUpdateLock(nodeID string) *sync.Mutex {
	mu, _ := nodeAutoUpdateLocks.LoadOrStore(normalizeAutoUpdateNodeKey(nodeID), &sync.Mutex{})
	return mu.(*sync.Mutex)
}

// AutoUpdateLiveState exposes real-time progress and streaming log lines for a node's container auto-update run.
type AutoUpdateLiveState struct {
	NodeID        string                        `json:"nodeId"`
	Running       bool                          `json:"running"`
	Phase         string                        `json:"phase"` // idle | running | self_restarting | completed | error
	StartedAt     string                        `json:"startedAt,omitempty"`
	FinishedAt    string                        `json:"finishedAt,omitempty"`
	Total         int                           `json:"total"`
	Completed     int                           `json:"completed"`
	CurrentTarget string                        `json:"currentTarget,omitempty"`
	SelfRestart   bool                          `json:"selfRestart,omitempty"`
	Logs          []string                      `json:"logs"`
	Results       []store.PanelAutoUpdateResult `json:"results"`
	Message       string                        `json:"message,omitempty"`
}

type autoUpdateLiveTracker struct {
	mu    sync.Mutex
	state AutoUpdateLiveState
}

func getNodeAutoUpdateTracker(nodeID string) *autoUpdateLiveTracker {
	key := normalizeAutoUpdateNodeKey(nodeID)
	v, _ := nodeAutoUpdateStates.LoadOrStore(key, &autoUpdateLiveTracker{
		state: AutoUpdateLiveState{
			NodeID:  key,
			Phase:   "idle",
			Logs:    []string{},
			Results: []store.PanelAutoUpdateResult{},
		},
	})
	return v.(*autoUpdateLiveTracker)
}

func (t *autoUpdateLiveTracker) start(total int, initialMsg string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.state = AutoUpdateLiveState{
		NodeID:    t.state.NodeID,
		Running:   true,
		Phase:     "running",
		StartedAt: time.Now().UTC().Format(time.RFC3339),
		Total:     total,
		Logs:      []string{},
		Results:   []store.PanelAutoUpdateResult{},
		Message:   initialMsg,
	}
	if strings.TrimSpace(initialMsg) != "" {
		t.appendLocked(initialMsg)
	}
}

func (t *autoUpdateLiveTracker) setTotal(total int) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.state.Total = total
}

func (t *autoUpdateLiveTracker) setCurrent(target string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.state.CurrentTarget = target
}

func (t *autoUpdateLiveTracker) append(msg string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.appendLocked(msg)
}

func (t *autoUpdateLiveTracker) appendLocked(msg string) {
	clean := strings.TrimSpace(msg)
	if clean == "" {
		return
	}
	line := fmt.Sprintf("[%s] %s", time.Now().Format("15:04:05"), clean)
	t.state.Logs = append(t.state.Logs, line)
	const maxLogLines = 300
	if len(t.state.Logs) > maxLogLines {
		t.state.Logs = append([]string{}, t.state.Logs[len(t.state.Logs)-maxLogLines:]...)
	}
}

func (t *autoUpdateLiveTracker) appendCommandOutput(prefix, stdout, stderr string) {
	combined := strings.TrimSpace(stdout) + "\n" + strings.TrimSpace(stderr)
	if strings.TrimSpace(combined) == "" {
		return
	}
	lines := strings.FieldsFunc(combined, func(r rune) bool {
		return r == '\n' || r == '\r'
	})
	seen := make(map[string]bool)
	emitted := 0
	for _, raw := range lines {
		s := strings.TrimSpace(raw)
		if s == "" || seen[s] {
			continue
		}
		low := strings.ToLower(s)
		// Skip noisy per-layer progress bar ticks while retaining status, digest, compose steps, and errors.
		if strings.Contains(low, "downloading") || strings.Contains(low, "extracting") || strings.Contains(low, "verifying checksum") || strings.Contains(low, "waiting") {
			continue
		}
		seen[s] = true
		if len(s) > 220 {
			s = s[:220] + "..."
		}
		t.append(prefix + s)
		emitted++
		if emitted >= 12 {
			break
		}
	}
}

func (t *autoUpdateLiveTracker) recordResult(r store.PanelAutoUpdateResult) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.state.Results = append(t.state.Results, r)
	t.state.Completed = len(t.state.Results)
	if r.Mode == "compose-self" || r.Mode == "recreate-self" {
		if r.Status == "updated" {
			t.state.SelfRestart = true
			t.state.Phase = "self_restarting"
		}
	}
}

func (t *autoUpdateLiveTracker) finish(phase, summary string) {
	t.mu.Lock()
	defer t.mu.Unlock()
	t.state.Running = false
	t.state.CurrentTarget = ""
	t.state.FinishedAt = time.Now().UTC().Format(time.RFC3339)
	t.state.Message = summary
	if t.state.SelfRestart {
		t.state.Phase = "self_restarting"
	} else {
		t.state.Phase = phase
	}
	if strings.TrimSpace(summary) != "" {
		t.appendLocked(summary)
	}
}

func (t *autoUpdateLiveTracker) snapshot() AutoUpdateLiveState {
	t.mu.Lock()
	defer t.mu.Unlock()
	cp := t.state
	cp.Logs = append([]string{}, t.state.Logs...)
	cp.Results = append([]store.PanelAutoUpdateResult{}, t.state.Results...)
	return cp
}

// GetNodeAutoUpdateStatus returns the latest live progress & log state for container auto-updates on a node.
func (m *Manager) GetNodeAutoUpdateStatus(nodeID string) AutoUpdateLiveState {
	return getNodeAutoUpdateTracker(nodeID).snapshot()
}

type dockerInspectFull struct {
	ID      string `json:"Id"`
	Name    string `json:"Name"`
	Image   string `json:"Image"`
	Created string `json:"Created"`
	State   struct {
		Running    bool   `json:"Running"`
		Restarting bool   `json:"Restarting"`
		Status     string `json:"Status"`
		ExitCode   int    `json:"ExitCode"`
		Error      string `json:"Error"`
	} `json:"State"`
	Config struct {
		Hostname   string            `json:"Hostname"`
		User       string            `json:"User"`
		Env        []string          `json:"Env"`
		Cmd        []string          `json:"Cmd"`
		Image      string            `json:"Image"`
		WorkingDir string            `json:"WorkingDir"`
		Entrypoint []string          `json:"Entrypoint"`
		Labels     map[string]string `json:"Labels"`
	} `json:"Config"`
	HostConfig struct {
		Binds        []string `json:"Binds"`
		NetworkMode  string   `json:"NetworkMode"`
		PortBindings map[string][]struct {
			HostIP   string `json:"HostIp"`
			HostPort string `json:"HostPort"`
		} `json:"PortBindings"`
		RestartPolicy struct {
			Name              string `json:"Name"`
			MaximumRetryCount int    `json:"MaximumRetryCount"`
		} `json:"RestartPolicy"`
		LogConfig struct {
			Type   string            `json:"Type"`
			Config map[string]string `json:"Config"`
		} `json:"LogConfig"`
		CapAdd         []string          `json:"CapAdd"`
		CapDrop        []string          `json:"CapDrop"`
		GroupAdd       []string          `json:"GroupAdd"`
		Sysctls        map[string]string `json:"Sysctls"`
		Init           *bool             `json:"Init"`
		Dns            []string          `json:"Dns"`
		ExtraHosts     []string          `json:"ExtraHosts"`
		Privileged     bool              `json:"Privileged"`
		ReadonlyRootfs bool              `json:"ReadonlyRootfs"`
		Runtime        string            `json:"Runtime"`
		SecurityOpt    []string          `json:"SecurityOpt"`
		Tmpfs          map[string]string `json:"Tmpfs"`
		VolumesFrom    []string          `json:"VolumesFrom"`
		IpcMode        string            `json:"IpcMode"`
		PidMode        string            `json:"PidMode"`
		UTSMode        string            `json:"UTSMode"`
		Memory         int64             `json:"Memory"`
		NanoCpus       int64             `json:"NanoCpus"`
		ShmSize        int64             `json:"ShmSize"`
		Devices        []struct {
			PathOnHost        string `json:"PathOnHost"`
			PathInContainer   string `json:"PathInContainer"`
			CgroupPermissions string `json:"CgroupPermissions"`
		} `json:"Devices"`
	} `json:"HostConfig"`
	Mounts []struct {
		Type        string `json:"Type"`
		Name        string `json:"Name"`
		Source      string `json:"Source"`
		Destination string `json:"Destination"`
		RW          bool   `json:"RW"`
	} `json:"Mounts"`
	NetworkSettings struct {
		Networks map[string]struct {
			Aliases []string `json:"Aliases"`
		} `json:"Networks"`
	} `json:"NetworkSettings"`
}

type dockerImageInspectConfig struct {
	ID     string `json:"Id"`
	Config struct {
		User       string            `json:"User"`
		Env        []string          `json:"Env"`
		Cmd        []string          `json:"Cmd"`
		WorkingDir string            `json:"WorkingDir"`
		Entrypoint []string          `json:"Entrypoint"`
		Labels     map[string]string `json:"Labels"`
	} `json:"Config"`
}

func shortImageID(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "sha256:")
	if len(s) > 12 {
		return s[:12]
	}
	return s
}

func stringSlicesEqual(a, b []string) bool {
	if len(a) != len(b) {
		return false
	}
	for i := range a {
		if a[i] != b[i] {
			return false
		}
	}
	return true
}

func (m *Manager) inspectContainerFull(ctx context.Context, nodeID, containerID string) (dockerInspectFull, error) {
	cid, err := ValidateContainerID(containerID)
	if err != nil {
		return dockerInspectFull{}, err
	}
	res, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"inspect", cid}, "", 20*time.Second)
	if err != nil {
		return dockerInspectFull{}, err
	}
	if res.ExitCode != 0 {
		return dockerInspectFull{}, errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "docker inspect 失败")))
	}
	var list []dockerInspectFull
	if err := json.Unmarshal([]byte(res.Stdout), &list); err != nil {
		return dockerInspectFull{}, fmt.Errorf("解析容器元数据失败: %w", err)
	}
	if len(list) == 0 {
		return dockerInspectFull{}, errors.New("未找到容器元数据")
	}
	return list[0], nil
}

func (m *Manager) inspectImageID(ctx context.Context, nodeID, imageRef string) (string, error) {
	ref, err := ValidateImageRef(imageRef)
	if err != nil {
		return "", err
	}
	res, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"image", "inspect", "--format", "{{.Id}}", ref}, "", 15*time.Second)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "获取镜像 ID 失败")))
	}
	return strings.TrimSpace(res.Stdout), nil
}

func (m *Manager) inspectImageConfig(ctx context.Context, nodeID, imageIDOrRef string) *dockerImageInspectConfig {
	ref := strings.TrimSpace(imageIDOrRef)
	if ref == "" || strings.HasPrefix(ref, "-") || strings.ContainsAny(ref, "\x00\r\n") {
		return nil
	}
	res, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"image", "inspect", ref}, "", 15*time.Second)
	if err != nil || res.ExitCode != 0 {
		return nil
	}
	var list []dockerImageInspectConfig
	if err := json.Unmarshal([]byte(res.Stdout), &list); err != nil || len(list) == 0 {
		return nil
	}
	return &list[0]
}

func (m *Manager) nodeFileExists(ctx context.Context, nodeID, filePath string) bool {
	res, err := m.RunNodeBin(ctx, nodeID, "test", []string{"-f", filePath}, "", 5*time.Second)
	return err == nil && res.ExitCode == 0
}

func (m *Manager) nodeDirExists(ctx context.Context, nodeID, dirPath string) bool {
	res, err := m.RunNodeBin(ctx, nodeID, "test", []string{"-d", dirPath}, "", 5*time.Second)
	return err == nil && res.ExitCode == 0
}

func (m *Manager) allNodeFilesExist(ctx context.Context, nodeID string, files []string) bool {
	if len(files) == 0 {
		return false
	}
	for _, f := range files {
		if !m.nodeFileExists(ctx, nodeID, f) {
			return false
		}
	}
	return true
}

func cleanComposeConfigFiles(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00\r\n") {
			continue
		}
		if cleaned, err := SanitizePosixPath(p); err == nil && cleaned != "/" {
			out = append(out, cleaned)
		}
	}
	return out
}

func isSafeHelperBindDir(cleaned string) bool {
	if cleaned == "" || cleaned == "/" || !strings.HasPrefix(cleaned, "/") {
		return false
	}
	// Docker --mount uses commas as delimiters; reject unsafe characters.
	if strings.ContainsAny(cleaned, ",\x00\r\n") {
		return false
	}
	switch cleaned {
	case "/bin", "/boot", "/dev", "/etc", "/lib", "/lib64", "/proc", "/sbin", "/sys", "/usr", "/var", "/var/run", "/run":
		return false
	}
	return true
}

func collectComposeBindDirs(workDir string, configFiles []string) ([]string, bool) {
	cleanWork, err := SanitizePosixPath(workDir)
	if err != nil || !isSafeHelperBindDir(cleanWork) {
		return nil, false
	}
	rawDirs := []string{cleanWork}
	for _, f := range configFiles {
		cleanFile, fErr := SanitizePosixPath(f)
		if fErr != nil || cleanFile == "/" || strings.ContainsAny(cleanFile, ",\x00\r\n") {
			return nil, false
		}
		d := path.Dir(cleanFile)
		if !isSafeHelperBindDir(d) {
			return nil, false
		}
		rawDirs = append(rawDirs, d)
	}
	// Deduplicate and drop child directories already covered by a parent mount.
	sort.Slice(rawDirs, func(i, j int) bool {
		if len(rawDirs[i]) == len(rawDirs[j]) {
			return rawDirs[i] < rawDirs[j]
		}
		return len(rawDirs[i]) < len(rawDirs[j])
	})
	var dirs []string
	for _, d := range rawDirs {
		covered := false
		for _, existing := range dirs {
			if d == existing || strings.HasPrefix(d, existing+"/") {
				covered = true
				break
			}
		}
		if !covered {
			dirs = append(dirs, d)
		}
	}
	return dirs, len(dirs) > 0
}

func (m *Manager) selfContainerFullID(ctx context.Context) string {
	if !isRunningInContainer() {
		return ""
	}
	selfID := strings.TrimSpace(selfContainerID())
	if selfID == "" {
		return ""
	}
	if info, err := m.inspectContainerFull(ctx, "local", selfID); err == nil && info.ID != "" {
		return info.ID
	}
	return selfID
}

func (m *Manager) selfContainerImageID(ctx context.Context) string {
	if !isRunningInContainer() {
		return ""
	}
	selfID := strings.TrimSpace(selfContainerID())
	if selfID == "" {
		return ""
	}
	if info, err := m.inspectContainerFull(ctx, "local", selfID); err == nil {
		return firstNonEmpty(strings.TrimSpace(info.Image), strings.TrimSpace(info.Config.Image))
	}
	return ""
}

func (m *Manager) isSelfContainer(ctx context.Context, nodeID string, info dockerInspectFull) bool {
	if !IsLocalNode(nodeID) || !isRunningInContainer() {
		return false
	}
	selfID := strings.TrimSpace(selfContainerID())
	if selfID == "" {
		return false
	}
	targetID := strings.TrimSpace(info.ID)
	targetName := strings.TrimPrefix(strings.TrimSpace(info.Name), "/")
	if targetID != "" && (targetID == selfID || strings.HasPrefix(targetID, selfID) || strings.HasPrefix(selfID, targetID)) {
		return true
	}
	if targetName != "" && targetName == selfID {
		return true
	}
	fullSelfID := m.selfContainerFullID(ctx)
	return fullSelfID != "" && targetID != "" && (fullSelfID == targetID || strings.HasPrefix(targetID, fullSelfID))
}

func (m *Manager) runDockerCompose(ctx context.Context, nodeID, workDir string, composeArgs []string, viaHelper bool, helperImage string, bindDirs []string, timeout time.Duration) (CmdResult, error) {
	if !viaHelper {
		return m.RunNodeBin(ctx, nodeID, "docker", composeArgs, workDir, timeout)
	}
	runArgs := []string{
		"run", "--rm",
		"--user", "0:0",
		"--mount", "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock",
	}
	for _, d := range bindDirs {
		runArgs = append(runArgs, "--mount", fmt.Sprintf("type=bind,source=%s,target=%s,readonly", d, d))
	}
	runArgs = append(runArgs,
		"-w", workDir,
		"--entrypoint", "docker",
		helperImage,
	)
	runArgs = append(runArgs, composeArgs...)
	return m.RunNodeBin(ctx, nodeID, "docker", runArgs, "", timeout)
}

func buildRecreateArgs(info dockerInspectFull, oldImg *dockerImageInspectConfig, name, imageRef string) []string {
	args := []string{"create", "--name", name}

	rp := strings.TrimSpace(info.HostConfig.RestartPolicy.Name)
	if rp != "" && rp != "no" {
		if rp == "on-failure" && info.HostConfig.RestartPolicy.MaximumRetryCount > 0 {
			args = append(args, "--restart", fmt.Sprintf("%s:%d", rp, info.HostConfig.RestartPolicy.MaximumRetryCount))
		} else {
			args = append(args, "--restart", rp)
		}
	}

	netMode := strings.TrimSpace(info.HostConfig.NetworkMode)
	isHostNet := netMode == "host"
	isContainerNet := strings.HasPrefix(netMode, "container:")
	if netMode != "" && netMode != "default" {
		args = append(args, "--network", netMode)
		// Preserve primary network aliases (critical for Compose service DNS resolution).
		if !isHostNet && !isContainerNet && netMode != "none" && netMode != "bridge" {
			if netCfg, ok := info.NetworkSettings.Networks[netMode]; ok {
				seenAlias := make(map[string]bool)
				for _, alias := range netCfg.Aliases {
					ta := strings.TrimSpace(alias)
					if ta == "" || seenAlias[ta] || strings.HasPrefix(info.ID, ta) || ta == name {
						continue
					}
					seenAlias[ta] = true
					args = append(args, "--network-alias", ta)
				}
			}
		}
	}

	if host := strings.TrimSpace(info.Config.Hostname); host != "" && !isHostNet && !isContainerNet && !strings.HasPrefix(info.ID, host) {
		args = append(args, "--hostname", host)
	}

	user := strings.TrimSpace(info.Config.User)
	if user != "" && (oldImg == nil || user != strings.TrimSpace(oldImg.Config.User)) {
		args = append(args, "--user", user)
	}
	wd := strings.TrimSpace(info.Config.WorkingDir)
	if wd != "" && (oldImg == nil || wd != strings.TrimSpace(oldImg.Config.WorkingDir)) {
		args = append(args, "--workdir", wd)
	}
	if info.HostConfig.Privileged {
		args = append(args, "--privileged")
	}
	if info.HostConfig.ReadonlyRootfs {
		args = append(args, "--read-only")
	}
	if info.HostConfig.Init != nil && *info.HostConfig.Init {
		args = append(args, "--init")
	}
	if rt := strings.TrimSpace(info.HostConfig.Runtime); rt != "" && rt != "runc" {
		args = append(args, "--runtime", rt)
	}
	if info.HostConfig.IpcMode != "" && info.HostConfig.IpcMode != "private" && info.HostConfig.IpcMode != "shareable" {
		args = append(args, "--ipc", info.HostConfig.IpcMode)
	}
	if info.HostConfig.PidMode != "" {
		args = append(args, "--pid", info.HostConfig.PidMode)
	}
	if info.HostConfig.UTSMode != "" {
		args = append(args, "--uts", info.HostConfig.UTSMode)
	}
	if info.HostConfig.Memory > 0 {
		args = append(args, "--memory", strconv.FormatInt(info.HostConfig.Memory, 10))
	}
	if info.HostConfig.NanoCpus > 0 {
		cpus := strconv.FormatFloat(float64(info.HostConfig.NanoCpus)/1e9, 'f', -1, 64)
		args = append(args, "--cpus", cpus)
	}
	if info.HostConfig.ShmSize > 0 {
		args = append(args, "--shm-size", strconv.FormatInt(info.HostConfig.ShmSize, 10))
	}

	for _, c := range info.HostConfig.CapAdd {
		if tc := strings.TrimSpace(c); tc != "" {
			args = append(args, "--cap-add", tc)
		}
	}
	for _, c := range info.HostConfig.CapDrop {
		if tc := strings.TrimSpace(c); tc != "" {
			args = append(args, "--cap-drop", tc)
		}
	}
	for _, g := range info.HostConfig.GroupAdd {
		if tg := strings.TrimSpace(g); tg != "" {
			args = append(args, "--group-add", tg)
		}
	}
	if len(info.HostConfig.Sysctls) > 0 {
		sysKeys := make([]string, 0, len(info.HostConfig.Sysctls))
		for k := range info.HostConfig.Sysctls {
			sysKeys = append(sysKeys, k)
		}
		sort.Strings(sysKeys)
		for _, k := range sysKeys {
			if k != "" && !strings.ContainsAny(k+info.HostConfig.Sysctls[k], "\x00\r\n") {
				args = append(args, "--sysctl", k+"="+info.HostConfig.Sysctls[k])
			}
		}
	}
	for _, d := range info.HostConfig.Dns {
		if td := strings.TrimSpace(d); td != "" {
			args = append(args, "--dns", td)
		}
	}
	for _, h := range info.HostConfig.ExtraHosts {
		if th := strings.TrimSpace(h); th != "" {
			args = append(args, "--add-host", th)
		}
	}
	for _, sec := range info.HostConfig.SecurityOpt {
		if ts := strings.TrimSpace(sec); ts != "" {
			args = append(args, "--security-opt", ts)
		}
	}
	for _, vf := range info.HostConfig.VolumesFrom {
		if tv := strings.TrimSpace(vf); tv != "" {
			args = append(args, "--volumes-from", tv)
		}
	}
	for _, dev := range info.HostConfig.Devices {
		if dev.PathOnHost == "" || dev.PathInContainer == "" {
			continue
		}
		spec := dev.PathOnHost + ":" + dev.PathInContainer
		if dev.CgroupPermissions != "" {
			spec += ":" + dev.CgroupPermissions
		}
		args = append(args, "--device", spec)
	}

	tmpfsKeys := make([]string, 0, len(info.HostConfig.Tmpfs))
	for k := range info.HostConfig.Tmpfs {
		tmpfsKeys = append(tmpfsKeys, k)
	}
	sort.Strings(tmpfsKeys)
	for _, k := range tmpfsKeys {
		v := strings.TrimSpace(info.HostConfig.Tmpfs[k])
		if v != "" {
			args = append(args, "--tmpfs", k+":"+v)
		} else {
			args = append(args, "--tmpfs", k)
		}
	}

	if lt := strings.TrimSpace(info.HostConfig.LogConfig.Type); lt != "" && (lt != "json-file" || len(info.HostConfig.LogConfig.Config) > 0) {
		args = append(args, "--log-driver", lt)
		optKeys := make([]string, 0, len(info.HostConfig.LogConfig.Config))
		for k := range info.HostConfig.LogConfig.Config {
			optKeys = append(optKeys, k)
		}
		sort.Strings(optKeys)
		for _, k := range optKeys {
			args = append(args, "--log-opt", k+"="+info.HostConfig.LogConfig.Config[k])
		}
	}

	if !isHostNet && !isContainerNet {
		portKeys := make([]string, 0, len(info.HostConfig.PortBindings))
		for k := range info.HostConfig.PortBindings {
			portKeys = append(portKeys, k)
		}
		sort.Strings(portKeys)
		for _, pk := range portKeys {
			bindings := info.HostConfig.PortBindings[pk]
			if len(bindings) == 0 {
				continue
			}
			containerPort := pk
			proto := "tcp"
			if slash := strings.IndexByte(pk, '/'); slash > 0 {
				containerPort = pk[:slash]
				proto = pk[slash+1:]
			}
			for _, b := range bindings {
				hp := strings.TrimSpace(b.HostPort)
				hip := strings.TrimSpace(b.HostIP)
				var spec string
				if hp == "" {
					spec = containerPort + "/" + proto
				} else if hip != "" {
					if strings.Contains(hip, ":") && !strings.HasPrefix(hip, "[") {
						spec = fmt.Sprintf("[%s]:%s:%s/%s", hip, hp, containerPort, proto)
					} else {
						spec = fmt.Sprintf("%s:%s:%s/%s", hip, hp, containerPort, proto)
					}
				} else {
					spec = fmt.Sprintf("%s:%s/%s", hp, containerPort, proto)
				}
				args = append(args, "-p", spec)
			}
		}
	}

	seenDests := make(map[string]bool)
	for _, b := range info.HostConfig.Binds {
		tb := strings.TrimSpace(b)
		if tb == "" || strings.ContainsAny(tb, "\x00\r\n") {
			continue
		}
		parts := strings.Split(tb, ":")
		if len(parts) >= 2 && parts[1] != "" {
			seenDests[parts[1]] = true
		}
		args = append(args, "-v", tb)
	}
	for _, mt := range info.Mounts {
		dest := strings.TrimSpace(mt.Destination)
		if dest == "" || seenDests[dest] {
			continue
		}
		var src string
		switch mt.Type {
		case "volume":
			src = strings.TrimSpace(mt.Name)
		case "bind":
			src = strings.TrimSpace(mt.Source)
		default:
			continue
		}
		if src == "" {
			continue
		}
		spec := src + ":" + dest
		if !mt.RW {
			spec += ":ro"
		}
		seenDests[dest] = true
		args = append(args, "-v", spec)
	}

	// Skip env vars inherited verbatim from the old image so new image defaults (PATH, versions, etc.) are not overwritten.
	oldImgEnvSet := make(map[string]bool)
	if oldImg != nil {
		for _, e := range oldImg.Config.Env {
			oldImgEnvSet[e] = true
		}
	}
	for _, env := range info.Config.Env {
		if env == "" || strings.ContainsAny(env, "\x00\r\n") {
			continue
		}
		if oldImgEnvSet[env] {
			continue
		}
		args = append(args, "-e", env)
	}

	labelKeys := make([]string, 0, len(info.Config.Labels))
	for k := range info.Config.Labels {
		labelKeys = append(labelKeys, k)
	}
	sort.Strings(labelKeys)
	for _, k := range labelKeys {
		v := info.Config.Labels[k]
		if k == "" || strings.ContainsAny(k+v, "\x00\r\n") {
			continue
		}
		if oldImg != nil && oldImg.Config.Labels != nil {
			if oldVal, exists := oldImg.Config.Labels[k]; exists && oldVal == v {
				continue
			}
		}
		args = append(args, "--label", k+"="+v)
	}

	// Only override Entrypoint / Cmd when they differ from the old image defaults.
	epOverridden := oldImg == nil || !stringSlicesEqual(info.Config.Entrypoint, oldImg.Config.Entrypoint)
	cmdOverridden := oldImg == nil || !stringSlicesEqual(info.Config.Cmd, oldImg.Config.Cmd)

	if epOverridden && len(info.Config.Entrypoint) > 0 {
		args = append(args, "--entrypoint", info.Config.Entrypoint[0])
	}

	args = append(args, imageRef)
	if epOverridden && len(info.Config.Entrypoint) > 1 {
		args = append(args, info.Config.Entrypoint[1:]...)
	}
	if (cmdOverridden || epOverridden) && len(info.Config.Cmd) > 0 {
		args = append(args, info.Config.Cmd...)
	}
	return args
}

func buildExtraNetworkConnectCommands(info dockerInspectFull, name, newContainerRef string) [][]string {
	primaryNet := strings.TrimSpace(info.HostConfig.NetworkMode)
	if primaryNet == "host" || primaryNet == "none" || strings.HasPrefix(primaryNet, "container:") {
		return nil
	}
	netNames := make([]string, 0, len(info.NetworkSettings.Networks))
	for n := range info.NetworkSettings.Networks {
		netNames = append(netNames, n)
	}
	sort.Strings(netNames)
	var cmds [][]string
	for _, n := range netNames {
		if n == "" || n == primaryNet || (primaryNet == "default" && n == "bridge") || (primaryNet == "" && n == "bridge") {
			continue
		}
		connArgs := []string{"network", "connect"}
		if netCfg, ok := info.NetworkSettings.Networks[n]; ok {
			seenAlias := make(map[string]bool)
			for _, alias := range netCfg.Aliases {
				ta := strings.TrimSpace(alias)
				if ta != "" && !seenAlias[ta] && !strings.HasPrefix(info.ID, ta) && ta != name {
					seenAlias[ta] = true
					connArgs = append(connArgs, "--alias", ta)
				}
			}
		}
		connArgs = append(connArgs, n, newContainerRef)
		cmds = append(cmds, connArgs)
	}
	return cmds
}

func (m *Manager) tryCleanupOldImage(ctx context.Context, nodeID, oldImageID, newImageID string) {
	if oldImageID == "" || oldImageID == newImageID {
		return
	}
	// Best-effort removal of replaced image (fails harmlessly if still referenced by another container).
	_, _ = m.RunNodeBin(ctx, nodeID, "docker", []string{"rmi", oldImageID}, "", 30*time.Second)
}

func (m *Manager) tailContainerLogs(ctx context.Context, nodeID, containerRef string) string {
	res, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"logs", "--tail", "15", containerRef}, "", 10*time.Second)
	if err != nil {
		return ""
	}
	combined := strings.TrimSpace(strings.TrimSpace(res.Stderr) + "\n" + strings.TrimSpace(res.Stdout))
	if len(combined) > 360 {
		combined = combined[len(combined)-360:]
	}
	return strings.TrimSpace(combined)
}

// verifyContainerRunning waits briefly after create/up and confirms the container is actually running.
// If Docker left the container in "created" state, it explicitly issues `docker start` once before re-checking.
func (m *Manager) verifyContainerRunning(ctx context.Context, nodeID, containerRef string) (dockerInspectFull, bool, string) {
	select {
	case <-time.After(1500 * time.Millisecond):
	case <-ctx.Done():
	}
	info, err := m.inspectContainerFull(ctx, nodeID, containerRef)
	if err != nil {
		return dockerInspectFull{}, false, "无法读取新建容器状态：" + err.Error()
	}
	if strings.EqualFold(info.State.Status, "created") {
		_, _ = m.RunNodeBin(ctx, nodeID, "docker", []string{"start", info.ID}, "", 45*time.Second)
		select {
		case <-time.After(1500 * time.Millisecond):
		case <-ctx.Done():
		}
		if refreshed, rErr := m.inspectContainerFull(ctx, nodeID, info.ID); rErr == nil {
			info = refreshed
		}
	}
	if info.State.Running {
		return info, true, ""
	}
	detail := fmt.Sprintf("状态=%s, 退出码=%d", firstNonEmpty(info.State.Status, "unknown"), info.State.ExitCode)
	if strings.TrimSpace(info.State.Error) != "" {
		detail += ", 错误=" + strings.TrimSpace(info.State.Error)
	}
	if logs := m.tailContainerLogs(ctx, nodeID, info.ID); logs != "" {
		detail += "；日志: " + strings.ReplaceAll(logs, "\n", " | ")
	}
	return info, false, detail
}

// launchDetachedSelfComposeHelper spawns a short-lived independent helper container on the host Docker daemon
// so updating NetPulse itself does not kill the in-flight `docker compose up` process mid-recreate.
func (m *Manager) launchDetachedSelfComposeHelper(ctx context.Context, helperImage, workDir string, bindDirs, composeArgs []string, service, containerName, oldContainerID, oldImgID, newImgID string, cleanupOld bool) error {
	upCmd := joinShellArgs("docker", append(append([]string{}, composeArgs...), "up", "-d", "--force-recreate", "--no-deps", service))
	var script strings.Builder
	script.WriteString("sleep 2\n")
	script.WriteString("if ")
	script.WriteString(upCmd)
	script.WriteString("; then\n")
	script.WriteString("  sleep 2\n")
	script.WriteString(fmt.Sprintf("  st=\"$(docker inspect -f '{{.State.Running}}' %s 2>/dev/null || true)\"\n", ShellQuote(containerName)))
	script.WriteString("  if [ \"$st\" != \"true\" ]; then\n")
	script.WriteString(fmt.Sprintf("    docker start %s >/dev/null 2>&1 || true\n", ShellQuote(containerName)))
	script.WriteString("  fi\n")
	if cleanupOld && oldImgID != "" && oldImgID != newImgID {
		script.WriteString(fmt.Sprintf("  docker rmi %s >/dev/null 2>&1 || true\n", ShellQuote(oldImgID)))
	}
	script.WriteString("else\n")
	script.WriteString(fmt.Sprintf("  docker start %s >/dev/null 2>&1 || docker start %s >/dev/null 2>&1 || true\n", ShellQuote(containerName), ShellQuote(oldContainerID)))
	script.WriteString("  exit 1\n")
	script.WriteString("fi\n")

	helperName := fmt.Sprintf("netpulse-self-updater-%d", time.Now().UnixNano())
	runArgs := []string{
		"run", "-d", "--rm",
		"--name", helperName,
		"--user", "0:0",
		"--mount", "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock",
	}
	for _, d := range bindDirs {
		runArgs = append(runArgs, "--mount", fmt.Sprintf("type=bind,source=%s,target=%s,readonly", d, d))
	}
	runArgs = append(runArgs,
		"-w", workDir,
		"--entrypoint", "/bin/sh",
		helperImage,
		"-c", script.String(),
	)
	res, err := m.RunNodeBin(ctx, "local", "docker", runArgs, "", 30*time.Second)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "启动自更新助手容器失败")))
	}
	return nil
}

// launchDetachedSelfRecreateHelper spawns an independent helper container to safely stop -> rename -> create -> start
// NetPulse itself with automatic rollback if creation or startup fails.
func (m *Manager) launchDetachedSelfRecreateHelper(ctx context.Context, helperImage string, info dockerInspectFull, oldImg *dockerImageInspectConfig, name, imageRef, oldImgID, newImgID string, cleanupOld bool) error {
	backupName := fmt.Sprintf("%s.netpulse-bak-%d", name, time.Now().Unix())
	createArgs := buildRecreateArgs(info, oldImg, name, imageRef)
	extraNetCmds := buildExtraNetworkConnectCommands(info, name, "__NEW_ID__")

	var script strings.Builder
	script.WriteString("sleep 2\n")
	script.WriteString(fmt.Sprintf("docker stop -t 30 %s || exit 1\n", ShellQuote(info.ID)))
	script.WriteString(fmt.Sprintf("if ! docker rename %s %s; then\n", ShellQuote(info.ID), ShellQuote(backupName)))
	script.WriteString(fmt.Sprintf("  docker start %s >/dev/null 2>&1 || true\n", ShellQuote(info.ID)))
	script.WriteString("  exit 1\n")
	script.WriteString("fi\n")
	script.WriteString("newID=\"$(" + joinShellArgs("docker", createArgs) + ")\"\n")
	script.WriteString("if [ $? -ne 0 ] || [ -z \"$newID\" ]; then\n")
	script.WriteString(fmt.Sprintf("  docker rename %s %s >/dev/null 2>&1 || true\n", ShellQuote(backupName), ShellQuote(name)))
	script.WriteString(fmt.Sprintf("  docker start %s >/dev/null 2>&1 || true\n", ShellQuote(name)))
	script.WriteString("  exit 1\n")
	script.WriteString("fi\n")
	for _, cmdArgs := range extraNetCmds {
		// Replace placeholder token with "$newID" shell variable safely.
		var parts []string
		parts = append(parts, "docker")
		for _, a := range cmdArgs {
			if a == "__NEW_ID__" {
				parts = append(parts, "\"$newID\"")
			} else {
				parts = append(parts, ShellQuote(a))
			}
		}
		script.WriteString(strings.Join(parts, " ") + " >/dev/null 2>&1 || true\n")
	}
	script.WriteString("if ! docker start \"$newID\"; then\n")
	script.WriteString("  docker rm -f \"$newID\" >/dev/null 2>&1 || true\n")
	script.WriteString(fmt.Sprintf("  docker rename %s %s >/dev/null 2>&1 || true\n", ShellQuote(backupName), ShellQuote(name)))
	script.WriteString(fmt.Sprintf("  docker start %s >/dev/null 2>&1 || true\n", ShellQuote(name)))
	script.WriteString("  exit 1\n")
	script.WriteString("fi\n")
	script.WriteString("sleep 2\n")
	script.WriteString("running=\"$(docker inspect -f '{{.State.Running}}' \"$newID\" 2>/dev/null || true)\"\n")
	script.WriteString("if [ \"$running\" != \"true\" ]; then\n")
	script.WriteString("  docker rm -f \"$newID\" >/dev/null 2>&1 || true\n")
	script.WriteString(fmt.Sprintf("  docker rename %s %s >/dev/null 2>&1 || true\n", ShellQuote(backupName), ShellQuote(name)))
	script.WriteString(fmt.Sprintf("  docker start %s >/dev/null 2>&1 || true\n", ShellQuote(name)))
	script.WriteString("  exit 1\n")
	script.WriteString("fi\n")
	script.WriteString(fmt.Sprintf("docker rm -f %s >/dev/null 2>&1 || true\n", ShellQuote(backupName)))
	if cleanupOld && oldImgID != "" && oldImgID != newImgID {
		script.WriteString(fmt.Sprintf("docker rmi %s >/dev/null 2>&1 || true\n", ShellQuote(oldImgID)))
	}

	helperName := fmt.Sprintf("netpulse-self-updater-%d", time.Now().UnixNano())
	runArgs := []string{
		"run", "-d", "--rm",
		"--name", helperName,
		"--user", "0:0",
		"--mount", "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock",
		"--entrypoint", "/bin/sh",
		helperImage,
		"-c", script.String(),
	}
	res, err := m.RunNodeBin(ctx, "local", "docker", runArgs, "", 30*time.Second)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "启动自更新助手容器失败")))
	}
	return nil
}

// PullAndRebuildContainer pulls the latest image for a container and rebuilds/recreates it.
// - Compose-managed containers use `docker compose up -d --force-recreate --no-deps` (either directly or via a read-only
//   host-mounted helper container when NetPulse itself runs inside Docker).
// - Updating NetPulse itself hands off recreation to a detached helper container so NetPulse never kills itself mid-update.
// - Standalone containers safely recreate via `docker inspect` (diffed against old image defaults) -> `stop` -> `rename` -> `create` -> `start`
//   with post-start running verification and automatic rollback on failure.
func (m *Manager) PullAndRebuildContainer(ctx context.Context, nodeID, containerIDOrName string, onlyIfChanged, cleanupOld bool) store.PanelAutoUpdateResult {
	return m.pullAndRebuildContainer(ctx, nodeID, containerIDOrName, onlyIfChanged, cleanupOld, nil)
}

func (m *Manager) pullAndRebuildContainer(ctx context.Context, nodeID, containerIDOrName string, onlyIfChanged, cleanupOld bool, tracker *autoUpdateLiveTracker) store.PanelAutoUpdateResult {
	logLine := func(msg string) {
		if tracker != nil {
			tracker.append(msg)
		}
	}
	logCmd := func(prefix, stdout, stderr string) {
		if tracker != nil {
			tracker.appendCommandOutput(prefix, stdout, stderr)
		}
	}

	nowStr := time.Now().UTC().Format(time.RFC3339)
	res := store.PanelAutoUpdateResult{
		ID:        containerIDOrName,
		Name:      containerIDOrName,
		UpdatedAt: nowStr,
	}

	info, err := m.inspectContainerFull(ctx, nodeID, containerIDOrName)
	if err != nil {
		res.Status = "error"
		res.Message = err.Error()
		logLine(fmt.Sprintf("[%s] 读取容器信息失败：%s", containerIDOrName, res.Message))
		return res
	}
	name := strings.TrimPrefix(strings.TrimSpace(info.Name), "/")
	if name == "" {
		name = containerIDOrName
	}
	res.ID = info.ID
	res.Name = name
	imageRef := strings.TrimSpace(info.Config.Image)
	res.Image = imageRef
	oldImgID := strings.TrimSpace(info.Image)
	res.OldImageID = shortImageID(oldImgID)

	if tracker != nil {
		tracker.setCurrent(name)
	}

	if imageRef == "" {
		res.Status = "skipped"
		res.Message = "容器未记录镜像引用，已跳过"
		logLine(fmt.Sprintf("[%s] %s", name, res.Message))
		return res
	}
	if strings.Contains(imageRef, "@sha256:") {
		res.Status = "skipped"
		res.Message = "镜像已固定为 digest 版本，跳过自动更新"
		logLine(fmt.Sprintf("[%s] %s", name, res.Message))
		return res
	}
	if _, err := ValidateImageRef(imageRef); err != nil {
		res.Status = "skipped"
		res.Message = "无效镜像引用：" + err.Error()
		logLine(fmt.Sprintf("[%s] %s", name, res.Message))
		return res
	}

	isSelf := m.isSelfContainer(ctx, nodeID, info)

	// Check if managed by Docker Compose and whether compose files are reachable directly or via host bind helper.
	labels := info.Config.Labels
	project := strings.TrimSpace(labels["com.docker.compose.project"])
	workDir := strings.TrimSpace(labels["com.docker.compose.project.working_dir"])
	service := strings.TrimSpace(labels["com.docker.compose.service"])
	configFiles := cleanComposeConfigFiles(labels["com.docker.compose.project.config_files"])

	hasValidComposeLabels := project != "" && service != "" && workDir != "" && len(configFiles) > 0
	if hasValidComposeLabels {
		if _, err := ValidateStackName(project); err != nil {
			hasValidComposeLabels = false
		}
		if _, err := ValidateContainerID(service); err != nil {
			hasValidComposeLabels = false
		}
		if cleanW, err := SanitizePosixPath(workDir); err != nil || cleanW == "/" {
			hasValidComposeLabels = false
		} else {
			workDir = cleanW
		}
	}

	composeArgs := []string{"compose", "-p", project}
	for _, f := range configFiles {
		composeArgs = append(composeArgs, "-f", f)
	}

	canUseCompose := false
	composeViaHelper := false
	var composeBindDirs []string
	localHelperImg := ""

	if hasValidComposeLabels {
		if m.nodeDirExists(ctx, nodeID, workDir) && m.allNodeFilesExist(ctx, nodeID, configFiles) {
			canUseCompose = true
		} else if IsLocalNode(nodeID) && isRunningInContainer() {
			// NetPulse runs inside a container whose mounts may not include the host Compose directory.
			// Probe the host Compose directory via a read-only --mount helper container using NetPulse's own image.
			if dirs, ok := collectComposeBindDirs(workDir, configFiles); ok {
				if hImg := m.selfContainerImageID(ctx); hImg != "" {
					logLine(fmt.Sprintf("[%s] 检测到宿主机 Compose 目录 %s，正在校验编排配置...", name, workDir))
					cfgCheckArgs := append(append([]string{}, composeArgs...), "config", "-q")
					chkRes, chkErr := m.runDockerCompose(ctx, nodeID, workDir, cfgCheckArgs, true, hImg, dirs, 25*time.Second)
					if chkErr == nil && chkRes.ExitCode == 0 {
						canUseCompose = true
						composeViaHelper = true
						composeBindDirs = dirs
						localHelperImg = hImg
					}
				}
			}
		}
	}

	modeDesc := "Recreate"
	if canUseCompose {
		if composeViaHelper {
			modeDesc = fmt.Sprintf("Compose 宿主机助手 (%s / %s)", project, service)
		} else {
			modeDesc = fmt.Sprintf("Compose (%s / %s)", project, service)
		}
	}
	if isSelf {
		modeDesc += " · 面板自身容器"
	}
	logLine(fmt.Sprintf("[%s] 镜像 %s（当前 ID: %s），重建方式：%s", name, imageRef, firstNonEmpty(res.OldImageID, "?"), modeDesc))

	// Capture old image config BEFORE pulling/replacing so recreate mode can diff container overrides cleanly.
	var oldImgCfg *dockerImageInspectConfig
	if !canUseCompose || isSelf {
		oldImgCfg = m.inspectImageConfig(ctx, nodeID, firstNonEmpty(oldImgID, imageRef))
	}

	// Step 1: Pull latest image first (always safe to run while container is live).
	logLine(fmt.Sprintf("[%s] 正在拉取最新镜像 %s ...", name, imageRef))
	if canUseCompose {
		pullArgs := append(append([]string{}, composeArgs...), "pull", service)
		pullRes, pullErr := m.runDockerCompose(ctx, nodeID, workDir, pullArgs, composeViaHelper, localHelperImg, composeBindDirs, 5*time.Minute)
		logCmd(fmt.Sprintf("[%s] ", name), pullRes.Stdout, pullRes.Stderr)
		if pullErr != nil || pullRes.ExitCode != 0 {
			logLine(fmt.Sprintf("[%s] Compose pull 返回异常，自动回退为 docker pull %s ...", name, imageRef))
			if pullOut, directErr := m.PullImage(ctx, nodeID, imageRef); directErr != nil {
				res.Status = "error"
				res.Message = "拉取镜像失败：" + directErr.Error()
				logLine(fmt.Sprintf("[%s] %s", name, res.Message))
				return res
			} else {
				logCmd(fmt.Sprintf("[%s] ", name), pullOut, "")
			}
		}
	} else {
		if pullOut, pullErr := m.PullImage(ctx, nodeID, imageRef); pullErr != nil {
			res.Status = "error"
			res.Message = "拉取镜像失败：" + pullErr.Error()
			logLine(fmt.Sprintf("[%s] %s", name, res.Message))
			return res
		} else {
			logCmd(fmt.Sprintf("[%s] ", name), pullOut, "")
		}
	}

	newImgID, _ := m.inspectImageID(ctx, nodeID, imageRef)
	if newImgID != "" {
		res.NewImageID = shortImageID(newImgID)
	}
	if onlyIfChanged && oldImgID != "" && newImgID != "" && oldImgID == newImgID {
		res.Mode = "recreate"
		if canUseCompose {
			res.Mode = "compose"
			if composeViaHelper {
				res.Mode = "compose-helper"
			}
		}
		res.Status = "up_to_date"
		res.Message = fmt.Sprintf("镜像已是最新版本 (%s)，无需重建", shortImageID(newImgID))
		logLine(fmt.Sprintf("[%s] %s", name, res.Message))
		return res
	}

	if oldImgID != "" && newImgID != "" && oldImgID == newImgID {
		logLine(fmt.Sprintf("[%s] 镜像 ID 未变化 (%s)，按强制重建策略继续执行...", name, shortImageID(newImgID)))
	} else {
		logLine(fmt.Sprintf("[%s] 检测到镜像变更：%s → %s", name, firstNonEmpty(res.OldImageID, "?"), firstNonEmpty(res.NewImageID, "latest")))
	}

	// Step 2: Self-update path — hand off container recreation to an independent detached helper container
	// so stopping NetPulse does not terminate the update command before the new container is created & started.
	if isSelf {
		selfHelperImg := firstNonEmpty(newImgID, oldImgID, localHelperImg, imageRef)
		logLine(fmt.Sprintf("[%s] 正在宿主机拉起独立自更新 helper 容器（防停机中断）...", name))
		if canUseCompose {
			dirs := composeBindDirs
			okDirs := len(dirs) > 0
			if !okDirs {
				dirs, okDirs = collectComposeBindDirs(workDir, configFiles)
			}
			if okDirs {
				if err := m.launchDetachedSelfComposeHelper(ctx, selfHelperImg, workDir, dirs, composeArgs, service, name, info.ID, oldImgID, newImgID, cleanupOld); err == nil {
					res.Mode = "compose-self"
					res.Status = "updated"
					res.Message = fmt.Sprintf("已拉取新镜像并交由独立助手容器执行 Compose 自更新 (%s → %s)，面板将在数秒后自动恢复", firstNonEmpty(res.OldImageID, "?"), firstNonEmpty(res.NewImageID, "latest"))
					logLine(fmt.Sprintf("[%s] 独立 Compose 助手容器已启动，将在 2 秒后执行 force-recreate 并自动拉起新面板", name))
					return res
				}
			}
		}
		if err := m.launchDetachedSelfRecreateHelper(ctx, selfHelperImg, info, oldImgCfg, name, imageRef, oldImgID, newImgID, cleanupOld); err != nil {
			res.Mode = "recreate-self"
			res.Status = "error"
			res.Message = "启动 NetPulse 自更新助手容器失败：" + err.Error()
			logLine(fmt.Sprintf("[%s] %s", name, res.Message))
			return res
		}
		res.Mode = "recreate-self"
		res.Status = "updated"
		res.Message = fmt.Sprintf("已拉取新镜像并交由独立助手容器执行自更新重建 (%s → %s)，面板将在数秒后自动恢复", firstNonEmpty(res.OldImageID, "?"), firstNonEmpty(res.NewImageID, "latest"))
		logLine(fmt.Sprintf("[%s] 独立 Recreate 助手容器已启动，将在 2 秒后执行容器替换并自动拉起新面板", name))
		return res
	}

	// Step 3: Non-self Compose rebuild path.
	if canUseCompose {
		res.Mode = "compose"
		if composeViaHelper {
			res.Mode = "compose-helper"
		}
		logLine(fmt.Sprintf("[%s] 正在执行 docker compose up -d --force-recreate --no-deps %s ...", name, service))
		upArgs := append(append([]string{}, composeArgs...), "up", "-d", "--force-recreate", "--no-deps", service)
		upRes, upErr := m.runDockerCompose(ctx, nodeID, workDir, upArgs, composeViaHelper, localHelperImg, composeBindDirs, 3*time.Minute)
		logCmd(fmt.Sprintf("[%s] ", name), upRes.Stdout, upRes.Stderr)
		if upErr != nil || upRes.ExitCode != 0 {
			// If Compose stopped the container and failed before restarting it, try to recover the existing container.
			if curInfo, iErr := m.inspectContainerFull(ctx, nodeID, name); iErr == nil && !curInfo.State.Running && info.State.Running {
				logLine(fmt.Sprintf("[%s] Compose 失败后检测到容器处于停止状态，尝试拉起恢复...", name))
				_, _ = m.RunNodeBin(ctx, nodeID, "docker", []string{"start", curInfo.ID}, "", 30*time.Second)
			}
			errMsg := ""
			if upErr != nil {
				errMsg = upErr.Error()
			} else {
				errMsg = strings.TrimSpace(firstNonEmpty(upRes.Stderr, upRes.Stdout, "docker compose up 失败"))
			}
			res.Status = "error"
			res.Message = "Compose 重建失败：" + errMsg
			logLine(fmt.Sprintf("[%s] %s", name, res.Message))
			return res
		}

		verifyRef := name
		psArgs := append(append([]string{}, composeArgs...), "ps", "-a", "-q", service)
		if psRes, psErr := m.runDockerCompose(ctx, nodeID, workDir, psArgs, composeViaHelper, localHelperImg, composeBindDirs, 15*time.Second); psErr == nil && psRes.ExitCode == 0 {
			for _, line := range strings.Split(strings.TrimSpace(psRes.Stdout), "\n") {
				if cid := strings.TrimSpace(line); cid != "" {
					verifyRef = cid
					break
				}
			}
		}

		logLine(fmt.Sprintf("[%s] 正在校验新容器运行状态...", name))
		updatedInfo, running, statusDetail := m.verifyContainerRunning(ctx, nodeID, verifyRef)
		if updatedInfo.ID != "" {
			res.ID = updatedInfo.ID
			if res.NewImageID == "" {
				res.NewImageID = shortImageID(updatedInfo.Image)
			}
		}
		if !running {
			res.Status = "error"
			res.Message = "Compose 重建完成但容器未成功启动（" + statusDetail + "）"
			logLine(fmt.Sprintf("[%s] %s", name, res.Message))
			return res
		}
		if cleanupOld && oldImgID != "" && oldImgID != newImgID {
			logLine(fmt.Sprintf("[%s] 清理被替换的旧镜像 %s ...", name, shortImageID(oldImgID)))
			m.tryCleanupOldImage(ctx, nodeID, oldImgID, newImgID)
		}
		res.Status = "updated"
		res.Message = fmt.Sprintf("已通过 Compose 拉取镜像并重启容器 (%s → %s)", firstNonEmpty(res.OldImageID, "?"), firstNonEmpty(res.NewImageID, "latest"))
		logLine(fmt.Sprintf("[%s] 容器运行正常，%s", name, res.Message))
		return res
	}

	// Step 4: Standalone container rebuild (also fallback when Compose files are unavailable).
	res.Mode = "recreate"
	wasRunning := info.State.Running || info.State.Restarting
	// Compose-managed containers should always be started after rebuild (matching `docker compose up -d`).
	shouldStart := wasRunning || project != ""
	backupName := fmt.Sprintf("%s.netpulse-bak-%d", name, time.Now().Unix())
	createArgs := buildRecreateArgs(info, oldImgCfg, name, imageRef)

	if wasRunning {
		logLine(fmt.Sprintf("[%s] 正在停止旧容器...", name))
		if stopRes, sErr := m.RunNodeBin(ctx, nodeID, "docker", []string{"stop", "-t", "30", info.ID}, "", 60*time.Second); sErr != nil || stopRes.ExitCode != 0 {
			errMsg := ""
			if sErr != nil {
				errMsg = sErr.Error()
			} else {
				errMsg = strings.TrimSpace(firstNonEmpty(stopRes.Stderr, stopRes.Stdout, "docker stop 失败"))
			}
			res.Status = "error"
			res.Message = "停止旧容器失败，未执行替换：" + errMsg
			logLine(fmt.Sprintf("[%s] %s", name, res.Message))
			return res
		}
	}

	rollback := func(reason string, newID string) {
		logLine(fmt.Sprintf("[%s] %s，正在自动回滚恢复旧容器...", name, reason))
		if newID != "" {
			_, _ = m.RunNodeBin(ctx, nodeID, "docker", []string{"rm", "-f", newID}, "", 20*time.Second)
		}
		_, _ = m.RunNodeBin(ctx, nodeID, "docker", []string{"rename", backupName, name}, "", 15*time.Second)
		if wasRunning {
			_, _ = m.RunNodeBin(ctx, nodeID, "docker", []string{"start", name}, "", 30*time.Second)
		}
		res.Status = "error"
		res.Message = reason + "（已自动回滚并恢复旧容器）"
		logLine(fmt.Sprintf("[%s] 已回滚至旧容器 %s", name, name))
	}

	logLine(fmt.Sprintf("[%s] 备份旧容器为 %s 并创建新容器...", name, backupName))
	if renRes, rErr := m.RunNodeBin(ctx, nodeID, "docker", []string{"rename", info.ID, backupName}, "", 15*time.Second); rErr != nil || renRes.ExitCode != 0 {
		if wasRunning {
			_, _ = m.RunNodeBin(ctx, nodeID, "docker", []string{"start", info.ID}, "", 30*time.Second)
		}
		errMsg := ""
		if rErr != nil {
			errMsg = rErr.Error()
		} else {
			errMsg = strings.TrimSpace(firstNonEmpty(renRes.Stderr, renRes.Stdout, "docker rename 失败"))
		}
		res.Status = "error"
		res.Message = "重命名旧容器失败，已尝试恢复运行：" + errMsg
		logLine(fmt.Sprintf("[%s] %s", name, res.Message))
		return res
	}

	createRes, cErr := m.RunNodeBin(ctx, nodeID, "docker", createArgs, "", 60*time.Second)
	if cErr != nil || createRes.ExitCode != 0 {
		errMsg := ""
		if cErr != nil {
			errMsg = cErr.Error()
		} else {
			errMsg = strings.TrimSpace(firstNonEmpty(createRes.Stderr, createRes.Stdout, "docker create 失败"))
		}
		rollback("重建容器失败："+errMsg, "")
		return res
	}

	newID := strings.TrimSpace(createRes.Stdout)
	if newID == "" {
		newID = name
	}

	// Reconnect any additional networks beyond the primary NetworkMode.
	for _, connArgs := range buildExtraNetworkConnectCommands(info, name, newID) {
		_, _ = m.RunNodeBin(ctx, nodeID, "docker", connArgs, "", 15*time.Second)
	}

	if shouldStart {
		logLine(fmt.Sprintf("[%s] 正在启动新容器并校验运行状态...", name))
		if stRes, stErr := m.RunNodeBin(ctx, nodeID, "docker", []string{"start", newID}, "", 45*time.Second); stErr != nil || stRes.ExitCode != 0 {
			errMsg := ""
			if stErr != nil {
				errMsg = stErr.Error()
			} else {
				errMsg = strings.TrimSpace(firstNonEmpty(stRes.Stderr, stRes.Stdout, "docker start 失败"))
			}
			rollback("启动新容器失败："+errMsg, newID)
			return res
		}
		updatedInfo, running, statusDetail := m.verifyContainerRunning(ctx, nodeID, newID)
		if !running {
			rollback("新容器启动后未保持运行（"+statusDetail+"）", newID)
			return res
		}
		if updatedInfo.ID != "" {
			newID = updatedInfo.ID
		}
	}

	// Remove backup container after new container is created & verified running.
	_, _ = m.RunNodeBin(ctx, nodeID, "docker", []string{"rm", "-f", backupName}, "", 30*time.Second)

	if cleanupOld && oldImgID != "" && oldImgID != newImgID {
		logLine(fmt.Sprintf("[%s] 清理被替换的旧镜像 %s ...", name, shortImageID(oldImgID)))
		m.tryCleanupOldImage(ctx, nodeID, oldImgID, newImgID)
	}

	res.ID = newID
	res.Status = "updated"
	res.Message = fmt.Sprintf("已拉取新镜像并完成容器重建 (%s → %s)", firstNonEmpty(res.OldImageID, "?"), firstNonEmpty(res.NewImageID, "latest"))
	logLine(fmt.Sprintf("[%s] 容器运行正常，%s", name, res.Message))
	return res
}

// AutoUpdateReport summarizes a node-level container auto-update run.
type AutoUpdateReport struct {
	NodeID   string                        `json:"nodeId"`
	Checked  int                           `json:"checked"`
	Updated  int                           `json:"updated"`
	UpToDate int                           `json:"upToDate"`
	Skipped  int                           `json:"skipped"`
	Errors   int                           `json:"errors"`
	Status   string                        `json:"status"` // success | partial | error | skipped
	Message  string                        `json:"message"`
	Results  []store.PanelAutoUpdateResult `json:"results"`
	Config   store.PanelAutoUpdateConfig   `json:"autoUpdateConfig"`
}

// orderTargetsSelfLast ensures NetPulse itself is updated after all other containers in the same batch.
func (m *Manager) orderTargetsSelfLast(ctx context.Context, nodeID string, targets []string) []string {
	if len(targets) <= 1 || !IsLocalNode(nodeID) || !isRunningInContainer() {
		return targets
	}
	selfID := m.selfContainerFullID(ctx)
	if selfID == "" {
		return targets
	}
	var normal, selfTargets []string
	for _, t := range targets {
		if info, err := m.inspectContainerFull(ctx, nodeID, t); err == nil && (info.ID == selfID || strings.HasPrefix(info.ID, selfID)) {
			selfTargets = append(selfTargets, t)
			continue
		}
		normal = append(normal, t)
	}
	return append(normal, selfTargets...)
}

// StartNodeAutoUpdateAsync acquires the node lock, initializes live progress state, and runs the auto-update
// task in a background goroutine so the UI can immediately stream progress and logs via polling.
func (m *Manager) StartNodeAutoUpdateAsync(nodeID string, targetIDs []string, onlyIfChanged *bool, cleanupOld *bool, onDone func(AutoUpdateReport)) (AutoUpdateLiveState, error) {
	mu := getNodeAutoUpdateLock(nodeID)
	if !mu.TryLock() {
		return m.GetNodeAutoUpdateStatus(nodeID), errors.New("该节点正在执行容器自动更新任务，请稍候重试")
	}

	prefs := m.store.GetContainerPrefs(nodeID)
	targets := targetIDs
	if len(targets) == 0 {
		targets = prefs.AutoUpdate
	}
	tracker := getNodeAutoUpdateTracker(nodeID)
	strategyLabel := "仅镜像变化时重建"
	if onlyIfChanged != nil && !*onlyIfChanged {
		strategyLabel = "强制重建"
	} else if onlyIfChanged == nil && !prefs.AutoUpdateConfig.OnlyIfChanged {
		strategyLabel = "强制重建"
	}
	tracker.start(len(targets), fmt.Sprintf("开始容器自动更新任务（目标 %d 个，策略：%s）", len(targets), strategyLabel))
	initialSnapshot := tracker.snapshot()

	go func() {
		report := m.executeNodeAutoUpdate(context.Background(), mu, tracker, nodeID, targets, onlyIfChanged, cleanupOld)
		if onDone != nil {
			onDone(report)
		}
	}()

	return initialSnapshot, nil
}

// RunNodeAutoUpdate pulls images and rebuilds configured containers on a node, persisting last-run telemetry.
func (m *Manager) RunNodeAutoUpdate(ctx context.Context, nodeID string, targetIDs []string, onlyIfChanged *bool, cleanupOld *bool) (AutoUpdateReport, error) {
	mu := getNodeAutoUpdateLock(nodeID)
	if !mu.TryLock() {
		return AutoUpdateReport{}, errors.New("该节点正在执行容器自动更新任务，请稍候重试")
	}
	prefs := m.store.GetContainerPrefs(nodeID)
	targets := targetIDs
	if len(targets) == 0 {
		targets = prefs.AutoUpdate
	}
	tracker := getNodeAutoUpdateTracker(nodeID)
	tracker.start(len(targets), fmt.Sprintf("开始容器自动更新任务（目标 %d 个）", len(targets)))
	return m.executeNodeAutoUpdate(ctx, mu, tracker, nodeID, targets, onlyIfChanged, cleanupOld), nil
}

func (m *Manager) executeNodeAutoUpdate(ctx context.Context, mu *sync.Mutex, tracker *autoUpdateLiveTracker, nodeID string, targets []string, onlyIfChanged *bool, cleanupOld *bool) AutoUpdateReport {
	defer mu.Unlock()

	// Decouple from caller HTTP request cancellation so browser closes or reverse-proxy timeouts
	// never abort an in-progress stop/recreate/start sequence mid-flight.
	runCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 30*time.Minute)
	defer cancel()

	prefs := m.store.GetContainerPrefs(nodeID)
	cfg := prefs.AutoUpdateConfig
	if strings.TrimSpace(cfg.CronExpression) == "" {
		cfg = store.DefaultPanelAutoUpdateConfig()
	}

	useOnlyIfChanged := cfg.OnlyIfChanged
	if onlyIfChanged != nil {
		useOnlyIfChanged = *onlyIfChanged
	}
	useCleanupOld := cfg.CleanupOld
	if cleanupOld != nil {
		useCleanupOld = *cleanupOld
	}

	tracker.setTotal(len(targets))

	report := AutoUpdateReport{
		NodeID:  nodeID,
		Checked: len(targets),
		Results: make([]store.PanelAutoUpdateResult, 0, len(targets)),
	}

	if len(targets) == 0 {
		report.Status = "skipped"
		report.Message = "当前暂无开启自动更新的容器"
		cfg.LastRunAt = time.Now().UTC().Format(time.RFC3339)
		cfg.LastStatus = "skipped"
		cfg.LastSummary = report.Message
		cfg.LastResults = []store.PanelAutoUpdateResult{}
		_, _ = m.store.SaveContainerAutoUpdateConfig(nodeID, cfg)
		report.Config = cfg
		tracker.finish("completed", report.Message)
		return report
	}

	orderedTargets := m.orderTargetsSelfLast(runCtx, nodeID, targets)

	for idx, id := range orderedTargets {
		tracker.setCurrent(id)
		tracker.append(fmt.Sprintf("(%d/%d) 开始处理容器：%s", idx+1, len(orderedTargets), id))
		r := m.pullAndRebuildContainer(runCtx, nodeID, id, useOnlyIfChanged, useCleanupOld, tracker)
		report.Results = append(report.Results, r)
		tracker.recordResult(r)
		switch r.Status {
		case "updated":
			report.Updated++
		case "up_to_date":
			report.UpToDate++
		case "skipped":
			report.Skipped++
		case "error":
			report.Errors++
		}
	}

	switch {
	case report.Errors == 0:
		report.Status = "success"
	case report.Updated > 0 || report.UpToDate > 0:
		report.Status = "partial"
	default:
		report.Status = "error"
	}

	report.Message = fmt.Sprintf(
		"自动更新完成：共检查 %d 个容器，重建更新 %d 个，已是最新 %d 个，跳过 %d 个，失败 %d 个",
		report.Checked, report.Updated, report.UpToDate, report.Skipped, report.Errors,
	)

	cfg.LastRunAt = time.Now().UTC().Format(time.RFC3339)
	cfg.LastStatus = report.Status
	cfg.LastSummary = report.Message
	cfg.LastResults = report.Results
	_, _ = m.store.SaveContainerAutoUpdateConfig(nodeID, cfg)
	report.Config = cfg

	finishPhase := "completed"
	if report.Status == "error" {
		finishPhase = "error"
	}
	tracker.finish(finishPhase, report.Message)

	return report
}
