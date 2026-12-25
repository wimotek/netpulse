package panel

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/wimotek/netpulse/internal/store"
)

var nodeAutoUpdateLocks sync.Map // map[string]*sync.Mutex

func getNodeAutoUpdateLock(nodeID string) *sync.Mutex {
	key := strings.TrimSpace(nodeID)
	if key == "" {
		key = "local"
	}
	mu, _ := nodeAutoUpdateLocks.LoadOrStore(key, &sync.Mutex{})
	return mu.(*sync.Mutex)
}

type dockerInspectFull struct {
	ID      string `json:"Id"`
	Name    string `json:"Name"`
	Image   string `json:"Image"`
	Created string `json:"Created"`
	State   struct {
		Running bool   `json:"Running"`
		Status  string `json:"Status"`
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
		Binds           []string `json:"Binds"`
		NetworkMode     string   `json:"NetworkMode"`
		PortBindings    map[string][]struct {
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

func shortImageID(raw string) string {
	s := strings.TrimSpace(raw)
	s = strings.TrimPrefix(s, "sha256:")
	if len(s) > 12 {
		return s[:12]
	}
	return s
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

func (m *Manager) nodeFileExists(ctx context.Context, nodeID, filePath string) bool {
	res, err := m.RunNodeBin(ctx, nodeID, "test", []string{"-f", filePath}, "", 5*time.Second)
	return err == nil && res.ExitCode == 0
}

func cleanComposeConfigFiles(raw string) []string {
	var out []string
	for _, part := range strings.Split(raw, ",") {
		p := strings.TrimSpace(part)
		if p == "" || !strings.HasPrefix(p, "/") || strings.ContainsAny(p, "\x00\r\n") {
			continue
		}
		out = append(out, p)
	}
	return out
}

func buildRecreateArgs(info dockerInspectFull, name, imageRef string) []string {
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
	}

	if host := strings.TrimSpace(info.Config.Hostname); host != "" && !isHostNet && !isContainerNet && !strings.HasPrefix(info.ID, host) {
		args = append(args, "--hostname", host)
	}
	if user := strings.TrimSpace(info.Config.User); user != "" {
		args = append(args, "--user", user)
	}
	if wd := strings.TrimSpace(info.Config.WorkingDir); wd != "" {
		args = append(args, "--workdir", wd)
	}
	if info.HostConfig.Privileged {
		args = append(args, "--privileged")
	}
	if info.HostConfig.ReadonlyRootfs {
		args = append(args, "--read-only")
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

	for _, env := range info.Config.Env {
		if env == "" || strings.ContainsAny(env, "\x00\r\n") {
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
		args = append(args, "--label", k+"="+v)
	}

	if len(info.Config.Entrypoint) > 0 {
		args = append(args, "--entrypoint", info.Config.Entrypoint[0])
	}

	args = append(args, imageRef)
	if len(info.Config.Entrypoint) > 1 {
		args = append(args, info.Config.Entrypoint[1:]...)
	}
	if len(info.Config.Cmd) > 0 {
		args = append(args, info.Config.Cmd...)
	}
	return args
}

func (m *Manager) tryCleanupOldImage(ctx context.Context, nodeID, oldImageID, newImageID string) {
	if oldImageID == "" || oldImageID == newImageID {
		return
	}
	// Best-effort removal of replaced image (fails harmlessly if still referenced by another container).
	_, _ = m.RunNodeBin(ctx, nodeID, "docker", []string{"rmi", oldImageID}, "", 30*time.Second)
}

// PullAndRebuildContainer pulls the latest image for a container and rebuilds/recreates it.
// Compose-managed containers use `docker compose up -d --force-recreate --no-deps` when compose files exist on the node;
// otherwise it safely falls back to `docker inspect` -> `stop` -> `rename` -> `create` -> `start` with automatic rollback.
func (m *Manager) PullAndRebuildContainer(ctx context.Context, nodeID, containerIDOrName string, onlyIfChanged, cleanupOld bool) store.PanelAutoUpdateResult {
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

	if imageRef == "" {
		res.Status = "skipped"
		res.Message = "容器未记录镜像引用，已跳过"
		return res
	}
	if strings.Contains(imageRef, "@sha256:") {
		res.Status = "skipped"
		res.Message = "镜像已固定为 digest 版本，跳过自动更新"
		return res
	}
	if _, err := ValidateImageRef(imageRef); err != nil {
		res.Status = "skipped"
		res.Message = "无效镜像引用：" + err.Error()
		return res
	}

	// Check if managed by Docker Compose and compose file is reachable on the target node.
	labels := info.Config.Labels
	project := strings.TrimSpace(labels["com.docker.compose.project"])
	workDir := strings.TrimSpace(labels["com.docker.compose.project.working_dir"])
	service := strings.TrimSpace(labels["com.docker.compose.service"])
	configFiles := cleanComposeConfigFiles(labels["com.docker.compose.project.config_files"])

	canUseCompose := project != "" && service != "" && workDir != "" && len(configFiles) > 0 && m.nodeFileExists(ctx, nodeID, configFiles[0])
	if canUseCompose {
		if _, err := ValidateStackName(project); err != nil {
			canUseCompose = false
		}
		if _, err := ValidateContainerID(service); err != nil {
			canUseCompose = false
		}
	}

	if canUseCompose {
		res.Mode = "compose"
		composeArgs := []string{"compose", "-p", project}
		for _, f := range configFiles {
			composeArgs = append(composeArgs, "-f", f)
		}

		pullArgs := append(append([]string{}, composeArgs...), "pull", service)
		pullRes, pullErr := m.RunNodeBin(ctx, nodeID, "docker", pullArgs, workDir, 5*time.Minute)
		if pullErr != nil || pullRes.ExitCode != 0 {
			// Fallback to direct `docker pull <imageRef>` in case compose pull failed due to env vars.
			if _, directErr := m.PullImage(ctx, nodeID, imageRef); directErr != nil {
				res.Status = "error"
				res.Message = "拉取镜像失败：" + directErr.Error()
				return res
			}
		}

		newImgID, _ := m.inspectImageID(ctx, nodeID, imageRef)
		if newImgID != "" {
			res.NewImageID = shortImageID(newImgID)
		}
		if onlyIfChanged && oldImgID != "" && newImgID != "" && oldImgID == newImgID {
			res.Status = "up_to_date"
			res.Message = fmt.Sprintf("镜像已是最新版本 (%s)，无需重建", shortImageID(newImgID))
			return res
		}

		upArgs := append(append([]string{}, composeArgs...), "up", "-d", "--force-recreate", "--no-deps", service)
		upRes, upErr := m.RunNodeBin(ctx, nodeID, "docker", upArgs, workDir, 3*time.Minute)
		if upErr != nil {
			res.Status = "error"
			res.Message = "Compose 重建失败：" + upErr.Error()
			return res
		}
		if upRes.ExitCode != 0 {
			res.Status = "error"
			res.Message = "Compose 重建失败：" + strings.TrimSpace(firstNonEmpty(upRes.Stderr, upRes.Stdout, "docker compose up 失败"))
			return res
		}
		if updatedInfo, iErr := m.inspectContainerFull(ctx, nodeID, name); iErr == nil {
			res.ID = updatedInfo.ID
			if res.NewImageID == "" {
				res.NewImageID = shortImageID(updatedInfo.Image)
			}
		}
		if cleanupOld {
			m.tryCleanupOldImage(ctx, nodeID, oldImgID, newImgID)
		}
		res.Status = "updated"
		res.Message = fmt.Sprintf("已通过 Compose 拉取镜像并重建容器 (%s → %s)", firstNonEmpty(res.OldImageID, "?"), firstNonEmpty(res.NewImageID, "latest"))
		return res
	}

	// Standalone container rebuild (also used as fallback when host Compose files are outside NetPulse's filesystem).
	res.Mode = "recreate"
	if _, pullErr := m.PullImage(ctx, nodeID, imageRef); pullErr != nil {
		res.Status = "error"
		res.Message = "拉取镜像失败：" + pullErr.Error()
		return res
	}

	newImgID, _ := m.inspectImageID(ctx, nodeID, imageRef)
	if newImgID != "" {
		res.NewImageID = shortImageID(newImgID)
	}
	if onlyIfChanged && oldImgID != "" && newImgID != "" && oldImgID == newImgID {
		res.Status = "up_to_date"
		res.Message = fmt.Sprintf("镜像已是最新版本 (%s)，无需重建", shortImageID(newImgID))
		return res
	}

	wasRunning := info.State.Running
	backupName := fmt.Sprintf("%s.netpulse-bak-%d", name, time.Now().Unix())
	createArgs := buildRecreateArgs(info, name, imageRef)

	if wasRunning {
		if stopRes, sErr := m.RunNodeBin(ctx, nodeID, "docker", []string{"stop", "-t", "30", info.ID}, "", 60*time.Second); sErr != nil || stopRes.ExitCode != 0 {
			errMsg := ""
			if sErr != nil {
				errMsg = sErr.Error()
			} else {
				errMsg = strings.TrimSpace(firstNonEmpty(stopRes.Stderr, stopRes.Stdout, "docker stop 失败"))
			}
			res.Status = "error"
			res.Message = "停止旧容器失败，未执行替换：" + errMsg
			return res
		}
	}

	rollback := func(reason string, newID string) {
		if newID != "" {
			_, _ = m.RunNodeBin(ctx, nodeID, "docker", []string{"rm", "-f", newID}, "", 20*time.Second)
		}
		_, _ = m.RunNodeBin(ctx, nodeID, "docker", []string{"rename", backupName, name}, "", 15*time.Second)
		if wasRunning {
			_, _ = m.RunNodeBin(ctx, nodeID, "docker", []string{"start", name}, "", 30*time.Second)
		}
		res.Status = "error"
		res.Message = reason + "（已自动回滚并恢复旧容器）"
	}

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
	primaryNet := strings.TrimSpace(info.HostConfig.NetworkMode)
	if primaryNet != "host" && primaryNet != "none" && !strings.HasPrefix(primaryNet, "container:") {
		netNames := make([]string, 0, len(info.NetworkSettings.Networks))
		for n := range info.NetworkSettings.Networks {
			netNames = append(netNames, n)
		}
		sort.Strings(netNames)
		for _, n := range netNames {
			if n == "" || n == primaryNet || (primaryNet == "default" && n == "bridge") || (primaryNet == "" && n == "bridge") {
				continue
			}
			connArgs := []string{"network", "connect"}
			if netCfg, ok := info.NetworkSettings.Networks[n]; ok {
				for _, alias := range netCfg.Aliases {
					ta := strings.TrimSpace(alias)
					if ta != "" && !strings.HasPrefix(info.ID, ta) && ta != name {
						connArgs = append(connArgs, "--alias", ta)
					}
				}
			}
			connArgs = append(connArgs, n, newID)
			_, _ = m.RunNodeBin(ctx, nodeID, "docker", connArgs, "", 15*time.Second)
		}
	}

	if wasRunning {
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
	}

	// Remove backup container after new container is created & started successfully.
	_, _ = m.RunNodeBin(ctx, nodeID, "docker", []string{"rm", "-f", backupName}, "", 30*time.Second)

	if cleanupOld {
		m.tryCleanupOldImage(ctx, nodeID, oldImgID, newImgID)
	}

	res.ID = newID
	res.Status = "updated"
	res.Message = fmt.Sprintf("已拉取新镜像并完成容器重建 (%s → %s)", firstNonEmpty(res.OldImageID, "?"), firstNonEmpty(res.NewImageID, "latest"))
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

// RunNodeAutoUpdate pulls images and rebuilds configured containers on a node, persisting last-run telemetry.
func (m *Manager) RunNodeAutoUpdate(ctx context.Context, nodeID string, targetIDs []string, onlyIfChanged *bool, cleanupOld *bool) (AutoUpdateReport, error) {
	mu := getNodeAutoUpdateLock(nodeID)
	if !mu.TryLock() {
		return AutoUpdateReport{}, errors.New("该节点正在执行容器自动更新任务，请稍候重试")
	}
	defer mu.Unlock()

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

	targets := targetIDs
	if len(targets) == 0 {
		targets = prefs.AutoUpdate
	}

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
		return report, nil
	}

	for _, id := range targets {
		r := m.PullAndRebuildContainer(ctx, nodeID, id, useOnlyIfChanged, useCleanupOld)
		report.Results = append(report.Results, r)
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

	return report, nil
}
