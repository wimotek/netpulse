package panel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/store"
)

// =========================================================================
// Docker Containers, Images, Volumes, Networks & Compose Stacks
// =========================================================================

// ListContainers lists Docker containers on a local or remote node.
func (m *Manager) ListContainers(ctx context.Context, nodeID string, all bool) ([]DockerContainer, error) {
	args := []string{"ps", "--format", "{{json .}}"}
	if all {
		args = []string{"ps", "-a", "--format", "{{json .}}"}
	}
	res, err := m.RunNodeBin(ctx, nodeID, "docker", args, "", 20*time.Second)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "docker ps 失败")))
	}
	out := make([]DockerContainer, 0)
	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var raw struct {
			ID        string `json:"ID"`
			Names     string `json:"Names"`
			Image     string `json:"Image"`
			Status    string `json:"Status"`
			State     string `json:"State"`
			Ports     string `json:"Ports"`
			CreatedAt string `json:"CreatedAt"`
			Networks  string `json:"Networks"`
		}
		if json.Unmarshal([]byte(line), &raw) != nil {
			continue
		}
		shortID := raw.ID
		if len(shortID) > 12 {
			shortID = shortID[:12]
		}
		var nets []string
		for _, n := range strings.Split(raw.Networks, ",") {
			if tn := strings.TrimSpace(n); tn != "" {
				nets = append(nets, tn)
			}
		}
		if nets == nil {
			nets = []string{}
		}
		out = append(out, DockerContainer{
			ID:        raw.ID,
			ShortID:   shortID,
			Name:      strings.TrimPrefix(strings.TrimSpace(raw.Names), "/"),
			Image:     raw.Image,
			Status:    raw.Status,
			State:     strings.ToLower(raw.State),
			Ports:     raw.Ports,
			CreatedAt: raw.CreatedAt,
			Networks:  nets,
		})
	}
	return out, nil
}

// CreateContainerInput specifies validated parameters for docker run -d.
type CreateContainerInput struct {
	Name          string   `json:"name"`
	Image         string   `json:"image"`
	RestartPolicy string   `json:"restartPolicy"`
	Network       string   `json:"network"`
	Ports         []string `json:"ports"`
	Volumes       []string `json:"volumes"`
	Envs          []string `json:"envs"`
	Command       string   `json:"command"`
}

// CreateContainer launches a new detached Docker container with strict argument validation.
func (m *Manager) CreateContainer(ctx context.Context, nodeID string, input CreateContainerInput) (string, error) {
	image, err := ValidateImageRef(input.Image)
	if err != nil {
		return "", err
	}
	args := []string{"run", "-d"}
	if strings.TrimSpace(input.Name) != "" {
		name, err := ValidateContainerID(input.Name)
		if err != nil {
			return "", errors.New("容器名称格式无效")
		}
		args = append(args, "--name", name)
	}
	switch input.RestartPolicy {
	case "no", "always", "unless-stopped", "on-failure":
		args = append(args, "--restart", input.RestartPolicy)
	case "":
		args = append(args, "--restart", "unless-stopped")
	default:
		return "", errors.New("无效的重启策略")
	}
	if netName := strings.TrimSpace(input.Network); netName != "" {
		if _, err := ValidateContainerID(netName); err != nil {
			return "", errors.New("网络名称格式无效")
		}
		args = append(args, "--network", netName)
	}
	for _, p := range input.Ports {
		tp := strings.TrimSpace(p)
		if tp == "" {
			continue
		}
		if !rePortMapping.MatchString(tp) {
			return "", fmt.Errorf("无效的端口映射: %s", tp)
		}
		args = append(args, "-p", tp)
	}
	for _, v := range input.Volumes {
		tv := strings.TrimSpace(v)
		if tv == "" {
			continue
		}
		if strings.ContainsAny(tv, "\x00\r\n") || !strings.Contains(tv, ":") {
			return "", fmt.Errorf("无效的卷挂载映射: %s", tv)
		}
		args = append(args, "-v", tv)
	}
	for _, e := range input.Envs {
		te := strings.TrimSpace(e)
		if te == "" {
			continue
		}
		if strings.ContainsAny(te, "\x00\r\n") {
			return "", errors.New("环境变量包含非法控制字符")
		}
		key := strings.SplitN(te, "=", 2)[0]
		if !reEnvKey.MatchString(key) {
			return "", fmt.Errorf("无效的环境变量名: %s", key)
		}
		args = append(args, "-e", te)
	}
	args = append(args, image)
	if cmdStr := strings.TrimSpace(input.Command); cmdStr != "" {
		if strings.ContainsAny(cmdStr, "\x00\r\n") {
			return "", errors.New("启动命令包含非法换行字符")
		}
		args = append(args, strings.Fields(cmdStr)...)
	}

	res, err := m.RunNodeBin(ctx, nodeID, "docker", args, "", 120*time.Second)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "创建容器失败")))
	}
	return strings.TrimSpace(res.Stdout), nil
}

// ContainerAction runs start / stop / restart / pause / unpause / rm on a container.
func (m *Manager) ContainerAction(ctx context.Context, nodeID, containerID, action string) (string, error) {
	cid, err := ValidateContainerID(containerID)
	if err != nil {
		return "", err
	}
	var args []string
	switch action {
	case "start", "stop", "restart", "pause", "unpause":
		args = []string{action, cid}
	case "rm", "remove":
		args = []string{"rm", "-f", cid}
	default:
		return "", fmt.Errorf("不支持的容器操作: %s", action)
	}
	res, err := m.RunNodeBin(ctx, nodeID, "docker", args, "", 45*time.Second)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "容器操作失败")))
	}
	return strings.TrimSpace(firstNonEmpty(res.Stdout, res.Stderr, "OK")), nil
}

// GetContainerLogs fetches the last N lines of container logs.
func (m *Manager) GetContainerLogs(ctx context.Context, nodeID, containerID string, tail int) (string, error) {
	cid, err := ValidateContainerID(containerID)
	if err != nil {
		return "", err
	}
	if tail <= 0 {
		tail = 200
	}
	if tail > 2000 {
		tail = 2000
	}
	res, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"logs", "--tail", strconv.Itoa(tail), "--timestamps", cid}, "", 20*time.Second)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 && res.Stdout == "" && res.Stderr != "" {
		return "", errors.New(strings.TrimSpace(res.Stderr))
	}
	combined := res.Stdout
	if res.Stderr != "" {
		if combined != "" {
			combined += "\n"
		}
		combined += res.Stderr
	}
	return combined, nil
}

// InspectContainer returns parsed JSON from `docker inspect`.
func (m *Manager) InspectContainer(ctx context.Context, nodeID, containerID string) (any, error) {
	cid, err := ValidateContainerID(containerID)
	if err != nil {
		return nil, err
	}
	res, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"inspect", cid}, "", 15*time.Second)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "docker inspect 失败")))
	}
	var parsed []any
	if err := json.Unmarshal([]byte(res.Stdout), &parsed); err != nil {
		return res.Stdout, nil
	}
	if len(parsed) > 0 {
		return parsed[0], nil
	}
	return map[string]any{}, nil
}

// ListImages lists Docker images on a node.
func (m *Manager) ListImages(ctx context.Context, nodeID string) ([]DockerImage, error) {
	res, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"images", "--format", "{{json .}}"}, "", 20*time.Second)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "docker images 失败")))
	}
	out := make([]DockerImage, 0)
	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var raw struct {
			ID           string `json:"ID"`
			Repository   string `json:"Repository"`
			Tag          string `json:"Tag"`
			Size         string `json:"Size"`
			CreatedSince string `json:"CreatedSince"`
			CreatedAt    string `json:"CreatedAt"`
		}
		if json.Unmarshal([]byte(line), &raw) != nil {
			continue
		}
		out = append(out, DockerImage{
			ID:         raw.ID,
			Repository: raw.Repository,
			Tag:        raw.Tag,
			Size:       raw.Size,
			Created:    firstNonEmpty(raw.CreatedSince, raw.CreatedAt),
		})
	}
	return out, nil
}

// PullImage pulls a Docker image by validated reference.
func (m *Manager) PullImage(ctx context.Context, nodeID, image string) (string, error) {
	ref, err := ValidateImageRef(image)
	if err != nil {
		return "", err
	}
	res, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"pull", ref}, "", 5*time.Minute)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "拉取镜像失败")))
	}
	return strings.TrimSpace(firstNonEmpty(res.Stdout, res.Stderr, "拉取完成")), nil
}

// RemoveImage deletes a Docker image by ID or ref.
func (m *Manager) RemoveImage(ctx context.Context, nodeID, imageID string, force bool) (string, error) {
	ref, err := ValidateImageRef(imageID)
	if err != nil {
		return "", err
	}
	args := []string{"rmi"}
	if force {
		args = append(args, "-f")
	}
	args = append(args, ref)
	res, err := m.RunNodeBin(ctx, nodeID, "docker", args, "", 30*time.Second)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "删除镜像失败")))
	}
	return strings.TrimSpace(firstNonEmpty(res.Stdout, "已删除")), nil
}

// ListVolumes lists Docker volumes on a node.
func (m *Manager) ListVolumes(ctx context.Context, nodeID string) ([]DockerVolume, error) {
	res, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"volume", "ls", "--format", "{{json .}}"}, "", 15*time.Second)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "docker volume ls 失败")))
	}
	out := make([]DockerVolume, 0)
	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var raw struct {
			Name       string `json:"Name"`
			Driver     string `json:"Driver"`
			Mountpoint string `json:"Mountpoint"`
		}
		if json.Unmarshal([]byte(line), &raw) != nil {
			continue
		}
		out = append(out, DockerVolume{
			Name:       raw.Name,
			Driver:     raw.Driver,
			Mountpoint: raw.Mountpoint,
		})
	}
	return out, nil
}

// ListNetworks lists Docker networks on a node.
func (m *Manager) ListNetworks(ctx context.Context, nodeID string) ([]DockerNetwork, error) {
	res, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"network", "ls", "--format", "{{json .}}"}, "", 15*time.Second)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "docker network ls 失败")))
	}
	out := make([]DockerNetwork, 0)
	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		var raw struct {
			ID     string `json:"ID"`
			Name   string `json:"Name"`
			Driver string `json:"Driver"`
			Scope  string `json:"Scope"`
		}
		if json.Unmarshal([]byte(line), &raw) != nil {
			continue
		}
		out = append(out, DockerNetwork{
			ID:     raw.ID,
			Name:   raw.Name,
			Driver: raw.Driver,
			Scope:  raw.Scope,
		})
	}
	return out, nil
}

// DetectedComposeStack describes a Compose project discovered from running or stopped Docker container labels.
type DetectedComposeStack struct {
	Name        string   `json:"name"`
	WorkDir     string   `json:"workDir"`
	ComposeFile string   `json:"composeFile"`
	Services    []string `json:"services"`
	Containers  []string `json:"containers"`
	Running     int      `json:"running"`
	Total       int      `json:"total"`
	Status      string   `json:"status"` // running | partial | stopped
	Readable    bool     `json:"readable"`
	Imported    bool     `json:"imported"`
	StackID     string   `json:"stackId,omitempty"`
	IsSelf      bool     `json:"isSelf,omitempty"`
}

func resolveStackComposeFile(stack store.PanelComposeStack) (string, error) {
	cleanDir, err := SanitizePosixPath(stack.WorkDir)
	if err != nil {
		return "", err
	}
	rawFile := strings.TrimSpace(stack.ComposeFile)
	if rawFile == "" {
		return path.Join(cleanDir, "docker-compose.yml"), nil
	}
	if !strings.HasPrefix(rawFile, "/") {
		rawFile = path.Join(cleanDir, rawFile)
	}
	cleanFile, err := SanitizePosixPath(rawFile)
	if err != nil {
		return "", err
	}
	if cleanFile != cleanDir && !strings.HasPrefix(cleanFile, cleanDir+"/") {
		return "", errors.New("Compose 文件路径必须位于工作目录内")
	}
	return cleanFile, nil
}

// DetectComposeStacks inspects containers on the target node and groups Compose projects via com.docker.compose.* labels.
func (m *Manager) DetectComposeStacks(ctx context.Context, nodeID string) ([]DetectedComposeStack, error) {
	if strings.TrimSpace(nodeID) == "" {
		nodeID = "local"
	}
	res, err := m.RunNodeBin(ctx, nodeID, "docker", []string{"ps", "-a", "--format", "{{.ID}}"}, "", 20*time.Second)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "docker ps 失败")))
	}
	ids := make([]string, 0)
	for _, line := range strings.Split(strings.TrimSpace(res.Stdout), "\n") {
		id := strings.TrimSpace(line)
		if id == "" {
			continue
		}
		if _, err := ValidateContainerID(id); err != nil {
			continue
		}
		ids = append(ids, id)
	}
	if len(ids) == 0 {
		return []DetectedComposeStack{}, nil
	}

	inspectArgs := append([]string{"inspect"}, ids...)
	insRes, err := m.RunNodeBin(ctx, nodeID, "docker", inspectArgs, "", 25*time.Second)
	if err != nil {
		return nil, err
	}
	if insRes.ExitCode != 0 {
		return nil, errors.New(strings.TrimSpace(firstNonEmpty(insRes.Stderr, insRes.Stdout, "docker inspect 失败")))
	}
	var items []struct {
		ID    string `json:"Id"`
		Name  string `json:"Name"`
		State struct {
			Status  string `json:"Status"`
			Running bool   `json:"Running"`
		} `json:"State"`
		Config struct {
			Labels map[string]string `json:"Labels"`
			Image  string            `json:"Image"`
		} `json:"Config"`
	}
	if err := json.Unmarshal([]byte(insRes.Stdout), &items); err != nil {
		return nil, fmt.Errorf("解析容器信息失败: %w", err)
	}

	existing := m.store.ListPanelStacks(nodeID)
	existingByKey := make(map[string]store.PanelComposeStack, len(existing)*2)
	for _, st := range existing {
		existingByKey[st.Name+"|"+st.WorkDir] = st
		existingByKey[st.Name] = st
	}

	type acc struct {
		item        DetectedComposeStack
		serviceSeen map[string]bool
	}
	grouped := make(map[string]*acc)
	order := make([]string, 0)

	for _, c := range items {
		labels := c.Config.Labels
		if strings.EqualFold(strings.TrimSpace(labels["com.docker.compose.oneoff"]), "true") {
			continue
		}
		project := strings.TrimSpace(labels["com.docker.compose.project"])
		workDir := strings.TrimSpace(labels["com.docker.compose.project.working_dir"])
		if project == "" || workDir == "" {
			continue
		}
		cleanProject, err := ValidateStackName(project)
		if err != nil {
			continue
		}
		cleanDir, err := SanitizePosixPath(workDir)
		if err != nil {
			continue
		}
		configFiles := cleanComposeConfigFiles(labels["com.docker.compose.project.config_files"])
		composeFile := path.Join(cleanDir, "docker-compose.yml")
		if len(configFiles) > 0 {
			composeFile = configFiles[0]
		}
		service := strings.TrimSpace(labels["com.docker.compose.service"])
		cName := strings.TrimPrefix(strings.TrimSpace(c.Name), "/")

		key := cleanProject + "|" + cleanDir
		entry, ok := grouped[key]
		if !ok {
			entry = &acc{
				item: DetectedComposeStack{
					Name:        cleanProject,
					WorkDir:     cleanDir,
					ComposeFile: composeFile,
					Services:    []string{},
					Containers:  []string{},
				},
				serviceSeen: make(map[string]bool),
			}
			grouped[key] = entry
			order = append(order, key)
		}
		if service != "" && !entry.serviceSeen[service] {
			entry.serviceSeen[service] = true
			entry.item.Services = append(entry.item.Services, service)
		}
		if cName != "" {
			entry.item.Containers = append(entry.item.Containers, cName)
		}
		entry.item.Total++
		if c.State.Running || strings.EqualFold(c.State.Status, "running") {
			entry.item.Running++
		}
		lowerName := strings.ToLower(cName)
		lowerImg := strings.ToLower(c.Config.Image)
		lowerSvc := strings.ToLower(service)
		if lowerName == "netpulse" || lowerSvc == "netpulse" || strings.Contains(lowerImg, "netpulse") {
			entry.item.IsSelf = true
		}
	}

	out := make([]DetectedComposeStack, 0, len(order))
	for _, key := range order {
		d := grouped[key].item
		switch {
		case d.Running == d.Total && d.Total > 0:
			d.Status = "running"
		case d.Running > 0:
			d.Status = "partial"
		default:
			d.Status = "stopped"
		}
		d.Readable = m.nodeFileExists(ctx, nodeID, d.ComposeFile)
		if st, ok := existingByKey[key]; ok {
			d.Imported = true
			d.StackID = st.ID
		} else if st, ok := existingByKey[d.Name]; ok && st.WorkDir == d.WorkDir {
			d.Imported = true
			d.StackID = st.ID
		}
		out = append(out, d)
	}
	return out, nil
}

// ImportComposeStack registers an existing docker-compose.yml / compose.yaml on disk into NetPulse without overwriting it.
func (m *Manager) ImportComposeStack(ctx context.Context, nodeID, name, workDir, composeFile string) (store.PanelComposeStack, error) {
	if strings.TrimSpace(nodeID) == "" {
		nodeID = "local"
	}
	rawFile := strings.TrimSpace(composeFile)
	rawDir := strings.TrimSpace(workDir)
	if rawDir == "" && rawFile != "" {
		rawDir = path.Dir(rawFile)
	}
	cleanDir, err := SanitizePosixPath(rawDir)
	if err != nil {
		return store.PanelComposeStack{}, errors.New("请提供有效的 Compose 工作目录")
	}
	if isProtectedSystemPath(cleanDir) {
		return store.PanelComposeStack{}, errors.New("不允许从系统受保护目录导入 Stack")
	}
	if rawFile == "" {
		candidates := []string{"docker-compose.yml", "docker-compose.yaml", "compose.yml", "compose.yaml"}
		for _, c := range candidates {
			p := path.Join(cleanDir, c)
			if m.nodeFileExists(ctx, nodeID, p) {
				rawFile = p
				break
			}
		}
		if rawFile == "" {
			return store.PanelComposeStack{}, fmt.Errorf("目录 %s 下未找到 docker-compose.yml 或 compose.yaml", cleanDir)
		}
	} else if !strings.HasPrefix(rawFile, "/") {
		rawFile = path.Join(cleanDir, rawFile)
	}
	cleanFile, err := SanitizePosixPath(rawFile)
	if err != nil {
		return store.PanelComposeStack{}, err
	}
	if cleanFile != cleanDir && !strings.HasPrefix(cleanFile, cleanDir+"/") {
		return store.PanelComposeStack{}, errors.New("Compose 文件路径必须位于工作目录内")
	}

	rawName := strings.TrimSpace(name)
	if rawName == "" {
		rawName = path.Base(cleanDir)
	}
	cleanName, err := ValidateStackName(rawName)
	if err != nil {
		return store.PanelComposeStack{}, err
	}

	_, content, _, err := m.ReadFile(ctx, nodeID, cleanFile)
	if err != nil {
		return store.PanelComposeStack{}, fmt.Errorf("读取 Compose 文件失败（请确认容器已挂载宿主机该目录）: %w", err)
	}
	if strings.TrimSpace(content) == "" {
		return store.PanelComposeStack{}, errors.New("Compose 文件内容为空")
	}

	// Reuse existing ID if the same project+dir is already tracked.
	existingID := ""
	for _, st := range m.store.ListPanelStacks(nodeID) {
		if st.Name == cleanName && st.WorkDir == cleanDir {
			existingID = st.ID
			break
		}
	}
	stack := store.PanelComposeStack{
		ID:          existingID,
		Name:        cleanName,
		NodeID:      nodeID,
		WorkDir:     cleanDir,
		ComposeFile: cleanFile,
		ComposeYaml: content,
		LastStatus:  "running",
	}
	return m.store.UpsertPanelStack(stack)
}

// SaveComposeStack writes docker-compose.yml onto the target node and persists metadata in state.json.
func (m *Manager) SaveComposeStack(ctx context.Context, id, nodeID, name, workDir, composeYaml string, deployNow bool) (store.PanelComposeStack, string, error) {
	return m.SaveComposeStackWithFile(ctx, id, nodeID, name, workDir, "", composeYaml, deployNow)
}

// SaveComposeStackWithFile writes the compose YAML file (supporting custom filenames like compose.yaml) and persists metadata.
func (m *Manager) SaveComposeStackWithFile(ctx context.Context, id, nodeID, name, workDir, composeFile, composeYaml string, deployNow bool) (store.PanelComposeStack, string, error) {
	cleanName, err := ValidateStackName(name)
	if err != nil {
		return store.PanelComposeStack{}, "", err
	}
	if strings.TrimSpace(composeYaml) == "" {
		return store.PanelComposeStack{}, "", errors.New("docker-compose.yml 内容不能为空")
	}
	if strings.TrimSpace(nodeID) == "" {
		nodeID = "local"
	}
	if strings.TrimSpace(workDir) == "" {
		workDir = path.Join(configuredDataDir(), "stacks", cleanName)
	}
	cleanDir, err := SanitizePosixPath(workDir)
	if err != nil {
		return store.PanelComposeStack{}, "", err
	}
	if isProtectedSystemPath(cleanDir) {
		return store.PanelComposeStack{}, "", errors.New("不允许在系统受保护目录中创建 Stack")
	}

	targetFile := strings.TrimSpace(composeFile)
	if targetFile == "" && id != "" {
		if existing, ok := m.store.GetPanelStack(id); ok && existing.ComposeFile != "" {
			targetFile = existing.ComposeFile
		}
	}
	if targetFile == "" {
		targetFile = path.Join(cleanDir, "docker-compose.yml")
	} else if !strings.HasPrefix(targetFile, "/") {
		targetFile = path.Join(cleanDir, targetFile)
	}
	cleanFile, err := SanitizePosixPath(targetFile)
	if err != nil {
		return store.PanelComposeStack{}, "", err
	}
	if cleanFile != cleanDir && !strings.HasPrefix(cleanFile, cleanDir+"/") {
		return store.PanelComposeStack{}, "", errors.New("Compose 文件路径必须位于工作目录内")
	}

	if err := m.MakeDirectory(ctx, nodeID, cleanDir); err != nil {
		return store.PanelComposeStack{}, "", err
	}
	if err := m.WriteFile(ctx, nodeID, cleanFile, composeYaml); err != nil {
		return store.PanelComposeStack{}, "", err
	}

	stack := store.PanelComposeStack{
		ID:          id,
		Name:        cleanName,
		NodeID:      nodeID,
		WorkDir:     cleanDir,
		ComposeFile: cleanFile,
		ComposeYaml: composeYaml,
		LastStatus:  "saved",
	}
	saved, err := m.store.UpsertPanelStack(stack)
	if err != nil {
		return store.PanelComposeStack{}, "", err
	}

	var output string
	if deployNow {
		out, err := m.ComposeStackAction(ctx, saved.ID, "up")
		if err != nil {
			saved.LastStatus = "error"
			_, _ = m.store.UpsertPanelStack(saved)
			return saved, out, err
		}
		output = out
		if refreshed, ok := m.store.GetPanelStack(saved.ID); ok {
			saved = refreshed
		}
	}
	return saved, output, nil
}

func (m *Manager) isSelfComposeStack(ctx context.Context, stack store.PanelComposeStack) (bool, string, string) {
	if !IsLocalNode(stack.NodeID) || !isRunningInContainer() {
		return false, "", ""
	}
	selfID := strings.TrimSpace(selfContainerID())
	if selfID == "" {
		return false, "", ""
	}
	info, err := m.inspectContainerFull(ctx, "local", selfID)
	if err != nil {
		return false, "", ""
	}
	selfName := strings.TrimPrefix(strings.TrimSpace(info.Name), "/")
	if selfName == "" {
		selfName = info.ID
	}
	selfProject := strings.TrimSpace(info.Config.Labels["com.docker.compose.project"])
	selfWorkDir := strings.TrimSpace(info.Config.Labels["com.docker.compose.project.working_dir"])
	if cleanSelfDir, err := SanitizePosixPath(selfWorkDir); err == nil {
		selfWorkDir = cleanSelfDir
	}
	cleanStackDir, _ := SanitizePosixPath(stack.WorkDir)
	if (selfProject != "" && strings.EqualFold(selfProject, strings.TrimSpace(stack.Name))) ||
		(selfWorkDir != "" && cleanStackDir != "" && selfWorkDir == cleanStackDir) {
		return true, selfName, info.ID
	}
	return false, "", ""
}

// ComposeStackAction runs up / rebuild / down / restart / pull / ps / logs / unregister / delete on a saved Compose stack.
func (m *Manager) ComposeStackAction(ctx context.Context, stackID, action string) (string, error) {
	stack, ok := m.store.GetPanelStack(stackID)
	if !ok {
		return "", errors.New("Compose Stack 不存在")
	}
	composeFile, err := resolveStackComposeFile(stack)
	if err != nil {
		return "", err
	}

	var subArgs []string
	mutating := false
	switch action {
	case "up":
		subArgs = []string{"compose", "-p", stack.Name, "-f", composeFile, "up", "-d", "--remove-orphans"}
		mutating = true
	case "rebuild":
		subArgs = []string{"compose", "-p", stack.Name, "-f", composeFile, "up", "-d", "--build", "--remove-orphans"}
		mutating = true
	case "recreate":
		subArgs = []string{"compose", "-p", stack.Name, "-f", composeFile, "up", "-d", "--force-recreate", "--remove-orphans"}
		mutating = true
	case "down":
		subArgs = []string{"compose", "-p", stack.Name, "-f", composeFile, "down"}
		mutating = true
	case "restart":
		subArgs = []string{"compose", "-p", stack.Name, "-f", composeFile, "restart"}
		mutating = true
	case "pull":
		subArgs = []string{"compose", "-p", stack.Name, "-f", composeFile, "pull"}
		mutating = true
	case "ps":
		subArgs = []string{"compose", "-p", stack.Name, "-f", composeFile, "ps"}
	case "logs":
		subArgs = []string{"compose", "-p", stack.Name, "-f", composeFile, "logs", "--tail", "150"}
	case "unregister":
		_, err := m.store.DeletePanelStack(stackID)
		return "已从面板移除记录（保留宿主机文件与运行中容器）", err
	case "delete":
		delCtx, delCancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
		defer delCancel()
		_, _ = m.RunNodeBin(delCtx, stack.NodeID, "docker", []string{"compose", "-p", stack.Name, "-f", composeFile, "down"}, stack.WorkDir, 60*time.Second)
		_, err := m.store.DeletePanelStack(stackID)
		return "Stack 已移除", err
	default:
		return "", fmt.Errorf("不支持的 Stack 操作: %s", action)
	}

	runCtx := ctx
	if mutating {
		var cancel context.CancelFunc
		runCtx, cancel = context.WithTimeout(context.WithoutCancel(ctx), 10*time.Minute)
		defer cancel()
	}

	// If rebuilding/restarting NetPulse's own stack inside a container, hand off to a detached helper container
	// so stopping NetPulse never kills the in-flight `docker compose` process before starting the new container.
	if action == "up" || action == "rebuild" || action == "recreate" || action == "restart" {
		if isSelf, selfName, selfID := m.isSelfComposeStack(runCtx, stack); isSelf {
			helperImg := m.selfContainerImageID(runCtx)
			bindDirs, okDirs := collectComposeBindDirs(stack.WorkDir, []string{composeFile})
			if helperImg != "" && okDirs {
				composeCmd := joinShellArgs("docker", subArgs)
				var script strings.Builder
				script.WriteString("sleep 2\n")
				script.WriteString("if " + composeCmd + "; then\n")
				script.WriteString("  sleep 2\n")
				script.WriteString(fmt.Sprintf("  st=\"$(docker inspect -f '{{.State.Running}}' %s 2>/dev/null || true)\"\n", ShellQuote(selfName)))
				script.WriteString("  if [ \"$st\" != \"true\" ]; then\n")
				script.WriteString(fmt.Sprintf("    docker start %s >/dev/null 2>&1 || true\n", ShellQuote(selfName)))
				script.WriteString("  fi\n")
				script.WriteString("else\n")
				script.WriteString(fmt.Sprintf("  docker start %s >/dev/null 2>&1 || docker start %s >/dev/null 2>&1 || true\n", ShellQuote(selfName), ShellQuote(selfID)))
				script.WriteString("  exit 1\n")
				script.WriteString("fi\n")

				helperName := fmt.Sprintf("netpulse-stack-helper-%d", time.Now().UnixNano())
				runArgs := []string{
					"run", "-d", "--rm",
					"--name", helperName,
					"--user", "0:0",
					"--mount", "type=bind,source=/var/run/docker.sock,target=/var/run/docker.sock",
				}
				roSuffix := ",readonly"
				if action == "rebuild" {
					roSuffix = ""
				}
				for _, d := range bindDirs {
					runArgs = append(runArgs, "--mount", fmt.Sprintf("type=bind,source=%s,target=%s%s", d, d, roSuffix))
				}
				runArgs = append(runArgs,
					"-w", stack.WorkDir,
					"--entrypoint", "/bin/sh",
					helperImg,
					"-c", script.String(),
				)
				hRes, hErr := m.RunNodeBin(runCtx, "local", "docker", runArgs, "", 30*time.Second)
				if hErr != nil {
					return "", hErr
				}
				if hRes.ExitCode != 0 {
					combined := strings.TrimSpace(strings.TrimSpace(hRes.Stdout) + "\n" + strings.TrimSpace(hRes.Stderr))
					stack.LastStatus = "error"
					_, _ = m.store.UpsertPanelStack(stack)
					return combined, errors.New(firstNonEmpty(combined, "启动独立自更新助手容器失败"))
				}
				stack.LastStatus = "running"
				_, _ = m.store.UpsertPanelStack(stack)
				return "已交由独立助手容器在后台执行自重建，面板将在数秒后自动恢复", nil
			}
		}
	}

	res, err := m.RunNodeBin(runCtx, stack.NodeID, "docker", subArgs, stack.WorkDir, 5*time.Minute)
	if err != nil {
		return "", err
	}
	combined := strings.TrimSpace(strings.TrimSpace(res.Stdout) + "\n" + strings.TrimSpace(res.Stderr))
	if res.ExitCode != 0 {
		stack.LastStatus = "error"
		_, _ = m.store.UpsertPanelStack(stack)
		return combined, errors.New(firstNonEmpty(combined, "docker compose 执行失败"))
	}
	switch action {
	case "up", "rebuild", "recreate", "restart":
		stack.LastStatus = "running"
	case "down":
		stack.LastStatus = "stopped"
	}
	_, _ = m.store.UpsertPanelStack(stack)
	return firstNonEmpty(combined, "OK"), nil
}

// =========================================================================
// File Manager (Local os.* + Remote native SFTP over SSH)
// =========================================================================

// ListFiles lists directory contents on a local or remote node.
func (m *Manager) ListFiles(ctx context.Context, nodeID, rawPath string) (string, []FileEntry, error) {
	dirPath, err := SanitizePosixPath(rawPath)
	if err != nil {
		return "", nil, err
	}
	if IsLocalNode(nodeID) {
		entries, err := os.ReadDir(dirPath)
		if err != nil {
			return dirPath, nil, fmt.Errorf("读取目录失败: %w", err)
		}
		out := make([]FileEntry, 0, len(entries))
		for _, de := range entries {
			full := path.Join(dirPath, de.Name())
			info, statErr := os.Lstat(full)
			if statErr != nil {
				continue
			}
			isSymlink := info.Mode()&os.ModeSymlink != 0
			isDir := info.IsDir()
			if isSymlink {
				if targetInfo, err := os.Stat(full); err == nil {
					isDir = targetInfo.IsDir()
				}
			}
			out = append(out, FileEntry{
				Name:        de.Name(),
				Path:        full,
				IsDir:       isDir,
				IsSymlink:   isSymlink,
				Size:        info.Size(),
				Permissions: info.Mode().String(),
				ModifiedAt:  info.ModTime().UTC().Format(time.RFC3339),
			})
		}
		sortFileEntries(out)
		return dirPath, out, nil
	}

	sftpCli, err := m.getSFTPClient(nodeID)
	if err != nil {
		return dirPath, nil, err
	}
	defer sftpCli.Close()

	infos, err := sftpCli.ReadDir(dirPath)
	if err != nil {
		return dirPath, nil, fmt.Errorf("SFTP 读取目录失败: %w", err)
	}
	out := make([]FileEntry, 0, len(infos))
	for _, info := range infos {
		full := path.Join(dirPath, info.Name())
		isSymlink := info.Mode()&os.ModeSymlink != 0
		isDir := info.IsDir()
		if isSymlink {
			if targetInfo, err := sftpCli.Stat(full); err == nil {
				isDir = targetInfo.IsDir()
			}
		}
		out = append(out, FileEntry{
			Name:        info.Name(),
			Path:        full,
			IsDir:       isDir,
			IsSymlink:   isSymlink,
			Size:        info.Size(),
			Permissions: info.Mode().String(),
			ModifiedAt:  info.ModTime().UTC().Format(time.RFC3339),
		})
	}
	sortFileEntries(out)
	return dirPath, out, nil
}

// ReadFile reads a text file (capped at 2MB).
func (m *Manager) ReadFile(ctx context.Context, nodeID, rawPath string) (string, string, int64, error) {
	filePath, err := SanitizePosixPath(rawPath)
	if err != nil {
		return "", "", 0, err
	}
	data, err := m.readBytesCapped(nodeID, filePath, maxFileEditBytes)
	if err != nil {
		return filePath, "", 0, err
	}
	return filePath, string(data), int64(len(data)), nil
}

// ReadFileBuffer reads a binary file for download (capped at 20MB).
func (m *Manager) ReadFileBuffer(ctx context.Context, nodeID, rawPath string) (string, []byte, error) {
	filePath, err := SanitizePosixPath(rawPath)
	if err != nil {
		return "", nil, err
	}
	data, err := m.readBytesCapped(nodeID, filePath, maxFileDownloadSize)
	if err != nil {
		return "", nil, err
	}
	return path.Base(filePath), data, nil
}

func (m *Manager) readBytesCapped(nodeID, filePath string, limit int64) ([]byte, error) {
	if IsLocalNode(nodeID) {
		info, err := os.Stat(filePath)
		if err != nil {
			return nil, err
		}
		if info.IsDir() {
			return nil, errors.New("目标路径是目录而非文件")
		}
		if info.Size() > limit {
			return nil, fmt.Errorf("文件过大 (%d bytes)，超过限制 (%d MB)", info.Size(), limit/(1024*1024))
		}
		f, err := os.Open(filePath)
		if err != nil {
			return nil, err
		}
		defer f.Close()
		return readAllCapped(f, limit)
	}
	sftpCli, err := m.getSFTPClient(nodeID)
	if err != nil {
		return nil, err
	}
	defer sftpCli.Close()
	info, err := sftpCli.Stat(filePath)
	if err != nil {
		return nil, err
	}
	if info.IsDir() {
		return nil, errors.New("目标路径是目录而非文件")
	}
	if info.Size() > limit {
		return nil, fmt.Errorf("文件过大 (%d bytes)，超过限制 (%d MB)", info.Size(), limit/(1024*1024))
	}
	f, err := sftpCli.Open(filePath)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	return readAllCapped(f, limit)
}

// WriteFile writes UTF-8 text content to a file on a local or remote node (capped at 2MB).
func (m *Manager) WriteFile(ctx context.Context, nodeID, rawPath, content string) error {
	if len(content) > maxFileEditBytes {
		return errors.New("文件内容超过 2MB 编辑限制")
	}
	return m.WriteBytes(ctx, nodeID, rawPath, []byte(content), 0o644)
}

// WriteBytes writes raw bytes with explicit permissions to a local or remote node.
func (m *Manager) WriteBytes(ctx context.Context, nodeID, rawPath string, data []byte, perm os.FileMode) error {
	filePath, err := SanitizePosixPath(rawPath)
	if err != nil {
		return err
	}
	if isProtectedSystemPath(filePath) {
		return errors.New("禁止直接覆盖系统受保护路径")
	}
	if IsLocalNode(nodeID) {
		return WriteFileAtomic(filePath, data, perm)
	}
	sftpCli, err := m.getSFTPClient(nodeID)
	if err != nil {
		return err
	}
	defer sftpCli.Close()
	parent := path.Dir(filePath)
	if parent != "/" && parent != "." {
		_ = sftpCli.MkdirAll(parent)
	}
	f, err := sftpCli.OpenFile(filePath, os.O_WRONLY|os.O_CREATE|os.O_TRUNC)
	if err != nil {
		return fmt.Errorf("SFTP 写入文件失败: %w", err)
	}
	if _, err := io.Copy(f, strings.NewReader(string(data))); err != nil {
		_ = f.Close()
		return err
	}
	if err := f.Close(); err != nil {
		return err
	}
	if perm != 0 {
		_ = sftpCli.Chmod(filePath, perm)
	}
	return nil
}

// MakeDirectory creates a directory recursively on a local or remote node.
func (m *Manager) MakeDirectory(ctx context.Context, nodeID, rawPath string) error {
	dirPath, err := SanitizePosixPath(rawPath)
	if err != nil {
		return err
	}
	if IsLocalNode(nodeID) {
		return os.MkdirAll(dirPath, 0o755)
	}
	sftpCli, err := m.getSFTPClient(nodeID)
	if err != nil {
		return err
	}
	defer sftpCli.Close()
	return sftpCli.MkdirAll(dirPath)
}

// RenameFile renames or moves a file/directory on a local or remote node.
func (m *Manager) RenameFile(ctx context.Context, nodeID, rawFrom, rawTo string) error {
	fromPath, err := SanitizePosixPath(rawFrom)
	if err != nil {
		return err
	}
	toPath, err := SanitizePosixPath(rawTo)
	if err != nil {
		return err
	}
	if isProtectedSystemPath(fromPath) || isProtectedSystemPath(toPath) {
		return errors.New("禁止移动或重命名系统受保护路径")
	}
	if IsLocalNode(nodeID) {
		return os.Rename(fromPath, toPath)
	}
	sftpCli, err := m.getSFTPClient(nodeID)
	if err != nil {
		return err
	}
	defer sftpCli.Close()
	return sftpCli.Rename(fromPath, toPath)
}

// UploadFileBase64 decodes base64 file content (capped at 10MB) and writes it into targetDir/filename.
func (m *Manager) UploadFileBase64(ctx context.Context, nodeID, targetDir, filename, contentBase64 string) (string, int, error) {
	dirPath, err := SanitizePosixPath(targetDir)
	if err != nil {
		return "", 0, err
	}
	base := path.Base(strings.TrimSpace(filename))
	if base == "" || base == "." || base == ".." || strings.ContainsAny(base, "/\\\x00") {
		return "", 0, errors.New("无效的上传文件名")
	}
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(contentBase64))
	if err != nil {
		return "", 0, errors.New("无效的 Base64 文件内容")
	}
	if len(raw) > maxFileUploadBytes {
		return "", 0, errors.New("上传文件超过 10MB 限制")
	}
	fullPath := path.Join(dirPath, base)
	if err := m.WriteBytes(ctx, nodeID, fullPath, raw, 0o644); err != nil {
		return "", 0, err
	}
	return fullPath, len(raw), nil
}

// DeleteFile removes a file or directory on a local or remote node (with protected system dir guards).
func (m *Manager) DeleteFile(ctx context.Context, nodeID, rawPath string) error {
	target, err := SanitizePosixPath(rawPath)
	if err != nil {
		return err
	}
	if isProtectedSystemPath(target) {
		return errors.New("安全保护：禁止删除系统关键根目录")
	}
	if IsLocalNode(nodeID) {
		return os.RemoveAll(filepath.Clean(target))
	}
	res, err := m.RunNodeBin(ctx, nodeID, "rm", []string{"-rf", "--", target}, "", 30*time.Second)
	if err != nil {
		return err
	}
	if res.ExitCode != 0 {
		return errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "删除失败")))
	}
	return nil
}

// =========================================================================
// Systemd Services, Listening Ports & Firewall Inspection
// =========================================================================

// ListServicesAndPorts returns systemd service units and active listening sockets.
func (m *Manager) ListServicesAndPorts(ctx context.Context, nodeID string) ([]ServiceEntry, []PortEntry, bool, error) {
	script := `
echo "===SYS==="
if command -v systemctl >/dev/null 2>&1 && [ -d /run/systemd/system ]; then
  echo "AVAILABLE"
  systemctl list-units --type=service --all --no-pager --no-legend 2>/dev/null | head -n 120
else
  echo "UNAVAILABLE"
fi
echo "===PORTS==="
if command -v ss >/dev/null 2>&1; then
  ss -tulnp 2>/dev/null | tail -n +2 | head -n 120
elif command -v netstat >/dev/null 2>&1; then
  netstat -tulnp 2>/dev/null | tail -n +3 | head -n 120
fi
`
	res, err := m.RunNodeShell(ctx, nodeID, script, 15*time.Second)
	if err != nil {
		return nil, nil, false, err
	}
	sections := splitSections(res.Stdout)

	sysLines := strings.Split(strings.TrimSpace(sections["SYS"]), "\n")
	systemdAvail := len(sysLines) > 0 && strings.TrimSpace(sysLines[0]) == "AVAILABLE"
	services := make([]ServiceEntry, 0)
	if systemdAvail && len(sysLines) > 1 {
		for _, ln := range sysLines[1:] {
			trimmed := strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(ln), "●"))
			fields := strings.Fields(trimmed)
			if len(fields) < 4 {
				continue
			}
			desc := ""
			if len(fields) > 4 {
				desc = strings.Join(fields[4:], " ")
			}
			services = append(services, ServiceEntry{
				Name:        fields[0],
				Load:        fields[1],
				Active:      fields[2],
				Sub:         fields[3],
				Description: desc,
			})
		}
	}

	ports := make([]PortEntry, 0)
	for _, ln := range strings.Split(strings.TrimSpace(sections["PORTS"]), "\n") {
		fields := strings.Fields(strings.TrimSpace(ln))
		if len(fields) < 5 {
			continue
		}
		proto := fields[0]
		state := fields[1]
		localAddrPort := fields[4]
		if strings.HasPrefix(proto, "tcp") || strings.HasPrefix(proto, "udp") {
			if len(fields) >= 5 {
				localAddrPort = fields[4]
			}
		}
		addr := localAddrPort
		port := ""
		if idx := strings.LastIndex(localAddrPort, ":"); idx >= 0 {
			addr = localAddrPort[:idx]
			port = localAddrPort[idx+1:]
		}
		proc := ""
		if len(fields) >= 7 {
			proc = strings.Join(fields[6:], " ")
		}
		ports = append(ports, PortEntry{
			Protocol:     proto,
			LocalAddress: addr,
			Port:         port,
			State:        state,
			Process:      proc,
		})
	}
	return services, ports, systemdAvail, nil
}

// ServiceAction runs start / stop / restart / reload / enable / disable via systemctl.
func (m *Manager) ServiceAction(ctx context.Context, nodeID, serviceName, action string) (string, error) {
	name := strings.TrimSpace(serviceName)
	if !reServiceName.MatchString(name) {
		return "", errors.New("无效的服务名称")
	}
	switch action {
	case "start", "stop", "restart", "reload", "enable", "disable":
	default:
		return "", fmt.Errorf("不支持的服务操作: %s", action)
	}
	res, err := m.RunNodeBin(ctx, nodeID, "systemctl", []string{action, name}, "", 30*time.Second)
	if err != nil {
		return "", err
	}
	if res.ExitCode != 0 {
		return "", errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "systemctl 执行失败")))
	}
	return strings.TrimSpace(firstNonEmpty(res.Stdout, "OK")), nil
}

var (
	ufwNumberedRe    = regexp.MustCompile(`^\[\s*(\d+)\]\s+(.+?)\s+(ALLOW|DENY|REJECT|LIMIT)(?:\s+(IN|OUT|FWD))?\s+(.+)$`)
	fwCommentSafeRe  = regexp.MustCompile(`[^A-Za-z0-9 _./:-]+`)
	fwRichRulePortRe = regexp.MustCompile(`port="([0-9-]+)"\s+protocol="(tcp|udp)"`)
	fwRichRuleSrcRe  = regexp.MustCompile(`source\s+address="([^"]+)"`)
)

func validateFirewallPort(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" {
		return "", errors.New("端口号不能为空")
	}
	s = strings.ReplaceAll(s, "-", ":")
	if strings.Contains(s, ":") {
		parts := strings.Split(s, ":")
		if len(parts) != 2 {
			return "", errors.New("端口范围格式错误，请使用如 8000:8100")
		}
		start, err1 := strconv.Atoi(strings.TrimSpace(parts[0]))
		end, err2 := strconv.Atoi(strings.TrimSpace(parts[1]))
		if err1 != nil || err2 != nil || start < 1 || end > 65535 || start >= end {
			return "", errors.New("端口范围必须在 1-65535 之间且起始端口小于结束端口")
		}
		return fmt.Sprintf("%d:%d", start, end), nil
	}
	p, err := strconv.Atoi(s)
	if err != nil || p < 1 || p > 65535 {
		return "", errors.New("端口号必须是 1-65535 之间的整数")
	}
	return strconv.Itoa(p), nil
}

func validateFirewallProtocol(raw string) (string, error) {
	p := strings.ToLower(strings.TrimSpace(raw))
	if p == "" {
		return "tcp", nil
	}
	switch p {
	case "tcp", "udp", "any":
		return p, nil
	default:
		return "", errors.New("协议仅支持 tcp、udp 或 any")
	}
}

func validateFirewallAction(raw string) (string, error) {
	a := strings.ToLower(strings.TrimSpace(raw))
	if a == "" {
		return "allow", nil
	}
	switch a {
	case "allow", "deny", "reject", "limit":
		return a, nil
	default:
		return "", errors.New("策略动作仅支持 allow、deny、reject 或 limit")
	}
}

func validateFirewallSource(raw string) (string, error) {
	s := strings.TrimSpace(raw)
	if s == "" || strings.EqualFold(s, "any") || strings.EqualFold(s, "anywhere") {
		return "", nil
	}
	if ip := net.ParseIP(s); ip != nil {
		return ip.String(), nil
	}
	if _, ipNet, err := net.ParseCIDR(s); err == nil && ipNet != nil {
		return s, nil
	}
	return "", errors.New("来源地址必须是合法的 IP 或 CIDR 网段（如 10.0.0.0/8），或留空表示任意来源")
}

func sanitizeFirewallComment(raw string) string {
	s := strings.TrimSpace(fwCommentSafeRe.ReplaceAllString(raw, ""))
	if len(s) > 64 {
		s = strings.TrimSpace(s[:64])
	}
	return s
}

func parseUfwRules(raw string) ([]FirewallRuleItem, []string) {
	parsed := make([]FirewallRuleItem, 0)
	ruleLines := make([]string, 0)
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if !strings.HasPrefix(trimmed, "[") {
			continue
		}
		ruleLines = append(ruleLines, trimmed)
		m := ufwNumberedRe.FindStringSubmatch(trimmed)
		if len(m) < 6 {
			continue
		}
		num, _ := strconv.Atoi(m[1])
		toField := strings.TrimSpace(m[2])
		action := strings.ToLower(strings.TrimSpace(m[3]))
		dir := strings.TrimSpace(m[4])
		if dir == "" {
			dir = "IN"
		}
		rest := strings.TrimSpace(m[5])
		comment := ""
		if idx := strings.Index(rest, "#"); idx >= 0 {
			comment = strings.TrimSpace(rest[idx+1:])
			rest = strings.TrimSpace(rest[:idx])
		}
		// Normalize port and protocol from `22/tcp (v6)` or `80`
		cleanTo := strings.TrimSpace(strings.ReplaceAll(toField, "(v6)", ""))
		port := cleanTo
		proto := "any"
		if slash := strings.LastIndex(cleanTo, "/"); slash > 0 {
			port = strings.TrimSpace(cleanTo[:slash])
			proto = strings.ToLower(strings.TrimSpace(cleanTo[slash+1:]))
		}
		parsed = append(parsed, FirewallRuleItem{
			ID:        fmt.Sprintf("ufw-%d", num),
			Number:    num,
			Port:      port,
			Protocol:  proto,
			Action:    action,
			Source:    firstNonEmpty(rest, "Anywhere"),
			Direction: dir,
			Comment:   comment,
			Raw:       trimmed,
		})
	}
	return parsed, ruleLines
}

func parseFirewalldRules(raw string) ([]FirewallRuleItem, []string) {
	parsed := make([]FirewallRuleItem, 0)
	ruleLines := make([]string, 0)
	seq := 1
	for _, line := range strings.Split(raw, "\n") {
		trimmed := strings.TrimSpace(line)
		if strings.HasPrefix(trimmed, "ports:") {
			list := strings.Fields(strings.TrimSpace(strings.TrimPrefix(trimmed, "ports:")))
			for _, item := range list {
				parts := strings.Split(item, "/")
				if len(parts) != 2 {
					continue
				}
				port := strings.ReplaceAll(parts[0], "-", ":")
				proto := strings.ToLower(parts[1])
				ruleLines = append(ruleLines, item)
				parsed = append(parsed, FirewallRuleItem{
					ID:        fmt.Sprintf("fwd-port-%d", seq),
					Number:    seq,
					Port:      port,
					Protocol:  proto,
					Action:    "allow",
					Source:    "Anywhere",
					Direction: "IN",
					Raw:       "port " + item,
				})
				seq++
			}
		} else if strings.HasPrefix(trimmed, "rule ") {
			ruleLines = append(ruleLines, trimmed)
			port := "-"
			proto := "any"
			if pm := fwRichRulePortRe.FindStringSubmatch(trimmed); len(pm) == 3 {
				port = strings.ReplaceAll(pm[1], "-", ":")
				proto = pm[2]
			}
			src := "Anywhere"
			if sm := fwRichRuleSrcRe.FindStringSubmatch(trimmed); len(sm) == 2 {
				src = sm[1]
			}
			action := "allow"
			if strings.Contains(trimmed, " drop") {
				action = "deny"
			} else if strings.Contains(trimmed, " reject") {
				action = "reject"
			}
			parsed = append(parsed, FirewallRuleItem{
				ID:        fmt.Sprintf("fwd-rich-%d", seq),
				Number:    seq,
				Port:      port,
				Protocol:  proto,
				Action:    action,
				Source:    src,
				Direction: "IN",
				Raw:       trimmed,
			})
			seq++
		}
	}
	return parsed, ruleLines
}

// GetFirewallStatus detects ufw / firewalld / iptables status and structured rules.
func (m *Manager) GetFirewallStatus(ctx context.Context, nodeID string) (FirewallStatus, error) {
	script := `
if command -v ufw >/dev/null 2>&1; then
  echo "BACKEND=ufw"
  ufw status numbered 2>&1 || ufw status 2>&1
elif command -v firewall-cmd >/dev/null 2>&1; then
  echo "BACKEND=firewalld"
  firewall-cmd --state 2>&1
  firewall-cmd --list-all 2>&1
elif command -v iptables >/dev/null 2>&1; then
  echo "BACKEND=iptables"
  iptables -L -n --line-numbers 2>&1 | head -n 120
else
  echo "BACKEND=none"
fi
`
	res, err := m.RunNodeShell(ctx, nodeID, script, 15*time.Second)
	if err != nil {
		return FirewallStatus{}, err
	}
	lines := strings.Split(strings.TrimSpace(res.Stdout), "\n")
	backend := "none"
	raw := ""
	if len(lines) > 0 && strings.HasPrefix(lines[0], "BACKEND=") {
		backend = strings.TrimSpace(strings.TrimPrefix(lines[0], "BACKEND="))
		if len(lines) > 1 {
			raw = strings.TrimSpace(strings.Join(lines[1:], "\n"))
		}
	}
	lower := strings.ToLower(raw)
	active := false
	parsed := make([]FirewallRuleItem, 0)
	ruleLines := make([]string, 0)
	defIn := ""
	defOut := ""
	switch backend {
	case "ufw":
		active = strings.Contains(lower, "status: active")
		parsed, ruleLines = parseUfwRules(raw)
		defIn = "deny"
		defOut = "allow"
	case "firewalld":
		active = strings.HasPrefix(lower, "running")
		parsed, ruleLines = parseFirewalldRules(raw)
		defIn = "deny"
		defOut = "allow"
	case "iptables":
		active = strings.Contains(lower, "chain input")
	}
	return FirewallStatus{
		Backend:         backend,
		Active:          active,
		DefaultIncoming: defIn,
		DefaultOutgoing: defOut,
		Rules:           ruleLines,
		RawRules:        raw,
		ParsedRules:     parsed,
	}, nil
}

// ToggleFirewall enables or disables the detected host firewall (ufw or firewalld).
func (m *Manager) ToggleFirewall(ctx context.Context, nodeID string, enable bool) (FirewallStatus, string, error) {
	status, err := m.GetFirewallStatus(ctx, nodeID)
	if err != nil {
		return FirewallStatus{}, "", err
	}
	var out string
	switch status.Backend {
	case "ufw":
		action := "disable"
		if enable {
			action = "enable"
		}
		res, err := m.RunNodeBin(ctx, nodeID, "ufw", []string{"--force", action}, "", 20*time.Second)
		if err != nil {
			return status, "", err
		}
		if res.ExitCode != 0 {
			return status, "", errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "ufw 切换状态失败")))
		}
		out = strings.TrimSpace(firstNonEmpty(res.Stdout, res.Stderr, "OK"))
	case "firewalld":
		args := []string{"disable", "--now", "firewalld"}
		if enable {
			args = []string{"enable", "--now", "firewalld"}
		}
		res, err := m.RunNodeBin(ctx, nodeID, "systemctl", args, "", 25*time.Second)
		if err != nil {
			return status, "", err
		}
		if res.ExitCode != 0 {
			return status, "", errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "firewalld 切换状态失败")))
		}
		out = strings.TrimSpace(firstNonEmpty(res.Stdout, res.Stderr, "OK"))
	default:
		return status, "", fmt.Errorf("当前防火墙后端 (%s) 不支持自动启停，请安装 ufw 或 firewalld", status.Backend)
	}
	updated, err := m.GetFirewallStatus(ctx, nodeID)
	if err != nil {
		return status, out, nil
	}
	return updated, out, nil
}

// AddFirewallRule validates inputs and adds a firewall rule using direct binary execution (zero shell interpolation).
func (m *Manager) AddFirewallRule(ctx context.Context, nodeID string, input FirewallRuleInput) (FirewallStatus, string, error) {
	port, err := validateFirewallPort(input.Port)
	if err != nil {
		return FirewallStatus{}, "", err
	}
	proto, err := validateFirewallProtocol(input.Protocol)
	if err != nil {
		return FirewallStatus{}, "", err
	}
	action, err := validateFirewallAction(input.Action)
	if err != nil {
		return FirewallStatus{}, "", err
	}
	source, err := validateFirewallSource(input.Source)
	if err != nil {
		return FirewallStatus{}, "", err
	}
	comment := sanitizeFirewallComment(input.Comment)

	status, err := m.GetFirewallStatus(ctx, nodeID)
	if err != nil {
		return FirewallStatus{}, "", err
	}

	var outputs []string
	switch status.Backend {
	case "ufw":
		protos := []string{proto}
		if proto == "any" && strings.Contains(port, ":") {
			// UFW requires explicit protocol for port ranges.
			protos = []string{"tcp", "udp"}
		}
		for _, p := range protos {
			var args []string
			if source == "" {
				target := port
				if p != "any" {
					target = port + "/" + p
				}
				args = []string{action, target}
			} else {
				args = []string{action, "from", source, "to", "any", "port", port}
				if p != "any" {
					args = append(args, "proto", p)
				}
			}
			if comment != "" {
				args = append(args, "comment", comment)
			}
			res, err := m.RunNodeBin(ctx, nodeID, "ufw", args, "", 20*time.Second)
			if err != nil {
				return status, "", err
			}
			if res.ExitCode != 0 {
				return status, "", errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "添加 ufw 规则失败")))
			}
			outputs = append(outputs, strings.TrimSpace(firstNonEmpty(res.Stdout, "Rule added")))
		}
	case "firewalld":
		fwPort := strings.ReplaceAll(port, ":", "-")
		protos := []string{proto}
		if proto == "any" {
			protos = []string{"tcp", "udp"}
		}
		for _, p := range protos {
			var args []string
			if action == "allow" && source == "" {
				args = []string{"--permanent", "--add-port=" + fwPort + "/" + p}
			} else {
				family := "ipv4"
				if strings.Contains(source, ":") {
					family = "ipv6"
				}
				fwAct := "accept"
				if action == "deny" {
					fwAct = "drop"
				} else if action == "reject" {
					fwAct = "reject"
				}
				rich := fmt.Sprintf(`rule family="%s"`, family)
				if source != "" {
					rich += fmt.Sprintf(` source address="%s"`, source)
				}
				rich += fmt.Sprintf(` port port="%s" protocol="%s" %s`, fwPort, p, fwAct)
				args = []string{"--permanent", "--add-rich-rule=" + rich}
			}
			res, err := m.RunNodeBin(ctx, nodeID, "firewall-cmd", args, "", 20*time.Second)
			if err != nil {
				return status, "", err
			}
			if res.ExitCode != 0 {
				return status, "", errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "添加 firewalld 规则失败")))
			}
			outputs = append(outputs, strings.TrimSpace(firstNonEmpty(res.Stdout, "success")))
		}
		_, _ = m.RunNodeBin(ctx, nodeID, "firewall-cmd", []string{"--reload"}, "", 20*time.Second)
	default:
		return status, "", fmt.Errorf("当前防火墙后端 (%s) 暂不支持在线添加规则，请安装 ufw 或 firewalld", status.Backend)
	}

	updated, err := m.GetFirewallStatus(ctx, nodeID)
	if err != nil {
		return status, strings.Join(outputs, "\n"), nil
	}
	return updated, strings.Join(outputs, "\n"), nil
}

// DeleteFirewallRule removes an existing firewall rule by rule number (ufw) or validated port/protocol spec.
func (m *Manager) DeleteFirewallRule(ctx context.Context, nodeID string, input FirewallDeleteInput) (FirewallStatus, string, error) {
	status, err := m.GetFirewallStatus(ctx, nodeID)
	if err != nil {
		return FirewallStatus{}, "", err
	}

	var out string
	switch status.Backend {
	case "ufw":
		if input.Number > 0 {
			res, err := m.RunNodeBin(ctx, nodeID, "ufw", []string{"--force", "delete", strconv.Itoa(input.Number)}, "", 20*time.Second)
			if err != nil {
				return status, "", err
			}
			if res.ExitCode != 0 {
				return status, "", errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "删除 ufw 规则失败")))
			}
			out = strings.TrimSpace(firstNonEmpty(res.Stdout, "Rule deleted"))
		} else {
			port, err := validateFirewallPort(input.Port)
			if err != nil {
				return status, "", err
			}
			proto, err := validateFirewallProtocol(input.Protocol)
			if err != nil {
				return status, "", err
			}
			action, err := validateFirewallAction(input.Action)
			if err != nil {
				return status, "", err
			}
			target := port
			if proto != "any" {
				target = port + "/" + proto
			}
			res, err := m.RunNodeBin(ctx, nodeID, "ufw", []string{"--force", "delete", action, target}, "", 20*time.Second)
			if err != nil {
				return status, "", err
			}
			if res.ExitCode != 0 {
				return status, "", errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "删除 ufw 规则失败")))
			}
			out = strings.TrimSpace(firstNonEmpty(res.Stdout, "Rule deleted"))
		}
	case "firewalld":
		port, err := validateFirewallPort(input.Port)
		if err != nil {
			return status, "", err
		}
		proto, err := validateFirewallProtocol(input.Protocol)
		if err != nil {
			return status, "", err
		}
		action, _ := validateFirewallAction(input.Action)
		source, err := validateFirewallSource(input.Source)
		if err != nil {
			return status, "", err
		}
		fwPort := strings.ReplaceAll(port, ":", "-")
		protos := []string{proto}
		if proto == "any" {
			protos = []string{"tcp", "udp"}
		}
		for _, p := range protos {
			var args []string
			if action == "allow" && source == "" {
				args = []string{"--permanent", "--remove-port=" + fwPort + "/" + p}
			} else {
				family := "ipv4"
				if strings.Contains(source, ":") {
					family = "ipv6"
				}
				fwAct := "accept"
				if action == "deny" {
					fwAct = "drop"
				} else if action == "reject" {
					fwAct = "reject"
				}
				rich := fmt.Sprintf(`rule family="%s"`, family)
				if source != "" {
					rich += fmt.Sprintf(` source address="%s"`, source)
				}
				rich += fmt.Sprintf(` port port="%s" protocol="%s" %s`, fwPort, p, fwAct)
				args = []string{"--permanent", "--remove-rich-rule=" + rich}
			}
			res, err := m.RunNodeBin(ctx, nodeID, "firewall-cmd", args, "", 20*time.Second)
			if err != nil {
				return status, "", err
			}
			if res.ExitCode != 0 {
				return status, "", errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "删除 firewalld 规则失败")))
			}
			out = strings.TrimSpace(firstNonEmpty(res.Stdout, "success"))
		}
		_, _ = m.RunNodeBin(ctx, nodeID, "firewall-cmd", []string{"--reload"}, "", 20*time.Second)
	default:
		return status, "", fmt.Errorf("当前防火墙后端 (%s) 暂不支持在线删除规则", status.Backend)
	}

	updated, err := m.GetFirewallStatus(ctx, nodeID)
	if err != nil {
		return status, out, nil
	}
	return updated, out, nil
}

// ReloadFirewall reloads rules on ufw or firewalld.
func (m *Manager) ReloadFirewall(ctx context.Context, nodeID string) (FirewallStatus, string, error) {
	status, err := m.GetFirewallStatus(ctx, nodeID)
	if err != nil {
		return FirewallStatus{}, "", err
	}
	var out string
	switch status.Backend {
	case "ufw":
		res, err := m.RunNodeBin(ctx, nodeID, "ufw", []string{"reload"}, "", 20*time.Second)
		if err != nil {
			return status, "", err
		}
		if res.ExitCode != 0 {
			return status, "", errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "ufw 重载失败")))
		}
		out = strings.TrimSpace(firstNonEmpty(res.Stdout, "Firewall reloaded"))
	case "firewalld":
		res, err := m.RunNodeBin(ctx, nodeID, "firewall-cmd", []string{"--reload"}, "", 20*time.Second)
		if err != nil {
			return status, "", err
		}
		if res.ExitCode != 0 {
			return status, "", errors.New(strings.TrimSpace(firstNonEmpty(res.Stderr, res.Stdout, "firewalld 重载失败")))
		}
		out = strings.TrimSpace(firstNonEmpty(res.Stdout, "success"))
	default:
		return status, "", fmt.Errorf("当前防火墙后端 (%s) 不支持重载", status.Backend)
	}
	updated, err := m.GetFirewallStatus(ctx, nodeID)
	if err != nil {
		return status, out, nil
	}
	return updated, out, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
