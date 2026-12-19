package panel

import (
	"context"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path"
	"path/filepath"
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

// SaveComposeStack writes docker-compose.yml onto the target node and persists metadata in state.json.
func (m *Manager) SaveComposeStack(ctx context.Context, id, nodeID, name, workDir, composeYaml string, deployNow bool) (store.PanelComposeStack, string, error) {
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
		workDir = path.Join("/opt/netpulse-stacks", cleanName)
	}
	cleanDir, err := SanitizePosixPath(workDir)
	if err != nil {
		return store.PanelComposeStack{}, "", err
	}
	if isProtectedSystemPath(cleanDir) {
		return store.PanelComposeStack{}, "", errors.New("不允许在系统受保护目录中创建 Stack")
	}

	if err := m.MakeDirectory(ctx, nodeID, cleanDir); err != nil {
		return store.PanelComposeStack{}, "", err
	}
	composeFile := path.Join(cleanDir, "docker-compose.yml")
	if err := m.WriteFile(ctx, nodeID, composeFile, composeYaml); err != nil {
		return store.PanelComposeStack{}, "", err
	}

	stack := store.PanelComposeStack{
		ID:          id,
		Name:        cleanName,
		NodeID:      nodeID,
		WorkDir:     cleanDir,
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

// ComposeStackAction runs up / down / restart / pull / ps / logs / delete on a saved Compose stack.
func (m *Manager) ComposeStackAction(ctx context.Context, stackID, action string) (string, error) {
	stack, ok := m.store.GetPanelStack(stackID)
	if !ok {
		return "", errors.New("Compose Stack 不存在")
	}
	composeFile := path.Join(stack.WorkDir, "docker-compose.yml")

	var subArgs []string
	switch action {
	case "up":
		subArgs = []string{"compose", "-p", stack.Name, "-f", composeFile, "up", "-d", "--remove-orphans"}
	case "down":
		subArgs = []string{"compose", "-p", stack.Name, "-f", composeFile, "down"}
	case "restart":
		subArgs = []string{"compose", "-p", stack.Name, "-f", composeFile, "restart"}
	case "pull":
		subArgs = []string{"compose", "-p", stack.Name, "-f", composeFile, "pull"}
	case "ps":
		subArgs = []string{"compose", "-p", stack.Name, "-f", composeFile, "ps"}
	case "logs":
		subArgs = []string{"compose", "-p", stack.Name, "-f", composeFile, "logs", "--tail", "150"}
	case "delete":
		_, _ = m.RunNodeBin(ctx, stack.NodeID, "docker", []string{"compose", "-p", stack.Name, "-f", composeFile, "down"}, stack.WorkDir, 60*time.Second)
		_, err := m.store.DeletePanelStack(stackID)
		return "Stack 已移除", err
	default:
		return "", fmt.Errorf("不支持的 Stack 操作: %s", action)
	}

	res, err := m.RunNodeBin(ctx, stack.NodeID, "docker", subArgs, stack.WorkDir, 3*time.Minute)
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
	case "up", "restart":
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

// GetFirewallStatus detects ufw / firewalld / iptables status and raw rules.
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
	switch backend {
	case "ufw":
		active = strings.Contains(lower, "status: active")
	case "firewalld":
		active = strings.HasPrefix(lower, "running")
	case "iptables":
		active = strings.Contains(lower, "chain input")
	}
	return FirewallStatus{
		Backend:  backend,
		Active:   active,
		RawRules: raw,
	}, nil
}

func firstNonEmpty(vals ...string) string {
	for _, v := range vals {
		if strings.TrimSpace(v) != "" {
			return v
		}
	}
	return ""
}
