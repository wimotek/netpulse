//go:build linux

package bootstrap

import (
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"syscall"
)

// EnsureNonRoot replaces shell-based docker-entrypoint.sh completely in pure Go.
// When launched as root (e.g. inside a container), it:
//  1. Validates non-root PUID / PGID (or GUID alias), defaulting to 1000:1000 and refusing 0.
//  2. Ensures writable data/openresty directories with symlink-safe Lchown ownership.
//  3. Safely stages read-only /certs TLS files for non-root readability (TLS_STAGED_DIR).
//  4. Detects mounted /var/run/docker.sock GID (or DOCKER_GID) and adds it as a supplementary group.
//  5. Drops kernel credentials (Setgroups -> Setgid -> Setuid) and re-execs itself in-place.
func EnsureNonRoot() error {
	if os.Geteuid() != 0 {
		return nil
	}

	puid, err := parsePositiveID("PUID", firstNonEmptyEnv("PUID"), 1000)
	if err != nil {
		return err
	}
	pgid, err := parsePositiveID("PGID/GUID", firstNonEmptyEnv("PGID", "GUID"), 1000)
	if err != nil {
		return err
	}

	dataDir := firstNonEmptyEnv("DATA_DIR")
	if dataDir == "" {
		dataDir = "/opt/netpulse/data"
	}
	openrestyDir := firstNonEmptyEnv("OPENRESTY_BASE_DIR")
	if openrestyDir == "" {
		openrestyDir = filepath.Join(dataDir, "openresty")
	}
	tlsCertDir := firstNonEmptyEnv("TLS_CERT_DIR")
	if tlsCertDir == "" {
		tlsCertDir = "/opt/netpulse/certs"
	}
	dockerSock := firstNonEmptyEnv("DOCKER_SOCK")
	if dockerSock == "" {
		dockerSock = "/var/run/docker.sock"
	}

	// 1. Prepare runtime directories and assign non-root ownership safely (never following symlinks).
	dockerCfgDir := filepath.Join(dataDir, ".docker")
	for _, dir := range []string{dataDir, filepath.Join(dataDir, "certs"), dockerCfgDir, openrestyDir} {
		if mkErr := os.MkdirAll(dir, 0o755); mkErr != nil {
			return fmt.Errorf("create directory %s: %w", dir, mkErr)
		}
	}
	if chErr := chownTreeSafe(dataDir, puid, pgid); chErr != nil {
		return fmt.Errorf("chown %s to %d:%d: %w", dataDir, puid, pgid, chErr)
	}
	_ = os.Lchown(openrestyDir, puid, pgid)
	if st, statErr := os.Stat("/app"); statErr == nil && st.IsDir() {
		_ = os.Lchown("/app", puid, pgid)
	}

	// 2. Stage read-only mounted TLS certs so non-root runtime can read root-owned host PEM files.
	stagedDir := stageReadOnlyCerts(tlsCertDir, filepath.Join(dataDir, "certs", "staged"), puid, pgid)

	// 3. Detect host Docker socket GID and grant supplementary group access without running as root.
	suppGroups := []int{pgid}
	if sockGID, found := detectDockerSocketGID(dockerSock); found {
		if sockGID > 0 {
			if sockGID != pgid {
				suppGroups = append(suppGroups, sockGID)
			}
			fmt.Printf("[NetPulse] Host Docker socket detected (%s, gid=%d); granting non-root supplementary group.\n", dockerSock, sockGID)
		} else {
			fmt.Fprintf(os.Stderr, "[NetPulse] WARN: %s is owned by gid=0; non-root user may need host docker group permissions.\n", dockerSock)
		}
	}

	// 4. Prepare clean child environment before dropping privileges.
	envMap := environToMap(os.Environ())
	if stagedDir != "" && strings.TrimSpace(envMap["TLS_STAGED_DIR"]) == "" {
		envMap["TLS_STAGED_DIR"] = stagedDir
	}
	if strings.TrimSpace(envMap["DOCKER_CONFIG"]) == "" {
		envMap["DOCKER_CONFIG"] = dockerCfgDir
	}
	if strings.TrimSpace(envMap["HOME"]) == "" || envMap["HOME"] == "/root" {
		if st, statErr := os.Stat("/app"); statErr == nil && st.IsDir() {
			envMap["HOME"] = "/app"
		} else {
			envMap["HOME"] = dataDir
		}
	}
	envMap["USER"] = "netpulse"

	selfExe, err := os.Executable()
	if err != nil {
		return fmt.Errorf("resolve executable path: %w", err)
	}

	fmt.Printf("[NetPulse] Dropping privileges to uid=%d gid=%d (groups=%v)...\n", puid, pgid, suppGroups)

	// 5. Drop credentials in strict order: supplementary groups -> primary GID -> primary UID.
	if err := syscall.Setgroups(suppGroups); err != nil {
		return fmt.Errorf("setgroups(%v): %w", suppGroups, err)
	}
	if err := syscall.Setgid(pgid); err != nil {
		return fmt.Errorf("setgid(%d): %w", pgid, err)
	}
	if err := syscall.Setuid(puid); err != nil {
		return fmt.Errorf("setuid(%d): %w", puid, err)
	}

	// Defensive verification: refuse to continue if root privileges were not fully relinquished.
	if os.Getuid() != puid || os.Geteuid() != puid || os.Getgid() != pgid || os.Geteuid() == 0 {
		return errors.New("privilege drop verification failed: process still holds root or unexpected credentials")
	}

	// 6. Replace current process image in-place so tini / docker stop signals target the non-root process directly.
	if err := syscall.Exec(selfExe, os.Args, mapToEnviron(envMap)); err != nil {
		return fmt.Errorf("re-exec %s after dropping privileges: %w", selfExe, err)
	}
	return nil
}

func firstNonEmptyEnv(keys ...string) string {
	for _, k := range keys {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func parsePositiveID(label, raw string, defaultVal int) (int, error) {
	if raw == "" {
		return defaultVal, nil
	}
	val, err := strconv.Atoi(raw)
	if err != nil || val <= 0 || val > 2147483647 {
		return 0, fmt.Errorf("%s must be a positive non-zero integer (got %q); root execution (0) is forbidden", label, raw)
	}
	return val, nil
}

func chownTreeSafe(root string, uid, gid int) error {
	return filepath.WalkDir(root, func(p string, d os.DirEntry, walkErr error) error {
		if walkErr != nil {
			return nil
		}
		if d.Type()&os.ModeSymlink != 0 {
			return nil
		}
		return os.Lchown(p, uid, gid)
	})
}

func detectDockerSocketGID(sockPath string) (int, bool) {
	if override := strings.TrimSpace(os.Getenv("DOCKER_GID")); override != "" {
		if gid, err := strconv.Atoi(override); err == nil && gid > 0 {
			return gid, true
		}
	}
	info, err := os.Stat(sockPath)
	if err != nil {
		return 0, false
	}
	if info.Mode()&os.ModeSocket == 0 {
		return 0, false
	}
	st, ok := info.Sys().(*syscall.Stat_t)
	if !ok {
		return 0, false
	}
	return int(st.Gid), true
}

func stageReadOnlyCerts(srcDir, dstDir string, uid, gid int) string {
	entries, err := os.ReadDir(srcDir)
	if err != nil || len(entries) == 0 {
		return ""
	}
	copied := 0
	for _, entry := range entries {
		if entry.IsDir() || entry.Type()&os.ModeSymlink != 0 {
			continue
		}
		name := entry.Name()
		lower := strings.ToLower(name)
		if !strings.HasSuffix(lower, ".pem") && !strings.HasSuffix(lower, ".crt") && !strings.HasSuffix(lower, ".key") {
			continue
		}
		if copied == 0 {
			if mkErr := os.MkdirAll(dstDir, 0o700); mkErr != nil {
				return ""
			}
			_ = os.Lchown(dstDir, uid, gid)
		}
		srcPath := filepath.Join(srcDir, name)
		dstPath := filepath.Join(dstDir, name)
		if copyFileSafe(srcPath, dstPath, 0o600) == nil {
			_ = os.Lchown(dstPath, uid, gid)
			copied++
		}
	}
	if copied == 0 {
		return ""
	}
	return dstDir
}

func copyFileSafe(src, dst string, mode os.FileMode) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, mode)
	if err != nil {
		return err
	}
	defer out.Close()

	_, err = io.Copy(out, io.LimitReader(in, 2*1024*1024))
	return err
}

func environToMap(items []string) map[string]string {
	m := make(map[string]string, len(items))
	for _, item := range items {
		if idx := strings.IndexByte(item, '='); idx > 0 {
			m[item[:idx]] = item[idx+1:]
		}
	}
	return m
}

func mapToEnviron(m map[string]string) []string {
	out := make([]string, 0, len(m))
	for k, v := range m {
		out = append(out, k+"="+v)
	}
	return out
}
