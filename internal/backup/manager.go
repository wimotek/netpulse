package backup

import (
	"context"
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"crypto/sha256"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"strings"
	"time"

	"golang.org/x/crypto/pbkdf2"

	"github.com/wimotek/netpulse/internal/crypto"
	"github.com/wimotek/netpulse/internal/notifier"
	"github.com/wimotek/netpulse/internal/store"
)

const (
	BackupFormatVersion = "netpulse-backup-v2"
	pbkdf2Iterations    = 120000
)

// ScopeMeta defines one selectable backup data scope and its state.json keys.
type ScopeMeta struct {
	Scope       string   `json:"scope"`
	Label       string   `json:"label"`
	Description string   `json:"description"`
	StateKeys   []string `json:"stateKeys"`
}

// AllScopes enumerates all 13 backup/migration scopes matching Node.js backupManager.ts.
var AllScopes = []ScopeMeta{
	{Scope: "security", Label: "安全与 OAuth 配置", Description: "安全策略、OAuth/OIDC 提供商、已绑定账号与本地用户", StateKeys: []string{"security", "oauthProviders", "boundOAuthAccounts", "localUsers", "redisConfig"}},
	{Scope: "dns", Label: "DNS 与域名解析", Description: "DNS 服务商、同步规则、托管域名与记录", StateKeys: []string{"dnsProviders", "dnsRules", "dnsRecords", "managedDomains", "dnsPullPolicy", "dnsPullPolicies"}},
	{Scope: "cloud", Label: "多云账号与主机", Description: "AWS/阿里云/GCP 账号、托管主机与 IP 记录", StateKeys: []string{"cloudAccounts", "cloudHosts", "managedIps"}},
	{Scope: "oci", Label: "OCI 配置与抢占任务", Description: "Oracle Cloud 凭据与 ARM 实例抢占任务", StateKeys: []string{"ociProfiles", "ociSniperTasks"}},
	{Scope: "ssh", Label: "WebSSH 服务器档案", Description: "SSH 连接配置与密钥档案", StateKeys: []string{"sshProfiles"}},
	{Scope: "panel", Label: "主机运维面板", Description: "Compose 编排栈、OpenResty 配置、网站与容器偏好", StateKeys: []string{"panelStacks", "panelOpenRestyConfigs", "panelWebsites", "panelContainerPrefs"}},
	{Scope: "databases", Label: "数据库实例", Description: "托管 MySQL/PostgreSQL/Redis 数据库档案", StateKeys: []string{"databases"}},
	{Scope: "ssl", Label: "ACME 与 SSL 证书", Description: "ACME 账号与托管 SSL 证书记录", StateKeys: []string{"acmeAccounts", "sslCertificates"}},
	{Scope: "monitors", Label: "服务拨测监控", Description: "HTTP/HTTPS/TCP/DNS 拨测目标与配置", StateKeys: []string{"monitors"}},
	{Scope: "notifications", Label: "通知通道", Description: "邮件/Telegram/Webhook 等 9 种通知渠道配置", StateKeys: []string{"notificationChannels"}},
	{Scope: "events", Label: "事件通知中心", Description: "告警规则、冷却策略与路由模板", StateKeys: []string{"eventRules"}},
	{Scope: "cron", Label: "定时任务", Description: "Cron 调度任务与 IP/DNS 联动策略", StateKeys: []string{"cronJobs"}},
	{Scope: "mcp", Label: "MCP 网关令牌", Description: "MCP Token 哈希与权限范围配置", StateKeys: []string{"mcpTokens"}},
}

// EncryptedEnvelope matches the Node.js netpulse-backup-v2 PBKDF2+AES-256-GCM envelope 100%.
type EncryptedEnvelope struct {
	FormatVersion string   `json:"formatVersion"`
	Encrypted     bool     `json:"encrypted"`
	KDF           string   `json:"kdf"`
	Iterations    int      `json:"iterations"`
	Salt          string   `json:"salt"`
	IV            string   `json:"iv"`
	Tag           string   `json:"tag"`
	Ciphertext    string   `json:"ciphertext"`
	CreatedAt     string   `json:"createdAt"`
	Scopes        []string `json:"scopes"`
	IncludeSecrets bool    `json:"includeSecrets"`
}

// PlainBackupPayload is the unencrypted portable JSON bundle structure.
type PlainBackupPayload struct {
	FormatVersion  string                     `json:"formatVersion"`
	Encrypted      bool                       `json:"encrypted"`
	CreatedAt      string                     `json:"createdAt"`
	SourceHost     string                     `json:"sourceHost"`
	SourceRuntime  string                     `json:"sourceRuntime"`
	Scopes         []string                   `json:"scopes"`
	IncludeSecrets bool                       `json:"includeSecrets"`
	RecordCounts   map[string]int             `json:"recordCounts"`
	Data           map[string]json.RawMessage `json:"data"`
}

// CreateOptions configures a backup export.
type CreateOptions struct {
	Label          string   `json:"label"`
	Scopes         []string `json:"scopes"`
	IncludeSecrets bool     `json:"includeSecrets"`
	Encrypt        bool     `json:"encrypt"`
	Passphrase     string   `json:"passphrase"`
	Trigger        string   `json:"trigger"` // manual | scheduled | pre_restore_guard | mcp
	Actor          string   `json:"actor"`
	IP             string   `json:"ip"`
}

// InspectResult summarizes the contents of a backup bundle before restoring.
type InspectResult struct {
	OK             bool           `json:"ok"`
	FormatVersion  string         `json:"formatVersion"`
	Encrypted      bool           `json:"encrypted"`
	CreatedAt      string         `json:"createdAt"`
	SourceHost     string         `json:"sourceHost,omitempty"`
	Scopes         []string       `json:"scopes"`
	IncludeSecrets bool           `json:"includeSecrets"`
	RecordCounts   map[string]int `json:"recordCounts"`
	SHA256         string         `json:"sha256"`
}

// Manager handles backup creation, encryption, inspection, restore, custom dir validation, and schedules.
type Manager struct {
	store    *store.Store
	crypto   *crypto.Manager
	notifier *notifier.Service
}

func NewManager(st *store.Store, cm *crypto.Manager, notif *notifier.Service) *Manager {
	return &Manager{store: st, crypto: cm, notifier: notif}
}

// DefaultBackupDir returns <DATA_DIR>/backups.
func (m *Manager) DefaultBackupDir() string {
	return filepath.Join(m.store.DataDir(), "backups")
}

// EffectiveBackupDir returns the validated custom dir if configured, otherwise <DATA_DIR>/backups.
func (m *Manager) EffectiveBackupDir() string {
	bs := m.store.GetBackupSettings()
	if strings.TrimSpace(bs.CustomDir) != "" {
		if clean, err := ValidateCustomBackupDir(bs.CustomDir); err == nil {
			return clean
		}
	}
	return m.DefaultBackupDir()
}

// ValidateCustomBackupDir ensures a custom backup directory is absolute and does not point to OS system directories.
func ValidateCustomBackupDir(raw string) (string, error) {
	trimmed := strings.TrimSpace(raw)
	if trimmed == "" {
		return "", nil
	}
	if !filepath.IsAbs(trimmed) {
		return "", errors.New("自定义备份目录必须是绝对路径")
	}
	clean := filepath.Clean(trimmed)
	blocked := []string{"/", "/etc", "/usr", "/bin", "/sbin", "/lib", "/lib64", "/proc", "/sys", "/dev", "/boot", "/root", "/var", "/run"}
	for _, b := range blocked {
		if clean == b {
			return "", fmt.Errorf("禁止使用系统关键目录作为备份路径: %s", clean)
		}
	}
	return clean, nil
}

// TestDirectory verifies that a candidate backup directory can be created and written to.
func (m *Manager) TestDirectory(dir string) (string, error) {
	target := strings.TrimSpace(dir)
	if target == "" {
		target = m.DefaultBackupDir()
	} else {
		clean, err := ValidateCustomBackupDir(target)
		if err != nil {
			return "", err
		}
		target = clean
	}
	if err := os.MkdirAll(target, 0o700); err != nil {
		return target, fmt.Errorf("无法创建目录: %w", err)
	}
	probe := filepath.Join(target, ".netpulse-write-test-"+crypto.RandomHex(4))
	if err := os.WriteFile(probe, []byte("ok"), 0o600); err != nil {
		return target, fmt.Errorf("目录不可写: %w", err)
	}
	_ = os.Remove(probe)
	return target, nil
}

// CreateArchive exports selected scopes into a portable JSON or PBKDF2+AES-256-GCM encrypted archive file.
func (m *Manager) CreateArchive(ctx context.Context, opts CreateOptions) (store.BackupArchiveRecord, []byte, error) {
	scopes := normalizeScopes(opts.Scopes)
	if opts.Encrypt && len(strings.TrimSpace(opts.Passphrase)) < 6 {
		return store.BackupArchiveRecord{}, nil, errors.New("加密备份口令长度至少为 6 位")
	}

	rawState, err := m.store.ExportRawStateMap()
	if err != nil {
		return store.BackupArchiveRecord{}, nil, err
	}

	selectedData := make(map[string]json.RawMessage)
	recordCounts := make(map[string]int)

	for _, sc := range scopes {
		meta, ok := findScopeMeta(sc)
		if !ok {
			continue
		}
		scopeTotal := 0
		for _, key := range meta.StateKeys {
			val, exists := rawState[key]
			if !exists {
				continue
			}
			processed := val
			if !opts.IncludeSecrets {
				processed = stripSecretsFromJSON(val)
			}
			selectedData[key] = processed
			var arr []any
			if json.Unmarshal(processed, &arr) == nil {
				scopeTotal += len(arr)
			} else {
				scopeTotal++
			}
		}
		recordCounts[sc] = scopeTotal
	}

	hostname, _ := os.Hostname()
	now := time.Now().UTC()
	nowISO := now.Format(time.RFC3339)

	plainPayload := PlainBackupPayload{
		FormatVersion:  BackupFormatVersion,
		Encrypted:      false,
		CreatedAt:      nowISO,
		SourceHost:     hostname,
		SourceRuntime:  "go",
		Scopes:         scopes,
		IncludeSecrets: opts.IncludeSecrets,
		RecordCounts:   recordCounts,
		Data:           selectedData,
	}

	plainBytes, err := json.MarshalIndent(plainPayload, "", "  ")
	if err != nil {
		return store.BackupArchiveRecord{}, nil, err
	}

	var finalBytes []byte
	ext := ".json"
	if opts.Encrypt {
		env, encErr := encryptBackupEnvelope(plainBytes, opts.Passphrase, scopes, opts.IncludeSecrets, nowISO)
		if encErr != nil {
			return store.BackupArchiveRecord{}, nil, encErr
		}
		finalBytes, err = json.MarshalIndent(env, "", "  ")
		if err != nil {
			return store.BackupArchiveRecord{}, nil, err
		}
		ext = ".npbak"
	} else {
		finalBytes = plainBytes
	}

	dir := m.EffectiveBackupDir()
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return store.BackupArchiveRecord{}, nil, err
	}
	id := "bak-" + crypto.RandomHex(5)
	trigger := opts.Trigger
	if trigger == "" {
		trigger = "manual"
	}
	filename := fmt.Sprintf("netpulse-%s-%s-%s%s", trigger, now.Format("20060102-150405"), id[4:], ext)
	fullPath := filepath.Join(dir, filename)
	if err := os.WriteFile(fullPath, finalBytes, 0o600); err != nil {
		return store.BackupArchiveRecord{}, nil, err
	}

	sum := sha256.Sum256(finalBytes)
	label := strings.TrimSpace(opts.Label)
	if label == "" {
		label = fmt.Sprintf("Backup (%s)", trigger)
	}
	rec := store.BackupArchiveRecord{
		ID:             id,
		Name:           label,
		Filename:       filename,
		FilePath:       fullPath,
		StorageDir:     dir,
		SizeBytes:      int64(len(finalBytes)),
		Sha256:         hex.EncodeToString(sum[:]),
		Scopes:         scopes,
		IncludeSecrets: opts.IncludeSecrets,
		Encrypted:      opts.Encrypt,
		Trigger:        trigger,
		CreatedBy:      opts.Actor,
		CreatedAt:      nowISO,
	}
	_ = m.store.SaveBackupArchive(rec)

	m.store.AppendAudit(store.AuditLogEntry{
		Category: "backup",
		Severity: "success",
		Action:   "BACKUP_CREATED",
		Actor:    opts.Actor,
		IP:       opts.IP,
		Target:   filename,
		Details:  fmt.Sprintf("scopes=%d encrypted=%v includeSecrets=%v size=%d", len(scopes), opts.Encrypt, opts.IncludeSecrets, len(finalBytes)),
	})

	if trigger != "pre_restore_guard" && m.notifier != nil {
		go m.notifier.EmitEvent(context.Background(), notifier.EmitInput{
			Event:    "backup_completed",
			Severity: "success",
			Title:    "系统备份归档完成：" + label,
			Message:  fmt.Sprintf("文件：%s\n大小：%d 字节\n包含范围：%s\n加密：%v", filename, len(finalBytes), strings.Join(scopes, ", "), opts.Encrypt),
			Source:   "backup:" + id,
			Actor:    opts.Actor,
			IP:       opts.IP,
		})
	}
	return rec, finalBytes, nil
}

// ResolveArchivePath validates that an archive record's file stays within allowed backup directories.
func (m *Manager) ResolveArchivePath(rec store.BackupArchiveRecord) (string, error) {
	allowedDirs := []string{filepath.Clean(m.DefaultBackupDir()), filepath.Clean(m.EffectiveBackupDir())}
	candidate := strings.TrimSpace(rec.FilePath)
	if candidate == "" {
		candidate = filepath.Join(m.EffectiveBackupDir(), filepath.Base(rec.Filename))
	}
	clean := filepath.Clean(candidate)
	for _, dir := range allowedDirs {
		if strings.HasPrefix(clean, dir+string(os.PathSeparator)) {
			return clean, nil
		}
	}
	return "", errors.New("backup archive path outside permitted backup directory")
}

// ReadArchiveBytes reads an existing archive safely from disk.
func (m *Manager) ReadArchiveBytes(id string) (store.BackupArchiveRecord, []byte, error) {
	rec, ok := m.store.GetBackupArchive(id)
	if !ok {
		return store.BackupArchiveRecord{}, nil, errors.New("backup archive not found")
	}
	p, err := m.ResolveArchivePath(rec)
	if err != nil {
		return rec, nil, err
	}
	raw, err := os.ReadFile(p)
	return rec, raw, err
}

// DeleteArchive removes the archive record and its file on disk.
func (m *Manager) DeleteArchive(id string) error {
	rec, ok := m.store.DeleteBackupArchive(id)
	if !ok {
		return errors.New("backup archive not found")
	}
	if p, err := m.ResolveArchivePath(rec); err == nil {
		_ = os.Remove(p)
	}
	return nil
}

// InspectBytes parses (and decrypts if passphrase provided) a backup bundle to preview scopes and record counts.
func (m *Manager) InspectBytes(raw []byte, passphrase string) (InspectResult, *PlainBackupPayload, error) {
	sum := sha256.Sum256(raw)
	shaHex := hex.EncodeToString(sum[:])

	var probe struct {
		FormatVersion string `json:"formatVersion"`
		Encrypted     bool   `json:"encrypted"`
	}
	if err := json.Unmarshal(raw, &probe); err != nil {
		return InspectResult{}, nil, errors.New("备份文件不是有效的 JSON 格式")
	}

	var plainBytes []byte
	wasEncrypted := probe.Encrypted
	if probe.Encrypted {
		var env EncryptedEnvelope
		if err := json.Unmarshal(raw, &env); err != nil {
			return InspectResult{}, nil, errors.New("无法解析加密备份信封")
		}
		if strings.TrimSpace(passphrase) == "" {
			return InspectResult{
				OK:             true,
				FormatVersion:  env.FormatVersion,
				Encrypted:      true,
				CreatedAt:      env.CreatedAt,
				Scopes:         env.Scopes,
				IncludeSecrets: env.IncludeSecrets,
				RecordCounts:   map[string]int{},
				SHA256:         shaHex,
			}, nil, nil
		}
		dec, err := decryptBackupEnvelope(env, passphrase)
		if err != nil {
			return InspectResult{}, nil, err
		}
		plainBytes = dec
	} else {
		plainBytes = raw
	}

	var payload PlainBackupPayload
	if err := json.Unmarshal(plainBytes, &payload); err != nil {
		return InspectResult{}, nil, errors.New("无法解析备份内容结构")
	}
	if payload.Data == nil {
		return InspectResult{}, nil, errors.New("备份文件中缺少 data 数据节")
	}

	counts := payload.RecordCounts
	if counts == nil {
		counts = map[string]int{}
		for k, v := range payload.Data {
			var arr []any
			if json.Unmarshal(v, &arr) == nil {
				counts[k] = len(arr)
			} else {
				counts[k] = 1
			}
		}
	}

	return InspectResult{
		OK:             true,
		FormatVersion:  payload.FormatVersion,
		Encrypted:      wasEncrypted,
		CreatedAt:      payload.CreatedAt,
		SourceHost:     payload.SourceHost,
		Scopes:         payload.Scopes,
		IncludeSecrets: payload.IncludeSecrets,
		RecordCounts:   counts,
		SHA256:         shaHex,
	}, &payload, nil
}

// RestoreBytes creates a pre_restore_guard snapshot and restores selected scopes in merge or overwrite mode.
func (m *Manager) RestoreBytes(ctx context.Context, raw []byte, passphrase, mode string, selectedScopes []string, actor, ip string) (map[string]any, error) {
	if mode != "overwrite" {
		mode = "merge"
	}
	info, payload, err := m.InspectBytes(raw, passphrase)
	if err != nil {
		return nil, err
	}
	if payload == nil {
		return nil, errors.New("该备份已加密，请提供正确的解密口令")
	}

	// Safety snapshot before applying any restore mutations
	guardRec, _, _ := m.CreateArchive(ctx, CreateOptions{
		Label:          "Pre-Restore Safety Snapshot",
		Scopes:         allScopeNames(),
		IncludeSecrets: true,
		Encrypt:        false,
		Trigger:        "pre_restore_guard",
		Actor:          actor,
		IP:             ip,
	})

	allowedKeys := make(map[string]bool)
	scopesToApply := selectedScopes
	if len(scopesToApply) == 0 {
		scopesToApply = payload.Scopes
	}
	if len(scopesToApply) == 0 {
		scopesToApply = allScopeNames()
	}
	for _, sc := range scopesToApply {
		if meta, ok := findScopeMeta(sc); ok {
			for _, k := range meta.StateKeys {
				allowedKeys[k] = true
			}
		}
	}

	updates := make(map[string]json.RawMessage)
	for k, v := range payload.Data {
		if allowedKeys[k] {
			updates[k] = v
		}
	}
	if len(updates) == 0 {
		return nil, errors.New("所选恢复范围内没有可导入的数据")
	}

	counts, err := m.store.ImportRawStateKeys(updates, mode)
	if err != nil {
		return nil, err
	}

	m.store.AppendAudit(store.AuditLogEntry{
		Category: "backup",
		Severity: "warning",
		Action:   "BACKUP_RESTORED",
		Actor:    actor,
		IP:       ip,
		Target:   fmt.Sprintf("mode=%s scopes=%s", mode, strings.Join(scopesToApply, ",")),
		Details:  fmt.Sprintf("Restored %d section(s); safety snapshot=%s", len(counts), guardRec.Filename),
	})

	return map[string]any{
		"ok":                true,
		"mode":              mode,
		"restoredKeys":      counts,
		"safetySnapshotId":  guardRec.ID,
		"safetySnapshotFile": guardRec.Filename,
		"sourceFormat":      info.FormatVersion,
	}, nil
}

// RunSchedule executes a scheduled backup policy and prunes archives beyond RetentionCount.
func (m *Manager) RunSchedule(ctx context.Context, scheduleID string) {
	sc, ok := m.store.GetBackupSchedule(scheduleID)
	if !ok {
		return
	}
	passphrase := ""
	if sc.Encrypt && sc.EncryptedPass != "" {
		passphrase, _ = m.crypto.Decrypt(sc.EncryptedPass)
	}
	rec, _, err := m.CreateArchive(ctx, CreateOptions{
		Label:          sc.Name,
		Scopes:         sc.Scopes,
		IncludeSecrets: sc.IncludeSecrets,
		Encrypt:        sc.Encrypt && passphrase != "",
		Passphrase:     passphrase,
		Trigger:        "scheduled",
		Actor:          "scheduler",
		IP:             "127.0.0.1",
	})
	now := time.Now().UTC().Format(time.RFC3339)
	sc.LastRunAt = now
	sc.UpdatedAt = now
	if err != nil {
		sc.LastStatus = "failed"
		sc.LastMessage = err.Error()
		_ = m.store.SaveBackupSchedule(sc)
		if m.notifier != nil {
			m.notifier.EmitEvent(ctx, notifier.EmitInput{
				Event:    "backup_failed",
				Severity: "error",
				Title:    "定时系统备份失败：" + sc.Name,
				Message:  err.Error(),
				Source:   "backup-schedule:" + sc.ID,
				Actor:    "scheduler",
			})
		}
		return
	}
	sc.LastStatus = "success"
	sc.LastMessage = fmt.Sprintf("Created %s (%d bytes)", rec.Filename, rec.SizeBytes)
	_ = m.store.SaveBackupSchedule(sc)

	if sc.RetentionCount > 0 || sc.RetentionDays > 0 {
		m.pruneScheduledRetention(sc.Name, sc.RetentionCount, sc.RetentionDays)
	}
}

func (m *Manager) pruneScheduledRetention(label string, keepCount, keepDays int) {
	all := m.store.ListBackupArchives()
	var matching []store.BackupArchiveRecord
	for _, a := range all {
		if a.Trigger == "scheduled" && a.Name == label {
			matching = append(matching, a)
		}
	}
	sort.Slice(matching, func(i, j int) bool {
		return matching[i].CreatedAt > matching[j].CreatedAt
	})
	deleted := make(map[string]bool)
	if keepCount > 0 && len(matching) > keepCount {
		for _, old := range matching[keepCount:] {
			deleted[old.ID] = true
			_ = m.DeleteArchive(old.ID)
		}
	}
	if keepDays > 0 {
		cutoff := time.Now().UTC().Add(-time.Duration(keepDays) * 24 * time.Hour)
		for idx, a := range matching {
			// Always keep at least the single newest archive to avoid leaving zero backups
			if idx == 0 || deleted[a.ID] {
				continue
			}
			if t, err := time.Parse(time.RFC3339, a.CreatedAt); err == nil && t.Before(cutoff) {
				_ = m.DeleteArchive(a.ID)
			}
		}
	}
}

// ---- PBKDF2-SHA256 + AES-256-GCM Portable Encryption (100% Node.js Compatible) ----

func encryptBackupEnvelope(plaintext []byte, passphrase string, scopes []string, includeSecrets bool, createdAt string) (EncryptedEnvelope, error) {
	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return EncryptedEnvelope{}, err
	}
	iv := make([]byte, 12)
	if _, err := rand.Read(iv); err != nil {
		return EncryptedEnvelope{}, err
	}
	key := pbkdf2.Key([]byte(passphrase), salt, pbkdf2Iterations, 32, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return EncryptedEnvelope{}, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return EncryptedEnvelope{}, err
	}
	sealed := gcm.Seal(nil, iv, plaintext, nil)
	tagSize := gcm.Overhead()
	ct := sealed[:len(sealed)-tagSize]
	tag := sealed[len(sealed)-tagSize:]

	return EncryptedEnvelope{
		FormatVersion:  BackupFormatVersion,
		Encrypted:      true,
		KDF:            "pbkdf2-sha256",
		Iterations:     pbkdf2Iterations,
		Salt:           base64.StdEncoding.EncodeToString(salt),
		IV:             base64.StdEncoding.EncodeToString(iv),
		Tag:            base64.StdEncoding.EncodeToString(tag),
		Ciphertext:     base64.StdEncoding.EncodeToString(ct),
		CreatedAt:      createdAt,
		Scopes:         scopes,
		IncludeSecrets: includeSecrets,
	}, nil
}

func decryptBackupEnvelope(env EncryptedEnvelope, passphrase string) ([]byte, error) {
	iters := env.Iterations
	if iters < 10000 {
		iters = pbkdf2Iterations
	}
	if iters > 1_000_000 {
		return nil, errors.New("加密备份迭代次数超出安全上限")
	}
	salt, err := base64.StdEncoding.DecodeString(env.Salt)
	if err != nil || len(salt) < 8 || len(salt) > 64 {
		return nil, errors.New("加密备份 salt 格式错误")
	}
	iv, err := base64.StdEncoding.DecodeString(env.IV)
	if err != nil {
		return nil, errors.New("加密备份 iv 格式错误")
	}
	tag, err := base64.StdEncoding.DecodeString(env.Tag)
	if err != nil {
		return nil, errors.New("加密备份 tag 格式错误")
	}
	ct, err := base64.StdEncoding.DecodeString(env.Ciphertext)
	if err != nil {
		return nil, errors.New("加密备份密文格式错误")
	}
	key := pbkdf2.Key([]byte(passphrase), salt, iters, 32, sha256.New)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(iv) != gcm.NonceSize() {
		return nil, errors.New("加密备份 iv 长度无效")
	}
	if len(tag) != gcm.Overhead() {
		return nil, errors.New("加密备份认证标签长度无效")
	}
	plain, err := gcm.Open(nil, iv, append(ct, tag...), nil)
	if err != nil {
		return nil, errors.New("解密失败：备份口令错误或文件已损坏")
	}
	return plain, nil
}

// ---- Helpers ----

func allScopeNames() []string {
	out := make([]string, 0, len(AllScopes))
	for _, s := range AllScopes {
		out = append(out, s.Scope)
	}
	return out
}

func normalizeScopes(in []string) []string {
	if len(in) == 0 {
		return allScopeNames()
	}
	seen := make(map[string]bool)
	var out []string
	for _, s := range in {
		if _, ok := findScopeMeta(s); ok && !seen[s] {
			seen[s] = true
			out = append(out, s)
		}
	}
	if len(out) == 0 {
		return allScopeNames()
	}
	return out
}

func findScopeMeta(scope string) (ScopeMeta, bool) {
	for _, m := range AllScopes {
		if m.Scope == scope {
			return m, true
		}
	}
	return ScopeMeta{}, false
}

func stripSecretsFromJSON(raw json.RawMessage) json.RawMessage {
	var parsed any
	if json.Unmarshal(raw, &parsed) != nil {
		return raw
	}
	cleaned := redactValue(parsed)
	out, err := json.Marshal(cleaned)
	if err != nil {
		return raw
	}
	return out
}

func isSensitiveBackupKey(lk string) bool {
	if strings.HasPrefix(lk, "has") || strings.HasSuffix(lk, "preview") {
		return false
	}
	if strings.HasPrefix(lk, "encrypted") || strings.HasSuffix(lk, "encrypted") {
		return true
	}
	switch lk {
	case "passwordhash", "tokenhash", "privatekey", "privatekeypem", "clientsecret",
		"secret", "password", "passphrase", "keypem", "apikey", "sendkey":
		return true
	}
	return strings.Contains(lk, "secretkey") || strings.Contains(lk, "accesskey") || strings.Contains(lk, "privatekey")
}

func redactValue(v any) any {
	switch x := v.(type) {
	case map[string]any:
		res := make(map[string]any, len(x))
		for k, val := range x {
			lk := strings.ToLower(k)
			if isSensitiveBackupKey(lk) {
				continue
			}
			res[k] = redactValue(val)
		}
		return res
	case []any:
		out := make([]any, len(x))
		for i, item := range x {
			out[i] = redactValue(item)
		}
		return out
	default:
		return v
	}
}
