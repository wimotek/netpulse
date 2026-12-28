package store

import (
	"bufio"
	"context"
	"crypto/sha256"
	"database/sql"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"time"

	"github.com/go-sql-driver/mysql"
	_ "modernc.org/sqlite"

	"github.com/wimotek/netpulse/internal/crypto"
)

const (
	DriverSQLite = "sqlite"
	DriverMySQL  = "mysql"
	DriverJSON   = "json"

	currentSchemaVersion = 1
	defaultBusyTimeoutMs = 10000
)

// DBConfig controls the dual-mode SQLite3 / MySQL / JSON control-plane storage engine.
type DBConfig struct {
	Driver               string
	DSN                  string
	BackupDir            string
	BackupEnabled        bool
	BackupIntervalHours  int
	BackupRetentionCount int
	BackupRetentionDays  int
}

// DefaultDBConfigFromEnv loads DBConfig from environment variables with safe SQLite3 WAL defaults.
func DefaultDBConfigFromEnv(dataDir string) DBConfig {
	driver := strings.ToLower(strings.TrimSpace(os.Getenv("DB_DRIVER")))
	switch driver {
	case "", "sqlite3":
		driver = DriverSQLite
	case "mariadb":
		driver = DriverMySQL
	case DriverSQLite, DriverMySQL, DriverJSON:
	default:
		driver = DriverSQLite
	}

	enabled := true
	if raw := strings.ToLower(strings.TrimSpace(os.Getenv("DB_BACKUP_ENABLED"))); raw == "0" || raw == "false" || raw == "off" || raw == "no" {
		enabled = false
	}

	intervalHours := 24
	if raw := strings.TrimSpace(os.Getenv("DB_BACKUP_INTERVAL_HOURS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 && n <= 720 {
			intervalHours = n
		}
	}

	keepCount := 14
	if raw := strings.TrimSpace(os.Getenv("DB_BACKUP_RETENTION_COUNT")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 1 && n <= 365 {
			keepCount = n
		}
	}

	keepDays := 30
	if raw := strings.TrimSpace(os.Getenv("DB_BACKUP_RETENTION_DAYS")); raw != "" {
		if n, err := strconv.Atoi(raw); err == nil && n >= 0 && n <= 3650 {
			keepDays = n
		}
	}

	backupDir := strings.TrimSpace(os.Getenv("DB_BACKUP_DIR"))
	if backupDir == "" {
		backupDir = filepath.Join(dataDir, "db-snapshots")
	}

	return DBConfig{
		Driver:               driver,
		DSN:                  strings.TrimSpace(os.Getenv("DB_DSN")),
		BackupDir:            backupDir,
		BackupEnabled:        enabled,
		BackupIntervalHours:  intervalHours,
		BackupRetentionCount: keepCount,
		BackupRetentionDays:  keepDays,
	}
}

func normalizeDBConfig(dataDir string, cfg DBConfig) DBConfig {
	switch strings.ToLower(strings.TrimSpace(cfg.Driver)) {
	case "", "sqlite3":
		cfg.Driver = DriverSQLite
	case "mariadb":
		cfg.Driver = DriverMySQL
	case DriverSQLite, DriverMySQL, DriverJSON:
		cfg.Driver = strings.ToLower(strings.TrimSpace(cfg.Driver))
	default:
		cfg.Driver = DriverSQLite
	}
	if cfg.BackupDir == "" {
		cfg.BackupDir = filepath.Join(dataDir, "db-snapshots")
	}
	if cfg.BackupIntervalHours <= 0 {
		cfg.BackupIntervalHours = 24
	}
	if cfg.BackupRetentionCount <= 0 {
		cfg.BackupRetentionCount = 14
	}
	if cfg.BackupRetentionDays < 0 {
		cfg.BackupRetentionDays = 0
	}
	return cfg
}

// DatabaseSnapshotInfo describes a single online control-plane database snapshot.
type DatabaseSnapshotInfo struct {
	Filename  string `json:"filename"`
	Path      string `json:"path,omitempty"`
	Driver    string `json:"driver"`
	SizeBytes int64  `json:"sizeBytes"`
	CreatedAt string `json:"createdAt"`
	Method    string `json:"method"`
}

// DBStatus summarizes live control-plane database configuration and health without exposing credentials.
type DBStatus struct {
	Driver               string                 `json:"driver"`
	Mode                 string                 `json:"mode"`
	Connected            bool                   `json:"connected"`
	Target               string                 `json:"target"`
	JournalMode          string                 `json:"journalMode"`
	WritePoolMax         int                    `json:"writePoolMax"`
	ReadPoolMax          int                    `json:"readPoolMax"`
	BusyTimeoutMs        int                    `json:"busyTimeoutMs"`
	SchemaVersion        int                    `json:"schemaVersion"`
	StateKeys            int                    `json:"stateKeys"`
	AuditCount           int                    `json:"auditCount"`
	SessionCount         int                    `json:"sessionCount"`
	SizeBytes            int64                  `json:"sizeBytes"`
	MigratedFromJSON     bool                   `json:"migratedFromJson"`
	BackupEnabled        bool                   `json:"backupEnabled"`
	BackupDir            string                 `json:"backupDir"`
	BackupIntervalHours  int                    `json:"backupIntervalHours"`
	BackupRetentionCount int                    `json:"backupRetentionCount"`
	BackupRetentionDays  int                    `json:"backupRetentionDays"`
	LastSnapshotAt       string                 `json:"lastSnapshotAt,omitempty"`
	LastSnapshotFile     string                 `json:"lastSnapshotFile,omitempty"`
	SnapshotCount        int                    `json:"snapshotCount"`
	Snapshots            []DatabaseSnapshotInfo `json:"snapshots"`
}

type sqlBackend struct {
	driver        string
	dsn           string
	displayTarget string
	sqlitePath    string
	journalMode   string
	writePoolMax  int
	readPoolMax   int
	writeDB       *sql.DB
	readDB        *sql.DB
	sharedPool    bool
	mysqlCfg      *mysql.Config
	writeMu       sync.Mutex // serializes SQLite writers and ordered batch transactions
	lastHashes    map[string][32]byte
	migratedJSON  bool
}

func openSQLBackend(dataDir string, cfg DBConfig) (*sqlBackend, error) {
	switch cfg.Driver {
	case DriverSQLite:
		return openSQLiteBackend(dataDir, cfg.DSN)
	case DriverMySQL:
		return openMySQLBackend(cfg.DSN)
	default:
		return nil, fmt.Errorf("unsupported SQL driver: %s", cfg.Driver)
	}
}

func openSQLiteBackend(dataDir, rawDSN string) (*sqlBackend, error) {
	dsn := strings.TrimSpace(rawDSN)
	sqlitePath := ""
	isMemory := false

	if dsn == "" {
		sqlitePath = filepath.Join(dataDir, "netpulse.db")
		dsn = fmt.Sprintf(
			"file:%s?_pragma=journal_mode(WAL)&_pragma=busy_timeout(%d)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)",
			filepath.ToSlash(sqlitePath),
			defaultBusyTimeoutMs,
		)
	} else if strings.Contains(dsn, ":memory:") || strings.Contains(strings.ToLower(dsn), "mode=memory") {
		isMemory = true
		sqlitePath = ":memory:"
	} else {
		cleanPath := strings.TrimPrefix(dsn, "file:")
		if idx := strings.IndexByte(cleanPath, '?'); idx >= 0 {
			cleanPath = cleanPath[:idx]
		}
		if cleanPath != "" {
			sqlitePath = cleanPath
			if dir := filepath.Dir(cleanPath); dir != "" && dir != "." {
				if err := os.MkdirAll(dir, 0o700); err != nil {
					return nil, fmt.Errorf("create sqlite dir: %w", err)
				}
			}
		}
		if !strings.Contains(strings.ToLower(dsn), "busy_timeout") {
			sep := "?"
			if strings.Contains(dsn, "?") {
				sep = "&"
			}
			dsn += fmt.Sprintf("%s_pragma=busy_timeout(%d)&_pragma=journal_mode(WAL)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)", sep, defaultBusyTimeoutMs)
		}
	}

	writeDB, err := sql.Open("sqlite", dsn)
	if err != nil {
		return nil, fmt.Errorf("open sqlite write pool: %w", err)
	}
	// Single-writer pool eliminates intra-process SQLITE_BUSY write contention.
	writeDB.SetMaxOpenConns(1)
	writeDB.SetMaxIdleConns(1)
	writeDB.SetConnMaxLifetime(0)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := writeDB.PingContext(ctx); err != nil {
		_ = writeDB.Close()
		return nil, fmt.Errorf("ping sqlite write pool: %w", err)
	}

	journalMode := "WAL"
	if isMemory {
		journalMode = "MEMORY"
	} else {
		for _, pragma := range []string{
			fmt.Sprintf("PRAGMA busy_timeout=%d", defaultBusyTimeoutMs),
			"PRAGMA journal_mode=WAL",
			"PRAGMA synchronous=NORMAL",
			"PRAGMA foreign_keys=ON",
		} {
			if strings.Contains(pragma, "journal_mode") {
				var mode string
				if err := writeDB.QueryRowContext(ctx, pragma).Scan(&mode); err == nil && mode != "" {
					journalMode = strings.ToUpper(mode)
				}
			} else {
				_, _ = writeDB.ExecContext(ctx, pragma)
			}
		}
	}

	readDB := writeDB
	readPoolMax := 1
	sharedPool := true
	if !isMemory {
		readDB, err = sql.Open("sqlite", dsn)
		if err != nil {
			_ = writeDB.Close()
			return nil, fmt.Errorf("open sqlite read pool: %w", err)
		}
		readPoolMax = runtime.NumCPU()
		if readPoolMax < 4 {
			readPoolMax = 4
		}
		readDB.SetMaxOpenConns(readPoolMax)
		readDB.SetMaxIdleConns(max(2, readPoolMax/2))
		readDB.SetConnMaxLifetime(15 * time.Minute)
		sharedPool = false
	}

	displayTarget := sqlitePath
	if displayTarget == "" {
		displayTarget = "sqlite"
	}
	b := &sqlBackend{
		driver:        DriverSQLite,
		dsn:           dsn,
		displayTarget: displayTarget,
		sqlitePath:    sqlitePath,
		journalMode:   journalMode,
		writePoolMax:  1,
		readPoolMax:   readPoolMax,
		writeDB:       writeDB,
		readDB:        readDB,
		sharedPool:    sharedPool,
		lastHashes:    make(map[string][32]byte),
	}
	if err := b.initSchema(ctx); err != nil {
		_ = b.Close()
		return nil, err
	}
	return b, nil
}

func openMySQLBackend(rawDSN string) (*sqlBackend, error) {
	dsn := strings.TrimSpace(rawDSN)
	if dsn == "" {
		return nil, errors.New("DB_DRIVER=mysql requires DB_DSN to be configured")
	}
	mysqlCfg, err := mysql.ParseDSN(dsn)
	if err != nil {
		return nil, fmt.Errorf("invalid mysql DB_DSN: %w", err)
	}
	mysqlCfg.ParseTime = true
	if mysqlCfg.Params == nil {
		mysqlCfg.Params = make(map[string]string)
	}
	if mysqlCfg.Params["charset"] == "" {
		mysqlCfg.Params["charset"] = "utf8mb4"
	}
	if mysqlCfg.Timeout == 0 {
		mysqlCfg.Timeout = 10 * time.Second
	}
	if mysqlCfg.ReadTimeout == 0 {
		mysqlCfg.ReadTimeout = 30 * time.Second
	}
	if mysqlCfg.WriteTimeout == 0 {
		mysqlCfg.WriteTimeout = 30 * time.Second
	}
	formatted := mysqlCfg.FormatDSN()

	db, err := sql.Open("mysql", formatted)
	if err != nil {
		return nil, fmt.Errorf("open mysql pool: %w", err)
	}
	db.SetMaxOpenConns(25)
	db.SetMaxIdleConns(10)
	db.SetConnMaxLifetime(30 * time.Minute)
	db.SetConnMaxIdleTime(5 * time.Minute)

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	if err := db.PingContext(ctx); err != nil {
		_ = db.Close()
		return nil, fmt.Errorf("ping mysql: %w", err)
	}

	displayTarget := fmt.Sprintf("%s/%s", mysqlCfg.Addr, mysqlCfg.DBName)
	b := &sqlBackend{
		driver:        DriverMySQL,
		dsn:           formatted,
		displayTarget: displayTarget,
		journalMode:   "InnoDB / REPEATABLE-READ",
		writePoolMax:  25,
		readPoolMax:   25,
		writeDB:       db,
		readDB:        db,
		sharedPool:    true,
		mysqlCfg:      mysqlCfg,
		lastHashes:    make(map[string][32]byte),
	}
	if err := b.initSchema(ctx); err != nil {
		_ = b.Close()
		return nil, err
	}
	return b, nil
}

func (b *sqlBackend) Close() error {
	var firstErr error
	if !b.sharedPool && b.readDB != nil {
		if err := b.readDB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	if b.writeDB != nil {
		if err := b.writeDB.Close(); err != nil && firstErr == nil {
			firstErr = err
		}
	}
	return firstErr
}

func (b *sqlBackend) initSchema(ctx context.Context) error {
	var stmts []string
	if b.driver == DriverMySQL {
		stmts = []string{
			`CREATE TABLE IF NOT EXISTS schema_migrations (
				version INT NOT NULL PRIMARY KEY,
				applied_at VARCHAR(40) NOT NULL
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
			`CREATE TABLE IF NOT EXISTS kv_documents (
				doc_key VARCHAR(128) NOT NULL PRIMARY KEY,
				payload LONGTEXT NOT NULL,
				sha256 VARCHAR(64) NOT NULL,
				updated_at VARCHAR(40) NOT NULL
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
			`CREATE TABLE IF NOT EXISTS sessions (
				token_hash VARCHAR(64) NOT NULL PRIMARY KEY,
				user_id VARCHAR(128) NOT NULL,
				payload LONGTEXT NOT NULL,
				expires_at_ms BIGINT NOT NULL,
				INDEX idx_sessions_expires (expires_at_ms),
				INDEX idx_sessions_user (user_id)
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
			`CREATE TABLE IF NOT EXISTS audit_logs (
				seq BIGINT NOT NULL AUTO_INCREMENT PRIMARY KEY,
				id VARCHAR(64) NOT NULL,
				ts VARCHAR(40) NOT NULL,
				category VARCHAR(32) NOT NULL,
				severity VARCHAR(16) NOT NULL,
				action VARCHAR(64) NOT NULL,
				actor VARCHAR(128) NOT NULL,
				ip VARCHAR(64) NOT NULL,
				target VARCHAR(255) NOT NULL,
				details TEXT NOT NULL,
				INDEX idx_audit_ts (ts),
				INDEX idx_audit_cat_sev (category, severity)
			) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
		}
	} else {
		stmts = []string{
			`CREATE TABLE IF NOT EXISTS schema_migrations (
				version INTEGER PRIMARY KEY,
				applied_at TEXT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS kv_documents (
				doc_key TEXT PRIMARY KEY,
				payload TEXT NOT NULL,
				sha256 TEXT NOT NULL,
				updated_at TEXT NOT NULL
			)`,
			`CREATE TABLE IF NOT EXISTS sessions (
				token_hash TEXT PRIMARY KEY,
				user_id TEXT NOT NULL,
				payload TEXT NOT NULL,
				expires_at_ms INTEGER NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_sessions_expires ON sessions(expires_at_ms)`,
			`CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id)`,
			`CREATE TABLE IF NOT EXISTS audit_logs (
				seq INTEGER PRIMARY KEY AUTOINCREMENT,
				id TEXT NOT NULL,
				ts TEXT NOT NULL,
				category TEXT NOT NULL,
				severity TEXT NOT NULL,
				action TEXT NOT NULL,
				actor TEXT NOT NULL,
				ip TEXT NOT NULL,
				target TEXT NOT NULL,
				details TEXT NOT NULL
			)`,
			`CREATE INDEX IF NOT EXISTS idx_audit_ts ON audit_logs(ts)`,
			`CREATE INDEX IF NOT EXISTS idx_audit_cat_sev ON audit_logs(category, severity)`,
		}
	}

	return b.withRetry(ctx, func() error {
		for _, stmt := range stmts {
			if _, err := b.writeDB.ExecContext(ctx, stmt); err != nil {
				return fmt.Errorf("init schema (%s): %w", b.driver, err)
			}
		}
		var count int
		_ = b.writeDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM schema_migrations WHERE version = ?", currentSchemaVersion).Scan(&count)
		if count == 0 {
			now := time.Now().UTC().Format(time.RFC3339)
			if b.driver == DriverMySQL {
				_, err := b.writeDB.ExecContext(ctx, "INSERT IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)", currentSchemaVersion, now)
				return err
			}
			_, err := b.writeDB.ExecContext(ctx, "INSERT OR IGNORE INTO schema_migrations (version, applied_at) VALUES (?, ?)", currentSchemaVersion, now)
			return err
		}
		return nil
	})
}

func (b *sqlBackend) withRetry(ctx context.Context, fn func() error) error {
	backoffs := []time.Duration{50 * time.Millisecond, 150 * time.Millisecond, 400 * time.Millisecond}
	var lastErr error
	for attempt := 0; attempt <= len(backoffs); attempt++ {
		err := fn()
		if err == nil {
			return nil
		}
		lastErr = err
		if !isRetryableDBError(err) || attempt == len(backoffs) {
			return err
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(backoffs[attempt]):
		}
	}
	return lastErr
}

func isRetryableDBError(err error) bool {
	if err == nil {
		return false
	}
	var mysqlErr *mysql.MySQLError
	if errors.As(err, &mysqlErr) {
		// 1213 = Deadlock found when trying to get lock; 1205 = Lock wait timeout exceeded
		return mysqlErr.Number == 1213 || mysqlErr.Number == 1205
	}
	msg := strings.ToLower(err.Error())
	return strings.Contains(msg, "sqlite_busy") ||
		strings.Contains(msg, "database is locked") ||
		strings.Contains(msg, "table is locked") ||
		strings.Contains(msg, "deadlock found")
}

func (b *sqlBackend) upsertDocSQL() string {
	if b.driver == DriverMySQL {
		return `INSERT INTO kv_documents (doc_key, payload, sha256, updated_at)
			VALUES (?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE payload = VALUES(payload), sha256 = VALUES(sha256), updated_at = VALUES(updated_at)`
	}
	return `INSERT INTO kv_documents (doc_key, payload, sha256, updated_at)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(doc_key) DO UPDATE SET payload = excluded.payload, sha256 = excluded.sha256, updated_at = excluded.updated_at`
}

func (b *sqlBackend) upsertSessionSQL() string {
	if b.driver == DriverMySQL {
		return `INSERT INTO sessions (token_hash, user_id, payload, expires_at_ms)
			VALUES (?, ?, ?, ?)
			ON DUPLICATE KEY UPDATE user_id = VALUES(user_id), payload = VALUES(payload), expires_at_ms = VALUES(expires_at_ms)`
	}
	return `INSERT INTO sessions (token_hash, user_id, payload, expires_at_ms)
		VALUES (?, ?, ?, ?)
		ON CONFLICT(token_hash) DO UPDATE SET user_id = excluded.user_id, payload = excluded.payload, expires_at_ms = excluded.expires_at_ms`
}

func sha256Bytes(data []byte) [32]byte {
	return sha256.Sum256(data)
}

func sha256HexString(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

// loadStateMap loads all kv_documents and records their SHA-256 hashes for incremental dirty-key diffs.
func (b *sqlBackend) loadStateMap(ctx context.Context) (map[string]json.RawMessage, error) {
	rows, err := b.readDB.QueryContext(ctx, "SELECT doc_key, payload FROM kv_documents ORDER BY doc_key ASC")
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]json.RawMessage)
	hashes := make(map[string][32]byte)
	for rows.Next() {
		var key, payload string
		if err := rows.Scan(&key, &payload); err != nil {
			return nil, err
		}
		raw := []byte(payload)
		out[key] = json.RawMessage(raw)
		hashes[key] = sha256Bytes(raw)
	}
	if err := rows.Err(); err != nil {
		return nil, err
	}

	b.writeMu.Lock()
	b.lastHashes = hashes
	b.writeMu.Unlock()
	return out, nil
}

// saveStateDiff writes only changed or removed top-level keys in strict lexicographical order to prevent deadlocks.
func (b *sqlBackend) saveStateDiff(ctx context.Context, rawMap map[string]json.RawMessage) error {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()

	type pendingDoc struct {
		key     string
		payload []byte
		sum     [32]byte
	}
	var upserts []pendingDoc
	var deletes []string

	for k, v := range rawMap {
		sum := sha256Bytes(v)
		if prev, ok := b.lastHashes[k]; ok && prev == sum {
			continue
		}
		upserts = append(upserts, pendingDoc{key: k, payload: v, sum: sum})
	}
	for k := range b.lastHashes {
		if _, ok := rawMap[k]; !ok {
			deletes = append(deletes, k)
		}
	}
	if len(upserts) == 0 && len(deletes) == 0 {
		return nil
	}

	// Deterministic lock ordering eliminates circular lock deadlocks in MySQL.
	sort.Slice(upserts, func(i, j int) bool { return upserts[i].key < upserts[j].key })
	sort.Strings(deletes)
	now := time.Now().UTC().Format(time.RFC3339Nano)
	upsertSQL := b.upsertDocSQL()

	err := b.withRetry(ctx, func() error {
		tx, err := b.writeDB.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		for _, k := range deletes {
			if _, err := tx.ExecContext(ctx, "DELETE FROM kv_documents WHERE doc_key = ?", k); err != nil {
				_ = tx.Rollback()
				return err
			}
		}
		for _, doc := range upserts {
			if _, err := tx.ExecContext(ctx, upsertSQL, doc.key, string(doc.payload), hex.EncodeToString(doc.sum[:]), now); err != nil {
				_ = tx.Rollback()
				return err
			}
		}
		return tx.Commit()
	})
	if err != nil {
		return err
	}

	for _, k := range deletes {
		delete(b.lastHashes, k)
	}
	for _, doc := range upserts {
		b.lastHashes[doc.key] = doc.sum
	}
	return nil
}

// loadSessions loads all non-expired sessions and lazily cleans expired rows.
func (b *sqlBackend) loadSessions(ctx context.Context) (map[string]SessionRecord, error) {
	nowMs := time.Now().UnixMilli()
	_, _ = b.writeDB.ExecContext(ctx, "DELETE FROM sessions WHERE expires_at_ms <= ?", nowMs)

	rows, err := b.readDB.QueryContext(ctx, "SELECT payload FROM sessions WHERE expires_at_ms > ?", nowMs)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	out := make(map[string]SessionRecord)
	for rows.Next() {
		var payload string
		if err := rows.Scan(&payload); err != nil {
			return nil, err
		}
		var rec SessionRecord
		if json.Unmarshal([]byte(payload), &rec) == nil && rec.Token != "" && rec.ExpiresAt > nowMs {
			out[rec.Token] = rec
		}
	}
	return out, rows.Err()
}

func (b *sqlBackend) upsertSession(ctx context.Context, rec SessionRecord) error {
	raw, err := json.Marshal(rec)
	if err != nil {
		return err
	}
	hash := sha256HexString(rec.Token)
	userID := rec.UserID
	if userID == "" {
		userID = rec.Username
	}
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	return b.withRetry(ctx, func() error {
		_, execErr := b.writeDB.ExecContext(ctx, b.upsertSessionSQL(), hash, userID, string(raw), rec.ExpiresAt)
		return execErr
	})
}

func (b *sqlBackend) deleteSession(ctx context.Context, token string) error {
	hash := sha256HexString(token)
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	return b.withRetry(ctx, func() error {
		_, execErr := b.writeDB.ExecContext(ctx, "DELETE FROM sessions WHERE token_hash = ?", hash)
		return execErr
	})
}

func (b *sqlBackend) deleteSessionsByUser(ctx context.Context, userID string) error {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	return b.withRetry(ctx, func() error {
		_, execErr := b.writeDB.ExecContext(ctx, "DELETE FROM sessions WHERE user_id = ?", userID)
		return execErr
	})
}

func (b *sqlBackend) clearAllSessions(ctx context.Context) error {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	return b.withRetry(ctx, func() error {
		_, execErr := b.writeDB.ExecContext(ctx, "DELETE FROM sessions")
		return execErr
	})
}

func (b *sqlBackend) replaceSessions(ctx context.Context, sessions map[string]SessionRecord) error {
	nowMs := time.Now().UnixMilli()
	type row struct {
		hash    string
		userID  string
		payload string
		expMs   int64
	}
	var list []row
	for _, rec := range sessions {
		if rec.Token == "" || rec.ExpiresAt <= nowMs {
			continue
		}
		raw, err := json.Marshal(rec)
		if err != nil {
			continue
		}
		uid := rec.UserID
		if uid == "" {
			uid = rec.Username
		}
		list = append(list, row{hash: sha256HexString(rec.Token), userID: uid, payload: string(raw), expMs: rec.ExpiresAt})
	}
	sort.Slice(list, func(i, j int) bool { return list[i].hash < list[j].hash })

	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	return b.withRetry(ctx, func() error {
		tx, err := b.writeDB.BeginTx(ctx, nil)
		if err != nil {
			return err
		}
		if _, err := tx.ExecContext(ctx, "DELETE FROM sessions"); err != nil {
			_ = tx.Rollback()
			return err
		}
		stmt := b.upsertSessionSQL()
		for _, item := range list {
			if _, err := tx.ExecContext(ctx, stmt, item.hash, item.userID, item.payload, item.expMs); err != nil {
				_ = tx.Rollback()
				return err
			}
		}
		return tx.Commit()
	})
}

func (b *sqlBackend) appendAudit(ctx context.Context, entry AuditLogEntry) error {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	return b.withRetry(ctx, func() error {
		_, err := b.writeDB.ExecContext(
			ctx,
			`INSERT INTO audit_logs (id, ts, category, severity, action, actor, ip, target, details)
			 VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)`,
			entry.ID, entry.Timestamp, entry.Category, entry.Severity,
			entry.Action, entry.Actor, entry.IP, entry.Target, entry.Details,
		)
		return err
	})
}

func (b *sqlBackend) listAudit(ctx context.Context, limit int, category, severity, query string) ([]AuditLogEntry, int, int64, error) {
	if limit <= 0 || limit > 500 {
		limit = 100
	}
	var total int
	var approxBytes int64
	_ = b.readDB.QueryRowContext(ctx, "SELECT COUNT(*), COALESCE(SUM(LENGTH(details)+LENGTH(action)+LENGTH(target)+128), 0) FROM audit_logs").Scan(&total, &approxBytes)

	var conds []string
	var args []any
	if category != "" && category != "all" {
		conds = append(conds, "category = ?")
		args = append(args, category)
	}
	if severity != "" && severity != "all" {
		conds = append(conds, "severity = ?")
		args = append(args, severity)
	}
	q := strings.ToLower(strings.TrimSpace(query))
	if q != "" {
		like := "%" + q + "%"
		conds = append(conds, "(LOWER(action) LIKE ? OR LOWER(actor) LIKE ? OR LOWER(ip) LIKE ? OR LOWER(target) LIKE ? OR LOWER(details) LIKE ?)")
		args = append(args, like, like, like, like, like)
	}
	sqlQuery := "SELECT id, ts, category, severity, action, actor, ip, target, details FROM audit_logs"
	if len(conds) > 0 {
		sqlQuery += " WHERE " + strings.Join(conds, " AND ")
	}
	sqlQuery += " ORDER BY seq DESC LIMIT ?"
	args = append(args, limit)

	rows, err := b.readDB.QueryContext(ctx, sqlQuery, args...)
	if err != nil {
		return nil, total, approxBytes, err
	}
	defer rows.Close()

	out := make([]AuditLogEntry, 0, min(limit, 64))
	for rows.Next() {
		var e AuditLogEntry
		if err := rows.Scan(&e.ID, &e.Timestamp, &e.Category, &e.Severity, &e.Action, &e.Actor, &e.IP, &e.Target, &e.Details); err != nil {
			return nil, total, approxBytes, err
		}
		out = append(out, e)
	}
	return out, total, approxBytes, rows.Err()
}

func (b *sqlBackend) purgeAudit(ctx context.Context) error {
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	return b.withRetry(ctx, func() error {
		_, err := b.writeDB.ExecContext(ctx, "DELETE FROM audit_logs")
		return err
	})
}

func (b *sqlBackend) enforceAuditCap(ctx context.Context, maxBytes int64) (pruned bool, total int, approxBytes int64) {
	if maxBytes < 65536 {
		maxBytes = 65536
	}
	_ = b.readDB.QueryRowContext(ctx, "SELECT COUNT(*), COALESCE(SUM(LENGTH(details)+LENGTH(action)+LENGTH(target)+128), 0) FROM audit_logs").Scan(&total, &approxBytes)
	if approxBytes <= maxBytes || total <= 100 {
		return false, total, approxBytes
	}
	// Trim oldest 25% of rows by seq.
	dropCount := total / 4
	if dropCount < 1 {
		dropCount = 1
	}
	b.writeMu.Lock()
	defer b.writeMu.Unlock()
	err := b.withRetry(ctx, func() error {
		var cutoff int64
		offset := dropCount - 1
		err := b.writeDB.QueryRowContext(ctx, "SELECT seq FROM audit_logs ORDER BY seq ASC LIMIT 1 OFFSET ?", offset).Scan(&cutoff)
		if err != nil {
			return err
		}
		_, err = b.writeDB.ExecContext(ctx, "DELETE FROM audit_logs WHERE seq <= ?", cutoff)
		return err
	})
	if err == nil {
		pruned = true
		_ = b.readDB.QueryRowContext(ctx, "SELECT COUNT(*), COALESCE(SUM(LENGTH(details)+LENGTH(action)+LENGTH(target)+128), 0) FROM audit_logs").Scan(&total, &approxBytes)
	}
	return pruned, total, approxBytes
}

// migrateLegacyJSON imports legacy state.json, sessions.json, and audit.ndjson once if kv_documents is empty.
func (b *sqlBackend) migrateLegacyJSON(ctx context.Context, statePath, sessionPath, auditPath string) (bool, error) {
	var existingKeys int
	if err := b.readDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM kv_documents").Scan(&existingKeys); err != nil {
		return false, err
	}
	if existingKeys > 0 {
		return false, nil
	}

	rawStateBytes, err := os.ReadFile(statePath)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return false, nil
		}
		return false, err
	}
	var rawMap map[string]json.RawMessage
	if err := json.Unmarshal(rawStateBytes, &rawMap); err != nil {
		return false, fmt.Errorf("parse legacy state.json for migration: %w", err)
	}
	if err := b.saveStateDiff(ctx, rawMap); err != nil {
		return false, fmt.Errorf("migrate state.json to %s: %w", b.driver, err)
	}

	stamp := time.Now().UTC().Format("20060102150405")
	_ = os.Rename(statePath, fmt.Sprintf("%s.migrated.%s", statePath, stamp))

	if rawSess, sErr := os.ReadFile(sessionPath); sErr == nil {
		var list []SessionRecord
		if json.Unmarshal(rawSess, &list) == nil {
			nowMs := time.Now().UnixMilli()
			m := make(map[string]SessionRecord, len(list))
			for _, rec := range list {
				if rec.Token != "" && rec.ExpiresAt > nowMs {
					m[rec.Token] = rec
				}
			}
			_ = b.replaceSessions(ctx, m)
		}
		_ = os.Rename(sessionPath, fmt.Sprintf("%s.migrated.%s", sessionPath, stamp))
	}

	if f, aErr := os.Open(auditPath); aErr == nil {
		scanner := bufio.NewScanner(f)
		scanner.Buffer(make([]byte, 0, 64*1024), 1024*1024)
		for scanner.Scan() {
			line := strings.TrimSpace(scanner.Text())
			if line == "" {
				continue
			}
			var e AuditLogEntry
			if json.Unmarshal([]byte(line), &e) == nil {
				if e.ID == "" {
					e.ID = "aud-" + crypto.RandomHex(5)
				}
				if e.Timestamp == "" {
					e.Timestamp = time.Now().UTC().Format(time.RFC3339)
				}
				_ = b.appendAudit(ctx, e)
			}
		}
		_ = f.Close()
		_ = os.Rename(auditPath, fmt.Sprintf("%s.migrated.%s", auditPath, stamp))
	}

	b.migratedJSON = true
	return true, nil
}

func (b *sqlBackend) fileSizeBytes(ctx context.Context) int64 {
	if b.driver == DriverSQLite && b.sqlitePath != "" && b.sqlitePath != ":memory:" {
		if info, err := os.Stat(b.sqlitePath); err == nil {
			total := info.Size()
			if wal, err := os.Stat(b.sqlitePath + "-wal"); err == nil {
				total += wal.Size()
			}
			return total
		}
		return 0
	}
	if b.driver == DriverMySQL && b.mysqlCfg != nil && b.mysqlCfg.DBName != "" {
		var sz sql.NullInt64
		_ = b.readDB.QueryRowContext(
			ctx,
			"SELECT COALESCE(SUM(data_length + index_length), 0) FROM information_schema.tables WHERE table_schema = ?",
			b.mysqlCfg.DBName,
		).Scan(&sz)
		return sz.Int64
	}
	return 0
}

func (b *sqlBackend) counts(ctx context.Context) (keys, audits, sessions int) {
	_ = b.readDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM kv_documents").Scan(&keys)
	_ = b.readDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM audit_logs").Scan(&audits)
	_ = b.readDB.QueryRowContext(ctx, "SELECT COUNT(*) FROM sessions WHERE expires_at_ms > ?", time.Now().UnixMilli()).Scan(&sessions)
	return keys, audits, sessions
}

// createOnlineSnapshot produces a consistent online snapshot without blocking live readers.
func (b *sqlBackend) createOnlineSnapshot(ctx context.Context, backupDir string, keepCount, keepDays int) (DatabaseSnapshotInfo, error) {
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return DatabaseSnapshotInfo{}, fmt.Errorf("create db snapshot dir: %w", err)
	}
	now := time.Now().UTC()
	ts := now.Format("20060102-150405")
	randSuffix := crypto.RandomHex(3)

	var filename, fullPath, method string
	if b.driver == DriverSQLite {
		filename = fmt.Sprintf("netpulse-sqlite-%s-%s.db", ts, randSuffix)
		fullPath, _ = filepath.Abs(filepath.Join(backupDir, filename))
		method = "sqlite_vacuum_into"
		b.writeMu.Lock()
		err := b.withRetry(ctx, func() error {
			_, execErr := b.writeDB.ExecContext(ctx, "VACUUM INTO ?", fullPath)
			return execErr
		})
		b.writeMu.Unlock()
		if err != nil {
			_ = os.Remove(fullPath)
			return DatabaseSnapshotInfo{}, fmt.Errorf("sqlite online snapshot failed: %w", err)
		}
		_ = os.Chmod(fullPath, 0o600)
	} else {
		// MySQL: prefer mysqldump --single-transaction; pass password via MYSQL_PWD env (never argv).
		if dumpBin, lookErr := exec.LookPath("mysqldump"); lookErr == nil && b.mysqlCfg != nil {
			filename = fmt.Sprintf("netpulse-mysql-%s-%s.sql", ts, randSuffix)
			fullPath, _ = filepath.Abs(filepath.Join(backupDir, filename))
			method = "mysqldump_single_transaction"
			args := []string{"--single-transaction", "--quick", "--routines", "--skip-lock-tables"}
			if b.mysqlCfg.Net == "unix" && b.mysqlCfg.Addr != "" {
				args = append(args, "--socket="+b.mysqlCfg.Addr)
			} else {
				host, port := splitMySQLHostPort(b.mysqlCfg.Addr)
				args = append(args, "-h", host, "-P", port)
			}
			if b.mysqlCfg.User != "" {
				args = append(args, "-u", b.mysqlCfg.User)
			}
			args = append(args, b.mysqlCfg.DBName)

			outFile, fErr := os.OpenFile(fullPath, os.O_CREATE|os.O_TRUNC|os.O_WRONLY, 0o600)
			if fErr != nil {
				return DatabaseSnapshotInfo{}, fErr
			}
			cmd := exec.CommandContext(ctx, dumpBin, args...)
			cmd.Env = append(os.Environ(), "MYSQL_PWD="+b.mysqlCfg.Passwd)
			cmd.Stdout = outFile
			var errBuf strings.Builder
			cmd.Stderr = &errBuf
			runErr := cmd.Run()
			_ = outFile.Close()
			if runErr != nil {
				_ = os.Remove(fullPath)
				return DatabaseSnapshotInfo{}, fmt.Errorf("mysqldump failed: %s", strings.TrimSpace(errBuf.String()))
			}
		} else {
			// Pure-Go consistent fallback when mysqldump binary is absent inside minimal container images.
			filename = fmt.Sprintf("netpulse-mysql-%s-%s.json", ts, randSuffix)
			fullPath, _ = filepath.Abs(filepath.Join(backupDir, filename))
			method = "repeatable_read_json_dump"
			if err := b.exportTransactionalJSONSnapshot(ctx, fullPath); err != nil {
				_ = os.Remove(fullPath)
				return DatabaseSnapshotInfo{}, err
			}
		}
	}

	var size int64
	if info, err := os.Stat(fullPath); err == nil {
		size = info.Size()
	}
	pruneDatabaseSnapshots(backupDir, keepCount, keepDays)
	return DatabaseSnapshotInfo{
		Filename:  filename,
		Path:      fullPath,
		Driver:    b.driver,
		SizeBytes: size,
		CreatedAt: now.Format(time.RFC3339),
		Method:    method,
	}, nil
}

func (b *sqlBackend) exportTransactionalJSONSnapshot(ctx context.Context, outPath string) error {
	tx, err := b.readDB.BeginTx(ctx, &sql.TxOptions{Isolation: sql.LevelRepeatableRead, ReadOnly: true})
	if err != nil {
		return err
	}
	defer tx.Rollback()

	kv := make(map[string]json.RawMessage)
	rows, err := tx.QueryContext(ctx, "SELECT doc_key, payload FROM kv_documents ORDER BY doc_key ASC")
	if err != nil {
		return err
	}
	for rows.Next() {
		var k, v string
		if err := rows.Scan(&k, &v); err != nil {
			_ = rows.Close()
			return err
		}
		kv[k] = json.RawMessage([]byte(v))
	}
	_ = rows.Close()
	if err := rows.Err(); err != nil {
		return err
	}
	_ = tx.Commit()

	snapshot := map[string]any{
		"format":    "netpulse-db-snapshot-v1",
		"driver":    b.driver,
		"createdAt": time.Now().UTC().Format(time.RFC3339),
		"documents": kv,
	}
	buf, err := json.MarshalIndent(snapshot, "", "  ")
	if err != nil {
		return err
	}
	return atomicWriteFile(outPath, buf, 0o600)
}

func splitMySQLHostPort(addr string) (string, string) {
	if addr == "" {
		return "127.0.0.1", "3306"
	}
	if idx := strings.LastIndex(addr, ":"); idx > 0 && idx < len(addr)-1 {
		return strings.Trim(addr[:idx], "[]"), addr[idx+1:]
	}
	return strings.Trim(addr, "[]"), "3306"
}

func listDatabaseSnapshots(backupDir string) []DatabaseSnapshotInfo {
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return []DatabaseSnapshotInfo{}
	}
	type fileItem struct {
		info    DatabaseSnapshotInfo
		modTime time.Time
	}
	var items []fileItem
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, "netpulse-") {
			continue
		}
		if !strings.HasSuffix(name, ".db") && !strings.HasSuffix(name, ".sql") && !strings.HasSuffix(name, ".json") {
			continue
		}
		fi, err := entry.Info()
		if err != nil {
			continue
		}
		driver := DriverSQLite
		method := "sqlite_vacuum_into"
		switch {
		case strings.HasPrefix(name, "netpulse-mysql-") && strings.HasSuffix(name, ".sql"):
			driver = DriverMySQL
			method = "mysqldump_single_transaction"
		case strings.HasPrefix(name, "netpulse-mysql-"):
			driver = DriverMySQL
			method = "repeatable_read_json_dump"
		case strings.HasPrefix(name, "netpulse-json-"):
			driver = DriverJSON
			method = "json_file_snapshot"
		}
		items = append(items, fileItem{
			info: DatabaseSnapshotInfo{
				Filename:  name,
				Driver:    driver,
				SizeBytes: fi.Size(),
				CreatedAt: fi.ModTime().UTC().Format(time.RFC3339),
				Method:    method,
			},
			modTime: fi.ModTime().UTC(),
		})
	}
	sort.Slice(items, func(i, j int) bool {
		return items[i].modTime.After(items[j].modTime)
	})
	out := make([]DatabaseSnapshotInfo, 0, len(items))
	for _, it := range items {
		out = append(out, it.info)
	}
	return out
}

// pruneDatabaseSnapshots removes snapshots exceeding keepCount or older than keepDays while always keeping the single newest snapshot.
func pruneDatabaseSnapshots(backupDir string, keepCount, keepDays int) {
	if keepCount <= 0 && keepDays <= 0 {
		return
	}
	entries, err := os.ReadDir(backupDir)
	if err != nil {
		return
	}
	type fileEntry struct {
		path    string
		modTime time.Time
	}
	var files []fileEntry
	for _, entry := range entries {
		if entry.IsDir() {
			continue
		}
		name := entry.Name()
		if !strings.HasPrefix(name, "netpulse-") {
			continue
		}
		if !strings.HasSuffix(name, ".db") && !strings.HasSuffix(name, ".sql") && !strings.HasSuffix(name, ".json") {
			continue
		}
		fi, err := entry.Info()
		if err != nil {
			continue
		}
		files = append(files, fileEntry{
			path:    filepath.Join(backupDir, name),
			modTime: fi.ModTime().UTC(),
		})
	}
	sort.Slice(files, func(i, j int) bool {
		return files[i].modTime.After(files[j].modTime)
	})
	var cutoff time.Time
	if keepDays > 0 {
		cutoff = time.Now().UTC().AddDate(0, 0, -keepDays)
	}
	for idx, f := range files {
		if idx == 0 {
			continue // Always retain at least the newest snapshot.
		}
		overCount := keepCount > 0 && idx >= keepCount
		overAge := keepDays > 0 && f.modTime.Before(cutoff)
		if overCount || overAge {
			_ = os.Remove(f.path)
		}
	}
}
