package panel

import (
	"bufio"
	"context"
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"fmt"
	"io"
	"net"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/wimotek/netpulse/internal/store"
)

var (
	reDbIdentifier = regexp.MustCompile(`^[a-zA-Z_][a-zA-Z0-9_-]{0,63}$`)
	reDbCharset    = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,32}$`)
	reSafeFilename = regexp.MustCompile(`[^a-zA-Z0-9._-]+`)
)

// DatabaseSchemaSummary matches frontend DatabaseSchemaSummary.
type DatabaseSchemaSummary struct {
	Name       string `json:"name"`
	SizeBytes  int64  `json:"sizeBytes,omitempty"`
	SizeHuman  string `json:"sizeHuman,omitempty"`
	TableCount int    `json:"tableCount,omitempty"`
	Charset    string `json:"charset,omitempty"`
	Owner      string `json:"owner,omitempty"`
}

// DatabaseQueryResult matches frontend DatabaseQueryResult.
type DatabaseQueryResult struct {
	OK         bool       `json:"ok"`
	Engine     string     `json:"engine"`
	Database   string     `json:"database,omitempty"`
	DurationMs int64      `json:"durationMs"`
	Columns    []string   `json:"columns,omitempty"`
	Rows       [][]string `json:"rows,omitempty"`
	RawOutput  string     `json:"rawOutput"`
	RowCount   int        `json:"rowCount"`
	Error      string     `json:"error,omitempty"`
}

// DiscoveredDockerDb describes an auto-discovered database container.
type DiscoveredDockerDb struct {
	ContainerID     string `json:"containerId"`
	ContainerName   string `json:"containerName"`
	Image           string `json:"image"`
	Engine          string `json:"engine"`
	Status          string `json:"status"`
	State           string `json:"state"`
	SuggestedPort   int    `json:"suggestedPort"`
	SuggestedUser   string `json:"suggestedUsername"`
	AlreadyManaged  bool   `json:"alreadyManaged"`
}

// DatabaseManager manages MySQL, MariaDB, PostgreSQL, Redis, SQLite, and MongoDB instances.
type DatabaseManager struct {
	store *store.Store
	panel *Manager
}

// NewDatabaseManager constructs the database operations manager.
func NewDatabaseManager(st *store.Store, pm *Manager) *DatabaseManager {
	return &DatabaseManager{
		store: st,
		panel: pm,
	}
}

// ListInstances returns redacted database instance summaries.
func (dm *DatabaseManager) ListInstances(nodeID string) []store.PublicDatabaseInstance {
	raw := dm.store.ListDatabases(nodeID)
	out := make([]store.PublicDatabaseInstance, 0, len(raw))
	for _, d := range raw {
		out = append(out, d.ToPublic())
	}
	return out
}

// UpsertDatabaseInput carries create/update request payload for a database instance.
type UpsertDatabaseInput struct {
	Name            string `json:"name"`
	Engine          string `json:"engine"`
	Mode            string `json:"mode"`
	NodeID          string `json:"nodeId"`
	ContainerName   string `json:"containerName"`
	Host            string `json:"host"`
	Port            int    `json:"port"`
	Username        string `json:"username"`
	Password        string `json:"password"`
	ClearPassword   bool   `json:"clearPassword"`
	DefaultDatabase string `json:"defaultDatabase"`
	FilePath        string `json:"filePath"`
	Charset         string `json:"charset"`
	Notes           string `json:"notes"`
}

// CreateInstance validates and persists a new managed database instance.
func (dm *DatabaseManager) CreateInstance(input UpsertDatabaseInput) (store.PublicDatabaseInstance, error) {
	engine := strings.ToLower(strings.TrimSpace(input.Engine))
	if !isSupportedDbEngine(engine) {
		return store.PublicDatabaseInstance{}, errors.New("不支持的数据库引擎（支持 mysql/mariadb/postgresql/redis/sqlite/mongodb）")
	}
	mode := strings.ToLower(strings.TrimSpace(input.Mode))
	if mode == "" {
		if engine == "sqlite" {
			mode = "local_file"
		} else if strings.TrimSpace(input.ContainerName) != "" {
			mode = "docker"
		} else {
			mode = "remote"
		}
	}
	switch mode {
	case "docker", "remote", "local_file":
	default:
		return store.PublicDatabaseInstance{}, errors.New("无效的数据库连接模式")
	}

	nodeID := strings.TrimSpace(input.NodeID)
	if nodeID == "" {
		nodeID = "local"
	}
	containerName := strings.TrimSpace(input.ContainerName)
	if mode == "docker" {
		if _, err := ValidateContainerID(containerName); err != nil {
			return store.PublicDatabaseInstance{}, errors.New("Docker 模式必须提供有效的容器名称")
		}
	}
	filePath := strings.TrimSpace(input.FilePath)
	if engine == "sqlite" || mode == "local_file" {
		clean, err := SanitizePosixPath(filePath)
		if err != nil || clean == "/" {
			return store.PublicDatabaseInstance{}, errors.New("SQLite 模式必须提供有效的文件路径")
		}
		filePath = clean
	}

	host := strings.TrimSpace(input.Host)
	if host == "" {
		host = "127.0.0.1"
	}
	port := input.Port
	if port <= 0 || port > 65535 {
		port = defaultDbPort(engine)
	}
	user := strings.TrimSpace(input.Username)
	if user == "" {
		user = defaultDbUser(engine)
	}
	name := strings.TrimSpace(input.Name)
	if name == "" {
		if containerName != "" {
			name = containerName
		} else {
			name = fmt.Sprintf("%s@%s:%d", engine, host, port)
		}
	}

	rec := store.StoredDatabaseInstance{
		Name:            name,
		Engine:          engine,
		Mode:            mode,
		NodeID:          nodeID,
		ContainerName:   containerName,
		Host:            host,
		Port:            port,
		Username:        user,
		DefaultDatabase: strings.TrimSpace(input.DefaultDatabase),
		FilePath:        filePath,
		Charset:         firstNonEmpty(strings.TrimSpace(input.Charset), "utf8mb4"),
		Status:          "unverified",
		Notes:           strings.TrimSpace(input.Notes),
	}
	created, err := dm.store.CreateDatabase(rec, input.Password)
	if err != nil {
		return store.PublicDatabaseInstance{}, err
	}
	return created.ToPublic(), nil
}

// UpdateInstance modifies an existing database instance.
func (dm *DatabaseManager) UpdateInstance(id string, input UpsertDatabaseInput) (store.PublicDatabaseInstance, error) {
	if _, ok := dm.store.GetDatabase(id); !ok {
		return store.PublicDatabaseInstance{}, errors.New("数据库实例不存在")
	}
	var pwdPtr *string
	if input.Password != "" {
		p := input.Password
		pwdPtr = &p
	}
	updated, err := dm.store.UpdateDatabase(id, func(d *store.StoredDatabaseInstance) {
		if strings.TrimSpace(input.Name) != "" {
			d.Name = strings.TrimSpace(input.Name)
		}
		if eng := strings.ToLower(strings.TrimSpace(input.Engine)); isSupportedDbEngine(eng) {
			d.Engine = eng
		}
		if m := strings.ToLower(strings.TrimSpace(input.Mode)); m == "docker" || m == "remote" || m == "local_file" {
			d.Mode = m
		}
		if strings.TrimSpace(input.NodeID) != "" {
			d.NodeID = strings.TrimSpace(input.NodeID)
		}
		if input.ContainerName != "" {
			if valid, err := ValidateContainerID(input.ContainerName); err == nil {
				d.ContainerName = valid
			}
		}
		if strings.TrimSpace(input.Host) != "" {
			d.Host = strings.TrimSpace(input.Host)
		}
		if input.Port > 0 && input.Port <= 65535 {
			d.Port = input.Port
		}
		if input.Username != "" {
			d.Username = strings.TrimSpace(input.Username)
		}
		if input.DefaultDatabase != "" {
			d.DefaultDatabase = strings.TrimSpace(input.DefaultDatabase)
		}
		if input.FilePath != "" {
			if clean, err := SanitizePosixPath(input.FilePath); err == nil {
				d.FilePath = clean
			}
		}
		if input.Charset != "" {
			d.Charset = strings.TrimSpace(input.Charset)
		}
		d.Notes = strings.TrimSpace(input.Notes)
	}, pwdPtr, input.ClearPassword)
	if err != nil {
		return store.PublicDatabaseInstance{}, err
	}
	return updated.ToPublic(), nil
}

// DeleteInstance removes a managed database instance record.
func (dm *DatabaseManager) DeleteInstance(id string) (bool, error) {
	return dm.store.DeleteDatabase(id)
}

// DiscoverDockerDatabases scans Docker containers on nodeID to suggest manageable DB instances.
func (dm *DatabaseManager) DiscoverDockerDatabases(ctx context.Context, nodeID string) ([]DiscoveredDockerDb, error) {
	containers, err := dm.panel.ListContainers(ctx, nodeID, true)
	if err != nil {
		return nil, err
	}
	existing := make(map[string]struct{})
	for _, db := range dm.store.ListDatabases(nodeID) {
		if db.ContainerName != "" {
			existing[db.ContainerName] = struct{}{}
		}
	}

	discovered := make([]DiscoveredDockerDb, 0)
	for _, c := range containers {
		eng := inferEngineFromImage(c.Image)
		if eng == "" {
			continue
		}
		_, managed := existing[c.Name]
		discovered = append(discovered, DiscoveredDockerDb{
			ContainerID:    c.ShortID,
			ContainerName:  c.Name,
			Image:          c.Image,
			Engine:         eng,
			Status:         c.Status,
			State:          c.State,
			SuggestedPort:  defaultDbPort(eng),
			SuggestedUser:  defaultDbUser(eng),
			AlreadyManaged: managed,
		})
	}
	return discovered, nil
}

// TestConnection probes the database instance, records latency & version, and updates status in state.json.
func (dm *DatabaseManager) TestConnection(ctx context.Context, id string) (map[string]any, error) {
	db, ok := dm.store.GetDatabase(id)
	if !ok {
		return nil, errors.New("数据库实例不存在")
	}
	pwd, _ := dm.store.DecryptDatabasePassword(db)
	start := time.Now()

	var version string
	var probeErr error

	switch db.Engine {
	case "redis":
		if db.Mode == "docker" {
			res, err := dm.runDbCmd(ctx, db, pwd, "", "INFO server")
			if err != nil {
				probeErr = err
			} else if res.ExitCode != 0 {
				probeErr = errors.New(firstNonEmpty(strings.TrimSpace(res.Stderr), strings.TrimSpace(res.Stdout), "Redis 连接失败"))
			} else {
				version = extractRedisVersion(res.Stdout)
			}
		} else {
			out, err := redisExecCommand(db.Host, db.Port, db.Username, pwd, []string{"INFO", "server"}, 6*time.Second)
			if err != nil {
				probeErr = err
			} else {
				version = extractRedisVersion(out)
			}
		}
	case "sqlite":
		res, err := dm.runDbCmd(ctx, db, "", "", "SELECT sqlite_version();")
		if err != nil {
			probeErr = err
		} else if res.ExitCode != 0 {
			probeErr = errors.New(firstNonEmpty(strings.TrimSpace(res.Stderr), strings.TrimSpace(res.Stdout), "SQLite 不可读"))
		} else {
			version = "SQLite " + strings.TrimSpace(res.Stdout)
		}
	case "mysql", "mariadb":
		res, err := dm.runDbCmd(ctx, db, pwd, "", "SELECT VERSION();")
		if err != nil {
			probeErr = err
		} else if res.ExitCode != 0 {
			probeErr = errors.New(firstNonEmpty(strings.TrimSpace(res.Stderr), strings.TrimSpace(res.Stdout), "MySQL 连接失败"))
		} else {
			lines := nonEmptyLines(res.Stdout)
			if len(lines) > 0 {
				version = lines[len(lines)-1]
			}
		}
	case "postgresql":
		res, err := dm.runDbCmd(ctx, db, pwd, "", "SHOW server_version;")
		if err != nil {
			probeErr = err
		} else if res.ExitCode != 0 {
			probeErr = errors.New(firstNonEmpty(strings.TrimSpace(res.Stderr), strings.TrimSpace(res.Stdout), "PostgreSQL 连接失败"))
		} else {
			lines := nonEmptyLines(res.Stdout)
			if len(lines) > 0 {
				version = "PostgreSQL " + lines[len(lines)-1]
			}
		}
	case "mongodb":
		res, err := dm.runDbCmd(ctx, db, pwd, "", "db.version()")
		if err != nil {
			probeErr = err
		} else if res.ExitCode != 0 {
			probeErr = errors.New(firstNonEmpty(strings.TrimSpace(res.Stderr), strings.TrimSpace(res.Stdout), "MongoDB 连接失败"))
		} else {
			version = "MongoDB " + strings.TrimSpace(res.Stdout)
		}
	}

	// Fallback TCP reachability check for remote mode when CLI client binary is absent
	if probeErr != nil && db.Mode == "remote" && strings.Contains(strings.ToLower(probeErr.Error()), "executable file not found") {
		conn, dialErr := net.DialTimeout("tcp", net.JoinHostPort(db.Host, strconv.Itoa(db.Port)), 5*time.Second)
		if dialErr == nil {
			_ = conn.Close()
			probeErr = nil
			version = fmt.Sprintf("%s (TCP %s:%d 可达)", db.Engine, db.Host, db.Port)
		}
	}

	latency := int(time.Since(start).Milliseconds())
	now := time.Now().UTC().Format(time.RFC3339)
	status := "online"
	errMsg := ""
	if probeErr != nil {
		status = "offline"
		errMsg = probeErr.Error()
	}

	updated, _ := dm.store.UpdateDatabase(id, func(d *store.StoredDatabaseInstance) {
		d.Status = status
		d.LastLatencyMs = &latency
		d.LastCheckedAt = now
		d.LastError = errMsg
		if version != "" {
			d.Version = version
		}
	}, nil, false)

	return map[string]any{
		"ok":        probeErr == nil,
		"status":    status,
		"version":   version,
		"latencyMs": latency,
		"error":     errMsg,
		"database":  updated.ToPublic(),
	}, nil
}

// ListSchemas enumerates databases/schemas/tables/Redis keyspaces on an instance.
func (dm *DatabaseManager) ListSchemas(ctx context.Context, id string) (map[string]any, error) {
	db, ok := dm.store.GetDatabase(id)
	if !ok {
		return nil, errors.New("数据库实例不存在")
	}
	pwd, _ := dm.store.DecryptDatabasePassword(db)
	schemas := make([]DatabaseSchemaSummary, 0)

	switch db.Engine {
	case "mysql", "mariadb":
		q := "SELECT SCHEMA_NAME, DEFAULT_CHARACTER_SET_NAME FROM information_schema.SCHEMATA ORDER BY SCHEMA_NAME;"
		res, err := dm.runDbCmd(ctx, db, pwd, "", q)
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			return nil, errors.New(firstNonEmpty(strings.TrimSpace(res.Stderr), strings.TrimSpace(res.Stdout), "查询数据库列表失败"))
		}
		for _, ln := range nonEmptyLines(res.Stdout) {
			parts := strings.Split(ln, "\t")
			name := strings.TrimSpace(parts[0])
			if name == "" || strings.EqualFold(name, "SCHEMA_NAME") {
				continue
			}
			cs := ""
			if len(parts) > 1 {
				cs = strings.TrimSpace(parts[1])
			}
			schemas = append(schemas, DatabaseSchemaSummary{Name: name, Charset: cs})
		}

	case "postgresql":
		q := "SELECT datname, pg_size_pretty(pg_database_size(datname)), pg_get_userbyid(datdba) FROM pg_database WHERE datistemplate = false ORDER BY datname;"
		res, err := dm.runDbCmd(ctx, db, pwd, "", q)
		if err != nil {
			return nil, err
		}
		if res.ExitCode != 0 {
			return nil, errors.New(firstNonEmpty(strings.TrimSpace(res.Stderr), strings.TrimSpace(res.Stdout), "查询 PostgreSQL 数据库失败"))
		}
		for _, ln := range nonEmptyLines(res.Stdout) {
			parts := strings.Split(ln, "\t")
			if len(parts) == 0 || strings.TrimSpace(parts[0]) == "" {
				continue
			}
			s := DatabaseSchemaSummary{Name: strings.TrimSpace(parts[0])}
			if len(parts) > 1 {
				s.SizeHuman = strings.TrimSpace(parts[1])
			}
			if len(parts) > 2 {
				s.Owner = strings.TrimSpace(parts[2])
			}
			schemas = append(schemas, s)
		}

	case "redis":
		var infoOut string
		if db.Mode == "docker" {
			res, err := dm.runDbCmd(ctx, db, pwd, "", "INFO keyspace")
			if err != nil {
				return nil, err
			}
			infoOut = res.Stdout
		} else {
			out, err := redisExecCommand(db.Host, db.Port, db.Username, pwd, []string{"INFO", "keyspace"}, 6*time.Second)
			if err != nil {
				return nil, err
			}
			infoOut = out
		}
		for _, ln := range nonEmptyLines(infoOut) {
			if strings.HasPrefix(ln, "db") && strings.Contains(ln, ":") {
				parts := strings.SplitN(ln, ":", 2)
				schemas = append(schemas, DatabaseSchemaSummary{
					Name:      strings.TrimSpace(parts[0]),
					SizeHuman: strings.TrimSpace(parts[1]),
				})
			}
		}
		if len(schemas) == 0 {
			schemas = append(schemas, DatabaseSchemaSummary{Name: "db0", SizeHuman: "keys=0"})
		}

	case "sqlite":
		res, err := dm.runDbCmd(ctx, db, "", "", "SELECT name FROM sqlite_master WHERE type='table' ORDER BY name;")
		if err != nil {
			return nil, err
		}
		for _, ln := range nonEmptyLines(res.Stdout) {
			schemas = append(schemas, DatabaseSchemaSummary{Name: strings.TrimSpace(ln)})
		}

	case "mongodb":
		res, err := dm.runDbCmd(ctx, db, pwd, "", "db.adminCommand('listDatabases').databases.map(d => d.name + '\\t' + d.sizeOnDisk).join('\\n')")
		if err != nil {
			return nil, err
		}
		for _, ln := range nonEmptyLines(res.Stdout) {
			parts := strings.Split(ln, "\t")
			name := strings.TrimSpace(parts[0])
			if name != "" {
				s := DatabaseSchemaSummary{Name: name}
				if len(parts) > 1 {
					if sz, err := strconv.ParseInt(strings.TrimSpace(parts[1]), 10, 64); err == nil {
						s.SizeBytes = sz
					}
				}
				schemas = append(schemas, s)
			}
		}
	}

	return map[string]any{"schemas": schemas}, nil
}

// CreateSchema creates a new logical database with strict identifier validation.
func (dm *DatabaseManager) CreateSchema(ctx context.Context, id, name, charset string) (map[string]any, error) {
	db, ok := dm.store.GetDatabase(id)
	if !ok {
		return nil, errors.New("数据库实例不存在")
	}
	cleanName := strings.TrimSpace(name)
	if !reDbIdentifier.MatchString(cleanName) {
		return nil, errors.New("数据库名仅允许字母、数字、下划线和连字符，且须以字母或下划线开头")
	}
	cleanCharset := strings.TrimSpace(charset)
	if cleanCharset == "" {
		cleanCharset = "utf8mb4"
	}
	if !reDbCharset.MatchString(cleanCharset) {
		return nil, errors.New("无效的字符集名称")
	}
	pwd, _ := dm.store.DecryptDatabasePassword(db)

	var sqlStr string
	switch db.Engine {
	case "mysql", "mariadb":
		sqlStr = fmt.Sprintf("CREATE DATABASE IF NOT EXISTS `%s` CHARACTER SET %s;", cleanName, cleanCharset)
	case "postgresql":
		sqlStr = fmt.Sprintf(`CREATE DATABASE "%s";`, cleanName)
	default:
		return nil, fmt.Errorf("%s 引擎不支持直接创建逻辑库", db.Engine)
	}

	res, err := dm.runDbCmd(ctx, db, pwd, "", sqlStr)
	if err != nil {
		return nil, err
	}
	if res.ExitCode != 0 {
		return nil, errors.New(firstNonEmpty(strings.TrimSpace(res.Stderr), strings.TrimSpace(res.Stdout), "创建数据库失败"))
	}
	return map[string]any{
		"ok":      true,
		"name":    cleanName,
		"message": fmt.Sprintf("数据库 %s 创建成功", cleanName),
	}, nil
}

// ExecuteQuery runs an interactive SQL / Redis / MongoDB query and returns parsed columns & rows.
func (dm *DatabaseManager) ExecuteQuery(ctx context.Context, id, query, targetDb string) (DatabaseQueryResult, error) {
	db, ok := dm.store.GetDatabase(id)
	if !ok {
		return DatabaseQueryResult{}, errors.New("数据库实例不存在")
	}
	trimmed := strings.TrimSpace(query)
	if trimmed == "" {
		return DatabaseQueryResult{}, errors.New("查询语句不能为空")
	}
	if len(trimmed) > 32768 {
		return DatabaseQueryResult{}, errors.New("查询语句过长（最大 32KB）")
	}
	if strings.TrimSpace(targetDb) != "" && !reDbIdentifier.MatchString(strings.TrimSpace(targetDb)) {
		return DatabaseQueryResult{}, errors.New("目标数据库名无效")
	}

	pwd, _ := dm.store.DecryptDatabasePassword(db)
	start := time.Now()

	if db.Engine == "redis" && db.Mode != "docker" {
		tokens := strings.Fields(trimmed)
		out, err := redisExecCommand(db.Host, db.Port, db.Username, pwd, tokens, 10*time.Second)
		dur := time.Since(start).Milliseconds()
		if err != nil {
			return DatabaseQueryResult{
				OK:         false,
				Engine:     db.Engine,
				Database:   targetDb,
				DurationMs: dur,
				RawOutput:  err.Error(),
				Error:      err.Error(),
			}, nil
		}
		lines := nonEmptyLines(out)
		rows := make([][]string, 0, len(lines))
		for _, ln := range lines {
			rows = append(rows, []string{ln})
		}
		return DatabaseQueryResult{
			OK:         true,
			Engine:     db.Engine,
			Database:   targetDb,
			DurationMs: dur,
			Columns:    []string{"Result"},
			Rows:       rows,
			RawOutput:  out,
			RowCount:   len(rows),
		}, nil
	}

	res, err := dm.runDbCmd(ctx, db, pwd, strings.TrimSpace(targetDb), trimmed)
	dur := time.Since(start).Milliseconds()
	if err != nil {
		return DatabaseQueryResult{
			OK:         false,
			Engine:     db.Engine,
			Database:   targetDb,
			DurationMs: dur,
			RawOutput:  err.Error(),
			Error:      err.Error(),
		}, nil
	}
	if res.ExitCode != 0 {
		errTxt := firstNonEmpty(strings.TrimSpace(res.Stderr), strings.TrimSpace(res.Stdout), "查询执行失败")
		return DatabaseQueryResult{
			OK:         false,
			Engine:     db.Engine,
			Database:   targetDb,
			DurationMs: dur,
			RawOutput:  errTxt,
			Error:      errTxt,
		}, nil
	}

	cols, rows := parseTabTable(res.Stdout, db.Engine == "mysql" || db.Engine == "mariadb")
	return DatabaseQueryResult{
		OK:         true,
		Engine:     db.Engine,
		Database:   targetDb,
		DurationMs: dur,
		Columns:    cols,
		Rows:       rows,
		RawOutput:  res.Stdout,
		RowCount:   len(rows),
	}, nil
}

// BackupDatabase dumps a managed database into <dataDir>/backups/ and records a BackupArchiveRecord.
func (dm *DatabaseManager) BackupDatabase(ctx context.Context, id, targetDb, notes, actor, ip string) (store.BackupArchiveRecord, error) {
	db, ok := dm.store.GetDatabase(id)
	if !ok {
		return store.BackupArchiveRecord{}, errors.New("数据库实例不存在")
	}
	if strings.TrimSpace(targetDb) != "" && !reDbIdentifier.MatchString(strings.TrimSpace(targetDb)) {
		return store.BackupArchiveRecord{}, errors.New("目标数据库名无效")
	}
	pwd, _ := dm.store.DecryptDatabasePassword(db)

	var dumpRes CmdResult
	var err error
	ext := "sql"

	switch db.Engine {
	case "mysql", "mariadb":
		dumpBin := "mysqldump"
		if db.Engine == "mariadb" {
			dumpBin = "mariadb-dump"
		}
		args := []string{"--single-transaction", "--quick"}
		if db.Username != "" {
			args = append(args, "-u", db.Username)
		}
		if pwd != "" {
			args = append(args, "-p"+pwd)
		}
		if strings.TrimSpace(targetDb) != "" {
			args = append(args, strings.TrimSpace(targetDb))
		} else if db.DefaultDatabase != "" {
			args = append(args, db.DefaultDatabase)
		} else {
			args = append(args, "--all-databases")
		}
		if db.Mode == "docker" {
			dockerArgs := append([]string{"exec", db.ContainerName, dumpBin}, args...)
			dumpRes, err = dm.panel.RunNodeBin(ctx, db.NodeID, "docker", dockerArgs, "", 5*time.Minute)
			if err == nil && dumpRes.ExitCode != 0 && dumpBin == "mariadb-dump" {
				dockerArgs = append([]string{"exec", db.ContainerName, "mysqldump"}, args...)
				dumpRes, err = dm.panel.RunNodeBin(ctx, db.NodeID, "docker", dockerArgs, "", 5*time.Minute)
			}
		} else {
			args = append([]string{"-h", db.Host, "-P", strconv.Itoa(db.Port)}, args...)
			dumpRes, err = dm.panel.RunNodeBin(ctx, db.NodeID, dumpBin, args, "", 5*time.Minute)
		}

	case "postgresql":
		target := firstNonEmpty(strings.TrimSpace(targetDb), db.DefaultDatabase, "postgres")
		if db.Mode == "docker" {
			dockerArgs := []string{"exec"}
			if pwd != "" {
				dockerArgs = append(dockerArgs, "-e", "PGPASSWORD="+pwd)
			}
			dockerArgs = append(dockerArgs, db.ContainerName, "pg_dump", "-U", firstNonEmpty(db.Username, "postgres"), target)
			dumpRes, err = dm.panel.RunNodeBin(ctx, db.NodeID, "docker", dockerArgs, "", 5*time.Minute)
		} else {
			args := []string{"-h", db.Host, "-p", strconv.Itoa(db.Port), "-U", firstNonEmpty(db.Username, "postgres"), target}
			var env []string
			if pwd != "" {
				env = []string{"PGPASSWORD=" + pwd}
			}
			if IsLocalNode(db.NodeID) {
				dumpRes = dm.panel.RunLocalBin(ctx, "pg_dump", args, "", env, 5*time.Minute)
			} else {
				cmd := joinShellArgs("pg_dump", args)
				if pwd != "" {
					cmd = "PGPASSWORD=" + ShellQuote(pwd) + " " + cmd
				}
				dumpRes, err = dm.panel.RunSSHCommand(ctx, db.NodeID, cmd, 5*time.Minute)
			}
		}

	case "sqlite":
		dumpRes, err = dm.panel.RunNodeBin(ctx, db.NodeID, "sqlite3", []string{db.FilePath, ".dump"}, "", 2*time.Minute)

	case "redis":
		ext = "txt"
		res, rerr := dm.ExecuteQuery(ctx, id, "INFO all", "")
		if rerr != nil {
			return store.BackupArchiveRecord{}, rerr
		}
		dumpRes = CmdResult{Stdout: res.RawOutput, ExitCode: 0}

	default:
		return store.BackupArchiveRecord{}, fmt.Errorf("%s 引擎暂不支持自动逻辑备份", db.Engine)
	}

	if err != nil {
		return store.BackupArchiveRecord{}, err
	}
	if dumpRes.ExitCode != 0 {
		return store.BackupArchiveRecord{}, errors.New(firstNonEmpty(strings.TrimSpace(dumpRes.Stderr), strings.TrimSpace(dumpRes.Stdout), "数据库备份导出失败"))
	}

	backupDir := filepath.Join(dm.store.DataDir(), "backups")
	if err := os.MkdirAll(backupDir, 0o700); err != nil {
		return store.BackupArchiveRecord{}, err
	}
	safeName := reSafeFilename.ReplaceAllString(db.Name, "_")
	ts := time.Now().UTC().Format("20060102-150405")
	filename := fmt.Sprintf("db-%s-%s-%s.%s", db.Engine, safeName, ts, ext)
	fullPath := filepath.Join(backupDir, filename)
	payload := []byte(dumpRes.Stdout)
	if err := WriteFileAtomic(fullPath, payload, 0o600); err != nil {
		return store.BackupArchiveRecord{}, err
	}

	sum := sha256.Sum256(payload)
	hostname, _ := os.Hostname()
	now := time.Now().UTC().Format(time.RFC3339)

	rec, err := dm.store.AddBackupArchive(store.BackupArchiveRecord{
		Name:           fmt.Sprintf("DB %s (%s)", db.Name, firstNonEmpty(targetDb, db.DefaultDatabase, "all")),
		Kind:           "database_dump",
		Scopes:         []string{"databases"},
		Filename:       filename,
		StorageDir:     backupDir,
		SizeBytes:      int64(len(payload)),
		Sha256:         hex.EncodeToString(sum[:]),
		Encrypted:      false,
		IncludeSecrets: false,
		SourceHost:     hostname,
		DatabaseID:     db.ID,
		DatabaseName:   db.Name,
		ItemCounts:     map[string]int{"databases": 1},
		Notes:          strings.TrimSpace(notes),
		CreatedBy:      firstNonEmpty(actor, "admin"),
		CreatedAt:      now,
	})
	if err != nil {
		return store.BackupArchiveRecord{}, err
	}

	_, _ = dm.store.UpdateDatabase(id, func(d *store.StoredDatabaseInstance) {
		d.LastBackupAt = now
	}, nil, false)

	dm.store.AppendAudit(store.AuditLogEntry{
		Category: "database",
		Severity: "success",
		Action:   "DATABASE_BACKED_UP",
		Actor:    firstNonEmpty(actor, "admin"),
		IP:       ip,
		Target:   db.Name,
		Details:  fmt.Sprintf("Saved %s (%d bytes)", filename, len(payload)),
	})
	return rec, nil
}

func (dm *DatabaseManager) runDbCmd(ctx context.Context, db store.StoredDatabaseInstance, pwd, targetDb, query string) (CmdResult, error) {
	timeout := 30 * time.Second
	switch db.Engine {
	case "mysql", "mariadb":
		args := []string{"--batch", "--raw"}
		if db.Username != "" {
			args = append(args, "-u", db.Username)
		}
		if pwd != "" {
			args = append(args, "-p"+pwd)
		}
		useDb := firstNonEmpty(targetDb, db.DefaultDatabase)
		if useDb != "" {
			args = append(args, "-D", useDb)
		}
		args = append(args, "-e", query)
		if db.Mode == "docker" {
			dockerArgs := append([]string{"exec", db.ContainerName, "mysql"}, args...)
			res, err := dm.panel.RunNodeBin(ctx, db.NodeID, "docker", dockerArgs, "", timeout)
			if err == nil && res.ExitCode != 0 && strings.Contains(strings.ToLower(res.Stderr), "not found") {
				dockerArgs = append([]string{"exec", db.ContainerName, "mariadb"}, args...)
				return dm.panel.RunNodeBin(ctx, db.NodeID, "docker", dockerArgs, "", timeout)
			}
			return res, err
		}
		args = append([]string{"-h", db.Host, "-P", strconv.Itoa(db.Port)}, args...)
		return dm.panel.RunNodeBin(ctx, db.NodeID, "mysql", args, "", timeout)

	case "postgresql":
		useDb := firstNonEmpty(targetDb, db.DefaultDatabase, "postgres")
		psqlArgs := []string{"-U", firstNonEmpty(db.Username, "postgres"), "-d", useDb, "-A", "-F", "\t", "-t", "-c", query}
		if db.Mode == "docker" {
			dockerArgs := []string{"exec"}
			if pwd != "" {
				dockerArgs = append(dockerArgs, "-e", "PGPASSWORD="+pwd)
			}
			dockerArgs = append(dockerArgs, db.ContainerName, "psql")
			dockerArgs = append(dockerArgs, psqlArgs...)
			return dm.panel.RunNodeBin(ctx, db.NodeID, "docker", dockerArgs, "", timeout)
		}
		fullArgs := append([]string{"-h", db.Host, "-p", strconv.Itoa(db.Port)}, psqlArgs...)
		if IsLocalNode(db.NodeID) {
			var env []string
			if pwd != "" {
				env = []string{"PGPASSWORD=" + pwd}
			}
			return dm.panel.RunLocalBin(ctx, "psql", fullArgs, "", env, timeout), nil
		}
		cmd := joinShellArgs("psql", fullArgs)
		if pwd != "" {
			cmd = "PGPASSWORD=" + ShellQuote(pwd) + " " + cmd
		}
		return dm.panel.RunSSHCommand(ctx, db.NodeID, cmd, timeout)

	case "redis":
		tokens := strings.Fields(query)
		cliArgs := []string{}
		if pwd != "" {
			cliArgs = append(cliArgs, "-a", pwd, "--no-auth-warning")
		}
		cliArgs = append(cliArgs, tokens...)
		if db.Mode == "docker" {
			dockerArgs := append([]string{"exec", db.ContainerName, "redis-cli"}, cliArgs...)
			return dm.panel.RunNodeBin(ctx, db.NodeID, "docker", dockerArgs, "", timeout)
		}
		fullArgs := append([]string{"-h", db.Host, "-p", strconv.Itoa(db.Port)}, cliArgs...)
		return dm.panel.RunNodeBin(ctx, db.NodeID, "redis-cli", fullArgs, "", timeout)

	case "sqlite":
		return dm.panel.RunNodeBin(ctx, db.NodeID, "sqlite3", []string{"-header", "-separator", "\t", db.FilePath, query}, "", timeout)

	case "mongodb":
		useDb := firstNonEmpty(targetDb, db.DefaultDatabase, "admin")
		mArgs := []string{"--quiet", "--eval", query, useDb}
		if db.Mode == "docker" {
			dockerArgs := append([]string{"exec", db.ContainerName, "mongosh"}, mArgs...)
			return dm.panel.RunNodeBin(ctx, db.NodeID, "docker", dockerArgs, "", timeout)
		}
		return dm.panel.RunNodeBin(ctx, db.NodeID, "mongosh", mArgs, "", timeout)
	}
	return CmdResult{ExitCode: 1, Stderr: "unsupported engine"}, errors.New("unsupported engine")
}

// =========================================================================
// Pure-Go RESP2 Redis Client (zero external dependencies)
// =========================================================================

func redisExecCommand(host string, port int, username, password string, cmd []string, timeout time.Duration) (string, error) {
	conn, err := net.DialTimeout("tcp", net.JoinHostPort(host, strconv.Itoa(port)), timeout)
	if err != nil {
		return "", fmt.Errorf("连接 Redis %s:%d 失败: %w", host, port, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(timeout))
	rw := bufio.NewReadWriter(bufio.NewReader(conn), bufio.NewWriter(conn))

	if password != "" {
		var authCmd []string
		if username != "" {
			authCmd = []string{"AUTH", username, password}
		} else {
			authCmd = []string{"AUTH", password}
		}
		if err := writeRESPArray(rw.Writer, authCmd); err != nil {
			return "", err
		}
		if _, err := readRESPValue(rw.Reader); err != nil {
			return "", fmt.Errorf("Redis AUTH 失败: %w", err)
		}
	}

	if err := writeRESPArray(rw.Writer, cmd); err != nil {
		return "", err
	}
	return readRESPValue(rw.Reader)
}

func writeRESPArray(w *bufio.Writer, args []string) error {
	if _, err := fmt.Fprintf(w, "*%d\r\n", len(args)); err != nil {
		return err
	}
	for _, a := range args {
		if _, err := fmt.Fprintf(w, "$%d\r\n%s\r\n", len(a), a); err != nil {
			return err
		}
	}
	return w.Flush()
}

func readRESPValue(r *bufio.Reader) (string, error) {
	prefix, err := r.ReadByte()
	if err != nil {
		return "", err
	}
	line, err := r.ReadString('\n')
	if err != nil {
		return "", err
	}
	line = strings.TrimRight(line, "\r\n")
	switch prefix {
	case '+':
		return line, nil
	case '-':
		return "", errors.New(line)
	case ':':
		return line, nil
	case '$':
		n, err := strconv.Atoi(line)
		if err != nil {
			return "", err
		}
		if n < 0 {
			return "(nil)", nil
		}
		buf := make([]byte, n+2)
		if _, err := io.ReadFull(r, buf); err != nil {
			return "", err
		}
		return string(buf[:n]), nil
	case '*':
		n, err := strconv.Atoi(line)
		if err != nil {
			return "", err
		}
		if n < 0 {
			return "(nil)", nil
		}
		items := make([]string, 0, n)
		for i := 0; i < n; i++ {
			v, err := readRESPValue(r)
			if err != nil {
				return "", err
			}
			items = append(items, v)
		}
		return strings.Join(items, "\n"), nil
	default:
		return line, nil
	}
}

func extractRedisVersion(info string) string {
	for _, ln := range strings.Split(info, "\n") {
		if strings.HasPrefix(ln, "redis_version:") {
			return "Redis " + strings.TrimSpace(strings.TrimPrefix(ln, "redis_version:"))
		}
	}
	return "Redis"
}

func parseTabTable(raw string, firstRowIsHeader bool) ([]string, [][]string) {
	lines := nonEmptyLines(raw)
	if len(lines) == 0 {
		return []string{}, [][]string{}
	}
	var cols []string
	startIdx := 0
	if firstRowIsHeader && len(lines) >= 1 {
		cols = strings.Split(lines[0], "\t")
		startIdx = 1
	} else {
		firstParts := strings.Split(lines[0], "\t")
		cols = make([]string, len(firstParts))
		for i := range firstParts {
			cols[i] = fmt.Sprintf("col_%d", i+1)
		}
	}
	rows := make([][]string, 0, len(lines)-startIdx)
	for i := startIdx; i < len(lines); i++ {
		rows = append(rows, strings.Split(lines[i], "\t"))
	}
	return cols, rows
}

func nonEmptyLines(raw string) []string {
	var out []string
	for _, ln := range strings.Split(strings.ReplaceAll(raw, "\r\n", "\n"), "\n") {
		if strings.TrimSpace(ln) != "" {
			out = append(out, ln)
		}
	}
	return out
}

func isSupportedDbEngine(e string) bool {
	switch e {
	case "mysql", "mariadb", "postgresql", "redis", "sqlite", "mongodb":
		return true
	}
	return false
}

func defaultDbPort(engine string) int {
	switch engine {
	case "mysql", "mariadb":
		return 3306
	case "postgresql":
		return 5432
	case "redis":
		return 6379
	case "mongodb":
		return 27017
	default:
		return 0
	}
}

func defaultDbUser(engine string) string {
	switch engine {
	case "mysql", "mariadb":
		return "root"
	case "postgresql":
		return "postgres"
	default:
		return ""
	}
}

func inferEngineFromImage(image string) string {
	lower := strings.ToLower(image)
	switch {
	case strings.Contains(lower, "mariadb"):
		return "mariadb"
	case strings.Contains(lower, "mysql") || strings.Contains(lower, "percona"):
		return "mysql"
	case strings.Contains(lower, "postgres") || strings.Contains(lower, "timescale") || strings.Contains(lower, "postgis"):
		return "postgresql"
	case strings.Contains(lower, "redis") || strings.Contains(lower, "valkey") || strings.Contains(lower, "keydb"):
		return "redis"
	case strings.Contains(lower, "mongo"):
		return "mongodb"
	default:
		return ""
	}
}
