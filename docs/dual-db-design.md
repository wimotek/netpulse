# NetPulse SQLite3 & MySQL 双模控制面存储设计方案

> 状态：**已在控制面代码层落地**（`internal/store/sql_backend.go`、`internal/store/store.go`、`internal/config/config.go`、`internal/api/ops_routes.go`、`internal/scheduler/scheduler.go`）。默认启用纯 Go `modernc.org/sqlite`（WAL + 单写多读池），并支持 `DB_DRIVER=mysql` 切换至 MySQL/MariaDB 或 `DB_DRIVER=json` 兼容回退。因当前构建容器未安装 Go 工具链，发布前请在 Go 环境或 CI Docker 构建中执行 `go mod tidy && go vet ./... && go test -race ./...`。

## 1. 驱动选型（保持 `CGO_ENABLED=0` 单静态二进制）

- **SQLite3（默认单机模式）**：`modernc.org/sqlite`（纯 Go，无 CGO 依赖，兼容 `Dockerfile` 交叉编译 `linux/amd64` 与 `linux/arm64`）
- **MySQL / MariaDB（集群 / 多实例模式）**：`github.com/go-sql-driver/mysql`
- **环境变量配置**：
  - `DB_DRIVER`: `sqlite`（默认）| `mysql` | `json`（向后兼容旧版 `state.json` 自动迁移）
  - `DB_DSN`:
    - SQLite 示例：`file:/opt/netpulse/data/netpulse.db?_pragma=journal_mode(WAL)&_pragma=busy_timeout(10000)&_pragma=synchronous(NORMAL)&_pragma=foreign_keys(1)`
    - MySQL 示例：`netpulse:secret@tcp(127.0.0.1:3306)/netpulse?parseTime=true&charset=utf8mb4&loc=UTC`

## 2. 并发控制与防互锁（Deadlock / Lock Avoidance）

### SQLite3
- 启动即强制执行：`PRAGMA journal_mode=WAL; PRAGMA busy_timeout=10000; PRAGMA synchronous=NORMAL; PRAGMA foreign_keys=ON;`
- **读写分离连接池**：
  - 写连接池：`SetMaxOpenConns(1)` + `SetMaxIdleConns(1)`（彻底消除多 goroutine 并发写导致的 `SQLITE_BUSY`）
  - 读连接池：`SetMaxOpenConns(max(4, runtime.NumCPU()))`，配合 WAL 支持高并发无阻塞读
- 事务内严禁调用外部网络/SSH/子进程操作（避免长事务锁库）。

### MySQL
- 统一连接池：`SetMaxOpenConns(25)`、`SetMaxIdleConns(10)`、`SetConnMaxLifetime(30*time.Minute)`
- 统一事务隔离级别与加锁顺序：按固定主键顺序（如表名 → `id ASC`）执行批量更新，避免交叉锁引发 Deadlock（Error 1213）
- 对 `1213 Deadlock found` / `1205 Lock wait timeout` 实现带指数退避的短重试（最多 3 次，50ms → 150ms → 400ms）。

## 3. 表结构与平滑迁移

第一阶段保持最小改动、风险最低的 **Document + Index 双层表**（后续再按热点查询拆宽表）：

- `kv_documents(collection VARCHAR(64), id VARCHAR(128), node_id VARCHAR(64), payload JSON/TEXT, updated_at DATETIME(3), PRIMARY KEY(collection, id))`
- `audit_logs(id BIGINT/INTEGER AUTO_INCREMENT, ts DATETIME(3), category VARCHAR(32), severity VARCHAR(16), action VARCHAR(64), actor VARCHAR(64), ip VARCHAR(64), target VARCHAR(255), details TEXT)`（按 `ts` 建索引，替代 `audit.ndjson`）
- `sessions(token_hash VARCHAR(64) PRIMARY KEY, user_id VARCHAR(128), payload JSON/TEXT, expires_at DATETIME(3))`（按 `expires_at` 建索引并定时清理）
- `schema_migrations(version INT PRIMARY KEY, applied_at DATETIME(3))`

启动时若检测到 `state.json` 存在且 `schema_migrations` 为空，自动执行一次事务性导入并将原文件备份为 `state.json.migrated.<timestamp>`。

## 4. 定期备份与保留策略

- 已在 `internal/backup/manager.go` 和 `BackupSchedule` 中补齐 **双维度保留策略**：
  - `retentionCount`（保留最新 N 份）
  - `retentionDays`（仅保留最近 D 天内归档，同时始终至少保留最新 1 份防空窗）
- SQLite3 模式下执行在线一致快照：`VACUUM INTO '<backup_path>'`（不阻塞在线读）
- MySQL 模式下执行：`mysqldump --single-transaction --quick --routines`（不锁业务表）

## 5. 推荐落地步骤（在 Go 环境中执行）

1. `go get modernc.org/sqlite github.com/go-sql-driver/mysql`
2. 新增 `internal/store/repository.go` 抽象层，保留 `Store` 对外方法签名不变，先接通 `audit_logs` 与 `sessions`
3. 实现 `sqliteDriver` / `mysqlDriver` 的 `kv_documents` 读写与 `state.json` 自动迁移
4. 运行 `go test -race ./...` 压测并发读写（模拟 20 并发 SSL 绑定、监控上报、定时任务同时写入）
5. 在 `publish_netpulse.yml` / `Dockerfile` 保持 `CGO_ENABLED=0` 交叉编译双架构镜像
