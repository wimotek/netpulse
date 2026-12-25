# NetPulse — Go 单二进制多云与主机运维控制面

NetPulse 是一个基于 **Go 1.24 单二进制 + 嵌入式 React 前端 (`go:embed`)** 构建的企业级云主机与网络运维控制面。零外部运行时依赖、极低内存占用，同时支持 **Docker 容器化部署（支持管理宿主机 Docker 与 Host 网络 OpenResty）** 与 **Linux 宿主机一键原生安装（含 1Panel 风格 `netpctl` 命令行工具）**。

---

## 核心特性

- **单一静态二进制**：Go 后端与编译后的 React + Tailwind v4 前端完整内嵌于单个二进制文件，支持 `linux/amd64` 与 `linux/arm64`。
- **安全入口防护 (Security Entrance)**：开启后仅允许通过指定安全入口（`https://host:port/<entrance>`）访问登录页，直接访问根路径返回隐匿 404；支持常时比较校验、HMAC 签名 `HttpOnly` 票据与命令行应急重置（`netpctl reset entrance`）。
- **OpenResty Host 网络建站**：默认以 `network_mode: host` 与 1:1 统一目录（`/opt/netpulse/data/openresty`）部署 OpenResty，将 `conf/`、`sites/`、`certs/`、`logs/` 与 `docker-compose.yml` 全部收口至唯一宿主机目录，完整保留真实客户端 IP 并支持直接反代宿主机 `127.0.0.1` 服务。
- **非 root 最小权限运行**：支持自定义 `PUID` / `PGID`（兼容 `GUID` 别名，默认 `1000:1000`，拒绝 `0`）；容器启动时自动识别 `/var/run/docker.sock` 的 GID 并加入附加组，在非 root 状态下无缝管理宿主机 Docker。
- **灵活端口与 TLS 管理**：支持自定义或独立关闭 HTTP（`PORT=0`）或 HTTPS（`HTTPS_PORT=0`）监听端口；内置纯 Go ECDSA P-256 自签名证书与证书热重载。
- **多云与网络运维**：多厂商 DDNS / DNS 记录管理、OCI / AWS / 阿里云 / GCP 主机与弹性 IP 生命周期管理、OCI ARM 自动抢机、WebSSH 持久化终端、服务拨测监控、Cron 调度、配置快照迁移与 MCP 接口。
- **自适应明暗主题**：界面支持 **跟随系统（默认）/ 亮色 / 暗色** 三态无缝切换。

---

## 部署方式一：Docker Compose（推荐，支持管理宿主机 Docker）

本方式内置 `docker-cli` 与 `docker-cli-compose`，挂载宿主机 `/var/run/docker.sock` 与 **`/opt/netpulse:/opt/netpulse`**（1:1 同路径挂载，面板路径 = 宿主机真实路径 = Docker 挂载路径），容器以非 root 身份自动获得宿主机 Docker 权限，并可一键拉起 **`network_mode: host`** 模式的 OpenResty 网关（`/opt/netpulse/data/openresty`）。

```bash
# 1. 复制环境变量模板并按需修改端口、PUID/PGID 或安全入口
cp .env.example .env

# 2. 启动容器
docker compose up -d
```

核心挂载说明（详见 `docker-compose.yml`）：
- `/opt/netpulse:/opt/netpulse`：1:1 同路径挂载，与宿主机 systemd 安装完全一致。包含 `data/`（加密状态库、审计日志、备份、应用、Compose 编排、运行环境与 `openresty/`）和 `certs/`（TLS 证书），彻底避免容器内外路径错位（若自定义了非 1:1 挂载，仍可用 `HOST_DATA_DIR` 覆盖）。
- `/var/run/docker.sock:/var/run/docker.sock`：宿主机 Docker 控制通道（Go 主程序启动时通过内核 `Setgroups`/`Setgid`/`Setuid` 自动识别 socket GID 并以非 root 身份运行，无需任何 shell 入口脚本或 `su-exec`）。

---

## 部署方式二：Linux 宿主机一键安装（systemd + `netpctl`）

一键安装脚本会从 GitHub Releases（`wimotek/netpulse`）自动拉取对应架构（`amd64` / `arm64`）的静态二进制文件，创建非 root `netpulse` 系统用户（若宿主机安装了 Docker 会自动加入 `docker` 组），配置 `systemd` 守护服务，并安装类 1Panel 风格的 `netpctl` 命令行管理工具。

### 交互式一键安装

```bash
curl -fsSL https://raw.githubusercontent.com/wimotek/netpulse/main/scripts/install.sh | sudo bash
```

### 非交互式参数安装示例

```bash
sudo bash scripts/install.sh \
  --port 3000 \
  --https-port 3443 \
  --entrance my-secret-door \
  --puid 1000 \
  --pgid 1000 \
  -y
```

### `netpctl` 命令行管理（学习 1Panel `1pctl` 风格）

| 命令 | 说明 |
| --- | --- |
| `sudo netpctl` | 打开交互式编号管理菜单 |
| `sudo netpctl status \| start \| stop \| restart` | 查看状态 / 启停 / 重启 systemd 服务 |
| `sudo netpctl logs [行数]` | 实时查看 `journalctl` 服务日志 |
| `sudo netpctl user-info` | 查看面板访问地址、端口与安全入口状态 |
| `sudo netpctl set entrance <path>` | 设置或修改安全入口路径 |
| `sudo netpctl reset entrance` | **应急恢复**：关闭并清除安全入口（忘记入口时使用） |
| `sudo netpctl reset password [pass]` | 重置管理员密码（留空自动生成 16 位强密码） |
| `sudo netpctl set user <username>` | 修改管理员用户名 |
| `sudo netpctl set port` | 修改 HTTP / HTTPS 监听端口（输入 `0` 可关闭对应端口） |
| `sudo netpctl listen-ip <ipv4\|ipv6>` | 切换监听协议栈（`0.0.0.0` 或 `::`） |
| `sudo netpctl update [version]` | 从仓库在线更新至最新或指定版本 |
| `sudo netpctl uninstall` | 卸载系统服务与命令行工具 |

---

## 安全入口 (Security Entrance) 说明

> **Enabling security entrance will only allow logging in to the panel through specified security entrance.**

1. 可在面板 **安全与入口设置** 中开启，或在环境变量中设置 `SECURITY_ENTRANCE=<4-64位字母/数字/_->`，也可通过 `sudo netpctl set entrance <path>` 配置。
2. 启用后，访问 `https://<host>:<port>/<entrance>` 将在服务端完成常时校验并签发 `HttpOnly` HMAC 票据，随后跳转至登录页；未解锁直接访问根路径或 `/api/*` 将返回 404 / 403。
3. **Docker 环境忘记入口应急恢复**：
   ```bash
   docker exec -it netpulse netpulse user-info
   docker exec -it netpulse netpulse reset-entrance
   docker restart netpulse
   ```

---

## 从源码构建

```bash
# 完整编译前端 (web/dist) 并打包 Go 单二进制 (bin/netpulse)
make build

# 构建生产 Docker 镜像
make docker
```

目录结构：

```text
netpulse/
├── cmd/netpulse/          # Go 主程序入口、原生 CLI 子命令与内置 healthcheck
├── internal/
│   ├── bootstrap/         # 纯 Go 非 root 降权、目录授权、只读证书中转与 docker.sock GID 映射
│   └── ...                # 配置、AES/HMAC 加密、反爬虫、DNS、多云、主机面板、OpenResty、WebSSH、调度器
├── web/                   # 独立 React + Vite + Tailwind v4 前端与 embed.go
├── scripts/
│   ├── install.sh         # Linux 宿主机一键安装脚本
│   └── netpctl.sh         # 1Panel 风格命令行管理工具
├── Dockerfile             # 多阶段跨平台静态构建 + 纯 Go 非 root 运行时（无 shell entrypoint）
├── docker-compose.yml     # 生产 Docker Compose 编排
├── Makefile
└── LICENSE                # Apache-2.0 License
```

---

## 许可证

本项目采用 **Apache License 2.0** 开源协议，详见 [LICENSE](./LICENSE)。
