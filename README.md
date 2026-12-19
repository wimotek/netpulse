# NetPlus — 多云主机、DNS 自动化与 OCI ARM 抢注控制台

NetPlus 是一套可独立自托管的多云运维与 DNS 自动化控制平台，聚焦于 **多云主机实例管理（OCI / AWS / 阿里云 / GCP）、主机运维面板与 WebSSH 终端、实例多域名绑定与 IP 换绑、域名 DNS 记录管理、免 `main.tf` Oracle OCI ARM 自动抢注、定时同步策略、HTTPS 证书托管与审计日志**。

- **Docker Hub 镜像**：`wimotek/netplus:latest`
- **GHCR 镜像**：`ghcr.io/wimotek/netplus:latest`
- **独立项目目录**：`netpulse/`（与根目录预览环境入口完全隔离，可直接用于生产部署或独立打包）
- **开源协议**：[Apache License 2.0](./LICENSE)

---

## 核心功能

- **多云主机管理（OCI / AWS / 阿里云 / GCP）**
  - 通过云凭证自动拉取实例清单，支持一键导入全部或单台导入并自动去重。
  - 实例分组管理、实时连通性/资源监控，支持 **重启、强制重启、关机、强制关机** 远程电源控制。
  - 弹性公网 IPv4 / IPv6 在线查看、新增、更换与删除（原生调用对应云厂商 API）。
  - 单台实例支持**绑定多个域名规则**，并可一键或按策略同步更新对应 DNS 记录。
- **主机运维面板 & WebSSH 终端**
  - 集成主机状态监控、网站与 Nginx 管理、SSL/ACME 证书、数据库（MySQL/PostgreSQL/Redis）、容器编排、文件管理与服务防火墙。
  - 支持多窗口悬浮终端与文件浏览器，WebSSH 同时支持 HTTP (`WS`) 与纯 HTTPS (`WSS`) 模式。
- **域名 DNS 记录管理 & 多服务商集成**
  - 统一在「DNS 服务商」配置凭证（支持 Cloudflare、DNSPod、阿里云 DNS、Route 53、Porkbun、Namecheap、华为云、Webhook），未配置服务商不展示冗余选项。
  - 实时拉取与批量同步 IPv4/IPv6 解析记录，支持在线新增、修改、删除、按分组/关键字搜索。
- **定时同步策略（Cron 调度）**
  - 支持定时批量/指定实例执行 **增/换/删公网 IP + 自动同步至已绑定域名 DNS**，并记录完整执行历史。
- **免 `main.tf` Oracle OCI ARM 自动抢注**
  - 直接通过云凭证自动拉取可用区、子网、镜像等参数，无需手动编写或上传 Terraform `main.tf`。
  - 支持私钥指纹自动计算、多区域配置对齐、定时重试与抢注成功通知。
- **非 root 容器安全、灵活端口与 HTTPS 证书托管**
  - **严格非 root 运行**：默认 `PUID=1000`、`PGID=1000`（同时兼容 `GUID`），拒绝 `0`（root）运行，挂载目录与只读证书（`/certs:ro`）由入口脚本安全中转权限后通过 `su-exec` 降权启动。
  - **端口自由自定义与独立开关**：支持自定义 `PORT`（或 `HTTP_PORT`）与 `HTTPS_PORT`，两者均可单独设为 `0` / `false` / `off` / `disabled` 关闭（至少保留一个监听端口），容器健康检查自动适配。
  - 未挂载外部证书时，支持自动或自定义参数生成持久化自签证书（自定义 CN / SAN 域名与 IP / 有效期），并支持在线下载公钥。
- **多语言、多主题与多渠道告警**
  - 支持中文 / English / 日本語 / Deutsch / Español；明暗主题支持 **跟随系统（默认）/ 浅色 / 深色** 并自动记忆。
  - 支持邮件（SMTP）、Telegram、Server 酱、Bark、Discord、Webhook 多通道事件通知与完整审计日志。

---

## 目录结构

```text
.
├── .github/workflows/
│   └── push_to_public.yml             # 私有仓库同步至公开生产仓库工作流
├── netpulse/                          # 独立可部署的生产项目目录
│   ├── src/                           # React + Tailwind CSS 前端界面（默认跟随系统主题）
│   ├── server/                        # 多云 API (OCI / AWS / 阿里云 / GCP)、DNS 同步、面板、WebSSH、调度与通知服务
│   ├── server.ts                      # Express + WebSocket 后端与生产静态资源服务入口
│   ├── Dockerfile                     # 标准四阶段多架构构建（宿主机架构原生编译，默认 1000:1000）
│   ├── Dockerfile.release             # 预编译产物镜像（仅打包已验证的 dist/ 与 dist-server/，零源码）
│   ├── Dockerfile.release.dockerignore# 发布上下文白名单
│   ├── docker-compose.yml             # Docker Compose 生产编排模板
│   ├── docker-entrypoint.sh           # 非 root 降权（PUID/PGID/GUID 默认 1000:1000）与证书中转脚本
│   ├── scripts/build-and-push.sh      # 本地一键「先编译 -> 冒烟校验 -> 推送多架构镜像」脚本
│   ├── .github/workflows/             # 独立仓库自动编译冒烟并推送 GHCR & Docker Hub 的 CI 工作流
│   ├── .env.example                   # 生产环境变量模板
│   ├── LICENSE                        # Apache License 2.0
│   └── package.json
├── LICENSE                            # Apache License 2.0
└── README.md
```

---

## 快速部署（零环境变量开箱即用）

### 方式 1：`docker run` 一键启动（默认非 root `1000:1000`）

无需配置任何环境变量，容器默认以非 root (`1000:1000`) 运行，同时监听 HTTP (`3000`) 与 HTTPS (`3443`)，未挂载外部证书时自动生成持久化自签证书：

```bash
# 使用 Docker Hub 镜像（也可替换为 ghcr.io/wimotek/netplus:latest）
docker run -d --name netplus --restart unless-stopped \
  -p 3000:3000 \
  -p 3443:3443 \
  -v netplus_data:/data \
  wimotek/netplus:latest
```

### 方式 2：自定义 PUID / PGID（兼容 GUID）及端口开关

```bash
# 示例 A：自定义非 root UID/GID + 自定义端口
docker run -d --name netplus --restart unless-stopped \
  -e PUID=1001 \
  -e PGID=1001 \
  -e PORT=8080 \
  -e HTTPS_PORT=8443 \
  -p 8080:8080 \
  -p 8443:8443 \
  -v /data/netplus:/data \
  wimotek/netplus:latest

# 示例 B：关闭 HTTP，仅开放 HTTPS（复用宝塔只读证书）
docker run -d --name netplus --restart unless-stopped \
  -e PUID=1000 \
  -e GUID=1000 \
  -e PORT=0 \
  -e HTTPS_PORT=8443 \
  -p 8443:8443 \
  -v /data/netplus:/data \
  -v /www/server/panel/vhost/cert/<你的域名>:/certs:ro \
  wimotek/netplus:latest

# 示例 C：关闭内置 HTTPS，仅监听本地 HTTP 供反向代理转发
docker run -d --name netplus --restart unless-stopped \
  -e PORT=3000 \
  -e HTTPS_PORT=0 \
  -p 127.0.0.1:3000:3000 \
  -v netplus_data:/data \
  wimotek/netplus:latest
```

> - 命令行验证 HTTPS 请使用 `curl -k https://127.0.0.1:3443/api/health`（直接执行 `curl 127.0.0.1:3443` 是明文 HTTP 连接 TLS 端口，会返回 `Empty reply from server`）。
> - 启动参数与故障排查日志可直接查看：`docker logs -f netplus`。

### 方式 3：Docker Compose 部署

```bash
cd netpulse
# 拉取预构建镜像启动（全部环境变量均已内置默认值，如需自定义再编辑 docker-compose.yml 或 .env）
docker compose pull && docker compose up -d

# 或本地从源码编译构建并启动
docker compose up -d --build
```

启动后直接访问 `http://<服务器IP>:3000` 或 `https://<服务器IP>:3443` 登录（无公开「创建管理员」页面，安全性更高）。未设置 `ADMIN_PASSWORD` 时，请运行 `docker logs netplus` 查看首次自动生成的随机初始密码，登录后在「安全设置」修改即可。

---

## 先编译源码再构建 / 推送镜像

### 1. 本地一键脚本（推荐）

脚本会严格按顺序执行：`tsc --noEmit` → Vite 前端编译（`dist/`）→ esbuild 后端打包（`dist-server/server.mjs`）→ 本地生产模式启动冒烟验证（`/api/health` 与首页 HTML）→ 验证通过后再通过 `Dockerfile.release` 构建并推送多架构镜像：

```bash
cd netpulse
chmod +x scripts/build-and-push.sh

# 编译校验并推送至 Docker Hub（默认 wimotek/netplus:latest）
./scripts/build-and-push.sh wimotek/netplus latest

# 编译校验并推送至 GHCR
./scripts/build-and-push.sh ghcr.io/wimotek/netplus latest

# 仅本地编译、冒烟测试并构建镜像（不推送远程仓库）
NO_PUSH=true ./scripts/build-and-push.sh wimotek/netplus local
```

### 2. 手动分步编译与打包

```bash
cd netpulse
npm install --include=dev
npm run build:all   # 等价于 tsc --noEmit && vite build && esbuild -> dist-server/server.mjs

docker buildx build -f Dockerfile.release \
  --platform linux/amd64,linux/arm64 \
  --push \
  -t wimotek/netplus:latest \
  -t ghcr.io/wimotek/netplus:latest .
```

---

## 常用环境变量（全部可选，均带默认值）

以下变量均可通过 `-e`、`docker-compose.yml` 或 `.env` 覆盖；不配置（保持 `#` 注释）即使用默认值：

| 变量名 | 默认值 | 说明 |
| --- | --- | --- |
| `PUID` | `1000` | 非 root 运行用户 UID（禁止设为 `0`） |
| `PGID` / `GUID` | `1000` | 非 root 运行用户组 GID（`PGID` 优先，兼容 `GUID`，禁止设为 `0`） |
| `HOST` | `0.0.0.0` | HTTP / HTTPS 监听绑定地址 |
| `PORT` / `HTTP_PORT` | `3000` | HTTP 监听端口（`HTTP_PORT` 优先；设为 `0` / `false` / `off` / `disabled` 可关闭 HTTP） |
| `HTTPS_PORT` | `3443` | HTTPS 监听端口（设为 `0` / `false` / `off` / `disabled` 可关闭内置 HTTPS；与 HTTP 至少保留开启一个） |
| `DATA_DIR` | `/data` | 配置、持久化加密密钥、自签证书与审计日志目录 |
| `TLS_CERT_DIR` | `/certs` | 外部 SSL 证书只读挂载目录（支持宝塔 `fullchain.pem`/`privkey.pem`） |
| `TLS_AUTO_SELF_SIGNED` | `true` | 未挂载 `/certs` 时是否自动生成持久化自签证书 |
| `TLS_SELF_SIGNED_CN` | `netplus.local` | 自动自签证书默认 CN |
| `ADMIN_USERNAME` / `ADMIN_PASSWORD` | `admin` / 随机强密码 | 首次启动初始管理员账号密码（仅数据库为空时初始化一次；留空密码将自动生成 16 位随机强密码并输出到 `docker logs netplus`） |
| `APP_ENCRYPTION_KEY` | 自动生成 | 64 位十六进制 AES-256 凭据加密密钥（未配置时自动持久化于 `DATA_DIR/.app.key`） |
| `AUDIT_MAX_SIZE_BYTES` | `5242880` | 审计日志文件容量上限（字节，默认 5MB，超出自动轮转） |

---

## 本地开发调试

```bash
cd netpulse
npm install --include=dev
npm run dev
```

开发服务默认监听 `http://localhost:3000`。

---

## 开源许可

本项目采用 [Apache License 2.0](./LICENSE) 开源协议。你可以自由地将其用于个人或商业场景，修改并二次分发时请保留原始版权、许可与变更声明。
