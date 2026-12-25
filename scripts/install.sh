#!/usr/bin/env bash
set -euo pipefail

# ============================================================================
# NetPulse One-Click Host Installer (Linux systemd + non-root + netpctl)
# Usage:
#   curl -fsSL https://raw.githubusercontent.com/wimotek/netpulse/main/scripts/install.sh | sudo bash
#   sudo bash install.sh --port 3000 --https-port 3443 --entrance mydoor -y
#   sudo bash install.sh --uninstall [--purge] [-y]
# ============================================================================

PRIMARY_REPO="${NETPULSE_REPO:-wimotek/netpulse}"
VERSION="latest"
PORT_VAL="3000"
HTTPS_PORT_VAL="3443"
ENTRANCE_VAL=""
DATA_DIR_VAL="/opt/netpulse/data"
CERT_DIR_VAL="/opt/netpulse/certs"
OPENRESTY_DIR_VAL="/opt/netpulse/data/openresty"
PUID_VAL="1000"
PGID_VAL="1000"
NON_INTERACTIVE="false"
UNINSTALL_MODE="false"
PURGE_MODE="false"
SERVICE_USER="netpulse"
SERVICE_NAME="netpulse"
BIN_PATH="/usr/local/bin/netpulse"
CTL_PATH="/usr/local/bin/netpctl"
ENV_FILE="/etc/netpulse/netpulse.env"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

info() { printf "${CYAN}[NetPulse]${NC} %s\n" "$*"; }
ok()   { printf "${GREEN}[NetPulse]${NC} %s\n" "$*"; }
warn() { printf "${YELLOW}[NetPulse]${NC} %s\n" "$*"; }
err()  { printf "${RED}[NetPulse]${NC} %s\n" "$*" >&2; }

parse_args() {
  while [[ $# -gt 0 ]]; do
    case "$1" in
      --port) PORT_VAL="$2"; shift 2 ;;
      --https-port) HTTPS_PORT_VAL="$2"; shift 2 ;;
      --entrance) ENTRANCE_VAL="$2"; shift 2 ;;
      --data-dir) DATA_DIR_VAL="$2"; shift 2 ;;
      --puid) PUID_VAL="$2"; shift 2 ;;
      --pgid|--guid) PGID_VAL="$2"; shift 2 ;;
      --version) VERSION="$2"; shift 2 ;;
      --repo) PRIMARY_REPO="$2"; shift 2 ;;
      -u|--uninstall) UNINSTALL_MODE="true"; shift ;;
      --purge) PURGE_MODE="true"; shift ;;
      -y|--yes) NON_INTERACTIVE="true"; shift ;;
      -h|--help)
        cat <<'EOF'
NetPulse 宿主机一键安装/卸载脚本

参数选项:
  --port <port|0>        HTTP 监听端口 (默认 3000，0 表示关闭)
  --https-port <port|0>  HTTPS 监听端口 (默认 3443，0 表示关闭)
  --entrance <path|off>  安全入口路径 (默认随机生成 10 位入口，传 off 关闭)
  --data-dir <dir>       持久化数据目录 (默认 /opt/netpulse/data)
  --puid <uid>           非 root 运行 UID (默认 1000，禁止为 0)
  --pgid <gid>           非 root 运行 GID (默认 1000，禁止为 0)
  --version <tag>        指定安装版本 (默认 latest)
  --repo <owner/repo>    指定 GitHub 发布仓库 (默认 wimotek/netpulse)
  -u, --uninstall        卸载 NetPulse 系统服务及命令行工具
  --purge                配合 --uninstall 使用，同时删除配置与数据目录
  -y, --yes              跳过交互确认，直接使用默认/传入参数执行
EOF
        exit 0
        ;;
      *) err "未知参数: $1"; exit 1 ;;
    esac
  done
}

is_positive_int() {
  [[ "$1" =~ ^[0-9]+$ ]] && (( "$1" > 0 ))
}

is_valid_port_or_off() {
  case "$1" in
    0|off|false|disabled) return 0 ;;
  esac
  [[ "$1" =~ ^[0-9]+$ ]] && (( "$1" >= 1 && "$1" <= 65535 ))
}

generate_random_entrance() {
  tr -dc 'a-z0-9' </dev/urandom 2>/dev/null | head -c 10 || printf 'np%s' "$(date +%s | tail -c 8)"
}

check_environment() {
  if [[ "$(uname -s)" != "Linux" ]]; then
    err "宿主机一键安装仅支持 Linux 系统"
    exit 1
  fi
  if [[ "$(id -u)" -ne 0 ]]; then
    err "请使用 root 权限运行安装脚本 (例如: sudo bash install.sh)"
    exit 1
  fi
  if [[ "$UNINSTALL_MODE" != "true" ]]; then
    for cmd in curl tar systemctl; do
      if ! command -v "$cmd" >/dev/null 2>&1; then
        err "缺少必要系统工具: $cmd，请先安装后重试"
        exit 1
      fi
    done
  fi
}

detect_arch() {
  case "$(uname -m)" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) err "暂不支持的 CPU 架构: $(uname -m)"; exit 1 ;;
  esac
}

prompt_config() {
  local default_entrance
  default_entrance="$(generate_random_entrance)"

  if [[ "$NON_INTERACTIVE" == "true" || ! -t 0 ]]; then
    if [[ -z "$ENTRANCE_VAL" ]]; then
      ENTRANCE_VAL="$default_entrance"
    fi
  else
    printf "\n${BOLD}${CYAN}========== NetPulse 宿主机安装向导 ==========${NC}\n"
    read -r -p "1. HTTP 监听端口 [默认 ${PORT_VAL}，输入 0 关闭]: " ans_http
    PORT_VAL="${ans_http:-$PORT_VAL}"

    read -r -p "2. HTTPS 监听端口 [默认 ${HTTPS_PORT_VAL}，输入 0 关闭]: " ans_https
    HTTPS_PORT_VAL="${ans_https:-$HTTPS_PORT_VAL}"

    local ent_hint="${ENTRANCE_VAL:-$default_entrance}"
    read -r -p "3. 安全入口路径 [默认 ${ent_hint}，输入 off 关闭]: " ans_ent
    ENTRANCE_VAL="${ans_ent:-$ent_hint}"

    read -r -p "4. 数据持久化目录 [默认 ${DATA_DIR_VAL}]: " ans_data
    DATA_DIR_VAL="${ans_data:-$DATA_DIR_VAL}"

    read -r -p "5. 非 root 运行 UID:GID [默认 ${PUID_VAL}:${PGID_VAL}]: " ans_ug
    if [[ -n "$ans_ug" ]]; then
      PUID_VAL="${ans_ug%%:*}"
      PGID_VAL="${ans_ug##*:}"
    fi
  fi

  case "$(printf '%s' "$ENTRANCE_VAL" | tr '[:upper:]' '[:lower:]')" in
    off|false|none|disabled) ENTRANCE_VAL="" ;;
  esac
  ENTRANCE_VAL="${ENTRANCE_VAL#/}"
  ENTRANCE_VAL="${ENTRANCE_VAL%/}"

  if ! is_valid_port_or_off "$PORT_VAL"; then
    err "无效的 HTTP 端口: $PORT_VAL"; exit 1
  fi
  if ! is_valid_port_or_off "$HTTPS_PORT_VAL"; then
    err "无效的 HTTPS 端口: $HTTPS_PORT_VAL"; exit 1
  fi
  if [[ "$PORT_VAL" =~ ^(0|off|false|disabled)$ && "$HTTPS_PORT_VAL" =~ ^(0|off|false|disabled)$ ]]; then
    err "HTTP 和 HTTPS 端口不能同时关闭"; exit 1
  fi
  if ! is_positive_int "$PUID_VAL" || ! is_positive_int "$PGID_VAL"; then
    err "PUID/PGID 必须为大于 0 的非 root 整数"; exit 1
  fi
  if [[ -n "$ENTRANCE_VAL" && ! "$ENTRANCE_VAL" =~ ^[A-Za-z0-9_-]{4,64}$ ]]; then
    err "安全入口仅支持 4-64 位字母、数字、下划线或连字符"; exit 1
  fi
}

resolve_release_asset() {
  local arch="$1"
  local api_url release_json dl_url

  if [[ "$VERSION" == "latest" ]]; then
    api_url="https://api.github.com/repos/${PRIMARY_REPO}/releases/latest"
  else
    api_url="https://api.github.com/repos/${PRIMARY_REPO}/releases/tags/${VERSION}"
  fi
  release_json="$(curl -fsSL -H "Accept: application/vnd.github+json" "$api_url" 2>/dev/null || true)"
  [[ -z "$release_json" ]] && return 1
  dl_url="$(printf '%s' "$release_json" | grep -Eo '"browser_download_url"[[:space:]]*:[[:space:]]*"[^"]+"' | cut -d'"' -f4 | grep -E "linux[_-]${arch}|-${arch}\.tar\.gz$|_${arch}\.tar\.gz$" | head -n 1 || true)"
  if [[ -n "$dl_url" ]]; then
    RESOLVED_REPO="$PRIMARY_REPO"
    DOWNLOAD_URL="$dl_url"
    return 0
  fi
  return 1
}

ensure_non_root_user() {
  if ! getent group "$SERVICE_USER" >/dev/null 2>&1; then
    if getent group "$PGID_VAL" >/dev/null 2>&1; then
      groupadd -r "$SERVICE_USER" 2>/dev/null || true
    else
      groupadd -g "$PGID_VAL" "$SERVICE_USER"
    fi
  fi
  if ! id "$SERVICE_USER" >/dev/null 2>&1; then
    local target_grp="$SERVICE_USER"
    if getent uid "$PUID_VAL" >/dev/null 2>&1 || id "$PUID_VAL" >/dev/null 2>&1; then
      useradd -r -g "$target_grp" -d /opt/netpulse -s /usr/sbin/nologin "$SERVICE_USER"
    else
      useradd -u "$PUID_VAL" -g "$target_grp" -d /opt/netpulse -s /usr/sbin/nologin "$SERVICE_USER"
    fi
  fi
  if getent group docker >/dev/null 2>&1; then
    usermod -aG docker "$SERVICE_USER" 2>/dev/null || true
    ok "已将非 root 用户 ${SERVICE_USER} 加入宿主机 docker 组"
  fi
}

install_binaries() {
  local arch="$1"
  local tmp_dir extracted
  RESOLVED_REPO="$PRIMARY_REPO"
  DOWNLOAD_URL=""

  info "正在查询 GitHub Releases (${PRIMARY_REPO}, arch=${arch})..."
  if ! resolve_release_asset "$arch"; then
    err "无法从 ${PRIMARY_REPO} 获取 linux/${arch} 发布包。"
    err "请确认仓库已有对应 Release 资产，或通过 --repo owner/repo 指定仓库。"
    exit 1
  fi

  info "下载二进制发行包: ${DOWNLOAD_URL}"
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' EXIT
  curl -fL --progress-bar "$DOWNLOAD_URL" -o "${tmp_dir}/netpulse.tar.gz"
  tar -xzf "${tmp_dir}/netpulse.tar.gz" -C "$tmp_dir"

  extracted="$(find "$tmp_dir" -type f -name 'netpulse' | head -n 1 || true)"
  if [[ -z "$extracted" ]]; then
    err "发行包中未找到 netpulse 可执行文件"
    exit 1
  fi
  install -m 0755 "$extracted" "$BIN_PATH"
  ok "已安装主程序: ${BIN_PATH} ($("$BIN_PATH" version 2>/dev/null || echo 'ok'))"

  # Install netpctl management script (from local repo directory or GitHub raw)
  local script_dir
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]:-$0}")" 2>/dev/null && pwd || true)"
  if [[ -n "$script_dir" && -f "${script_dir}/netpctl.sh" ]]; then
    install -m 0755 "${script_dir}/netpctl.sh" "$CTL_PATH"
  else
    local ctl_url="https://raw.githubusercontent.com/${RESOLVED_REPO}/main/scripts/netpctl.sh"
    curl -fsSL "$ctl_url" -o "$CTL_PATH" || warn "下载 netpctl.sh 失败，可稍后手动复制到 ${CTL_PATH}"
    chmod +x "$CTL_PATH" 2>/dev/null || true
  fi
  ln -sf "$CTL_PATH" /usr/local/bin/netpulse-ctl
  ok "已安装命令行管理工具: ${CTL_PATH}"
}

write_config_and_service() {
  mkdir -p /etc/netpulse "$DATA_DIR_VAL" "$CERT_DIR_VAL" "$OPENRESTY_DIR_VAL"
  chown -R "${SERVICE_USER}:${SERVICE_USER}" /opt/netpulse "$DATA_DIR_VAL" "$CERT_DIR_VAL" "$OPENRESTY_DIR_VAL"

  cat > "$ENV_FILE" <<EOF
# NetPulse Runtime Environment Configuration
HOST=0.0.0.0
PORT=${PORT_VAL}
HTTPS_PORT=${HTTPS_PORT_VAL}
DATA_DIR=${DATA_DIR_VAL}
TLS_CERT_DIR=${CERT_DIR_VAL}
OPENRESTY_BASE_DIR=${OPENRESTY_DIR_VAL}
SECURITY_ENTRANCE=${ENTRANCE_VAL}
NETPULSE_REPO=${RESOLVED_REPO}
EOF
  chmod 600 "$ENV_FILE"
  chown "${SERVICE_USER}:${SERVICE_USER}" "$ENV_FILE"

  local supp_group_line=""
  if getent group docker >/dev/null 2>&1; then
    supp_group_line="SupplementaryGroups=docker"
  fi

  cat > "/etc/systemd/system/${SERVICE_NAME}.service" <<EOF
[Unit]
Description=NetPulse Cloud & Host Operations Control Plane
Documentation=https://github.com/${RESOLVED_REPO}
After=network-online.target docker.service
Wants=network-online.target

[Service]
Type=simple
User=${SERVICE_USER}
Group=${SERVICE_USER}
${supp_group_line}
WorkingDirectory=/opt/netpulse
EnvironmentFile=${ENV_FILE}
ExecStart=${BIN_PATH}
Restart=on-failure
RestartSec=3s
LimitNOFILE=65536
NoNewPrivileges=true

[Install]
WantedBy=multi-user.target
EOF

  systemctl daemon-reload
  systemctl enable "$SERVICE_NAME" >/dev/null
  systemctl restart "$SERVICE_NAME"
}

print_summary() {
  local ext_ip int_ip ent_suffix
  ext_ip="$(curl -fsS --max-time 3 https://api.ipify.org 2>/dev/null || echo '<外网IP>')"
  int_ip="$(hostname -I 2>/dev/null | awk '{print $1}' || echo '127.0.0.1')"
  ent_suffix=""
  if [[ -n "$ENTRANCE_VAL" ]]; then
    ent_suffix="/${ENTRANCE_VAL}"
  fi

  printf "\n${GREEN}${BOLD}============================================================${NC}\n"
  printf "${GREEN}${BOLD}           NetPulse 宿主机安装完成！                        ${NC}\n"
  printf "${GREEN}${BOLD}============================================================${NC}\n"
  if [[ ! "$HTTPS_PORT_VAL" =~ ^(0|off|false|disabled)$ ]]; then
    printf "  HTTPS 外部地址: https://%s:%s%s\n" "$ext_ip" "$HTTPS_PORT_VAL" "$ent_suffix"
    printf "  HTTPS 内网地址: https://%s:%s%s\n" "$int_ip" "$HTTPS_PORT_VAL" "$ent_suffix"
  fi
  if [[ ! "$PORT_VAL" =~ ^(0|off|false|disabled)$ ]]; then
    printf "  HTTP  外部地址: http://%s:%s%s\n" "$ext_ip" "$PORT_VAL" "$ent_suffix"
    printf "  HTTP  内网地址: http://%s:%s%s\n" "$int_ip" "$PORT_VAL" "$ent_suffix"
  fi
  if [[ -n "$ENTRANCE_VAL" ]]; then
    printf "  安全入口路径:   /%s (仅允许通过安全入口登录)\n" "$ENTRANCE_VAL"
  else
    printf "  安全入口状态:   未开启 (可在面板 安全设置 或 netpctl set entrance 中启用)\n"
  fi
  printf "  运行用户:       %s (非 root)\n" "$SERVICE_USER"
  printf "  默认初始账号:   admin / admin123 (首次登录后请立即修改密码)\n"
  printf "\n${BOLD}常用管理命令 (学习 1Panel 1pctl 风格):${NC}\n"
  printf "  netpctl                   打开交互式管理菜单\n"
  printf "  netpctl user-info         查看面板访问地址与安全入口状态\n"
  printf "  netpctl reset entrance    忘记安全入口时应急重置\n"
  printf "  netpctl reset password    重置管理员密码\n"
  printf "  netpctl status|restart    查看状态 / 重启服务\n"
  printf "  netpctl update            在线升级到最新版本\n"
  printf "${GREEN}${BOLD}============================================================${NC}\n"
}

is_safe_rm_dir() {
  local d="$1"
  [[ -n "$d" && "$d" == /* && "$d" != "/" && "$d" != "/etc" && "$d" != "/opt" && "$d" != "/usr" && "$d" != "/var" && "$d" != "/home" && "$d" != "/root" ]]
}

uninstall_service() {
  local cfg_data="" cfg_cert="" cfg_openresty=""
  if [[ -f "$ENV_FILE" ]]; then
    cfg_data="$(grep -E '^DATA_DIR=' "$ENV_FILE" | head -n 1 | cut -d= -f2- | tr -d '\r"' || true)"
    cfg_cert="$(grep -E '^TLS_CERT_DIR=' "$ENV_FILE" | head -n 1 | cut -d= -f2- | tr -d '\r"' || true)"
    cfg_openresty="$(grep -E '^OPENRESTY_BASE_DIR=' "$ENV_FILE" | head -n 1 | cut -d= -f2- | tr -d '\r"' || true)"
  fi

  warn "即将卸载 NetPulse 系统服务、主程序及 netpctl 命令行工具"
  if [[ "$NON_INTERACTIVE" != "true" && -t 0 ]]; then
    read -r -p "确认继续卸载? [y/N]: " ans
    [[ "$ans" =~ ^[Yy]$ ]] || { info "已取消卸载"; exit 0; }
  fi

  if command -v systemctl >/dev/null 2>&1; then
    systemctl stop "$SERVICE_NAME" 2>/dev/null || true
    systemctl disable "$SERVICE_NAME" 2>/dev/null || true
    rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
    systemctl daemon-reload 2>/dev/null || true
  fi
  rm -f "$BIN_PATH" "${BIN_PATH}.bak" "$CTL_PATH" /usr/local/bin/netpulse-ctl

  local do_purge="$PURGE_MODE"
  if [[ "$do_purge" != "true" && "$NON_INTERACTIVE" != "true" && -t 0 ]]; then
    read -r -p "是否同时删除配置与数据目录 (/etc/netpulse, /opt/netpulse${cfg_data:+, $cfg_data})? [y/N]: " purge_ans
    if [[ "$purge_ans" =~ ^[Yy]$ ]]; then
      do_purge="true"
    fi
  fi

  if [[ "$do_purge" == "true" ]]; then
    rm -rf /etc/netpulse /opt/netpulse
    for dir in "$cfg_data" "$cfg_cert" "$cfg_openresty"; do
      if is_safe_rm_dir "$dir" && [[ -d "$dir" ]]; then
        rm -rf "$dir"
      fi
    done
    userdel "$SERVICE_USER" 2>/dev/null || true
    groupdel "$SERVICE_USER" 2>/dev/null || true
    ok "已清理配置、数据目录与系统服务用户"
  else
    info "已保留配置与数据目录 (/etc/netpulse, /opt/netpulse${cfg_data:+, $cfg_data})"
  fi
  ok "NetPulse 卸载完成"
}

main() {
  parse_args "$@"
  check_environment
  if [[ "$UNINSTALL_MODE" == "true" ]]; then
    uninstall_service
    exit 0
  fi
  local arch
  arch="$(detect_arch)"
  prompt_config
  ensure_non_root_user
  install_binaries "$arch"
  write_config_and_service
  print_summary
}

main "$@"
