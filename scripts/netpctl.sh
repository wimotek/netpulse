#!/usr/bin/env bash
set -euo pipefail

# ============================================================================
# netpctl — NetPulse Host Service & Security Management CLI (1Panel-style)
# Installed at /usr/local/bin/netpctl
# ============================================================================

ENV_FILE="${NETPULSE_ENV_FILE:-/etc/netpulse/netpulse.env}"
SERVICE_NAME="netpulse"
BIN_PATH="/usr/local/bin/netpulse"
SERVICE_USER="netpulse"
PRIMARY_REPO="${NETPULSE_REPO:-wimotek/netpluse}"
FALLBACK_REPO="wimotek/netpulse"

RED='\033[0;31m'
GREEN='\033[0;32m'
YELLOW='\033[1;33m'
CYAN='\033[0;36m'
BOLD='\033[1m'
NC='\033[0m'

info()  { printf "${CYAN}[NetPulse]${NC} %s\n" "$*"; }
ok()    { printf "${GREEN}[NetPulse]${NC} %s\n" "$*"; }
warn()  { printf "${YELLOW}[NetPulse]${NC} %s\n" "$*"; }
err()   { printf "${RED}[NetPulse]${NC} %s\n" "$*" >&2; }

require_root() {
  if [[ "$(id -u)" -ne 0 ]]; then
    err "此操作需要 root 权限，请使用: sudo netpctl $*"
    exit 1
  fi
}

load_env() {
  HOST="0.0.0.0"
  PORT="3000"
  HTTPS_PORT="3443"
  DATA_DIR="/opt/netpulse/data"
  TLS_CERT_DIR="/opt/netpulse/certs"
  OPENRESTY_BASE_DIR="/opt/netpulse/data/openresty"
  SECURITY_ENTRANCE=""
  if [[ -f "$ENV_FILE" ]]; then
    while IFS='=' read -r k v; do
      [[ -z "$k" || "$k" =~ ^[[:space:]]*# ]] && continue
      k="${k#"${k%%[![:space:]]*}"}"
      k="${k%"${k##*[![:space:]]}"}"
      v="${v%$'\r'}"
      v="${v#\"}"
      v="${v%\"}"
      case "$k" in
        HOST|PORT|HTTPS_PORT|DATA_DIR|TLS_CERT_DIR|OPENRESTY_BASE_DIR|SECURITY_ENTRANCE|NETPULSE_REPO)
          printf -v "$k" '%s' "$v"
          ;;
      esac
    done < "$ENV_FILE"
  fi
  export HOST PORT HTTPS_PORT DATA_DIR TLS_CERT_DIR OPENRESTY_BASE_DIR SECURITY_ENTRANCE
}

set_env_kv() {
  local key="$1"
  local val="$2"
  mkdir -p "$(dirname "$ENV_FILE")"
  touch "$ENV_FILE"
  if grep -qE "^${key}=" "$ENV_FILE"; then
    local tmp
    tmp="$(mktemp)"
    awk -v k="$key" -v v="$val" 'BEGIN{FS=OFS="="} $1==k{$0=k"="v} {print}' "$ENV_FILE" > "$tmp"
    mv "$tmp" "$ENV_FILE"
  else
    printf '%s=%s\n' "$key" "$val" >> "$ENV_FILE"
  fi
  chmod 600 "$ENV_FILE"
  if id "$SERVICE_USER" >/dev/null 2>&1; then
    chown "${SERVICE_USER}:${SERVICE_USER}" "$ENV_FILE" 2>/dev/null || true
  fi
}

run_netpulse_cli() {
  load_env
  if [[ ! -x "$BIN_PATH" ]]; then
    err "未找到可执行文件: $BIN_PATH"
    exit 1
  fi
  if [[ "$(id -u)" -eq 0 ]] && id "$SERVICE_USER" >/dev/null 2>&1; then
    if command -v runuser >/dev/null 2>&1; then
      runuser -u "$SERVICE_USER" -- env \
        DATA_DIR="$DATA_DIR" \
        TLS_CERT_DIR="$TLS_CERT_DIR" \
        HOST="$HOST" \
        PORT="$PORT" \
        HTTPS_PORT="$HTTPS_PORT" \
        "$BIN_PATH" "$@"
    else
      su -s /bin/sh "$SERVICE_USER" -c 'exec "$@"' -- sh "$BIN_PATH" "$@"
    fi
  else
    "$BIN_PATH" "$@"
  fi
}

is_valid_port_or_off() {
  local val="$1"
  case "$val" in
    0|off|false|disabled) return 0 ;;
  esac
  [[ "$val" =~ ^[0-9]+$ ]] && (( val >= 1 && val <= 65535 ))
}

detect_arch() {
  local raw
  raw="$(uname -m)"
  case "$raw" in
    x86_64|amd64) echo "amd64" ;;
    aarch64|arm64) echo "arm64" ;;
    *) err "不支持的 CPU 架构: $raw"; exit 1 ;;
  esac
}

resolve_download_url() {
  local arch="$1"
  local target_ver="${2:-latest}"
  local repos=("$PRIMARY_REPO" "$FALLBACK_REPO")
  local repo api_url release_json dl_url

  for repo in "${repos[@]}"; do
    [[ -z "$repo" ]] && continue
    if [[ "$target_ver" == "latest" ]]; then
      api_url="https://api.github.com/repos/${repo}/releases/latest"
    else
      api_url="https://api.github.com/repos/${repo}/releases/tags/${target_ver}"
    fi
    release_json="$(curl -fsSL -H "Accept: application/vnd.github+json" "$api_url" 2>/dev/null || true)"
    if [[ -z "$release_json" ]]; then
      continue
    fi
    dl_url="$(printf '%s' "$release_json" | grep -Eo '"browser_download_url"[[:space:]]*:[[:space:]]*"[^"]+"' | cut -d'"' -f4 | grep -E "linux[_-]${arch}|-${arch}\.tar\.gz$|_${arch}\.tar\.gz$" | head -n 1 || true)"
    if [[ -n "$dl_url" ]]; then
      echo "$dl_url"
      return 0
    fi
  done
  return 1
}

cmd_status() {
  systemctl status "$SERVICE_NAME" --no-pager || true
}

cmd_start() {
  require_root start
  systemctl start "$SERVICE_NAME"
  ok "NetPulse 服务已启动"
}

cmd_stop() {
  require_root stop
  systemctl stop "$SERVICE_NAME"
  ok "NetPulse 服务已停止"
}

cmd_restart() {
  require_root restart
  systemctl restart "$SERVICE_NAME"
  ok "NetPulse 服务已重启"
}

cmd_logs() {
  local lines="${1:-100}"
  journalctl -u "$SERVICE_NAME" -n "$lines" -f
}

cmd_user_info() {
  load_env
  local ext_ip
  ext_ip="$(curl -fsS --max-time 3 https://api.ipify.org 2>/dev/null || hostname -I 2>/dev/null | awk '{print $1}' || echo '<server-ip>')"
  printf "${BOLD}==============================================${NC}\n"
  printf "${BOLD}           NetPulse 面板访问信息              ${NC}\n"
  printf "${BOLD}==============================================${NC}\n"
  run_netpulse_cli user-info
  printf "监听地址:   %s\n" "$HOST"
  printf "HTTP 端口:  %s\n" "$PORT"
  printf "HTTPS 端口: %s\n" "$HTTPS_PORT"
  printf "数据目录:   %s\n" "$DATA_DIR"
  printf "参考地址:   http://%s:%s  |  https://%s:%s\n" "$ext_ip" "$PORT" "$ext_ip" "$HTTPS_PORT"
  printf "${BOLD}==============================================${NC}\n"
}

cmd_reset_entrance() {
  require_root reset entrance
  set_env_kv "SECURITY_ENTRANCE" ""
  run_netpulse_cli reset-entrance
  systemctl restart "$SERVICE_NAME" 2>/dev/null || true
  ok "安全入口已关闭并清除，服务已重启"
}

cmd_set_entrance() {
  require_root set entrance
  local val="${1:-}"
  if [[ -z "$val" ]]; then
    read -r -p "请输入新的安全入口（4-64位字母/数字/-/_，留空则取消）: " val
    [[ -z "$val" ]] && { warn "已取消"; return 0; }
  fi
  val="${val#/}"
  val="${val%/}"
  if [[ ! "$val" =~ ^[A-Za-z0-9_-]{4,64}$ ]]; then
    err "安全入口仅支持 4-64 位字母、数字、下划线(_)或连字符(-)"
    exit 1
  fi
  set_env_kv "SECURITY_ENTRANCE" "$val"
  run_netpulse_cli set-entrance "$val"
  systemctl restart "$SERVICE_NAME" 2>/dev/null || true
  ok "安全入口已更新为 /${val}，服务已重启"
}

cmd_reset_password() {
  require_root reset password
  local new_pass="${1:-}"
  if [[ -z "$new_pass" ]]; then
    read -r -s -p "请输入新密码（留空则自动生成 16 位强密码）: " new_pass
    printf '\n'
  fi
  if [[ -n "$new_pass" ]]; then
    run_netpulse_cli reset-password "$new_pass"
  else
    run_netpulse_cli reset-password
  fi
  systemctl restart "$SERVICE_NAME" 2>/dev/null || true
  ok "管理员密码已重置，所有旧会话已失效"
}

cmd_set_user() {
  require_root set user
  local new_user="${1:-}"
  if [[ -z "$new_user" ]]; then
    read -r -p "请输入新的管理员用户名: " new_user
  fi
  if [[ ! "$new_user" =~ ^[A-Za-z0-9_.-]{3,32}$ ]]; then
    err "用户名需为 3-32 位字母/数字/._-"
    exit 1
  fi
  run_netpulse_cli set-user "$new_user"
  systemctl restart "$SERVICE_NAME" 2>/dev/null || true
  ok "管理员用户名已更新为 ${new_user}"
}

cmd_set_port() {
  require_root set port
  load_env
  local new_http new_https
  read -r -p "HTTP 端口 [当前: ${PORT}，输入 0 关闭]: " new_http
  new_http="${new_http:-$PORT}"
  if ! is_valid_port_or_off "$new_http"; then
    err "无效的 HTTP 端口: $new_http"
    exit 1
  fi
  read -r -p "HTTPS 端口 [当前: ${HTTPS_PORT}，输入 0 关闭]: " new_https
  new_https="${new_https:-$HTTPS_PORT}"
  if ! is_valid_port_or_off "$new_https"; then
    err "无效的 HTTPS 端口: $new_https"
    exit 1
  fi
  if [[ "$new_http" =~ ^(0|off|false|disabled)$ && "$new_https" =~ ^(0|off|false|disabled)$ ]]; then
    err "HTTP 和 HTTPS 端口不能同时关闭"
    exit 1
  fi
  set_env_kv "PORT" "$new_http"
  set_env_kv "HTTPS_PORT" "$new_https"
  systemctl restart "$SERVICE_NAME"
  ok "端口已更新为 HTTP=${new_http}, HTTPS=${new_https}，服务已重启"
}

cmd_listen_ip() {
  require_root listen-ip
  local mode="${1:-}"
  if [[ -z "$mode" ]]; then
    read -r -p "请选择监听协议栈 (ipv4 / ipv6): " mode
  fi
  case "$mode" in
    ipv4|4) set_env_kv "HOST" "0.0.0.0" ;;
    ipv6|6) set_env_kv "HOST" "::" ;;
    *) err "仅支持 ipv4 或 ipv6"; exit 1 ;;
  esac
  systemctl restart "$SERVICE_NAME"
  ok "监听模式已切换为 ${mode}，服务已重启"
}

cmd_update() {
  require_root update
  local target_ver="${1:-latest}"
  local arch dl_url tmp_dir extracted
  arch="$(detect_arch)"
  info "正在从仓库 (${PRIMARY_REPO} / ${FALLBACK_REPO}) 查询 ${target_ver} (${arch}) 版本..."
  dl_url="$(resolve_download_url "$arch" "$target_ver" || true)"
  if [[ -z "$dl_url" ]]; then
    err "未找到适配 linux/${arch} 的发布包，请检查网络或指定 NETPULSE_REPO=owner/repo"
    exit 1
  fi
  info "下载更新包: $dl_url"
  tmp_dir="$(mktemp -d)"
  trap 'rm -rf "$tmp_dir"' EXIT
  curl -fL --progress-bar "$dl_url" -o "${tmp_dir}/pkg.tar.gz"
  tar -xzf "${tmp_dir}/pkg.tar.gz" -C "$tmp_dir"
  extracted="$(find "$tmp_dir" -type f \( -name 'netpulse' -o -name 'netplus' -o -name 'netpluse' \) | head -n 1 || true)"
  if [[ -z "$extracted" ]]; then
    err "压缩包内未找到可执行二进制文件"
    exit 1
  fi
  chmod +x "$extracted"
  systemctl stop "$SERVICE_NAME" 2>/dev/null || true
  cp "$BIN_PATH" "${BIN_PATH}.bak" 2>/dev/null || true
  install -m 0755 "$extracted" "$BIN_PATH"
  systemctl start "$SERVICE_NAME"
  ok "NetPulse 已升级完成！当前版本: $("$BIN_PATH" version)"
}

cmd_uninstall() {
  require_root uninstall
  warn "即将卸载 NetPulse 系统服务及命令行工具"
  read -r -p "确认继续卸载? [y/N]: " ans
  [[ "$ans" =~ ^[Yy]$ ]] || { info "已取消卸载"; return 0; }
  systemctl stop "$SERVICE_NAME" 2>/dev/null || true
  systemctl disable "$SERVICE_NAME" 2>/dev/null || true
  rm -f "/etc/systemd/system/${SERVICE_NAME}.service"
  systemctl daemon-reload 2>/dev/null || true
  rm -f "$BIN_PATH" /usr/local/bin/netpctl /usr/local/bin/netpulse-ctl
  read -r -p "是否同时删除配置与数据目录 (/etc/netpulse, /opt/netpulse)? [y/N]: " purge
  if [[ "$purge" =~ ^[Yy]$ ]]; then
    rm -rf /etc/netpulse /opt/netpulse
    ok "已清理所有配置与数据目录"
  else
    info "保留数据目录 /opt/netpulse 与配置 /etc/netpulse"
  fi
  ok "NetPulse 卸载完成"
}

show_usage() {
  cat <<'EOF'
NetPulse 命令行管理工具 (netpctl)

用法:
  netpctl                        打开交互式管理菜单
  netpctl status                 查看服务运行状态
  netpctl start|stop|restart     启停 / 重启服务
  netpctl logs [行数]            实时查看服务日志 (默认 100 行)
  netpctl user-info              查看面板地址、管理员及安全入口状态
  netpctl version                查看当前版本
  netpctl reset entrance         关闭/重置安全入口 (忘记入口时应急恢复)
  netpctl set entrance <path>    设置或修改安全入口路径
  netpctl reset password [pass]  重置管理员密码 (留空则随机生成)
  netpctl set user <username>    修改管理员用户名
  netpctl set port               修改 HTTP / HTTPS 监听端口 (支持 0 关闭)
  netpctl listen-ip <ipv4|ipv6>  切换监听协议栈
  netpctl update [version]       在线更新至最新或指定版本
  netpctl uninstall              卸载 NetPulse 服务
EOF
}

interactive_menu() {
  while true; do
    printf "\n${BOLD}${CYAN}========== NetPulse 面板管理菜单 (netpctl) ==========${NC}\n"
    printf "  1) 查看服务状态 (status)        7) 重置管理员密码 (reset password)\n"
    printf "  2) 启动服务 (start)             8) 修改管理员用户名 (set user)\n"
    printf "  3) 停止服务 (stop)              9) 修改 HTTP/HTTPS 端口 (set port)\n"
    printf "  4) 重启服务 (restart)          10) 实时查看日志 (logs)\n"
    printf "  5) 查看面板访问信息 (user-info) 11) 在线升级 (update)\n"
    printf "  6) 设置 / 关闭安全入口          12) 卸载 NetPulse (uninstall)\n"
    printf "  0) 退出\n"
    printf "${CYAN}=====================================================${NC}\n"
    read -r -p "请输入选项编号 [0-12]: " choice
    case "$choice" in
      1) cmd_status ;;
      2) cmd_start ;;
      3) cmd_stop ;;
      4) cmd_restart ;;
      5) cmd_user_info ;;
      6)
        printf "  a) 设置安全入口\n  b) 关闭/重置安全入口\n"
        read -r -p "请选择 [a/b]: " sub
        case "$sub" in
          a|A) cmd_set_entrance ;;
          b|B) cmd_reset_entrance ;;
        esac
        ;;
      7) cmd_reset_password ;;
      8) cmd_set_user ;;
      9) cmd_set_port ;;
      10) cmd_logs 100 ;;
      11) cmd_update ;;
      12) cmd_uninstall; break ;;
      0|q|Q) break ;;
      *) warn "无效选项: $choice" ;;
    esac
  done
}

main() {
  if [[ $# -eq 0 ]]; then
    interactive_menu
    exit 0
  fi
  case "$1" in
    status) cmd_status ;;
    start) cmd_start ;;
    stop) cmd_stop ;;
    restart) cmd_restart ;;
    logs) cmd_logs "${2:-100}" ;;
    user-info) cmd_user_info ;;
    version|-v|--version) "$BIN_PATH" version ;;
    reset)
      case "${2:-}" in
        entrance) cmd_reset_entrance ;;
        password) cmd_reset_password "${3:-}" ;;
        *) err "未知 reset 子命令: ${2:-}"; show_usage; exit 1 ;;
      esac
      ;;
    set)
      case "${2:-}" in
        entrance) cmd_set_entrance "${3:-}" ;;
        user) cmd_set_user "${3:-}" ;;
        port) cmd_set_port ;;
        *) err "未知 set 子命令: ${2:-}"; show_usage; exit 1 ;;
      esac
      ;;
    listen-ip) cmd_listen_ip "${2:-}" ;;
    update) cmd_update "${2:-latest}" ;;
    uninstall) cmd_uninstall ;;
    help|-h|--help) show_usage ;;
    *)
      err "未知命令: $1"
      show_usage
      exit 1
      ;;
  esac
}

main "$@"
