#!/bin/sh
set -eu

# ============================================================================
# NetPulse Container Entrypoint
# - Enforces non-root execution with configurable PUID / PGID (or GUID alias)
# - Maps mounted /var/run/docker.sock GID to supplementary group for host Docker control
# - Ensures /data and /opt/netpulse-openresty permissions for the non-root user
# ============================================================================

PUID_VAL="${PUID:-1000}"
PGID_VAL="${PGID:-${GUID:-1000}}"
DATA_DIR_VAL="${DATA_DIR:-/data}"
OPENRESTY_DIR_VAL="${OPENRESTY_BASE_DIR:-/opt/netpulse-openresty}"
DOCKER_SOCK_VAL="${DOCKER_SOCK:-/var/run/docker.sock}"

is_positive_int() {
  case "$1" in
    ''|*[!0-9]*) return 1 ;;
    *) [ "$1" -gt 0 ] 2>/dev/null ;;
  esac
}

if [ "$(id -u)" -ne 0 ]; then
  # Already started under an explicit non-root user (--user)
  exec "$@"
fi

if ! is_positive_int "$PUID_VAL"; then
  echo "[NetPulse] ERROR: PUID must be a positive non-zero integer (got '$PUID_VAL'). Root execution (0) is forbidden." >&2
  exit 1
fi

if ! is_positive_int "$PGID_VAL"; then
  echo "[NetPulse] ERROR: PGID/GUID must be a positive non-zero integer (got '$PGID_VAL'). Root execution (0) is forbidden." >&2
  exit 1
fi

# Synchronize netpulse group GID
CURRENT_GID="$(getent group netpulse | cut -d: -f3 || true)"
if [ "$CURRENT_GID" != "$PGID_VAL" ]; then
  if getent group "$PGID_VAL" >/dev/null 2>&1; then
    EXISTING_GRP="$(getent group "$PGID_VAL" | cut -d: -f1)"
    usermod -g "$EXISTING_GRP" netpulse 2>/dev/null || true
  else
    groupmod -o -g "$PGID_VAL" netpulse
  fi
fi

# Synchronize netpulse user UID
CURRENT_UID="$(id -u netpulse 2>/dev/null || true)"
if [ "$CURRENT_UID" != "$PUID_VAL" ]; then
  usermod -o -u "$PUID_VAL" netpulse
fi

# Ensure data directories exist and are owned by PUID:PGID
mkdir -p "$DATA_DIR_VAL" "$DATA_DIR_VAL/certs" "$OPENRESTY_DIR_VAL"
chown -R "${PUID_VAL}:${PGID_VAL}" "$DATA_DIR_VAL" /app
if [ -d "$OPENRESTY_DIR_VAL" ]; then
  chown "${PUID_VAL}:${PGID_VAL}" "$OPENRESTY_DIR_VAL" 2>/dev/null || true
fi

# Grant host Docker socket access via supplementary group (without running as root)
if [ -S "$DOCKER_SOCK_VAL" ]; then
  SOCK_GID="${DOCKER_GID:-$(stat -c '%g' "$DOCKER_SOCK_VAL" 2>/dev/null || echo '')}"
  if is_positive_int "$SOCK_GID"; then
    DOCKER_GRP="$(getent group "$SOCK_GID" | cut -d: -f1 || true)"
    if [ -z "$DOCKER_GRP" ]; then
      DOCKER_GRP="dockerhost"
      groupadd -g "$SOCK_GID" "$DOCKER_GRP" 2>/dev/null || true
    fi
    usermod -aG "$DOCKER_GRP" netpulse 2>/dev/null || true
    echo "[NetPulse] Host Docker socket detected (${DOCKER_SOCK_VAL}, gid=${SOCK_GID}); granted non-root group '${DOCKER_GRP}'."
  else
    echo "[NetPulse] WARN: ${DOCKER_SOCK_VAL} is owned by gid=0; non-root user may require host docker group permissions." >&2
  fi
fi

echo "[NetPulse] Dropping privileges to netpulse (uid=${PUID_VAL}, gid=${PGID_VAL})..."
# Invoke su-exec with username 'netpulse' so supplementary groups (including dockerhost) are loaded.
exec su-exec netpulse "$@"
