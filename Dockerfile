# syntax=docker/dockerfile:1.7

# ==========================================
# Stage 1: Build pure production Web UI
# ==========================================
FROM --platform=$BUILDPLATFORM node:22-alpine AS web-builder
WORKDIR /src/web
COPY web/package.json web/package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci --no-audit --no-fund; else npm install --no-audit --no-fund; fi
COPY web/ ./
RUN npm run build

# ==============================================================================
# Stage 2: Cross-Compile Static Go Single Binary (Zero QEMU emulation)
# Embeds frontend dist/ directly via Go embed.FS
# ==============================================================================
FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS go-builder
ARG TARGETOS
ARG TARGETARCH
ARG VERSION=dev
ARG GIT_SHA=
ARG APP_NAME=netpulse
WORKDIR /src

COPY go.mod go.sum* ./
COPY cmd ./cmd
COPY internal ./internal
COPY web/embed.go ./web/embed.go
COPY --from=web-builder /src/web/dist ./web/dist

RUN go mod tidy && go mod download
RUN BUILD_VER="${VERSION}"; \
    if [ "${BUILD_VER}" = "dev" ] && [ -n "${GIT_SHA}" ]; then BUILD_VER="${GIT_SHA}"; fi; \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -ldflags="-s -w -X main.version=${BUILD_VER}" \
    -o /out/netpulse ./cmd/netpulse

# ==============================================================================
# Stage 3: Minimal Non-Root Runtime with Host Docker CLI & Compose Support
# - Non-root execution with configurable PUID / PGID (or GUID alias), default 1000:1000
# - Automatic supplementary docker group mapping for /var/run/docker.sock
# - Custom & toggleable HTTP (PORT / HTTP_PORT) and HTTPS (HTTPS_PORT)
# ==============================================================================
FROM alpine:3.21 AS runner
WORKDIR /app

ENV PUID=1000 \
    PGID=1000 \
    HOST=0.0.0.0 \
    PORT=3000 \
    HTTPS_PORT=3443 \
    DATA_DIR=/data \
    TLS_CERT_DIR=/certs \
    OPENRESTY_BASE_DIR=/opt/netpulse-openresty

RUN apk add --no-cache \
      ca-certificates \
      tzdata \
      tini \
      curl \
      su-exec \
      shadow \
      docker-cli \
      docker-cli-compose \
  && addgroup -S -g 1000 netpulse \
  && adduser -S -u 1000 -G netpulse -h /app -s /sbin/nologin netpulse \
  && mkdir -p /data/certs /certs /opt/netpulse-openresty \
  && chown -R 1000:1000 /app /data /opt/netpulse-openresty

COPY --from=go-builder --chown=1000:1000 /out/netpulse /usr/local/bin/netpulse
COPY docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh
RUN chmod +x /usr/local/bin/netpulse /usr/local/bin/docker-entrypoint.sh

VOLUME ["/data", "/certs", "/opt/netpulse-openresty"]
EXPOSE 3000 3443

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD sh -c 'hp="${HTTP_PORT:-${PORT:-3000}}"; case "$(printf "%s" "$hp" | tr "[:upper:]" "[:lower:]")" in 0|false|off|disabled) curl -kfsS "https://127.0.0.1:${HTTPS_PORT:-3443}/api/health" >/dev/null ;; *) curl -fsS "http://127.0.0.1:${hp}/api/health" >/dev/null ;; esac' || exit 1

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
CMD ["/usr/local/bin/netpulse"]
