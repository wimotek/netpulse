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
# Stage 2: Fetch acme.sh without keeping curl in the final runtime image
# ==============================================================================
FROM alpine:3.21 AS acme-fetcher
RUN apk add --no-cache ca-certificates curl tar \
  && mkdir -p /out/acme \
  && curl -fsSL https://github.com/acmesh-official/acme.sh/archive/refs/heads/master.tar.gz | tar -xz -C /out/acme --strip-components=1 \
  && chmod +x /out/acme/acme.sh

# ==============================================================================
# Stage 3: Cross-Compile Static Go Single Binary (Zero QEMU emulation)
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
RUN go vet ./...
RUN BUILD_VER="${VERSION}"; \
    if [ "${BUILD_VER}" = "dev" ] && [ -n "${GIT_SHA}" ]; then BUILD_VER="${GIT_SHA}"; fi; \
    CGO_ENABLED=0 GOOS=${TARGETOS:-linux} GOARCH=${TARGETARCH:-amd64} \
    go build -trimpath -ldflags="-s -w -X main.version=${BUILD_VER}" \
    -o /out/netpulse ./cmd/netpulse

# ==============================================================================
# Stage 4: Minimal Pure-Go Non-Root Runtime (Zero shell entrypoint / su-exec / curl)
# - Pure-Go privilege drop with configurable PUID / PGID (or GUID alias), default 1000:1000
# - Pure-Go supplementary docker group mapping for /var/run/docker.sock
# - Pure-Go built-in healthcheck subcommand
# ==============================================================================
FROM alpine:3.21 AS runner
WORKDIR /app

ENV PUID=1000 \
    PGID=1000 \
    HOST=0.0.0.0 \
    PORT=3000 \
    DATA_DIR=/opt/netpulse/data \
    TLS_CERT_DIR=/opt/netpulse/certs \
    OPENRESTY_BASE_DIR=/opt/netpulse/data/openresty

RUN apk add --no-cache \
      ca-certificates \
      tzdata \
      tini \
      openssl \
      curl \
      socat \
      docker-cli \
      docker-cli-compose \
  && addgroup -S -g 1000 netpulse \
  && adduser -S -u 1000 -G netpulse -h /app -s /sbin/nologin netpulse \
  && mkdir -p /opt/netpulse/data/openresty /opt/netpulse/data/apps /opt/netpulse/data/stacks /opt/netpulse/data/runtimes /opt/netpulse/data/backups /opt/netpulse/data/acme /opt/netpulse/certs \
  && chown -R 1000:1000 /app /opt/netpulse

COPY --from=acme-fetcher --chown=1000:1000 /out/acme /opt/acme.sh
RUN ln -sf /opt/acme.sh/acme.sh /usr/local/bin/acme.sh
COPY --from=go-builder --chown=1000:1000 /out/netpulse /usr/local/bin/netpulse
RUN chmod +x /usr/local/bin/netpulse

VOLUME ["/opt/netpulse"]
EXPOSE 3000

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD ["/usr/local/bin/netpulse", "healthcheck"]

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/netpulse"]
