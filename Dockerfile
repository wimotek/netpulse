# syntax=docker/dockerfile:1.7

# ==============================================================================
# Stage 1: Build Frontend SPA (Vite) on native $BUILDPLATFORM
# ==============================================================================
FROM --platform=$BUILDPLATFORM node:22-alpine AS frontend-builder
WORKDIR /frontend
COPY package.json package-lock.json* ./
RUN if [ -f package-lock.json ]; then npm ci --include=dev; else npm install --include=dev; fi
COPY index.html tsconfig.json vite.config.ts ./
COPY public ./public
COPY src ./src
RUN npm run build && test -f dist/index.html

# ==============================================================================
# Stage 2: Cross-Compile Static Go Single Binary (Zero QEMU emulation!)
# Embeds frontend dist/ directly via Go embed.FS
# ==============================================================================
FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS go-builder
ARG TARGETOS
ARG TARGETARCH
ARG TARGETVARIANT
WORKDIR /src

COPY go/go.mod go/go.sum* ./
COPY go/ ./
COPY --from=frontend-builder /frontend/dist ./web/dist

RUN go mod tidy && go mod download
RUN CGO_ENABLED=0 GOOS=$TARGETOS GOARCH=$TARGETARCH \
    go build -trimpath -ldflags="-s -w -X main.version=${VERSION}" \
    -o /out/netpulse ./cmd/netpulse

# ==============================================================================
# Stage 3: Ultra-Minimal Non-Root Production Runtime (~20MB, zero Node/OpenSSL)
# Supports configurable PUID / PGID (and GUID alias), default 1000:1000
# Supports custom & toggleable HTTP (PORT/HTTP_PORT) and HTTPS (HTTPS_PORT)
# ==============================================================================
FROM alpine:3.21 AS runner
WORKDIR /app

ENV PUID=1000 \
    PGID=1000 \
    HOST=0.0.0.0 \
    PORT=3000 \
    HTTPS_PORT=3443 \
    DATA_DIR=/data \
    TLS_CERT_DIR=/certs

RUN apk add --no-cache ca-certificates tzdata tini curl su-exec shadow \
  && addgroup -S -g 1000 netpulse \
  && adduser -S -u 1000 -G netpulse netpulse \
  && mkdir -p /data/certs /certs \
  && chown -R 1000:1000 /app /data

COPY --from=go-builder --chown=1000:1000 /out/netpulse /usr/local/bin/netpulse
COPY --chmod=755 docker-entrypoint.sh /usr/local/bin/docker-entrypoint.sh

VOLUME ["/data", "/certs"]
EXPOSE 3000 3443

HEALTHCHECK --interval=30s --timeout=5s --start-period=10s --retries=3 \
  CMD sh -c 'hp="${HTTP_PORT:-${PORT:-3000}}"; case "$(printf "%s" "$hp" | tr "[:upper:]" "[:lower:]")" in 0|false|off|disabled) curl -kfsS "https://127.0.0.1:${HTTPS_PORT:-3443}/api/health" >/dev/null ;; *) curl -fsS "http://127.0.0.1:${hp}/api/health" >/dev/null ;; esac' || exit 1

ENTRYPOINT ["/sbin/tini", "--", "/usr/local/bin/docker-entrypoint.sh"]
CMD ["/usr/local/bin/netpulse"]
