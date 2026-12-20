APP_NAME := netpulse
BINARY := bin/$(APP_NAME)
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all frontend build build-backend-only run test clean docker

all: build

frontend:
	@echo "==> Building embedded React frontend (web/)..."
	cd web && (if [ -f package-lock.json ]; then npm ci --no-audit --no-fund; else npm install --no-audit --no-fund; fi) && npm run build

build: frontend
	@echo "==> Building static Go single binary ($(BINARY))..."
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/netpulse

build-backend-only:
	@echo "==> Building Go binary without rebuilding frontend..."
	mkdir -p bin
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BINARY) ./cmd/netpulse

run:
	go run ./cmd/netpulse

test:
	go test -race ./...

clean:
	rm -rf bin web/dist/*
	touch web/dist/.gitkeep

docker:
	docker build --build-arg VERSION=$(VERSION) -t wimotek/netpulse:latest .
