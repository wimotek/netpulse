APP_NAME := netpulse
BINARY := bin/$(APP_NAME)
VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X main.version=$(VERSION)

.PHONY: all frontend build run test clean docker

all: build

frontend:
	@echo "==> Building React frontend (Vite)..."
	cd .. && npm run build
	rm -rf web/dist
	mkdir -p web/dist
	cp -R ../dist/. web/dist/

build: frontend
	@echo "==> Building static Go binary ($(BINARY))..."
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
	cd .. && docker build -f go/Dockerfile.go -t wimotek/netplus:go .
