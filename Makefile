.PHONY: build run clean test test-ci test-cover test-race install fmt vet lint tidy all webui webui-install webui-dev release kali-deploy kali-build kali-rebuild kali-status kali-check-env kali-check-i18n kali-fix-port doc doc-kali

BINARY=xalgorix
BUILD_DIR=./build
VERSION=4.4.27
LDFLAGS=-ldflags "-s -w -X main.version=$(VERSION)"

webui/node_modules: webui/package.json
	@echo "Installing webui dependencies..."
	cd webui && npm install --no-audit --no-fund
	@touch webui/node_modules

webui-install: webui/node_modules

webui: webui/node_modules
	@echo "Building webui (React) → internal/web/static..."
	cd webui && npm run build

webui-dev: webui/node_modules
	cd webui && npm run dev

build: webui
	@echo "Building $(BINARY)..."
	@mkdir -p $(BUILD_DIR)
	go build $(LDFLAGS) -o $(BUILD_DIR)/$(BINARY) ./cmd/xalgorix/
	@echo "Built: $(BUILD_DIR)/$(BINARY)"

run:
	go run ./cmd/xalgorix/ $(ARGS)

clean:
	rm -rf $(BUILD_DIR)
	go clean

test:
	go test ./... -v

test-cover:
	go test ./... -cover

test-race:
	go test ./... -race

test-ci:
	go test ./...
	go test ./... -cover
	go test ./... -race
	go vet ./...
	@if command -v staticcheck >/dev/null 2>&1; then staticcheck ./...; else echo "staticcheck not installed; skipping"; fi
	go build ./cmd/xalgorix

install: build
	@echo "Installing $(BINARY) to /usr/local/bin..."
	sudo cp $(BUILD_DIR)/$(BINARY) /usr/local/bin/$(BINARY)
	sudo chmod +x /usr/local/bin/$(BINARY)
	@echo "Installed!"

fmt:
	go fmt ./...

vet:
	go vet ./...

lint: fmt vet
	@echo "Lint passed"

tidy:
	go mod tidy

all: tidy lint build

# ─── Xalgorix scripts (本地运维,见 scripts/README.md) ───
SCRIPTS_KALI  := scripts/kali
SCRIPTS_LOCAL := scripts/local
KALI_HOST    ?= 172.25.25.42
KALI_USER    ?= kali

# 远端部署/构建
kali-deploy:
	@echo ">> deploying to $(KALI_USER)@$(KALI_HOST) ..."
	python $(SCRIPTS_KALI)/deploy.py

kali-build:
	python $(SCRIPTS_KALI)/build_kali.py

kali-rebuild:
	python $(SCRIPTS_KALI)/rebuild_go.py

# 远端诊断
kali-status:
	python $(SCRIPTS_KALI)/check_status.py

kali-check-env:
	python $(SCRIPTS_KALI)/check_env.py

kali-check-i18n:
	python $(SCRIPTS_KALI)/check_i18n.py

kali-fix-port:
	python $(SCRIPTS_KALI)/fix_port.py

# 本地发布/文档
release:
	bash $(SCRIPTS_LOCAL)/release.sh

doc:
	node $(SCRIPTS_LOCAL)/create_deploy_doc.js

doc-kali:
	node $(SCRIPTS_LOCAL)/create_kali_deploy_doc.js
