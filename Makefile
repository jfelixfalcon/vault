VERSION ?= 0.1.0
LDFLAGS := -s -w -X main.Version=$(VERSION)
DIST := dist
CLI_DIR := $(DIST)/cli

.PHONY: all web server server-arm64 server-armv7 cli android test test-web clean deploy-pi

all: web server cli

web:
	cd web && npm ci --no-audit --no-fund 2>/dev/null || npm install --no-audit --no-fund
	cd web && npm run build
	touch web/dist/.gitkeep

server:
	mkdir -p $(DIST)
	CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o $(DIST)/vault-server ./cmd/vault-server

server-arm64:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o $(DIST)/vault-server-linux-arm64 ./cmd/vault-server

server-armv7:
	mkdir -p $(DIST)
	CGO_ENABLED=0 GOOS=linux GOARCH=arm GOARM=7 go build -ldflags="$(LDFLAGS)" -o $(DIST)/vault-server-linux-armv7 ./cmd/vault-server

cli:
	mkdir -p $(CLI_DIR)
	CGO_ENABLED=0 go build -ldflags="$(LDFLAGS)" -o $(DIST)/vault-cli ./cmd/vault-cli
	CGO_ENABLED=0 GOOS=linux   GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o $(CLI_DIR)/vault-cli-linux-amd64       ./cmd/vault-cli
	CGO_ENABLED=0 GOOS=linux   GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o $(CLI_DIR)/vault-cli-linux-arm64       ./cmd/vault-cli
	CGO_ENABLED=0 GOOS=darwin  GOARCH=arm64 go build -ldflags="$(LDFLAGS)" -o $(CLI_DIR)/vault-cli-darwin-arm64      ./cmd/vault-cli
	CGO_ENABLED=0 GOOS=darwin  GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o $(CLI_DIR)/vault-cli-darwin-amd64      ./cmd/vault-cli
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 go build -ldflags="$(LDFLAGS)" -o $(CLI_DIR)/vault-cli-windows-amd64.exe ./cmd/vault-cli

android:
	docker build -t vault-android-builder -f android/Dockerfile.build android
	mkdir -p $(DIST)/android /tmp/vault-gradle-cache
	docker run --rm -u $$(id -u):$$(id -g) -e GRADLE_USER_HOME=/gradle-cache -e HOME=/tmp \
	  -v $$(pwd)/android:/workspace -v /tmp/vault-gradle-cache:/gradle-cache \
	  vault-android-builder gradle --no-daemon testDebugUnitTest assembleDebug
	cp android/app/build/outputs/apk/debug/app-debug.apk $(DIST)/android/vault-android.apk

test:
	go test -race -v ./...

test-web:
	cd web && npm run build

deploy-pi:
	./deploy/deploy-pi.sh

clean:
	rm -rf $(DIST)
