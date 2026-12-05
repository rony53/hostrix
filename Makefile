VERSION ?= 0.2.0-dev
COMMIT  ?= $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)
LDFLAGS := -s -w -X github.com/ronbd/ronbd/internal/version.Version=$(VERSION) -X github.com/ronbd/ronbd/internal/version.Commit=$(COMMIT)
GOFLAGS := -trimpath
OUT     := dist

.PHONY: all web build test vet lint tarball integration clean

all: web build

web:
	npm --prefix web ci
	npm --prefix web run build

build:
	mkdir -p $(OUT)
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(OUT)/ronbd-api   ./cmd/ronbd-api
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(OUT)/ronbd-agent ./cmd/ronbd-agent
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(OUT)/ronbdctl    ./cmd/ronbdctl

test:
	go test -race -count=1 ./...

vet:
	go vet ./...

lint:
	golangci-lint run ./...

tarball: build   # releases: make tarball VERSION=X.Y.Z (see scripts/release.ps1)
	tar -C $(OUT) -czf $(OUT)/ronbd-linux-amd64.tar.gz ronbd-api ronbd-agent ronbdctl
	cd $(OUT) && sha256sum ronbd-linux-amd64.tar.gz > SHA256SUMS

# Full install test inside a systemd Ubuntu 24.04 container (needs Docker).
integration:
	test/integration/run.sh

clean:
	rm -rf $(OUT)
