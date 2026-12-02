BIN_DIR := bin
CGO_ENABLED := 0
export CGO_ENABLED

GIT_REV ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
BUILD_DATE ?= $(shell date '+%Y-%m-%dT%H:%M:%S%z')
VERSION ?= $(shell date '+%Y.%m.%d-%H%M%S')+$(GIT_REV)
LDFLAGS := -s -w -X github.com/jonathanhecl/githidecrypt/internal/cli.Version=$(VERSION) -X github.com/jonathanhecl/githidecrypt/internal/cli.BuildDate=$(BUILD_DATE)

.PHONY: all build build-linux install test bench vet clean

all: build

build:
	@mkdir -p $(BIN_DIR)
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/githidecrypt ./cmd/githidecrypt
	go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/git-remote-githidecrypt ./cmd/git-remote-githidecrypt

build-linux:
	@mkdir -p $(BIN_DIR)/linux-amd64 $(BIN_DIR)/linux-arm64
	GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/linux-amd64/githidecrypt ./cmd/githidecrypt
	GOOS=linux GOARCH=amd64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/linux-amd64/git-remote-githidecrypt ./cmd/git-remote-githidecrypt
	GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/linux-arm64/githidecrypt ./cmd/githidecrypt
	GOOS=linux GOARCH=arm64 go build -trimpath -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/linux-arm64/git-remote-githidecrypt ./cmd/git-remote-githidecrypt

install:
	go install -ldflags "$(LDFLAGS)" ./cmd/githidecrypt ./cmd/git-remote-githidecrypt

test:
	go test -race ./...

bench:
	go test -run=^$$ -bench=. -benchmem ./internal/crypto/...

vet:
	go vet ./...

clean:
	rm -rf $(BIN_DIR)
