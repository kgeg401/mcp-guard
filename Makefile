GO ?= go
BINARY ?= mcp-guard

.PHONY: test build build-all fmt tidy

test:
	$(GO) test ./...

build:
	CGO_ENABLED=0 $(GO) build -o bin/$(BINARY) ./cmd/mcp-guard

build-all:
	mkdir -p dist
	CGO_ENABLED=0 GOOS=linux GOARCH=amd64 $(GO) build -o dist/$(BINARY)-linux-amd64 ./cmd/mcp-guard
	CGO_ENABLED=0 GOOS=darwin GOARCH=amd64 $(GO) build -o dist/$(BINARY)-darwin-amd64 ./cmd/mcp-guard
	CGO_ENABLED=0 GOOS=darwin GOARCH=arm64 $(GO) build -o dist/$(BINARY)-darwin-arm64 ./cmd/mcp-guard
	CGO_ENABLED=0 GOOS=windows GOARCH=amd64 $(GO) build -o dist/$(BINARY)-windows-amd64.exe ./cmd/mcp-guard

fmt:
	$(GO) fmt ./...

tidy:
	$(GO) mod tidy
