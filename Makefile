.PHONY: build test check run

VERSION ?= $(shell git describe --always --dirty 2>/dev/null || echo dev)

build:
	CGO_ENABLED=0 go build -trimpath -ldflags="-s -w -X main.version=$(VERSION)" -o bin/canary ./cmd/canary

test:
	go test ./...

check:
	go vet ./...
	go test -race ./...

run:
	go run ./cmd/canary -config configs/canary.example.json
