.PHONY: build test check run

build:
	go build -trimpath -ldflags="-s -w" -o bin/canary ./cmd/canary

test:
	go test ./...

check:
	go vet ./...
	go test -race ./...

run:
	go run ./cmd/canary -config configs/canary.example.json
