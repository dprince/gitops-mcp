SERVER_BINARY ?= bin/gitops-mcp
PROXY_BINARY ?= bin/mcp-auth-proxy

SERVER_IMG ?= quay.io/openstack-k8s-operators/gitops-mcp:latest
PROXY_IMG ?= quay.io/openstack-k8s-operators/mcp-auth-proxy:latest

CONTAINER_TOOL ?= podman

.PHONY: all build build-server build-proxy test vet fmt fmt-check tidy vulncheck image image-server image-proxy clean

all: fmt-check vet test build

build: build-server build-proxy

build-server:
	CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags="-s -w" -o $(SERVER_BINARY) ./cmd/gitops-mcp

build-proxy:
	CGO_ENABLED=0 go build -buildvcs=false -trimpath -ldflags="-s -w" -o $(PROXY_BINARY) ./cmd/mcp-auth-proxy

test:
	go test -count=1 -v -race ./...

vet:
	go vet ./...

fmt:
	gofmt -s -w cmd internal

fmt-check:
	@unformatted=$$(gofmt -s -l cmd internal); \
	if [ -n "$$unformatted" ]; then \
		echo "Unformatted Go files:"; \
		echo "$$unformatted"; \
		exit 1; \
	fi

tidy:
	go mod tidy

vulncheck:
	go run golang.org/x/vuln/cmd/govulncheck@latest ./...

image: image-server image-proxy

image-server:
	$(CONTAINER_TOOL) build -f Dockerfile -t $(SERVER_IMG) .

image-proxy:
	$(CONTAINER_TOOL) build -f Dockerfile.proxy -t $(PROXY_IMG) .

clean:
	rm -rf bin/
