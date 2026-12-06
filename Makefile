VERSION ?= $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
LDFLAGS := -s -w -X github.com/shorguard/shorguard/internal/version.Version=$(VERSION)

.PHONY: all build test lint fuzz docker helm-lint demo demo-down demo-gif e2e clean

all: lint test build

build:
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/shorguard-agent ./cmd/shorguard-agent
	CGO_ENABLED=0 go build -trimpath -ldflags "$(LDFLAGS)" -o bin/sgctl ./cmd/sgctl

test:
	go test -race ./...

lint:
	@test -z "$$(gofmt -l .)" || (echo "gofmt needed:"; gofmt -l .; exit 1)
	go vet ./...

fuzz:
	go test -run '^$$' -fuzz FuzzReadHandshake -fuzztime 60s ./internal/tlsparse

docker:
	docker build --build-arg VERSION=$(VERSION) -t shorguard-agent:$(VERSION) --target agent .
	docker build --build-arg VERSION=$(VERSION) -t sgctl:$(VERSION) --target sgctl .

helm-lint:
	helm lint deploy/helm/shorguard

demo:
	./demo/run.sh

e2e:
	./hack/e2e.sh

# Record site/demo.gif and site/demo.mp4 against a running demo cluster, for a
# local preview of the site. Needs vhs (github.com/charmbracelet/vhs). CI
# records them on every main push and publishes them with the site; they are
# not committed.
demo-gif:
	go build -o bin/sgctl ./cmd/sgctl
	PATH="$(CURDIR)/bin:$$PATH" vhs demo/demo.tape

demo-down:
	kind delete cluster --name shorguard-demo

clean:
	rm -rf bin dist
