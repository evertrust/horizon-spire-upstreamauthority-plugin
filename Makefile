SHELL          := /bin/bash
GO             ?= go
GOFLAGS        ?=
BIN_DIR        := bin
BINARY         := horizon-spire-upstreamauthority-plugin
CMD_PKG        := ./cmd/$(BINARY)
PKG_LIST       := ./...
GOLANGCI_LINT  ?= golangci-lint
GOSEC          ?= gosec
GOVULNCHECK    ?= govulncheck

LDFLAGS        ?= -s -w -X main.version=$(shell git describe --tags --always --dirty 2>/dev/null || echo dev)

.PHONY: all build test test-race lint vet tidy coverage e2e fuzz spire-host clean ci scan

all: build

build:
	@mkdir -p $(BIN_DIR)
	$(GO) build $(GOFLAGS) -ldflags "$(LDFLAGS)" -o $(BIN_DIR)/$(BINARY) $(CMD_PKG)

test:
	$(GO) test -race -count=1 -coverprofile=coverage.out -covermode=atomic $(PKG_LIST)

test-race: test

lint:
	$(GOLANGCI_LINT) run $(PKG_LIST)

vet:
	$(GO) vet $(PKG_LIST)

tidy:
	$(GO) mod tidy

coverage: test
	$(GO) tool cover -html=coverage.out -o coverage.html
	@$(GO) tool cover -func=coverage.out | tail -n 1

e2e:
	$(GO) test -tags=e2e -race -count=1 -timeout=20m ./test/e2e/...

# fuzz runs each fuzz target for FUZZTIME (default 30s) and stops at the
# first failure. Override FUZZTIME to lengthen the run in nightly CI.
# scripts/fuzz.sh tolerates the Go toolchain deadline race (golang/go#72088):
# a run that fails with "context deadline exceeded" but wrote no reproducer
# is treated as a pass; any real finding or other failure still fails.
FUZZTIME ?= 30s
FUZZ_TARGETS := FuzzParseDNTemplate FuzzSplitDNFields FuzzDecodeOne FuzzParseChain
fuzz:
	@for t in $(FUZZ_TARGETS); do \
		GO="$(GO)" FUZZTIME="$(FUZZTIME)" scripts/fuzz.sh ./pkg/horizon/ $$t || exit 1; \
	done

# spire-host runs the SPIRE plugin host conformance test from the dedicated
# sub-module so the github.com/spiffe/spire dependency tree never lands in
# the production go.mod.
spire-host:
	cd test/spirehost && $(GO) test -tags=spire_host -race -count=1 ./...

scan:
	$(GOSEC) -quiet $(PKG_LIST) || true
	$(GOVULNCHECK) $(PKG_LIST)

ci: tidy vet lint test scan

clean:
	rm -rf $(BIN_DIR) coverage.out coverage.html dist
