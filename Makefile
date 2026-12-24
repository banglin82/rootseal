NAME    := rootseal
VERSION := 0.1.0
RELEASE := 1
DIST    := $(shell rpm --eval '%{?dist}' 2>/dev/null || echo .el10)

GOFLAGS := -ldflags "-s -w -X main.version=$(VERSION)"
GOOS    ?= linux
GOARCH  ?= amd64

RPMBUILD_DIR := $(HOME)/rpmbuild

.PHONY: all build build-fips release-snapshot vendor rpm rpm-fips srpm clean test lint

all: build

# ── Go build ──────────────────────────────────────────────────────────────────
build:
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) \
	  go build $(GOFLAGS) -o bin/rootseal ./cmd/rootseal
	CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) \
	  go build $(GOFLAGS) -o bin/rootseal-controlplane ./cmd/controlplane

# ── FIPS build (native Go FIPS 140-3) ─────────────────────────────────────────
build-fips:
	GOFIPS140=latest CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) \
	  go build $(GOFLAGS) -o bin/rootseal-fips ./cmd/rootseal
	GOFIPS140=latest CGO_ENABLED=0 GOOS=$(GOOS) GOARCH=$(GOARCH) \
	  go build $(GOFLAGS) -o bin/rootseal-controlplane-fips ./cmd/controlplane
	@echo "FIPS binaries built. Verifying FIPS 140-3 via build metadata..."
	@go version -m bin/rootseal-fips | grep -q "GOFIPS140=latest" && \
	  echo "  rootseal-fips: FIPS 140-3 verified" || \
	  (echo "  ERROR: GOFIPS140 not found in rootseal-fips" && exit 1)
	@go version -m bin/rootseal-controlplane-fips | grep -q "GOFIPS140=latest" && \
	  echo "  rootseal-controlplane-fips: FIPS 140-3 verified" || \
	  (echo "  ERROR: GOFIPS140 not found in rootseal-controlplane-fips" && exit 1)

# ── Release snapshot (local GoReleaser build, publishes nothing) ──────────────
release-snapshot:
	goreleaser release --snapshot --clean --skip=sign

# ── Vendor ────────────────────────────────────────────────────────────────────
vendor:
	go mod tidy
	go mod vendor

# Package only committed files plus vendor/, so that untracked or ignored files
# (certs/*.key, .env) can never end up in a source tarball.
define stage-source
	@set -e; stage=$$(mktemp -d); trap 'rm -rf "$$stage"' EXIT; \
	git archive --format=tar --prefix=$(NAME)-$(VERSION)/ -o "$$stage/source.tar" HEAD; \
	tar -xf "$$stage/source.tar" -C "$$stage"; \
	cp -R vendor "$$stage/$(NAME)-$(VERSION)/"; \
	tar -czf $(RPMBUILD_DIR)/SOURCES/$(NAME)-$(VERSION).tar.gz -C "$$stage" $(NAME)-$(VERSION)
endef

# ── RPM ───────────────────────────────────────────────────────────────────────
rpm: vendor
	rpmdev-setuptree
	$(stage-source)
	cp packaging/rootseal.spec $(RPMBUILD_DIR)/SPECS/rootseal.spec
	rpmbuild -ba \
	    --define "_topdir $(RPMBUILD_DIR)" \
	    $(RPMBUILD_DIR)/SPECS/rootseal.spec
	@echo ""
	@echo "RPMs built:"
	@find $(RPMBUILD_DIR)/RPMS -name '*.rpm' -newer packaging/rootseal.spec

rpm-fips: vendor
	rpmdev-setuptree
	$(stage-source)
	cp packaging/rootseal.spec $(RPMBUILD_DIR)/SPECS/rootseal.spec
	rpmbuild -ba \
	    --define "_topdir $(RPMBUILD_DIR)" \
	    --with fips_build \
	    $(RPMBUILD_DIR)/SPECS/rootseal.spec
	@echo ""
	@echo "FIPS RPMs built:"
	@find $(RPMBUILD_DIR)/RPMS -name '*fips*.rpm' -newer packaging/rootseal.spec

srpm: vendor
	rpmdev-setuptree
	$(stage-source)
	cp packaging/rootseal.spec $(RPMBUILD_DIR)/SPECS/rootseal.spec
	rpmbuild -bs \
	    --define "_topdir $(RPMBUILD_DIR)" \
	    $(RPMBUILD_DIR)/SPECS/rootseal.spec

# ── Test / Lint ───────────────────────────────────────────────────────────────
test:
	go test ./internal/...

lint:
	golangci-lint run ./...
	gosec -exclude-dir pkg/api ./...

clean:
	rm -rf bin/ dist/ vendor/
