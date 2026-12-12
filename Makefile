# Setup name variables for the package/tool
NAME := amicontained2
PKG := github.com/mosesrenegade/$(NAME)

SHELL := /bin/bash
GO ?= go

# $(NAME) is always built as a static binary so it can be dropped into
# any container.
export CGO_ENABLED := 0

# Set an output prefix, which is the local directory if not specified
PREFIX ?= $(shell pwd)
# Where cross-compiled binaries are written
BUILDDIR := $(PREFIX)/cross

# Populate version variables and add them to the linker flags.
VERSION := $(shell cat VERSION.txt)
GITCOMMIT := $(shell git rev-parse --short HEAD 2>/dev/null)
GITUNTRACKEDCHANGES := $(shell git status --porcelain --untracked-files=no 2>/dev/null)
ifneq ($(GITUNTRACKEDCHANGES),)
	GITCOMMIT := $(GITCOMMIT)-dirty
endif
ifeq ($(GITCOMMIT),)
	GITCOMMIT := $(GITHUB_SHA)
endif
CTIMEVAR = -X $(PKG)/version.GITCOMMIT=$(GITCOMMIT) -X $(PKG)/version.VERSION=$(VERSION)
GO_BUILDFLAGS = -trimpath -ldflags "-s -w $(CTIMEVAR)"

# The GOOS/GOARCH pairs to build releases for
GOOSARCHES = $(shell cat .goosarch)

# Container image name; set REGISTRY to push somewhere, e.g. REGISTRY=ghcr.io/you
REGISTRY ?=
IMAGE ?= $(if $(REGISTRY),$(REGISTRY)/,)$(NAME)

.PHONY: build
build: $(NAME) ## Builds a static executable.

$(NAME): $(wildcard *.go) $(wildcard */*.go) $(wildcard */*/*.go) go.mod go.sum VERSION.txt
	@echo "+ $@"
	$(GO) build $(GO_BUILDFLAGS) -o $(NAME) .

.PHONY: static
static: ## Builds a static executable (alias for build, kept for compatibility).
	@echo "+ $@"
	$(GO) build $(GO_BUILDFLAGS) -o $(NAME) .

.PHONY: all
all: clean build fmt vet staticcheck test install ## Runs a clean, build, fmt, vet, staticcheck, test and install.

.PHONY: fmt
fmt: ## Verifies all files have been `gofmt`ed.
	@echo "+ $@"
	@if [[ -n "$$(gofmt -s -l . | tee /dev/stderr)" ]]; then \
		exit 1; \
	fi

.PHONY: vet
vet: ## Verifies `go vet` passes.
	@echo "+ $@"
	$(GO) vet ./...

.PHONY: staticcheck
staticcheck: ## Verifies `staticcheck` passes.
	@echo "+ $@"
	$(GO) tool staticcheck ./...

.PHONY: test
test: ## Runs the go tests.
	@echo "+ $@"
	$(GO) test -v ./...

.PHONY: cover
cover: ## Runs go test with coverage.
	$(GO) test -coverprofile=coverage.txt -covermode=atomic ./...

.PHONY: generate
generate: ## Regenerates the per-architecture syscall tables from golang.org/x/sys.
	@echo "+ $@"
	$(GO) generate ./...

.PHONY: install
install: ## Installs the executable.
	@echo "+ $@"
	$(GO) install $(GO_BUILDFLAGS) .

define buildpretty
mkdir -p $(BUILDDIR)/$(1)/$(2);
GOOS=$(1) GOARCH=$(2) $(GO) build $(GO_BUILDFLAGS) -o $(BUILDDIR)/$(1)/$(2)/$(NAME) .;
(cd $(BUILDDIR)/$(1)/$(2) && sha256sum $(NAME) > $(NAME).sha256);
endef

.PHONY: cross
cross: ## Builds the cross-compiled binaries, creating a clean directory structure (eg. GOOS/GOARCH/binary).
	@echo "+ $@"
	$(foreach GOOSARCH,$(GOOSARCHES), $(call buildpretty,$(subst /,,$(dir $(GOOSARCH))),$(notdir $(GOOSARCH))))

define buildrelease
GOOS=$(1) GOARCH=$(2) $(GO) build $(GO_BUILDFLAGS) -o $(BUILDDIR)/$(NAME)-$(1)-$(2) .;
(cd $(BUILDDIR) && sha256sum $(NAME)-$(1)-$(2) > $(NAME)-$(1)-$(2).sha256);
endef

.PHONY: release
release: ## Builds the cross-compiled binaries, naming them in such a way for release (eg. binary-GOOS-GOARCH).
	@echo "+ $@"
	mkdir -p $(BUILDDIR)
	$(foreach GOOSARCH,$(GOOSARCHES), $(call buildrelease,$(subst /,,$(dir $(GOOSARCH))),$(notdir $(GOOSARCH))))

.PHONY: bump-version
BUMP := patch
bump-version: ## Bump the version in the version file. Set BUMP to [ patch | major | minor ].
	$(eval NEW_VERSION := $(shell echo $(VERSION) | awk -F. -v kind=$(BUMP) '{ sub(/^v/, "", $$1); \
		if (kind == "major") { $$1++; $$2 = 0; $$3 = 0 } \
		else if (kind == "minor") { $$2++; $$3 = 0 } \
		else { $$3++ } \
		printf "v%d.%d.%d", $$1, $$2, $$3 }'))
	@echo "Bumping VERSION.txt from $(VERSION) to $(NEW_VERSION)"
	echo $(NEW_VERSION) > VERSION.txt
	git add VERSION.txt
	git commit -vsm "Bump version to $(NEW_VERSION)"
	@echo "Run make tag to create and push the tag for new version $(NEW_VERSION)"

.PHONY: tag
tag: ## Create a new git tag to prepare to build a release.
	git tag -sa $(VERSION) -m "$(VERSION)"
	@echo "Run git push origin $(VERSION) to push your new tag to GitHub and trigger a release."

.PHONY: image
image: ## Create the container image from the Dockerfile.
	docker build --rm --force-rm -t $(IMAGE) .

.PHONY: AUTHORS
AUTHORS:
	@$(file >$@,# This file lists all individuals having contributed content to the repository.)
	@$(file >>$@,# For how it is generated, see `make AUTHORS`.)
	@echo "$(shell git log --format='\n%aN <%aE>' | LC_ALL=C.UTF-8 sort -uf)" >> $@

.PHONY: clean
clean: ## Cleanup any build binaries or packages.
	@echo "+ $@"
	$(RM) $(NAME)
	$(RM) -r $(BUILDDIR)

.PHONY: help
help:
	@grep -E '^[a-zA-Z_-]+:.*?## .*$$' $(MAKEFILE_LIST) | sort | awk 'BEGIN {FS = ":.*?## "}; {printf "\033[36m%-30s\033[0m %s\n", $$1, $$2}'
