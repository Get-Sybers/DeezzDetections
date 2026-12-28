# DeezzDetections — DFIR detections in one normal form, run by one scanner.
#
# The standard Go target set (go-standards.md §13): build test vet fmt
# fmt-check tidy generate conform upgrade, plus lint structlint vuln
# (build-and-test.md §2.2). `make conform` is the gate CI runs
# (scripts/go-conform.sh); fmt writes, fmt-check gates.
#
# Two modules: the root (signatures-entry, the scanner's entrypoint today:
# static, CGO off) and goyara (YARA over gomount's tar stream, linked to
# libyara through cgo, so it builds only where libyara and pkg-config are
# installed and is never cross-compiled with CGO off).
GO ?= go

# the one command the root module builds
BINARY   ?= signatures-entry
MAIN_PKG ?= .
MODULES  ?= . goyara

# ---- gate knobs, read by scripts/go-conform.sh --------------------------------
# extra `go vet` flags
VET_FLAGS ?=
# `go test` flags (build-and-test.md §3.2)
TEST_FLAGS ?= -count=1 -shuffle=on -cover
# build-tag sets that must also vet, build and test (go-standards.md §9)
BUILD_TAGS ?=
# GOOS/GOARCH pairs the root module must cross-compile for, CGO_ENABLED=0
CROSS_TARGETS ?= linux/arm64 darwin/arm64
export VET_FLAGS TEST_FLAGS BUILD_TAGS

.PHONY: build test vet fmt fmt-check tidy generate conform lint structlint vuln upgrade clean

build: ## build every package of both modules, then the command (static, CGO off)
	@for m in $(MODULES); do (cd $$m && $(GO) build ./...) || exit 1; done
	CGO_ENABLED=0 $(GO) build -o $(BINARY) $(MAIN_PKG)

test: ## the tests of both modules, exactly as the gate runs them
	@for m in $(MODULES); do (cd $$m && $(GO) test $(TEST_FLAGS) ./...) || exit 1; done

vet:
	@for m in $(MODULES); do (cd $$m && $(GO) vet $(VET_FLAGS) ./...) || exit 1; done

fmt: ## gofmt -w the tracked Go files (writes)
	@git ls-files -z -- '*.go' | xargs -0 -r gofmt -w

fmt-check: ## fail if any tracked Go file needs gofmt (gates)
	@out=$$(git ls-files -z -- '*.go' | xargs -0 -r gofmt -l); if [ -n "$$out" ]; then echo "gofmt needed:"; echo "$$out"; exit 1; fi

tidy:
	@for m in $(MODULES); do (cd $$m && $(GO) mod tidy) || exit 1; done

generate:
	@for m in $(MODULES); do (cd $$m && $(GO) generate ./...) || exit 1; done

conform: ## the gate (go-standards.md §12): gofmt, vet, build, test, tidy, tags, cross-compile, generate drift, structlint
	@CROSS_TARGETS="$(CROSS_TARGETS)" scripts/go-conform.sh .
	@CROSS_TARGETS= scripts/go-conform.sh goyara

structlint: ## the structural lint and the must-have files (go-standards.md §1–§3, §6, §7, §11, §13)
	@scripts/structlint.sh

lint: ## golangci-lint with .golangci.yml — install the version .github/.pre-commit-config.yaml pins
	@command -v golangci-lint >/dev/null 2>&1 || { echo "golangci-lint is not installed: see https://golangci-lint.run/docs/welcome/install/ (CI pins $$(sed -n '/golangci\/golangci-lint$$/{n;s/^ *rev: *//p;}' .github/.pre-commit-config.yaml))"; exit 1; }
	golangci-lint config verify
	@for m in $(MODULES); do (cd $$m && golangci-lint run --config "$(CURDIR)/.golangci.yml" ./...) || exit 1; done

# The database is loaded anew on every run, whatever the version of the tool.
GOVULNCHECK := golang.org/x/vuln/cmd/govulncheck@v1.11.0
vuln: ## govulncheck against the current database (build-and-test.md §3.2, §8)
	@for m in $(MODULES); do (cd $$m && $(GO) run $(GOVULNCHECK) ./...) || exit 1; done

upgrade: ## raise the go directive and every dependency to the highest allowed, then conform (go-standards.md §12)
	@scripts/go-upgrade.sh $(MODULES)
	@$(MAKE) conform

clean:
	rm -f $(BINARY)
