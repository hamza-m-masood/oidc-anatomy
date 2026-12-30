# oidc-anatomy — run the lab without juggling four terminals.
#
#   make demo      the whole stack against the built-in fake IdP (no Auth0 needed)
#   make run       the whole stack against the REAL IdP - everything reads .env
#   make pull-run  git pull, rebuild, then make run - one command for fresh changes
#   make client    just the client (:3000, uses .env)
#   make observer  just the Traffic Observer (:4000)
#   make api       just the protected resource (:8080, uses .env)
#   make test      go tests + mitmproxy-bridge selftest
#   make check     format check + vet + race tests + bridge selftest (CI gate)
#   make e2e       full-stack HTTP smoke test against the fake IdP
#   make keycloak-smoke  real-provider smoke test against Keycloak (see docs)
#
# `make help` lists everything.

GO ?= go
GOFMT ?= gofmt

# Defaults for `make demo`. The demo targets override the environment on the
# command line, so a real .env is never touched; individual `make client` /
# `make api` targets instead read .env (copy .env.example as a starting point).
IDP_URL       ?= http://localhost:5555
CLIENT_ID     ?= demo-client
CLIENT_SECRET ?= demo-secret
AUDIENCE      ?= https://api.example.com
SESSION_SECRET ?= dev-session-secret-not-for-production
OBSERVER_URL  ?= http://localhost:4000

.PHONY: help build run pull-run demo client observer api idp test check e2e keycloak-smoke vet bridge clean

help: ## Show this help
	@grep -E '^[a-zA-Z_-]+:.*?## ' $(MAKEFILE_LIST) | awk 'BEGIN {FS = ":.*?## "} {printf "  \033[1m%-12s\033[0m %s\n", $$1, $$2}'

# Rebuild whenever any Go source or the module file changes; `go build`
# itself skips unchanged packages, so this stays fast.
GO_SOURCES := $(shell find . -name '*.go' -not -path './bin/*')

# The client and observer embed their templates and favicon assets with
# go:embed, so template-only edits must also count as build inputs.
CLIENT_EMBEDS := $(shell find templates assets -type f)
OBSERVER_EMBEDS := $(shell find cmd/observer/templates cmd/observer/assets -type f)

build: bin/client bin/observer bin/api ## Build the three servers into bin/

bin/client: $(GO_SOURCES) $(CLIENT_EMBEDS) go.mod
	$(GO) build -o bin/client .

bin/observer: $(GO_SOURCES) $(OBSERVER_EMBEDS) go.mod
	$(GO) build -o bin/observer ./cmd/observer

bin/api: $(GO_SOURCES) go.mod
	$(GO) build -o bin/api ./cmd/api

demo: build ## Run everything at once against the built-in fake IdP (Ctrl+C stops all)
	@mkdir -p .logs
	@echo ">>> fake IdP :5555 | client :3000 | observer :4000 | protected API :8080"
	@echo ">>> http://localhost:3000 to log in - logs in .logs/"
	@trap 'kill 0' EXIT INT; \
	python3 tools/fake_idp.py > .logs/idp.log 2>&1 & \
	OBSERVER_ADDR=127.0.0.1:4000 ./bin/observer > .logs/observer.log 2>&1 & \
	OIDC_ISSUER_URL=$(IDP_URL)/ OIDC_AUDIENCE=$(AUDIENCE) OBSERVER_URL=$(OBSERVER_URL) ./bin/api > .logs/api.log 2>&1 & \
	sleep 1; \
	OIDC_ISSUER_URL=$(IDP_URL)/ OIDC_CLIENT_ID=$(CLIENT_ID) OIDC_CLIENT_SECRET=$(CLIENT_SECRET) \
	OIDC_AUDIENCE=$(AUDIENCE) SESSION_SECRET=$(SESSION_SECRET) OBSERVER_URL=$(OBSERVER_URL) \
	./bin/client > .logs/client.log 2>&1 & \
	wait

run: build ## Run the whole stack against the REAL IdP; all settings come from .env
	@test -f .env || { echo "error: no .env found - copy .env.example to .env and fill in your IdP settings first"; exit 1; }
	@mkdir -p .logs
	@echo ">>> client :3000 | observer :4000 | protected API :8080 — config from .env"
	@echo ">>> set OBSERVER_URL in .env to see traffic in the observer; Ctrl+C stops everything; logs in .logs/"
	@trap 'kill 0' EXIT INT; \
	OBSERVER_ADDR=127.0.0.1:4000 ./bin/observer > .logs/observer.log 2>&1 & \
	./bin/api > .logs/api.log 2>&1 & \
	./bin/client > .logs/client.log 2>&1 & \
	wait

pull-run: ## Git pull, rebuild, then make run (fresh changes, one command; needs .env)
	git pull --ff-only
	$(MAKE) build
	$(MAKE) run

client: ## Run the client alone on :3000 (reads .env)
	$(GO) run .

observer: ## Run the Traffic Observer alone on :4000
	OBSERVER_ADDR=127.0.0.1:4000 $(GO) run ./cmd/observer

api: ## Run the protected resource alone on :8080 (reads .env)
	$(GO) run ./cmd/api

idp: ## Run the built-in fake Auth0-shaped IdP alone on :5555
	python3 tools/fake_idp.py

test: ## Run all Go tests + the mitmproxy-bridge selftest
	$(GO) test ./...
	python3 mitm_observer_bridge.py --selftest

e2e: build ## Run the full-stack HTTP smoke test (fake IdP -> client -> observer -> API)
	python3 tools/e2e_smoke.py

keycloak-smoke: build ## Run the real-provider smoke test (needs docker-compose.keycloak.yml running)
	python3 tools/keycloak_smoke.py

check: ## Format check, vet, race tests and bridge selftest (what CI runs)
	@unformatted="$$($(GOFMT) -l .)"; \
	if [ -n "$$unformatted" ]; then \
		echo "gofmt needed:"; echo "$$unformatted"; \
		echo "Run: gofmt -w ."; exit 1; \
	fi
	$(GO) vet ./...
	$(GO) test -race -count=1 ./...
	python3 mitm_observer_bridge.py --selftest

vet: ## go vet everything
	$(GO) vet ./...

bridge: ## Run the mitmproxy->Observer bridge (needs mitmproxy installed)
	OBSERVER_INGEST_URL=$(OBSERVER_URL)/internal/entries mitmdump -s mitm_observer_bridge.py

clean: ## Remove build artifacts and logs
	rm -rf bin .logs
