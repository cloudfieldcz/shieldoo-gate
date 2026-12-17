# Makefile — Shieldoo Gate

.PHONY: build build-gate build-shdg test test-e2e test-e2e-containerized test-ui test-ui-update test-ui-proxy test-e2e-oidc test-e2e-upgrade lint lint-openapi clean proto dev-keycloak-up dev-keycloak-down

BINARY := shieldoo-gate
CMD_DIR := ./cmd/shieldoo-gate

# Dogfooding: pull Go deps through Shieldoo Gate when SGW_TOKEN is set
ifdef SGW_TOKEN
  SGW_USER ?= $(shell whoami)
  export GOPROXY := https://$(SGW_USER):$(SGW_TOKEN)@go.shieldoo-gate.cloudfield.cz,direct
endif

build: build-gate build-shdg

VERSION := $(shell git describe --tags --always --dirty 2>/dev/null || echo dev)
COMMIT  := $(shell git rev-parse --short HEAD 2>/dev/null || echo unknown)

# shieldoo-gate only reads Version (for SBOM stamping); shdg additionally
# reads Commit (printed by `shdg version`). Keep these in sync with the
# `var` declarations in cmd/shieldoo-gate/version.go and cmd/shdg/version.go.
LDFLAGS_GATE := -X main.Version=$(VERSION)
LDFLAGS_SHDG := -X main.Version=$(VERSION) -X main.Commit=$(COMMIT)

build-gate:
	go build -ldflags "$(LDFLAGS_GATE)" -o bin/$(BINARY) $(CMD_DIR)

build-shdg:
	go build -ldflags "$(LDFLAGS_SHDG)" -o bin/shdg ./cmd/shdg

test:
	go test -tags '!e2e' ./... -v -race

test-e2e:
	go test -tags e2e ./tests/e2e/... -v -count=1

# The full run always runs every suite: a stray E2E_ONLY in the caller's shell
# must not shrink it (use docker compose directly to run selected suites).
test-e2e-containerized: export E2E_ONLY :=
test-e2e-containerized:
	docker compose -f tests/e2e-shell/docker-compose.e2e.yml build
	@echo "=== E2E Run 1: strict mode + SQLite + local cache + no auth ==="
	SGW_POLICY_MODE=strict \
		docker compose -f tests/e2e-shell/docker-compose.e2e.yml up \
		--abort-on-container-exit --exit-code-from test-runner
	docker compose -f tests/e2e-shell/docker-compose.e2e.yml down -v --remove-orphans
	@echo "=== E2E Run 2: balanced + Auth + PostgreSQL + versitygw (S3) + STRICT projects + license enforcement ==="
	SGW_POLICY_MODE=balanced SGW_POLICY_AI_TRIAGE_ENABLED=true \
		SGW_PROJECTS_MODE=strict \
		SGW_PROXY_AUTH_ENABLED=true SGW_PROXY_TOKEN=$$(openssl rand -hex 16) \
		docker compose \
		-f tests/e2e-shell/docker-compose.e2e.yml \
		-f tests/e2e-shell/docker-compose.e2e.auth.yml \
		up --abort-on-container-exit --exit-code-from test-runner
	docker compose \
		-f tests/e2e-shell/docker-compose.e2e.yml \
		-f tests/e2e-shell/docker-compose.e2e.auth.yml \
		down -v --remove-orphans
	@echo "=== E2E Run 3: permissive mode + Auth + PostgreSQL + Azurite (Azure Blob) ==="
	SGW_POLICY_MODE=permissive \
		SGW_PROXY_AUTH_ENABLED=true SGW_PROXY_TOKEN=$$(openssl rand -hex 16) \
		docker compose \
		-f tests/e2e-shell/docker-compose.e2e.yml \
		-f tests/e2e-shell/docker-compose.e2e.azurite.yml \
		up --abort-on-container-exit --exit-code-from test-runner
	docker compose \
		-f tests/e2e-shell/docker-compose.e2e.yml \
		-f tests/e2e-shell/docker-compose.e2e.azurite.yml \
		down -v --remove-orphans
	@echo "=== E2E Run 4: AI bridge enabled (Azure OpenAI) — exercises version-diff LLM path ==="
	@if [ ! -f tests/e2e-shell/.env ]; then \
		echo "SKIP: tests/e2e-shell/.env missing — copy .env.example and fill in Azure OpenAI creds to run pass 4"; \
	else \
		set -a; . tests/e2e-shell/.env; set +a; \
		SGW_POLICY_MODE=balanced \
		docker compose -f tests/e2e-shell/docker-compose.e2e.yml up \
			--abort-on-container-exit --exit-code-from test-runner; \
		rc=$$?; \
		docker compose -f tests/e2e-shell/docker-compose.e2e.yml down -v --remove-orphans; \
		exit $$rc; \
	fi

# Standalone UI test suite (visual regression + interaction flows). Brings up
# its OWN fresh open-mode gate and runs Playwright in the pinned container so
# baselines are deterministic and dev==CI. Separate from test-e2e-containerized.
test-ui:
	bash tests/ui-e2e/run.sh

# Regenerate the committed visual baselines after an intentional UI change.
# MUST be run via this target (pinned container) so dev and CI match.
test-ui-update:
	bash tests/ui-e2e/run.sh --update

# Proxy-backed UI spec (per-project release flow) on its own throwaway gate
# with proxy auth on; it creates data, so it cannot share test-ui's empty gate.
# Runs on SQLite and on PostgreSQL (a release 503 only showed on PostgreSQL).
test-ui-proxy:
	bash tests/ui-e2e/run-proxy.sh --db sqlite
	bash tests/ui-e2e/run-proxy.sh --db postgres

# Opt-in: OIDC admin session keep-alive (idle TTL) + absolute max lifetime (ADR-024).
# Own compose project shieldoo-e2e-oidc, no host ports; 2-3 min with a cached image.
test-e2e-oidc:
	./tests/e2e-shell/oidc/run_oidc.sh

# Release-upgrade E2E (#403): previous release -> this branch on the same DB
# (PostgreSQL + SQLite). Opt-in; needs docker, curl, jq and network access.
test-e2e-upgrade:
	tests/e2e-shell/upgrade/run_upgrade.sh

lint: lint-openapi
	go vet ./...

# docs/api/openapi.yaml is normative — CLAUDE.md requires every API change to update it
# — and nothing validated it until this target existed; it was unparseable as YAML on
# main. A bare YAML parse is not enough: the file declares `openapi: 3.1.0` and carried
# 23 properties written in 3.0's `nullable: true` syntax, which parses fine and is not a
# valid 3.1 document.
#
# Redocly is pinned to an exact version, per CLAUDE.md's mandatory version pinning. That
# pin also fixes what its `recommended` ruleset contains, so a new release cannot turn a
# green branch red on its own. Which rules are enforced, and why the rest are off, is in
# redocly.yaml.
#
# npx runs it straight from the registry rather than adding a lockfile for one lint tool;
# the exact version is what makes that reproducible. Needs network and node.
REDOCLY_VERSION := 2.51.1

lint-openapi:
	npx --yes @redocly/cli@$(REDOCLY_VERSION) lint docs/api/openapi.yaml

clean:
	rm -rf bin/

proto:
	protoc --go_out=internal/scanner/guarddog/proto \
		--go_opt=paths=source_relative \
		--go-grpc_out=internal/scanner/guarddog/proto \
		--go-grpc_opt=paths=source_relative \
		-I scanner-bridge/proto \
		scanner-bridge/proto/scanner.proto

# --- Local OIDC dev environment (opt-in) -----------------------------------
# Stands up Keycloak next to the gate. See docs/development/local-keycloak.md.
KC_COMPOSE := -f docker/docker-compose.yml -f docker/docker-compose.keycloak.yml

dev-keycloak-up:
	@grep -qE '^[^#]*\bkeycloak\b' /etc/hosts || { \
	  printf '\n\033[33m[preflight] Your browser cannot resolve the Docker hostname "keycloak".\033[0m\n'; \
	  printf 'Add this one-time line to /etc/hosts, then re-run:\n'; \
	  printf '  echo "127.0.0.1 keycloak" | sudo tee -a /etc/hosts\n'; \
	  printf 'Reason: the OIDC issuer http://keycloak:8081 must resolve from BOTH the gate\n'; \
	  printf 'container (Docker DNS) and your host browser (this /etc/hosts line).\n\n'; \
	}
	docker compose $(KC_COMPOSE) up -d --build
	@printf '\nKeycloak admin: http://keycloak:8081/admin (admin/admin)\n'
	@printf 'Shieldoo Gate UI: http://localhost:8080  (login: test / poklop123)\n'

dev-keycloak-down:
	docker compose $(KC_COMPOSE) down -v --remove-orphans
