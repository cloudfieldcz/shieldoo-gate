# CLAUDE.md — Shieldoo Gate

## Project Overview

Shieldoo Gate is an open-source supply chain security proxy for Docker, PyPI, npm, NuGet, and more. It transparently proxies package requests, scans artifacts before serving, and blocks malicious content in real time.

- **Language:** Go 1.27+ (core proxy & API), TypeScript + React (admin UI), Python 3.13+ (scanner bridge)
- **License:** Apache 2.0
- **Status:** Early development (v1.0 in progress)

## Documentation — MANDATORY

**`docs/` is the source of truth for this project. `docs/index.md` is the main entry point.** Documentation is in **English** and must be kept up to date with code changes. All design decisions, architecture, API specs, and development conventions are documented here.

### Rules

1. **Every code change MUST include corresponding documentation updates in `docs/`**
2. If a change affects architecture, API, configuration, or behavior — update the relevant doc
3. New modules/features require a new doc page or section, linked from `docs/index.md`
4. Architecture Decision Records go in `docs/adr/` (format: `ADR-NNN-title.md`)
5. API changes must update `docs/api/openapi.yaml`
6. `README.md` in root is a **lite description only** — it links to `docs/` for details. Do not put detailed documentation in README.md.

## Repository Structure

```
shieldoo-gate/
├── cmd/shieldoo-gate/        # main entrypoint (main.go)
├── internal/
│   ├── adapter/              # protocol adapters (docker/, pypi/, npm/, nuget/)
│   ├── scanner/              # scanner integrations (interface.go, guarddog/, trivy/, osv/)
│   ├── cache/                # storage backends (interface.go, local/)
│   ├── policy/               # policy engine
│   ├── threatfeed/           # threat feed client
│   ├── api/                  # REST API handlers
│   ├── model/                # shared data models
│   └── config/               # config loading & validation
├── ui/                       # React admin UI (Vite, TailwindCSS)
├── scanner-bridge/           # Python sidecar for GuardDog (gRPC)
├── docker/                   # docker-compose.yml
├── docs/                     # Project documentation (MUST be kept up to date)
│   ├── index.md              # Main documentation entry point
│   ├── plans/                # Implementation plans
│   └── api/                  # OpenAPI spec
├── examples/                 # Minimal example projects (Python, npm, .NET)
├── tests/
│   ├── e2e/                  # Go e2e tests
│   └── e2e-shell/            # Shell-based e2e tests per ecosystem
├── Makefile
├── go.mod / go.sum
└── config.example.yaml
```

## Technology Decisions

These are **normative** — do not substitute without creating an ADR in `docs/adr/`.

### Version Pinning — MANDATORY

All component versions MUST be pinned explicitly. No floating or `latest` specifiers.

- **Go:** Pin in `go.mod` (e.g., `go 1.25.x`). Pin all dependencies to exact versions.
- **Python:** Pin in `requirements.txt` with `==` and hashes. Use `uv` for package management.
- **Node/Frontend:** Pin in `package-lock.json`. Use exact versions in `package.json`.
- **Docker base images:** Pin to digest or exact tag (e.g., `python:3.13.x-slim`).
- **CI tools (protoc, trivy, etc.):** Pin to exact version in Makefile or CI config.

### Python Package Manager

Use **`uv`** for all Python package management (scanner-bridge, etc.). Do NOT use pip, poetry, or pipenv directly.

```bash
uv venv .venv
uv pip install -r requirements.txt
uv pip compile requirements.in -o requirements.txt  # to generate pinned deps
```

### Go Dependencies (approved)

- `github.com/go-chi/chi/v5` — HTTP router
- `github.com/spf13/viper` — config (YAML/env)
- `github.com/rs/zerolog` — structured logging (JSON)
- `github.com/jmoiron/sqlx` + `github.com/mattn/go-sqlite3` — database (SQLite only currently)
- `google.golang.org/grpc` + `google.golang.org/protobuf` — gRPC for scanner bridge
- `github.com/google/go-containerregistry` — OCI/Docker registry client
- `github.com/prometheus/client_golang` — metrics
- `github.com/stretchr/testify` — test assertions
- `github.com/coreos/go-oidc/v3` — OIDC discovery + JWT validation
- `golang.org/x/oauth2` — OAuth2 client
- `golang.org/x/mod/module` — Go module path encoding
- `github.com/lib/pq` — PostgreSQL driver
- `github.com/aws/aws-sdk-go-v2` — AWS S3 client
- `github.com/Azure/azure-sdk-for-go/sdk/storage/azblob` — Azure Blob Storage
- `cloud.google.com/go/storage` — Google Cloud Storage
- `golang.org/x/time/rate` — token-bucket rate limiter
- `golang.org/x/sync/semaphore` — weighted semaphore
- `github.com/github/go-spdx/v2` — authoritative SPDX license id validation + case normalisation for SBOM output

### Frontend

React 19 + TypeScript 6.x, Vite, TailwindCSS 4 (CSS-first config), TanStack React Query, Recharts 3, Axios.

### Database

SQLite (default single-node). PostgreSQL HA mode is planned but not yet implemented. Use only ANSI SQL — no vendor extensions.

### Inter-process Communication

Go core <-> Python scanner bridge via gRPC over Unix socket.

## Development Conventions

### Interface Compliance

Before implementing any struct, check `internal/*/interface.go`. Verify with compile-time checks:

```go
var _ scanner.Scanner = (*trivy.TrivyScanner)(nil)
var _ cache.CacheStore = (*local.LocalCacheStore)(nil)
var _ adapter.Adapter = (*pypi.PyPIAdapter)(nil)
```

### Error Handling

- Wrap all errors with context: `fmt.Errorf("trivy scanner: scanning %s: %w", artifact.ID, err)`
- Required scanner failures fail closed according to `policy.on_scan_error`; `fail_open` is an explicit operator escape hatch and must emit `SCAN_UNAVAILABLE`. Best-effort scanner failures fail open (logged + counted, never escalate to `MALICIOUS`)
- Policy violations return structured errors, never panic

### Testing

Every new function must have a test.

```
unit tests         → internal logic, pure functions, no I/O
integration tests  → real SQLite DB, real filesystem, mock HTTP upstreams
e2e tests          → full stack with docker-compose, real pip/npm/docker clients
```

Test naming: `Test{FunctionName}_{Scenario}_{ExpectedOutcome}`

```go
func TestPyPIAdapter_MaliciousPackage_Returns403(t *testing.T)
func TestTrivyScanner_CleanImage_ReturnsClean(t *testing.T)
```

### Commit Messages

```
feat(pypi): implement PEP 503 proxy adapter
fix(scanner): trivy subprocess timeout not applied
test(npm): add integration test for malicious tarball
docs(adr): ADR-003 use gRPC for scanner bridge
chore(deps): pin trivy to commit abc1234
```

### Task Granularity

Each task should map to **one module**. Do not modify multiple unrelated modules in a single task. Examples:
- Implement one protocol adapter
- Implement one scanner integration
- Implement one storage backend
- Implement REST API endpoint group
- Write integration tests for one adapter

## Verification & Workflow Discipline

1. **Verify before claiming done** — run `make build`, `make lint`, `make test` before reporting task completion. Never claim success without evidence.
2. **Re-read before edit (context decay)** — after 10+ messages in a conversation, you MUST re-read any file before editing it. Do not trust your memory of file contents — auto-compaction may have silently destroyed that context. Editing against stale state is the #1 source of broken changes.
3. **Phased execution** — multi-file changes should touch max ~5 files per phase. Verify (build + test) between phases before proceeding.
4. **Cleanup first** — before structural refactors on large files, remove dead code (unused imports, exports, debug logs) in a separate commit first.

## Security Invariants — NEVER Violate

1. **Never serve a hard-quarantined artifact; serve a soft-quarantined artifact only to a project with an active ALLOW override.** `artifact_status` is shared and is written only from the base (override-free, project-free) verdict. Every serve path, on a cache hit or miss, HEAD or GET, MUST pass `adapter.QuarantineBlocks`. Hard quarantines (integrity, tag mutability, sandbox, manual, threat feed, unknown or empty reason) block every project, cannot be released, and MUST NOT be overwritten by a later scan. A soft **license** quarantine is also served to a project whose own license policy allows the license, but only when license metadata was evaluated; missing metadata blocks.
2. **Never trust artifact content before scan completes** — scan before cache write
3. **Never log secrets** — scrub Authorization headers, API keys from all log output
4. **Never unpin scanner dependencies** — `requirements.txt` must always use `==` with hashes
5. **Audit log is append-only** — no UPDATE or DELETE on `audit_log` table; FK-shaped vuln-scan extension columns (`component_id`, `scan_run_id`, `ignore_id`, `api_key_id`) are **not** enforced as foreign keys for the same reason — cascades would silently rewrite history
6. **Global super-token usage MUST emit `super_token_used`** — both the Basic-auth proxy path (`internal/auth/apikey.go`) and the Bearer-PAT admin path (`internal/auth/pat_bearer.go`) write this audit row whenever the global token authenticates a request. Adding a new authentication path that accepts the global token requires emitting the same event.
7. **Re-verify SBOM SHA-256 on every read** — `ScanService.GetSBOM` and the rescan path both recompute and compare to `scan_runs.sbom_sha256`; mismatches mark `integrity_violated = true` and write an `sbom_integrity_violation` audit row.

## Docker Image

The runtime image (`docker/Dockerfile`) runs as non-root user `sgw`. When adding new paths that the process needs to write to (logs, data, cache), you **must** create the directory and `chown sgw:sgw` it in the Dockerfile. Docker volumes mounted at runtime inherit the container directory's ownership only if the directory already exists with correct permissions.

## Build & Run

```bash
# Build
make build

# Run tests
make test

# Run locally with Docker Compose
docker compose -f docker/docker-compose.yml up

# Lint
make lint
```
