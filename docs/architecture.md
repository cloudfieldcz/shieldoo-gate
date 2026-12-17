# Architecture

> How Shieldoo Gate is structured, how components interact, and how requests flow through the system.

## High-Level Overview

Shieldoo Gate runs as a single Go binary that exposes **eight HTTP servers** on separate ports — one per supported package ecosystem (PyPI, npm, NuGet, Docker, Maven, RubyGems, Go Modules) and one for the Admin API. A Python gRPC sidecar (`scanner-bridge`) provides access to the GuardDog behavioral scanner.

```
                        ┌──────────────────────────────────────────────┐
                        │              Shieldoo Gate (Go)              │
                        │                                              │
  pip/uv ──────:5000──▶ │  ┌────────────┐                              │
  npm/yarn ────:4873──▶ │  │  Protocol   │    ┌──────────────┐         │
  dotnet ──────:5001──▶ │  │  Adapters   │───▶│ Scan Engine  │         │
  docker ──────:5002──▶ │  │ (PyPI, npm, │    │ (parallel,   │         │
  mvn ─────────:8085──▶ │  │  NuGet,     │    │  fail-open)  │         │
  gem ─────────:8086──▶ │  │  Docker,    │    └──────┬───────┘         │
  go ──────────:8087──▶ │  │  Maven,     │           │                 │
                        │  │  RubyGems,  │    ┌──────▼───────┐         │
                        │  │  Go)        │    │   Policy     │         │
                        │  └─────┬──────┘    │   Engine     │         │
                        │        │            │ (overrides,  │         │
                        │        ▼            │  allowlist,  │         │
                        │  ┌────────────┐     │  verdicts)   │         │
                        │  │   Cache    │     └──────────────┘         │
                        │  │   Store    │                              │
                        │  │ (local/S3/ │     ┌─────────────┐         │
                        │  │ Azure/GCS) │     │ Threat Feed │         │
                        │  └────────────┘     │   Client    │         │
                        │                     └─────────────┘         │
  browser ─────:8080──▶ │  ┌────────────┐                              │
                        │  │  Admin API │     ┌─────────────┐         │
                        │  │  + React   │     │  Database   │         │
                        │  │    UI      │     │(SQLite/PG)  │         │
                        │  └────────────┘     └─────────────┘         │
                        │                                              │
                        │  ┌────────────┐     ┌─────────────┐         │
                        │  │  Alerter   │     │   Rescan    │         │
                        │  │(webhook/   │     │  Scheduler  │         │
                        │  │ slack/mail)│     └─────────────┘         │
                        │  └────────────┘                              │
                        └──────────────────────────────────────────────┘
                                       │
                              Unix socket (gRPC)
                                       │
                        ┌──────────────▼───────────────┐
                        │   Scanner Bridge (Python)     │
                        │   GuardDog behavioral scanner │
                        └──────────────────────────────┘
```

## Component Responsibilities

| Component | Package | Responsibility |
|---|---|---|
| **Protocol Adapters** | `internal/adapter/{pypi,npm,nuget,docker,maven,rubygems,gomod}` | Implement native package manager protocols; proxy requests to upstream registries; trigger scan-on-download |
| **Scan Engine** | `internal/scanner/engine.go` | Orchestrate multiple scanners in parallel with timeout and bounded retry; report completeness via `ScanReport` (results, classified errors, skips) |
| **Built-in Scanners** | `internal/scanner/builtin/` | 6 always-on Go-native scanners (hash verifier, install hook analyzer, obfuscation detector, exfil detector, PTH inspector, threat feed checker) plus a typosquat/namespace-confusion scanner enabled by default (`scanners.typosquat.enabled`) |
| **External Scanners** | `internal/scanner/{guarddog,trivy,osv}` | Integrations with GuardDog (gRPC), Trivy (subprocess), OSV (HTTP API) |
| **Sandbox Scanner** | `internal/scanner/sandbox/` | Async dynamic analysis via gVisor: executes artifacts in isolated sandbox and monitors syscalls for malicious behavior |
| **Cache Store** | `internal/cache/{local,s3,azureblob,gcs}` | Storage backends: local filesystem (default), S3/MinIO, Azure Blob Storage, Google Cloud Storage |
| **Policy Engine** | `internal/policy/` | Evaluate aggregated scan results against rules; check overrides and allowlists; decide allow/block/quarantine |
| **Tag Mutability** | `internal/adapter/mutability.go` | Detect when upstream tag/version resolves to a different digest than cached; quarantine/warn/block on change |
| **Threat Feed Client** | `internal/threatfeed/` | Periodically fetch community threat feed and store entries in DB for fast-path lookups |
| **Alerter** | `internal/alert/` | Multi-channel alert dispatch: webhook (HMAC-SHA256), Slack (Block Kit), email (SMTP batch digest) |
| **Schedulers** | `internal/scheduler/` | Manual rescan worker (PENDING_SCAN, AI excluded); manifest rescan (vuln-scan SBOM re-evaluation, default 6h); scan-run retention (keep N most-recent runs); version-diff retention; ignore-expiry watcher; orphan-blob sweeper; baseline recompute (3σ anomaly stats) |
| **Manifest Scanner (vuln-scan)** | `internal/scanner/manifest/` + `internal/component/` | Push-from-CI CycloneDX SBOM ingestion: parses SBOM, fans out to OSV + Trivy in parallel, aggregates findings per `(package, version, CVE-ID)`, persists `components` / `scan_runs` / `scan_findings` / `cve_ignores`. Wired in `cmd/shieldoo-gate/vuln_scan_wiring.go`; see [Vulnerability Scan](vulnerability-scan.md) and [ADR-007](adr/ADR-007-vulnerability-scan.md). |
| **`shdg` CLI** | `cmd/shdg/` | Cross-platform CI helper: bundles SHA-256-pinned Trivy v0.77.0, auto-detects ecosystem, generates CycloneDX SBOM, uploads to `POST /api/v1/projects/:label/components/:name/scans`, polls scan-run status, exits non-zero on `--fail-on critical|high`. See [docs/cli/shdg.md](cli/shdg.md). |
| **Auth** | `internal/auth/` | OIDC admin authentication (Authorization Code + PKCE), proxy API key authentication (per-user PAT + global token), scope enforcement (proxy requires `proxy:fetch`; scan-upload requires `scan:upload`; API-key management requires the dedicated `keys:manage` scope, split out of `admin:write`; admin API derives the scope from the HTTP method — `GET`/`HEAD`/`OPTIONS`→`admin:read`, mutations→`admin:write`, with `admin:write` implying `admin:read`; the global token holds `*` (satisfies every check), while OIDC operator sessions are injected the explicit `auth.operatorScopes` set — every defined scope, including `keys:manage` — so an interactive admin passes all checks and can mint an API key of any scope), rate limiter, log redactor |
| **Admin API** | `internal/api/` | REST API for artifact management, audit log, statistics, policy overrides, per-project overrides, API keys, vulnerabilities (components / scan-runs / findings / ignores / SBOM), AI surfaces (anomaly, fix-path, draft-ignore), health checks |
| **Data Models** | `internal/model/` | Shared Go structs for artifacts, scan results, audit entries, overrides, API keys, threat feed entries |
| **Configuration** | `internal/config/` | YAML config loading with Viper, environment variable overrides (`SGW_` prefix), DB initialization and embedded migrations (SQLite + PostgreSQL, currently 001–039) |
| **Scanner Bridge** | `scanner-bridge/` | Python gRPC sidecar: GuardDog (PyPI/npm behavioral), AI scanner (single-version LLM), version-diff orchestrator (cross-version LLM), vulnerability ignore-reason drafter |

## Request Flow

### First request (cache miss)

```
1. Client sends request (e.g., pip install requests)
       │
2. Protocol Adapter receives request, parses package name + version
       │
3. Adapter checks artifact_status in DB
       │  → QUARANTINED? Return HTTP 403 immediately
       │  → CLEAN and cached? Serve from cache (step 9)
       │
4. Adapter downloads artifact from upstream registry
       │
5. Scan Engine runs all applicable scanners in parallel
       │  Each scanner gets a context with timeout (default 60s, configurable)
       │  Scanner errors → ScanReport.Errored (classified); required errors fail closed
       │
6. Policy Engine evaluates aggregated results:
       │  a. Check DB overrides (highest priority)
       │  b. Check static allowlist
       │  c. Apply verdict rules (MALICIOUS → block, SUSPICIOUS → quarantine)
       │
7. Based on policy decision:
       │  → ALLOW: Store in cache, set status CLEAN, serve to client
       │  → BLOCK: Return HTTP 403, log BLOCKED event
       │  → QUARANTINE: Store but don't serve, set status QUARANTINED, return 403
       │
8. Write scan results to scan_results table
       │
9. Write audit log entry (SERVED or BLOCKED)
```

### Subsequent requests (cache hit)

```
1. Client sends request
       │
2. Adapter checks artifact_status in DB
       │  → CLEAN? Serve from local cache immediately
       │  → QUARANTINED? Return HTTP 403
       │
3. Update last_accessed_at timestamp
       │
4. Write SERVED audit log entry
```

## Startup Sequence

The main entrypoint (`cmd/shieldoo-gate/main.go`) initializes components in this order:

1. **Parse config** — Read YAML config file (`-config` flag, default `config.yaml`), apply `SGW_*` environment overrides
2. **Validate config** — Check required fields (cache path, DB path, cloud storage credentials)
3. **Setup logger** — Configure zerolog level and format (JSON or text), optional file output
4. **Initialize database** — Open SQLite or PostgreSQL, run embedded migrations (currently 001–039 in `sqlite/` or `postgres/` subdirectory), set WAL mode and foreign keys (SQLite)
5. **Initialize cache store** — Create storage backend based on config: local filesystem (default), S3, Azure Blob, or GCS
6. **Register scanners** — Always register the 6 built-in scanners (+ typosquat, enabled by default); conditionally add GuardDog, Trivy, OSV based on config
7. **Create scan engine** — Wrap all scanners with parallel execution and timeout
8. **Initialize sandbox scanner** — If enabled, create gVisor sandbox scanner for async behavioral analysis (Linux only)
9. **Create policy engine** — Parse allowlist entries, connect to DB for override lookups
10. **Initialize alerter** — Create multi-channel alert dispatcher (webhook, Slack, email) based on config
11. **Start threat feed client** — Background goroutine: initial refresh + periodic ticker
12. **Setup authentication** — If OIDC configured, initialize provider discovery and session management; setup proxy API key middleware
13. **Create 7 protocol adapters** — Each receives DB, cache, scan engine, policy engine, alerter, upstream URL
14. **Create admin API server** — Receives DB, cache, scan engine, policy engine, auth middleware, API key handlers
15. **Launch 8 HTTP servers** — Using `errgroup` for concurrent lifecycle management (7 ecosystem ports + 1 admin)
16. **Start Docker sync service** — If Docker push is enabled, start background scheduled re-scan of pushed images
17. **Start rescan scheduler** — If enabled, start background periodic re-scanning of cached artifacts
18. **Wait for shutdown signal** — SIGINT/SIGTERM triggers graceful shutdown (15s timeout)

## Inter-Process Communication

The Go core communicates with the Python scanner bridge via **gRPC over a Unix socket** (`/tmp/shieldoo-bridge.sock` by default). The protocol is defined in `scanner-bridge/proto/scanner.proto`:

- `ScanArtifact(ScanRequest) → ScanResponse` — Send artifact path + metadata, receive verdict + findings
- `HealthCheck(HealthRequest) → HealthResponse` — Liveness check

The bridge runs as a separate process (separate container in Docker Compose). The shared socket is mounted as a volume.

## Concurrency Model

- **Scanner Engine** runs all applicable scanners in parallel using goroutines + `sync.WaitGroup`. A single `context.WithTimeout` applies to the entire scan batch.
- **Sandbox Scanner** runs asynchronously after artifact is served — does not block the download path. Semaphore-limited concurrency.
- **HTTP servers** run concurrently via `errgroup`. Each ecosystem adapter (7) and the admin API run on their own port.
- **Threat feed refresh** runs in a background goroutine with `time.Ticker`.
- **Rescan scheduler** runs in a background goroutine, processing only manually triggered rescans (`PENDING_SCAN`) with configurable concurrency. AI scanner is excluded from rescans.
- **Manifest rescan scheduler** (vuln-scan, when `vuln_scan.enabled`) walks active components on a configurable cadence (default 6 h) and re-runs OSV + Trivy against the cached SBOM so newly-published CVEs against unchanged code are caught. Concurrency-bounded by a semaphore.
- **Scan-run retention reaper** prunes the oldest successful scan runs per component beyond `retention.keep_n` (default 100), removing both DB rows and SBOM blobs.
- **Ignore-expiry watcher** revokes `cve_ignores` rows whose `expires_at` has passed and emits an `ignore_expired` audit event. Suppression does not wait for it: every active-ignore query already excludes expired rows.
- **Orphan-blob sweeper** garbage-collects SBOM blobs no longer referenced by any `scan_runs` row.
- **Baseline-recompute job** rolls the 3σ baseline cache used by the AI anomaly detector.
- **Docker sync service** runs in a background goroutine, periodically re-scanning pushed images.
- **Alerter** dispatches alerts asynchronously; email sender batches digests at configurable intervals.
- **Graceful shutdown** propagates via context cancellation + `http.Server.Shutdown()` with a 15-second deadline.

## Security Architecture

See also: [Policy Engine](policy.md)

1. **Scan-before-serve** — Artifacts are never served before scanning completes. The cache write happens only after policy evaluation returns ALLOW.
2. **Scanner errors are explicit** — Scanner errors are reported in `ScanReport` and handled by policy before verdict aggregation. Required scanner failures fail closed per `policy.on_scan_error`; best-effort scanner failures are logged and counted but do not block serving by themselves.
3. **Quarantine is final** — Once `artifact_status.status = QUARANTINED`, the artifact is never served regardless of policy engine state. The `IsServable()` method on `ArtifactStatus` enforces this.
4. **Append-only audit log** — No UPDATE or DELETE operations on the `audit_log` table. Every decision is traceable.
5. **Input validation** — Package names and versions are validated against `^[a-zA-Z0-9._\-]+$` to prevent path traversal and injection.
6. **No secret logging** — Authorization headers and API keys are scrubbed from log output.
7. **Admin request body cap** — every admin API route under `/api/v1` accepts at most 1 MiB of request body (`limitAdminBody` in `internal/api/body_limit.go`, mounted after authentication and scope checks). A larger body gets `413` before the handler runs, with or without a Content-Length. The override endpoints keep a tighter 64 KiB cap. The SBOM upload route is mounted outside this group and keeps its own `vuln_scan.max_sbom_bytes` cap; the package proxy ports are not affected.
