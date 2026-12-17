# Deployment

> How to run Shieldoo Gate with Docker Compose, Kubernetes (Helm), locally for development, and how to configure clients.

## Docker Compose (Recommended)

The simplest way to run Shieldoo Gate with all components.

### Prerequisites

- Docker and Docker Compose
- A copy of `config.yaml` (start from `config.example.yaml`)

### Quick Start

```bash
# 1. Copy and edit the configuration
cp config.example.yaml docker/config.yaml
# Edit docker/config.yaml as needed

# 2. Start the full stack
docker compose -f docker/docker-compose.yml up -d

# 3. Verify
curl http://localhost:8080/api/v1/health
```

### Docker Compose Architecture

The `docker/docker-compose.yml` defines two services:

```
┌────────────────────┐     Unix socket     ┌────────────────────┐
│  shieldoo-gate     │◀───────────────────▶│  scanner-bridge    │
│  (Go binary)       │   bridge-socket vol  │  (Python/GuardDog) │
│                    │                      │                    │
│  Ports:            │                      │  BRIDGE_SOCKET=    │
│  5010→5000 (PyPI)  │                      │  /tmp/shieldoo-    │
│  4873 (npm)        │                      │  bridge.sock       │
│  5001 (NuGet)      │                      └────────────────────┘
│  5002 (Docker)     │
│  8085 (Maven)      │
│  8086 (RubyGems)   │
│  8087 (Go Modules) │
│  8080 (Admin API)  │
└────────────────────┘
```

**Services:**

| Service | Image | Purpose |
|---|---|---|
| `shieldoo-gate` | Multi-stage build (Node + Go + Trivy + Alpine) | Main proxy, API, and UI. Includes built-in Trivy binary. |
| `scanner-bridge` | Python 3.13-slim + GuardDog + gRPC | GuardDog behavioral scanner sidecar |

**Volumes:**

| Volume | Purpose |
|---|---|
| `bridge-socket` | Shared Unix socket for gRPC + the gate's `/tmp` download staging area (the bridge reads new artifacts directly from this path) |
| `gate-data` | SQLite database (`/var/lib/shieldoo-gate/`) |
| `gate-cache` | Cached artifacts (`/var/cache/shieldoo-gate/`). **Also mounted read-only into `scanner-bridge`** so the AI-driven version-diff scanner can open the previous artifact. |
| `trivy-cache` | Trivy vulnerability database (`/var/cache/trivy/`) |

**Port mapping:**

| Host | Container | Service |
|---|---|---|
| 5010 | 5000 | PyPI (host port 5010 to avoid macOS AirPlay conflict on 5000) |
| 4873 | 4873 | npm |
| 5001 | 5001 | NuGet |
| 5002 | 5002 | Docker registry |
| 8085 | 8085 | Maven repository |
| 8086 | 8086 | RubyGems |
| 8087 | 8087 | Go module proxy |
| 8080 | 8080 | Admin API + React UI |

### Multi-Stage Dockerfile

The main Dockerfile (`docker/Dockerfile`) uses a multi-stage build:

1. **Node UI builder** — Builds the React admin UI (`npm ci && npm run build`)
2. **Go builder** — Compiles the Go binary with CGO enabled (required for SQLite)
3. **Trivy builder** — Copies the Trivy v0.77.0 binary
4. **Runtime** — Alpine-based image combining all built artifacts

The scanner-bridge has its own Dockerfile (`scanner-bridge/Dockerfile`) that:
1. Installs `uv` for Python package management
2. Creates a virtualenv at `/opt/venv` and installs pinned dependencies from
   `requirements.txt` into it
3. Compiles protobuf definitions at build time
4. Removes the base image's own `pip` from the runtime stage (see below)
5. Runs `python main.py` as the entrypoint (`/opt/venv/bin` is first on `PATH`)

### Why the runtime image has no pip

`pip` ships with the `python:slim` base image, but the bridge never uses it at
runtime: it runs `python main.py` out of `/opt/venv`, and the venv has no pip.
The vulnerability scanner still sees the base-image pip, the libraries it
vendors (`msgpack`, `setuptools`, `certifi`, `urllib3` in `pip/_vendor/`) and
the wheel bundled for `ensurepip`. The runtime stage therefore uninstalls pip
and deletes the `ensurepip` wheel. The build fails if `python -m pip` still
works afterwards. Until 2026-11 the image upgraded pip from a hash-pinned
`pip-bootstrap.txt` instead, but each pip release still vendored outdated
libraries.

### Where TLS trust comes from

`openai` 3.0 made **HTTPX2** its default HTTP client and stopped installing
`httpx` at all. One consequence for the bridge:

- HTTPX2 verifies TLS against the **operating-system trust store** (via
  `truststore`) instead of the `certifi` bundle. The pinned `python:3.13.x-slim`
  base ships `ca-certificates` (151 CAs), so outbound calls to the
  Azure OpenAI / OpenAI endpoint work out of the box. **A deployment behind a
  TLS-inspecting proxy must install its CA in both places:** the OS store
  (`/usr/local/share/ca-certificates` + `update-ca-certificates`) for the openai
  client, *and* `certifi` for the `requests`/`urllib3` path that GuardDog uses
  for its metadata lookups (`certifi` is still in the lock, `# via requests`).
  Patching `certifi` alone no longer covers the openai client; patching only the
  OS store no longer covers GuardDog.

### Why the venv, and why the base image is stuck on Python 3.13

Dependencies live in `/opt/venv` rather than the interpreter's own
`site-packages` because that path contains **no Python version number**. The
runtime stage only has to `COPY --from=builder /opt/venv /opt/venv`, so bumping
the base image is a one-line `FROM` change. The previous `--system` install
forced the runtime stage to name `/usr/local/lib/python3.13/site-packages`
verbatim, and every base-image bump failed on a path that no longer existed.

**The base image cannot move to Python 3.14 yet.** The blocker is upstream, not
the paths:

- `guarddog` (all releases through 3.2.0, and `main`) constrains `pygit2 >=1.11,<1.19`.
- `pygit2` publishes `cp314` wheels only from **1.19.0** onward; 1.18.x stops at `cp313`.

On 3.14 `uv` therefore falls back to the pygit2 **sdist**, which links against the
builder's `libgit2-dev` (`libgit2.so.1.9`). That shared library is deliberately
absent from the runtime stage (see [ADR-010](adr/ADR-010-base-image-security-patching.md)),
so the image fails its build-time import check with
`ImportError: libgit2.so.1.9: cannot open shared object file`.

The build-time check `python -c "import _cffi_backend; import pygit2; import grpc; import guarddog"`
in the runtime stage exists to catch exactly this — an interpreter bump must fail
the build, never the first production scan. Installing a runtime `libgit2` to work
around it is **not** the intended fix: it re-adds native CVE surface that ADR-010
removed. Revisit the bump once GuardDog relaxes its `pygit2` bound.

## Recommended production sizing

These are the **tuning knobs** that keep a single-node deployment stable under a
build-CI burst (e.g. a full `npm ci` of a large dependency tree fanning out
through the proxy). They are derived from the reference production deployment.
Only sizing/tuning values are shown — supply your own domains, storage backend,
credentials, and OIDC/AI settings (see `config.example.yaml` and `.env`).

> **Not the shipped dev defaults.** The committed `docker/docker-compose.yml` is a
> two-service dev default (gate + scanner-bridge, SQLite, no PostgreSQL service, no
> `mem_limit`, `BRIDGE_MAX_WORKERS=64`). The values below are a *production override* —
> apply them in your own compose/Helm overlay; they are not present in the repo's
> compose file as-is. The maintained production reference lives in `.deploy/`.

**Reference host:** a small single-node VM — **2 vCPU / 8 GB RAM** — running the
full stack (gate + scanner-bridge + PostgreSQL) via Docker Compose.

**PostgreSQL** (`postgres:18.2-alpine`):

```yaml
command: ["postgres", "-c", "max_connections=512"]
```
`max_connections` is a *ceiling*, not a preallocation — backends fork on demand,
so the headroom (well above the gate pool) only absorbs the pool + healthcheck +
ad-hoc `psql` without "too many clients" rejections.

**Gate — database pool** (`database.postgres`):

```yaml
max_open_conns: 64        # ≈ 2× scanners.max_concurrent_scans — covers the
                          # concurrent scan DB work plus the request-path queries
max_idle_conns: 32
conn_max_lifetime: "5m"
```

**Gate — scan engine** (`scanners`):

```yaml
timeout: "120s"           # outer per-scanner cap; must be ≥ version_diff.scanner_timeout + 5s
max_concurrent_scans: 32  # bounds concurrent gRPC fan-out to the bridge
```

**Gate — version-diff** (`scanners.version_diff`) — safe to run as a `required`
scanner from **v0.15.4** onward (it is enrichment-class and exempt from the
engine per-scanner breaker; transient errors fail open — see
[ADR-013](adr/ADR-013-enrichment-scanner-breaker-exemption.md) and
[version-diff.md](scanners/version-diff.md)):

```yaml
scanner_timeout: "55s"    # < scanners.timeout by ≥ 5s
max_artifact_size_mb: 50
```

**Scanner criticality** (`scanners.criticality`):

```yaml
builtin-threat-feed: "required"     # best_effort when threat_feed.enabled: false
guarddog:            "required"
ai-scanner:          "required"
version-diff:        "required"     # safe since v0.15.4
builtin-reputation:  "best_effort"
```
> ⚠️ A scanner marked `required` that is **not enabled/registered** aborts startup
> (fatal). Only mark a scanner `required` if it is actually enabled in this
> deployment — e.g. keep `builtin-reputation: best_effort` unless reputation is on.
> `builtin-threat-feed` is always registered, but with `threat_feed.enabled: false`
> its table stays empty and it can only return CLEAN. Mark it `best_effort` there,
> so that a DB error in a no-op lookup cannot fail a request closed.

**Scanner-bridge** (Compose service):

```yaml
mem_limit: 4g                       # GuardDog source-code analysis is memory-heavy under burst;
                                    # a tighter cgroup risks OOMKill taking the socket down
environment:
  BRIDGE_MAX_WORKERS: "32"          # concurrent-scan cap; match scanners.max_concurrent_scans
```

The invariants behind these numbers: `scanners.timeout ≥ version_diff.scanner_timeout + 5s`
(validated at startup); `BRIDGE_MAX_WORKERS ≈ max_concurrent_scans` so the bridge
neither queues behind the gate nor oversubscribes CPU; and `max_open_conns ≈
2× max_concurrent_scans` so the scan path never starves the request path of
connections. To reproduce/verify breaker behaviour under load locally, see
`docker/docker-compose.local-repro.yml` and `scripts/local-repro-versiondiff-cascade.sh`.

## Upgrade notes

### SQLite: foreign keys enforced on every connection

Older releases enabled `PRAGMA foreign_keys` on only one pooled SQLite connection. Deletes on the other connections skipped `ON DELETE CASCADE`, so a database may hold orphan rows. Orphans are harmless garbage: their parent rows are already gone. Now every connection enforces foreign keys (see [Data model](data-model.md#overview)), and an UPDATE or DELETE that touches an orphan can fail.

Before upgrading, check a **copy** of the database:

```sql
PRAGMA foreign_key_check;
SELECT count(*) FROM scan_findings WHERE scan_run_id NOT IN (SELECT id FROM scan_runs);
```

If either query reports rows, stop the gate and delete the orphans once:

```sql
DELETE FROM scan_findings WHERE scan_run_id NOT IN (SELECT id FROM scan_runs);
```

Re-run `PRAGMA foreign_key_check;` to confirm it returns nothing. Any other table it lists needs the same `DELETE ... WHERE <fk_column> NOT IN (SELECT id FROM <parent>)`. PostgreSQL deployments are not affected.

### Maven: one artifact per repository file

A Maven artifact ID now names one file
(`maven:{groupId}:{artifactId}:{version}:{filename}`, see
[Maven artifact ID](adapters.md#maven-artifact-id-format)); before, every file of a
version shared the GAV ID, so a `-sources.jar` could be served from the main
jar's cache slot or inherit its verdict. On startup data migration
`047_maven_artifact_file_ids` copies each legacy GAV row and its status to the
per-file ID of the file named in its `upstream_url`. Expect after the upgrade:

- Every Maven file is fetched and scanned once more under its new ID; the
  artifact list shows the legacy GAV rows next to the new per-file rows (the
  legacy rows keep their scan history and can be deleted once no longer needed).
- A **hard** quarantine on a legacy GAV row blocks **every** file of that GAV
  (fail closed). Before this release, fetching a second file of a GAV whose
  first file was cached tripped the upstream integrity check and hard-quarantined
  the GAV (`INTEGRITY VIOLATION: upstream content changed`); those quarantines
  are artefacts of the old ID collision. Review them
  (`SELECT a.id, s.quarantine_reason FROM artifacts a JOIN artifact_status s ON s.artifact_id = a.id WHERE a.ecosystem LIKE 'maven%' AND s.status = 'QUARANTINED' AND s.quarantine_reason LIKE 'INTEGRITY VIOLATION%'`)
  and delete the legacy artifact and its per-file copy (`DELETE /api/v1/artifacts/{id}`)
  for false ones; the next fetch re-scans the files.

### Docker: pull-through artifact IDs (#415)

Pull-through Docker artifact IDs now use an injective name
(`docker:_pull_docker.io_slibrary_snginx:1.27` instead of
`docker:docker_io_library_nginx:1.27`, see
[Docker artifact ids](adapters.md#docker-artifact-ids)); before,
`team_a/app` and `team/a_app` shared one ID, status and cache key. On startup
data migration `051_docker_upstream_artifact_ids` moves the rows, statuses,
overrides and tag history (see [Data model](data-model.md#overview)).
Expect after the upgrade:

- **Every upstream image is re-fetched and re-scanned once.** The cache key
  derives from the artifact ID, so manifests cached under the old ID are not
  read any more. The first pull of each image is slower and is scanned in full.
  The old cache entries are orphaned and cost only storage (local cache:
  directories `docker/docker_io_*`, `docker/ghcr_io_*` and so on, i.e. every
  `docker/<name>` directory that does not start with `_`; object stores: the
  matching `docker/<name>/…` keys). Delete them with the gate stopped if the
  space matters.
- Quarantines are kept, a hard quarantine still blocks the pull. For a real
  collision (two repositories that shared one legacy ID) the quarantine is
  copied to both, and an ALLOW override on the shared name is revoked
  (`OVERRIDE_REVOKED`, `user_email = migration:051`): re-create it for the
  intended repository.
- **A hard quarantine copied onto an innocent candidate** (integrity, manual,
  threat feed, …) cannot be released. If the other repository of the
  collision owned the quarantined content, delete the copy on the innocent
  one (`DELETE /api/v1/artifacts/{id}`, the `docker:_pull_…` id); the next
  pull fetches and scans it fresh. Find the copies with
  `SELECT artifact_id, reason FROM audit_log WHERE user_email = 'migration:051' AND event_type = 'ARTIFACT_ID_MIGRATED' AND metadata_json LIKE '%"ambiguous":true%'`.
- **Fake collisions.** Older gates created an upstream repository row on every
  manifest request, also for a pull that failed (typo, 404). Such a row can
  make a legacy name look shared by two repositories; the migration then
  treats it as a collision and fails closed (quarantine copied, ALLOW
  revoked). Resolve it as above.
- **Unmapped DENY overrides.** A DENY on a legacy Docker name that matches no
  known registry (or has more than 8 underscores to resolve) stays as it is
  and **no longer blocks anything**. Each one is listed in an
  `ARTIFACT_ID_MIGRATED` audit row
  (`SELECT reason, project_id FROM audit_log WHERE user_email = 'migration:051' AND metadata_json LIKE '%deny_unmapped%'`).
  Re-create the DENY with the image's `_pull_` name (the override API now
  rejects legacy Docker names) and revoke the old one.
- Docker overrides, allowlist entries and scripts that name a Docker artifact
  must use the new name (`docker:_pull_…`). Synthetic typosquat rows of the
  old form stay as history; the typosquat check re-evaluates the new name.

### Object-store cache: orphaned keys after the key-derivation fix

Cache keys in the S3, Azure Blob and GCS backends are now derived from the
artifact ID alone (see [Object Key Layout](configuration.md#object-key-layout)).
Objects written by older releases under keys that the new derivation never
produces are no longer read. They are harmless, cost only storage, and the next
request for the artifact re-downloads, re-scans and stores it under the new key.
Cleanup is optional; with the gate stopped or idle, delete objects whose key
(after the configured `prefix`) matches:

- `maven*/…` with a `:` anywhere in the key (old `maven/group:artifact/…`
  layout); keys of the form `maven*/{group}/{artifact}/{version}/{sha256}` from a
  build between #402 and #411 are orphaned too, the per-file layout adds the
  filename level,
- `npm*/@*/…` (old scoped-package layout, the ID uses `scope_pkg`),
- `docker/{name}/sha256:{digest}/…` (old digest-reference layout; the new key
  is `docker/{name}/sha256/{digest}/…`).

### Object-store cache: escaped Go module paths (#423)

The S3, Azure Blob and GCS backends now escape `/` (and `%`) inside an artifact
ID segment (see [Object Key Layout](configuration.md#object-key-layout)). Only
Go module paths contain `/`, so only Go objects move:
`go/github.com/google/uuid/v1.6.0/{sha256}` becomes
`go/github.com%2fgoogle%2fuuid/v1.6.0/{sha256}` (the same for `go__{index}/…`).
Expect after the upgrade:

- Every cached Go module is a cache miss once: the next request re-downloads,
  re-scans and stores it under the new key. Verdicts, quarantine status and
  overrides live in the database and are not affected. A rescan skips the
  module until then, because it is not in the cache.
- The old Go objects are orphaned and only cost storage. Delete them with the
  gate stopped or idle: every key under `go/` or `go__*/` (after the
  configured `prefix`) with more than four levels
  (`{eco}/{module levels…}/{version}/{sha256}`); a current Go key has exactly
  four (`{eco}/{escaped module}/{version}/{sha256}`). An orphan cannot be
  reached: the Go adapter rejects versions containing `/` or `:` with 404
  (see [Go Modules Adapter](adapters.md#go-modules-adapter)), and even an ID
  that split into the same levels would have no matching `artifacts` row, so
  the integrity check would refuse to serve it.
- Other ecosystems keep their keys.

### Local cache: encoded directory names (#413)

The `local` cache backend now encodes every artifact ID segment into one
directory name (see
[Local Cache Storage Layout](configuration.md#local-cache-storage-layout)).
Before, segments with `/`, `+` or other characters were rejected, so Go
modules, Go `+incompatible` versions and PyPI `+local` versions were never
cached and every request re-downloaded and re-scanned them. Expect after the
upgrade:

- Entries whose ID is all lowercase `a-z0-9._-` keep their directory and stay
  cached.
- Entries whose ID contains **uppercase letters** (for example some NuGet,
  Maven or RubyGems names) map to a new, escaped directory. The old directory is
  no longer read; the next request re-downloads, re-scans and stores the
  artifact under the new name. Verdicts and quarantine status live in the
  database and are not affected.
- Cached files from older releases have a random temp-file name
  (`shieldoo-gate-pypi-123.tmp`); new writes use `artifact[.ext]`. A directory
  with exactly one old file stays readable. A directory with several old files
  (a Docker tag synced to a new digest left the old manifest next to the new
  one) is treated as a miss: the gate re-fetches, re-scans and the write
  leaves only the new `artifact[.ext]`.
- Old directories with uppercase letters are orphaned and cost only disk space.
  Ecosystem directories at depth 1 are never affected: extra index names must
  match `^[a-z0-9-]+$`. The same root also holds blob-store data (`sbom/`,
  `sboms/`, `docker-push/`), whose names may legitimately contain uppercase
  letters, so exclude those. Cleanup is optional on Linux; with the gate
  stopped:

  ```bash
  ROOT=/var/cache/shieldoo-gate   # your cache.local.path
  LC_ALL=C find "$ROOT" -mindepth 2 -type d -name '*[[:upper:]]*' \
    -not -path "$ROOT/sbom/*" -not -path "$ROOT/sboms/*" -not -path "$ROOT/docker-push/*" \
    -prune -print            # review, then replace -print with -exec rm -rf {} +
  ```

- On a **case-insensitive** filesystem (macOS, Windows, some mounted volumes)
  the new escaped name of an uppercase ID (`%4eewtonsoft.%4ason`) never clashes,
  but an old uppercase directory such as `Newtonsoft.Json` is also what the
  path of a *different*, all-lowercase ID (`newtonsoft.json`) resolves to, so
  that ID could read the old file. Run the cleanup above there before
  starting the new release.

## Local Development (without Docker)

### Prerequisites

- **Go 1.27+** — for building and running the core proxy
- **Node.js 20+** — for building the admin UI
- **Python 3.13+** with [uv](https://docs.astral.sh/uv/) — for the scanner bridge
- **protoc** (Protocol Buffers compiler) — for regenerating gRPC code
- **Trivy** (optional) — install the trivy binary if you want the Trivy scanner

### Build and Run

```bash
# 1. Generate gRPC code (if proto files changed)
make proto

# 2. Build the Go binary
make build
# Output: bin/shieldoo-gate

# 3. Run with example config
./bin/shieldoo-gate -config config.example.yaml
```

### Start the Scanner Bridge (separate terminal)

```bash
cd scanner-bridge
uv venv .venv && source .venv/bin/activate
uv pip install -r requirements.txt
python main.py
```

The bridge listens on the Unix socket configured in `BRIDGE_SOCKET` env var (default `/tmp/shieldoo-bridge.sock`).

#### `BRIDGE_MAX_WORKERS` — concurrent-scan cap

The bridge's gRPC server runs a fixed thread pool; its size is the maximum number of scans that run concurrently. Each worker runs GuardDog's source-code + metadata analysis, which is CPU- and memory-heavy. The default is `64`, sized for a generously-provisioned host.

On a small host a burst of requests — e.g. a full `npm ci` of a UI dependency tree fans out ~50 parallel tarball fetches, each triggering a scan — oversubscribes the CPU with that many concurrent GuardDog scans. Individual scans then slow past the gate's `scanners.timeout`, and a **required** scanner that misses its deadline fails closed with HTTP 503 (`scanner unavailable`). Set `BRIDGE_MAX_WORKERS` to roughly match the host's CPU budget so each scan gets enough CPU to finish inside the deadline:

```yaml
# docker-compose / compose.yaml
scanner-bridge:
  environment:
    BRIDGE_MAX_WORKERS: "16"   # cap concurrent scans on a small VM
```

A non-numeric or non-positive value logs a warning and falls back to the default. Available since v0.15.2. Pair a low worker count with a comfortable `scanners.timeout` (e.g. `120s`) so a queued or slow scan still completes rather than 503-ing.

### Build the UI (for development)

```bash
cd ui
npm ci
npm run dev    # Vite dev server with hot reload
# or
npm run build  # Production build to dist/
```

### Makefile Targets

| Target | Description |
|---|---|
| `make build` | Build Go binary to `bin/shieldoo-gate` |
| `make test` | Run unit tests (excludes e2e) |
| `make test-e2e` | Run Go e2e tests |
| `make test-e2e-containerized` | Run containerized E2E tests (no host tools needed) |
| `make lint` | Validate `docs/api/openapi.yaml` (pinned Redocly CLI), then run `go vet`. Needs node + network — see [CI](development/ci.md#openapi-spec-validation) |
| `make lint-openapi` | The OpenAPI half of `make lint` on its own |
| `make proto` | Regenerate protobuf/gRPC code from `scanner-bridge/proto/scanner.proto` |
| `make clean` | Remove `bin/` directory |

## Testing

### Unit Tests

```bash
make test
```

Runs all Go unit tests excluding the e2e directory.

### E2E Tests (Shell-based, host)

Full-stack tests that start Docker Compose, install real packages through the proxy, and validate behavior. Requires host-installed tools: `docker`, `curl`, `jq`, `uv`, `node`, `npm`, `crane`:

```bash
./tests/e2e-shell/run.sh
```

The `tests/e2e-shell/` directory contains:
- Per-ecosystem test scripts (PyPI, npm, NuGet, Docker, Maven, RubyGems, Go Modules)
- Fixture files for testing
- Docker Compose stack for isolated testing

### E2E Tests (Containerized) -- Recommended

Runs all E2E tests inside a Docker container with all package managers pre-installed. No host tools needed beyond Docker. This is the recommended approach for CI/CD and reproducible testing:

```bash
make test-e2e-containerized
```

This builds a test-runner container (`Dockerfile.test-runner`) containing pinned versions of uv, npm, dotnet, Maven, Ruby, Go, and crane. The container connects to shieldoo-gate via Docker networking (no host port mapping needed). Docker-in-Docker (DinD) is used for Docker registry E2E tests.

The test-runner waits for shieldoo-gate to pass its healthcheck, then runs `run_all.sh` which executes all test suites sequentially (including `test_proxy_auth.sh` which is not run by the host-based `run.sh`). The exit code reflects test results (0 = all passed, non-zero = failures).

### Go E2E Tests

```bash
make test-e2e
```

## Dogfooding (Self-Protection)

Shieldoo Gate can protect its own build dependencies. When `SGW_TOKEN` is set, the Makefile and all Dockerfiles automatically route dependency downloads through the proxy.

### Makefile (Go)

```bash
# Set SGW_TOKEN to route go mod download through Shieldoo Gate
export SGW_TOKEN=your-api-key
make build   # GOPROXY is set automatically
make test
```

`SGW_USER` defaults to `$(whoami)`. Override with `SGW_USER=ci make build`.

### Docker Compose

`SGW_TOKEN` is propagated to both services via build args in `docker-compose.yml`. Just set the env variable before building:

```bash
export SGW_TOKEN=your-api-key
docker compose -f docker/docker-compose.yml build
docker compose -f docker/docker-compose.yml up -d
```

### Docker Build (standalone)

Pass `SGW_TOKEN` as a build arg to protect npm, Go, and Python dependencies:

```bash
# Main image (npm + Go)
docker build --build-arg SGW_TOKEN="$SGW_TOKEN" -f docker/Dockerfile .

# Scanner bridge (Python/PyPI)
docker build --build-arg SGW_TOKEN="$SGW_TOKEN" -f scanner-bridge/Dockerfile scanner-bridge/
```

`SGW_USER` defaults to `docker-build`. Override with `--build-arg SGW_USER=ci`.

### GitHub Actions

The release pipeline (`release.yml`) passes `SGW_TOKEN` from repository secrets. Add the secret in Settings > Secrets and variables > Actions.

### Summary

Without `SGW_TOKEN`, all builds use default upstream registries (no change in behavior).

| Build method | How to enable |
|---|---|
| `make build` / `make test` | `export SGW_TOKEN=...` |
| `docker compose build` | `export SGW_TOKEN=...` |
| `docker build` | `--build-arg SGW_TOKEN=...` |
| GitHub Actions release | Add `SGW_TOKEN` repository secret |

## Client Configuration

### pip / uv (PyPI)

```bash
# pip
pip config set global.index-url http://localhost:5010/simple/

# uv — uv.toml or pyproject.toml
[pip]
index-url = "http://localhost:5010/simple/"

# Per-command
pip install --index-url http://localhost:5010/simple/ requests
uv pip install --index-url http://localhost:5010/simple/ requests
```

### npm / yarn / pnpm

```bash
# npm
npm config set registry http://localhost:4873/

# Per-command
npm install --registry http://localhost:4873/ chalk

# .npmrc (per-project)
registry=http://localhost:4873/
```

### dotnet / NuGet

```bash
# Add source
dotnet nuget add source http://localhost:5001/v3/index.json --name shieldoo-gate

# nuget.config (per-project)
# <add key="shieldoo-gate" value="http://localhost:5001/v3/index.json" />
```

### Docker

```json
// /etc/docker/daemon.json
{
  "registry-mirrors": ["http://localhost:5002"]
}
```

Then restart Docker daemon.

### Maven

```xml
<!-- settings.xml or pom.xml -->
<repositories>
  <repository>
    <id>shieldoo-gate</id>
    <url>http://localhost:8085</url>
  </repository>
</repositories>
```

### RubyGems / Bundler

```bash
# gem
gem install rake --source http://localhost:8086

# Bundler (Gemfile)
source "http://localhost:8086"
```

### Go Modules

```bash
export GOPROXY=http://localhost:8087
go mod download
```

## Example Projects

The `examples/` directory contains minimal projects pre-configured to use the local proxy:

| Project | Ecosystem | Dependency | Description |
|---|---|---|---|
| `python-requests` | PyPI | `requests` | Python script using requests |
| `npm-chalk` | npm | `chalk` | Node.js script using chalk |
| `dotnet-json` | NuGet | `Newtonsoft.Json` | .NET console app |
| `maven-example` | Maven | `commons-lang3` | Java project using Apache Commons |
| `rubygems-example` | RubyGems | `rake` | Ruby project using Rake |
| `go-example` | Go | `golang.org/x/text` | Go module using x/text |

Each example has a README with setup instructions. They are useful for quick verification that the proxy works correctly.

The `examples/deploy/` directory contains a ready-to-run deployment example with its own `compose.yaml`, `config.yaml`, and `README.md`.

## Admin UI

The React admin UI is served on the admin port (default 8080) as a single-page application. Available pages:

| Route | Description |
|---|---|
| `/dashboard` | Overview with statistics and recent activity |
| `/artifacts` | Browse cached artifacts, view scan results, trigger rescan, quarantine/release (release creates a project ALLOW override; the shared status does not change) |
| `/overrides` | Manage policy overrides (create, revoke) |
| `/audit-log` | View append-only audit log with filtering |
| `/settings` | Configuration viewer |
| `/profile` | User profile and API key management (requires OIDC auth) |

Access it at `http://localhost:8080/` in your browser.

## Prometheus Metrics

Shieldoo Gate exposes Prometheus metrics at `GET /metrics` on the admin port (8080):

```
shieldoo_gate_requests_total{ecosystem, action}       # counter
shieldoo_gate_scan_duration_seconds{scanner}           # histogram
shieldoo_gate_cache_size_bytes{ecosystem}              # gauge
shieldoo_gate_cache_hits_total{ecosystem}              # counter
shieldoo_gate_cache_misses_total{ecosystem}            # counter
shieldoo_gate_blocked_total{ecosystem, reason}         # counter
shieldoo_gate_quarantined_total{ecosystem}             # counter
shieldoo_gate_scanner_errors_total{scanner, kind}      # counter (kind: retryable|terminal|overload|throttled)
```

### Threat feed health

```
shieldoo_gate_threat_feed_enabled                                # gauge (1 = feed configured and running)
shieldoo_gate_threat_feed_refresh_total{result}                  # counter (result: success|failure)
shieldoo_gate_threat_feed_consecutive_failures                   # gauge
shieldoo_gate_threat_feed_last_success_timestamp_seconds         # gauge (unix seconds, 0 = never loaded since start)
shieldoo_gate_threat_feed_entries                                # gauge (rows in the local threat_feed table)
```

All five series exist from the moment the refresh loop starts, with an explicit value
including the zeroes. That is deliberate: the state worth alerting on is a feed that has
*never* loaded, and a missing time series is indistinguishable from a scraper
that never reached the process.

`shieldoo_gate_threat_feed_enabled` is published by `Client.Run`, not by the constructor
— it asserts that a loop is refreshing, so a client that is built but never started must
not set it. On a deployment with `threat_feed.enabled: false` no client is built at all
and the series is absent, which is why the alerts below guard on `== 1` rather than on
absence. `threat_feed.enabled: true` with an empty `url` is rejected at startup, so it
can never produce a deployment where the checker reports unhealthy while this gauge says
the feed is off.

Read them together:

| Reading | Meaning |
|---|---|
| `enabled == 0` | Feed switched off in config. Nothing to alert on. |
| `enabled == 1`, `last_success_timestamp == 0` | The feed has not loaded since this process started. |
| `entries == 0` | **The `builtin-threat-feed` scanner has nothing to match against and returns `CLEAN` with confidence 1 for every artifact.** See [Threat feed health](scanners.md#feed-health-and-failure-escalation). |
| `last_success_timestamp` old but non-zero, `entries > 0` | Loaded at some point, now going stale — the scanner still detects everything the last good fetch contained. |

`shieldoo_gate_threat_feed_entries` never goes negative: when the row count
cannot be taken (DB error or timeout) the gauge holds its previous value rather
than dropping to 0, so a database hiccup cannot fire `ThreatFeedEmpty`. The
corresponding log line reports `feed_entries: -1`, meaning "count unavailable".

`last_success_timestamp_seconds` is in-process state and resets to 0 on restart;
`entries` reflects the database and survives restarts. Use `entries` for "is the
scanner able to detect anything at all", and the timestamp for "how fresh is it".

Suggested alerts:

```yaml
- alert: ThreatFeedEmpty
  # The fail-open: the gate reports a threat-feed check it is not performing.
  expr: shieldoo_gate_threat_feed_enabled == 1 and shieldoo_gate_threat_feed_entries == 0
  for: 15m
  labels: { severity: critical }

- alert: ThreatFeedStale
  expr: shieldoo_gate_threat_feed_enabled == 1
        and shieldoo_gate_threat_feed_last_success_timestamp_seconds > 0
        and time() - shieldoo_gate_threat_feed_last_success_timestamp_seconds > 86400
  for: 30m
  labels: { severity: warning }
```

The `enabled == 1` guard on both is what keeps them quiet on deployments that
run with `threat_feed.enabled: false` (E2E, air-gapped installs).

## Security Considerations

- Shieldoo Gate sits in the **critical path** of every dependency installation — treat it as a high-value target
- All scanner dependencies are pinned to **exact versions with hashes** in `requirements.txt`
- The scanner bridge runs as a **separate process** — compromised artifacts cannot escape the scan environment
- The audit log is **append-only** — all decisions are traceable
- Artifact storage encryption at rest is delegated to the storage backend / filesystem

## Kubernetes (Helm Chart)

Shieldoo Gate provides a Helm chart for Kubernetes deployment in `helm/shieldoo-gate/`.

### Quick Start

```bash
# Install with default values (single replica, SQLite, local cache)
helm install shieldoo-gate ./helm/shieldoo-gate/

# Verify
kubectl get pods -l app.kubernetes.io/name=shieldoo-gate
kubectl port-forward svc/shieldoo-gate 8080:8080
curl http://localhost:8080/api/v1/health
```

### HA Setup with PostgreSQL + S3

For production with multiple replicas, you must use PostgreSQL and a shared cache backend (S3, Azure Blob, or GCS). SQLite and local cache do not support multi-replica deployments -- the chart will fail validation if you try.

Replicas may start (or roll) at the same time: on PostgreSQL the schema and data migrations run under a session advisory lock (`pg_try_advisory_lock`, held on a dedicated connection), so one replica applies pending migrations while the others wait and then start against the migrated schema. See [Data Model → Migrations](data-model.md#data_migrations).

- A waiting replica logs `waiting for migration lock held by another replica` (with the holder's backend pid) every 30 s. It gives up after **15 minutes** — also when the lock connection itself goes half-open — and fails startup with `timed out … waiting for the database migration lock (held by backend pid N …)`; the orchestrator restarts it. If that happens, look up the pid in `pg_stat_activity` — the holder is either still migrating or hung.
- The lock connection is dialled with a 30 s timeout, so an unreachable database fails startup instead of hanging.
- **Direct connection or session-mode pooler only.** The DSN must reach PostgreSQL directly or through a pooler in *session* mode. PgBouncer in *transaction* (or statement) mode hands each statement to a different server connection, so a session advisory lock is not held where it was taken and the replicas are no longer serialised.
- **`idle_session_timeout` / `idle_in_transaction_session_timeout`.** The lock connection sits idle while migrations run on the pool connections. If the server (or a proxy) closes idle sessions faster than your longest migration takes, the lock is silently released mid-migration. Keep these timeouts unset (`0`) for the gate's role, or longer than the slowest expected migration.

```bash
# Create a secret with credentials
kubectl create secret generic shieldoo-secrets \
  --from-literal=database-dsn='postgres://user:pass@pghost:5432/shieldoo?sslmode=require' \
  --from-literal=s3-access-key='AKIA...' \
  --from-literal=s3-secret-key='...'

# Install with HA values
helm install shieldoo-gate ./helm/shieldoo-gate/ \
  --set replicaCount=3 \
  --set database.backend=postgres \
  --set cache.backend=s3 \
  --set cache.s3.bucket=shieldoo-cache \
  --set cache.s3.region=us-east-1 \
  --set existingSecret=shieldoo-secrets \
  --set podDisruptionBudget.enabled=true
```

### Ingress Configuration

```yaml
# values-ingress.yaml
ingress:
  enabled: true
  className: nginx
  annotations:
    cert-manager.io/cluster-issuer: letsencrypt-prod
  hosts:
    - host: shieldoo-gate.example.com
      paths:
        - path: /
          pathType: Prefix
          port: admin
  tls:
    - secretName: shieldoo-gate-tls
      hosts:
        - shieldoo-gate.example.com
```

```bash
helm install shieldoo-gate ./helm/shieldoo-gate/ -f values-ingress.yaml
```

When running behind a reverse proxy (or Kubernetes Ingress) with dedicated hostnames per ecosystem, configure the `public_urls` section so the admin UI displays the correct URLs on the Usage/Profile page instead of generic `<host>:port` placeholders:

```yaml
# config.yaml (or via environment variables)
public_urls:
  pypi: "https://pypi.gate.example.com"
  npm: "https://npm.gate.example.com"
  nuget: "https://nuget.gate.example.com"
  docker: "https://cr.gate.example.com"
  maven: "https://maven.gate.example.com"
  rubygems: "https://gems.gate.example.com"
  gomod: "https://go.gate.example.com"
```

Or via environment variables in your Deployment/docker-compose override:

```bash
SGW_PUBLIC_URLS_PYPI=https://pypi.gate.example.com
SGW_PUBLIC_URLS_NPM=https://npm.gate.example.com
SGW_PUBLIC_URLS_NUGET=https://nuget.gate.example.com
SGW_PUBLIC_URLS_DOCKER=https://cr.gate.example.com
SGW_PUBLIC_URLS_MAVEN=https://maven.gate.example.com
SGW_PUBLIC_URLS_RUBYGEMS=https://gems.gate.example.com
SGW_PUBLIC_URLS_GOMOD=https://go.gate.example.com
```

The configured URLs are available to the UI via `GET /api/v1/public-urls`. When a URL is empty, the UI falls back to the default `<host>:port` format.

### Secret Management

The chart supports two approaches for managing secrets:

1. **Inline secrets** (development only): Set values under `secrets.*` in `values.yaml`. These are base64-encoded into a Kubernetes Secret.

2. **Existing secret** (recommended for production): Create a Kubernetes Secret separately (or via an external secrets operator like External Secrets, Sealed Secrets, or Vault) and reference it with `existingSecret`.

Secret keys used by the chart:

| Key | Purpose |
|---|---|
| `database-dsn` | PostgreSQL connection string |
| `webhook-secret` | Webhook HMAC signing secret |
| `slack-webhook-url` | Slack incoming webhook URL |
| `smtp-username` | SMTP authentication username |
| `smtp-password` | SMTP authentication password |
| `oidc-client-secret` | OIDC client secret for admin auth |
| `s3-access-key` | AWS/S3 access key |
| `s3-secret-key` | AWS/S3 secret key |
| `azure-connection-string` | Azure Storage connection string |

### Image Pinning

For production, use image digests instead of mutable tags:

```yaml
image:
  repository: ghcr.io/cloudfieldcz/shieldoo-gate
  digest: "sha256:abc123..."  # digest takes precedence over tag
```

### Security Features

The chart enforces the following security contexts by default:

- `runAsNonRoot: true` -- containers must run as non-root
- `runAsUser: 1000` -- the `sgw` user
- `readOnlyRootFilesystem: true` -- no writes to container filesystem
- `allowPrivilegeEscalation: false`
- `capabilities.drop: ["ALL"]` -- drop all Linux capabilities
- `automountServiceAccountToken: false` -- no automatic token mount

### Architecture

The Helm chart deploys a Deployment with two containers:

```
Pod
├── shieldoo-gate (main proxy)
│   ├── /etc/shieldoo-gate/config.yaml  (ConfigMap)
│   ├── /data/                           (PVC, SQLite mode)
│   ├── /cache/                          (PVC, local cache mode)
│   ├── /var/run/shieldoo/               (emptyDir, shared socket)
│   └── /var/cache/trivy/                (emptyDir)
└── scanner-bridge (GuardDog sidecar)
    └── /var/run/shieldoo/               (emptyDir, shared socket)
```

The scanner bridge communicates with the main container via a Unix socket at `/var/run/shieldoo/shieldoo-bridge.sock`, mounted from a shared `emptyDir` volume.
