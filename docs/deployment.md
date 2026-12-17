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

## Upgrading to this release

Work through this list for the release that ships per-project overrides (epic #382). Each line links to the detail.

**Before the upgrade**

- [ ] **Stop every old replica first (no rolling upgrade).** Stop the old gate, or scale every old-version replica to zero, before the first new replica starts. Helm: keep `updateStrategy.type: Recreate` (the chart default). Docker Compose: `docker compose up -d` recreates the single gate container, which is enough. Data migrations 048, 049, 050 and 051 move artifacts to new IDs and delete the old ones, so an old replica that keeps serving returns 403 for clean cached packages and images and can miss quarantines stored under the new IDs. The advisory lock serialises only the new replicas. Take a database backup, because a rollback needs it. See [No rolling upgrade](#no-rolling-upgrade-stop-every-old-replica-first).
- [ ] **PostgreSQL:** connect directly or through a session-mode pooler, also with one replica. PgBouncer in transaction mode can leave the migration lock held. See [PostgreSQL connection](#postgresql-direct-or-session-mode-connection-only).
- [ ] **SQLite:** run `PRAGMA foreign_key_check;` on a copy of the database and delete orphan `scan_findings` rows. See [SQLite foreign keys](#sqlite-foreign-keys-enforced-on-every-connection).
- [ ] **Overrides:** run the pre-upgrade query and revoke ALLOW overrides you do not want copied into every project. See [Upgrading to ADR-023](policy.md#upgrading-to-adr-023).
- [ ] **Dormant PyPI and NuGet ALLOWs:** the same query lists legacy overrides with non-canonical names. Migration 025 makes them match again. See [Upgrading to ADR-023](policy.md#upgrading-to-adr-023).
- [ ] **NuGet:** run the duplicate query. Case variants of one package merge into one row with the most restrictive status. See [NuGet canonical IDs](#nuget-canonical-artifact-ids).
- [ ] **Strict license policies:** check projects with an `allowed` list or `unknown_action: block`. They now block artifacts without license data. See [Artifacts without license data](policy.md#artifacts-without-license-data).
- [ ] **CVE ignores:** list expired ignores that must still hold. The first sweep revokes all expired ignores. See [Ignore expiry](vulnerability-scan.md#ignore-expiry).
- [ ] **Disabled projects:** check every project with `enabled: false`, including `default`. Their proxy requests now get 403. See [Disabled projects](policy.md#override-tiers).
- [ ] **Go clients:** do not use `GOPROXY=<gate>|direct`. See [Go modules](#go-modules-refusals-and-invalid-versions).
- [ ] **Docker push:** move internal images out of `library/` and Docker Hub organisation names. See [Push support](adapters.md#push-support-internal-images).
- [ ] **AI model (`gpt-6-luna`):** the bridge default deployment is now `gpt-6-luna`. In the bridge env (`.env`) set `AI_SCANNER_AZURE_DEPLOYMENT=gpt-6-luna` and `AI_SCANNER_REASONING_EFFORT=low`, and in `config.yaml` set `scanners.ai.model` / `scanners.ai.azure_deployment` to `gpt-6-luna`. The deployment must exist on your Azure OpenAI resource. **Order matters:** first deploy the new image (`SGW_VERSION`) with the old deployment name, and only then switch `AI_SCANNER_AZURE_DEPLOYMENT` to `gpt-6-luna`. Older bridges send `temperature=0`, which `gpt-6-luna` rejects with HTTP 400, so every AI call fails and a required AI scanner with `on_scan_error: quarantine` blocks every new artifact. The previous deployment still works with the new image if you keep its name in both places. See [Model parameters](scanners.md#model-parameters).

**After the upgrade**

- [ ] **Overrides:** review the rows that migration 041 added to each project (`GET /api/v1/projects/{id}/overrides?auto_added=true`). Global rows no longer apply. See [Overrides become per project](policy.md#upgrade-notes-overrides-become-per-project-migration-041).
- [ ] **npm scoped packages:** review the `OVERRIDE_RENAMED` audit rows of migration 048. See [npm scoped IDs](data-model.md#npm-scoped-artifact-ids-migration-048).
- [ ] **Maven:** expect one fetch and scan per file. Review legacy `INTEGRITY VIOLATION` quarantines. See [Maven per-file IDs](#maven-one-artifact-per-repository-file).
- [ ] **Docker pull-through:** expect one re-fetch per image. Review collisions, unmapped DENYs and copied hard quarantines. See [Docker artifact IDs](#docker-pull-through-artifact-ids-415).
- [ ] **Docker overrides:** use the `docker:_pull_…` / `docker:_push_…` names in scripts and allowlists. See [Docker artifact IDs](#docker-pull-through-artifact-ids-415).
- [ ] **Local cache:** expect re-fetches for IDs with uppercase letters. Clean up old directories with `LC_ALL=C`. See [Local cache](#local-cache-encoded-directory-names-413).
- [ ] **Object-store cache:** expect one re-fetch per Go module. Delete orphaned keys if storage matters. See [Go keys](#object-store-cache-escaped-go-module-paths-423) and [orphaned keys](#object-store-cache-orphaned-keys-after-the-key-derivation-fix).
- [ ] **Extra upstream indexes:** cached extra-index artifacts (`<ecosystem>__<index>`) without scan results are re-queued for scanning at the start. Until their rescan finishes they answer `503` + `Retry-After` (or `403` under `on_scan_error: block`). With `check_on_cache_hit` on, review `tag mutability detected` quarantines of same-name@version pairs across indexes. See [Extra-index artifacts are rescanned](#extra-index-artifacts-are-rescanned-sql-migration-046).
- [ ] **Vulnerability counts:** expect CRITICAL/HIGH counts to rise after the first rescan. OSV severity now comes from CVSS vectors. See [Finding severity](vulnerability-scan.md#finding-severity).
- [ ] **Admin UI sessions:** expect operators whose session is older than `auth.session_max_lifetime` (default `12h`) to be signed out on their next request. The cap now applies to sessions stored before the upgrade, and again whenever you lower the setting. See [ADR-024](adr/ADR-024-admin-session-lifetime.md).
- [ ] **Image components:** expect new OSV findings for OS packages (apk/deb/AlmaLinux/Rocky rpm) after the first rescan. OSV now queries release-qualified ecosystems such as `Alpine:v3.20`. Findings Trivy already had merge and keep their CVE ignores; CVEs only OSV knows and AlmaLinux/Rocky `ALSA-`/`RLSA-` errata are new, so new CRITICALs can send mail and fail `shdg --fail-on`. Watch `shieldoo_gate_osv_os_packages_skipped_total{reason="no_release"}` for SBOMs without distro data. See [OS package coverage](vulnerability-scan.md#os-package-coverage).

**Behaviour changes to tell your users**

- Hard quarantines block every project, also on the first fetch. A project ALLOW override lifts only a soft quarantine. See [Shared status and the quarantine gate](policy.md#shared-status-and-the-quarantine-gate).
- Releases need a `project_id`. A release no longer applies to other projects. See [Upgrading to ADR-023](policy.md#upgrading-to-adr-023).
- A soft license quarantine without license metadata blocks every project without an ALLOW override. See [Shared status and the quarantine gate](policy.md#shared-status-and-the-quarantine-gate).
- With a strict global license policy, the first license re-evaluation turns `CLEAN` artifacts without license metadata into soft license quarantines, so a project with a lax license policy loses them until their license metadata exists (re-fetch or rescan) or the project adds an ALLOW override. See [License re-evaluation and the upgrade note](policy.md#artifacts-without-license-data).
- A cached artifact that waits for a required scanner answers `503` + `Retry-After` under `on_scan_error: quarantine`. Every other refusal answers `403`. See [Shared status and the quarantine gate](policy.md#shared-status-and-the-quarantine-gate).
- Blocked Go modules answer `403`, not `410`. Invalid Go versions answer `404`. See [Go modules](#go-modules-refusals-and-invalid-versions).
- NuGet artifact IDs are lowercase. Non-normalised NuGet versions (`1.0`, `1.0.0.0`) answer `404`. See [NuGet canonical IDs](#nuget-canonical-artifact-ids).
- A Docker push to `library/<x>` answers `403 DENIED`. With push disabled, every push answers `403 DENIED`. See [Push support](adapters.md#push-support-internal-images).
- A push to `org/x` shadows the Docker Hub image `org/x` (known limitation). See [Push support](adapters.md#push-support-internal-images).
- A disabled project gets `403 project_disabled`. The gate writes at most one `PROJECT_DISABLED` audit row per minute per project and credential. See [Disabled projects](policy.md#override-tiers).
- `shdg scan --wait --fail-on critical|high` now fails on the **first** scan of a new component that has unsuppressed CRITICAL/HIGH findings. Before, the first scan reported 0 new findings and passed. Pipelines that create components (or use a fresh component name per build) can go red; add CVE ignores for accepted findings. Alert channels subscribed to `scan.new_critical` / `scan.new_high` (or with an empty `on:` filter) now receive these events for a component's first scan too, so per-build component names mean one alert per CI build. See [Scan delta and alerting](vulnerability-scan.md#scan-delta-and-alerting).
- New-CRITICAL e-mails are sent only for scheduled rescans, not for CI uploads or manual rescans. See [What triggers a message](vuln-notifications.md#what-triggers-a-message).
- `BLOCKED` alerts are debounced to one alert per artifact, project and reason every 15 minutes. Every refusal still writes its audit row. See [Configuration](configuration.md#full-configuration-reference).
- A vulnerability scan where a manifest scanner (OSV or Trivy) errors or times out keeps that scanner's findings from the previous run instead of dropping them, and the next healthy scan no longer re-reports them as new. Counts no longer dip during an OSV or Trivy outage, and recovery no longer sends `scan.new_critical` mail or fails `shdg --fail-on` for findings that were already known. See [Scanner outages](vulnerability-scan.md#scanner-outages-never-resolve-findings).
- A manual component rescan answers `409` while a scan is in flight, after a newer SBOM, or for a disabled project. See [Rescan sweep](vulnerability-scan.md#rescan-sweep-vs-a-concurrent-sbom-upload).

## Upgrade notes

### No rolling upgrade: stop every old replica first

This release cannot run next to an older one on the same database. Stop or scale to zero every old-version replica before the first new replica starts; the new replica then runs the migrations alone.

Why: the Go data migrations rewrite artifact IDs, and a release older than this one looks artifacts up under the old IDs.

| Migration | What it does to the old ID | What an old replica does |
|---|---|---|
| `048_npm_scoped_artifact_ids` | Moves scoped npm artifacts (`npm:foo_bar:…` → `npm:_3_foo_bar:…`); deletes the legacy row unless it was quarantined | Cached file: cache-integrity check finds no SHA-256 → **403** for a clean package. Uncached: re-downloads and scans under the legacy ID |
| `049_nuget_canonical_artifact_ids` | Merges every spelling into the lowercase canonical ID; deletes the legacy rows | Mixed-case request: **403** on a cache hit; on a miss it re-downloads and scans as new, **without** a quarantine that sits on the canonical ID |
| `050_docker_internal_artifact_ids` | Moves pushed images to `docker:_push_…`; deletes the legacy row (kept only for collisions) | Manifest in the cache: **403** for a normal image |
| `051_docker_upstream_artifact_ids` | Moves pull-through images to `docker:_pull_…`; deletes the legacy row (kept only for collisions) | Same as 050, for every cached pull-through image |
| `045_override_unique_index_canonical_name` | Canonicalises override names, rebuilds the unique index case-insensitively for NuGet | Low impact: an old replica can miss a renamed override and cannot insert a NuGet override that differs only in case |
| `047_maven_artifact_file_ids` | Copies only, deletes nothing | Not affected |
| `046_cve_ignore_expiry_utc` | Rewrites timestamps to UTC, same instant | Not affected |

The PostgreSQL migration lock serialises the start of the **new** replicas only. It does not stop old replicas, which keep serving with the old ID scheme. Other changes in this release need the same cut-over anyway: per-project overrides (migration 041) and the session-mode connection rule.

- **Docker Compose (single node):** `docker compose pull && docker compose up -d` stops the old gate container before the new one starts. Nothing else to do.
- **Helm / Kubernetes:** the chart's `updateStrategy` defaults to `Recreate`. If you set `RollingUpdate`, set `Recreate` back for this upgrade, or `kubectl scale deployment/<name> --replicas=0` first. With several replicas, scale to zero, upgrade, then scale up.
- **Other orchestrators:** stop every old-version instance, including ones in other zones or clusters on the same database.

**Rollback** needs the database backup taken before the upgrade. From this release on the gate refuses to start when the database holds a data migration it does not know (`database was migrated by a newer release`, see [Data model](data-model.md#data_migrations)). A rollback without restoring the backup, or an old replica that restarts later, then fails at startup instead of serving. Releases older than this one lack the check, so for them only stopping them first helps.

Restoring the backup also drops every `audit_log` row written since the upgrade, although the audit log is meant to be append-only. Export those rows before the restore and archive them next to the backup. Stop the gate first, read the highest `id` in the backup (`SELECT MAX(id) FROM audit_log`), then export the newer rows from the live database:

- SQLite (path from `database.sqlite.path`): `sqlite3 -header -csv /var/lib/shieldoo-gate/gate.db "SELECT * FROM audit_log WHERE id > <max_id_in_backup> ORDER BY id" > audit-since-upgrade.csv`
- PostgreSQL: `psql "$DSN" -c "\copy (SELECT * FROM audit_log WHERE id > <max_id_in_backup> ORDER BY id) TO 'audit-since-upgrade.csv' CSV HEADER"`

Keep the export as an archive; do not insert it into the restored database. Its rows describe the upgraded database and can reference artifact IDs in the new scheme.

### PostgreSQL: direct or session-mode connection only

Every PostgreSQL start takes a session advisory lock (`pg_try_advisory_lock`) on a dedicated connection before it runs the migrations (`internal/config/db.go`). This applies to a single replica too.

- Connect directly to PostgreSQL, or through a pooler in **session** mode.
- Do not use PgBouncer in **transaction** or **statement** mode. There, the unlock can run on a different server connection than the lock. The lock then stays held on the first server connection, and the next start can wait 15 minutes and fail.
- Keep `idle_session_timeout` and `idle_in_transaction_session_timeout` unset, or longer than the slowest migration.

Details for multi-replica deployments: [HA Setup with PostgreSQL + S3](#ha-setup-with-postgresql--s3).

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

### Extra-index artifacts are rescanned (SQL migration 046)

Artifacts from an extra upstream index carry a namespaced ecosystem such as `npm__private` ([ADR-017](adr/ADR-017-multi-upstream-indexes.md)). They are now scanned with the full scanner set of their base ecosystem (see [Scanners: extra-index artifacts](scanners.md#extra-index-artifacts-namespaced-ecosystems)). Cached extra-index artifacts without scan results are re-queued for scanning.

SQL migration `046_rescan_extra_index_artifacts.sql` does this automatically:

- It selects every `CLEAN`, `SUSPICIOUS` or soft-`QUARANTINED` artifact with a namespaced ecosystem and no scan result other than the adapter's `extra-licenses` row.
- It sets them to `PENDING_SCAN` with reason `scan pending: required scanner unavailable` and writes one `RESCAN_QUEUED` audit row each. As during a scanner outage, the row blocks serving until the rescan has a verdict, unless the project holds an ALLOW override. Hard quarantines and already pending rows are not changed.
- It drops the tag-mutability history rows keyed on `npm` or `nuget` for a name@version that also exists under a namespaced ecosystem. The history is now kept per index; the next cache hit records a fresh first digest.
- The rescan scheduler starts a cycle at startup and then every `min(rescan.interval, 5m)`, at most `5 × rescan.batch_size` rows per cycle, so the backlog does not wait for `rescan.interval`. For artifacts without any scan result the rescan also runs the AI scanner, which a rescan normally skips.
- An artifact that is no longer in the cache stays `PENDING_SCAN` until the next request fetches and scans it again; the scheduler checks it again after a full `rescan.interval`. A row whose rescan hits a scanner outage is retried after `min(rescan.interval, 5m)` with exponential backoff (5m, 10m, 20m, … up to `min(rescan.interval, 1h)`), so a row unblocks within about an hour after an outage ends. `SCAN_UNAVAILABLE` is audited once per row and outage. One cycle processes at most `5 × rescan.batch_size` rows (500 rows per 5 minutes with the default `batch_size: 100`); raise `rescan.batch_size` to drain a large backlog faster. A Maven or Go rescan reuses the licenses stored on fetch (effective POM, module zip), so license decisions match a fresh fetch.

No operator action is needed. To follow progress, count the remaining rows:

```sql
SELECT COUNT(*) FROM artifact_status s JOIN artifacts a ON a.id = s.artifact_id
 WHERE s.status = 'PENDING_SCAN' AND a.ecosystem LIKE '%!_!_%' ESCAPE '!';
```

If `rescan.enabled` is `false`, the queued artifacts stay blocked until they are fetched again; enable the scheduler for the upgrade or delete the rows so the next request fetches and scans them.

**Tag mutability (only with `tag_mutability.check_on_cache_hit: true`).** The digest history was keyed on the base ecosystem for npm and NuGet, so a public package and an extra-index package with the same name@version could share it. Review `tag mutability detected` quarantines of such pairs; a hard quarantine cannot be released, so delete the artifact and let the next request fetch it again:

```sql
SELECT s.artifact_id FROM artifact_status s JOIN artifacts a ON a.id = s.artifact_id
 WHERE s.status = 'QUARANTINED' AND s.quarantine_reason LIKE 'tag mutability detected%'
   AND EXISTS (SELECT 1 FROM artifacts o
                WHERE o.name = a.name AND o.version = a.version AND o.id <> a.id
                  AND (o.ecosystem LIKE a.ecosystem || '!_!_%' ESCAPE '!'
                       OR a.ecosystem LIKE o.ecosystem || '!_!_%' ESCAPE '!'));
```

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
- **Project usage is copied.** For a collision, migrations 050 and 051 copy
  the `artifact_project_usage` rows to every candidate. A project's artifacts
  pane can therefore list an image that only the other repository's project
  pulled. This over-reports on purpose (fail closed).
- **Multi-replica object stores.** The artifact lock is per replica. Two
  replicas that write the same ID at the same moment can each delete the
  other's object in `Put` (see
  [Object Key Layout](configuration.md#object-key-layout)). Usually the
  result is a cache miss. If the two writes carry different content (a tag
  moved upstream), the kept object can disagree with the recorded SHA-256; the
  cache-hit integrity check then refuses it with a hard `INTEGRITY VIOLATION`
  quarantine. Delete the artifact to re-fetch it. Stale content is never
  served.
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

### NuGet: canonical artifact IDs

NuGet package IDs and versions are case-insensitive. The NuGet adapter now keys every artifact on the lowercase ID and version (`nuget:newtonsoft.json:13.0.3`, see [NuGet Adapter](adapters.md#nuget-adapter)). Data migration `049_nuget_canonical_artifact_ids` merges the case variants of one package into one row. The merged row keeps the most restrictive status; a hard quarantine is never downgraded. Expect after the upgrade:

- Admin URLs and scripts with a mixed-case NuGet ID get 404. Use the lowercase ID.
- Old audit rows keep the old ID. An `ARTIFACT_DELETED` row (`user_email = migration:049`) names the new ID.
- Cache objects under the old IDs are orphaned. The next request re-downloads and re-scans the package.
- The flat-container route answers 404 for a version that is not NuGet-normalised (`1.0`, `1.0.0.0`, `01.0.0`). NuGet clients always send the normalised form. Migration 049 does not rewrite such rows; they stay as history.

Before the upgrade, list the packages that will merge. A group with different statuses ends with the most restrictive one:

```sql
SELECT ecosystem, LOWER(name) AS name, LOWER(version) AS version, COUNT(*) AS spellings
  FROM artifacts
 WHERE ecosystem = 'nuget' OR SUBSTR(ecosystem, 1, 7) = 'nuget__'
 GROUP BY ecosystem, LOWER(name), LOWER(version)
HAVING COUNT(*) > 1;
```

List active override case variants too. Migrations 025, 045 and 049 keep one row of each group (no expiry first, then the later expiry) and revoke the others with an `OVERRIDE_REVOKED` audit row:

```sql
SELECT ecosystem, LOWER(name) AS name, LOWER(version) AS version, scope, kind, project_id, COUNT(*) AS variants
  FROM policy_overrides
 WHERE (ecosystem = 'nuget' OR SUBSTR(ecosystem, 1, 7) = 'nuget__') AND revoked = FALSE
 GROUP BY ecosystem, LOWER(name), LOWER(version), scope, kind, project_id
HAVING COUNT(*) > 1;
```

### Go modules: refusals and invalid versions

- A blocked or refused Go module answers **403**, not 410. The go command treats 404 and 410 as "not found" and, with `GOPROXY=<gate>,direct`, falls through to `direct`. A 403 stops it. Do not use `GOPROXY=<gate>|direct`: the `|` form falls through on every error.
- An invalid version (not canonical semver on `.mod`/`.zip`, not file-name safe on `.info`) answers **404** before any upstream request. See [Go Modules Adapter](adapters.md#go-modules-adapter).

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
shieldoo_gate_osv_os_packages_skipped_total{ecosystem, reason} # counter: OS packages not queried on OSV (reason: no_release|unsupported_distro)
shieldoo_gate_osv_hydration_failures_total             # counter: OSV records not fetched after retries (finding severity unknown, run marked osv: error)
```

### OSV manifest scanner health

`shieldoo_gate_osv_hydration_failures_total` counts OSV vulnerability records the
vulnerability scan could not fetch after retries (429 / 5xx from OSV). Their findings are
stored with severity INFO ("severity unknown") unless Trivy reports the same CVE, so they
neither trip `shdg --fail-on` nor send New-CRITICAL mail, and the UI does not show the
run's `scanner_status`. Alert on the counter:

```yaml
- alert: OSVHydrationFailures
  expr: increase(shieldoo_gate_osv_hydration_failures_total[1h]) > 0
  labels: {severity: warning}
  annotations:
    summary: "OSV records could not be fetched; some vulnerability findings have unknown severity until the next rescan"
```

`shieldoo_gate_osv_os_packages_skipped_total{reason="no_release"}` rising means CI SBOMs
lack distro data. See [OS package coverage](vulnerability-scan.md#os-package-coverage).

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

**Upgrades: use `Recreate`.** The chart sets `updateStrategy.type: Recreate`, so Kubernetes stops every old pod before the first new pod starts. Releases with ID-rewriting data migrations, such as the per-project overrides release, must not run old and new pods side by side. See [No rolling upgrade](#no-rolling-upgrade-stop-every-old-replica-first). Switch to `RollingUpdate` only for an upgrade whose notes say it is safe. Expect a short outage on every upgrade.

Replicas may start at the same time: on PostgreSQL the schema and data migrations run under a session advisory lock (`pg_try_advisory_lock`, held on a dedicated connection), so one replica applies pending migrations while the others wait and then start against the migrated schema. See [Data Model → Migrations](data-model.md#data_migrations).

- A waiting replica logs `waiting for migration lock held by another replica` (with the holder's backend pid) every 30 s. It gives up after **15 minutes** — also when the lock connection itself goes half-open — and fails startup with `timed out … waiting for the database migration lock (held by backend pid N …)`; the orchestrator restarts it. If that happens, look up the pid in `pg_stat_activity` — the holder is either still migrating or hung.
- The lock connection is dialled with a 30 s timeout, so an unreachable database fails startup instead of hanging.
- **Direct connection or session-mode pooler only.** The DSN must reach PostgreSQL directly or through a pooler in *session* mode. PgBouncer in *transaction* (or statement) mode hands each statement to a different server connection, so a session advisory lock is not held where it was taken and the replicas are no longer serialised. This applies to a single replica too, see [PostgreSQL: direct or session-mode connection only](#postgresql-direct-or-session-mode-connection-only).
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
