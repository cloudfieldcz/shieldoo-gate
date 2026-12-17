# End-to-End (E2E) Testing

This page is the **complete reference** for the `tests/e2e-shell/` harness — what
it covers, how the stack is wired, how each ecosystem and scanner surface is
exercised, and (in depth) **how the multi-upstream-index behaviour is tested**.
It is the source of truth for the shell E2E suite.

> **Why a separate test tier?** Unit and `httptest` integration tests prove the
> logic in isolation. The E2E tier proves the **full stack** behaves correctly
> against *real* package-manager clients (`pip`/`uv`, `npm`, `dotnet`, `crane`,
> `mvn`, `gem`, `go`) and *real* upstreams over *real* TLS. Several classes of bug
> — a metadata URL rewrite that doubles a path, a CA-trust misconfiguration, a
> scan **bypass** — only surface here. See
> [ADR-017](../adr/ADR-017-multi-upstream-indexes.md) (multi-upstream indexes) for the
> execution-time security findings this tier caught that unit tests could not.

---

## 1. How to run

### 1.1 Containerized (canonical)

The suite runs **inside a `test-runner` container** that has every client
pre-installed. This is the canonical mode and what the 182/0 release-gate
numbers come from.

> **Local only.** GitHub Actions CI does **not** run this shell suite: CI runs
> `make test` and `make test-ui` only (see [CI](ci.md)). Run
> `make test-e2e-containerized` locally before merging a change that touches the
> proxy, policy, projects or scanners.

```bash
# single strict pass (fastest; the build is cached after the first run)
SGW_POLICY_MODE=strict docker compose -f tests/e2e-shell/docker-compose.e2e.yml up \
  --abort-on-container-exit --exit-code-from test-runner > /tmp/e2e.log 2>&1
docker compose -f tests/e2e-shell/docker-compose.e2e.yml down -v --remove-orphans
tail -n 120 /tmp/e2e.log
```

> **Logfile convention (repo standard):** always redirect E2E output to a temp log
> file and `tail` it — the output is long and interleaved across containers. Run
> the suite **once at a time**: two concurrent `up` invocations collide on the
> compose project name (`shieldoo-e2e`) and SIGKILL each other.

`--exit-code-from test-runner` makes the whole `up` exit with the test-runner's
status, so a single non-zero assertion fails the command.

**Running selected suites (`E2E_ONLY`).** `run_all.sh` reads `E2E_ONLY`, a space-
or comma-separated list of suite function names or bash glob patterns; empty runs
everything. A filter that matches no suite fails the run. `make
test-e2e-containerized` clears `E2E_ONLY`, so it always runs every suite. Suites keep their fixed order. The test-runner image COPIES the
scripts, so rebuild it after editing a script:

```bash
export SGW_POLICY_MODE=balanced SGW_PROJECTS_MODE=strict \
  SGW_PROXY_AUTH_ENABLED=true SGW_PROXY_TOKEN=$(openssl rand -hex 16) \
  E2E_ONLY="test_project_isolation_* test_override_migration"
F="-f tests/e2e-shell/docker-compose.e2e.yml -f tests/e2e-shell/docker-compose.e2e.auth.yml"
docker compose $F build test-runner
docker compose $F up --abort-on-container-exit --exit-code-from test-runner > /tmp/e2e.log 2>&1
docker compose $F down -v --remove-orphans
```

**AI scanner and `tests/e2e-shell/.env`.** The AI scanner is opt-in: without
`tests/e2e-shell/.env` every pass runs with AI off, and `config.e2e.yaml` does
not list `ai-scanner` as a required scanner (it is `best_effort`), so the gate
starts without Azure OpenAI credentials. Docker Compose loads
`tests/e2e-shell/.env` from the compose project directory automatically, so
when the file exists (with `SGW_SCANNERS_AI_ENABLED=true`, `AI_SCANNER_ENABLED=true`
and the Azure OpenAI credentials) AI is on in **every** pass, not only in pass 4.
Because `best_effort` would let a broken bridge switch AI off silently,
`run_all.sh` fails the run when `SGW_SCANNERS_AI_ENABLED=true` and
`/api/v1/health` does not list `ai-scanner` as healthy.
In a git worktree, link the `.env` of the main checkout if you want AI on.

**No-AI gate config (`config-init`).** Without AI the bridge answers `UNKNOWN`
for every version diff. A `required` `version-diff` would then fail closed (503)
on every package that has an older cached version, also in suites that do not
test version-diff (PyPI deny, SBOM, Maven, license-per-project). The
`criticality` map has no env override, so the `config-init` service in
`docker-compose.e2e.yml` writes the gate config into the `e2e-gate-config`
volume on every start:

- `AI_SCANNER_ENABLED=true` in any letter case (from `.env` or the shell), as
  the bridge reads it: `config.e2e.yaml` unchanged, so `version-diff` stays
  `required` as in PROD.
- `false` or empty: a copy with `version-diff: "best_effort"`.
- any other value (for example `yes`): the service exits 1 with a clear
  message, and `--abort-on-container-exit` stops the run. It also exits 1 if
  the `sed` matches nothing.

This works for `make test-e2e-containerized`, plain `docker compose` runs and
the pass overlays alike. Without AI, `test_version_diff` asserts that a diff with
a baseline fails open (200) and `test_oversized_artifact` skips, because the
terminal-error path needs a `required` `version-diff`.

The UI suites (`tests/ui-e2e/run.sh`, `run-proxy.sh`) also depend on
`config-init`: their overlay bind-mounts `config.ui.yaml` at
`/etc/shieldoo-gate/config.yaml`, inside the `e2e-gate-config` volume that
`config-init` fills. The gate waits for `config-init` to be healthy, so the
file exists as the mount point; if `config-init` fails, the UI gate does not
start either.

Always start from fresh volumes (`down -v`): migrations are recorded by sorted
position, so a stale volume from an older branch can skip new migrations. `down -v` removes the
named volumes so the next run starts from a clean DB/cache.

### 1.2 The four containerized passes (`make test-e2e-containerized`)

`make test-e2e-containerized` runs the **same suite up to four times** against
different infrastructure to prove backend-independence. Each pass tears the stack
down with `down -v` (fresh volumes) before the next:

| Pass | Policy mode | DB | Cache | Proxy auth | Extra |
|---|---|---|---|---|---|
| 1 | `strict` | SQLite | local FS | off | baseline |
| 2 | `balanced` | PostgreSQL | S3 (versitygw) | on (PAT) | strict projects + license enforcement + AI triage (`docker-compose.e2e.auth.yml`) |
| 3 | `permissive` | PostgreSQL | Azure Blob (Azurite) | on | `docker-compose.e2e.azurite.yml`; vulnerability notifications: OSV via `osv-mock`, delivery to `mailpit`, vuln rescan every 20s (§4.1) |
| 4 | `balanced` | SQLite | local FS | off | AI bridge enabled (Azure OpenAI) — exercises the version-diff LLM path; **self-skips** if `tests/e2e-shell/.env` (Azure creds) is missing. When the file exists, Compose also loads it in passes 1–3, so AI is on there too. |

The multi-index tests run in **every** pass. Many auxiliary suites self-skip in
pass 1 because they require proxy auth or PostgreSQL (see §6 on skips). Pass 4
only runs when `tests/e2e-shell/.env` is present (copy `.env.example` and fill in
Azure OpenAI credentials), so a machine without those secrets effectively runs three passes.

### 1.3 Host mode (`run.sh`) — a lighter subset

`./tests/e2e-shell/run.sh` brings the stack up with `docker compose` and runs a
**subset** of the tests **from your host** using locally installed clients. It is
a developer convenience, **not** the canonical suite — see §3.3 for exactly how it
differs from the containerized runner and why.

```bash
./tests/e2e-shell/run.sh            # build + run + teardown
./tests/e2e-shell/run.sh --no-build # reuse already-built images
./tests/e2e-shell/run.sh --keep     # leave the stack up for debugging
```

Host mode needs `docker`, `curl`, `jq`, `uv`, `node`/`npm`, and `crane` on
`PATH` (`dotnet` optional — NuGet self-skips without it).

### 1.4 Go-based E2E (`make test-e2e`)

A separate, smaller Go E2E suite lives under `tests/e2e/` and is run with
`make test-e2e`. It is out of scope for this page, which documents the shell
suite.

### 1.5 OIDC session lifetime (`make test-e2e-oidc`) — opt-in

`tests/e2e-shell/oidc/run_oidc.sh` proves the admin UI session contract from
[ADR-011](../adr/ADR-011-auth-surface-hardening.md) and
[ADR-024](../adr/ADR-024-admin-session-lifetime.md) end to end, with a real
Authorization Code + PKCE login against a pinned mock IdP
(`ghcr.io/navikt/mock-oauth2-server`, non-interactive). The gate is built from
`docker/Dockerfile` and runs with `session_ttl: 10s` and `session_max_lifetime: 30s`.
All requests come from a `client` container (curl, jq, sqlite3) on the compose
network, which also reads the `sessions` table from the gate's volume.

What it asserts:

- Login issues an opaque, HttpOnly, SameSite=Lax session cookie with `Max-Age` equal to
  `session_ttl`, and a server-side `sessions` row. An admin read returns 200. A request
  with no session or a forged one returns 401.
- `POST /auth/refresh` (CSRF header required) slides the expiry. Plain authenticated
  GETs (background polling) update `last_seen_at` but do not slide `expires_at`, so a
  session ends `session_ttl` after the last refresh, the request gets 401, and the
  expired row is deleted.
- Refreshing every few seconds keeps a session alive well past `session_ttl`, but never
  past `created_at + session_max_lifetime`: near the cap `expires_at` is fixed at the
  cap, the cookie `Max-Age` shrinks to match, and after the cap refresh and reads get 401.
- Logout deletes the row, clears the cookie and returns the RP-initiated `logout_url`
  with `id_token_hint`. The old cookie then gets 401 everywhere.
- The PAT flow runs here, because the `/api/v1/api-keys` routes exist only when OIDC
  auth and `proxy_auth` are both on. The stack enables `proxy_auth` with a test-only
  global token. An operator session mints a PAT (CSRF header required).
  - The PAT defaults to `proxy:fetch`, is stored as its SHA-256 hash, and fetches through the
    PyPI proxy (200).
  - As a Bearer token it gets 403 on an admin read and on key creation.
  - Revoke returns 204. The revoked PAT then gets 401 on the proxy and the admin API.
  - The global token writes exactly one `super_token_used` audit row on the Basic proxy
    path and one on the Bearer admin path. PAT and session use write none.
- The PAT check fetches `pypi.org/simple/six/`, so the run needs outbound internet.
  Each call has a 5s timeout, and the session is refreshed around the fetch.

Run it with `make test-e2e-oidc` (or `SKIP_BUILD=1 tests/e2e-shell/oidc/run_oidc.sh`
to reuse the `shieldoo-gate:e2e-oidc` image). It uses its own compose project
`shieldoo-e2e-oidc`, publishes no host ports and can run next to the main
`shieldoo-e2e` stack. Teardown (`down -v`) always runs. Runtime is 2-3 minutes
with a cached image (about 1 minute of timed checks), plus the gate build when the
tree has changed. It is not part of `run_all.sh` or `make test-e2e-containerized`.

### 1.6 Release-upgrade test (`make test-e2e-upgrade`) — opt-in

`tests/e2e-shell/upgrade/run_upgrade.sh` proves that an existing installation
upgrades cleanly. It starts the **previous release** image on an empty
database, creates real data with it (projects, global and per-project
ALLOW/DENY overrides incl. revoked and expired ones, manual quarantines, proxy
fetches of small public npm/PyPI/Maven/NuGet packages and Docker manifests, a
vulnerability component with CVE ignores), adds the legacy row shapes only old
code wrote (direct SQL: non-canonical override names, mixed-case NuGet ids,
internal and colliding pull-through Docker ids, unmarked soft-quarantine
reasons, extra-index artifacts cached without scanner results), then starts an image built from the current branch on the **same
database**. It checks that the pending SQL and Go data migrations ran (rows,
audit rows written by the migrations, 041 replication markers, 044 soft
marking, rewritten artifact ids for 047–051, SQL 046 queueing unscanned
extra-index artifacts as blocked `PENDING_SCAN` with one `RESCAN_QUEUED` audit
row each (incl. soft-quarantined ones) while scanned, hard-quarantined and
base-ecosystem rows stay as they were and base-keyed npm/NuGet tag history
of extra-index packages is dropped, SQL 047 adding
`artifact_status.rescan_attempts`), that overrides keep their per-project scope and quarantines keep blocking through the proxy (hard stays
hard for every project; a legacy manual quarantine with a NULL reason is a hard
quarantine: 403 plus a `BLOCKED` audit row per request, a 503 fails the run),
and that restarting the new gate changes nothing
(idempotent migrations).

    make test-e2e-upgrade                      # both backends
    tests/e2e-shell/upgrade/run_upgrade.sh --backend postgres --skip-build

- Backends: PostgreSQL 17 and SQLite (shared volume), one after the other.
- Runtime: about 8 minutes including the image build; PostgreSQL alone takes
  about 2 minutes, SQLite about 3.
- Isolation: compose project `shieldoo-e2e-upgrade`, host ports
  127.0.0.1:28080-28085 (`UPG_PORT_*`), torn down with `down -v` on exit;
  safe to run next to the main E2E stack.
- No scanner bridge: the config registers no required scanner; the
  built-in typosquat check provides the blocks that overrides lift.
- Output: one `PASS`/`FAIL` line per check, non-zero exit on any failure.
  A gate `401 {"error":"unauthorized"}` on a proxy fetch is a failure, not a
  pass (same rule as `e2e_gate_outcome` in `tests/e2e-shell/helpers.sh`).
- Old version: `UPG_OLD_VERSION` / `UPG_OLD_DIGEST` at the top of the script
  (currently `0.20.0`). Bump both after each release: the ghcr tag has no
  `v` prefix, and `docker buildx imagetools inspect
  ghcr.io/cloudfieldcz/shieldoo-gate:<version>` prints the index digest. After
  a bump, the expected `schema_migrations` / `data_migrations` entries and
  the per-migration checks must cover only the migrations the new old
  version lacks.

### 1.7 Proxy-backed UI spec on SQLite and PostgreSQL (`make test-ui-proxy`)

`make test-ui-proxy` runs `tests/ui-e2e/run-proxy.sh` twice: `--db sqlite` and
`--db postgres` (overlay `tests/ui-e2e/docker-compose.ui-pg.yml`). The release
503 of the 0.20 cycle only showed on PostgreSQL. See
[UI E2E](ui-e2e.md#proxy-backed-spec-typosquat-overridespects).

---

## 2. Stack architecture

The stack is defined in `tests/e2e-shell/docker-compose.e2e.yml` (compose project
`shieldoo-e2e`). Passes 2 and 3 layer in `docker-compose.e2e.auth.yml` /
`docker-compose.e2e.azurite.yml`.

### 2.1 Services

| Service | Role | Notes |
|---|---|---|
| `shieldoo-gate` | **The system under test.** | Built from `docker/Dockerfile`; trusts the test CA via `SSL_CERT_FILE`; healthchecked on `/api/v1/health`; mounts the config written by `config-init` (`config.e2e.yaml`, or its no-AI variant). |
| `scanner-bridge` | Python GuardDog/AI sidecar | gRPC over a shared Unix-socket volume (`e2e-bridge-socket`). Also mounts the gate cache **read-only** so the version-diff scanner can open the previous cached artifact. |
| `private-index` | **HTTPS private upstream** (Caddy `2.8.4`) | Serves **all six** ecosystems' private fixtures from one `www/` tree at `https://private-index:8443`. The heart of multi-index testing — see §5. |
| `config-init` | Gate config writer | Writes `config.yaml` into the `e2e-gate-config` volume, which the gate mounts at `/etc/shieldoo-gate`: `config.e2e.yaml` unchanged with AI on, a copy with `version-diff` downgraded to `best_effort` without AI (§1.1). Stays alive like `ca-init`. |
| `ca-init` | CA bundler | Concatenates the gate image's system roots **+** the test CA into the shared `e2e-ca` volume, then **stays alive** (`tail -f`) — see §2.3. |
| `push-registry` | Local `registry:2.8.3` | Only the Docker **push** target — *not* an upstream. |
| `docker-dind` | Docker-in-Docker (privileged, test-only) | Backs the `docker`/`crane` registry tests. Never used in production. |
| `s3` (pass 2 only) | S3-compatible cache backend (`versity/versitygw`, posix backend) | Defined in `docker-compose.e2e.auth.yml`. The entrypoint creates the `shieldoo-cache` bucket as a directory before the gateway starts. It replaces MinIO, because the `minio/minio` image can no longer be pulled. |
| `mailpit` | SMTP catcher (`axllent/mailpit`, pinned by digest) | The gate sends plain SMTP to `mailpit:1025` (`alerts.email` in `config.e2e.yaml`); the test-runner reads `http://mailpit:8025/api/v1/*`. Used only in pass 3 (§4.1). |
| `osv-mock` | Stateful OSV API stand-in (`fixtures/osv-mock/osv_mock.py` on the pinned `python:3.13.18-slim`) | Answers packages named `sgw-e2e-*` from a registry the test arms (`PUT /_mock/packages/{ecosystem}/{name}`); forwards every other query to `api.osv.dev` (200 answers cached 10 min). The gate uses it only in pass 3 (§4.1). |
| `test-runner` | Runs the suite (containerized mode) | Built from `Dockerfile.test-runner`; all clients pre-installed; entrypoint `CMD ["./run_all.sh"]`; exits non-zero on any failure. |

> **There is no `trivy` service.** Trivy is a CLI **inside the gate image**, run as
> a subprocess by the gate. Its vulnerability DB is cached in the `e2e-trivy-cache`
> volume (the `scanners.timeout` is bumped to `120s` so the first-run DB download
> fits). Likewise OSV is reached over HTTPS from the gate, except in pass 3, where
> the vuln-scan OSV client goes through the `osv-mock` service (§4.1).

### 2.2 Networks & volumes

Two bridge networks isolate client traffic from upstream traffic:

- **`proxy-net`** — client ↔ gate (the `test-runner`/host hits the gate here).
- **`internal-net`** — gate ↔ upstreams (`private-index`, `push-registry`) + gate
  ↔ `scanner-bridge` + `ca-init`. The `private-index` and `scanner-bridge` are
  **only** on `internal-net`, so they are not reachable from the client side.

Named volumes: `e2e-bridge-socket` (gRPC socket), `e2e-gate-data` (SQLite DB),
`e2e-gate-cache` (artifact cache; also mounted RO into the bridge), `e2e-trivy-cache`,
`e2e-gate-logs` (the gate log, mounted RO into the test-runner so in-container
tests can grep it), and `e2e-ca` (the CA bundle).

Host port mappings live in `helpers.sh` (`15xxx`/`18xxx` range) so the E2E stack
never collides with a local dev stack: PyPI `15010`, npm `14873`, NuGet `15001`,
Docker `15002`, push-registry `15003`, Maven `18085`, RubyGems `18086`, Go modules
`18087`, Admin `18080`. In containerized mode, `helpers.sh` instead reads the
`SGW_*_URL` env vars the compose file sets to **service-name** URLs
(`http://shieldoo-gate:5000`, …).

### 2.3 The test CA and the https-only invariant

Production Shieldoo Gate **only** talks to upstreams over HTTPS — there is no
insecure-HTTP escape hatch and no `InsecureSkipVerify` anywhere in product code.
To test private indexes without weakening that invariant, the harness:

1. ships a committed **test-only** self-signed CA + a server cert for SAN
   `private-index` (`fixtures/private-index/{test-ca.pem,test-ca-key.pem,server.pem,server-key.pem}`,
   regenerate with `gen-certs.sh`);
2. `ca-init` builds `cabundle.pem = <gate image system roots> + <test CA>` into the
   shared `e2e-ca` volume;
3. the gate is pointed at it with `SSL_CERT_FILE=/shared/cabundle.pem` (Go's crypto/tls
   honours this env var).

Result: `pypi.org` (default upstream) still validates against the **public** roots
**and** `https://private-index:8443` validates against the **test CA** — with
**zero product-code change**. An untrusted cert would fail the handshake, which is
exactly the production behaviour we want to preserve. The HTTPS leg is therefore
proven implicitly by every multi-index fan-out: if CA trust were broken, every
private-index fetch (and thus every release-gate assertion) would fail.

> **Why `ca-init` stays alive.** The run uses `up --abort-on-container-exit`, which
> tears the whole stack down (SIGKILL) the moment **any** container exits. A
> one-shot `ca-init` that exits 0 would abort the run and kill the bridge/dind/
> registry early — breaking every bridge-backed scan. So `ca-init` writes the
> bundle then `tail -f /dev/null`, and dependents gate on `service_healthy` (bundle
> file present) rather than `service_completed_successfully`.

---

## 3. The test harness

### 3.1 Structure

Each `test_*.sh` file is **sourced** (not executed) and defines a single
`test_<name>()` function. It does **not** `set -e` (one failing assertion must not
abort the suite) and uses the shared helpers from `helpers.sh`. The orchestrators
(`run_all.sh`, `run.sh`) source the helpers + the test files, wait for the gate's
`/api/v1/health`, call each `test_<name>()` in order, and print a counted summary;
`print_summary` returns non-zero if any assertion failed.

### 3.2 Assertion & API helpers (`helpers.sh`)

| Helper | Purpose |
|---|---|
| `log_pass` / `log_fail` / `log_skip` / `log_info` / `log_section` | Structured, counted output. A `log_fail` flips the suite exit code. |
| `assert_eq` / `assert_contains` / `assert_gte` | Value assertions (`assert_gte` is integer ≥). |
| `assert_http_status "<desc>" <expected> <url>` | The workhorse — `curl`s a URL (with proxy auth if enabled) and checks the status code. |
| `api_get <path>` / `api_jq <path> <jq-filter>` | Query the gate **admin API** and parse JSON with `jq`. This is how a test proves an artifact was *scanned + cached* — an authoritative **server-side** check, not a client-side guess. |
| `admin_curl` / `E2E_ADMIN_CURL_AUTH[]` | Admin-API curl that presents the global super-token as `Authorization: Bearer` when proxy auth is on (the admin chain fails closed in auth passes). |
| `E2E_CURL_AUTH[]` / `auth_url` | Proxy-auth flags (`-u ci-bot:$TOKEN`) / URL userinfo prefix — empty when proxy auth is off, populated in passes 2/3. Splice into every `curl`: `curl "${E2E_CURL_AUTH[@]}" …`. |
| `db_exec` / `db_available` | Direct SQL — **PostgreSQL passes only** (returns 1 under SQLite); used by the integrity tests. |

### 3.3 Two runners, deliberately different (audit note)

`run_all.sh` (the container entrypoint) and `run.sh` (host) are **not** identical,
and the difference is intentional:

- **`run_all.sh` is canonical.** It sources and calls every suite, including the
  ones that require the container environment (proxy-auth, PostgreSQL, license
  enforcement, the full `vuln_scan_*` set). Auth/Postgres-gated suites self-skip
  in pass 1 rather than fail.
- **`run.sh` is a lighter host subset.** It omits the auth/Postgres-gated suites
  and the `vuln_scan_*` family because those are meaningful only in the layered
  passes.
- **`test_ai_scanner` runs in `run.sh` only.** It is inherently a *host* test: its
  malicious-`.pth` checks shell into the `scanner-bridge` container with
  `docker compose ps` / `docker exec` / `docker cp`, which need a Docker CLI and
  `COMPOSE_FILE` — neither exists inside the `test-runner` container (where
  `docker_logs` is even stubbed to read the shared log file instead). So it cannot
  run in containerized mode and is excluded from `run_all.sh` by design.

**Consequence for the AI-scanner surface:** the dedicated `test_ai_scanner`
does **not** run in the canonical containerized suite. The AI/LLM surfaces that
*do* run there are `test_version_diff` (wiring exercised even when the LLM is off)
and `test_vuln_scan_ai_ssrf` (self-skips when AI is off). See §7.

> When you add a suite, decide which runner(s) it belongs in by what it needs (see
> §8) — do **not** assume "both". The multi-index suites belong in **both** and are
> in both.

---

## 4. Test inventory

Each suite drives a real client and/or the admin API through the gate. Suites
marked **(both)** run in `run_all.sh` and `run.sh`; **(container)** run only in
`run_all.sh`; **(host)** only in `run.sh`.

| Suite (`test_*.sh`) | Runner | Validates |
|---|---|---|
| `pypi` | both | `uv pip install` through the proxy; scan pipeline. |
| **`pypi_multi_index`** | both | **Multi-upstream PyPI (issue #32) — see §5.** |
| `npm` | both | npm packument/tarball through the proxy (real `npm install` in auth pass). |
| **`npm_multi_index`** | both | **Multi-upstream npm — see §5.** |
| `nuget` | both | `dotnet restore` through the proxy (self-skips without `dotnet`). |
| **`nuget_multi_index`** | both | **Multi-upstream NuGet — see §5.** |
| `docker` / `docker_registry` | both | OCI pull/push via `crane`, multi-registry, allowlist 403s, tag listing (`GET /v2/{name}/tags/list` upstream + internal, `?n=` paging, gate-relative `Link`), tag API, sync, scan pipeline. `docker_registry` tolerates a quarantine of `jitesoft/alpine:latest` (usually CRITICAL OS CVEs). The cached-manifest and push checks need a CLEAN `distroless/static`; a quarantine there is a FAIL. |
| `docker_push_durable` | container | Push durability + quarantine-gating (needs a durable backend pass). |
| `maven` | both | `mvn`/coordinate fetch through the proxy. Per-file IDs (#411): fetches `slf4j-api-2.0.13.jar`, then `slf4j-api-2.0.13-sources.jar`, then both again; the sources bytes must differ from the cached main jar, each second fetch must match its first, and each file must have its own artifact row (`maven:org.slf4j:slf4j-api:2.0.13:<filename>`). |
| **`maven_multi_index`** | both | **Multi-upstream Maven — see §5.** |
| `rubygems` | both | `gem`/metadata through the proxy. |
| **`rubygems_multi_index`** | both | **Multi-upstream RubyGems — see §5.** |
| `gomod` | both | `go`/GOPROXY metadata + `.zip` through the proxy. |
| **`gomod_multi_index`** | both | **Multi-upstream Go modules — see §5.** |
| `api` | both | Admin API: stats, audit log after traffic. |
| `version_diff` | both | AI-driven cross-version diff scanner wiring (LLM step gated on creds). |
| `ai_scanner` | host | Dedicated AI-scanner surface (health gating + malicious `.pth`); host-only — see §3.3. |
| `vuln_scan_negative` / `vuln_scan_lifecycle` | both | Push-from-CI SBOM endpoint guards + lifecycle (self-skip without proxy auth). |
| `proxy_auth` / `admin_auth` / `policy_tiers` / `reputation` / `integrity` / `projects` / `sbom` / `license_*` | container | Their respective features (most self-skip without auth/Postgres/strict-projects). `proxy_auth` asserts that `POST /api/v1/api-keys` returns chi's plain 404, because no main pass enables OIDC. Any other status is a FAIL. The PAT flow runs in §1.5. |
| `typosquat` | container | Pre-scan blocks for all 7 ecosystems; synthetic rows; per-project release for `ci-bot` passes `ci-bot` and leaves a second project (`e2e-typo-other`) blocked. |
| `license_per_project` | container | Self-provisioned projects A/B with a BSD-3-Clause block: BLOCKED_LICENSE listing, release without project → 400, A's override serves A only, revoke blocks A again (hard assertion — no global allow can shadow it). Strict projects + auth. |
| `per_project_overrides` | container | Two-project ALLOW/DENY for PyPI and Docker, incl. Docker HEAD after another project cached the image. A typosquat name that the pre-scan does not block fails the suite (the scanner is on in `config.e2e.yaml`). Auth passes. |
| **`project_isolation_matrix`** | container | **ADR-023 isolation, all 7 ecosystems (typosquat lever) plus a mixed-case NuGet id (`Newtonsoft.Jsin`, override created through `POST /overrides` and stored lower-cased):** ALLOW in A passes A only (gate block told apart from upstream 404/410 and from the gate's own 401), B stays blocked, B's override list stays empty, DENY in A beats ALLOW in A, expired ALLOW does not apply (Postgres), revoke blocks A. Audit: A's pass row carries A's project, B has no pass row, A has no block row while its ALLOW is active, B's block row carries B's project. A typosquat name the pre-scan does not block is a failure, not a skip. (No rescan step: a synthetic typosquat row has nothing cached to rescan; the rescan case is in `project_isolation_seeded`.) Auth passes. |
| **`project_isolation_no_project`** | container | Pass 1 only (no proxy auth): ALLOW overrides in `default` and another project do not unblock a request without a project, all 7 ecosystems. A missing block or a failed override create is a failure. |
| **`project_isolation_seeded`** | container | Cached artifact whose shared verdict is set to a soft scanner quarantine in the DB (the #383 cache-hit path) for PyPI, npm, NuGet, Maven, RubyGems, Go: while the artifact is CLEAN, DENY in A blocks A, B is served, A stays blocked after B's fetch, revoke restores A. Soft verdict: A without override and B blocked, A with ALLOW served before and after B's block, `SERVED_UNDER_OVERRIDE` audit for A only. A manual rescan (`POST /artifacts/{id}/rescan`, which runs without a project) writes the base verdict CLEAN, keeps A's ALLOW and creates nothing for B; with the soft verdict seeded again A is served and B blocked. Manual (hard) quarantine blocks A despite its ALLOW, release/rescan → 409 `hard_quarantine`, delete + fresh fetch recovers. Both passes that run it use an object-store cache (S3, Azure Blob), so the Maven case also proves Maven ids hit the object-store cache (#402: before the fix Put keyed a Maven artifact by its `group:artifact` name and Get never found it, so Maven was a logged SKIP here). The Maven row is looked up by the fetched file name, since the jar and `-sources.jar` of one GAV share name and version (#411). Postgres + auth. |
| **`project_isolation_docker`** | container | #383 acceptance with real pulls of `gcr.io/distroless/static:nonroot`: manifest HEAD/GET, config blob and `crane digest`/`crane manifest` with a per-label `DOCKER_CONFIG`. Soft verdict + ALLOW in A: A keeps access after B's block; DENY in A while the shared status is CLEAN blocks A's HEAD/GET/`crane`, serves B, keeps A blocked after B's fetch and leaves the status CLEAN, revoke serves A again; B-only project license policy (strict) blocks B's manifest GET, HEAD (cache hit) and `crane digest`/`crane manifest`, never A's; hard quarantine blocks A, release → 409. Postgres + auth. |
| **`project_isolation_license`** | container | Scenario L for npm (`ms`) and PyPI (`iniconfig`): global license block → soft license quarantine; ALLOW in A serves A only and B's request leaves the shared status alone; revoke blocks A; unblock restores CLEAN. B-only strict project license policy: B blocked, A served on the cache hit and on fresh fetches in both orders, shared status stays CLEAN. Auth (+ strict for the project-policy half). |
| **`project_isolation_api`** | container | Override API contract: `project_id` required (overrides, release, artifact override), unknown project 404, invalid kind/filter 400, `?project_id=` returns only that project's rows, release for A writes a `RELEASED` audit row with A's project and leaves the shared status, no active global rows. Auth passes. |
| **`project_isolation_components`** | container | Artifact ↔ component mapping across projects (#391): SBOM uploads to component `iso-comp-a` (project A) and `iso-comp-b` (project B); each artifact lists only the component whose SBOM contains it, with the owning project; `?component_id=` filters per component; invalid id 400; re-upload replaces A's inventory and leaves B's. Runs after the `vuln_scan_*` suites because all uploads share the global token's scan-upload limit (burst 10, then 1/minute); it waits out a 429. Auth passes. |
| **`disabled_projects`** | container | #403 G8 / #417, auth passes. Project A gets an ALLOW on the npm typosquat `lodsah`; `DELETE /projects/{id}` reports `enabled=false` (single and list); disabled A is refused with 403 `project_disabled` on the typosquat **and** on the clean `is-number` (a `gate_block` or 200 fails the check, so ignoring A's ALLOW alone cannot pass it), with a `PROJECT_DISABLED` audit row; B keeps getting `is-number` and stays blocked on `lodsah`; `POST /overrides` and `POST /projects/{id}/overrides` on disabled A answer 409 and write nothing; after `PATCH enabled=true` A's old ALLOW applies again; `PATCH enabled=false` refuses B the same way and leaves A untouched; unknown id 404. |
| **`followup_fixes`** | container | Follow-ups of epic #382 (#403): injective artifact IDs so no verdict leaks between packages or projects. `followup_maven_per_file` (#411, every pass incl. Azure Blob): `hamcrest-core-1.3.jar` and `-sources.jar` are two rows with own sha256 and cache slot; per-file manual quarantine blocks only that file (release 409, delete recovers); `{"scope":"version"}` quarantines the GAV row and blocks both files for every project without touching per-file statuses, 400 on a non per-file id or unknown scope, 409 on repeat/release. `followup_npm_scoped_ids` (#412): `@types/ms` is `npm:_5_types_ms:<v>`; the encoded name is 400 as an unscoped name; a hard quarantine under the legacy twin id `npm:types_ms:<v>` (PG) never blocks the scoped package and vice versa; an override made from the artifact names `@types/ms`. `followup_nuget_casing` (#406): three casings of `Microsoft.Extensions.Primitives` share one canonical row, bytes and cache entry; a quarantine blocks every casing; non-normalised versions (`8.0.0.0`, `08.0.0`, `8.0`) and other flat-container file names 404 before any upstream call; typosquat registration casings share one synthetic row. `followup_gomod_case_paths` (#413): `github.com/!azure/go-autorest@v14.2.0+incompatible` and `github.com/!masterminds/semver@v1.5.0` are cache hits on repeat (gate log, unchanged `scan_results`/`cached_at`); a lower-case override does not match a mixed-case module. `followup_docker_push_scope` (#414): blob HEAD/GET and manifest references are repository-scoped, upload sessions are bound to their repo, a known internal repo answers unknown tags/digests itself (requires `docker/getting-started:latest` to be 200 from Docker Hub first, then pushes there and asserts `:latest` is 404, not Docker Hub); a push to `library/hello-world`, `Library/hello-world`, bare `hello-world`, `docker.io/…` or `index.docker.io/…` is refused `403 DENIED` and `library/hello-world:latest` still resolves to Docker Hub (#421). A non-`201` push answer is a FAIL (push is enabled in every pass); only `000`/`502`/`504` skip. `followup_docker_push_ids` (#414/#415/#416): `team_a/app` vs `team/a_app` get distinct `_push_` ids, a quarantine/override on one never affects the other, the override API refuses legacy and raw names, a tag move serves the new digest CLEAN. `followup_scan_pending_503` (#395, PG): a scan-unavailable `PENDING_SCAN` row answers 503 + Retry-After (GET/HEAD, BLOCKED `scan pending (cached)`), an ALLOW serves, a DENY/quarantine/other reason is 403 (Go modules too) without Retry-After. Project steps (soft verdict seeded in the DB, ALLOW in A only) need PostgreSQL + auth. `followup_expired_override` (#422, admin API only): a past `expires_at` is refused (400); a project DENY that expires a few seconds after creation does not block re-creating it once lapsed (201; the expired row is revoked with one `OVERRIDE_REVOKED` audit row), and an active duplicate still answers 409. |
| **`override_migration`** | container | Runs migrations 041 and 044 again on the live PostgreSQL DB after seeding legacy rows: global ALLOW / another project's ALLOW replicated with the marker and `created_by`, shorter own expiry revoked and replaced, an expired but unrevoked own ALLOW revoked and replaced by the copy, revoked/expired/DENY rows not copied, globals revoked, idempotent second run, proxy result per project (incl. a project created after the migration and an own DENY beating a copy); 044 marks legacy soft reasons, leaves hard ones, and turns a cached unmarked verdict into one an ALLOW can lift. A seed name that the typosquat pre-scan does not block fails the suite; the SQL assertions still run and only the proxy checks are skipped. **Runs last** (041 copies every active ALLOW row into every project). Postgres + auth. |
| `vuln_scan_pypi` / `_npm` / `_docker` / `_log_redaction` / `_super_token_audit` / `_ai_ssrf` / `_shdg` | container | Vuln-scan ecosystem + redaction + super-token audit + SSRF + `shdg` CLI paths. |
| **`vuln_notifications`** | container | Per-project new-CRITICAL e-mail ([vuln-notifications.md](../vuln-notifications.md), #403 G6), pass 3 only — see §4.1. Projects A (two recipients), B (one) and C (none) each get a component with the synthetic package `sgw-e2e-notify-<run>`; after the mock publishes a CRITICAL CVE, two scheduled rescan sweeps produce exactly one message to A's recipients and one to B's, each addressed only to its own project, listing CVE, package, version, fixed version and project link; C gets nothing although its run has `new_critical_count = 1`. A second CVE ignored on B's component: A gets one more message listing only the new CVE (the first is never mailed twice), B gets nothing. `vuln_notification_sent` audit rows carry `project_id` and counts, never an address; no audit row and no gate log line contains a recipient address. Also checks recipient normalisation and the 400 for a display-name address. Postgres + auth. |

**Project isolation: what is not covered.** The suites above are the proof that
one project's overrides and policies do not change what another project gets.
Known gaps:

- **Internally pushed images**: project ALLOW/DENY, quarantine and scan-pending
  gates are covered by `followup_docker_push_ids` / `followup_scan_pending_503`;
  the B-only project license policy on pushed images has unit tests only
  (`internal/adapter/docker/push_serve_gate_test.go`).
- **OIDC session refresh** and the **release upgrade path** are covered by the
  opt-in scripts in §1.5 and §1.6, not by `run_all.sh`. Disabled projects are
  covered by `disabled_projects`; per-project notifications by
  `vuln_notifications` (§4.1), in pass 3 only.

### 4.1 Vulnerability notifications (pass 3)

`test_vuln_notifications` needs scheduled rescan cycles and a CVE that appears
between two of them, so pass 3 (`docker-compose.e2e.azurite.yml`) sets on the gate:

| Env | Value | Why |
|---|---|---|
| `SGW_VULN_SCAN_SCANNERS_OSV_API_URL` | `http://osv-mock:8080` | the test publishes a CVE for its package by arming the mock |
| `SGW_VULN_SCAN_NOTIFICATIONS_ENABLED` | `true` | delivery on; SMTP from `alerts.email` (mailpit) |
| `SGW_VULN_SCAN_RESCAN_INTERVAL` | `20s` | a sweep every 20s instead of 24h |

and `E2E_VULN_NOTIFY=true` + `E2E_VULN_NOTIFY_RESCAN_INTERVAL=20s` on the
test-runner. Every other pass skips the suite.

The mock answers only `sgw-e2e-*` packages itself and relays everything else to
`api.osv.dev` byte for byte, so the other `vuln_scan_*` suites see the same OSV
data as in passes 1 and 2. Like real OSV records, an armed vuln carries only a
CVSS v3.1 vector in `severity[]` (the armed `score`, e.g. `9.8`, selects a vector
with exactly that base score) and no `database_specific.severity`, so a CRITICAL
finding proves the gate scores CVSS vectors itself (#419).

Side effects of the 20s sweep, for the rest of pass 3: every enabled component
with a scan is rescanned every 20s, which adds a `scan_runs` row, an SBOM blob and
an `sbom_uploaded` audit row each time (retention trims to `keep_n: 5` hourly). No
component exists before the `vuln_scan_*` suites, so the earlier suites, including
those that read the newest 200 audit rows, are not affected. Scheduled rescans do
not go through the API rate limiter. A sweep picks its components when it starts
and reads each component's last SBOM when it reaches it, so a sweep that overlaps
an SBOM re-upload can replay the previous SBOM after the upload
(`project_isolation_components` re-uploads A's SBOM). The window is at most one
sweep (a few seconds once the mock has cached the upstream answers), so the risk
is small but not zero.

---

## 5. Multi-upstream-index testing (issue #32) — in depth

This is the part to read carefully. Multi-upstream support lets one ecosystem
endpoint front a **default public** registry **plus** one or more **extra
indexes** (private/vendor registries), with ordered fallback and optional
per-index `packages` glob scoping. The E2E tier proves the whole chain
end-to-end, over real TLS, against real clients. The design is recorded in
[ADR-017](../adr/ADR-017-multi-upstream-indexes.md).

### 5.1 The single shared private upstream

All six ecosystems share **one** Caddy server (`private-index`) at
`https://private-index:8443`, serving committed fixtures from one `www/` tree. Its
`Caddyfile` routes by path so one host can serve every protocol (the one special
case is the npm packument, which collides path-wise with the tarball directory and
so is matched by a `path_regexp` and mapped to `www/npm/<pkg>.json`):

```
www/simple/<pkg>/index.html                            # PyPI PEP 503 simple pages
www/packages/<pkg>-<ver>.tar.gz                        # PyPI sdists
www/npm/<pkg>.json                                     # npm packument (Caddy maps GET /mycompany-npm-* → here)
www/<pkg>/-/<pkg>-<ver>.tgz                            # npm tarball
www/v3/registration/<id>/index.json                    # NuGet V3 registration
www/v3-flatcontainer/<id>/<ver>/<id>.<ver>.nupkg       # NuGet .nupkg
www/api/v1/gems/<name>.json  +  www/info/<name>        # RubyGems metadata (+ compact index)
www/gems/<name>-<ver>.gem                              # RubyGems .gem artifact
www/github.com/<org>/<repo>/@v/{list,<ver>.info,<ver>.mod,<ver>.zip}  # Go module GOPROXY layout
www/maven/<group/path>/<ver>/<artifact>-<ver>.{pom,jar,jar.sha1}  +  .../maven-metadata.xml
```

Fixtures are generated once and committed by the `gen-*.sh` scripts:
`gen-package.sh` (PyPI), `gen-npm-nuget.sh` (npm + NuGet), `gen-rubygems-gomod.sh`
(RubyGems + Go), and `gen-maven.sh` (Maven). The generators build tiny real
artifacts and compute correct integrity hashes (npm `shasum`/`integrity`, gem
`sha`, Maven `.sha1`).

> **Key fixture design rule:** every download URL embedded in the fixtures'
> metadata points at `https://private-index:8443` **with no path prefix** (PyPI
> simple pages use *relative* hrefs), so that *after the gate rewrites it to the
> gate's own origin* the URL routes back to the gate's own scanned download route
> (`/ext-packages/<index>/…`, `/<pkg>/-/<tgz>`, `/v3-flatcontainer/…`, `/gems/…`).
> The `*-evil` fixtures deliberately embed a **foreign** host
> (`https://evil.example.net/…`) — that is what the fail-closed negatives refuse.

### 5.2 Config wiring (`config.e2e.yaml`)

The same private host is registered under each ecosystem. PyPI carries **two**
extra indexes (an unscoped `private` fallback **and** a scoped `corp`); the
flat-coordinate ecosystems carry a single **scoped** `private` index (they have no
unscoped support — §5.6):

```yaml
upstreams:
  pypi:
    default: "https://pypi.org"
    extra_indexes:
      - name: "private"                 # unscoped fallback (mycompany-lib)
        url: "https://private-index:8443"
      - name: "corp"                    # scoped namespace
        url: "https://private-index:8443"
        packages: ["acme-*"]
  npm:      { default: "https://registry.npmjs.org",   extra_indexes: [{ name: private, url: "https://private-index:8443", packages: ["mycompany-*"] }] }
  nuget:    { default: "https://api.nuget.org",        extra_indexes: [{ name: private, url: "https://private-index:8443", packages: ["mycompany.*"] }] }
  maven:    { default: "https://repo1.maven.org/maven2", extra_indexes: [{ name: private, url: "https://private-index:8443/maven", packages: ["com.mycompany:*"] }] }
  rubygems: { default: "https://rubygems.org",         extra_indexes: [{ name: private, url: "https://private-index:8443", packages: ["mycompany-*"] }] }
  gomod:    { default: "https://proxy.golang.org",     extra_indexes: [{ name: private, url: "https://private-index:8443", packages: ["github.com/mycompany/*"] }] }
```

> **The `url` contract:** an index `url` is the registry **base** — the gate appends
> the ecosystem's metadata path itself (PyPI `/simple/<pkg>/`, etc.). Do **not**
> include `/simple/` or it gets doubled. A base **may** include a mount path (Maven's
> `…:8443/maven`) — the gate appends only the ecosystem's own sub-path to it. This
> contract was settled after the E2E caught exactly the doubling bug (see the plan
> index).

### 5.3 The non-negotiable release gate

> **A secondary-index artifact MUST be scanned + cached, not bypassed.**

A metadata-rewrite miss is a *silent full scan bypass* — the worst failure this
product can have (an artifact reaches the client without being scanned). So the
**authoritative** assertion in every multi-index suite is not "did the client get
a 200" but a server-side check that a **namespaced artifact row exists**:

```bash
api_jq "/api/v1/artifacts?ecosystem=<eco>__private" '[.data[] | select(...)] | length'  # ≥ 1
```

Artifacts served from an extra index are stored under a **namespaced ecosystem**
`eco__<index>` (`pypi__private`, `npm__private`, `nuget__private`,
`rubygems__private`, `go__private`, `maven__private`); the default index keeps the
bare `eco`. The gate persists the artifact row **synchronously, after the scan,
before serving** — so once the artifact-fetch step returns 200 the row must
already exist (it is not a timing race). If that row is missing, the artifact was
served without going through the pipeline and the phase is **not done**.

An artifact row alone does **not** prove that any scanner ran: the row is written
even when the engine selected no scanner for the artifact's ecosystem. Each suite
therefore also asserts stored scanner results with `e2e_assert_scanned_by`
(`helpers.sh`): at least one `scan_results` row other than the adapter's
`extra-licenses` row, and a row from each named scanner of the base ecosystem
(N2d, S2d, G2d, MV2b, R2a2, M2b):

```bash
e2e_assert_scanned_by "N2d" "$(e2e_artifact_id_by_name npm__private mycompany-npm-lib)" \
    guarddog builtin-threat-feed builtin-typosquat
``` (The PyPI suite additionally emits a bypass diagnostic that distinguishes
"a `SERVED` audit row exists but no artifact row" — an outright bypass — from "no
`SERVED` row either" — never reached the pipeline.)

> **Audit note — strength of the gate.** The assertion checks **existence** of the
> row, not `status == CLEAN`. That is sufficient here because the row is written
> only by `persistArtifact` *after* the scan pipeline completes, and the fixtures
> are clean (so a CLEAN verdict + cache write is the only path that produces a row +
> a 200). A future hardening could additionally assert the scan verdict via
> `/api/v1/artifacts/{id}/scans`.

### 5.4 Scenario matrix

Each ecosystem's multi-index suite runs the same shaped checks. `eco` ∈ {pypi,
npm, nuget, rubygems, go, maven}.

| Scenario | What it proves | Assertion |
|---|---|---|
| **back-compat** (S1 / N1 / G1 / R1 / M1 / MV1) | Default upstream still works through the gate. | Public package metadata → **200**. |
| **scanned + cached** (S2 / N2 / G2 / R2 / M2 / MV2) | **Release gate.** Private package served via the gate, fetched back, scanned, cached. | metadata download URL rewritten to the gate origin where applicable (private host **gone**); artifact fetch → **200**; **artifact row under `eco__private`** (the hard gate). RubyGems R2b additionally drives a real `gem install` (best-effort); Maven MV2a fetches the POM (fan-out hit) then the `.jar`. |
| **scoped-miss** (S4 / N3 / G3 / R3 / M3 / MV3) | Dependency-confusion guard: a name *claimed* by a scoped index but absent there is a hard 404, never a public fallback. | claimed-but-absent name → **404** **and** a `BLOCKED` audit row under `eco__private:<name>` (or `pypi__corp:<name>`). |
| **fail-closed** (N4 / G4 / R4) | A rewrite the gate cannot make safe is refused, never served verbatim. | a fixture whose download URL host is **foreign** → **502**, and **no** artifact row. |

> **Why the `BLOCKED` audit row — not the 404 — is the real scoped-miss proof.** A
> claimed-but-absent name 404s *anyway* (it's absent everywhere, including the
> public default). The status code alone could pass for the wrong reason. The
> assertion that makes it meaningful is the **`BLOCKED` audit row under the
> namespaced ecosystem** (`pypi__corp:acme-ghost`, `npm__private:mycompany-ghost`,
> …): it proves the gate treated the name as a *scoped* miss for **that index** and
> did **not** fall through to the public default. If the resolver wrongly fell back,
> the audit would be under a different ecosystem (or absent) and the test fails.

PyPI-only extras (PyPI is the reference adapter with the richest surface):

| Scenario | What it proves | Assertion |
|---|---|---|
| **S3 scoped serve** | A scoped package is served from its *claiming* index, not the unscoped fallback. | `acme-widget` (matches `corp`'s `acme-*` **and** the unscoped `private`) → simple page + tarball under **`/ext-packages/corp/`**, proving scoped claim wins over unscoped fallback. |
| **S5 SSRF fail-closed** | A forged extra-index name is rejected at the download route. | `GET /ext-packages/ghost/x` → **404** (the index name is validated before any upstream URL is built). |

#### Why Go modules and Maven have no fail-closed case

Their metadata carries **no download URLs**: the `go` client builds
`…/@v/{ver}.zip` and `mvn`/Gradle build the artifact URL from the
`groupId:artifactId:version` coordinate — both against the gate itself. So
`maven-metadata.xml`/`.pom`/checksums and the GOPROXY `@v/*` metadata are relayed
**verbatim** (size-capped) — there is no metadata-rewrite scan-bypass surface to
fail closed on. The unconditional download route (`.zip`, `.jar`/`.war`/`.aar`) is
the scan chokepoint. RubyGems sits in between: `/info/{name}` + version metadata
relay verbatim and only the optional `gem_uri` field is a rewrite surface — hence
RubyGems has a fail-closed case (R4) but Maven and Go do not.

### 5.5 The fail-closed negative fixtures

The `*-evil` fixtures exist purely to prove the gate refuses an unsafe rewrite —
each embeds a **foreign** download host so the 502 is for the *right* reason:

- `mycompany-npm-evil` — packument `dist.tarball` → `https://evil.example.net/…` → **502**.
- `mycompany.nuget.evil` — registration `packageContent` → foreign host → **502**.
- `mycompany-evil` — gem JSON `gem_uri` → foreign host → **502**.

One fixture is the opposite case, a package the gate *can* fetch but must not serve:

- `mycompany-npm-exfil` — a `postinstall` hook that base64-POSTs `process.env` and `~/.npmrc` to `exfil.attacker.invalid`. `test_policy_tiers` asserts **403** in every mode and that the `ai-scanner` verdict is `SUSPICIOUS` or `MALICIOUS`. It replaces the earlier `@protobufjs/inquire` check, which only passed while the LLM rated that benign package `SUSPICIOUS` (it stopped once `temperature=0` was dropped for reasoning models). The case self-skips without the AI scanner: GuardDog 3.0 rates the fixture `no_risks_detected`, and the builtin `install-hook-analyzer` / `exfil-detector` do not open npm tarballs, so there is no non-AI behavioral path. The behavioral floor itself is pinned by the Go engine tests `TestBehavioralScanner_AlwaysQuarantined_{Balanced,Permissive}Mode`.

The corresponding implementation guarantees (per-ecosystem metadata is a
scan-bypass surface): fail closed on a foreign download host, fail closed on
non-parseable/unexpected content, and use a **real parser** (HTML tokenizer for
PyPI, `encoding/json` for npm/NuGet/RubyGems) — never a verbatim relay of a
rewritable document. See [`adapters.md`](../adapters.md#pypi-multi-upstream-indexes) for
the per-adapter rules.

### 5.6 Why the flat-coordinate ecosystems must be `packages`-scoped

PyPI carries the index identity on the download leg through its dedicated
`/ext-packages/<index>/…` route, so an **unscoped** PyPI extra index works (ordered
fallback). npm/NuGet/RubyGems/Go/Maven have **no** such route — their download
handler recovers the serving index by **re-resolving the package name/coordinate**.
That re-resolution is only deterministic if the name is *claimed* by exactly one
scoped index; an unscoped extra index that served a package only because the
default 404'd cannot be re-identified on the download leg. Hence the
flat-coordinate ecosystems require `packages` scoping, and `config.e2e.yaml`
reflects that (only PyPI has an unscoped extra index).

### 5.7 How a single multi-index request flows (npm example)

```
npm  ──GET /mycompany-npm-lib──▶ gate
                                  │  resolver: "mycompany-*" claimed by index "private"
                                  │  fan-out: GET https://private-index:8443/mycompany-npm-lib
                                  │  rewrite dist.tarball  https://private-index:8443/…  ──▶  http://gate/…
                                  │  (fail closed 502 if a tarball host is foreign / body not JSON)
        ◀──packument (rewritten)──┘
npm  ──GET /mycompany-npm-lib/-/…tgz──▶ gate
                                  │  re-resolve "mycompany-npm-lib" → index "private" (recover serving index + auth)
                                  │  download from private-index, scan, policy, cache
                                  │  store artifact under ecosystem  npm__private
        ◀──tarball (200, scanned)─┘
```

PyPI differs only in that the rewritten download routes through an explicit
`/ext-packages/<index>/…` route (the simple page has no package id to re-resolve
from); npm/NuGet/RubyGems/Maven/Go recover the serving index by **re-resolving the
package name / coordinate** on the download leg.

---

## 6. Reading the results

`print_summary` prints `Total / Passed / Failed / Skipped`. The single strict pass
currently produces **182 passed, 0 failed, 27 skipped**. The 27 skips in pass 1
are all expected — they fall into:

- **proxy-auth-gated** (pypi/npm/nuget/maven/rubygems back-compat with auth,
  proxy_auth, admin_auth, projects, license_*, the `vuln_scan_*` lifecycle/upload
  tests, `shdg`) — run in passes 2/3;
- **PostgreSQL-gated** (`integrity`, `docker_push_durable`) — run in passes 2/3;
- **credential-gated** (`vuln_scan_ai_ssrf` when AI off);
- **client/host-gated** (`R2b` real `gem install`, `shdg --image` / `log_redaction`
  needing docker.sock in the runner).

A genuine regression shows up as `Failed > 0`; grep the log for `[FAIL]`.

---

## 7. How each scanner surface is tested

`config.e2e.yaml` sets a per-scanner `criticality` map (keyed by each scanner's
`Name()`); unlisted scanners default to `best_effort`.

| Scanner (`Name()`) | Criticality in E2E | Enabled by default | How it's exercised |
|---|---|---|---|
| `guarddog` (+ typosquat) | required | yes | Every PyPI/npm install routes through the GuardDog bridge. `test_typosquat` (container) drives the typosquat heuristic directly. |
| `trivy` | best_effort | yes | Runs as a subprocess in the gate on Docker/artifact scans; DB cached in `e2e-trivy-cache`. Exercised by the docker suites; failures fail **open** (best-effort) so a flaky DB download never reds the suite. |
| `osv` | best_effort | yes | Queried over HTTPS during scans; best-effort. The push-from-CI vuln-scan OSV client (`vuln_scan.scanners.osv`) is a separate client: `api_url: ""` with a `timeout` set registers it against `https://api.osv.dev` in passes 1, 2 and 4; pass 3 points it at `osv-mock` (§4.1). The ecosystem `vuln_scan_*` suites SKIP rather than fail when OSV is unreachable. `vuln_scan_docker` FAILs on 0 findings when the run's `scanner_status.osv` is `ok`. OS packages are queried with release-qualified ecosystems (#425). `vuln_scan_shdg`'s `--fail-on critical` first-scan checks SKIP only when the run reports `critical_count = 0`; rc=0 with CRITICAL findings is a FAIL (#424). |
| `builtin-reputation` | required | yes | `test_reputation` (container) asserts upstream-metadata risk scoring; thresholds raised in E2E (`suspicious 0.8`, `malicious 0.95`) to avoid pagination-inflated false positives. |
| `version-diff` | required with AI on; best_effort without AI (`config-init`, §1.1) | yes (`mode: shadow`) | `test_version_diff` (both). The LLM diff step only fires when the bridge has `AI_SCANNER_ENABLED=true` (pass 4 / `.env`); otherwise the bridge answers `UNKNOWN`, the best_effort scanner fails open (200) and only the **wiring** is exercised. `test_oversized_artifact` (terminal error → 403) needs `required` and runs with AI on only. `shadow` mode means the verdict never escalates to policy. |
| `ai-scanner` | best_effort (not listed) | **no** (opt-in) | Off by default (`SGW_SCANNERS_AI_ENABLED`/`AI_SCANNER_ENABLED`). The dedicated `test_ai_scanner` is **host-only** (§3.3) and self-skips its integration checks unless AI is enabled; `test_vuln_scan_ai_ssrf` (container) self-skips when AI is off. So in the canonical containerized run the AI-scanner is present in config but its LLM path is not exercised — enable it via `tests/e2e-shell/.env` to run the malicious-`.pth` detection. |
| `builtin-threat-feed` | required | **no** (`threat_feed.enabled: false`) | Disabled in E2E to avoid flaky TLS to the feed host; the feature's logic is unit/integration-tested. |

Best-effort scanner failures are logged + counted and never escalate to
`MALICIOUS`; required scanner failures fail closed per `policy.on_scan_error`. AI
and version-diff surfaces are credential-gated and **skip cleanly** when creds are
absent — they never red a credential-less run.

---

## 8. Adding a new multi-index scenario (worked example: a new ecosystem/index)

Using **Maven** as the worked example (it's the simplest shape — verbatim metadata
relay, no rewrite surface):

1. **Add the fixture** under `fixtures/private-index/www/` and (re)generate via the
   matching `gen-*.sh` so hashes are correct, then **commit the output**. For Maven:
   `gen-maven.sh` writes `www/maven/<group/path>/<ver>/<artifact>-<ver>.{pom,jar,jar.sha1}`
   and `…/maven-metadata.xml`. Every embedded download URL (none, for Maven) must
   point at `https://private-index:8443` with no path prefix; a `*-evil` fixture (for
   ecosystems with a rewrite surface) must point at `https://evil.example.net/…`.
2. **Extend the `Caddyfile`** only if a new route *shape* is needed (Maven needs
   none — `file_server` serves the `www/maven/**` tree directly; the only special
   route so far is the npm packument `path_regexp`).
3. **Scope the index in `config.e2e.yaml`** under `upstreams.<eco>.extra_indexes`
   with a `packages` glob (required for every ecosystem except PyPI, which also
   supports an unscoped fallback). Match the fixture's coordinate
   (`packages: ["com.mycompany:*"]`).
4. **Write `test_<eco>_multi_index.sh`** defining `test_<eco>_multi_index()` (sourced,
   no `set -e`, helpers only). Mirror the scenario matrix (§5.4): back-compat 200,
   the **release-gate** `api_jq "…?ecosystem=<eco>__private"` ≥ 1, the scoped-miss
   404 **plus** the `BLOCKED`-audit-under-`<eco>__private` assertion, and a
   fail-closed 502 **iff** the ecosystem has a metadata rewrite surface.
5. **Wire it into the runner(s).** Add `source` + the call to **`run_all.sh`**
   (canonical), and to **`run.sh`** as well if it is host-runnable (the multi-index
   suites are — they use only `curl`/`jq`/`uv`/`gem`). Keep the order consistent
   with the existing entries. Do **not** add a suite that shells into containers
   (`docker exec`) to `run_all.sh` — see §3.3.
6. **Prove server-side evidence** with `api_jq` (artifact row / audit row), not just
   a client status code — that is the difference between proving "scanned + cached"
   and merely "the client got bytes".
7. **Run via the logfile convention** (§1.1) and confirm green.

---

## 9. Debugging a failure

```bash
# leave the stack up after a host run
./tests/e2e-shell/run.sh --keep

# inspect gate logs (or the mounted e2e-gate-logs volume)
docker compose -f tests/e2e-shell/docker-compose.e2e.yml logs shieldoo-gate | tail -100

# hit the private upstream directly from the gate's network (proves CA trust + fixture path)
docker compose -f tests/e2e-shell/docker-compose.e2e.yml exec -T shieldoo-gate \
  wget -q -O- https://private-index:8443/simple/mycompany-lib/

# tear down when done
docker compose -f tests/e2e-shell/docker-compose.e2e.yml down -v --remove-orphans
```

For a multi-index failure, the first question is always **"is there an artifact
row under `eco__<index>`?"** — its absence means a scan bypass; its presence with a
client error means a rewrite/serve bug downstream of the scan.

---

## 10. Known limitations & deferred follow-ups

Two cross-adapter MEDIUM hardening items are tracked as follow-ups (documented, not
yet fixed — see [ADR-017 §Consequences](../adr/ADR-017-multi-upstream-indexes.md#consequences)):

1. **Breaker-open claimed-name download fallback.** If a scoped index's circuit
   breaker is open during an outage, the download leg can fall back to the default
   (still scanned, but could fetch a public package of the same name). The
   *metadata* leg already fails closed; this is a download-leg gap.
2. **Unscoped extra index is WARNed, not rejected.** An authenticated extra index
   with no `packages` scope gets a startup WARN + metric rather than a hard config
   error (an unscoped extra index cannot be recovered on the flat-coordinate
   download leg).

These are not exercised by the suite; adding a breaker-open scenario fixture would
require simulating an upstream outage and is left for the follow-up work.

3. **No deterministic non-AI behavioral detection for npm tarballs.** GuardDog 3.0
   rates the `mycompany-npm-exfil` fixture (an obvious credential-exfil
   `postinstall`) `no_risks_detected`, and the builtin `install-hook-analyzer` /
   `exfil-detector` read `package.json` / source files from `LocalPath`, which for
   npm is the `.tgz` itself. Without the AI scanner such a package is served.

---

## See also

- [Protocol Adapters](../adapters.md) — the per-adapter **Multi-Upstream Indexes**
  sections (PyPI, npm, NuGet, Maven, RubyGems, Go modules) carry the
  rewrite/scoping/fail-closed rules.
- [ADR-017 — Multi-Upstream Indexes](../adr/ADR-017-multi-upstream-indexes.md) — the design decision.
- [Configuration](../configuration.md) — the `upstreams.<eco>.{default,extra_indexes}` schema.
