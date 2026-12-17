# Protocol Adapters

> How Shieldoo Gate proxies package manager protocols, routes requests, and triggers scanning.

## Overview

Each adapter implements the native protocol of a package manager so that **zero client-side changes** are needed beyond pointing the package manager at Shieldoo Gate's URL. Adapters are registered as `http.Handler` implementations, each running on its own port.

All adapters share a common base (`internal/adapter/base.go`) that provides:

- **Input validation** — Package names and versions validated against `^[a-zA-Z0-9._\-]+$`
- **Audit logging** — `WriteAuditLog()` inserts entries into the `audit_log` table
- **Artifact status lookups** — `GetArtifactStatus()` checks the current status before serving
- **Scan result persistence** — `InsertScanResults()` stores scanner output
- **Transactional artifact insertion** — `InsertArtifact()` atomically inserts artifact + status rows
- **Error responses** — `WriteJSONError()` returns structured JSON errors for blocked/quarantined requests

## Common Scan-on-Download Flow

All adapters (except Docker, see below) follow this pattern when a client requests an artifact download:

```
1. Parse package name + version from URL
2. Validate input (reject invalid characters)
3. Compute artifact ID: "{ecosystem}:{name}:{version}"
4. Check artifact_status in DB:
   │
   ├── QUARANTINED → return 403 with JSON error
   ├── PENDING_SCAN, scanner unavailable → return 503 + Retry-After
   ├── CLEAN (cached) → serve from local cache
   └── Not found → continue to step 5
   │
5. Download artifact from upstream registry to temp file
6. Compute SHA-256 hash
7. Call scanEngine.ScanAll() — all scanners run in parallel
8. Call policyEngine.Evaluate() with scan results:
   │
   ├── ALLOW → cache artifact, set status CLEAN, serve to client, log SERVED
   ├── BLOCK → set status QUARANTINED, return 403, log BLOCKED
   └── QUARANTINE → cache artifact, set status QUARANTINED, return 403, log QUARANTINED
   │
9. Persist scan results to scan_results table
```

### Blocked Response Format

When an artifact is blocked or quarantined, the adapter returns HTTP 403 with:

```json
{
  "error": "blocked",
  "artifact": "pypi:litellm:1.82.7",
  "reason": "verdict MALICIOUS meets block threshold"
}
```

The `error` field is `"blocked"` when the policy action is BLOCK, or `"quarantined"` when the action is QUARANTINE.

### Scan-Unavailable Response

A request that cannot get a verdict because a **required** scanner is unavailable is not a block: the adapter answers **`503 Service Unavailable`** with a `Retry-After` header (`policy.retry_after`, default 30s, plus up to 20% jitter) and an `"error": "scanner unavailable"` JSON body. This applies to the fresh pipeline (`policy.on_scan_error: quarantine`, retryable error) and to a **cached** artifact whose shared status is `PENDING_SCAN` with reason `scan pending: required scanner unavailable` (for example, another project pulled it through an ALLOW override during the outage), on every serve path: cache hit, post-lock cache hit, and the Docker manifest `HEAD`. `adapter.WriteQuarantineRefusal` picks the status after `adapter.QuarantineBlocks` refused the request, so the status code never turns a block into a serve. The cached row gets 503 only when all of these hold (`adapter.ScanPendingRefusal`): the row is scan pending, `policy.on_scan_error` is `quarantine` (under `block` the fresh pull answers 403, and so does the cache hit), and the project holds no DENY override (a DENY is a block). Every other refusal, and policy blocks in general, keep `403`, Go modules included. Every adapter writes exactly one `BLOCKED` audit row for each refused cache hit, on the pre-lock cache hit and on the post-lock re-check (`adapter.RefuseCachedHit`; Docker manifest `HEAD` probes are not audited); it says `scan pending (cached)` for a 503 refusal and `quarantined (cached)` otherwise. A hard quarantine refused on a cache miss (`adapter.RefuseHardQuarantine`, before any upstream download) writes a `BLOCKED` row with reason `hard quarantine (cache miss)`. A Maven file refused because its GAV row carries a hard quarantine (legacy GAV row or version-scoped manual quarantine, checked before the per-file lookup and again under the artifact lock, before the download) writes a `BLOCKED` row for the **requested file id** with reason `hard quarantine (GAV)` and `metadata_json` `{"quarantined_artifact_id": "<GAV id>"}`. A `QUARANTINED` row with a NULL or empty `quarantine_reason` (legacy manual quarantine) is a hard quarantine on every path, also for a project with an active ALLOW override: a refusal plus the audit row, never a 503 status read error. Exception: the Docker manifest `HEAD` probe answers 403 without an audit row (the follow-up GET writes it). BLOCKED rows are always written; their Slack/webhook/email alerts are debounced per (artifact, project, reason) and 15 minutes (see [Configuration](configuration.md)). See [Scanner Failure Policy](policy.md#scanner-failure-policy).

### Upstream Metadata Proxy Size Limit

The npm, PyPI, and NuGet adapters proxy package metadata (packuments, simple index, registration pages) from the upstream registry, rewriting absolute URLs so artifact downloads route back through the proxy. These metadata responses are streamed directly to the client and **not cached on disk** — only artifact content (tarballs, wheels, .nupkg) is stored in the cache.

To protect against DoS from a malicious or misbehaving upstream, metadata responses are capped at **200 MB**. If an upstream response exceeds the cap, the proxy returns `502 Bad Gateway` with `upstream metadata exceeds size limit` rather than truncating the body — silent truncation would corrupt JSON/XML and produce confusing client-side parse errors. Large public packuments (e.g. `vite`, `react`, `webpack`) routinely exceed 10 MB; 200 MB leaves substantial headroom.

## PyPI Adapter

| | |
|---|---|
| **Package** | `internal/adapter/pypi/` |
| **Protocol** | [PEP 503](https://peps.python.org/pep-0503/) Simple Repository API |
| **Default port** | 5000 |
| **Default upstream** | `https://pypi.org` |
| **Compatible clients** | `pip`, `uv`, `poetry`, `pdm` |

### Routes

| Method | Path | Description |
|---|---|---|
| `GET` | `/simple/` | Package index — lists all available packages |
| `GET` | `/simple/{package}/` | Package file list — lists available versions and download links |
| `GET` | `/packages/{path...}` | **Download artifact** — triggers scan if not cached |

### How It Works

1. **Index and file list requests** (`/simple/`, `/simple/{package}/`) are proxied directly to PyPI. The response HTML is rewritten to point download URLs at the local proxy instead of `files.pythonhosted.org`.

2. **Download requests** (`/packages/...`) trigger the scan-on-download flow. The adapter extracts the package name and version from the URL path, downloads the `.tar.gz` or `.whl` file from upstream, scans it, and either serves or blocks it.

3. Scanned file types: `.tar.gz`, `.whl`, `.zip` — the built-in PTH Inspector specifically looks for `.pth` files inside wheel archives (the LiteLLM attack vector).

### Package Name Normalization

PyPI distributes the same package under two name forms — the [PEP 503](https://peps.python.org/pep-0503/#normalized-names) canonical form on the simple index (`strawberry-graphql`, hyphens, lowercase) and the [PEP 427](https://peps.python.org/pep-0427/#file-name-convention) wheel-filename form (`strawberry_graphql`, with underscores so the filename can be split on `-`).

Shieldoo Gate stores every PyPI artifact under its **PEP 503 canonical name**. This is the single source of truth used by:

- the artifact ID (`pypi:strawberry-graphql:0.263.0:strawberry_graphql-0.263.0-py3-none-any.whl` — note the canonical name in segment 2 and the wheel filename verbatim in segment 4),
- the admin UI Artifacts table search,
- the static `policy:allowlist` in `config.yaml`,
- entries created in the `policy_overrides` table by the admin API.

The allowlist parser and the override-creation API canonicalize their input, so an admin may write `pypi:strawberry-graphql:==0.263.0` or `pypi:strawberry_graphql:==0.263.0` interchangeably; both round-trip to the canonical form. See [ADR-003](adr/ADR-003-pypi-canonical-package-names.md) for the full rationale.

### PyPI Multi-Upstream Indexes

`upstreams.pypi` accepts the structured `{ default, extra_indexes }` form (a bare
string is equivalent to `{ default }`). PyPI is the **reference adapter** for the
feature — see [ADR-017](adr/ADR-017-multi-upstream-indexes.md), [issue #32](https://github.com/shieldoo/shieldoo-gate/issues/32),
and the [config schema](configuration.md).

- **Resolution.** The simple-page request (`GET /simple/{package}/`) fans out
  across the default + extra indexes in order. A per-index `packages` glob scope
  claims a namespace: a claimed name is queried **only** on the claiming indexes,
  and a claimed-but-absent name is a hard **404** (never a public fallback) — the
  dependency-confusion guard. The scoped-miss is audited as `BLOCKED` under the
  namespaced ecosystem (`pypi__<index>:<name>`). Unlike the other ecosystems, an
  **unscoped** extra index is supported on PyPI: it acts as an ordered fallback
  after the default (see the download route below for why this works for PyPI but
  not the flat-coordinate ecosystems).
- **Download (the `/ext-packages/<index>/` route).** A PEP 503 simple page carries
  no package id the download leg could re-resolve from, so extra-index download
  URLs are rewritten to a dedicated **`GET /ext-packages/{index}/{path...}`** route
  that carries the index identity explicitly. The route validates the index name
  (fail-closed **404** on an unknown/forged name **before** any upstream request —
  the SSRF guard), rejects `..` path traversal, looks up the serving index's base
  URL + `files_host` + auth, then runs the normal download → scan → policy → cache
  flow. Artifacts store under the namespaced ecosystem `pypi__<index>`; the default
  index keeps the bare `pypi` ecosystem and its existing `/packages/{path...}`
  route.
- **Fail-closed rewrite.** The default index keeps its byte-identical legacy regex
  rewrite. Extra-index simple pages are rewritten with a real
  `golang.org/x/net/html` **tokenizer** (never a byte regex over adversarial
  markup): every anchor `href` is rewritten to `/ext-packages/<index>/…`, non-anchor
  tokens are emitted verbatim, and an absolute href to a **foreign host** (not the
  index host or its `files_host`) **fails closed**. PEP 691 JSON is not supported —
  extra indexes are forced to request HTML and any non-HTML 200 response **fails
  closed (502)** rather than be served verbatim (a JSON simple page has no `href=`
  to rewrite, so serving it verbatim would be a silent full scan bypass).
- **`files_host` (PyPI-only).** A PyPI index may serve artifacts from a separate
  file CDN (`files.pythonhosted.org` is the canonical example). `files_host` adds
  that host to the rewrite/SSRF allowlist so its URLs are rewritten to
  `/ext-packages/<index>/…` and downloaded through the gate. This key is **PyPI-only
  and rejected at config load** for every other ecosystem.
- **Auth.** Per-index credentials come from `auth.token_env` only (never the client
  `Authorization`) and are stripped on cross-host/scheme redirects. Whole-index
  enumeration (the root `GET /simple/`) is served from the default only.

### Client Configuration

```bash
# pip
pip config set global.index-url http://shieldoo-gate:5000/simple/

# uv
# uv.toml
[pip]
index-url = "http://shieldoo-gate:5000/simple/"
```

## npm Adapter

| | |
|---|---|
| **Package** | `internal/adapter/npm/` |
| **Protocol** | npm Registry API |
| **Default port** | 4873 |
| **Default upstream** | `https://registry.npmjs.org` |
| **Compatible clients** | `npm`, `yarn`, `pnpm` |

### Routes

| Method | Path | Description |
|---|---|---|
| `GET` | `/{package}` | Package metadata — full package document with all versions |
| `GET` | `/{package}/{version}` | Version metadata — specific version info |
| `GET` | `/{package}/-/{tarball}` | **Download tarball** — triggers scan if not cached |
| `GET` | `/@{scope}/{package}` | Scoped package metadata |
| `GET` | `/@{scope}/{package}/{version}` | Scoped version metadata |
| `GET` | `/@{scope}/{package}/-/{tarball}` | **Scoped tarball download** |

Scoped packages are registered as the three explicit `/@{scope}/...` routes above; a `decodeScopedPath` middleware also handles clients that `%2f`-encode the scope separator (`@scope%2fname`).

### How It Works

1. **Metadata requests** are proxied to the upstream npm registry. The response JSON is rewritten to point tarball URLs at the local proxy.

2. **Tarball downloads** trigger scanning. The adapter extracts the package name (including scoped packages like `@scope/name`) and version from the tarball filename, downloads the `.tgz` file, scans it, and either serves or blocks it.

3. Scoped packages (`@org/package`) are supported via the dedicated `/@{scope}/...` routes plus `%2f`-decoding middleware.

### npm Artifact ID Format

npm artifact IDs are `npm:<name-segment>:<version>` (`npm__<index>:...` for an extra index). The name segment is built by `scanner.EncodeNPMArtifactName` and is collision-free (issue #412):

| Package | Artifact ID |
|---|---|
| `lodash` | `npm:lodash:4.17.21` |
| `foo_bar` | `npm:foo_bar:1.0.0` |
| `@foo/bar` | `npm:_3_foo_bar:1.0.0` |
| `@angular/core` | `npm:_7_angular_core:17.0.0` |

- Unscoped names are used verbatim.
- Scoped names become `_<len(scope)>_<scope>_<name>`. The decimal scope length keeps the boundary unambiguous when the scope or name contains `_` (`@a_b/c` → `_3_a_b_c`, `@a/b_c` → `_1_a_b_c`).
- npm forbids package names starting with `_` or `.`, and the adapter rejects such unscoped names with `400` on every unscoped route. An unscoped request therefore can never address a scoped package's ID, verdict, override or cache entry.
  - **Known limitation:** a private `npm__<index>` registry that accepts unscoped names starting with `_` or `.` (outside npm's naming rules) cannot serve them through the gate. Those requests get `400`.
- The segment contains no `:` or `/` and stays within the cache backends' `[a-zA-Z0-9._-]` charset. Cache keys derive from the artifact ID (`cache.ArtifactKeySegments`), so a scoped tarball gets its own cache entry.
- `artifacts.name` keeps the real package name (`@foo/bar`). Overrides, policy and the UI use that name. `scanner.ArtifactIDPackageName` decodes the segment where only an ID is available (artifact override endpoint, project blocked-attempts fallback).

- A cached blob with no `artifacts` row (for example a leftover under a legacy ID) counts as a cache miss. It is re-fetched, scanned and persisted, not refused with `403 integrity_violation`.
- The typosquat pre-scan writes its synthetic `npm:<segment>:*` row only for an encodable name, and refuses otherwise.

Before this encoding, `@foo/bar` and `foo_bar` shared `npm:foo_bar:<v>`. Data migration `048_npm_scoped_artifact_ids` rewrites existing scoped rows; see [data model](data-model.md#npm-scoped-artifact-ids-migration-048).

### npm Multi-Upstream Indexes

`upstreams.npm` accepts the structured `{ default, extra_indexes }` form (a bare
string is equivalent to `{ default }`). See [issue #32](https://github.com/shieldoo/shieldoo-gate/issues/32)
and the [config schema](configuration.md).

- **Resolution.** The packument request (`GET /{package}`) fans out across the
  default + extra indexes in order. A per-index `packages` glob scope claims a
  namespace: a claimed name is queried **only** on the claiming indexes, and a
  claimed-but-absent name is a hard **404** (never a public fallback) — this
  prevents dependency-confusion. The scoped-miss is audited as `BLOCKED` under the
  namespaced ecosystem.
- **Download.** npm download routes carry the package id, so the serving index is
  recovered by **re-resolving the package name** on the tarball request (no extra
  route). Artifacts are stored under the namespaced ecosystem `npm__<index>`; the
  default index keeps the bare `npm` ecosystem.
- **Fail-closed rewrite.** The default index keeps the byte-identical
  serving-origin string-replace. Extra-index packuments are rewritten by a
  JSON-aware pass that rewrites only `versions.*.dist.tarball` and **fails closed
  (502)** if a tarball host is neither the index host nor its files host, or if the
  packument is not valid JSON — a rewrite miss would be a silent full scan bypass.
- **Auth & limitations.** Per-index credentials come from `auth.token_env` only
  (never the client `Authorization`) and are stripped on cross-host/scheme
  redirects. `files_host` is PyPI-only and is **rejected at config load** for npm.
  The per-version manifest (`/{package}/{version}`) is served from the default
  index only — npm resolves tarball URLs from the full packument, which is
  rewritten. **Extra indexes should be `packages`-scoped:** the download leg
  recovers the serving index by re-resolving the package name, so an *unscoped*
  extra index that serves a package only because the default 404'd cannot be
  re-identified on the download leg. Scoping is also the dependency-confusion-safe
  configuration. NuGet/npm ids are matched case-insensitively, so a glob may be
  written in any case (`MyCompany.*` claims `mycompany.*`).

### Client Configuration

```bash
npm config set registry http://shieldoo-gate:4873/
```

## NuGet Adapter

| | |
|---|---|
| **Package** | `internal/adapter/nuget/` |
| **Protocol** | [NuGet V3 API](https://learn.microsoft.com/en-us/nuget/api/overview) |
| **Default port** | 5001 |
| **Default upstream** | `https://api.nuget.org` |
| **Compatible clients** | `dotnet`, `nuget.exe`, Visual Studio, MSBuild |

### Routes

| Method | Path | Description |
|---|---|---|
| `GET` | `/v3/index.json` | Service index — lists available API resources |
| `GET` | `/v3/registration/{id}/index.json` | Package metadata — registration index, multi-index fan-out entry point (see [NuGet Multi-Upstream Indexes](#nuget-multi-upstream-indexes)) |
| `GET` | `/v3/registration*/…` (any other registration path, e.g. `/v3/registration5-gz-semver2/{id}/index.json`, `…/{id}/page/{lower}/{upper}.json`, `…/{id}/{version}.json`) | Package metadata under the default upstream's own registration hives — index, pages and leaves, upstream URLs rewritten to the proxy |
| `GET` | `/v3-flatcontainer/{id}/{version}/{filename}` | **Download .nupkg** — triggers scan if not cached; 404 unless `filename` is `{id}.{version}.nupkg` and `version` is NuGet-normalised |
| `GET` | `/v3/vulnerabilities/index.json` | Vulnerability index (`VulnerabilityInfo`) — data page URLs rewritten to the proxy |
| `GET` | `/v3/*`, `/v3-index/*`, `/v3-vulnerabilities/*`, `/v3-flatcontainer/*` (paths other than the routes above) | Passthrough for ancillary resources (repository signatures, vulnerability data pages, the flat-container version list `/v3-flatcontainer/{id}/index.json`) — relayed verbatim and unscanned, never a `.nupkg` |

### How It Works

1. **Service index** (`/v3/index.json`) is rewritten to point resource URLs at the local proxy instead of `api.nuget.org`.

2. **Registration requests** are proxied and rewritten similarly. The client takes the registration base from the service index (`RegistrationsBaseUrl`), so against `api.nuget.org` it asks for `/v3/registration5-semver1/…`, `/v3/registration5-gz-semver1/…` or `/v3/registration5-gz-semver2/…` — never for the gate's own `/v3/registration/{id}/index.json` route. A registration index lists its pages, a page its leaves, and every leaf its `packageContent` download, all by absolute upstream URL. The adapter therefore rewrites every document under `/v3/registration*/` (index, pages, leaves) to the proxy origin: sub-pages are fetched through the proxy, and `packageContent` lands on the scanned `/v3-flatcontainer/{id}/{version}/{filename}` route instead of pointing at upstream. The `-gz-` hives are served gzip-encoded by upstream regardless of `Accept-Encoding`; the adapter rewrites the decoded JSON and serves it uncompressed, without the upstream `Content-MD5` / `Accept-Ranges` headers that describe the original bytes. Without the rewrite, a client that reads registration metadata — `dotnet tool restore` / `dotnet tool install`, which resolve the tool version from the registration pages, whereas a plain `dotnet restore` uses only the flat container — connects to `api.nuget.org` directly and fails in an egress-restricted environment (`The SSL connection could not be established` or a similar connection error). The typosquat pre-scan runs on the `/v3/registration/{id}/index.json` route and on every `.nupkg` download, not on these hive paths.

3. **Package downloads** (`/v3-flatcontainer/...`) trigger scanning. The adapter extracts the package ID, version, and filename, downloads the `.nupkg` file, scans it, and either serves or blocks it.

   **Canonical artifact IDs.** NuGet package ids and versions are case-insensitive, so the adapter canonicalises both at the boundary before anything else runs: the id with `scanner.CanonicalPackageName`, the version with `scanner.CanonicalVersion` (lowercase ASCII `A`–`Z` only, also for `nuget__<index>`). `/v3-flatcontainer/Foo.Bar/2.0.0-RC1/Foo.Bar.2.0.0-RC1.nupkg` and the lowercase form therefore share one artifact ID (`nuget:foo.bar:2.0.0-rc1`), one `artifacts` row, one `artifact_status` (so a manual, threat-feed or any other quarantine blocks every spelling), one cache entry and one set of version-scoped overrides. The upstream request uses the canonical flat-container path (`{id}/{version}/{id}.{version}.nupkg`, lowercase, as the NuGet V3 spec defines it), the typosquat pre-scan and its block rows use the canonical id, and `/v3/registration/{id}/index.json` is fetched with the lowercase id.

   The route is strict about what it accepts (fail closed, both answer **404** before any upstream call):
   - **Filename** — only `{id}.{version}.nupkg` (compared case-insensitively). A `.nuspec`, `.snupkg` or a filename naming another id or version is refused instead of being answered with the `.nupkg` bytes.
   - **Normalised version** — `1.0`, `1.0.0.0`, `01.0.0` name the same package as `1.0.0` but would get separate artifact IDs, so a manual quarantine or a version-scoped DENY on `1.0.0` would miss them on an upstream that accepts non-normalised paths (BaGet, Nexus). The version must already be in NuGet normalised form: 3 or 4 numeric parts without leading zeros, a 4th part only when it is not `0`, an optional pre-release label, no build metadata (`+…` is rejected with 400 by the generic version check). NuGet clients always request this form. The `049_nuget_canonical_artifact_ids` data migration (see [Data Model](data-model.md#data_migrations)) folds the case of rows written before this change. It does not rewrite non-normalised versions: such rows keep their legacy ID as history, and the route answers 404 for that version.

4. **Vulnerability audit data** (`NuGetAudit`, enabled by default since .NET 8) also flows through the proxy. The client reads `/v3/vulnerabilities/index.json`, which lists the absolute URLs of the `vulnerability.base.json` / `vulnerability.update.json` data pages. The adapter rewrites those URLs to the proxy origin (same rule as the service index) and relays the pages themselves through the `/v3-vulnerabilities/` passthrough. A build host therefore needs network access to the proxy only — without the rewrite, the client tries to reach `api.nuget.org` directly, so `dotnet restore` in an egress-restricted environment emits warning `NU1900` (*Error occurred while getting package vulnerability data*) and skips the vulnerability audit. `NU1900` is a warning by default: the restore itself still succeeds and fails only when the project treats warnings as errors (`TreatWarningsAsErrors` / `WarningsAsErrors`), so a passing restore does not prove the audit ran.

### NuGet Multi-Upstream Indexes

`upstreams.nuget` accepts the structured `{ default, extra_indexes }` form, with
the same resolution semantics as [npm](#npm-multi-upstream-indexes) (see [issue #32](https://github.com/shieldoo/shieldoo-gate/issues/32)):

- **Resolution.** Per-package **registration** (`/v3/registration/{id}/index.json`)
  fans out across indexes with ordered fallback + `packages` glob scoping; a
  scoped-miss is a hard **404** + namespaced `BLOCKED` audit. The **service index**
  (`/v3/index.json`) is served from the **default** only — it is index-wide, not
  per-package. The registration hives it advertises (`/v3/registration5-*/` on
  nuget.org) are likewise served from the **default** only, with no fan-out.
- **Download.** The flat-container route carries the id, so the serving index is
  recovered by re-resolution; artifacts store under `nuget__<index>`.
- **Fail-closed rewrite.** The default index keeps the byte-identical
  serving-origin rewrite. Extra-index registration documents are rewritten then
  **verified fail-closed (502)**: if any `packageContent` download URL or
  registration sub-page `@id` still points at a foreign host after the rewrite (or
  the body is not valid JSON), the gate refuses to serve — a foreign download URL
  or un-routed pagination page would bypass scanning.
- **Auth & limitations.** Per-index credentials come from `auth.token_env` only
  and are stripped on cross-host/scheme redirects. `files_host` is PyPI-only and
  **rejected at config load** for NuGet. Package ids are matched
  **case-insensitively** (NuGet ids are case-insensitive and clients lowercase
  them), so a glob may be written in any case (`MyCompany.*` claims `mycompany.*`).
  Extra indexes should be `packages`-scoped (download-leg index recovery + the
  dependency-confusion guard both rely on it). A `packageContent` URL must resolve
  to the gate's scanned `/v3-flatcontainer/{id}/{version}/{file}` route or the gate
  refuses (502) — feeds with non-standard download paths are unsupported.

### Client Configuration

```bash
dotnet nuget add source http://shieldoo-gate:5001/v3/index.json --name shieldoo-gate
```

## Docker Adapter

| | |
|---|---|
| **Package** | `internal/adapter/docker/` |
| **Protocol** | [OCI Distribution Spec](https://github.com/opencontainers/distribution-spec) v1.1 |
| **Default port** | 5002 |
| **Default upstream** | `https://registry-1.docker.io` (configurable, multi-registry) |
| **Compatible clients** | `docker`, `podman`, `containerd` |

### Multi-Upstream Routing

The Docker adapter supports pulling from **multiple upstream registries**. The first path segment after `/v2/` determines the target registry:

- If the first segment contains a **dot** (`.`) or **colon** (`:`), it is treated as a registry hostname and matched against the `allowed_registries` allowlist.
- If no dot/colon is found, the request goes to the **default registry** (Docker Hub).
- **Bare image names** (e.g. `nginx`) automatically get `library/` prepended per Docker Hub convention.
- Requests to registries **not in the allowlist** are rejected with HTTP 403.

**Examples:**
| Client Request | Resolved Upstream |
|---|---|
| `docker pull shieldoo:5002/nginx` | Docker Hub → `library/nginx` |
| `docker pull shieldoo:5002/myuser/myapp` | Docker Hub → `myuser/myapp` |
| `docker pull shieldoo:5002/ghcr.io/org/image` | `ghcr.io` → `org/image` |
| `docker pull shieldoo:5002/evil.io/pkg` | **403 Forbidden** (not in allowlist) |

**SECURITY:** Client `Authorization` headers are **never forwarded** to upstream registries. Gate authenticates to each upstream independently using per-registry credentials from config (`auth.token_env` environment variable reference).

**HTTP/2 is required for Docker Hub.** All upstream traffic from the gate goes through `adapter.NewProxyHTTPClient`, which sets `Transport.ForceAttemptHTTP2 = true`. Without that flag, Go's `http.Transport` silently disables HTTP/2 whenever a custom `DialContext` is supplied (per Go's `http.Transport` documentation), and Cloudflare's WAF on `auth.docker.io` rejects Go's HTTP/1.1 client fingerprint with HTTP 403 — breaking every Docker Hub pull. The token-exchange error message also surfaces the upstream response body so the next time a WAF / rate-limit rule kicks in, the rejection reason is visible from logs alone.

### Push Support (Internal Images)

When `push.enabled: true` is set in config, the Docker adapter supports `docker push` for **internal namespaces** (images whose first path segment does not contain a dot or colon and is not `library`). Push to upstream registry namespaces (e.g. `ghcr.io/...`) and to any name a client resolves to a Docker Hub official image is always rejected (see *Internal namespace detection* below).

**Push refusal.** A push to a name that is not an internal push target is refused at every push entry point — blob upload start (`POST /v2/{name}/blobs/uploads/`, including the monolithic `?digest=` and the cross-repository `?mount=` forms), chunk `PATCH`, upload completion `PUT` and manifest `PUT` — with `403` and the distribution-spec error code `DENIED` (`{"errors":[{"code":"DENIED",...}]}`), before any session, blob or repository row is created. No audit row is written (the refusal is a static name check, like the other push refusals). When push is disabled altogether, every write (`POST`/`PATCH`/`PUT` under `/v2/`) answers the same `403 DENIED` (detail `push is not enabled on this proxy`).

**Push flow:**
1. Client initiates blob upload (`POST /v2/{name}/blobs/uploads/`) and receives a session UUID. The session is bound to `{name}`: a `PATCH`/`PUT` of that UUID under another repository's URL answers `404`.
2. Client uploads blob data with digest (`PUT /v2/{name}/blobs/uploads/{uuid}?digest=sha256:...`). The adapter verifies the digest matches the uploaded content and records that the blob was uploaded to this repository (`docker_blob_uploads`).
3. Client pushes the manifest (`PUT /v2/{name}/manifests/{ref}`). Every blob the manifest references (config, layers, child manifests of a manifest list) must have been uploaded to **this** repository; otherwise the push is rejected with `400` and the distribution-spec error code `MANIFEST_BLOB_UNKNOWN` (detail: the first missing digest). A manifest may reference at most 1000 blobs (`400 MANIFEST_INVALID` above that). A `PUT` by digest (`/manifests/sha256:...`) must carry content with exactly that digest (`400 DIGEST_INVALID` otherwise). The adapter then **scans the manifest before returning success** (Security Invariant #2). An allowed manifest is committed in a fail-closed order: with a clean verdict on an existing tag, layer refs → tag → status (until the status is written, the new manifest sits under the previous, possibly blocking, status); for a new tag, refs → status → tag; with a non-clean verdict (pushed through an ALLOW override), status → refs → tag. If any step fails the push answers `500`; a failed tag move leaves the tag on the previous manifest.
   A manifest `PUT` that is rejected (unknown blobs, too many refs, digest mismatch) creates no repository row.
4. If the scan passes policy evaluation, the manifest is stored, the tag is recorded in `docker_tags`, and `201 Created` is returned.
5. If the scan fails, the push is rejected with `403 Forbidden`.

**Repository scope (#414).** The blob store is global and content-addressed, but blob visibility is per repository: blob `HEAD`, manifest references and layer `GET` only see blobs uploaded to (or referenced by a manifest in) the same repository. A digest learned from another team's image cannot be mounted by reference into a different repository. Cross-repository mount (`POST .../blobs/uploads/?mount=...&from=...`) is not implemented: the gate opens a normal upload session, so the client uploads the bytes. Uploading the same bytes again into the target repository makes the layer available there. **Known internal repository.** An internal repository row (`docker_repositories.registry = ''`) is *known* only when it holds content: at least one tag (`docker_tags`), one upload (`docker_blob_uploads`) or one blob ref (`docker_blob_refs`) (`GetKnownInternalRepository`). For a known internal repository, manifest `GET`/`HEAD` and layer `GET` are answered from the internal store and never fall through to the upstream registry: an unknown tag or digest answers `404 MANIFEST_UNKNOWN` (`HEAD`: `404`), an unreferenced blob `404`. For any other push-allowed name — no row, or a row without content — manifest and layer requests resolve upstream as a pull-through. Gates before #414 created an internal row on every manifest `GET` of a push-allowed name; such content-less rows do not count, and data migration `050_docker_internal_artifact_ids` deletes them. Blob `HEAD` on a push-allowed name is always answered internally (`200` only for a blob uploaded to this repository, else `404`), so the push client never skips an upload because the layer exists upstream.

**Upgrade note (#414).** Migration `045_docker_blob_uploads` backfills `docker_blob_uploads` from the existing `docker_blob_refs`: every blob already referenced by a manifest in a repository counts as uploaded there. The backfill trusts those refs; a layer that was mounted into a repository by reference before the upgrade (the pre-#414 hole) stays usable in that repository. To audit, look for blobs whose `docker_blob_uploads` rows exist in several repositories and compare with the pushers you expect; deleting the repository or the row removes it.

**License policy on pushed images.** A push scans only the manifest JSON; no SBOM is produced, so a pushed image carries no license metadata. A project with an allowlist (strict) license policy, or `unknown_action: block`, is therefore refused every pushed image on manifest `HEAD`/`GET` and layer `GET` (`403` / `404`). Use a project ALLOW override for internal images such a project needs.

**Internal namespace detection:**
- Images with a slash where the first segment has no dot/colon are internal (e.g. `myteam/myapp`).
- **The internal namespace overlaps Docker Hub's `org/` namespace.** `grafana/x` is both a push-allowed internal name and the Docker Hub image `docker.io/grafana/x`. Until something is pushed there, pulls of `grafana/x` go to Docker Hub. Once anything is pushed to `grafana/x` (an upload or a tag), the internal repository **shadows** Docker Hub `grafana/x`: every tag of that name, including ones only Docker Hub has, is answered from the internal store (`404` when not pushed). Use a dedicated internal prefix (e.g. `myteam/...`) that is not a Docker Hub organisation you pull from.
- Bare names without a slash (e.g. `nginx`) are NOT pushable (they resolve to Docker Hub `library/nginx`).
- **The `library/` namespace is NOT pushable (#421)**, matched case-insensitively as the first path segment, including nested names (`library/nginx`, `Library/nginx`, `library/a/b`); `myteam/library/x` is an ordinary internal name. `library/<x>` is Docker Hub's official image `<x>`, so an internal repository there would shadow the official image for every client that uses the explicit `library/<x>` form. A namespace that merely starts with `library` (e.g. `libraryteam/app`) is an ordinary internal namespace.
- Registry-prefixed names (e.g. `ghcr.io/user/app`, and the Docker Hub aliases `docker.io/...`, `index.docker.io/...`, `registry-1.docker.io/...`) are NOT pushable.
- **Existing internal `library/` repositories (upgrade, #421).** A gate before #421 accepted pushes to `library/<x>`. Those `docker_repositories`/`docker_tags`/`docker_blob_uploads` rows are kept (no data migration) but are no longer reachable from the proxy: the internal serve path (manifest `GET`/`HEAD`, blob `HEAD`/`GET`, `tags/list`) uses the same push-target check, so every request for `library/<x>` resolves to Docker Hub as a pull-through. The rows stay visible in the admin Docker repositories view as history; to remove them, delete their tags there (or drop the rows in the database), and re-push such images under an internal namespace (e.g. `myteam/<x>`).

**Blob storage:** Pushed blobs and manifests are stored in the configured `cache.backend` (local / S3 / Azure Blob / GCS) under the `docker-push/` key namespace — **not `/tmp`**. Blobs are content-addressed at `docker-push/blobs/{algo}/{hex[:2]}/{hex}`, so the key is the content hash. Path traversal and non-hex digest values are rejected. See [ADR-009](adr/ADR-009-docker-push-durable-storage.md).

- **Enabling push requires a durable backend.** With the `local` backend, `cache.local.path` must be a persistent directory (not `/tmp`); the gate **fails fast at startup** otherwise. Remote backends (S3/Azure/GCS) are always durable.
- **Pushed images survive restarts.** Blob HEAD uses `StatBlob` (size, no download) and layer serving streams via `GetBlobStream` to avoid buffering whole layers in memory.
- **Serve gates (same as pull-through):** every pushed-image manifest `HEAD`/`GET` (by tag or digest) runs the pull-through cache-hit gates for the requesting project: `adapter.QuarantineBlocks` (a hard quarantine blocks every project; a soft quarantine or a `PENDING_SCAN` row waiting for a required scanner blocks unless the project holds an ALLOW override), answered by `WriteQuarantineRefusal` (`403`, or `503` + `Retry-After` for a scanner outage under `on_scan_error: quarantine`), then `CheckCacheHitLicensePolicy` (project DENY override and the project license policy, `403`). A refused manifest `GET` writes a `BLOCKED` audit row.
- **Layer gate:** a pushed layer is servable by digest (`GET`) only if referenced (`docker_blob_refs`) by at least one manifest in this repository that passes the same gates for the requesting project; otherwise `404`. Layers of a quarantined, scan-pending, DENY'd or license-blocked image are not served. The refs of a tag are replaced when the tag moves to a new manifest, so the previous manifest's layers are not served through the new manifest's status. Blob `HEAD` is an existence probe **within the repository** (no bytes delivered): it answers `200` only for a blob uploaded to this repository (`docker_blob_uploads`), else `404`. It does not apply the project serve gates — the push client stats every blob right after uploading it, before any manifest references it, and a re-push of a fixed image must be able to skip a base layer shared with a quarantined sibling. The image name is validated (`validateDockerName`) before the push-allowed branch. On a backend/transport error for a known internal repo the serve path **fails closed** (`503`/`404`) and never falls through to the upstream registry.
- **Manifest `HEAD` is served from the internal store** for push-allowed names (mirrors `GET`): the docker push/pull client issues a manifest `HEAD` existence probe, so an already-pushed image is answered locally and never proxied upstream. For a push-allowed name that misses the internal store (a fresh push target, or a pull-through the gate cannot authenticate to), an upstream `401`/`403` is mapped to **`404`** — the gate never forwards client credentials upstream, so "cannot verify upstream" means "not present here", and the push client proceeds to `PUT`. Genuine upstream `200`/`404` pass through unchanged. (Without this, the manifest `HEAD` leaked an upstream `401` that aborted `docker push`.)
- **Internal manifests resolve by digest as well as by tag** (`HEAD` and `GET`). `docker pull` resolves a tag and then re-fetches/verifies the manifest by digest; the digest path looks the manifest up via `docker_tags.manifest_digest` (a digest is refused if any tag pointing at it is refused by the serve gates) and serves the content-addressed body from the durable store. Without by-digest resolution the pull of a pushed image fell through to upstream and failed.

### Migrating existing push blobs (one-time, on upgrade)

Before this version, pushed blobs were stored in `/tmp/shieldoo-gate-blobs`
(ephemeral). After upgrading, move them to durable storage once:

1. Deploy the new version (new pushes already go to durable storage).
2. Run the one-shot migration (it recomputes each blob's SHA-256 before writing and
   then reclaims `/tmp`):

   ```bash
   docker compose run --rm gate /shieldoo-gate -config /config.yaml -migrate-push-blobs
   ```

   Exit code `0` = all blobs migrated; exit code `1` = some blobs failed
   verification (left in place as `*.corrupt`; inspect the logs).
3. Confirm `/tmp/shieldoo-gate-blobs` is empty. On normal startup the gate logs a
   warning if legacy blobs remain.

Run the migration **before** any restart that would clear `/tmp`.

**Future work:** (1) a local read-through cache for internal pulls to cut backend
latency/egress; (2) blob GC / retention (delete on tag-delete or quarantine purge) —
push blobs currently accumulate in object storage with no lifecycle.

### Tag Listing

`GET /v2/{name}/tags/list` is implemented (OCI Distribution Spec `end-8a`/`end-8b`) so
clients that enumerate tags before resolving a digest work through the gate: `crane ls`,
`skopeo list-tags`, `oras repo tags`, Renovate's Docker datasource — and **Dependabot's
`docker` ecosystem**, which calls tag listing before it compares digests. Without the
endpoint a single gate-backed `FROM` made the whole Dependabot job exit 1, silently
switching off base-image digest updates for every image in that job.

- **Names only.** The response carries tag names — never a manifest or a blob — so the
  endpoint adds no scan-bypass surface. Pulling any listed tag still runs the full
  scan pipeline and still honours quarantine.
- **Per-repository, not index enumeration.** The name resolves through the same
  `RegistryResolver` as manifests and blobs, to exactly one upstream, so nothing is
  merged across registries. [ADR-017](adr/ADR-017-multi-upstream-indexes.md)'s
  "whole-index enumeration is default-only" limitation is about flat-name ecosystems
  (RubyGems `/versions`, the PyPI root `/simple/`) whose entries cannot be attributed
  back to one index; it does not apply here.
- **Internal (pushed) namespaces** are answered from `docker_tags` — there is no upstream
  to ask. A push-allowed name with no internal repository (or no tags yet) falls through
  to the upstream registry, mirroring the manifest/blob serve path; a DB error fails
  closed with `503` rather than reporting a foreign repository's tags under an internal
  name. Internal listings implement `?n=`/`?last=` themselves and emit a `Link` header
  when the page is truncated.
- **The typosquat pre-scan applies**, exactly as on the manifest pull path: a name the
  policy refuses to serve is not enumerable through the gate either (`403`, audited as
  `BLOCKED`), and no upstream request is made. Without this, `crane ls <typo>` reached
  upstream and left no audit trail.
- **Pagination: only `n` and `last` are relayed.** Every other query parameter is dropped
  before the upstream request — a relayed parameter can change what the *upstream*
  resolves (a Distribution registry in pull-through-mirror mode honours `?ns=`, which
  would escape the allowlist decision the resolver just made) and could carry a client
  credential to a third party. `n` must be a non-negative integer or the request is
  rejected with `400` before any upstream call, and the query is length-capped. A query
  can never influence the upstream host or path.
- **The `Link` header is rewritten**, not relayed: upstream returns
  `</v2/{imagePath}/tags/list?…>` (and some registries return an absolute URL), which
  would send a paginating client to the wrong repository through the gate — or straight to
  the upstream registry. The gate re-emits `</v2/{name}/tags/list?n=…&last=…>; rel="next"`
  built from the client-facing name and the two pagination parameters only, and **drops**
  any link that is oversized or does not have the expected `rel="next"` shape (the client
  stops paginating instead of leaving the gate). The upstream's own query parameters and
  attribute tail are never echoed back into the client's next request.
- **Upstream `401`/`403` becomes the gate's own `403`** and the upstream
  `Www-Authenticate` challenge is dropped — relaying it would point the client's
  credentials at the upstream token service. The gate never forwards client credentials
  upstream, so "cannot authenticate to upstream" is reported as denied, not challenged.
  For a **push-allowed** name that missed the internal store it becomes `404` instead
  (same reasoning as the manifest `HEAD` path: the gate cannot serve it anyway, so
  "cannot verify upstream" means "not present here"). Genuine `404 NAME_UNKNOWN` passes
  through unchanged.
- **A `200` body is decoded and re-encoded, not relayed.** The gate parses the upstream
  tag list and emits its own `{"name", "tags"}` JSON with `Content-Type:
  application/json` and `X-Content-Type-Options: nosniff`, so the "names only" property
  is enforced rather than assumed — a hostile or broken upstream cannot deliver arbitrary
  bytes (or a renderable media type such as `text/html`) to a client under the gate's own
  origin. A `200` whose body is not an OCI tag list, or exceeds the 8 MiB cap, **fails
  closed** with `502`. `name` is reported as the client asked for it (`python`, not
  Docker Hub's `library/python`), matching the rewritten `Link` and the internal path.
  Non-`200` error envelopes are relayed, but never under a renderable media type.
- **`HEAD` on `tags/list` is not implemented** (it is not part of the spec) and returns
  `404`.

**Known limitation — internal-namespace shadowing.** `IsPushAllowed` is a *shape* test
(a slash, no dot/colon in the first segment), not a namespace reservation, so
`myteam/app` and `bitnami/nginx` are indistinguishable. A push-allowed name with no
internal repository therefore falls through to the upstream — which is what makes
`bitnami/nginx` (and every other namespaced Docker Hub image) listable at all, but it also
means an internal namespace that has not been pushed to yet can be *listed* from a
same-named public repository. This is the pre-existing pull-path semantics; the tag-list
endpoint makes it enumerable rather than introducing it. Reserving internal namespaces
explicitly in config would be the fix, and needs an ADR (it changes the pull path too).

### Routes

| Method | Path | Description |
|---|---|---|
| `GET` | `/v2/` | Version check — responds locally with `Docker-Distribution-API-Version: registry/2.0` |
| `GET` | `/v2/{name}/manifests/{reference}` | Pull manifest (by tag or digest) — triggers scan pipeline |
| `HEAD` | `/v2/{name}/manifests/{reference}` | Manifest discovery — required by docker daemon before GET. Cached: returns derived headers (digest, content-type, length) with no body; uncached: proxies HEAD upstream. The follow-up GET runs the scan pipeline. Honors quarantine, a project DENY override and, on a cache hit, the project license policy (same 403 as GET). |
| `GET` | `/v2/{name}/blobs/{digest}` | Pull layer blob — proxied to resolved upstream |
| `GET` | `/v2/{name}/tags/list` | List a repository's tags — names only, no manifest or blob is served. Internally-pushed namespaces answer from `docker_tags`; every other name is proxied to the resolved upstream. Supports `?n=`/`?last=` paging. |
| `POST` | `/v2/{name}/blobs/uploads/` | Initiate blob upload (push) — returns 202 with Location header |
| `PUT` | `/v2/{name}/blobs/uploads/{uuid}` | Complete monolithic blob upload with digest verification |
| `PATCH` | `/v2/{name}/blobs/uploads/{uuid}` | Chunked blob upload data (OCI Distribution Spec) |
| `PUT` | `/v2/{name}/manifests/{reference}` | Push manifest — scans before accepting |
| `HEAD` | `/v2/{name}/blobs/{digest}` | Check blob existence (internal or upstream proxy) |

**Manifest Content-Type fidelity.** Cached manifests do not preserve the upstream `Content-Type` header. The adapter reconstructs it by reading the `mediaType` JSON field from the manifest body, so an OCI image index served from cache reports `application/vnd.oci.image.index.v1+json` rather than the older docker v2 type. Without this, the docker daemon parses the body according to the wrong media type and multi-arch pulls fail.

**Upstream status forwarding.** GET and HEAD on a manifest are symmetric — the adapter forwards the upstream registry's status code (and OCI error envelope body) verbatim instead of collapsing every non-200 to 502. Notably, `404 MANIFEST_UNKNOWN` must remain `404`: Docker 29+ performs post-pull attestation discovery by probing `sha256-…` tag forms and expects 404 (skip, non-fatal) for entries that aren't separate refs. A 502 from the gate would abort the pull.

### How It Works

The Docker adapter implements a **scan-on-pull pipeline** for manifest requests. When a client pulls an image:

1. **Registry resolution** — the `RegistryResolver` determines the upstream from the image name and validates against the allowlist.
2. **Repository tracking** — the `docker_repositories` table is updated via `EnsureRepository` (atomic INSERT OR IGNORE + SELECT).
3. **Manifest request** triggers the full scan pipeline: the adapter fetches the manifest from upstream (with per-registry auth), verifies the manifest digest against upstream's `Docker-Content-Digest` header, then pulls the complete image to a temporary OCI tarball using `go-containerregistry` (crane).
4. **Trivy scans** the tarball (CVEs, misconfigurations, secrets in layers).
5. **Policy evaluation** determines whether to serve, block, or quarantine the image.
6. **Clean images** have their manifest cached and served to the client. Subsequent pulls for the same image:tag are served from cache.
7. **Blob requests** (`/v2/{name}/blobs/{digest}`) are passed through directly to the resolved upstream — scanning happens at the manifest/image level, not per-layer.

The `X-Shieldoo-Scanned: true` response header is set on all scanned manifest responses so clients and CI systems can verify inspection occurred.

### Artifact ID Format

<a id="docker-artifact-ids"></a>Artifact IDs use safe names: `docker:{safe_name}:{ref}` (`docker.MakeSafeName`). Both schemes use one injective escaping: characters `[a-z0-9.-]` are kept, every other character is escaped with `_` and a code (`_` → `_u`, `/` → `_s`, `:` → `_c`, `@` → `_a`, uppercase `X` → `_xx`, anything else → `_h` + 6 hex digits). The output matches `^[a-z0-9._-]+$`, so it is a safe cache key on case-insensitive file systems too.

- **Upstream (pull-through) images** (`model.DockerUpstreamSafeName`, #415): prefix `_pull_` + escaped `registry/path`. `ghcr.io/org/image:latest` becomes `docker:_pull_ghcr.io_sorg_simage:latest`, `nginx:1.27` (Docker Hub) becomes `docker:_pull_docker.io_slibrary_snginx:1.27`.
- **Internal (pushed) images** (`model.DockerInternalSafeName`, #414): prefix `_push_` + escaped name. `myteam/myapp:v1` becomes `docker:_push_myteam_smyapp:v1`.

Two repositories therefore never share an artifact id, an `artifact_status` row, an override or a cache key. The legacy schemes replaced `/` with `_` (upstream: `docker_io_team_a_app`; internal: `_internal_team_a_app`), so `team_a/app` and `team/a_app` shared one id: a clean scan of one lifted the other's soft quarantine, and a pull of one could be served the other's cached manifest. `model.ParseDockerSafeName` turns a new safe name back into `registry` + `path` (used for the SBOM `pkg:oci` fallback); legacy names are not reversible.

Data migrations `050_docker_internal_artifact_ids` and `051_docker_upstream_artifact_ids` rewrite existing ids (see [Data model](data-model.md#overview)); overrides use the new names. Docker overrides and allowlist entries must use the new safe name (for example `_pull_docker.io_slibrary_snginx`): the override API rejects any other Docker name with 400 (`scanner.ValidatePackageName` requires `model.ParseDockerSafeName` to accept it), because a DENY on a legacy name would be stored and never apply; a static allowlist entry with such a name is logged and ignored. Legacy Docker rows kept as history (ambiguous ids, see below) answer 409 `legacy_docker_artifact` on *Release* and *Create override*. **Cache:** the cache key derives from the artifact id, so cached manifests are not carried over. The first pull of every upstream image after the upgrade is a cache miss that re-fetches and re-scans it (see [Upgrade notes](deployment.md#docker-pull-through-artifact-ids-415)).

### Image Size Surfacing

`artifacts.size_bytes` for Docker rows is the size of the **manifest JSON document** (typically 800 B – 10 KB), not the size of the image. To surface real "image size" in the admin UI without polluting the generic artifacts table with ecosystem-specific columns, the Docker adapter writes a sidecar row to [`docker_manifest_meta`](data-model.md#docker_manifest_meta) on every successful persist.

The parser ([`internal/adapter/docker/manifest_meta.go:ParseManifestMeta`](../internal/adapter/docker/manifest_meta.go)) extracts:

- **`total_size_bytes`**: `config.size + sum(layers[].size)`. NULL for index manifests, attestation manifests are stored as-is (the UI is responsible for not labelling them "Image size"), parse failures or `int64` overflow saturate to NULL rather than wrap.
- **`is_index`** for manifest list / OCI image index manifests (no `layers[]`). The UI shows a "multi-arch" badge instead of a numeric size — per-arch sizes live in the referenced manifests, which clients pull as separate digests.
- **`is_attestation`** for BuildKit attestation manifests, detected via `config.mediaType == application/vnd.in-toto+json` or the `vnd.docker.reference.type=attestation-manifest` annotation.
- **`media_type`**, **`layer_count`**, optional **`architecture`** + **`os`** when present.

Existing rows are filled by the `028_docker_manifest_meta_backfill` data migration, which runs once at startup after the cache backend is initialized (different from `runDataMigrations`, which runs db-only inside `InitDB`). The migration is idempotent and tracked in `data_migrations`. On large deployments (>50k pending rows) it short-circuits to "lazy-on-read" so a slow cache backend can't stall startup.

The API exposes the parsed fields as `image_size_bytes`, `is_index`, `is_attestation`, `media_type`, and `layer_count` on the artifact JSON. They are `omitempty`-encoded, so non-Docker rows don't carry empty docker keys.

### Scheduled Sync (Background Re-scan)

When `sync.enabled: true` is set in the Docker upstream config, a `SyncService` runs as a background goroutine that periodically re-pulls manifests from upstream registries and re-scans cached images. This catches newly discovered vulnerabilities in previously clean images.

**How it works:**

1. On each sync interval, the service queries all repositories where `sync_enabled=true` and `is_internal=false`, ordered by `last_synced_at ASC` (least recently synced first).
2. For each repository, it iterates all tags and fetches the upstream manifest.
3. **Digest comparison:** If the upstream manifest digest differs from the stored `docker_tags.manifest_digest`, the image has changed upstream and is re-scanned.
4. **Rescan interval:** If the digest is unchanged but `rescan_interval` has elapsed since the last scan, the image is re-scanned anyway (catches new CVE database entries).
5. **Policy evaluation** runs on re-scanned images. If a previously clean image now triggers quarantine, it is quarantined.
6. Concurrency is controlled by a semaphore (`max_concurrent`).
7. **Atomic tag move (#416):** the artifact row (`sha256`, status), the tag and the cached manifest change together under the per-artifact lock (`adapter.ArtifactLocker`). Before the cache write, the previous digest's cached manifest is deleted, and a quarantined re-scan only deletes it. So the row's new `sha256` never meets the old file: if the cache write fails, the next pull is a cache miss that re-fetches, not an integrity quarantine. The object-store backends keep one object per artifact id (`Put` removes the id's other objects, see [Object Key Layout](configuration.md#object-key-layout)).

**Cache-hit integrity and sync.** A cache hit reads the cached manifest without the lock. During a tag move it can see the new `sha256` with the old manifest. Every unlocked cache hit (all adapters and the rescan scheduler) therefore uses `adapter.VerifyCacheHitIntegrity`: on a mismatch it takes the artifact lock, re-reads the cache entry and the DB `sha256`, and quarantines (`INTEGRITY_VIOLATION`, hard) only if the mismatch is still there. The request then serves the re-read entry. If the entry is gone (the sync quarantined the new digest), the request is refused with `403 integrity_violation`, without a quarantine. Callers that already hold the lock (the post-lock re-check of every adapter) call `VerifyCacheIntegrity` directly, because the lock is not reentrant.

**Error handling:**

| Error | Behavior |
|---|---|
| Upstream unreachable | Log warning, skip repository, continue to next |
| HTTP 404 | Disable sync for the repository (`sync_enabled=false`) |
| HTTP 429 | Log warning, respect Retry-After header, skip |
| Scan failure | Fail open (log error, do not quarantine) |

**Configuration:**

```yaml
upstreams:
  docker:
    sync:
      enabled: true
      interval: "6h"          # How often to run the sync cycle
      rescan_interval: "24h"  # Re-scan unchanged images after this duration
      max_concurrent: 3       # Max concurrent repository syncs
```

**SECURITY:** The sync service uses per-registry credentials from config, never client Authorization headers. Scan failures fail open per Security Invariant #2.

### Client Configuration

```json
// /etc/docker/daemon.json
{ "registry-mirrors": ["http://shieldoo-gate:5002"] }
```

## Maven Adapter

| | |
|---|---|
| **Package** | `internal/adapter/maven/` |
| **Protocol** | Maven Repository HTTP Layout |
| **Default port** | 8085 |
| **Default upstream** | `https://repo1.maven.org/maven2` |
| **Compatible clients** | `mvn`, `gradle`, `sbt`, `leiningen` |

### Routes

| Method | Path | Description |
|---|---|---|
| `GET` | `/*` | Catch-all — path is parsed to determine action |

### Path Layout

Maven uses a path-based layout where the group ID is encoded as directory segments:

```
/{groupPath}/{artifactId}/{version}/{artifactId}-{version}[-{classifier}].{ext}
```

Example: `org.apache.commons:commons-lang3:3.14.0` maps to:
```
/org/apache/commons/commons-lang3/3.14.0/commons-lang3-3.14.0.jar
```

### How It Works

1. **Scannable files** (`.jar`, `.war`, `.aar`, `.zip`) trigger the scan-on-download flow. The adapter parses the group ID, artifact ID, and version from the URL path, downloads from upstream, scans, and serves or blocks.

2. **Pass-through files** are proxied directly without scanning:
   - `.pom` — POM metadata
   - `.sha1`, `.md5`, `.sha256` — checksums
   - `.asc` — GPG signatures
   - `maven-metadata.xml` — version listings

3. **Classifier support:** Artifacts with classifiers (e.g., `-sources.jar`, `-javadoc.jar`) are correctly parsed and scanned.

### Maven Multi-Upstream Indexes

`upstreams.maven` accepts the structured `{ default, extra_indexes }` form, with
the same resolution semantics as [npm](#npm-multi-upstream-indexes) (see [issue #32](https://github.com/shieldoo/shieldoo-gate/issues/32)):

- **No metadata rewrite surface.** Like Go modules, Maven embeds **no download
  URLs** in its metadata — `mvn`/Gradle construct artifact URLs from the
  `groupId/artifactId/version` coordinate against the configured repository (the
  gate) themselves. So the gate fans per-coordinate requests (`maven-metadata.xml`,
  `.pom`, checksums `.sha1`/`.md5`/`.sha256`/`.asc`) out across indexes (resolve by
  the **`groupId:artifactId`** coordinate, ordered fallback + glob scoping) and
  relays them **verbatim** (size-capped, header allowlist for extra indexes); the
  `.jar`/`.war`/`.aar`/`.zip` download route is the unconditional scan chokepoint.
- **Download.** A scannable artifact recovers the serving index by **re-resolving
  the coordinate**; artifacts store under `maven__<index>`. A scoped-miss on a
  per-coordinate metadata request is a hard **404** + namespaced `BLOCKED` audit.
- **Effective-POM resolver.** The parent-POM license-enrichment walk is **pinned
  to the serving index** (its base URL + per-index auth) — a private artifact's
  parents are fetched from the private repo, not silently from public. It is
  best-effort/fail-open (a parent absent from the index simply yields fewer
  licenses; it never blocks serving) and its per-(baseURL,GAV) cache prevents
  cross-index license bleed.
- **Auth & limitations.** Per-index credentials come from `auth.token_env` only,
  stripped on cross-host/scheme redirects (metadata fan-out, artifact download, and
  POM fetch). `files_host` is PyPI-only and **rejected at config load**. Scopes
  match the case-sensitive `groupId:artifactId` coordinate (e.g.
  `com.mycompany:*`). Extra indexes **must be `packages`-scoped** (the flat
  coordinate download leg recovers the index by re-resolution). **Version-listing
  limitation:** version-level `maven-metadata.xml` (SNAPSHOT resolution) is
  resolved on a best-effort coordinate heuristic — an artifactId starting with a
  digit may mis-resolve a *version listing* (never an artifact download: the `.jar`
  always resolves on the exact parsed coordinate, so this is never a scan bypass).

### Maven Artifact ID Format

`maven:{groupId}:{artifactId}:{version}:{filename}` for the default index;
`maven__<index>:{groupId}:{artifactId}:{version}:{filename}` for an extra index
(e.g., `maven:org.apache.commons:commons-lang3:3.14.0:commons-lang3-3.14.0.jar`,
`maven:org.apache.commons:commons-lang3:3.14.0:commons-lang3-3.14.0-sources.jar`,
`maven__corp:com.mycompany:lib:1.0.0:lib-1.0.0.jar`).

One ID names **one repository file**. `{filename}` is the requested file name,
so it carries the classifier and extension: the main jar, `-sources.jar`,
`-javadoc.jar` and natives jars of one version each get their own artifact row,
`artifact_status`, scan verdict and cache slot. A quarantine, release or cache
hit of one file never applies to another (#411). A manual quarantine
(`POST /api/v1/artifacts/{id}/quarantine`, the **Quarantine** button) therefore
blocks only that file. To block **every file of a version**, quarantine with
`{"scope": "version"}` (UI: **Quarantine all files of version**): the hard
manual quarantine goes on the version row `{eco}:{groupId}:{artifactId}:{version}`
(created when missing), which the proxy checks before the per-file row on every
request, cache hit or miss. Like any hard quarantine it cannot be released;
delete the version row to lift it. Format and parse go through
`model.MavenArtifactID` / `model.ParseMavenArtifactID`.

The artifact row's `name` stays `{groupId}:{artifactId}` and its `version` the
GAV version, so an override on `{groupId}:{artifactId}` (version- or
package-scoped) still covers **every file** of the version. Version-diff only
compares a file with an earlier file of the same kind (classifier + extension,
e.g. `-sources.jar` with the previous version's `-sources.jar`).

**Legacy GAV IDs.** Releases before #411 used `maven[__<index>]:{groupId}:{artifactId}:{version}`
for every file of a version. Data migration `047_maven_artifact_file_ids` copies
each such row and its status to the per-file ID of the file named in its
`upstream_url` (the main jar when the URL has no usable filename); the legacy row
stays as history. A **hard** quarantine on a legacy GAV row additionally keeps
blocking **every** file of that GAV at serve time, because the legacy row cannot
say which file it meant; delete the legacy artifact to lift it. Soft legacy
verdicts are ignored: each file is scanned on its own.

### Security

- **Path traversal protection:** All paths are cleaned with `path.Clean()`, paths containing `..` are rejected, and all path components are validated against `^[a-zA-Z0-9._\-]+$`.
- **Upstream URL construction:** Uses `url.JoinPath()` exclusively, never string concatenation.

### Known Limitations

- **POM inspection:** POM files may contain `<repositories>` elements pointing to attacker-controlled servers. Currently proxied without inspection. Future work: POM XML validation.
- **Snapshot versions:** `1.0-SNAPSHOT` versions are proxied but cache behavior may be unexpected since snapshot builds are mutable.

### Client Configuration

```xml
<!-- settings.xml -->
<mirrors>
  <mirror>
    <id>shieldoo-gate</id>
    <url>http://shieldoo-gate:8085</url>
    <mirrorOf>central</mirrorOf>
  </mirror>
</mirrors>
```

```kotlin
// build.gradle.kts
repositories {
    maven { url = uri("http://shieldoo-gate:8085") }
}
```

## RubyGems Adapter

| | |
|---|---|
| **Package** | `internal/adapter/rubygems/` |
| **Protocol** | RubyGems API |
| **Default port** | 8086 |
| **Default upstream** | `https://rubygems.org` |
| **Compatible clients** | `gem`, `bundler` |

### Routes

| Method | Path | Description |
|---|---|---|
| `GET` | `/gems/{name}-{version}.gem` | **Download gem** -- triggers scan if not cached |
| `GET` | `/api/v1/gems/{name}.json` | Gem metadata (JSON) -- pass-through |
| `GET` | `/api/v1/versions/{name}.json` | Version listing -- pass-through |
| `GET` | `/quick/Marshal.4.8/*` | Compressed gemspec -- pass-through |
| `GET` | `/specs.4.8.gz` | Full index -- pass-through |
| `GET` | `/latest_specs.4.8.gz` | Latest index -- pass-through |
| `GET` | `/prerelease_specs.4.8.gz` | Prerelease index -- pass-through |

### How It Works

1. **Gem downloads** (`/gems/{name}-{version}.gem`) trigger the scan-on-download flow. The adapter parses the gem name and version from the filename, downloads the `.gem` file from upstream, scans it, and either serves or blocks it.

2. **Metadata and index requests** are proxied directly to the upstream rubygems.org without scanning.

3. **Gem filename parsing** handles hyphenated gem names correctly by scanning from right to find the last hyphen followed by a digit. Platform-specific gems (e.g., `nokogiri-1.16.0-x86_64-linux.gem`) have the platform suffix stripped from the version.

### RubyGems Multi-Upstream Indexes

`upstreams.rubygems` accepts the structured `{ default, extra_indexes }` form, with
the same resolution semantics as [npm](#npm-multi-upstream-indexes) (see [issue #32](https://github.com/shieldoo/shieldoo-gate/issues/32)):

- **Resolution.** Per-gem metadata fans out across indexes (ordered fallback +
  `packages` glob scoping): `/api/v1/gems/{name}.json`,
  `/api/v1/versions/{name}.json`, and the compact-index `/info/{name}` (the path
  modern Bundler uses). A scoped-miss is a hard **404** + namespaced `BLOCKED`
  audit. RubyGems clients construct the `.gem` URL themselves, so the
  **download leg is the unconditional scan chokepoint**.
- **Download.** `/gems/{file}` recovers the serving index by **re-resolving the
  gem name**; artifacts store under `rubygems__<index>`.
- **Fail-closed rewrite.** RubyGems' only metadata download URL is `gem_uri` in
  `/api/v1/gems/{name}.json`. For extra indexes it is rewritten through the proxy
  and **fails closed (502)** if its host is not the index/files host (or the body
  is not valid JSON). `/api/v1/versions/*` carries no download URL and is relayed.
- **Auth & limitations.** Per-index credentials come from `auth.token_env` only
  and are stripped on cross-host/scheme redirects. `files_host` is PyPI-only and
  **rejected at config load**. Extra indexes **must be `packages`-scoped** (the
  flat `/gems/` download leg recovers the index by name). **Whole-index files**
  (`/versions`, `/names`, `/specs*.4.8.gz`, `/quick/Marshal.4.8/*`) and the
  legacy `/api/v1/dependencies` are served from the **default only** and **cannot
  enumerate private gems** — by the settled ordered-fallback (non-merge) design a
  private gem is discoverable **by name** (via `/info/{name}` or
  `/api/v1/gems/{name}.json`), which is how Bundler/`gem` fetch gems in the
  dependency graph, but it will not appear in a full-index listing.

### Artifact ID Format

`rubygems:{name}:{version}:{filename}` for the default index;
`rubygems__<index>:{name}:{version}:{filename}` for an extra index.

### Security

- **Path traversal protection:** Filenames are validated against `^[a-zA-Z0-9._\-]+$` and checked for `..` sequences.
- **Input validation:** Package names and versions are validated using the shared `ValidatePackageName()` and `ValidateVersion()` helpers.

### Known Limitations

- **Compact index `/info/{name}`** is served (and fans out across indexes), but the compact-index master files `/versions` / `/names` and the legacy `/api/v1/dependencies` are default-only (see the multi-index limitations above). Modern Bundler resolves gems by name via `/info/{name}`, which is supported.
- **Gem push** is not supported -- this is a read-only proxy.

### Client Configuration

```bash
# gem install
gem install rake --source http://shieldoo-gate:8086

# Gemfile
source "http://shieldoo-gate:8086"
gem "rails"
```

## Go Modules Adapter

| | |
|---|---|
| **Package** | `internal/adapter/gomod/` |
| **Protocol** | [GOPROXY Protocol](https://go.dev/ref/mod#goproxy-protocol) |
| **Default port** | 8087 |
| **Default upstream** | `https://proxy.golang.org` |
| **Compatible clients** | `go` (1.13+) |

### Routes

| Method | Path | Description |
|---|---|---|
| `GET` | `/{module}/@v/list` | Version listing (text, one version per line) -- pass-through |
| `GET` | `/{module}/@v/{version}.info` | Version metadata (JSON) -- pass-through |
| `GET` | `/{module}/@v/{version}.mod` | go.mod file (text) -- pass-through |
| `GET` | `/{module}/@v/{version}.zip` | **Module source zip** -- triggers scan if not cached |
| `GET` | `/{module}/@latest` | Latest version info -- pass-through |

### How It Works

1. **Module path encoding:** Go module paths with uppercase characters are encoded per the GOPROXY protocol (e.g., `github.com/Foo/Bar` becomes `github.com/!foo/!bar` in URLs). The adapter uses `golang.org/x/mod/module.UnescapePath()` for decoding -- no custom encoding logic.

2. **Catch-all routing:** Module paths contain slashes (`github.com/user/repo`), so Chi's `{param}` cannot be used. The adapter uses a catch-all `/*` route and parses the path manually, finding the `/@v/` separator to split module path from action.

3. **Major version suffix:** Module paths like `github.com/user/repo/v2` are correctly handled -- the `/v2` is part of the module path, not the version.

   **Version validation (#423):** the version is checked before any upstream request or cache lookup, and an invalid one gets **404** with a `not found: invalid version: …` text body. The [GOPROXY protocol](https://go.dev/ref/mod#goproxy-protocol) treats 404/410 as "this version does not exist", and `proxy.golang.org` answers malformed versions the same way.
   - `.mod` and `.zip`: the go command only sends canonical versions here. The unescaped version (`module.UnescapeVersion`, so `!`-escaped uppercase such as `v1.0.0-!r!c1` works) must be a canonical semantic version. Pseudo-versions count. The only allowed build suffix is `+incompatible`. The major version must match the module path (`module.CheckPathMajor`: `/vN`, gopkg.in `.vN`). `+incompatible` is accepted only for major ≥ 2 on a path without a major suffix (`github.com/!azure/azure-sdk-for-go/@v/v68.0.0+incompatible.zip`). The escaped wire form stays the version in the artifact ID, so IDs don't change.
   - `.info`: this endpoint also answers version queries (`go get mod@master` requests `master.info`), so the version may be any file-name-safe string (`module.UnescapeVersion`: letters, digits and `!#$%&()+,-.=@[]^_{}~` plus space, uppercase `!`-escaped). It does not have to be semver. `/`, `:`, other characters, unescaped uppercase and invalid `!` escapes are rejected.
   - `list` and `@latest` carry no version. Their module path is checked by `module.UnescapePath` (`module.CheckPath`), as before.

   Before this check, `/a/@v/b/v1.zip` produced the artifact ID `go:a:b/v1`, whose object-store key collided with module `a/b` at `v1`.

4. **Zip downloads** (`.zip`) trigger the scan-on-download flow. The adapter downloads the module source zip from upstream, scans it, and either serves or blocks it. Blocked modules return HTTP 403, like every other Go module block or refusal (typosquat, quarantine, cache-hit refusal). Not 404 or 410: on those the `go` command tries the next `GOPROXY` entry, so `GOPROXY=gate,direct` would fetch a blocked module straight from the origin.

5. **Metadata and list requests** (`.info`, `.mod`, `list`, `@latest`) are proxied to the upstream without scanning (they carry no download URLs).

6. **License detection:** Trivy does not support the Go ecosystem, so the adapter scans LICENSE-family files (`LICENSE`, `LICENCE`, `COPYING`, `UNLICENSE` plus common extensions like `.md`/`.txt`) at the module root inside the downloaded zip using [`google/licensecheck`](https://pkg.go.dev/github.com/google/licensecheck). Matches with ≥75% coverage are normalized to SPDX IDs, forwarded to the scanner engine via `scanArtifact.ExtraLicenses` for policy enforcement, and asynchronously persisted to `sbom_metadata` (generator `gomod-licensecheck`) so licenses appear in the admin UI and the `/licenses` API.

### Go Modules Multi-Upstream Indexes

`upstreams.gomod` accepts the structured `{ default, extra_indexes }` form, with
the same resolution semantics as [npm](#npm-multi-upstream-indexes) (see [issue #32](https://github.com/shieldoo/shieldoo-gate/issues/32)):

- **No metadata rewrite surface.** GOPROXY metadata (`@v/list`, `.info`, `.mod`,
  `@latest`) carries **no download URLs** — the `go` client constructs
  `…/@v/{ver}.zip` against the configured GOPROXY (the gate) itself. So the gate
  fans metadata out across indexes (resolve by module path, ordered fallback +
  glob scoping) and relays it **verbatim** (size-capped); the `.zip` download
  route is the unconditional scan chokepoint.
- **Download.** `.zip` recovers the serving index by **re-resolving the module
  path**; artifacts store under `go__<index>`. A scoped-miss is a hard **404** +
  namespaced `BLOCKED` audit.
- **Auth & limitations.** Per-index credentials come from `auth.token_env` only,
  stripped on cross-host/scheme redirects. `files_host` is PyPI-only and
  **rejected**. Scopes match the **case-sensitive decoded** module path (e.g.
  `github.com/mycompany/*`). Extra indexes **must be `packages`-scoped** (the
  download leg recovers the index by module path). Operators should set
  `GOPRIVATE`/`GONOSUMDB` on the client for the private module path so the `go`
  client does not consult `sum.golang.org` for private modules.

### Artifact ID Format

`go:{module_path}:{version}` for the default index;
`go__<index>:{module_path}:{version}` for an extra index
(e.g., `go:github.com/rs/zerolog:v1.33.0`, `go__corp:github.com/mycompany/lib:v1.0.0`).

The module path keeps its `/`; every cache backend stores it, the local backend
as one escaped directory (`github.com%2frs%2fzerolog`, see
[Local Cache Storage Layout](configuration.md#local-cache-storage-layout)).
`+incompatible` versions are cached the same way.

### Security

- **Path traversal protection:** Paths containing `..` are rejected. Control characters, null bytes, `?`, and `#` in module paths are rejected.
- **Module path decoding:** Uses `golang.org/x/mod/module.UnescapePath()` exclusively -- no custom encoding.
- **Upstream URL construction:** Uses `url.JoinPath()` exclusively, never string concatenation.

### Known Limitations

- **No sum.golang.org validation:** The adapter does not validate module checksums against Go's checksum database. Go's security model relies on `sum.golang.org` to detect tampered modules. Clients should keep `GONOSUMDB` unset to maintain checksum verification via their local `go.sum` file. Clients may need `GONOSUMCHECK=*` if the proxy serves content that differs from upstream (e.g., blocked modules).
- **No private module support:** `GOPRIVATE` patterns and Git credential forwarding are out of scope for v1.1.
- **No module publishing:** This is a read-only proxy.

### Client Configuration

```bash
# Set GOPROXY to point at Shieldoo Gate
export GOPROXY=http://shieldoo-gate:8087

# Required if Go rejects checksums from the proxy
export GONOSUMCHECK=*

# Download dependencies
go mod download
```

## Proxy Authentication (v1.1)

When `proxy_auth.enabled: true`, all proxy endpoints require an API key via HTTP Basic Auth. The password field carries the API key; the username is ignored for authentication but logged in the audit trail.

### Client Configuration with API Key

```bash
# PyPI (pip / uv)
pip install --index-url https://user:TOKEN@gate:5000/simple/ package-name
uv pip install --index-url https://user:TOKEN@gate:5000/simple/ package-name

# npm
npm config set //gate:4873/:_authToken TOKEN

# Docker
docker login gate:5002 -u user -p TOKEN

# NuGet
nuget sources add -Source https://gate:5001/v3/index.json -UserName user -Password TOKEN

# RubyGems
gem sources -a https://user:TOKEN@gate:8086/

# Go Modules
GOPROXY=https://user:TOKEN@gate:8087 go mod download

# Maven (settings.xml)
# Add <server><id>shieldoo</id><username>user</username><password>TOKEN</password></server>
```

### Key Types

| Type | Description | Management |
|---|---|---|
| **Per-user PAT** | Personal Access Token tied to OIDC user | `/api/v1/api-keys` — create, list, edit name/scopes (`PATCH`), regenerate the token, revoke; or the **Profile** page (requires OIDC auth) |
| **Global token** | Shared token from env var | Set via `proxy_auth.global_token_env` config |

### TLS Requirement

Basic Auth sends credentials in base64 (not encrypted). **TLS is required** when proxy auth is enabled. Shieldoo Gate does not terminate TLS — use a reverse proxy (nginx, Caddy, Ingress controller) in front.

## Port Summary

| Ecosystem | Default Port | Docker Compose Host Port |
|---|---|---|
| PyPI | 5000 | 5010 (avoids macOS AirPlay conflict on 5000) |
| npm | 4873 | 4873 |
| NuGet | 5001 | 5001 |
| Docker | 5002 | 5002 |
| Maven | 8085 | 8085 |
| RubyGems | 8086 | 8086 |
| Go Modules | 8087 | 8087 |
| Admin API | 8080 | 8080 |
