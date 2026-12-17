# Data Model

> Database schema, Go model structs, and relationships.

## Overview

Shieldoo Gate uses **SQLite** (default, WAL mode, foreign keys enabled) or **PostgreSQL** (HA mode) with embedded SQL migrations. The schema is managed by `internal/config/db.go` using Go's `embed` package with a `schema_migrations` tracking table for run-once semantics. Migration files are organized by backend:

**SQLite** (`internal/config/migrations/sqlite/`):

- `001_init.sql` — Core tables (artifacts, scan_results, artifact_status, audit_log, threat_feed)
- `002_policy_overrides.sql` — Policy overrides table + lookup index
- `003_docker_registry.sql` — Docker repositories table + schema_migrations bootstrap
- `004_docker_tags.sql` — Docker tags table (tag-to-manifest-digest mapping)
- `005_audit_event_type_index.sql` — Add index on audit_log(event_type, ts)
- `006_rescan_scheduler.sql` — Rescan scheduler indexes + bootstrap rescan_due_at
- `007_audit_user_email.sql` — Add user_email column to audit_log
- `008_tag_digest_history.sql` — Tag digest history table for mutability detection
- `009_api_keys.sql` — API keys table for proxy authentication
- `010_api_keys_owner_index.sql` — Add index on api_keys(owner_email)
- `011_idx_artifacts_cached_at.sql` — Add index on artifacts(cached_at)
- `012_idx_artifacts_filters.sql` — Add indexes for artifact list filtering
- `013_unique_active_override.sql` — Partial unique index on active overrides (prevents duplicates)

- `014_triage_cache.sql` — AI triage decision cache table + audit log composite index
- `015_popular_packages.sql` — Popular packages table for typosquat scanner
- `016_version_diff_results.sql` — Version diff results table + composite artifact index
- `017_package_reputation.sql` — Package reputation scores table
- `018_projects.sql` — Projects table (lazy-created), seeds `default` project
- `019_audit_project_id.sql` — Adds `project_id` FK + `(project_id, ts)` index to `audit_log`
- `020_artifact_project_usage.sql` — Cross-table linking artifacts ↔ projects with usage counters
- `021_sbom_metadata.sql` — SBOM blob pointer + extracted licenses per artifact
- `022_project_license_policy.sql` — Per-project license policy (inherit/override/disabled)
- `023_global_license_policy.sql` — Singleton row holding the global license policy
- `024_version_diff_ai_columns.sql` — Extends `version_diff_results` with AI scanner columns, relaxes NOT NULL on legacy heuristic columns, deduplicates existing rows, adds the idempotency `UNIQUE INDEX uq_version_diff_pair`
- `025_version_diff_scanner_version.sql` — Adds `scanner_version` to `version_diff_results` plus `(scanner_version)` and `(verdict, diff_at)` indexes
- `026_project_policy_overrides.sql` — Adds `project_id` and `kind` (allow|deny) columns to `policy_overrides`; replaces the active-override unique index to include `COALESCE(project_id, 0)` and `kind`; adds `idx_policy_overrides_project_lookup`
- `027_docker_manifest_meta.sql` — Sidecar table storing parsed Docker/OCI manifest metadata (image size, layer count, is_index, is_attestation, media_type)
- `028_components.sql` — Vuln-scan `components` table (per-project tracked package, push-from-CI), incl. `created_via`
- `029_scan_runs.sql` — Vuln-scan `scan_runs` table (one ingestion run per component, SBOM pointer + `sbom_sha256`)
- `030_scan_findings.sql` — Vuln-scan `scan_findings` table (aggregated per `(package, version, CVE-ID)`)
- `031_cve_ignores.sql` — Per-component CVE ignore lifecycle table + partial unique index on active ignores
- `032_api_keys_scopes.sql` — Adds the `scopes` column to `api_keys` (least-privilege scope model)
- `033_anomalies.sql` — AI 3σ anomaly records table (anomaly detector output)
- `034_anomaly_acknowledgments.sql` — Operator acknowledgment rows for anomalies
- `035_audit_log_extensions.sql` — Adds FK-shaped (but NOT enforced-FK) columns `component_id`, `scan_run_id`, `ignore_id`, `api_key_id` to `audit_log` (append-only invariant — no cascades)
- `036_license_overrides_per_project.sql` — Per-project license-block release overrides (ADR-008)
- `037_docker_blob_refs.sql` — Maps a pushed blob digest → referencing manifest artifact so blob serving is gated against manifest quarantine status (not an enforced FK on `artifact_id`)
- `038_sessions.sql` — Server-side admin UI `sessions` table (opaque session ID, not raw ID token; ADR-011)
- `039_sessions_id_token.sql` — Adds `id_token` to `sessions` for RP-initiated logout `id_token_hint` (ADR-016); table-recreation pattern for idempotency
- `040_cve_ignores_preserve_per_package_scope.sql` — Nulls `cve_ignores.package_version` so pre-ADR-021 ignores keep their per-package scope
- `041_replicate_overrides_to_projects.sql` — Data migration: copies active ALLOW overrides into every project, restores migration-036 authors, revokes global rows (see [Overrides become per project (migration 041)](#overrides-become-per-project-migration-041))
- `042_project_notification_recipients.sql` — Per-project e-mail recipients (`project_notification_recipients`) and the notifier's idempotency marker `scan_run_notifications`; backfills existing runs with new criticals as handled (see [New-CRITICAL notifications](vuln-notifications.md))
- `043_component_packages.sql` — Vuln-scan `component_packages` inventory (packages of each component's latest SBOM) for the artifact list Components column/filter
- `044_mark_soft_quarantines.sql` — Data-only: adds the `soft quarantine: ` marker to legacy `QUARANTINED` reasons from scanner verdicts, license policy (mapped to `soft quarantine: license policy:`), typosquat and scanner outages; leaves hard sources (integrity, tag mutability, sandbox, manual, empty/NULL reason, threat feed / hash verifier MALICIOUS, and any artifact whose latest `QUARANTINED` audit event is a manual quarantine, even with a stale scanner reason) unchanged; idempotent (ADR-023)
- `045_docker_blob_uploads.sql` — `docker_blob_uploads`: which internal repository a pushed blob (layer, config, manifest) was uploaded to; scopes blob `HEAD` and manifest references to the repository (#414). Backfilled from `docker_blob_refs`; idempotent
- `046_rescan_extra_index_artifacts.sql` — Data fix: every `CLEAN`, `SUSPICIOUS` or soft-`QUARANTINED` artifact with a namespaced ecosystem (`<ecosystem>__<index>`) and no scan result other than `extra-licenses` becomes `PENDING_SCAN` with reason `scan pending: required scanner unavailable` (blocked until the rescan has a verdict, unless the project holds an ALLOW override) and gets one `RESCAN_QUEUED` audit row; hard quarantines are untouched. Drops `tag_digest_history` rows keyed on `npm`/`nuget` for a name@version that also exists under a namespaced ecosystem. One transaction (explicit on SQLite). Idempotent. See [Extra-index artifacts are rescanned](deployment.md#extra-index-artifacts-are-rescanned-sql-migration-046)
- `047_rescan_attempts.sql` — `artifact_status.rescan_attempts` (INTEGER NOT NULL DEFAULT 0): consecutive failed rescan attempts; drives the rescan backoff. PostgreSQL uses `ADD COLUMN IF NOT EXISTS`. On SQLite the SQL body is empty and the schema hook in `internal/config/db.go` (`schemaHooks`) adds the column after checking `pragma_table_info`: no table rebuild, so leftover status rows whose artifact is gone are kept

**PostgreSQL** (`internal/config/migrations/postgres/`) — same migrations with PostgreSQL syntax.

**Placeholders.** Application queries are written once with `?` placeholders. `config.GateDB` and the transaction wrapper `config.GateTx` (returned by `GateDB.Beginx` / `BeginTxx`) rebind them to the backend's syntax (`$1, $2, …` on PostgreSQL) in every query and exec method: `Exec*`, `Query*`, `QueryRow*`, `Queryx*`, `QueryRowx*`, `Get*`, `Select*`. Rebinding is idempotent, so a query already passed through `Rebind` is safe. Named queries (`Named*`) and prepared statements (`Prepare*`) are **not** wrapped and must not be used with `?`. SQLite accepts a literal `?`, so a method that skipped the rebind only shows up on PostgreSQL: the regression test is `TestGateTx_QueryMethods_Postgres_RebindPlaceholders` (runs when `SGW_TEST_POSTGRES_DSN` is set, see [CI](development/ci.md)).

In addition to SQL migrations, a separate **`data_migrations`** table tracks Go-level data backfills (see [`data_migrations`](#data_migrations) below). These run after schema migrations and use independent numbering. Current entries:
- `024_pypi_canonical_names` — rewrites every PyPI artifact to use PEP 503 canonical names. Runs inside `runDataMigrations` (db-only).
- `025_override_canonical_names` — rewrites `policy_overrides.name` to the canonical form for PyPI and NuGet, including extra-index ecosystems (`pypi__<index>`, `nuget__<index>`); active rows that collapse onto the same unique key are revoked (reason suffix names the kept row), never deleted. Runs inside `runDataMigrations` (db-only). See [Override Names](policy.md#override-names).
- `045_override_unique_index_canonical_name` — drops `idx_policy_overrides_unique_active`, re-runs the `025` canonicalisation (idempotent; catches rows written since), revokes any remaining group of active rows that collides on the index key — found with `GROUP BY` on the index's own SQL expressions, because PostgreSQL `LOWER` also folds non-ASCII letters while the Go canonical form folds ASCII only, so `Ÿ.lib` and `ÿ.lib` would otherwise fail `CREATE UNIQUE INDEX` and crash-loop startup — and recreates the index with case-insensitive NuGet name and version expressions. A Go data migration rather than an SQL file because SQL migrations run before data migrations, and the new index would fail on a legacy NuGet `Foo` + `foo` pair that `025` has not yet merged. Runs inside `runDataMigrations` (db-only).
- `046_cve_ignore_expiry_utc` — rewrites `cve_ignores.expires_at` to UTC on SQLite (same instant; older rows kept the client's RFC3339 offset, which broke the lexical expiry comparison). No-op on PostgreSQL. Idempotent. See [Ignore expiry](vulnerability-scan.md#ignore-expiry).
- `047_maven_artifact_file_ids` — copies every legacy Maven GAV artifact row (`maven[__<index>]:{groupId}:{artifactId}:{version}`) and its `artifact_status` to the per-file ID of the file named in its `upstream_url` (main jar when unusable), so quarantines and the SHA-256 pin keep applying. Inserts only: legacy rows, their scan results and audit rows are kept, an existing per-file row is never overwritten, typosquat placeholders are skipped. Each copy that inherits a `QUARANTINED` status gets a `QUARANTINED` audit row in the same transaction (`user_email` `migration:047`, no alert). Idempotent. See [Maven artifact ID](adapters.md#maven-artifact-id-format).
- `048_npm_scoped_artifact_ids` — rewrites scoped npm artifact IDs from the colliding legacy segment (`npm:foo_bar:1.0.0` for `@foo/bar`) to the collision-free encoding (`npm:_3_foo_bar:1.0.0`). Quarantined legacy IDs stay blocked (stub renamed to the legacy segment). Legacy overrides named after the segment are renamed to the scoped name or revoked if ambiguous, with audit rows. `audit_log` is not rewritten. See [npm scoped artifact IDs (migration 048)](#npm-scoped-artifact-ids-migration-048).
- `049_nuget_canonical_artifact_ids` — moves every NuGet artifact (also `nuget__<index>`) to its canonical ID, name and version (`scanner.CanonicalArtifactID`: lowercase ASCII id and version, see [NuGet Adapter](adapters.md#nuget-adapter)). Before, the adapter keyed artifacts on the request spelling, so a manual or threat-feed quarantine on `nuget:Foo:1.0.0` did not block `nuget:foo:1.0.0`. One transaction, idempotent. Per canonical ID:
  - **`artifacts`** — the row already stored under the canonical ID survives; otherwise a copy of the most recently cached legacy row is inserted under the canonical ID. Its `sha256` is what later cache hits are verified against.
  - **`artifact_status`** — the most restrictive row of the merged spellings survives and moves to the canonical ID: hard quarantine (also a `PENDING_SCAN` rescan that still carries a hard reason, which `QuarantineBlocks` refuses for every project) > soft quarantine > blocking `PENDING_SCAN` > `SUSPICIOUS` > non-blocking `PENDING_SCAN` > `CLEAN` (an unknown status ranks above `CLEAN`). A hard quarantine is never downgraded.
  - **Children** — `scan_results` are repointed (history of both spellings kept); `version_diff_results` (`artifact_id` and `previous_artifact`) are repointed, rows that would duplicate `uq_version_diff_pair` dropped; `artifact_project_usage` rows of the same project are merged (earliest first use, latest last use, summed count); `sbom_metadata` keeps one row (canonical, then the surviving artifact row, then lowest ID). Docker-only tables are not involved.
  - **`tag_digest_history`** — NuGet `name` / `tag_or_version` canonicalised, duplicate `(ecosystem, name, tag_or_version, digest)` rows dropped.
  - **`policy_overrides`** — NuGet versions canonicalised with the `025` keep / revoke rules, then the unique index is rebuilt exactly as in `045` (now with the version expression, also on databases where `045` already ran).
  - **No rolling deploys** — an old replica still running next to the migrated database looks up the deleted legacy spelling: a cached file then fails the cache-integrity check (403 for a clean package), and an uncached one is re-downloaded and scanned as new, without the quarantine that now sits on the canonical ID. Stop every old replica before the first new one starts (see [Upgrading to this release](deployment.md#no-rolling-upgrade-stop-every-old-replica-first)). Legacy rows with a non-normalised version (`1.0`, `1.0.0.0`) are canonicalised for case only and stay orphaned: the adapter now refuses such versions.
  - **`audit_log` is never rewritten.** Each legacy ID that disappears gets one `ARTIFACT_DELETED` row (`user_email = migration:049`, `metadata_json = {"migration", "canonical_artifact_id", "status_kept_from", "artifact_row_kept"}`) so its history stays traceable.
  - **Cache objects** stored under a legacy ID are left as orphans (evicted by the normal cache cleanup). A request for the canonical ID either misses (re-download, re-scan, `VerifyUpstreamIntegrity` against the kept `sha256`) or — on a case-insensitive file system — hits the legacy file, which is served only after `VerifyCacheIntegrity` matches it against the canonical row's `sha256` (a mismatch is a hard `INTEGRITY VIOLATION` quarantine). SBOM blobs of dropped `sbom_metadata` rows are orphaned the same way.
- `050_docker_internal_artifact_ids` — rewrites internal (pushed) Docker artifact ids from the legacy, non-injective safe name (`_internal_` + name with `/` → `_`, so `team_a/app` and `team/a_app` shared one id and one `artifact_status` row) to the injective `_push_` scheme (#414; see [Docker artifact ids](adapters.md#docker-artifact-ids)). A single owning repository (the only one with that legacy name, else the only one whose `docker_tags` point at the id) gets the artifact row and every dependent row (`scan_results`, `artifact_status`, `version_diff_results`, `artifact_project_usage`, `sbom_metadata`, `docker_manifest_meta`, `docker_tags`, `docker_blob_refs`) under the new id; the legacy row is deleted. An ambiguous id (tagged in several colliding repositories, or in none) is copied to every colliding repository with its `artifact_status` row and its `artifact_project_usage` rows (projects keep seeing the image under every candidate id), so a quarantine stays on all of them; tags and blob refs move per repository and the legacy row stays as history. Statuses are copied verbatim (a hard quarantine is never downgraded). Before the rewrite it deletes content-less internal repository rows (no tag, upload, blob ref, or untagged artifact under the repository's legacy or new name); pre-#414 gates created such rows on every manifest `GET` of a push-allowed name, and they would block pull-through now and make legacy ids look ambiguous. Active Docker overrides on a legacy name: renamed for a single repository (`OVERRIDE_RENAMED`); for a colliding name a DENY is renamed for the first and copied to every other colliding repository (`OVERRIDE_CREATED`), while an ALLOW goes only to the sole tag-based owner (the only colliding repository with a tag — with the override's tag for a version-scoped override) and is otherwise revoked (`OVERRIDE_REVOKED`), so the collision's over-grant is not carried over. `audit_log` is not rewritten; each rewritten id and deleted phantom row writes one `ARTIFACT_ID_MIGRATED` row, each override change its `OVERRIDE_*` row (`user_email = migration:050`). Idempotent.
- `051_docker_upstream_artifact_ids` — rewrites pull-through Docker artifact ids from the legacy, non-injective safe name (registry with `.`/`:` → `_`, path with `/` → `_`, so `docker.io/team_a/app` and `docker.io/team/a_app` shared one id, one `artifact_status` row and one cache key) to the injective `_pull_` scheme (#415; see [Docker artifact ids](adapters.md#docker-artifact-ids)). Same rules and helpers as 050: the repositories of a legacy name are the upstream `docker_repositories` rows with that name plus the repository an artifact's `upstream_url` names (`…/v2/<path>/manifests/<ref>`, registry matched by its legacy prefix among the known registries and the URL's host, Docker Hub hosts mapped to `docker.io`), so an artifact whose repository row is missing still moves. A single repository gets the row and every dependent row; a collision copies the row, its `artifact_status` and its `artifact_project_usage` rows to every candidate unless the tags name a single owner (a quarantine stays on all of them, never downgraded; the legacy row stays as history). `tag_digest_history` rows follow the name (copied for a collision). Overrides as in 050; an active override on a legacy name no known repository has: a DENY is copied to every repository name it can stand for (each `_` of the path read as `/` or `_`, known registries only, valid Docker paths, at most 2^8 candidates), an ALLOW is revoked. A DENY with no candidate (unknown registry, or more than 8 underscores) stays unchanged and no longer applies; it gets an `ARTIFACT_ID_MIGRATED` row (`metadata_json.action = deny_unmapped`) so the admin can re-create it (see [Upgrade notes](deployment.md#docker-pull-through-artifact-ids-415)). **sha256 of tag refs:** cached manifests are not moved (the cache key derives from the id), so the first pull under the new id re-fetches and compares the manifest with the row's `sha256` (`VerifyUpstreamIntegrity`). A tag that moved upstream since it was cached would end in a hard `INTEGRITY VIOLATION` quarantine, so the new row of a tag ref gets `sha256 = ''` (the re-fetch is a first download, scanned in full); a digest ref (`sha256:…`) keeps it. Statuses are untouched, so a hard quarantine still refuses the pull before any fetch. Rows with no determinable repository (no repository row, no usable `upstream_url`, e.g. synthetic typosquat rows `docker:…:*`) stay under the legacy id; the typosquat pre-scan re-evaluates the new name on each request. `audit_log` is not rewritten; every change writes an `ARTIFACT_ID_MIGRATED` / `OVERRIDE_*` row with `user_email = migration:051`. Idempotent.
- `028_docker_manifest_meta_backfill` — parses cached manifest bodies and populates `docker_manifest_meta` for every existing docker artifact. Runs once after cache initialization in `cmd/shieldoo-gate/main.go` (needs both DB and cache wired up). Idempotent + tracked in `data_migrations`. Pivots to lazy-on-read when the pending count exceeds 50k to avoid stalling startup.

SQLite PRAGMAs applied to **every pooled connection**:
```sql
PRAGMA journal_mode=WAL;
PRAGMA foreign_keys=ON;
PRAGMA busy_timeout=5000;
```

`foreign_keys` and `busy_timeout` are per-connection settings. `database/sql` keeps a pool of connections, so running them once at startup would configure only one connection. `initSQLite` therefore opens the database through its own driver name, `sqlite3_gate`. That driver is `mattn/go-sqlite3` with a `ConnectHook` that runs the three PRAGMAs on each new connection.

- The hook works with any `database.sqlite.path` form: a plain path, a `file:` URI with query parameters, or `:memory:`.
- The hook runs after the driver's DSN parameters, so `?_foreign_keys=off` cannot turn enforcement off.
- `journal_mode=WAL` persists in the database file. Repeating it per connection is a no-op.
- The `audit_log` extension columns stay without foreign keys (see [`audit_log` (vuln-scan extensions)](#audit_log-vuln-scan-extensions)).
- Regression tests: `internal/config/db_sqlite_pragmas_test.go`.
- Upgrading an existing SQLite deployment: see [Upgrade notes](deployment.md#upgrade-notes).

## Entity Relationship Diagram

```
┌─────────────────┐       ┌──────────────────┐
│    artifacts     │       │   scan_results   │
│─────────────────│       │──────────────────│
│ PK id (TEXT)     │◀──┐   │ PK id (INTEGER)  │
│ ecosystem        │   │   │ FK artifact_id   │──▶ artifacts.id
│ name             │   │   │ scanned_at       │
│ version          │   │   │ scanner_name     │
│ upstream_url     │   │   │ scanner_version  │
│ sha256           │   │   │ verdict          │
│ size_bytes       │   │   │ confidence       │
│ cached_at        │   │   │ findings_json    │
│ last_accessed_at │   │   │ duration_ms      │
│ storage_path     │   │   └──────────────────┘
└─────────────────┘   │
                      │   ┌──────────────────┐
                      ├──│ artifact_status   │
                      │   │──────────────────│
                      │   │ PK artifact_id   │──▶ artifacts.id
                      │   │ status           │
                      │   │ quarantine_reason │
                      │   │ quarantined_at   │
                      │   │ released_at      │
                      │   │ rescan_due_at    │
                      │   │ rescan_attempts  │
                      │   │ FK last_scan_id  │──▶ scan_results.id
                      │   └──────────────────┘
                      │
                      │   ┌──────────────────┐         ┌────────────────────────┐
                      ├──│   audit_log       │         │   sbom_metadata        │
                      │   │──────────────────│         │────────────────────────│
                      │   │ PK id (INTEGER)  │         │ PK artifact_id         │──▶ artifacts.id
                      │   │ ts               │         │ format                 │
                      │   │ event_type       │         │ blob_path              │
                      │   │ artifact_id      │ logical │ size_bytes             │
                      │   │ FK project_id    │──▶ projects.id  component_count  │
                      │   │ client_ip        │         │ licenses_json          │
                      │   │ user_agent       │         │ generated_at           │
                      │   │ reason           │         │ generator              │
                      │   │ metadata_json    │         └────────────────────────┘
                      │   │ user_email       │
                      │   └──────────────────┘
                      │
                      │   ┌──────────────────────────┐
                      └──│  artifact_project_usage   │
                          │──────────────────────────│
                          │ PK (artifact_id, project_id) │
                          │ FK artifact_id           │──▶ artifacts.id
                          │ FK project_id            │──▶ projects.id
                          │ first_used_at            │
                          │ last_used_at             │
                          │ use_count                │
                          └──────────────────────────┘

┌──────────────────┐     ┌──────────────────────┐    ┌──────────────────────┐
│    projects      │     │   policy_overrides    │    │  tag_digest_history  │
│──────────────────│     │──────────────────────│    │──────────────────────│
│ PK id (SERIAL)   │◀───│ FK project_id (NULL OK)│   │ PK id (INTEGER)      │
│ label (UNIQUE)   │     │ ecosystem            │    │ ecosystem            │
│ display_name     │     │ name                 │    │ name                 │
│ description      │     │ version              │    │ tag_or_version       │
│ created_at       │     │ scope                │    │ digest               │
│ created_via      │     │ kind (allow|deny)    │    │ first_seen_at        │
│ enabled          │     │ reason               │    └──────────────────────┘
└──────────────────┘     │ created_by           │
        ▲                │ created_at           │    ┌──────────────────┐
        │                │ expires_at           │    │   threat_feed    │
        │                │ revoked, revoked_at  │    │──────────────────│
        │                └──────────────────────┘    │ PK sha256 (TEXT) │
        │                                            │ ecosystem        │
        │  ┌──────────────────────────┐              │ package_name     │
        ├─│  project_license_policy   │              │ version          │
        │  │──────────────────────────│              │ reported_at      │
        │  │ PK id (SERIAL)           │              │ source_url       │
        │  │ FK project_id (UNIQUE)   │              │ iocs_json        │
        │  │ mode (inherit|override|  │              └──────────────────┘
        │  │       disabled)          │
        │  │ blocked_json/warned_json │              ┌──────────────────┐
        │  │ allowed_json             │              │    api_keys      │
        │  │ unknown_action           │              │──────────────────│
        │  │ updated_at, updated_by   │              │ PK id (BIGINT)   │
        │  └──────────────────────────┘              │ key_hash (UNIQUE)│
        │                                            │ name             │
        │  ┌──────────────────────────┐              │ owner_email      │
        │  │  global_license_policy   │              │ enabled          │
        │  │  (singleton, id = 1)     │              │ created_at       │
        │  │──────────────────────────│              │ last_used_at     │
        │  │ enabled                  │              │ expires_at       │
        │  │ blocked/warned/allowed   │              └──────────────────┘
        │  │ unknown_action           │
        │  │ on_sbom_error            │
        │  │ or_semantics             │
        │  │ updated_at, updated_by   │
        │  └──────────────────────────┘
        │

┌──────────────────────┐  ┌──────────────────────┐  ┌──────────────────────────┐
│    triage_cache      │  │  popular_packages    │  │  version_diff_results    │
│──────────────────────│  │──────────────────────│  │──────────────────────────│
│ PK cache_key (TEXT)  │  │ PK (ecosystem, name) │  │ PK id (INTEGER)          │
│ ecosystem            │  │ rank                 │  │ artifact_id              │
│ name                 │  │ download_count       │  │ FK previous_artifact     │──▶ artifacts.id
│ version              │  │ last_updated         │  │ diff_at                  │
│ decision             │  └──────────────────────┘  │ files_added/removed/...  │
│ confidence           │                            │ size_ratio               │
│ explanation          │  ┌──────────────────────┐  │ verdict                  │
│ model_used           │  │ package_reputation   │  │ findings_json            │
│ created_at           │  │──────────────────────│  │ ai_verdict/confidence    │
│ expires_at           │  │ PK id (INTEGER)      │  │ ai_explanation           │
└──────────────────────┘  │ ecosystem            │  │ ai_model_used            │
                          │ name                 │  │ ai_prompt_version        │
┌──────────────────────┐  │ maintainers_json     │  │ ai_tokens_used           │
│  schema_migrations   │  │ risk_score           │  │ scanner_version          │
│  data_migrations     │  │ signals_json         │  │ previous_version         │
│  (run-once tables)   │  │ last_checked         │  └──────────────────────────┘
└──────────────────────┘  └──────────────────────┘
```

## Tables

### `artifacts`

Stores metadata about every artifact that has been downloaded and cached.

| Column | Type | Description |
|---|---|---|
| `id` | TEXT PK | Composite key: `"{ecosystem}:{name}:{version}"` |
| `ecosystem` | TEXT NOT NULL | Package ecosystem (`pypi`, `npm`, `nuget`, `docker`, `maven`, `rubygems`, `go`) |
| `name` | TEXT NOT NULL | Package name |
| `version` | TEXT NOT NULL | Package version |
| `upstream_url` | TEXT NOT NULL | URL from which the artifact was downloaded |
| `sha256` | TEXT NOT NULL | SHA-256 hash of the artifact file |
| `size_bytes` | BIGINT NOT NULL | Artifact file size in bytes. **Docker note:** for `ecosystem='docker'` rows this is the size of the **manifest JSON document** (typically 800 B – 10 KB), not the size of the image. The real "image size" lives in `docker_manifest_meta.total_size_bytes` and is surfaced in the API as `image_size_bytes`. |
| `cached_at` | DATETIME NOT NULL | When the artifact was first cached |
| `last_accessed_at` | DATETIME NOT NULL | Last time a client requested this artifact |
| `storage_path` | TEXT NOT NULL | Relative path within the cache directory |

**Go struct:** `model.Artifact` (`internal/model/artifact.go`)

The `ID()` method computes the composite key: `fmt.Sprintf("%s:%s:%s", a.Ecosystem, a.Name, a.Version)`. When `Filename` is non-empty (e.g., PyPI wheels with distinct filenames per platform), the ID includes a fourth part: `fmt.Sprintf("%s:%s:%s:%s", a.Ecosystem, a.Name, a.Version, a.Filename)`.

**Indexes:**
- `idx_artifacts_ecosystem_name ON (ecosystem, name)`
- `idx_artifacts_name_version ON (name, version)`
- `idx_artifacts_cached_at ON (cached_at DESC)` — used for activity-style sorting
- `idx_artifacts_eco_name_cached ON (ecosystem, name, cached_at DESC)` — composite index for efficient previous-version lookup (used by version-diff scanner)
- `idx_artifacts_last_accessed ON (last_accessed_at)` — used by the rescan scheduler and LRU eviction

### `scan_results`

One row per artifact per scanner run. Multiple scanners produce multiple rows for the same artifact.

| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK AUTOINCREMENT | Unique scan result ID |
| `artifact_id` | TEXT NOT NULL FK | References `artifacts.id` |
| `scanned_at` | DATETIME NOT NULL | Scan start timestamp |
| `scanner_name` | TEXT NOT NULL | Scanner identifier (e.g., `builtin-hash-verifier`, `trivy`, `guarddog`) |
| `scanner_version` | TEXT NOT NULL | Scanner version at time of scan |
| `verdict` | TEXT NOT NULL | `CLEAN`, `SUSPICIOUS`, or `MALICIOUS` |
| `confidence` | REAL NOT NULL | Confidence score 0.0 to 1.0 |
| `findings_json` | TEXT NOT NULL | JSON array of `Finding` objects |
| `duration_ms` | INTEGER NOT NULL | Scan duration in milliseconds |

**Go struct:** `model.ScanResult` (`internal/model/scan.go`)

**Indexes:** `idx_scan_results_artifact ON (artifact_id)`

#### Finding JSON Structure

Each element in `findings_json` follows this structure:

```json
{
  "severity": "HIGH",
  "category": "obfuscation",
  "description": "Base64-encoded exec() call detected in setup.py",
  "location": "setup.py:42",
  "iocs": ["models.litellm.cloud"]
}
```

Severity levels: `INFO`, `LOW`, `MEDIUM`, `HIGH`, `CRITICAL`

### `artifact_status`

Denormalized current status for each artifact. Enables fast lookups without joining scan_results. One row per artifact (1:1 with `artifacts`).

The status is shared by all projects. Writers use the **shared policy verdict**: no override, no project, global license policy ([ADR-023](adr/ADR-023-per-project-override-precedence.md)). A `QUARANTINED` row is **soft** only when `quarantine_reason` starts with `soft quarantine: ` (`model.IsHardQuarantine`); every other reason, including an empty one, is **hard**. A hard quarantine blocks every project, and the upsert in `adapter.InsertArtifact` never overwrites it (`ON CONFLICT ... DO UPDATE ... WHERE`). A soft quarantine is served to a project that holds an active ALLOW override; a soft license quarantine (`soft quarantine: license policy:`) is also served to a project whose own license policy allows the license. A retryable required-scanner outage writes `PENDING_SCAN` with reason `scan pending: required scanner unavailable` and `rescan_due_at`.

| Column | Type | Description |
|---|---|---|
| `artifact_id` | TEXT PK FK | References `artifacts.id` |
| `status` | TEXT NOT NULL | `CLEAN`, `SUSPICIOUS`, `QUARANTINED`, or `PENDING_SCAN` |
| `quarantine_reason` | TEXT | Human-readable reason for quarantine |
| `quarantined_at` | DATETIME | When the artifact was quarantined |
| `released_at` | DATETIME | When the artifact was released from quarantine |
| `rescan_due_at` | DATETIME | When a rescan should be triggered (used by manual rescan) |
| `last_scan_id` | INTEGER FK | References `scan_results.id` — the most recent scan |
| `rescan_attempts` | INTEGER NOT NULL | Consecutive failed rescan attempts of a `PENDING_SCAN` row (default 0). The scheduler doubles the retry delay per failure and writes `SCAN_UNAVAILABLE` only on the first one. A successful rescan, a manual rescan and a fresh fetch reset it to 0 |

**Go struct:** `model.ArtifactStatus` (`internal/model/artifact.go`)

Key method: `IsServable() bool` — returns `true` if status is not `QUARANTINED`. Adapters use `adapter.QuarantineBlocks`, which adds the per-project exception for soft quarantines ([ADR-023](adr/ADR-023-per-project-override-precedence.md)).

**Status transitions:**

```
                    ┌─────── rescan ───────┐
                    ▼                      │
PENDING_SCAN ──▶ CLEAN ──▶ QUARANTINED ───┘
                    │            ▲
                    ▼            │
               SUSPICIOUS ──────┘
```

- `PENDING_SCAN` → set on manual rescan request
- `CLEAN` → default after scan returns no actionable findings
- `SUSPICIOUS` → scan found concerning patterns below block threshold
- `QUARANTINED` → scan returned MALICIOUS or manual quarantine by admin. A release does not change the status; it creates a project ALLOW override.

**Indexes:**
- `idx_artifact_status_status ON (status)` — for "list all quarantined" / "list all pending scan" admin queries
- `idx_artifact_status_rescan ON (status, rescan_due_at)` — used by the rescan scheduler to find PENDING_SCAN artifacts ready for re-evaluation

### `audit_log`

**Append-only** log of all significant events. No UPDATE or DELETE operations are ever performed on this table.

| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK AUTOINCREMENT | Unique entry ID |
| `ts` | DATETIME NOT NULL | Event timestamp |
| `event_type` | TEXT NOT NULL | Event type (see below) |
| `artifact_id` | TEXT | Related artifact ID (may be null for system events) |
| `client_ip` | TEXT | Client IP address for request events |
| `user_agent` | TEXT | Client user-agent string |
| `reason` | TEXT | Human-readable reason or description |
| `metadata_json` | TEXT | Additional JSON metadata |
| `user_email` | TEXT DEFAULT '' | Email of the user who performed the action (v1.1, set when OIDC auth is active) |
| `project_id` | INTEGER FK | References `projects.id` — set when the event was driven by a per-project request (added by migration 019, may be NULL for system events) |

**Event types:**

| Event | When |
|---|---|
| `SERVED` | Artifact successfully served to a client |
| `BLOCKED` | Artifact blocked due to MALICIOUS verdict |
| `QUARANTINED` | Artifact placed in quarantine |
| `SCAN_UNAVAILABLE` | A required scanner failed and `policy.on_scan_error` forced fail-closed (ADR-012) |
| `RELEASED` | Artifact released from quarantine by admin |
| `SCANNED` | Scan completed for an artifact |
| `OVERRIDE_CREATED` | Policy override created via API |
| `OVERRIDE_REVOKED` | Policy override revoked via API |
| `OVERRIDE_RENAMED` | Policy override name rewritten in place by a data migration (`048_npm_scoped_artifact_ids`; `user_email` `migration:048`) |
| `TAG_MUTATED` | Upstream tag/version digest changed (tag mutability detection) |
| `RESCAN_QUEUED` | Manual rescan triggered via API |
| `ALLOWED_WITH_WARNING` | Artifact served but a non-blocking warning was attached (e.g. license warn) |
| `SERVED_UNDER_OVERRIDE` | Soft-quarantined or unscanned artifact served to a project through its ALLOW override; reason holds `override_id` and the shared reason, `project_id` is set. Cache hits write it at most once per hour per (artifact, project, override); fresh-scan serves always write it ([ADR-023](adr/ADR-023-per-project-override-precedence.md)) |
| `ARTIFACT_ID_MIGRATED` | A data migration rewrote an artifact id or the name of an override keyed on it; `artifact_id` is the new id, `metadata_json` holds `migration`, `old_artifact_id` and `repo_id` (or `deleted_repo_id` / `repo_name` for a deleted content-less internal repository row); `user_email` is `migration:<n>`. Written by data migrations 050 (internal Docker images, #414) and 051 (pull-through Docker images, #415); their override changes use `OVERRIDE_RENAMED` / `OVERRIDE_CREATED` / `OVERRIDE_REVOKED`. 051 also writes one for a DENY override it could not move (`metadata_json.action = deny_unmapped`, empty `artifact_id`): the override stays unchanged but no longer applies |
| `LICENSE_BLOCKED` | Artifact blocked by SPDX license policy, including missing license data under a strict (allowlist / `unknown_action: block`) policy. The cache-hit gate writes it at most once per minute per (artifact, project), so a refused docker pull (manifest HEAD + GET) leaves one row |
| `LICENSE_WARNED` | Artifact served with a license-policy warning |
| `LICENSE_CHECK_SKIPPED` | License evaluation skipped (disabled, or SBOM unavailable per `on_sbom_error`) |
| `PROJECT_NOT_FOUND` | Strict-mode request referenced an unknown project label |
| `PROJECT_DISABLED` | Proxy request refused (403) because its Basic-auth user names a disabled project; `project_id` is the disabled project, `user_email` the API key owner (or the user name for the global token) (#417). Written at most once per minute per (project, credential) on each replica (`auth.DisabledProjectAuditInterval`); every request is still refused |
| `SBOM_GENERATED` | Per-project CycloneDX 1.5 SBOM exported via `GET /api/v1/projects/{id}/sbom` (`metadata_json`: `project_label`, `size_bytes`, `format`) |
| `INTEGRITY_VIOLATION` | Cached or upstream artifact bytes no longer match the recorded SHA-256 |
| `ARTIFACT_DELETED` | Artifact removed from cache and store via the admin API |
| `SCANNER_VERDICT_DOWNGRADED` | version-diff downgraded a scanner verdict (`metadata_json`: scanner, original/downgraded verdict, AI confidence) |
| `sbom_uploaded` | SBOM uploaded for a project |
| `scan_run_failed` | A vulnerability scan run failed |
| `scan_run_reaped` | Stale-run reaper aged out a scan run stuck in `pending`/`running` (janitorial, not a failure) |
| `rescan_triggered` | Vulnerability rescan triggered |
| `ignore_created` / `ignore_revoked` / `ignore_expired` | Vulnerability ignore rule lifecycle |
| `ai_draft_called` / `ai_draft_accepted` | AI-drafted ignore justification requested / accepted |
| `anomaly_acknowledged` | Scan anomaly acknowledged by an admin |
| `api_key_scope_changed` | API key scopes edited (`metadata_json`: old/new scopes, added/removed) |
| `api_key_renamed` | API key renamed (no scope change) |
| `api_key_regenerated` | API key got a new secret; the old one stopped working |
| `super_token_used` | Global super-token authenticated a request |
| `repo_url_changed` | Project repository URL edited |
| `sbom_integrity_violation` | Stored SBOM SHA-256 mismatch detected on read |
| `vuln_notification_sent` | Per-project e-mail about new CRITICAL findings sent (recipient addresses are not stored) |
| `notification_recipients_changed` | Project notification recipient list edited |
| `scan.new_critical` / `scan.new_high` / `scan.anomaly_detected` / `ignore.expired` | Vulnerability scan alert events consumed by the alerter (opt-in) |

The `event_type` enums in `docs/api/openapi.yaml` (`AuditEntry` and the `listAudit` filter) must list every `model.EventType` constant; `TestAuditEventTypes_OpenAPIEnums_ContainEveryConstant` in `internal/model` fails when one is missing.

**Go struct:** `model.AuditEntry` (`internal/model/audit.go`)

**Indexes:**
- `idx_audit_log_ts ON (ts)`
- `idx_audit_log_event_type ON (event_type, ts)` — used by alert system per-channel filtering
- `idx_audit_log_artifact_event ON (artifact_id, event_type)` — for per-artifact audit lookups (added by migration 014)
- `idx_audit_project ON (project_id, ts)` — for per-project audit lookups (added by migration 019)

### `threat_feed`

Stores entries from the community threat feed. Used by the built-in threat feed checker scanner for fast-path SHA256 lookups.

| Column | Type | Description |
|---|---|---|
| `sha256` | TEXT PK | SHA-256 hash of the known-malicious artifact |
| `ecosystem` | TEXT NOT NULL | Stored ecosystem of the artifact ID, namespaced for an extra upstream index (`npm__private`), so a public and a private package with the same name@version keep separate histories |
| `package_name` | TEXT NOT NULL | Package name |
| `version` | TEXT | Specific version (may be null) |
| `reported_at` | DATETIME NOT NULL | When the threat was first reported |
| `source_url` | TEXT | Link to the threat report |
| `iocs_json` | TEXT | JSON array of indicators of compromise |

**Go struct:** `model.ThreatFeedEntry` (`internal/model/threat.go`)

**Indexes:** `idx_threat_feed_ecosystem ON (ecosystem, package_name)`

Entries are upserted by the `threatfeed.Client` during periodic refresh with `INSERT … ON CONFLICT (sha256) DO UPDATE` — ANSI, so the same statement runs on the PostgreSQL backend, and it updates the row in place rather than deleting and re-inserting it.

### `policy_overrides`

User-created per-project exceptions that allow (or deny) artifacts in the policy engine regardless of scanner findings. Supports both version-specific and package-wide overrides with optional expiration.

| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK AUTOINCREMENT | Override ID |
| `ecosystem` | TEXT NOT NULL | Package ecosystem |
| `name` | TEXT NOT NULL | Package name |
| `version` | TEXT NOT NULL DEFAULT '' | Package version (empty for package-scope overrides) |
| `scope` | TEXT NOT NULL | `version` (specific version) or `package` (all versions) |
| `reason` | TEXT NOT NULL DEFAULT '' | Reason for override (e.g., "False positive: safe package") |
| `created_by` | TEXT NOT NULL DEFAULT 'api' | User/API key that created the override |
| `created_at` | DATETIME NOT NULL | Creation timestamp |
| `expires_at` | DATETIME | Optional expiration (null = never expires) |
| `revoked` | BOOLEAN NOT NULL DEFAULT 0 | Soft-delete flag |
| `revoked_at` | DATETIME | When the override was revoked |
| `project_id` | INTEGER FK ON DELETE CASCADE | References `projects.id` (added by migration 026). An override applies only to requests from this project. Since [ADR-023](adr/ADR-023-per-project-override-precedence.md) every API endpoint writes a non-NULL value; a legacy row with NULL never matches. |
| `kind` | TEXT NOT NULL DEFAULT 'allow' | `allow` (whitelist) or `deny` (blacklist) — enforced by `CHECK (kind IN ('allow', 'deny'))` (added by migration 026) |

**Go struct:** `model.PolicyOverride` (`internal/model/override.go`)

Key method: `Matches(ecosystem, name, version string) bool` — checks if the override applies to a given artifact, accounting for scope, revocation, and expiration. Note: the policy engine uses a direct SQL query for override matching (`engine.go:lookupOverride()` / `queryOverride()`), not this Go method.

**Indexes:**
- `idx_policy_overrides_lookup ON (ecosystem, name, version, revoked)` — fast override lookup
- `idx_policy_overrides_unique_active ON (ecosystem, (CASE WHEN ecosystem = 'nuget' OR SUBSTR(ecosystem, 1, 7) = 'nuget__' THEN LOWER(name) ELSE name END), (CASE WHEN ecosystem = 'nuget' OR SUBSTR(ecosystem, 1, 7) = 'nuget__' THEN LOWER(version) ELSE version END), scope, COALESCE(project_id, 0), kind) WHERE revoked = FALSE` — partial unique index preventing duplicate active overrides for the same (artifact, scope, project, kind) tuple. NuGet names and versions (also `nuget__<index>`) are compared case-insensitively; every other ecosystem compares the stored name and version exactly. The `COALESCE(project_id, 0)` lets a legacy `NULL` row coexist with project-scoped overrides on the same package. The index filters on `revoked` only, so an expired but never revoked row still holds the slot; the override create paths revoke such a row (with an `OVERRIDE_REVOKED` audit row) in the same transaction before inserting the new one (#422). Created by migration 026 with a case-exact `name`; rebuilt in its current form by data migrations `045_override_unique_index_canonical_name` and `049_nuget_canonical_artifact_ids`. The canonical definition is the `overrideUniqueActiveIndexSQL` constant in `internal/config/data_migrations.go` (the 026 SQL files are kept as applied, with a pointer comment).
- `idx_policy_overrides_project_lookup ON (project_id, ecosystem, name, version, revoked)` — fast per-project override lookup (added by migration 026)

#### License-block releases live per-project (migration 036)

License-policy decisions are project-scoped: project A may block GPL-3.0 while project B allows it. Releasing a license-blocked artifact via a global override would have the wrong blast radius — every project would silently inherit the waiver. Migration **036_license_overrides_per_project.sql** therefore makes `policy_overrides.project_id != NULL` (`kind='allow'`) the canonical home for license releases — see [ADR-008](adr/ADR-008-license-overrides-per-project.md) for the architectural rationale:

- **Backfill.** For every existing project, the migration mirrors active global `manual release` rows into per-project allow rows (`created_by='migration:036'`). Globals stay (revoked=FALSE). Since ADR-023 the engine ignores them. The migration is idempotent (`NOT EXISTS` guard + `ON CONFLICT DO NOTHING`) and safe to re-run.
- **Runtime guard (removed by ADR-023).** `POST /api/v1/artifacts/{id}/release` used to refuse license-flavoured quarantines with HTTP 409. Since [ADR-023](adr/ADR-023-per-project-override-precedence.md) the endpoint requires `project_id` and always writes a per-project allow row, so the guard and `internal/api/license_predicate.go` are gone. The endpoint now returns 409 `hard_quarantine` only for a hard quarantine.
- **UI.** The Project Detail **Overrides** tab lists active per-project allow/deny rows with a per-row Revoke (it replaced the former "Project license overrides" panel, #387). The global Artifact Detail panel swaps its Release button for an info banner when the artifact is license-quarantined.

Since ADR-023 every quarantine reason uses the same per-project release flow. Hard quarantines (integrity violations, tag mutability, sandbox, manual) cannot be released.

#### Overrides become per project (migration 041)

Epic #382 makes override resolution strictly per project: a project only consults rows whose `project_id` is its own, and global rows (`project_id IS NULL`) no longer match anything. Before that change a project resolved `own DENY > own ALLOW > global ALLOW`; global DENY rows and rows of other projects never applied. Migration **041_replicate_overrides_to_projects.sql** (SQLite and PostgreSQL twins, identical semantics, ANSI SQL) carries the existing exceptions over so no build breaks on the first run after the upgrade. It runs four steps:

1. **Restore migration-036 authors.** Migration 036 copied global `manual release` rows into every project with `created_by='migration:036'` and the source's `created_at`, and never revoked the source. For each such copy whose global source still exists (same `ecosystem, name, version, scope`, `reason='manual release'`, same `created_at`), the migration sets `created_by` to the source's author and `reason` to `manual release (auto-added to this project by migration 041)`. Copies with no matching source (the global row was purged) keep `created_by='migration:036'` and their old reason.
2. **Make room for longer copies.** Revoked rows keep their history and get a reason suffix saying why.
   - An expired but never revoked own ALLOW row still occupies the `idx_policy_overrides_unique_active` slot (the index filters on `revoked` only). Where a copy is about to land on the same tuple, that row is revoked (`revoked=TRUE`, `revoked_at=CURRENT_TIMESTAMP`, reason suffix ` (revoked by migration 041: expired, replaced by copy)`); otherwise the copy would hit `ON CONFLICT DO NOTHING` and the project would lose the exception.
   - An active own ALLOW row that expires before some source does (source `expires_at` NULL or later) is revoked the same way, reason suffix ` (revoked by migration 041: expires before the copied override)`. Before the upgrade the project fell back to the global ALLOW when its own row expired; with globals revoked that fallback is gone. Revoking and copying (rather than extending the own row's `expires_at`) leaves the owner's row exactly as its author wrote it, and the active row then names the author of the longer exception. An own row with no expiry, or one that outlasts every source, is kept untouched.
3. **Copy ALLOW rows into every project.** Source: every active (`revoked=FALSE`, `expires_at` NULL or in the future) **ALLOW** row, global or from another project. Target: every existing project that does not already hold an active ALLOW row on the same `(ecosystem, name, version, scope)`. Copies keep the source's `created_by`, `created_at` and `expires_at`; `reason` gets the suffix ` (auto-added to this project by migration 041)` (not appended twice). When several sources share a tuple, the longest window wins (no expiry, then the latest `expires_at`), then the global row, then the newest `created_at`, then the highest `id`, so the copy is deterministic and never shorter than the best exception the project could resolve.
4. **Revoke globals.** Every remaining active global row (ALLOW and DENY) is revoked, never deleted: `revoked=TRUE`, `revoked_at=CURRENT_TIMESTAMP`, and `reason` gets the suffix ` (revoked by migration 041: overrides are per project now)`. The table has no `revoked_by` column, so that suffix is the migration's signature.

**DENY rows are not copied.** A global DENY was never consulted, and another project's DENY never applied to this project, so copying either would newly block packages. A project's own DENY stays and still beats the copied ALLOW, exactly as it beat the global ALLOW before.

**Effect per project.** For every project and every package, the per-project-only resolution after the migration equals the global-aware resolution before it, with one deliberate exception (Variant A, decided 2026-12-16): a package that a project did not resolve at all but that another project allowed is now allowed in this project too. Owners review and revoke those extra rows. `TestMigration041_EveryProject_ResolvesSameAsBefore` (`internal/config/migration_041_test.go`) pins this.

**Finding the copies.** Every copied row has a `reason` ending in `(auto-added to this project by migration 041)`. `GET /api/v1/projects/{id}/overrides?auto_added=true` returns only those rows (constant `api.AutoAddedOverrideReasonMarker`). In SQL: `WHERE reason LIKE '%(auto-added to this project by migration 041)'`.

**Idempotency.** Each step only touches rows its predicates still select (`created_by='migration:036'`, `revoked=FALSE`, `NOT EXISTS` an equal active row), and the insert ends with `ON CONFLICT DO NOTHING` against the unique partial index. Re-running the body changes nothing. Projects created after the upgrade start empty.

### `docker_repositories`

Tracks known Docker image repositories, both upstream (proxied) and internal (pushed).

| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK AUTOINCREMENT | Repository ID |
| `registry` | TEXT NOT NULL DEFAULT '' | Registry hostname (empty for internal) |
| `name` | TEXT NOT NULL | Image name (e.g. `library/nginx`, `myteam/myapp`) |
| `is_internal` | BOOLEAN (SQLite: INTEGER) NOT NULL DEFAULT FALSE | TRUE / 1 for pushed (internal) images |
| `created_at` | DATETIME NOT NULL | Creation timestamp |
| `last_synced_at` | DATETIME | Last sync timestamp |
| `sync_enabled` | BOOLEAN (SQLite: INTEGER) NOT NULL DEFAULT TRUE | Whether scheduled sync is enabled |

**Go struct:** `docker.DockerRepository` (`internal/adapter/docker/repos.go`)

**Indexes:** `idx_docker_repos_registry_name ON (registry, name)` (UNIQUE)

### `docker_tags`

Maps tag names to manifest digests for Docker repositories. Used primarily for pushed images.

| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK AUTOINCREMENT | Tag ID |
| `repo_id` | INTEGER NOT NULL FK | References `docker_repositories.id` |
| `tag` | TEXT NOT NULL | Tag name (e.g. `v1.0`, `latest`) |
| `manifest_digest` | TEXT NOT NULL | SHA256 digest of the manifest |
| `artifact_id` | TEXT FK | References `artifacts.id` (nullable) |
| `created_at` | DATETIME NOT NULL | Creation timestamp |
| `updated_at` | DATETIME NOT NULL | Last update timestamp |

**Go struct:** `docker.DockerTag` (`internal/adapter/docker/tags.go`)

**Unique constraint:** `(repo_id, tag)` — each tag name is unique per repository. Pushing the same tag again updates the digest (like `docker push myapp:latest`).

**Indexes:**
- `idx_docker_tags_repo_tag ON (repo_id, tag)` (UNIQUE) — enforces the per-repo unique-tag constraint
- `idx_docker_tags_digest ON (manifest_digest)` — reverse lookup digest → tag(s)

### `tag_digest_history`

Tracks all observed digests for each ecosystem/name/version tuple. Used by tag mutability detection (`internal/adapter/mutability.go`) to identify upstream content changes.

| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK AUTOINCREMENT | Entry ID |
| `ecosystem` | TEXT NOT NULL | Package ecosystem |
| `name` | TEXT NOT NULL | Package or image name |
| `tag_or_version` | TEXT NOT NULL | Tag or version string |
| `digest` | TEXT NOT NULL | SHA-256 digest observed for this tag/version |
| `first_seen_at` | TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP | When this digest was first seen |

**Unique constraint:** `(ecosystem, name, tag_or_version, digest)`

**Indexes:** `idx_tag_digest_history_lookup ON (ecosystem, name, tag_or_version)`

### `api_keys`

API keys for proxy endpoint authentication. Keys are either per-user PATs (generated via admin API when OIDC is enabled) or a global shared token.

| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK AUTOINCREMENT | Key ID |
| `key_hash` | TEXT NOT NULL UNIQUE | SHA-256 hash of the API key (plain key is never stored) |
| `name` | TEXT NOT NULL | Human-readable key name |
| `owner_email` | TEXT NOT NULL DEFAULT '' | Email of the key owner (from OIDC) |
| `enabled` | INTEGER NOT NULL DEFAULT 1 | Whether the key is active |
| `created_at` | DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP | Creation timestamp |
| `last_used_at` | DATETIME | Last time the key was used for authentication |
| `expires_at` | DATETIME | Reserved. Not read or enforced: a token stays valid until the key is revoked or regenerated |
| `scopes` | TEXT NOT NULL DEFAULT '' | Comma-separated capability tokens (added by migration 032). Empty string is treated as legacy `proxy:fetch` only. |

**Go struct:** `model.APIKey` (`internal/model/apikey.go`)

**Indexes:** `idx_api_keys_owner_email ON (owner_email)`

**Scope vocabulary** (`model.AllScopes`): `proxy:fetch`, `scan:upload`, `admin:read`, `admin:write`, `keys:manage`. Enforced by the `auth.RequireScope` middleware. The global super-token (`proxy_auth.global_token_env`) carries an implicit `*` wildcard; OIDC operator sessions are injected the full explicit `auth.operatorScopes` set (every scope above).

**Mutability:** `name` and `scopes` of an active key can be changed by its owner through `PATCH /api/v1/api-keys/{id}`; `key_hash` is not touched by such an edit, so the token stays valid and the new scopes apply to its next request. `key_hash` changes only through `POST /api/v1/api-keys/{id}/regenerate`, which issues a new token and ends the old one at once; the row, including `created_at`, stays otherwise the same. Each of these changes is written together with its `audit_log` row in one transaction. Revocation (`enabled = 0`) is permanent, and revoked keys can be neither edited nor regenerated.

### `sessions`

Server-side admin UI sessions (migration 038, extended by 039). The session cookie carries an **opaque random ID**, not the raw OIDC ID token, so logout and expiry are enforced server-side and a captured cookie can be revoked. See [ADR-011](adr/ADR-011-auth-surface-hardening.md) and [ADR-016](adr/ADR-016-rp-initiated-logout.md).

| Column | Type | Description |
|---|---|---|
| `id` | TEXT PK | Opaque random session ID (the cookie value) |
| `subject` | TEXT NOT NULL DEFAULT '' | OIDC `sub` claim |
| `email` | TEXT NOT NULL DEFAULT '' | User email from OIDC |
| `name` | TEXT NOT NULL DEFAULT '' | Display name from OIDC |
| `id_token` | TEXT NOT NULL DEFAULT '' | Raw OIDC ID token, used as `id_token_hint` for RP-initiated logout (migration 039; `''` degrades to local-only logout) |
| `created_at` | DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP | Session creation time |
| `last_seen_at` | DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP | Last request time |
| `expires_at` | DATETIME NOT NULL | Expiry enforced server-side: `auth.session_ttl` after login or the last refresh, never past `created_at + auth.session_max_lifetime` (see ADR-024). The cap is re-applied on every read, so a row whose stored `expires_at` is later than `created_at + auth.session_max_lifetime` (written before the cap existed or before the setting was lowered) is treated as expired at the cap |

**Indexes:** `idx_sessions_expires_at ON (expires_at)` — for the expiry sweep. The janitor deletes rows with `expires_at <= now` **or** `created_at <= now - session_max_lifetime`; the `created_at` branch has no index, which is fine for the small `sessions` table.

### `triage_cache`

Caches AI triage decisions for balanced policy mode. When the policy engine queries the AI triage service, the result is cached here to avoid redundant LLM calls for the same artifact.

| Column | Type | Description |
|---|---|---|
| `cache_key` | TEXT PK | Hash-based cache key (ecosystem + name + version + findings hash) |
| `ecosystem` | TEXT NOT NULL | Package ecosystem |
| `name` | TEXT NOT NULL | Package name |
| `version` | TEXT NOT NULL | Package version |
| `decision` | TEXT NOT NULL | Triage decision (`ALLOW`, `BLOCK`, `QUARANTINE`) |
| `confidence` | REAL NOT NULL | Decision confidence 0.0 to 1.0 |
| `explanation` | TEXT NOT NULL | LLM-generated explanation for the decision |
| `model_used` | TEXT NOT NULL | LLM model identifier used for the triage |
| `created_at` | TIMESTAMP NOT NULL | When the triage decision was made |
| `expires_at` | TIMESTAMP NOT NULL | TTL expiration (default 7 days) |

**Indexes:** `idx_triage_cache_expires ON (expires_at)` — for efficient expired entry cleanup

### `popular_packages`

Stores popular package names per ecosystem, used by the typosquat scanner for name-based attack detection. Seeded from embedded data on first run.

| Column | Type | Description |
|---|---|---|
| `ecosystem` | TEXT NOT NULL | Package ecosystem |
| `name` | TEXT NOT NULL | Popular package name |
| `rank` | INTEGER NOT NULL | Popularity rank within ecosystem |
| `download_count` | INTEGER | Download count (when available) |
| `last_updated` | DATETIME NOT NULL | When the entry was last refreshed |

**Primary Key:** `(ecosystem, name)`

**Indexes:** `idx_popular_packages_ecosystem ON (ecosystem, rank)` — for efficient top-N queries

### `version_diff_results`

Stores the results of cross-version comparison analysis performed by the version diff scanner. The schema was extended by migration `024_version_diff_ai_columns.sql` to support both the legacy heuristic scanner (rows with all-NULL AI columns) and the new AI-driven scanner (rows with non-NULL `ai_model_used` + `ai_prompt_version`).

| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK AUTOINCREMENT | Result ID |
| `artifact_id` | TEXT NOT NULL | Artifact being analyzed |
| `previous_artifact` | TEXT NOT NULL FK | References `artifacts.id` — the previously cached version |
| `diff_at` | DATETIME NOT NULL | When the diff was performed |
| `verdict` | TEXT NOT NULL | Scanner verdict (`CLEAN` or `SUSPICIOUS`) |
| `findings_json` | TEXT NOT NULL | JSON array of `Finding` objects |
| `previous_version` | TEXT | Version string of the previous artifact (nullable; populated by AI scanner) |
| `files_added` | INTEGER | Number of new files in new version (nullable since migration 024) |
| `files_removed` | INTEGER | Number of removed files (nullable since migration 024) |
| `files_modified` | INTEGER | Number of modified files (nullable since migration 024) |
| `size_ratio` | REAL | Ratio of new version size to old version size (nullable since migration 024) |
| `max_entropy_delta` | REAL | Maximum Shannon entropy increase across files (nullable since migration 024) |
| `new_dependencies` | TEXT | JSON array of newly added dependencies |
| `sensitive_changes` | TEXT | JSON array of changed security-sensitive files |
| `ai_verdict` | TEXT | AI scanner verdict (nullable; NULL for legacy heuristic rows) |
| `ai_confidence` | REAL | AI confidence score 0.0–1.0 (nullable) |
| `ai_explanation` | TEXT | Human-readable AI explanation of the verdict (nullable) |
| `ai_model_used` | TEXT | AI model identifier (e.g. `gpt-5.4-mini`) (nullable) |
| `ai_prompt_version` | TEXT | SHA[:12] of the AI bridge system prompt at scan time (nullable) |
| `ai_tokens_used` | INTEGER | Total tokens consumed by the AI call (nullable) |
| `scanner_version` | TEXT | Version of the version-diff scanner that produced the row (nullable; legacy heuristic rows are NULL, v2.0+ rows write `'2.0.0'`) — added by migration 025 |

**Indexes:**
- `idx_version_diff_artifact ON (artifact_id)` — legacy artifact lookup index
- `uq_version_diff_pair UNIQUE ON (artifact_id, previous_artifact, ai_model_used, ai_prompt_version)` — idempotency cache key; rolling out a new model or prompt version invalidates all previous cache entries automatically
- `idx_version_diff_scanner_version ON (scanner_version)` — for filtering rows by scanner generation (added by migration 025)
- `idx_version_diff_verdict_diff_at ON (verdict, diff_at)` — used by `VersionDiffRetentionScheduler.runOnce` (`DELETE WHERE verdict='CLEAN' AND diff_at < ?`) (added by migration 025)

**NULL-distinct semantics of `uq_version_diff_pair`:** SQL `UNIQUE` treats `NULL` as distinct from every other value (including another `NULL`). This means legacy heuristic rows (with `ai_model_used = NULL` and `ai_prompt_version = NULL`) coexist in the same table alongside new AI-scanner rows that carry non-NULL values for both columns. A fresh AI scan with the same artifact pair but a different model or prompt version inserts a new row rather than colliding with an existing one.

**Indexes on `artifacts` table (added by migration 016, not 024):**
- `idx_artifacts_eco_name_cached ON artifacts(ecosystem, name, cached_at DESC)` — composite index for efficient previous-version lookup

### `package_reputation`

Caches upstream registry metadata and risk scores for the reputation scanner.

| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK AUTOINCREMENT | Entry ID |
| `ecosystem` | TEXT NOT NULL | Package ecosystem |
| `name` | TEXT NOT NULL | Package name |
| `maintainers_json` | TEXT | JSON array of maintainer objects |
| `first_published` | DATETIME | When the package was first published |
| `latest_published` | DATETIME | When the latest version was published |
| `version_count` | INTEGER | Total number of published versions |
| `download_count` | INTEGER | Download count (when available) |
| `has_source_repo` | BOOLEAN NOT NULL DEFAULT 0 | Whether a source repository is linked |
| `source_repo_url` | TEXT | URL of the source repository |
| `description` | TEXT | Package description |
| `risk_score` | REAL NOT NULL DEFAULT 0.0 | Composite risk score (0.0–1.0) |
| `signals_json` | TEXT NOT NULL DEFAULT '{}' | JSON object of evaluated signal results |
| `last_checked` | DATETIME NOT NULL | When metadata was last fetched from upstream |

**Unique index:** `idx_package_reputation_eco_name ON (ecosystem, name)`

Entries older than `retention_days` (default 30) are cleaned up by a background goroutine at scanner startup.

### `projects`

Logical project / namespace used to scope artifact usage, license policy, and policy overrides. Projects are created lazily on first use (a request carrying a `?project=<label>` parameter) — the seed `default` project is inserted by migration 018 and is used when no `project=` is provided.

| Column | Type | Description |
|---|---|---|
| `id` | SERIAL PK | Project ID |
| `label` | TEXT NOT NULL UNIQUE | URL-safe slug (e.g. `default`, `team-platform`) — what clients pass in the `?project=` query parameter |
| `display_name` | TEXT | Human-readable name |
| `description` | TEXT | Optional description |
| `created_at` | TIMESTAMPTZ NOT NULL | Creation timestamp |
| `created_via` | TEXT NOT NULL DEFAULT 'lazy' | One of `lazy` (auto-created on request), `api` (explicit admin call), `seed` (the bootstrap row) |
| `enabled` | BOOLEAN NOT NULL DEFAULT TRUE | `FALSE` = disabled (#417): proxy requests naming the label get 403 `project_disabled` and a `PROJECT_DISABLED` audit row (no fallback to `default` or another project, no lazy re-creation; disabling `default` refuses empty-username requests), its ALLOW overrides do not apply, and override creation, CVE-ignore creation on its components and SBOM upload answer 409. Other replicas see the change within `projects.cache_ttl`. With `proxy_auth` off requests carry no project at all, so disabling `default` has no effect there |

**Go struct:** `model.Project` (`internal/model/project.go`)

**Indexes:** `idx_projects_label ON (label)` (UNIQUE)

Referenced by `artifact_project_usage`, `audit_log`, `policy_overrides`, and `project_license_policy`.

### `artifact_project_usage`

Cross-table linking artifacts to the projects that have requested them. Updated on every successful artifact serve so the admin UI can show per-project package usage and last-used timestamps.

| Column | Type | Description |
|---|---|---|
| `artifact_id` | TEXT NOT NULL FK | References `artifacts.id` (ON DELETE CASCADE) |
| `project_id` | INTEGER NOT NULL FK | References `projects.id` (ON DELETE CASCADE) |
| `first_used_at` | TIMESTAMPTZ NOT NULL | First time this project requested this artifact |
| `last_used_at` | TIMESTAMPTZ NOT NULL | Most recent request timestamp |
| `use_count` | INTEGER NOT NULL DEFAULT 1 | Total request count |

**Primary Key:** `(artifact_id, project_id)`

**Indexes:** `idx_apu_project_last_used ON (project_id, last_used_at DESC)` — for "recent activity in project X" queries

### `sbom_metadata`

Per-artifact SBOM blob pointer plus extracted licenses. The actual SBOM document (CycloneDX/SPDX JSON) lives on disk at `blob_path`; this row stores the index. Used by the license policy engine to evaluate the global/per-project license policies without re-parsing the SBOM on every request.

| Column | Type | Description |
|---|---|---|
| `artifact_id` | TEXT PK FK | References `artifacts.id` (ON DELETE CASCADE) |
| `format` | TEXT NOT NULL | SBOM format (e.g. `cyclonedx-1.5`, `spdx-2.3`) |
| `blob_path` | TEXT NOT NULL | Relative path to the SBOM blob in the cache directory |
| `size_bytes` | BIGINT NOT NULL | Size of the SBOM document |
| `component_count` | INTEGER NOT NULL DEFAULT 0 | Number of components extracted from the SBOM |
| `licenses_json` | TEXT NOT NULL DEFAULT '[]' | JSON array of unique SPDX license IDs found across components |
| `generated_at` | TIMESTAMPTZ NOT NULL | When the SBOM was generated |
| `generator` | TEXT NOT NULL | SBOM generator name (e.g. `trivy`, `syft`) |

**Indexes:** `idx_sbom_generated_at ON (generated_at)` — for retention/cleanup queries

The licenses surfaced in the admin UI's Artifacts list (`ArtifactWithStatus.licenses`) come from this table — the API joins `artifacts ⨝ artifact_status ⨝ sbom_metadata` and decodes `licenses_json`.

### `docker_manifest_meta`

Sidecar table that holds parsed Docker/OCI manifest metadata 1:1 with `artifacts.id` for `ecosystem='docker'` rows. Surfaces real "image size" (`config.size + sum(layers[].size)`) in the admin UI without polluting the generic `artifacts` table with ecosystem-specific columns. Populated on every Docker manifest persist (`internal/adapter/docker/manifest_meta.go:ParseManifestMeta`); existing rows are filled by the `028_docker_manifest_meta_backfill` data migration that runs at startup once the cache backend is wired up.

| Column | Type | Description |
|---|---|---|
| `artifact_id` | TEXT PK FK | References `artifacts.id` (ON DELETE CASCADE). 1:1 with the docker artifact row. |
| `media_type` | TEXT NOT NULL | Manifest media type (e.g. `application/vnd.oci.image.manifest.v1+json`). |
| `is_index` | BOOLEAN NOT NULL DEFAULT FALSE | TRUE for manifest list / OCI image index manifests (no `layers[]`). |
| `is_attestation` | BOOLEAN NOT NULL DEFAULT FALSE | TRUE for BuildKit attestation manifests (in-toto config or `vnd.docker.reference.type=attestation-manifest` annotation). UI renders these distinctly so operators don't read their tiny total as a real image. |
| `total_size_bytes` | BIGINT NULL | `config.size + sum(layers[].size)`. NULL for index rows, for manifests we couldn't parse, and for any input where summing would overflow / a layer reports a negative size. |
| `layer_count` | INTEGER NULL | `len(layers)`. NULL for index rows. |
| `architecture` | TEXT NULL | Optional, populated when the manifest body itself carries `platform.architecture` (rare on per-arch manifests, common inside an index). |
| `os` | TEXT NULL | As above for `platform.os`. |
| `schema_version` | INTEGER NOT NULL DEFAULT 1 | Parser-version pin. Bumping `ManifestMetaSchemaVersion` does NOT trigger a re-parse of existing rows — to re-process, add a new numbered data migration that upserts rows where `schema_version < ManifestMetaSchemaVersion`. |
| `parsed_at` | TIMESTAMPTZ NOT NULL | When this row was computed. |

**No secondary indexes.** The PK on `artifact_id` is enough — the table is read exclusively via `LEFT JOIN docker_manifest_meta ON artifact_id = artifacts.id` (PK→PK). The only column we'd plausibly filter by (`is_index`) has ~50/50 cardinality where a Postgres seq scan beats any b-tree access.

**Mixed-ecosystem caveat for API consumers.** The main artifacts list shows rows from PyPI, npm, Docker, etc. side-by-side. Docker rows carry `image_size_bytes` (compressed image size); non-docker rows carry only `size_bytes` (file-on-disk size). These are different physical quantities — a docker "30 MB" and a PyPI "1.2 MB" displayed side-by-side mean different things.

### `docker_blob_refs`

Maps a pushed blob digest to the manifest (artifact) that references it (migration 037), so blob serving can be gated against the manifest's serve gates (status, project overrides, project license policy) with one indexed lookup. Populated at manifest-allow time; a manifest artifact's refs are **replaced** (delete + insert in one transaction) each time it is recorded, so moving a tag to a new manifest drops the previous manifest's layers (#414). `manifest_artifact_id` is **not** an enforced FK on `artifacts.id` — same append-only reasoning as the `audit_log` extension columns (a cascade would silently rewrite history).

| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK AUTOINCREMENT | Row ID |
| `repo_id` | INTEGER NOT NULL REFERENCES docker_repositories(id) | Owning Docker repository |
| `blob_digest` | TEXT NOT NULL | The blob's `sha256:...` digest |
| `manifest_artifact_id` | TEXT NOT NULL | Artifact ID of the manifest that references the blob (logical link, not an FK) |
| `created_at` | DATETIME NOT NULL | When the reference was recorded |

**Indexes:** `idx_docker_blob_refs_lookup ON (repo_id, blob_digest)`; UNIQUE `idx_docker_blob_refs_uniq ON (repo_id, blob_digest, manifest_artifact_id)`.

### `docker_blob_uploads`

Records which internal repository a pushed blob was uploaded to (migration 045, #414). Written on blob upload completion and when a manifest is stored. Blob `HEAD` answers `200` and a manifest PUT may reference a blob only when a row exists for `(repo_id, blob_digest)`; otherwise `404` / `MANIFEST_BLOB_UNKNOWN`. The migration backfills a row for every `(repo_id, blob_digest)` already in `docker_blob_refs`.

| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK AUTOINCREMENT (SERIAL on PostgreSQL) | Row ID |
| `repo_id` | INTEGER NOT NULL REFERENCES docker_repositories(id) | Repository the blob was uploaded to |
| `blob_digest` | TEXT NOT NULL | The blob's `sha256:...` digest |
| `created_at` | DATETIME NOT NULL | First upload time |

**Indexes:** UNIQUE `idx_docker_blob_uploads_uniq ON (repo_id, blob_digest)`.

### `project_license_policy`

Per-project override of the global license policy. One row per project (UNIQUE on `project_id`).

| Column | Type | Description |
|---|---|---|
| `id` | SERIAL PK | Row ID |
| `project_id` | INTEGER NOT NULL UNIQUE FK | References `projects.id` (ON DELETE CASCADE) |
| `mode` | TEXT NOT NULL DEFAULT 'inherit' | One of `inherit` (use global), `override` (use this row), `disabled` (allow everything for this project) |
| `blocked_json` | TEXT | JSON array of SPDX IDs to block (only used when `mode = 'override'`) |
| `warned_json` | TEXT | JSON array of SPDX IDs to warn on |
| `allowed_json` | TEXT | JSON array of SPDX IDs to explicitly allow |
| `unknown_action` | TEXT | What to do with unknown SPDX IDs: `allow`, `warn`, `block`, or empty (inherit from global) |
| `updated_at` | TIMESTAMPTZ NOT NULL | Last update timestamp |
| `updated_by` | TEXT | User who last updated the policy |

### `global_license_policy`

Singleton row (CHECK constraint `id = 1`) holding the global license policy used by all projects with `mode = 'inherit'`. The application uses an UPSERT on `id = 1` to create or update this single row.

| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Always 1 (enforced by `CHECK (id = 1)`) |
| `enabled` | BOOLEAN NOT NULL DEFAULT TRUE | Master switch — `FALSE` disables license enforcement globally |
| `blocked_json` | TEXT | JSON array of SPDX IDs to block |
| `warned_json` | TEXT | JSON array of SPDX IDs to warn on |
| `allowed_json` | TEXT | JSON array of SPDX IDs to explicitly allow |
| `unknown_action` | TEXT | Action for SPDX IDs not in any list: `allow`, `warn`, or `block` |
| `on_sbom_error` | TEXT | Action when an artifact has no license data: `allow`, `warn`, or `block`. Not consulted for a strict policy (non-empty allowlist or `unknown_action: block`), which always blocks missing license data ([policy.md](policy.md#artifacts-without-license-data)) |
| `or_semantics` | TEXT | How to evaluate `OR` license expressions: `any_allowed` (permissive — pass if any operand allowed) or `all_allowed` (strict — pass only if all operands allowed) |
| `updated_at` | TIMESTAMPTZ NOT NULL | Last update timestamp |
| `updated_by` | TEXT | User who last updated the policy |

If the row is missing (fresh install before first admin save), the API falls back to the policy embedded in `config.yaml` (`source: 'config'`).

### `components` (vuln-scan)

Project-scoped service unit that owns a stream of scan runs. One row per
(project, name) pair. Cap of `vuln_scan.max_components_per_project` enforced
via TOCTOU-safe `INSERT ... SELECT WHERE COUNT < cap`.

| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Component ID |
| `project_id` | INTEGER NOT NULL REFERENCES projects(id) ON DELETE RESTRICT | Owning project — restrict prevents accidental cascades that would lose scan history |
| `name` | TEXT NOT NULL | Component name; matches `^[a-z0-9][a-z0-9._/-]{0,255}$` |
| `display_name` | TEXT NOT NULL DEFAULT '' | Human-readable label shown in the UI |
| `description` | TEXT NOT NULL DEFAULT '' | Free-form description |
| `ecosystem` | TEXT NOT NULL DEFAULT '' | e.g. `pypi`, `npm`, `docker` |
| `repo_url` | TEXT NOT NULL DEFAULT '' | Source repo URL (display-only) |
| `ai_enabled` | BOOLEAN NOT NULL DEFAULT TRUE | Whether AI surfaces apply to this component |
| `enabled` | BOOLEAN NOT NULL DEFAULT TRUE | Disabled components skip scheduled rescans |
| `last_scan_id` | INTEGER REFERENCES scan_runs(id) ON DELETE SET NULL | Cached pointer to the most recent successful run |
| `created_via` | TEXT NOT NULL DEFAULT 'lazy' | How the component was created (`lazy` on first push, or admin-created) |
| `created_at` | TIMESTAMPTZ NOT NULL | Creation timestamp |

**Indexes:** UNIQUE `(project_id, name)`; `(last_scan_id)`.

### `scan_runs` (vuln-scan)

One row per SBOM upload or scheduled rescan. Denormalized severity counts let
Screen 1 list queries run as a single SELECT per component.

| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Run ID |
| `component_id` | INTEGER NOT NULL REFERENCES components(id) ON DELETE CASCADE | Owning component |
| `trigger` | TEXT NOT NULL | `upload`, `manual`, or `rescan` |
| `status` | TEXT NOT NULL | `pending`, `running`, `done`, or `failed` |
| `sbom_blob_path` | TEXT NOT NULL DEFAULT '' | BlobStore path under `sboms/components/<id>/runs/<id>.json` |
| `sbom_size_bytes` | INTEGER NOT NULL | Body size at upload |
| `sbom_format` | TEXT NOT NULL | Always `cyclonedx-json` today |
| `sbom_sha256` | TEXT NOT NULL | Lowercase hex; verified on every read |
| `started_at` | TIMESTAMPTZ NOT NULL | Run start |
| `finished_at` | TIMESTAMPTZ | Run completion |
| `scanner_status` | TEXT NOT NULL DEFAULT '' | JSON object `{scannerName: status}` |
| `critical_count` / `high_count` / `medium_count` / `low_count` | INTEGER | Severity tallies post-suppression |
| `new_critical_count` / `new_high_count` | INTEGER | Δ vs the previous successful run (unsuppressed only); on a component's first run it equals `critical_count` / `high_count` |
| `component_count` | INTEGER NOT NULL DEFAULT 0 | Number of CycloneDX components in the SBOM |
| `error_message` | TEXT NOT NULL DEFAULT '' | Populated when `status='failed'` |
| `integrity_violated` | BOOLEAN NOT NULL DEFAULT FALSE | True when SBOM SHA-256 mismatches blob on read |

**Indexes:** `(component_id, started_at DESC)`, `(status, started_at)`.

### `scan_findings` (vuln-scan)

Aggregated per-(scan_run, cve, package) deduplicated finding rows. Bulk-inserted
in 100-row VALUES batches.

| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Finding ID |
| `scan_run_id` | INTEGER NOT NULL REFERENCES scan_runs(id) ON DELETE CASCADE | Owning run |
| `component_id` | INTEGER NOT NULL | Denormalized for join-free Screen 1 queries |
| `cve_id` | TEXT NOT NULL | e.g. `CVE-2024-12345` |
| `package_name` / `package_version` / `ecosystem` | TEXT | Package coordinates |
| `severity` | TEXT NOT NULL | `CRITICAL`, `HIGH`, `MEDIUM`, `LOW`, `UNKNOWN`, `INFO` |
| `cvss_score` | REAL | 0.0–10.0 |
| `fixed_version` | TEXT | Empty when no fix is available |
| `summary` | TEXT | Vendor-supplied short description |
| `detected_by` | TEXT NOT NULL | Scanner name (`osv`, `trivy`) |
| `is_suppressed` | BOOLEAN NOT NULL DEFAULT FALSE | True when an active ignore covers this finding |
| `suppressed_by` | INTEGER | `cve_ignores.id` when suppressed; **no FK** (forward reference avoidance — managed application-side by IgnoreService) |

**Indexes:** `(scan_run_id)`, `(component_id, cve_id, package_name)`.

### `component_packages` (vuln-scan)

Package inventory of each component's latest successful SBOM scan. Converged
by `ScanService.Run` (after `last_scan_id` moves) from the already
SHA-256-verified SBOM body, so readers never touch SBOM blobs. Only the run that
is still `components.last_scan_id` writes it (an older run finishing late is
skipped), and the diff is applied in short transactions of at most 500 rows.
The write is not atomic: after a failed chunk, or a superseding run that never
writes, the inventory stays partly updated until the component's next
successful scan. Informational
only — see [artifact to component mapping](vulnerability-scan.md#artifact-to-component-mapping).

| Column | Type | Description |
|---|---|---|
| `component_id` | INTEGER NOT NULL REFERENCES components(id) ON DELETE CASCADE | Owning component |
| `ecosystem` | TEXT NOT NULL | Gate ecosystem id (`pypi`, `npm`, `maven`, `nuget`, `rubygems`, `go`) |
| `name` | TEXT NOT NULL | Lowercased match key in `artifacts.name` shape (PEP 503 for pypi, `group:artifact` for maven, `@scope/name` for npm) |
| `version` | TEXT NOT NULL | Version from the purl; NuGet versions are lowercased (`scanner.CanonicalVersion`) to match `artifacts.version`. Rows stored before that keep their spelling until the component's next SBOM upload replaces the inventory |

**Keys:** PK `(component_id, ecosystem, name, version)` (component filter probe);
index `(name, ecosystem, version)` (page batch lookup).

### `cve_ignores` (vuln-scan)

Per-component CVE suppression with optional expiry and AI-draft acceptance flag. The
matching scope is per-package or per-version depending on `package_version` — see
[ADR-021](adr/ADR-021-version-aware-cve-suppression.md).

| Column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Ignore ID |
| `component_id` | INTEGER NOT NULL REFERENCES components(id) ON DELETE **RESTRICT** | Owning component. RESTRICT, not CASCADE: ignore rows are audit evidence and a component delete must not silently destroy them |
| `cve_id` / `package_name` | TEXT NOT NULL | Suppression key |
| `package_version` | TEXT (nullable) | **Selects the matching scope.** NULL or `''` → per-package (every version of the package, the historical behaviour). Non-empty → per-version: only findings at exactly that version are suppressed |
| `reason` | TEXT NOT NULL | Operator-supplied explanation |
| `ai_draft_accepted` | BOOLEAN NOT NULL DEFAULT FALSE | True when reason came verbatim from the AI drafter |
| `expires_at` | TIMESTAMPTZ | Optional expiry. Active means `revoked_at IS NULL AND (expires_at IS NULL OR expires_at > now)`, so an expired ignore stops suppressing new scans and notifications at once; the ignore-expiry watcher revokes it within the hour. Always stored in UTC (data migration `046_cve_ignore_expiry_utc` normalised older SQLite rows); see [Ignore expiry](vulnerability-scan.md#ignore-expiry) |
| `created_against_run_id` | INTEGER | The scan run that surfaced the CVE |
| `created_by_email` | TEXT NOT NULL | Operator email (from OIDC or PAT owner) |
| `created_at` | TIMESTAMPTZ NOT NULL | Creation timestamp |
| `revoked_at` / `revoked_by_email` | TIMESTAMPTZ / TEXT | Set on manual revoke or expiry (`revoked_by_email = system:ignore-expiry`) |

**Indexes:** UNIQUE `(component_id, cve_id, package_name) WHERE revoked_at IS NULL` (partial — many revoked rows are allowed).

### `anomalies` + `anomaly_acknowledgments` (vuln-scan, AI)

3σ baseline anomalies persisted by the `AnomalyDetector`. The acknowledgments
table is per-(anomaly, viewer) so multiple admins can each dismiss
independently.

| `anomalies` column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Anomaly ID |
| `component_id` | INTEGER NOT NULL | Component the spike occurred on |
| `triggering_run_id` | INTEGER | Scan run that surfaced the spike |
| `severity_delta` | INTEGER | `current - baseline_mean` |
| `baseline_mean` / `baseline_stddev` / `sigma` | DOUBLE | Window statistics |
| `summary` | TEXT NOT NULL | One-line headline rendered in the banner |
| `detected_at` | TIMESTAMPTZ NOT NULL | Detection timestamp |

| `anomaly_acknowledgments` column | Type | Description |
|---|---|---|
| `anomaly_id` | INTEGER NOT NULL REFERENCES anomalies(id) | |
| `user_email` | TEXT NOT NULL | Per-user dismissal |
| `acknowledged_at` | TIMESTAMPTZ NOT NULL | |

PRIMARY KEY `(anomaly_id, user_email)` keeps acknowledgements idempotent.

### `project_notification_recipients` + `scan_run_notifications` (vuln-scan)

Per-project recipients for [new-CRITICAL notifications](vuln-notifications.md) and the
marker that makes the notifier send at most one message per scan run.

| `project_notification_recipients` column | Type | Description |
|---|---|---|
| `id` | INTEGER PK | Row ID |
| `project_id` | INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE | Owning project |
| `email` | TEXT NOT NULL | Validated, lower-cased address |
| `created_at` | TIMESTAMPTZ NOT NULL | When the address was added |
| `created_by` | TEXT NOT NULL | Editor e-mail (empty in no-auth mode) |

**Indexes:** UNIQUE `(project_id, email)`.

| `scan_run_notifications` column | Type | Description |
|---|---|---|
| `scan_run_id` | INTEGER PK REFERENCES scan_runs(id) ON DELETE CASCADE | Run whose new CRITICAL findings were handled |
| `handled_at` | TIMESTAMPTZ NOT NULL | Claim time (mailed, or skipped for lack of recipients) |

A separate table rather than a `scan_runs` column: SQLite has no `ADD COLUMN IF NOT
EXISTS`, and rebuilding `scan_runs` would cascade-delete `scan_findings`. A failed SMTP
send (also one aborted by shutdown) deletes the claim so the next cycle retries; a failed
`QUIT` after the server accepted the message is not a failed send.

### `audit_log` (vuln-scan extensions)

Migration 035 adds four nullable columns — `component_id`, `scan_run_id`,
`ignore_id`, `api_key_id`. They are FK-shaped but **not enforced as foreign
keys** because `audit_log` is append-only forensic evidence (CLAUDE.md
security invariant #5) — referential cascades would silently rewrite history.

The new event types written by the vuln-scan pipeline:

| Event type | When |
|---|---|
| `sbom_uploaded` | CI pushed a new SBOM |
| `scan_run_failed` | Scanner pipeline returned an error before findings were persisted, or the run never got a scan-concurrency slot |
| `scan_run_reaped` | The stale-run reaper aged out a run wedged in `pending`/`running`. Deliberately distinct from `scan_run_failed` so janitorial cleanup does not page a pipeline alerting on scan failures |
| `rescan_triggered` | Manual or scheduled rescan |
| `ignore_created` / `ignore_revoked` / `ignore_expired` | CVE-ignore lifecycle |
| `ai_draft_called` / `ai_draft_accepted` | AI drafter invocation + acceptance |
| `anomaly_acknowledged` | Operator dismissed a 3σ banner |
| `api_key_scope_changed` | An API key's scopes were changed (the name may have changed in the same edit). `metadata_json` holds the old and new name and scopes plus `added` / `removed`; `api_key_id` is the edited key |
| `api_key_renamed` | Only the name of an API key was changed; same metadata shape |
| `api_key_regenerated` | An API key got a new token and the old one stopped working. `metadata_json` holds `name`, `scopes` and `self` (true when the key regenerated itself), never a token or its hash; `api_key_id` is the key |
| `super_token_used` | Global-token usage (both PAT and Basic-auth paths) |
| `repo_url_changed` | PATCH on component metadata |
| `sbom_integrity_violation` | SBOM SHA-256 mismatch on read |
| `vuln_notification_sent` | A per-project new-CRITICAL e-mail was sent. `project_id` is set; `metadata_json` holds `recipient_count`, `finding_count`, `scan_run_ids`, `component_ids` — never the addresses |
| `notification_recipients_changed` | A project's notification recipient list changed. `metadata_json` holds `added`, `removed`, `total` counts |
| `scan.new_critical` / `scan.new_high` / `scan.anomaly_detected` / `ignore.expired` | Alert events (audit-only today; channel dispatch is a follow-up) |

### `schema_migrations`

Tracks which SQL migrations have been applied. Prevents re-running migrations.

| Column | Type | Description |
|---|---|---|
| `version` | INTEGER PK | Migration number (e.g., 1, 2, 3...) |
| `applied_at` | DATETIME NOT NULL | When the migration was applied |

### `data_migrations`

Tracks Go-level data backfills run after SQL migrations (see `internal/config/data_migrations.go`). Used when the rewrite logic is more natural in Go than in cross-dialect SQL — for example reusing existing canonicalization helpers. Rows are keyed by **name**, independently of `schema_migrations`. A new data migration takes the next number after the latest SQL migration file at the time it is written, but that number is only part of the name: execution order is the order of the `dataMigrations` slice (e.g. `045_…` must stay after `025_…`).

**Newer database refused.** Before it applies anything, `runDataMigrations` lists the applied names and fails startup when one is unknown to the binary (`checkNoNewerDataMigrations`; the known names are the `dataMigrations` slice, the `retiredDataMigrations` list, and `028_docker_manifest_meta_backfill`, which runs outside the slice). The error says `database was migrated by a newer release`. Data migrations rewrite artifact IDs, so an older binary on a migrated database refuses clean cached artifacts and can miss quarantines stored under the new IDs. This catches a rollback without restoring the pre-upgrade backup and an old replica that restarts after the upgrade. It cannot stop releases older than this check, so an upgrade from them still needs every old replica stopped first (see [Upgrading to this release](deployment.md#no-rolling-upgrade-stop-every-old-replica-first)). Because of this check a data migration name must **never be removed or renamed** once a build has shipped it: every database that ran it would refuse to start. To retire a migration, move its name to `retiredDataMigrations` (it already holds `026_cve_ignore_expiry_utc`, the pre-release name of `046_cve_ignore_expiry_utc` that only development databases carry).

**Concurrent replicas.** On PostgreSQL, `initPostgres` wraps both `runMigrations` and `runDataMigrations` in `withPostgresMigrationLock`: a session advisory lock (key `0x7367772d6d6967`, ASCII "sgw-mig") taken with a `pg_try_advisory_lock` poll on a dedicated connection outside the application pool (dial timeout 30 s). Replicas that start together therefore migrate one after another instead of racing on the `schema_migrations` / `data_migrations` primary keys. A waiting replica logs the holder pid every 30 s and fails startup after 15 minutes. The wait is bounded even on a half-open lock connection: the polling queries carry the overall deadline as their context and the lock socket carries it as a read/write deadline until the lock is acquired (lib/pq only sends a cancel request on context expiry and keeps waiting for the server); the socket deadline is then cleared so long migrations keep the lock. The socket is wrapped so that any deadline lib/pq sets on it (it sets one for `connect_timeout` / `PGCONNECT_TIMEOUT` and resets it to none after the startup handshake) is clamped to the lock deadline until the lock is held. Requires a direct connection or a session-mode pooler — see [Deployment → HA Setup](deployment.md#ha-setup-with-postgresql--s3). SQLite is single-node and takes no lock.

**Audit.** A data migration that revokes an override (`025_override_canonical_names`, `045_override_unique_index_canonical_name`, `049_nuget_canonical_artifact_ids`) writes one `OVERRIDE_REVOKED` audit row per revoked override in the same transaction (`user_email = migration:<n>`, `project_id` of the override, `metadata_json = {"override_id", "kept_override_id", "migration"}`); `audit_log` stays INSERT-only. These rows are written with a plain INSERT inside the migration transaction, not through `adapter.WriteAuditLog`, so they **do not trigger alerts** (webhook / Slack / email). Filter them by `user_email LIKE 'migration:%'`. The ids of renamed and revoked rows are also logged.

| Column | Type | Description |
|---|---|---|
| `name` | TEXT PK | Migration name (e.g. `024_pypi_canonical_names`) |
| `applied_at` | TIMESTAMP NOT NULL | When the migration was applied |

## Artifact ID Convention

Throughout the system, artifacts are identified by the composite string `"{ecosystem}:{name}:{version}"`:

- `pypi:requests:2.32.3`
- `npm:chalk:5.3.0`
- `npm:_7_angular_core:17.0.0` — scoped `@angular/core`; see npm note below
- `nuget:newtonsoft.json:13.0.3` (NuGet id and version are lowercased — `scanner.CanonicalArtifactID`)
- `docker:_pull_docker.io_slibrary_spostgres:18.2-alpine` — see Docker note below
- `maven:org.apache.commons:commons-lang3:3.14.0:commons-lang3-3.14.0-sources.jar` (5-part: `ecosystem:groupId:artifactId:version:filename`, one ID per repository file; legacy rows written before #411 use the 4-part GAV form, see [Maven artifact ID](adapters.md#maven-artifact-id-format))
- `rubygems:rake:13.2.1`
- `go:golang.org/x/text:v0.14.0`

**Docker:** the `name` segment is **not** the original `registry/path` — `internal/adapter/docker.MakeSafeName(registry, imagePath)` escapes registry + path injectively into a filesystem-safe identifier (`_pull_` + escaped `registry/path` for upstream images, `_push_` + escaped name for pushed ones; `/` → `_s`, `_` → `_u`, see [Docker artifact ids](adapters.md#docker-artifact-ids)). Examples:

- `docker:_pull_docker.io_slibrary_spostgres:18.2-alpine` (a tag pull)
- `docker:_pull_docker.io_slibrary_spostgres:sha256:1b13c640...` (a manifest-digest pull — version is the full `sha256:...` digest)
- `docker:_pull_docker.io_spgvector_spgvector:sha256:b48c110f...`

Rows written before #415 use the legacy form (`docker:docker_io_library_postgres:…`) until data migration `051_docker_upstream_artifact_ids` rewrites them.

The same image can therefore appear as multiple rows: one per tag pull and one per manifest digest accessed by clients. The Docker UI groups these by repository name (see `docker_repositories`), and the resolved tag→digest mapping lives in `docker_tags`.

**npm:** scoped packages encode the name segment as `_<len(scope)>_<scope>_<name>` (`@foo/bar` → `_3_foo_bar`); unscoped names are verbatim. npm forbids unscoped names starting with `_`, so the two never collide. `artifacts.name` keeps the real name (`@foo/bar`). Helpers: `scanner.EncodeNPMArtifactName` / `DecodeNPMArtifactName`. See [npm Artifact ID Format](adapters.md#npm-artifact-id-format).

#### npm scoped artifact IDs (migration 048)

Before issue #412 the npm ID dropped `@` and mapped `/` to `_`, so `@foo/bar` and the unscoped `foo_bar` shared one ID: one `artifact_status`, one quarantine, one cache entry. Data migration `048_npm_scoped_artifact_ids` (`internal/config/data_migration_npm_ids.go`) runs once at startup. For every `artifacts` row in `npm` or `npm__<index>` whose `name` starts with `@` and whose ID still has the legacy segment, it does the following in one transaction:

1. Copies the `artifacts` row under the new ID (every column, so later columns are kept).
2. Repoints `scan_results`, `artifact_status`, `version_diff_results` (`artifact_id` and `previous_artifact`), `artifact_project_usage` and `sbom_metadata` to the new ID.
3. Does **not** rewrite `audit_log` (append-only). Historical rows keep the legacy ID.
4. If the legacy status was `QUARANTINED` (hard or soft), keeps the legacy `artifacts` row as a stub and re-inserts a copy of the status under the legacy ID (`last_scan_id` NULL). The stub's `name` becomes the legacy segment (`foo_bar`): the legacy ID is what the unscoped look-alike now requests, so the stub doesn't show up as a second `@foo/bar` artifact. Its `sha256` is cleared (`''`). The scoped package's hash must not pin the look-alike, which would raise a false integrity quarantine on its first fetch. It must also not validate the `@foo/bar` blob that may still be cached under the legacy key: with a project ALLOW on the stub, a `foo_bar` client would otherwise get `@foo/bar`'s bytes. The database cannot tell whether the scoped package or the look-alike caused the quarantine, so both IDs stay blocked. A hard quarantine is never downgraded. A soft-quarantined legacy ID can be released per project with an override as usual. Otherwise the legacy `artifacts` row is deleted, and an unscoped look-alike gets a fresh scan on its next fetch.

Rows whose new ID already exists, or whose ID does not have the legacy shape, are left untouched and logged. The migration is idempotent.

**Legacy overrides.** Before #412, `POST /api/v1/artifacts/{id}/override` took the override name from the ID, so an override for `@foo/bar` was stored as `foo_bar`. It never applied to `@foo/bar`, but with collision-free IDs it would apply to the unscoped package `foo_bar`. Someone could then publish `foo_bar@<v>` and get past a soft quarantine on the admin's ALLOW. Before moving any artifact, the migration checks every active ALLOW override whose `(ecosystem, name)` equals the legacy segment of a scoped artifact in the same ecosystem (`npm` or `npm__<index>`):

- It renames the override to the scoped name (`@foo/bar`), which keeps the admin's intent, and writes an `OVERRIDE_RENAMED` audit row.
- It revokes the override instead (never deletes it) and writes an `OVERRIDE_REVOKED` audit row in any of these cases:
  - A real unscoped artifact with that name exists, so the name is ambiguous.
  - Two scoped names share the segment.
  - An active override on the scoped name with the same version, scope, project and kind already exists.

  The reason gets the suffix `(revoked by migration 048: …)`.

Audit rows are plain INSERTs in the same transaction, with `user_email = 'migration:048'` and `metadata_json` `{"override_id":N,…,"migration":"048"}`. Revoked overrides stay as history and are not touched. A hand-typed ALLOW on `foo_bar` with no `foo_bar` artifact row, while `@foo/bar` exists, is also renamed to `@foo/bar`. The migration cannot tell it apart from the buggy endpoint's rows, so admins should review the `OVERRIDE_RENAMED` audit rows after the upgrade. DENY overrides are left as they are: the old endpoint only ever wrote ALLOWs, so a DENY on `foo_bar` was typed for the unscoped package. If a scoped artifact's row was already deleted before the upgrade, the migration can't detect a legacy override for it, and that override stays under the legacy name.

**Cache blobs** are not moved. The first fetch under the new ID is a cache miss, which re-downloads, re-verifies the recorded SHA-256 and rescans. The old blob stays under the legacy path. The npm adapter treats a cached blob as a miss when it has no `artifacts` row or the row's `sha256` is empty (a legacy stub), and deletes it under the per-artifact lock. A leftover blob therefore cannot trip the cache-hit integrity check (`403 integrity_violation`) for the unscoped look-alike that now owns the legacy ID.

**What happens to a legacy stub on the next fetch.** The next `foo_bar@<v>` request goes through the first-download path:

- A hard stub is refused before any download (`RefuseHardQuarantine`).
- A soft stub is fetched from upstream, treated as a first download by `VerifyUpstreamIntegrity` (empty stored hash), scanned, and persisted with the real SHA-256. The fresh verdict and project overrides then decide as usual.

Nothing has to be done by hand. If a project should keep `foo_bar` blocked regardless of the new scan, add a project DENY override for it.

**Recovering a collision-only integrity quarantine.** If the legacy ID was hard-quarantined by an integrity check, the scoped ID inherits a hard quarantine, which can't be released. Integrity quarantines start with `integrity:` and record a `cached file SHA256 mismatch` or upstream mutation in `audit_log`. If the cause was only the old collision (the scoped and unscoped tarballs replaced each other under one ID), an admin can recover:

1. Confirm the expected/actual SHA-256 in the `INTEGRITY_VIOLATION` audit row matches the two twin tarballs.
2. Delete the artifact with `DELETE /api/v1/artifacts/{id}` for the new ID. This removes the cache blob, `scan_results` and the status, and writes `ARTIFACT_DELETED`.
3. Let the next client fetch re-download, scan and persist a fresh row.

Do the same for the legacy stub ID if the unscoped package is legitimate. Do not do this for an integrity quarantine you cannot attribute to the collision.

This ID is used as the primary key in the `artifacts` table and as the `artifact_id` foreign key in related tables. It is computed by `model.Artifact.ID()` and URL-encoded/decoded when used in API paths.
