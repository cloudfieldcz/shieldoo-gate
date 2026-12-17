# Policy Engine

> How Shieldoo Gate decides whether to allow, block, or quarantine artifacts.

## Overview

The policy engine (`internal/policy/`) is the decision layer between scan results and the adapter's response. It evaluates aggregated scan results against configured rules and returns one of four actions: **allow**, **block**, **quarantine**, or **warn**.

The engine consists of two stages:

1. **Aggregation** (`aggregator.go`) — Combines multiple scanner results into a single verdict
2. **Evaluation** (`engine.go`) — Applies policy rules to the aggregated verdict

## Evaluation Order

Policy evaluation follows a strict priority order — **first match wins**:

```
1. Database overrides (highest priority, request project only — ADR-023)
   ├── 1a. Project DENY  → BLOCK
   └── 1b. Project ALLOW → ALLOW
   ↓ no match
2. Static allowlist entries
   ↓ no match
3. License policy (authoritative block)
   ↓ no block
4. Required scanner availability (on_scan_error)
   ↓ all required scanners completed
5. Verdict-based rules
   ↓ no match
6. Default: ALLOW
```

Overrides (allow/deny) and allowlist entries intentionally bypass the required
scanner availability check; a required scanner outage only gates artifacts that
would otherwise reach verdict aggregation.

### Step 1: Database Overrides

The engine resolves the active override against `policy_overrides` for the **request's project only** ([ADR-023](adr/ADR-023-per-project-override-precedence.md)). The project is read from the request context (`project.FromContext`); it comes from the proxy Basic-auth user name. **When no project is on context, no override matches.** A row with `project_id IS NULL` (legacy global row) never matches.

Resolution precedence within Step 1:

1. **Project DENY** — kind=`deny` AND `project_id` = current project. A blacklist beats every other override, including `mode=disabled` license enforcement (the project still gets blocked).
2. **Project ALLOW** — kind=`allow` AND `project_id` = current project.

Within a tier the most recently created row wins.

```sql
-- Per-project DENY (highest precedence inside Step 1)
SELECT id FROM policy_overrides
WHERE ecosystem = ? AND name = ? AND revoked = FALSE
  AND kind = 'deny' AND project_id = ?
  AND (expires_at IS NULL OR expires_at > ?)
  AND (scope = 'package' OR (scope = 'version' AND version = ?))
ORDER BY created_at DESC, id DESC LIMIT 1
```

If the resolved override is `deny` the artifact is **blocked** for that project. If it is `allow` the artifact is **allowed** for that project regardless of scan results or license verdict — that is how false positives and license waivers are handled.

The engine always computes the **shared verdict** as well (no override, no project, global license policy) and returns it in `PolicyResult.BaseAction` / `BaseReason`; `OverrideID` / `OverrideKind` name the override that decided `Action`. Adapters write the shared `artifact_status` from the shared verdict only — see [Shared status and the quarantine gate](#shared-status-and-the-quarantine-gate).

**Fail-open on errors:** Database query errors do not block artifacts — the engine silently proceeds to the next priority level. (DENY overrides cannot block "by accident": missing the row degrades to allow, not deny.)

### Step 2: Static Allowlist

The allowlist is defined in configuration as a list of strings with format `"{ecosystem}:{name}[:=={version}]"`:

```yaml
policy:
  allowlist:
    - "pypi:litellm:==1.82.6"    # Allow specific version
    - "npm:lodash"                # Allow all versions (if no version specified)
```

Parsed at engine initialization into `AllowlistEntry` structs. If the artifact matches an allowlist entry, it is **allowed** immediately. Note: the `==` prefix is optional — `"pypi:litellm:1.82.6"` works the same as `"pypi:litellm:==1.82.6"`.

Names are matched in canonical form on both sides (`scanner.CanonicalPackageName`, keyed on the base ecosystem): NuGet ids match case-insensitively (also for a namespaced `nuget__<index>` ecosystem; the version of a NuGet entry is compared case-insensitively too, `scanner.CanonicalVersion`), PyPI names match in either PEP 503 / PEP 427 spelling (`strawberry_graphql` = `strawberry-graphql`). All other ecosystems (npm, Maven, Docker, …) match the name exactly. A Docker name must be the artifact's safe name (`_pull_docker.io_slibrary_snginx`, see [Docker artifact ids](adapters.md#docker-artifact-ids)); any other Docker spelling is an invalid entry. The ecosystem segment must equal the artifact ecosystem exactly. A NuGet or PyPI entry with a non-ASCII name is invalid; invalid entries are logged (`policy: ignoring invalid allowlist entry`) and allowlist nothing.

### Step 3: License Policy

The SBOM-derived SPDX licenses are evaluated against the effective license policy (global, or the per-project override). A blocked license is an **authoritative block** at this stage. See [Policy Overrides](#policy-overrides) for per-project license releases and [Configuration → `policy.licenses`](configuration.md). Skipped entirely when `policy.licenses.enabled` is false.

#### Artifacts without license data

An artifact can reach this step with no license at all: the scanners extracted none and there is no `sbom_metadata` row (for example, Trivy found no licenses, or the SBOM write failed). The fresh-scan path and the cache-hit gate (`adapter.CheckCacheHitLicensePolicy` → `Engine.EvaluateLicensesOnly`) decide such an artifact the same way (`Engine.missingLicenseResult`), using the effective policy of the requesting project:

| Effective license policy | Missing license data |
|---|---|
| **strict**: `allowed` is non-empty (whitelist mode), or `unknown_action: block` | **blocked** (`LICENSE_BLOCKED`, reason `license: no license metadata for …`) |
| anything else (block/warn lists only) | `on_sbom_error`: `allow` (default) serves, `warn` serves with `X-Shieldoo-Warning`, `block` blocks |

A strict policy admits only licenses it knows; a license that was never evaluated is treated like an unknown one, so a strict project is never served an artifact whose license was not checked. Before #396, missing license data always fell back to `on_sbom_error`, whose default `allow` let such artifacts through even to allowlist projects.

The shared verdict uses the **global** policy: when the global policy is strict, the shared row becomes a soft license quarantine, and each project's own license policy decides on its cache hits (a non-strict project is served). An ALLOW override for the project lifts the block.

**Lookup errors fail closed.** If the license policy cannot be resolved for the project, or the `sbom_metadata` read fails, the artifact is blocked (`license: policy resolver error … (fail-closed)` / `license: metadata read error … (fail-closed)`) on the fresh pull and on cache hits alike. (Before, the fresh path allowed on these errors while the cache hit blocked.)

**License re-evaluation.** Changing the global or a project license policy re-evaluates stored artifacts against the global policy (`internal/api/license_reevaluation.go`): `CLEAN` artifacts and license soft quarantines, with or without license metadata. With a strict global policy (or `on_sbom_error: block`), `CLEAN` artifacts without license metadata become a soft license quarantine; relaxing the policy releases them. Scanner quarantines, hard quarantines and `PENDING_SCAN` rows are never touched: a `PENDING_SCAN` row still waits for a required scanner, and a license quarantine would let a project with a lax license policy be served it without that verdict.

Re-evaluation is **best-effort**; the serve-time license gate (`adapter.CheckCacheHitLicensePolicy` and the quarantine gate) is the enforcement. It runs in the background after the policy write, walks `artifact_status` in batches of 500 (keyset pagination, 2-minute deadline per batch, no overall deadline) and logs a summary (`evaluated`, `quarantined`, `released`, `skipped`, `errors`). Every write is a compare-and-set on the status and reason read by the batch, so a row that changed meanwhile — for example a manual, sandbox or threat-feed hard quarantine — is skipped and never overwritten or released. A fail-closed result caused by a failed policy or metadata lookup (`PolicyResult.LookupFailed`) is skipped too: a transient read error is not a license verdict and is not persisted.

> **Upgrade note (#396).** Deployments whose global or per-project license policy has an `allowed` list or `unknown_action: block` now block artifacts without license metadata on the fresh pull and on cache hits, where they used to serve them. Check the projects with an allowlist before upgrading. To serve a specific artifact, give the project an ALLOW override; to restore the old behaviour for a whole project, drop its allowlist and `unknown_action: block` (use a block list instead). Non-strict policies are unchanged.
>
> Trivy is the scanner that extracts licenses, and it is usually best-effort. Under a strict policy, a Trivy outage (or Trivy returning no licenses) means fresh pulls have no license data, so they are blocked and the shared row becomes a soft license quarantine (fail-closed), even though the security scanners passed. A blocked artifact is not cached, so once Trivy is back the next pull scans it again and gets the licenses; meanwhile an ALLOW override serves it to its project.
>
> After the upgrade, the first license policy change triggers a re-evaluation that soft-quarantines `CLEAN` artifacts without license metadata when the global policy is strict.

### Step 4: Required Scanner Availability

If a **required** scanner (see [scanner criticality](scanners.md#scan-engine)) failed to produce a verdict, the artifact is gated according to `policy.on_scan_error` (`quarantine` | `block` | `fail_open`) before any verdict-based rule runs. See [Scanner Failure Policy](#scanner-failure-policy). Overrides and allowlist entries (Steps 1–2) bypass this check.

### Step 5: Verdict Rules

The aggregated verdict drives the decision:

| Aggregated verdict | Action |
|---|---|
| `MALICIOUS` | Return **BLOCK** (always — hardcoded) |
| `SUSPICIOUS` | Handled by **policy mode** (`strict` → quarantine; `balanced` → AI triage / quarantine MEDIUM; `permissive` → serve MEDIUM with warning) — see [Policy Tiers (v1.2)](#policy-tiers-v12) |
| `CLEAN` | Falls through to Step 6 |

> **Config note:** `policy.block_if_verdict` (default `MALICIOUS`) and `policy.quarantine_if_verdict` (default `SUSPICIOUS`) are **legacy knobs that the current engine does not consult** — MALICIOUS always blocks and SUSPICIOUS is routed through the policy-mode logic. They are retained for backward-compatible config parsing only; changing them has no effect.

### Step 6: Default

If none of the above rules match (e.g. a `CLEAN` verdict), the artifact is **allowed**.

## Scan Result Aggregation

Before policy evaluation, the aggregator (`internal/policy/aggregator.go`) combines multiple `ScanResult` values into a single `AggregatedResult` with one verdict and all findings merged.

### Aggregation Rules (in priority order)

1. **Threat feed fast-path** — If any result from scanner `builtin-threat-feed` has verdict `MALICIOUS`, return `MALICIOUS` immediately. No confidence check applied. This ensures known-malicious packages from the community feed are blocked without delay.

2. **Skip errored results** — By the time aggregation runs, required scanner failures have already been handled by the scanner-availability step (see [Scanner Failure Policy](#scanner-failure-policy)); only best-effort scanner errors reach aggregation and are skipped.

3. **Skip low-confidence results** — Results with `Confidence < MinConfidence` (default 0.7) are ignored.

4. **Highest verdict wins** — `MALICIOUS > SUSPICIOUS > CLEAN`. All findings from qualifying results are merged.

5. **No valid results** — If all results were filtered out, verdict is `CLEAN`.

### Confidence Threshold

The `policy.minimum_confidence` setting (default `0.7`) filters out scanner results that are not confident enough to act on. This prevents low-confidence false positives from triggering blocks.

**Behavioral scanners** (guarddog, ai-scanner, exfil-detector, install-hook-analyzer, pth-inspector, obfuscation-detector) use a lower threshold configured via `policy.behavioral_minimum_confidence` (default: half of `minimum_confidence`). These scanners detect novel supply chain attack patterns where even moderate confidence warrants review. This is consistent with the behavioral severity floor (findings from these scanners are elevated to at least HIGH).

The threat feed checker is exempt from this threshold — it bypasses confidence checks entirely.

### Scanner Failure Policy

`policy.on_scan_error` controls what happens when a **required** scanner (see [scanner criticality](scanners.md#scan-engine)) fails to produce a verdict:

- `quarantine` (default): pull requests receive HTTP 503 with `Retry-After`, Docker pushes are rejected with 5xx, and Docker sync skips the artifact. Nothing is persisted, cached, or marked clean. **Exception:** a `terminal` error escalates to a block — see [terminal errors are never retryable](#terminal-errors-are-never-retryable) below.
- `block`: policy returns a block decision. Pull/push requests are rejected and Docker sync does not mark the artifact clean.
- `fail_open`: preserves legacy availability behavior (verdict aggregation proceeds on the partial results), but still emits `SCAN_UNAVAILABLE` audit events and the `scan_error_mode_applied_total` Prometheus metric so the bypass is never silent.

A **cached** artifact whose shared status is `PENDING_SCAN` with reason `scan pending: required scanner unavailable` (it was served and cached through one project's ALLOW override during the outage) stays refused for every other project until the rescan scheduler gets a verdict. Under `quarantine` mode that refusal is also answered with HTTP 503 + `Retry-After` on every serve path (cache hit, post-lock cache hit, Docker manifest HEAD), not with 403, so clients can tell a transient scanner outage from a block; the cache-hit `BLOCKED` audit row says `scan pending (cached)`. Under `block` and `fail_open` it stays 403, as on the fresh pull. A project DENY override is always a block (403), also on a scan-pending row. Policy blocks keep 403, Go modules included.

In every mode a required-scanner failure emits a `SCAN_UNAVAILABLE` audit row (mirroring the `super_token_used` invariant). Explicit allow overrides and static allowlist entries bypass scanner availability checks; deny overrides still block. Best-effort scanner failures never trigger this path.

#### Terminal errors are never retryable

A `terminal` scanner error is a permanent property of one artifact — retrying can never clear it (e.g. version-diff's [compressed-size guard](scanners/version-diff.md): the artifact will not shrink). Under `quarantine` mode such a failure therefore returns **`block` (HTTP 403)** rather than `retry_later` (HTTP 503).

This matters because `retry_later` is a promise that coming back later might succeed. For a terminal error that promise is false: clients such as `pip` retry indefinitely, and each attempt makes the gate re-download the artifact and re-run the entire scanner suite for a verdict that is structurally predetermined.

Precise semantics:

| Error kind | `quarantine` mode | Rationale |
|---|---|---|
| `retryable`, `overload` | `retry_later` (503) | Transient backend failure; retrying can succeed |
| `throttled` | `retry_later` (503) | Local backpressure; the quota resets on its own |
| `terminal` | `block` (403) | Permanent for this artifact; nothing to come back for |

- Terminal wins over sibling errors: if one required scanner fails terminally, the artifact can never pass, so `block` takes precedence over a concurrent `retryable` failure.
- `fail_open` is unaffected — it remains an explicit operator escape hatch and still allows the artifact.
- Best-effort scanners are unaffected — a terminal error there still degrades to fail-open.
- The `SCAN_UNAVAILABLE` audit row records the mode **actually applied**, so a terminal failure under `quarantine` is logged as `{"kind":"terminal","mode":"block"}`.

To serve an artifact that is permanently unscannable, an operator must act deliberately: add an allow override, or raise the responsible scanner's limit (e.g. `scanners.version_diff.max_artifact_size_mb`). Failing closed keeps the size-evasion guard shut — padding a package past the size limit cannot be used to skip the diff.

## Policy Actions

| Action | HTTP Response | Artifact Status | Audit Event | Description |
|---|---|---|---|---|
| **ALLOW** | Serve artifact | `CLEAN` | `SERVED` | Artifact passes all checks; cached and served |
| **BLOCK** | HTTP 403 | `QUARANTINED` | `BLOCKED` | Artifact is malicious; rejected and quarantined |
| **QUARANTINE** | HTTP 403 | `QUARANTINED` | `QUARANTINED` | Artifact is suspicious; stored but not served |
| **ALLOW_WITH_WARNING** | Serve artifact + `X-Shieldoo-Warning` header | `CLEAN` | `ALLOWED_WITH_WARNING` | v1.2: Artifact has MEDIUM severity findings but allowed by balanced/permissive mode |

The verdict-engine `Action` enum (`internal/policy/rules.go`) is exactly: `allow`, `block`, `quarantine`, `allow_with_warning`, `retry_later`. There is no `WARN` action — the `TAG_MUTATED` event is emitted by the independent [tag-mutability subsystem](#tag-mutability-detection), not by the verdict engine.

Both BLOCK and QUARANTINE result in the artifact being marked as `QUARANTINED` in the database. The difference is in the audit event type and the reason logged. ALLOW_WITH_WARNING serves the artifact but records it in the audit log for security team review.

## Policy Overrides

Policy overrides allow administrators to create exceptions for artifacts that were incorrectly flagged by scanners or whose license decision needs to be inverted for a specific project.

### Override Kinds

| Kind | Effect | Typical use |
|---|---|---|
| `allow` (whitelist) | Lets the package through for one project despite a scan or license block | Typosquat false positive, GPL-3.0 waiver in one project |
| `deny` (blacklist) | Blocks the package even when scan + license policy would allow it | Project-level ban on a package replaced by an internal fork |

Every override belongs to exactly one project. There is no global tier ([ADR-023](adr/ADR-023-per-project-override-precedence.md)). For a global exception use the static allowlist (Step 2).

### Override Scopes

| Scope | Description | Example |
|---|---|---|
| `version` | Applies to a specific version only | Allow `pypi:requests:2.32.3` |
| `package` | Applies to all versions of a package | Allow all versions of `pypi:requests` |

### Override Names

Override names use the ecosystem's canonical form (`scanner.CanonicalPackageName`):

- **NuGet** — lowercased (NuGet ids are case-insensitive).
- **PyPI** — PEP 503 (`Strawberry_GraphQL` → `strawberry-graphql`).
- Case folding covers ASCII `A`–`Z` only (no Unicode case mapping, so look-alikes such as the Kelvin sign U+212A never fold to `k`). NuGet and PyPI names must be ASCII: `POST /api/v1/overrides` and `POST /api/v1/projects/{id}/overrides` answer 400 for a non-ASCII name (`scanner.ValidatePackageName`), because Go and SQL `LOWER` (Unicode-aware on PostgreSQL) would fold such a name differently.
- **Every other ecosystem** — as typed (npm, Maven, Go, RubyGems and Docker names are case-sensitive).
- **Extra upstream indexes** (`nuget__<index>`, `pypi__<index>`) follow their base ecosystem's rules (`scanner.BaseEcosystem`).

Where it applies:

- **Writes** store the canonical name: `POST /api/v1/overrides`, `POST /api/v1/projects/{id}/overrides`, `POST /api/v1/artifacts/{id}/release`, `POST /api/v1/artifacts/{id}/override`.
- **Policy lookups** canonicalise the request or stored artifact name before comparing: the policy engine (`lookupOverride` — fresh scan, cache-hit gate via `LookupOverrideForArtifact`, license-only check, typosquat pre-scan `HasOverride`), the release DENY check, the artifact detail `active_overrides` and the artifact list `has_override`. NuGet comparisons use `LOWER(name)`.
- **Legacy rows** written as typed before this change are rewritten once at startup by the `025_override_canonical_names` data migration. When two active rows collapse onto the same key (ecosystem, name, version, scope, project, kind), one is kept — no expiry first, then the later expiry, then the row already in canonical form, then the lowest id — and the others are revoked (not deleted) with `(revoked by migration 025: duplicate of override #N …)` appended to their reason, and each revocation writes an `OVERRIDE_REVOKED` audit row (`user_email = migration:025`, metadata names the revoked and the kept override). ALLOW and DENY rows never collide.
- **Display and duplicates** use the same form: the artifact detail `has_override` (any entry in `active_overrides`), the project artifacts pane (`GET /api/v1/projects/{id}/artifacts` merges pulled artifacts, license blocks and overrides on the canonical name, so a pulled `Contoso.Lib` and its `contoso.lib` override are one row that keeps the artifact's id and spelling), and the duplicate check of `POST /api/v1/projects/{id}/overrides` (a legacy mixed-case NuGet row answers 409).
- **Unique index.** `idx_policy_overrides_unique_active` compares NuGet names and versions case-insensitively (`LOWER(name)`, `LOWER(version)` for `nuget` and `nuget__<index>`), so two active NuGet rows that differ only in case are rejected by the database itself. It is rebuilt by the `045_override_unique_index_canonical_name` and `049_nuget_canonical_artifact_ids` data migrations, which first re-run the canonicalisation above (revocation suffix `migration 045` / `migration 049`) and then revoke any group that still collides on the index key as the database evaluates it (PostgreSQL `LOWER` folds non-ASCII letters too; suffix `duplicate of override #N on the unique index key`, with an `OVERRIDE_REVOKED` audit row). PyPI relies on the write paths (PEP 503 is not expressible in portable SQL).
- **Versions.** The version of a version-scoped override is canonicalised with `scanner.CanonicalVersion`: lowercase ASCII for NuGet (also `nuget__<index>`; NuGet versions are case-insensitive, so `2.0.0-RC1` is stored and matched as `2.0.0-rc1`, the form the NuGet adapter keys artifacts on), as typed for every other ecosystem. Write paths store the canonical version, lookups canonicalise the request version and compare NuGet rows with `LOWER(version)` (`policy.OverrideVersionColumn`), and legacy rows are rewritten by the `049_nuget_canonical_artifact_ids` data migration.

### Override Tiers

| Tier | `project_id` | `kind` | Precedence | Created via |
|---|---|---|---|---|
| Project deny (blacklist) | set | `deny` | 1st (wins) | Project artifacts pane → **Blacklist**, `POST /api/v1/projects/{id}/overrides`, `POST /api/v1/overrides` |
| Project allow (whitelist / release) | set | `allow` | 2nd | Project artifacts pane → **Whitelist**, `POST /api/v1/projects/{id}/overrides`, `POST /api/v1/overrides`, `POST /api/v1/artifacts/{id}/release`, `POST /api/v1/artifacts/{id}/override` |
| Legacy global row | `NULL` | any | never matches | none (no endpoint writes it; migration 041 replicates old rows into every project) |

**Expiry.** An override with a past `expires_at` no longer matches. It also no longer blocks a new override on the same key (#422): every create path (`POST /api/v1/overrides`, `POST /api/v1/projects/{id}/overrides`, `POST /api/v1/artifacts/{id}/release`, `POST /api/v1/artifacts/{id}/override`) first revokes such a row in the same transaction (`revoked = TRUE`, `revoked_at` set, reason unchanged) and writes an `OVERRIDE_REVOKED` audit row (`metadata_json`: `override_id`, `expired_at`, `cause: "expired"`; `user_email` = the creating user). An unexpired active row on the key still answers 409 on `POST /api/v1/projects/{id}/overrides`; `POST /api/v1/overrides` and `POST /api/v1/artifacts/{id}/override` return it unchanged (`created: false`, its stored reason, no `OVERRIDE_CREATED` audit row or alert). A new override with an `expires_at` that is not in the future is refused with 400, and the ecosystem must be a known one (stored lowercase, optionally `<ecosystem>__<index>`), so no dead override is stored. The create transaction, and the `DELETE /api/v1/overrides/{id}` revoke, take the write lock with their first statement (`beginOverrideWriteTx`), so concurrent writes on SQLite (WAL) wait for each other instead of failing with `SQLITE_BUSY_SNAPSHOT`.

**Disabled projects** (#417). A disabled project (`DELETE /api/v1/projects/{id}` or `PATCH {"enabled": false}`) gets no exceptions: its proxy requests are refused with 403 `project_disabled` before any policy runs, the engine ignores its ALLOW overrides (defence in depth for a request that still carries the project from a stale project cache on another replica; its DENY overrides keep blocking), and every override create path (and CVE-ignore creation on its components) answers 409. It gets no scans either: the manifest rescan sweep skips its components, a manual component rescan (`POST /api/v1/vulnerabilities/components/{id}/rescan`) answers 409, and the CRITICAL notifier sends no mail for its rescan runs. With proxy auth off there is no project context, so no project — and no disabled `default` — affects a request. Its overrides are kept and apply again after `PATCH {"enabled": true}`.

> **License blocks live per-project.** License decisions are project-scoped (project A may block GPL-3.0, project B may allow it). Since ADR-023 every release is per project, so `POST /api/v1/artifacts/{id}/release` no longer needs a license-specific 409 guard. See [ADR-008](adr/ADR-008-license-overrides-per-project.md) and the [License-block releases live per-project](data-model.md#license-block-releases-live-per-project-migration-036) section in the data-model doc.

### Shared status and the quarantine gate

`artifact_status` is shared by all projects. These rules keep one project's settings from changing what another project sees ([ADR-023](adr/ADR-023-per-project-override-precedence.md)):

1. **Shared status comes from the shared verdict.** The engine computes it without overrides, without the project, and with the **global** license policy only; a scanner block wins over a license block. `adapter.SharedStatus` maps it: allow / allow_with_warning → `CLEAN`; retry_later (retryable required-scanner outage) → `PENDING_SCAN` with reason `scan pending: required scanner unavailable` and `rescan_due_at`; block / quarantine → `QUARANTINED`. An ALLOW override serves and caches a soft-quarantined artifact for its project, but the status stays `QUARANTINED`. An ALLOW override never applies when the shared verdict is a hard block (threat feed or hash verifier MALICIOUS): the request is blocked on the first fetch too, before any `artifact_status` row exists (`isHardBlock` in `policy.EvaluateReport`). A DENY override still applies. A DENY override or a strict project license policy blocks that project, but the status stays `CLEAN`.
2. **The quarantine gate knows the project.** Every serve path that reads the status (cache hit, post-lock cache hit, Docker manifest HEAD) calls `adapter.QuarantineBlocks`:
   - hard quarantine → blocked for every project;
   - soft license quarantine → the project's ALLOW/DENY override decides, otherwise the project's own license policy evaluated against the stored license metadata; without an `sbom_metadata` row it stays blocked, whatever `on_sbom_error` says, because the project's policy cannot have evaluated the licenses the global policy blocked (a row with an empty license list counts as evaluated: the project's policy decides) (a project whose license policy is `disabled` is served);
   - other soft quarantine, or `PENDING_SCAN` with a reason → served only with the project's ALLOW override (no DENY); a refused `PENDING_SCAN` row with the scanner-unavailable reason gets HTTP 503 + `Retry-After` when `on_scan_error` is `quarantine` and the project holds no DENY override, every other refusal 403 (`adapter.WriteQuarantineRefusal` / `adapter.ScanPendingRefusal`);
   - `CLEAN`, or `PENDING_SCAN` without a reason (rescan of a clean artifact) → served (DENY override and project license policy still apply).
   The Docker manifest HEAD handler also applies a project DENY override and, on a cache hit, the same project license decision as GET (`adapter.CheckCacheHitLicensePolicy`, writes `LICENSE_BLOCKED`), so HEAD and GET agree for every project. The cache-hit gate writes at most one `LICENSE_BLOCKED` row per (artifact, project) and minute, so one refused `docker pull` (HEAD + GET) leaves one row; every request is still refused. A cache miss is proxied upstream; the follow-up GET applies the license policy after the scan.
3. **Hard quarantines hold on a cache miss too.** After the artifact lock and before the upstream fetch, every adapter calls `adapter.RefuseHardQuarantine`. The status upsert never overwrites a hard quarantine.
4. **Serving through an override is audited.** A serve of a soft-quarantined (or unscanned) artifact through an ALLOW override writes a `SERVED_UNDER_OVERRIDE` audit row with `override_id`, `project_id` and the shared reason. A fresh-scan serve always writes the row. Cache hits write it at most once per hour for each (artifact, project, override), so hot packages and manifests do not add a row per build; the debounce is in memory, per gate replica, and resets on restart. Each debounce map holds at most 10,000 keys: when it is full, expired keys are dropped first and then the oldest key, so a flood of distinct keys cannot grow memory without bound (an evicted key at worst writes one extra row).

**Hard and soft quarantine.** The default is **hard**. Only a `quarantine_reason` that starts with `soft quarantine: ` is soft (`model.IsHardQuarantine`); an empty, NULL or unknown reason is hard. Legacy rows with a NULL `quarantine_reason` (manual quarantines written before ADR-023) read as empty in the serve path (`adapter.GetArtifactStatus`), so a `QUARANTINED` row with a NULL reason is refused with 403 and a `BLOCKED` audit row on every path, also for a project with an active ALLOW override, not with a status read error (503). Exception: the Docker manifest `HEAD` probe writes no audit row (the follow-up GET does).

| Class | Sources | Reason written |
|---|---|---|
| soft | scanner verdicts (incl. AI, version-diff, reputation), terminal required-scanner error | `soft quarantine: <policy reason>` |
| soft (license) | global license policy, license re-evaluation | `soft quarantine: license policy: <reason>` |
| soft | typosquat pre-scan | `soft quarantine: typosquat: <finding>` |
| hard | threat feed / hash verifier MALICIOUS | `threat feed: <reason>` |
| hard | cache or upstream SHA-256 mismatch | `INTEGRITY VIOLATION: ...` |
| hard | upstream content changed under a cached tag | `tag mutability detected: ...` |
| hard | async sandbox found malicious behaviour | `sandbox behavioral analysis: ...` |
| hard | admin `POST /api/v1/artifacts/{id}/quarantine` (a Maven artifact is one file; `{"scope":"version"}` quarantines the version row, which blocks every file of the version, see [Maven artifact ID](adapters.md#maven-artifact-id-format)) | `manual quarantine via API` (`… (all files of the version)` for scope `version`) |
| hard | anything else, empty, rows written before ADR-023 | unchanged |

A hard quarantine cannot be released (`release` → 409), cannot be rescanned (`rescan` → 409; `admin/rescan-quarantined` skips it) and is never overwritten by a later scan. To lift it, delete the artifact; the next request fetches and scans it again.

**Known limitation.** The project is the Basic-auth user name and is not bound to the API key, so any key holder can claim any project label and use that project's overrides. Follow-up: bind each API key to its allowed projects.

Example — project A holds an ALLOW override for `pypi:evil`, project B does not, the scanners flag it `MALICIOUS`:

| Request | Result | Shared status after |
|---|---|---|
| A pulls (fresh scan) | 200, cached, `SERVED_UNDER_OVERRIDE` | `QUARANTINED` (shared verdict) |
| B pulls (cache hit) | 403 | `QUARANTINED` |
| A pulls again (cache hit) | 200, `SERVED_UNDER_OVERRIDE` (at most once per hour) | `QUARANTINED` |

The order does not matter: if B pulls first, B gets 403, then A gets 200. Docker images follow the same rules, including the HEAD probe that the docker client sends before GET.

### Upgrading to ADR-023

- **Quarantine reasons.** Migration `044_mark_soft_quarantines` marks legacy `QUARANTINED` rows as soft, so per-project release keeps working for existing scanner, license and typosquat quarantines (for example version-diff AI false positives):
  - `license policy: ...` (license re-evaluation) → `soft quarantine: license policy: ...`;
  - fresh-scan license reasons (`license ...`, `license: ...`, `unknown license ...`) → `soft quarantine: license policy: ...`;
  - a license reason on an artifact that a scanner flagged MALICIOUS or SUSPICIOUS → generic soft (needs an ALLOW override; the project's license policy alone does not lift it);
  - every other reason → `soft quarantine: <reason>`.
  
  These stay hard: `INTEGRITY VIOLATION…`, `tag mutability detected…`, `sandbox behavioral analysis…`, `manual quarantine…`, `threat feed:…`, an empty or NULL reason (legacy manual quarantine), and any artifact with a MALICIOUS result from `builtin-threat-feed` or `hash-verifier`. An artifact whose latest `QUARANTINED` audit event is `manual quarantine via API` also stays hard, whatever its `quarantine_reason` says: before ADR-023 the manual quarantine endpoint kept the previous (scanner) reason in `artifact_status`. If a scanner or rescan quarantine event follows the manual one, the current reason belongs to that event and is marked as usual. Rows that already carry the marker are skipped, so the migration is safe to re-run.
- **Global overrides.** Rows with `project_id IS NULL` stop matching; the override-replication migration copies them into every project.
- **Dormant legacy overrides wake up (migration 025).** Older releases stored an override name as typed and compared it exactly. A PyPI override on `Foo_Bar` or `foo.bar` never matched the artifact `foo-bar` (artifact names are PEP 503 canonical since data migration 024). A NuGet override on `Newtonsoft.Json` never matched the lowercase request `newtonsoft.json`. Data migration `025_override_canonical_names` rewrites these names to the canonical form (PEP 503 for PyPI, lowercase for NuGet; also `pypi__<index>` and `nuget__<index>`). Lookups now canonicalise too. Such an override therefore **starts to apply** after the upgrade:
  - a dormant ALLOW is also copied into every project by 041 (the SQL migrations run before the data migrations);
  - a dormant DENY starts to block for its own project only (041 does not copy DENY rows).
  
  When 025 merges several rows into one key, it keeps one and revokes the others with an `OVERRIDE_REVOKED` audit row (`user_email = migration:025`).
- **Check before upgrading.** Migration 041 copies every active ALLOW override (global or from any project) into every project (Variant A), and 044 marks scanner, license and typosquat quarantines soft. Together they mean: a `QUARANTINED` artifact with an active ALLOW override anywhere is served to **every** project after the upgrade, unless a project holds a DENY override or the quarantine stays hard (see the list above). Run this query on the old release. It lists those artifacts, and it also matches the dormant PyPI and NuGet overrides that 025 wakes up. The query runs on SQLite (3.23 or later) and PostgreSQL:

  ```sql
  SELECT a.id AS artifact_id, s.quarantine_reason,
         o.id AS override_id, o.name AS override_name, o.project_id,
         o.scope, o.reason, o.created_by, o.expires_at
    FROM artifact_status s
    JOIN artifacts a        ON a.id = s.artifact_id
    JOIN policy_overrides o ON o.ecosystem = a.ecosystem
   WHERE s.status = 'QUARANTINED'
     AND o.kind = 'allow' AND o.revoked = FALSE
     AND (o.expires_at IS NULL OR o.expires_at > CURRENT_TIMESTAMP)
     AND (    o.name = a.name
          OR ((a.ecosystem = 'pypi' OR SUBSTR(a.ecosystem, 1, 6) = 'pypi__')
              AND LOWER(REPLACE(REPLACE(o.name, '_', '-'), '.', '-'))
                = LOWER(REPLACE(REPLACE(a.name, '_', '-'), '.', '-')))
          OR ((a.ecosystem = 'nuget' OR SUBSTR(a.ecosystem, 1, 7) = 'nuget__')
              AND LOWER(o.name) = LOWER(a.name)))
     AND (    o.scope = 'package'
          OR (o.scope = 'version'
              AND (    o.version = a.version
                   OR ((a.ecosystem = 'nuget' OR SUBSTR(a.ecosystem, 1, 7) = 'nuget__')
                       AND LOWER(o.version) = LOWER(a.version)))))
   ORDER BY a.id, o.id;
  ```

  `project_id` NULL marks a global override. An `override_name` that differs from the artifact name marks a dormant override that 025 wakes up. The query does not collapse runs of separators (`foo__bar`); check such PyPI names by hand. Revoke an unwanted override with `DELETE /api/v1/overrides/{id}` before the upgrade, so 041 does not copy it and 025 does not wake it up.
  
  To find dormant DENY overrides, run the same query with `o.kind = 'deny'` and without the `s.status` condition.
- **Releases** now need `project_id` (API and UI).

### Override Lifecycle

```
Created ──▶ Active ──▶ Revoked (soft-delete)
               │
               └──▶ Expired (if expires_at is set)
```

- **Active overrides** take effect immediately on the next artifact request
- **Revoked overrides** are soft-deleted (`revoked=true`, `revoked_at` set) — they remain in the database for audit purposes but no longer match
- **Expired overrides** automatically stop matching after `expires_at` passes
- Override matching in the policy engine is performed via a direct SQL query in `engine.go:lookupOverride()`, not the Go `PolicyOverride.Matches()` method. The query checks project, ecosystem, name, version (if scope=version), non-revoked, and non-expired

### Override API

Every endpoint that creates an override requires a project. No endpoint writes a row with `project_id IS NULL`, and no override endpoint changes `artifact_status`.

| Method | Path | Description |
|---|---|---|
| `GET` | `/api/v1/overrides` | List overrides (paginated; filters `active`, `ecosystem`, `name`, `project_id`, `project` = project label). Rows carry `project_id`, `project_label`, `kind` and `components`. |
| `POST` | `/api/v1/overrides` | Create a project override. Body: `project_id` (required), `ecosystem`, `name`, `version`, `scope`, `kind` (`allow` default, `deny`), `reason`. 400 without `project_id`, 404 for an unknown project. |
| `DELETE` | `/api/v1/overrides/{id}` | Revoke an override (soft-delete). The audit row carries the override's `project_id`. |
| `POST` | `/api/v1/artifacts/{id}/override` | Create a project ALLOW override from an artifact. Body: `project_id` (required), `scope`, `reason`. |
| `POST` | `/api/v1/artifacts/{id}/release` | Release an artifact for one project. Body: `project_id` (required), `reason` (optional). Creates a version-scoped project ALLOW override (package-scoped if the artifact's `version` is `*`). The shared status stays unchanged. **Returns 409 `hard_quarantine`** for a hard quarantine and **409 `project_deny_override`** when the project has an active DENY override for the artifact (DENY wins, so the release would not take effect; revoke the DENY first), 503 when the status or override read fails. |
| `GET`  | `/api/v1/projects/{id}/overrides` | List per-project overrides (active + revoked), each with `components` |
| `GET`  | `/api/v1/projects/{id}/exceptions` | Every active exception of the project: non-revoked overrides (with `components`) and the active (not revoked, not expired) CVE ignores of its components — feeds the **Overrides** tab on Project Detail |
| `POST` | `/api/v1/projects/{id}/overrides` | Create per-project override (`kind` = `allow` or `deny`, `scope` = `package` or `version`, `reason` mandatory). |
| `POST` | `/api/v1/projects/{id}/overrides/{overrideId}/revoke` | Revoke a per-project override (idempotent) |
| `GET`  | `/api/v1/projects/{id}/artifacts` | Project artifacts pane data — merged list of pulled artifacts, license-block events, and active overrides with a `decision` field per row |

The release endpoint is the primary UI action for quarantined artifacts. It creates a project ALLOW override, so the next request from that project passes the quarantine gate. Other projects stay blocked.

`created_by` holds the e-mail of the signed-in user who created the override. Without an e-mail (auth disabled, or a request with the global super-token, which carries no e-mail) it is `api`. Rows copied by migration 041 keep the author of their source row.

### Components that pull in an overridden package (#392)

Override list responses carry `components`: the enabled components **of the override's own project** whose latest SBOM scan lists the overridden package. A package-scope override matches any version of the package; a version-scope override matches the exact version. The list is informational only:

- overrides stay per project, not per component — a new component with the same dependency uses the project override automatically;
- it is empty when the project has no vulnerability scan, for docker packages (SBOM purls never map to proxied docker artifacts) and for legacy global rows;
- it comes from the `component_packages` inventory (migration 043) via one batch lookup per response, so a page of overrides costs one extra query. The lookup is filtered in SQL to the projects of the overrides on the page (`components.project_id IN (...)`), so components of other projects are never loaded.

### Admin UI: Overrides page, project Overrides tab and release dialog

- **Overrides page** (`/overrides`) lists overrides of all projects. Columns: package with scope and kind (`allow` / `deny`), **Project** (links to the project), **Components** (link to the component page), reason, **Created by** (author and date), status. The project filter is the URL query parameter `?project=<label>`, so a filtered view can be shared as a link. A row that migration 041 copied shows its original reason with an **auto-added** badge; the marker suffix is not shown. A revoked legacy global row shows *global (legacy)* in the Project column. The same package appears once per project that holds an override for it. **Revoke** opens a confirmation dialog (no reason field: it calls `DELETE /api/v1/overrides/{id}`); a failed revoke is shown in the dialog.
- **Project Overrides tab** (`/projects/{id}`, tab *Overrides*, #387) shows every active exception of one project on one screen, from `GET /api/v1/projects/{id}/exceptions`:
  - *Policy overrides*, grouped by ecosystem in collapsible groups. Columns: package with scope and kind, **Components**, reason (migration 041 marker hidden, **auto-added** badge instead), **Created by** (author and date), **Expires** (`never`, or the date, red with *(expired)* once past), status (*Active*, or grey *Expired* once `expires_at` is past; the same pill is used on the Overrides page). **Revoke** opens a dialog with a mandatory reason, calls `POST /api/v1/projects/{id}/overrides/{overrideId}/revoke` and refreshes the tab. Revoked rows are not listed; the Overrides page with *Active only* off shows the history.
  - *Ignored CVEs*, read-only: CVE, package (version or *all versions*), component (links to `/vulnerabilities/components/{id}`, where the ignore is managed; a disabled component keeps its ignores listed with a *disabled* badge), reason, author and date, expiry. CVE ignores stay per component.
- **Release dialog.** In the artifact detail panel, a soft quarantine shows a *soft* badge and a **Release** button. The dialog requires a project: enabled projects that requested the artifact (`used_by_projects` from `GET /api/v1/artifacts/{id}`) come first, then all other enabled projects. The reason field is optional; an empty field stores `manual release`. The reason appears in the Overrides list. If the server answers 409 `hard_quarantine`, the dialog explains that a hard quarantine blocks every project and cannot be released. If it answers 409 `project_deny_override`, the dialog explains that the project's deny override wins and must be revoked first.
- **Hard quarantine.** The panel shows a *hard* badge and no Release button. The reason is shown without the `soft quarantine: ` marker in both cases.
- **Panel actions.** A failed **Rescan** or **Quarantine** in the artifact detail panel shows the server's error below the buttons.

**Duplicate rows (#389).** Before migration 041 the list could show the same package twice, for example `python-jose`: migration 036 copied a global `manual release` row into the project and kept the global row, and the list had no project column, so both rows looked the same. Migration 041 revokes the global row. The active list now shows one row per project, labelled with the project.

**Typosquat block release.** The typosquat pre-scan persists name-only blocks (e.g. npm metadata fetches) with `version="*"` because no version is known at metadata-fetch time. Releasing such an artifact creates a **package-scoped** project override (covers all versions). The pre-scan path consults overrides via `engine.go:HasOverride()` before blocking, so a future request from the same project for the same package will pass through to upstream. Both audit rows the pre-scan writes — `BLOCKED` and the `SERVED` row with `override_id` when an override lets the name through — carry the requesting project's `project_id`; they are written on a context detached from request cancellation (`adapter.DetachedAuditContext`) that keeps the request's project.

### Deduplication

A partial unique index on `policy_overrides(ecosystem, name, version, scope, COALESCE(project_id, 0), kind) WHERE revoked = FALSE` prevents duplicate active overrides. All override creation endpoints (including release) use `INSERT ... ON CONFLICT DO NOTHING` + `SELECT` for idempotent behavior — calling release or override multiple times on the same artifact reuses the existing active override.

### Audit Trail

Override operations are logged in the audit log:

- `OVERRIDE_CREATED` — when a new override is created via the override endpoints. The audit row carries `project_id`.
- `RELEASED` — when an artifact is released for a project (which also creates a project override). The audit row carries `project_id`.
- `OVERRIDE_REVOKED` — when an override is revoked (both `DELETE /api/v1/overrides/{id}` and the per-project revoke endpoint). The audit row carries the override's `project_id`.
- `OVERRIDE_RENAMED` — when a data migration rewrites an override's name in place (migration 048 renames legacy scoped npm overrides `foo_bar` → `@foo/bar`; see [data model](data-model.md#npm-scoped-artifact-ids-migration-048)). `user_email` is `migration:048`.

### Per-project artifacts pane

The project Artifacts tab in the admin UI is the primary place to manage per-project overrides. `GET /api/v1/projects/{id}/artifacts` returns a merged list keyed on `(ecosystem, name, version)` from three sources:

- `artifact_project_usage` — packages the project has actually pulled (`decision: CLEAN`)
- `audit_log` `LICENSE_BLOCKED` events for this `project_id`, grouped by package (`decision: BLOCKED_LICENSE`, with `blocked_license` and `last_blocked_at`)
- `policy_overrides` rows where `project_id = current` and not revoked/expired (`decision: WHITELISTED` for `kind=allow`, `BLACKLISTED` for `kind=deny`)

Override decision wins over CLEAN/BLOCKED_LICENSE when both contribute. The UI renders one row per package with a contextual action button:

- `BLOCKED_LICENSE` → **Whitelist** (creates an allow override — releases the artifact for this project)
- `CLEAN` → **Blacklist** (creates a deny override)
- `WHITELISTED` / `BLACKLISTED` → **Revert** (revokes the override)

The full list of the project's active overrides, including standalone rows and rows copied by migrations 036 and 041, is on the **Overrides** tab (see above). The former *Project license overrides* panel below the artifacts table is gone.

### Upgrade notes: overrides become per project (migration 041)

The release that makes override resolution strictly per project (epic #382) ships data migration 041. On upgrade it:

- copies every active global ALLOW override and every active ALLOW override of another project into each existing project that lacks an equal active row; the copy keeps the original author, creation time and expiry, and its reason ends with `(auto-added to this project by migration 041)`;
- revokes a project's own ALLOW row when it has expired or expires before the copied one, and copies the longest-lived source in its place, so no project's allow window gets shorter (the revoked row's reason says why);
- does **not** copy DENY overrides (a global DENY never applied, another project's DENY never applied to yours);
- restores the original author on rows that migration 036 copied (`created_by='migration:036'`) when the global source row still exists;
- revokes (does not delete) all remaining global overrides; their reason ends with `(revoked by migration 041: overrides are per project now)`.

Every project keeps the exceptions it had. It may also gain ALLOW rows that another project created. The migration can add up to (active ALLOW overrides × projects) rows: 200 active overrides across 50 projects can mean close to 10,000 new rows, so on a large database plan the review before upgrading. Review them with `GET /api/v1/projects/{id}/overrides?auto_added=true` and revoke what the project does not need. Full details: [data model, migration 041](data-model.md#overrides-become-per-project-migration-041).

## Example Scenarios

### Known malicious package (threat feed hit)

```
Artifact: pypi:litellm:1.82.7
Scanner: builtin-threat-feed → MALICIOUS (confidence: 1.0)
Aggregation: fast-path → MALICIOUS
Policy: MALICIOUS matches block_if_verdict → BLOCK
Result: HTTP 403, status QUARANTINED, audit event BLOCKED
```

### Suspicious install hook (multiple scanner signals)

```
Artifact: pypi:new-package:0.1.0
Scanner: builtin-install-hook → SUSPICIOUS (confidence: 0.85)
Scanner: guarddog → SUSPICIOUS (confidence: 0.9)
Scanner: trivy → CLEAN (confidence: 1.0)
Aggregation: highest verdict = SUSPICIOUS
Policy: SUSPICIOUS matches quarantine_if_verdict → QUARANTINE
Result: HTTP 403, status QUARANTINED, audit event QUARANTINED
```

### False positive with override

```
Artifact: pypi:internal-tool:1.0.0
Request project: acme (holds an ALLOW override for pypi:internal-tool, scope=package)
Scanner: builtin-obfuscation → SUSPICIOUS (confidence: 0.75)
Shared verdict: SUSPICIOUS matches quarantine_if_verdict → QUARANTINE (soft)
Policy step 1: acme's ALLOW override matches → ALLOW for acme
Result for acme: HTTP 200, artifact served and cached, audit event SERVED_UNDER_OVERRIDE
Shared status: QUARANTINED, reason "soft quarantine: …"
Result for a project without the override: HTTP 403 (cache hit, quarantine gate)
```

The override applies to its own project only. A hard verdict (for example a threat-feed hit) is not lifted by any override. See [Shared status and the quarantine gate](#shared-status-and-the-quarantine-gate).

### Low confidence result filtered

```
Artifact: npm:some-lib:3.2.1
Scanner: builtin-exfil → SUSPICIOUS (confidence: 0.4)
Scanner: osv → CLEAN (confidence: 1.0)
Aggregation: exfil result filtered (0.4 < 0.7 threshold), remaining = CLEAN
Policy: CLEAN below action thresholds → ALLOW
Result: Artifact served, status CLEAN, audit event SERVED
```

## Policy Tiers (v1.2)

Policy tiers introduce configurable policy modes that control how SUSPICIOUS verdicts are handled. MALICIOUS and CLEAN verdicts behave identically across all modes.

### Modes

| Mode | SUSPICIOUS (HIGH+) | SUSPICIOUS (MEDIUM) | SUSPICIOUS (LOW/INFO) |
|---|---|---|---|
| **strict** (default) | QUARANTINE | QUARANTINE | QUARANTINE |
| **balanced** | QUARANTINE | AI Triage or QUARANTINE (degraded) | ALLOW + warning |
| **permissive** | QUARANTINE | ALLOW + warning | ALLOW + warning |

Configure via `policy.mode` or `SGW_POLICY_MODE` environment variable.

### Scanner Categories

Scanners are classified into categories that affect how their findings' severity is interpreted:

| Category | Scanners | Min Effective Severity |
|---|---|---|
| **behavioral** | guarddog, ai-scanner, exfil-detector, install-hook, pth-inspector, obfuscation | **HIGH** (floor) |
| **vulnerability** | osv, trivy | actual severity from findings |
| **integrity** | hash-verifier, threat-feed | N/A (produce MALICIOUS, not SUSPICIOUS) |

The **behavioral floor** is a critical security mechanism: behavioral scanner findings are elevated to at least HIGH effective severity. This prevents severity-downgrade attacks where a crafted package triggers SUSPICIOUS+MEDIUM from a behavioral scanner and would otherwise slip through balanced/permissive mode.

### Effective Severity

`MaxEffectiveSeverity()` calculates the highest severity among findings from scanners that contributed to the SUSPICIOUS verdict (CLEAN scanner findings are ignored). The behavioral floor is applied before comparison.

**Edge case:** SUSPICIOUS without findings (anomaly) defaults to HIGH effective severity, ensuring quarantine.

### AI Triage (balanced mode)

In balanced mode, MEDIUM severity findings from vulnerability scanners are sent to an AI triage endpoint (gRPC scanner-bridge) for contextual evaluation. The AI considers package popularity, CVE exploitability, and fix availability.

- **Timeout:** 5s, no retries on inline path
- **Cache:** Results cached in `triage_cache` DB table (7-day TTL default)
- **Circuit breaker:** 5 consecutive failures → 60s cooldown
- **Rate limiter:** 10 calls/minute (configurable)
- **Fail-safe:** Any error → fallback QUARANTINE (never ALLOW)

When AI triage is disabled in balanced mode, MEDIUM severity falls back to QUARANTINE (degraded balanced = strict for MEDIUM tier).

### Three Confidence Thresholds

- `policy.minimum_confidence` (default 0.7) — **Scanner confidence**: filters scan results with low confidence in the aggregator
- `policy.behavioral_minimum_confidence` (default: half of `minimum_confidence`) — **Behavioral scanner confidence**: lower threshold for behavioral scanners that detect supply chain attack patterns
- `policy.ai_triage.min_confidence` (default 0.7) — **Triage confidence**: requires minimum trust in AI triage decisions

These are independent — scanner confidence determines whether a scan result enters aggregation (with behavioral scanners using the lower threshold); triage confidence determines whether an AI triage decision is trusted.

### Startup Warnings

| Condition | Log Level | Message |
|---|---|---|
| `mode=permissive` | WARN | Permissive mode is active — SUSPICIOUS with MEDIUM severity served without review |
| `mode=balanced`, `ai_triage.enabled=false` | INFO | Balanced mode with AI triage disabled — MEDIUM severity will be quarantined |
| `mode` set + `quarantine_if_verdict` set | WARN | policy.mode is set — policy.quarantine_if_verdict is ignored |

### Mode vs quarantine_if_verdict

When `mode` is set (non-empty, non-"strict"), it takes priority over `quarantine_if_verdict`. The old config field is ignored and a startup warning is logged.

When `mode` is empty or absent, `quarantine_if_verdict` applies as before (backward compatible = strict behavior).

### Alert Integration

`ALLOWED_WITH_WARNING` is a filterable event type for webhook/Slack/email alerts:

```yaml
alerts:
  webhook:
    enabled: true
    on: ["BLOCKED", "QUARANTINED", "ALLOWED_WITH_WARNING"]
```

### Client-Facing Behavior

Artifacts allowed with warning are served normally (HTTP 200) with an additional header. The value is **dynamic** — a `; `-joined list of the actual warning reasons from `PolicyResult.Warnings` (license reasons, triage explanations, etc.), set by `ApplyPolicyWarnings` (`internal/adapter/base.go`):

```
X-Shieldoo-Warning: <warning reason>[; <warning reason>...]
```

For example: `X-Shieldoo-Warning: license GPL-3.0-only flagged for review`.

Standard package managers (pip, npm, docker) ignore this header, but custom tooling can parse it.

## Tag Mutability Detection

The tag mutability subsystem (`internal/adapter/mutability.go`) is part of the policy layer but operates independently from the verdict-based engine. It detects when an upstream registry tag or version resolves to a different digest than previously observed — a potential indicator of supply chain compromise.

### Configuration

```yaml
policy:
  tag_mutability:
    enabled: true
    action: "quarantine"     # "quarantine" | "warn" | "block"
    exclude_tags:            # Tags known to be mutable (skip checks)
      - "latest"
      - "nightly"
      - "dev"
    check_on_cache_hit: false  # Check on every cache hit (adds ~50-200ms latency)
```

### Detection Flow

1. On cache hit, if `check_on_cache_hit` is enabled, the adapter resolves the upstream tag to its current digest.
2. The digest is compared against the `tag_digest_history` table. The history is keyed on the stored ecosystem of the artifact ID, so an extra-index artifact (`npm__private:pkg:1.0.0`) and the public `npm:pkg:1.0.0` never share digest history. Whether the ecosystem is checked at all (PyPI, npm and NuGet) is decided on the base ecosystem. History rows that private npm/NuGet artifacts wrote under the base ecosystem before this change are no longer read for them; the next cache hit records a fresh first digest.
3. If a new digest is observed for a previously-seen tag:
   - **`quarantine`** (default) — Quarantine the new artifact, keep old cached as CLEAN
   - **`block`** — Return 403 immediately
   - **`warn`** — Serve the artifact but fire `TAG_MUTATED` audit event and alert
4. Excluded tags (e.g., `latest`) are skipped.

### Actions

| Action | Behavior | Audit Event |
|---|---|---|
| `quarantine` | New artifact quarantined, old cached served | `TAG_MUTATED` |
| `block` | Return HTTP 403 | `TAG_MUTATED` |
| `warn` | Serve artifact, fire alert | `TAG_MUTATED` |
