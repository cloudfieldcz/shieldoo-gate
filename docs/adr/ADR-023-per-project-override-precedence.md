# ADR-023 — Policy overrides are strictly per project

**Status:** Accepted
**Date:** 2026-12-16
**Related:** [ADR-008](ADR-008-license-overrides-per-project.md) (license releases per project),
issues #382 (epic), #383 (Docker A/B bug), #384 (strict per-project overrides)
**Amends:** security invariant 1 in `CLAUDE.md` (see [Security invariant 1](#security-invariant-1))

## Context

`policy_overrides` has a `project_id` column since migration 026, but override resolution
still had a global tier:

1. project DENY
2. project ALLOW
3. global ALLOW (`project_id IS NULL`)

Two defects followed.

1. **An override leaked to every project.** `POST /artifacts/{id}/release`,
   `POST /artifacts/{id}/override` and `POST /overrides` wrote global rows. Also a project
   ALLOW decision on a fresh scan persisted `artifact_status = CLEAN` and cached the
   artifact. The cache-hit path checks only the shared status, so every other project got
   the artifact from the cache.

2. **#383: a block in project B took access away from project A.** When B (no override)
   pulled an image that the scanners block, the pipeline persisted
   `artifact_status = QUARANTINED`. The Docker manifest HEAD handler checks the shared
   status before anything else, and the docker client always sends HEAD first. So A's pull
   failed at the HEAD probe, although A holds an ALLOW override. Package clients do not
   send HEAD; for them a quarantined artifact is not cached, A's next request re-ran the
   pipeline, the override won, and the status flipped back to CLEAN — which then leaked
   the artifact to B (defect 1). The same shared-status write also came from requests
   without a project (Docker tag sync, rescan) and from the cache-hit gates of every
   adapter.

The root cause of both defects is the same: **`artifact_status` is shared by all projects,
but it was written from a per-project decision, and read without the project.**

## Decision

### 1. Precedence ladder

Override resolution (`policy.Engine.lookupOverride`) has two tiers:

1. project DENY (`project_id` = request project, `kind = 'deny'`)
2. project ALLOW (`project_id` = request project, `kind = 'allow'`)

Within a tier the most recently created row wins. A row with `project_id IS NULL` never
matches. **A request without a project on context matches no override.** The project
comes from the proxy Basic-auth user name (`internal/auth/apikey.go`). Without proxy auth
there is no project on a request, so overrides have no effect in that mode.

CVE ignores (`cve_ignores`) are out of scope and stay per component.

### 2. Shared state comes from the shared verdict

`Engine.EvaluateReport` returns two results:

- `Action` / `Reason` answer the current request: project overrides and the project's own
  license policy included.
- `BaseAction` / `BaseReason` hold the **shared verdict**: no override, no project, and
  the **global** license policy only. A scanner block wins over a license block, so a
  license reason never hides a scanner verdict. The engine marks the reason soft or hard
  (section 4).

Adapters, the rescan scheduler, Docker tag sync and Docker push persist `artifact_status`
from the shared verdict only (`adapter.SharedStatus`):

| Shared verdict | Persisted status |
|---|---|
| allow, allow_with_warning | `CLEAN` |
| retry_later (retryable required-scanner outage) | `PENDING_SCAN`, reason `scan pending: required scanner unavailable`, `rescan_due_at` set |
| block, quarantine | `QUARANTINED`, classified reason |

So an ALLOW override serves the artifact to its project and caches it, but the shared
status stays `QUARANTINED`. A DENY override, or a strict project license policy, blocks
that project, but the shared status stays `CLEAN`. One project's settings never change
what another project sees. A scanner outage is not a quarantine: the rescan scheduler
picks the `PENDING_SCAN` row up. A terminal scanner error (it can never clear) stays a
soft quarantine, so the scheduler does not re-scan it forever.

Override-creating API endpoints do not write `artifact_status`.

### 3. Serve-time quarantine gate

Every serve path that reads the shared status calls `adapter.QuarantineBlocks`: cache hit,
post-lock cache hit and Docker manifest HEAD. Cache-miss paths call
`adapter.RefuseHardQuarantine` after the artifact lock and before the upstream download.

| Shared status | Request project | Result |
|---|---|---|
| `QUARANTINED`, hard | any | 403 |
| `QUARANTINED`, soft license | DENY override | 403 |
| `QUARANTINED`, soft license | ALLOW override | served, `SERVED_UNDER_OVERRIDE` audit row |
| `QUARANTINED`, soft license | no override | the project's own license policy decides (`EvaluateLicensesOnly`) |
| `QUARANTINED`, other soft | ALLOW override (no DENY) | served, `SERVED_UNDER_OVERRIDE` audit row |
| `QUARANTINED`, other soft | none or DENY | 403 |
| `PENDING_SCAN` with a reason (outage, or a rescan of a quarantine) | ALLOW override | served, audit row |
| `PENDING_SCAN` with a reason | none | 403 |
| `PENDING_SCAN` without a reason (rescan of a clean artifact), `CLEAN` | any | served (a DENY override and the project license policy still apply) |

A fresh pipeline that serves an artifact through an ALLOW override while the shared verdict
is not allow also writes `SERVED_UNDER_OVERRIDE` (with `override_id`, `project_id` and the
shared reason). Cache hits write that row at most once per hour per (artifact, project,
override), in memory per replica, so hot packages do not add an audit row per build. The Docker manifest HEAD handler also applies a project DENY override, so
HEAD and GET agree.

### 4. Hard and soft quarantine

The default is **hard**. Only a `quarantine_reason` that starts with the soft marker
`soft quarantine: ` is soft (`model.IsHardQuarantine`); an empty or unknown reason is
hard. The policy engine and the other soft writers add the marker:

| Class | Sources | Reason |
|---|---|---|
| soft | scanner verdicts (MALICIOUS, SUSPICIOUS, AI, version-diff, reputation), terminal required-scanner error | `soft quarantine: <policy reason>` |
| soft (license) | global license policy on the fresh scan, license re-evaluation | `soft quarantine: license policy: <reason>` |
| soft | typosquat pre-scan | `soft quarantine: typosquat: <finding>` |
| hard | threat feed or hash verifier MALICIOUS | `threat feed: <reason>` |
| hard | cache or upstream SHA-256 mismatch | `INTEGRITY VIOLATION: ...` |
| hard | upstream content changed under a cached tag | `tag mutability detected: ...` |
| hard | async sandbox found malicious behaviour | `sandbox behavioral analysis: ...` |
| hard | admin `POST /artifacts/{id}/quarantine` | `manual quarantine via API` |
| hard | anything else, empty reason, rows written before ADR-023 | unchanged |

A hard quarantine blocks every project, cannot be released and is never overwritten by a
later scan:

- `POST /artifacts/{id}/release` and `POST /artifacts/{id}/rescan` return 409
  `hard_quarantine`.
- `POST /admin/rescan-quarantined` queues soft quarantines only.
- The `artifact_status` upsert (`adapter.InsertArtifact`) skips a row with a hard
  quarantine, in SQLite and PostgreSQL (`ON CONFLICT ... DO UPDATE ... WHERE`).
- The rescan scheduler updates only `PENDING_SCAN` rows.

To lift a hard quarantine, delete the artifact; the next request fetches and scans it again.

### 5. API

| Endpoint | Change |
|---|---|
| `POST /api/v1/overrides` | `project_id` required (400 without, 404 for an unknown project). Optional `kind` (`allow` default, `deny`). |
| `GET /api/v1/overrides` | Rows carry `project_id` and `kind`; new `project_id` filter. |
| `POST /api/v1/artifacts/{id}/override` | `project_id` required in the body. No status change. |
| `POST /api/v1/artifacts/{id}/release` | `project_id` required in the body. Creates a project ALLOW override, leaves the status unchanged, writes a `RELEASED` audit row with `project_id`. Returns 409 `hard_quarantine` for a hard quarantine and 503 when the status read fails. The old license-only 409 guard is gone: release is per project now. |
| `POST /api/v1/artifacts/{id}/rescan` | Returns 409 `hard_quarantine` for a hard quarantine. |
| `POST /api/v1/admin/rescan-quarantined` | Queues soft quarantines only. |
| `POST /api/v1/artifacts/{id}/quarantine` | Writes `quarantine_reason = "manual quarantine via API"` (hard). |

No endpoint writes a row with `project_id IS NULL`. Existing global rows are replicated
into every project and the global ALLOW rows are revoked by migration 041 (separate
change in the same release; the migration runs first).

## Security invariant 1

Before: "Never serve a quarantined artifact — `artifact_status.status == QUARANTINED` is
the final gate."

After (as written in `CLAUDE.md`): **Never serve a hard-quarantined artifact; serve a
soft-quarantined artifact only to a project with an active ALLOW override.**
`artifact_status` is shared and is written only from the base (override-free,
project-free) verdict. Every serve path, on a cache hit or miss, HEAD or GET, must pass
`adapter.QuarantineBlocks`. Hard quarantines (integrity, tag mutability, sandbox, manual,
threat feed, unknown or empty reason) block every project, cannot be released, and must
not be overwritten by a later scan.

A soft license quarantine is also served to a project whose own license policy allows the
license. That is not an exception to the invariant: license policy is per project by
design (ADR-008), and the global verdict is only the default. This holds only when the
artifact's license metadata was evaluated: without license metadata the soft license
quarantine blocks every project that holds no ALLOW override.

Why this is safe:

- Before this change an ALLOW override already beat every scanner verdict, including
  `MALICIOUS`, on the fresh-scan path. The rule keeps that meaning and only scopes it to the
  owning project, and every such serve is audited.
- The cases where the gate must not trust an admin exception are hard: changed bytes
  (integrity, tag mutability), behavioural evidence (sandbox), known malware (threat feed)
  and an explicit admin stop (manual). The default for an unknown reason is hard.
- Integrity is also enforced independently: `VerifyCacheIntegrity` and
  `VerifyUpstreamIntegrity` run on every serve.

## Known limitation: the project label is not bound to the API key

The project comes from the Basic-auth user name. Any holder of a valid proxy API key can
send any project label, so a key holder can claim project A and use A's ALLOW overrides.
This is not a regression: before ADR-023 an override applied to every project. Follow-up:
bind each API key to its allowed projects and reject other labels at the auth middleware.

## Consequences

- Fixes #383: B's block no longer removes A's access, and A's override no longer leaks
  to B. Docker and package adapters follow the same rules.
- Deployments without proxy auth have no project on requests, so overrides have no effect
  there. Use the static allowlist (`policy.allowlist`) for a global exception.
- `artifact_status` and the Artifacts list show the project-independent verdict. An
  artifact that one project uses through an override stays `QUARANTINED` in the list;
  the override list shows which project holds the exception.
- A release from the UI must name a project. A release of a hard quarantine is refused.
- The base verdict is computed also when an override matches. This costs one extra
  aggregation (and, in balanced mode, possibly one cached AI-triage call) per fresh scan
  with an override.
- Docker push (`handleManifestPut`) stores the shared verdict like the pull path. The
  internal-manifest and pushed-layer serve paths run the same per-project gates as a
  pull-through cache hit (`QuarantineBlocks`, scan-pending refusal, DENY override, project
  license policy), on `HEAD` and `GET` (#397).
- Quarantines written before ADR-023 carry no soft marker. Migration
  `044_mark_soft_quarantines` re-marks old scanner, license and typosquat quarantines as
  soft. Integrity, tag mutability, sandbox, manual and threat-feed quarantines, and rows
  with an empty or NULL reason, stay hard: they cannot be released and need a delete and
  a fresh fetch (see [policy.md](../policy.md#upgrading-to-adr-023)).
- The shared verdict and the request verdict share one scanner evaluation, but the
  license policy runs twice (global and project) on a fresh scan with a project.

## Alternatives considered

- **Keep `CLEAN` on override, re-evaluate stored scan results per project on every cache
  hit.** Rejected: re-running policy (and AI triage) on every cache hit is expensive and
  duplicates the fresh-scan pipeline.
- **Never cache an artifact that is quarantined for anyone; re-scan on every request of
  the override project.** Rejected: a full Docker image pull and Trivy scan on every pull
  of the override project.
- **Classify by hard prefixes, everything else soft.** Rejected: an unknown or new
  quarantine source would default to soft, so an override could lift it.
- **Add a `quarantine_source` column instead of the soft marker.** Cleaner, but needs a
  schema change in a release that already carries the override-replication migration.
  The marker classifier defaults to hard, and the writers share the constants in
  `internal/model/quarantine.go`. A later migration can replace it with a column.
