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

### 2. Shared state comes from the base verdict

`Engine.EvaluateReport` still returns the override decision in `Action`, and it also
returns the **base verdict** — the result without overrides — in `BaseAction` /
`BaseReason`, plus `OverrideID` / `OverrideKind`. Adapters persist `artifact_status` from
the base verdict only (`adapter.SharedStatus`):

| Base verdict | Persisted status |
|---|---|
| allow, allow_with_warning | `CLEAN` |
| block, quarantine, retry_later | `QUARANTINED` (base reason) |

So an ALLOW override serves the artifact to its project and caches it, but the shared
status stays `QUARANTINED`. A DENY override blocks its project, but the shared status
stays `CLEAN`. One project's override never changes what another project sees.

Override-creating API endpoints no longer write `artifact_status` either.

### 3. Serve-time quarantine gate

Every serve path that checks the shared status calls `adapter.QuarantineBlocks`
(cache hit, post-lock cache hit, Docker manifest HEAD). A `QUARANTINED` status blocks the
request **unless both** are true:

- the quarantine is **soft**, and
- the request's project holds an active ALLOW override for the artifact (and no DENY).

The Docker manifest HEAD handler also applies a project DENY override, so HEAD and GET
agree.

### 4. Hard and soft quarantine

A **hard** quarantine blocks every project. No override lifts it. A quarantine is hard
when its `quarantine_reason` starts with one of these prefixes
(`model.IsHardQuarantine`):

| Prefix | Source |
|---|---|
| `INTEGRITY VIOLATION` | cache or upstream SHA-256 mismatch |
| `tag mutability detected` | upstream content changed under a cached tag |
| `sandbox behavioral analysis` | the async sandbox found malicious behaviour |
| `manual quarantine` | admin `POST /artifacts/{id}/quarantine` |
| (empty reason) | unknown source — fail closed |

Every other quarantine is **soft**: it is a policy verdict (scanner verdicts, license
policy, required-scanner outage, typosquat). A project ALLOW override is an explicit,
audited acceptance of exactly that verdict, so it may lift a soft quarantine for its own
project.

The writers use the constants from `internal/model/quarantine.go`, so the prefixes stay
in sync. To lift a hard quarantine, rescan the artifact (`POST /artifacts/{id}/rescan`
sets a fresh base verdict) or delete it.

### 5. API

| Endpoint | Change |
|---|---|
| `POST /api/v1/overrides` | `project_id` required (400 without, 404 for an unknown project). Optional `kind` (`allow` default, `deny`). |
| `GET /api/v1/overrides` | Rows carry `project_id` and `kind`; new `project_id` filter. |
| `POST /api/v1/artifacts/{id}/override` | `project_id` required in the body. No status change. |
| `POST /api/v1/artifacts/{id}/release` | `project_id` required in the body. Creates a project ALLOW override, leaves the status unchanged, writes a `RELEASED` audit row with `project_id`. Returns 409 `hard_quarantine` for a hard quarantine. The old license-only 409 guard is gone: release is per project now. |
| `POST /api/v1/artifacts/{id}/quarantine` | Writes `quarantine_reason = "manual quarantine via API"` (hard). |

No endpoint writes a row with `project_id IS NULL`. Existing global rows are replicated
into every project and the global ALLOW rows are revoked by migration 041 (separate
change in the same release; the migration runs first).

## Security invariant 1

Before: "Never serve a quarantined artifact — `artifact_status.status == QUARANTINED` is
the final gate."

After: **A hard-quarantined artifact is never served. A soft-quarantined artifact is
served only to a project that holds an active ALLOW override for it.** The gate is
`adapter.QuarantineBlocks`; every serve path calls it.

Why this is safe:

- Before this change an ALLOW override already beat every scanner verdict, including
  `MALICIOUS`, on the fresh-scan path. The rule keeps that meaning and only scopes it to the
  owning project.
- The cases where the gate must not trust an admin exception are the hard ones: changed
  bytes (integrity, tag mutability), behavioural evidence (sandbox), and an explicit admin
  stop (manual). They keep blocking every project, also the project with an override.
- Integrity is also enforced independently: `VerifyCacheIntegrity` and
  `VerifyUpstreamIntegrity` run on every serve.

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
- Docker push (`handleManifestPut`) and the internal-manifest serve path keep the old
  status-only gate: pushed images are owned by the pushing team and overrides do not
  apply to them.

## Alternatives considered

- **Keep `CLEAN` on override, re-evaluate stored scan results per project on every cache
  hit.** Rejected: re-running policy (and AI triage) on every cache hit is expensive and
  duplicates the fresh-scan pipeline.
- **Never cache an artifact that is quarantined for anyone; re-scan on every request of
  the override project.** Rejected: a full Docker image pull and Trivy scan on every pull
  of the override project.
- **Add a `quarantine_source` column instead of reason prefixes.** Cleaner, but needs a
  schema change in a release that already carries the override-replication migration.
  The prefix classifier fails closed on an empty reason, and the writers share the
  prefix constants. A later migration can replace it with a column.
