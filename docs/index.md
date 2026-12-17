# Shieldoo Gate — Documentation

> Open-source supply chain security proxy for Docker, PyPI, npm, NuGet, Maven, RubyGems, and Go Modules.

## Overview

Shieldoo Gate is a transparent caching proxy that scans every artifact before serving it and blocks delivery of malicious content in real time. Inspired by the LiteLLM/Trivy supply chain incident (March 2026).

## Contents

### Documentation

- [Architecture](architecture.md) — component overview, request flow, startup sequence, concurrency model
- [Data Model](data-model.md) — database schema, Go structs, table relationships, migrations
- [Scanners](scanners.md) — scan engine, built-in and external scanners, aggregation, threat feed and its [health / failure escalation](scanners.md#feed-health-and-failure-escalation), [scratch cleanup / temp janitor](scanners.md#scratch-cleanup-temp-janitor)
- [SBOM Export](sbom.md) — per-project CycloneDX 1.5 SBOM download (`GET /api/v1/projects/{id}/sbom`)
  - [Version-Diff Scanner](scanners/version-diff.md) — AI-driven cross-version semantic analysis (replaces v1.x heuristic, see [ADR-005](adr/ADR-005-ai-driven-version-diff.md))
- [Vulnerability Scan](vulnerability-scan.md) — push-from-CI CycloneDX SBOM scanning (OSV + Trivy), [background schedulers](vulnerability-scan.md#background-schedulers) (rescan, stale-run reaper, retention), per-component CVE ignore lifecycle, [finding severity](vulnerability-scan.md#finding-severity) (CVSS v3/v4 vector scoring), [scan delta and alerting](vulnerability-scan.md#scan-delta-and-alerting), [artifact to component mapping](vulnerability-scan.md#artifact-to-component-mapping), optional AI surfaces (see [ADR-007](adr/ADR-007-vulnerability-scan.md))
  - [New-CRITICAL notifications](vuln-notifications.md) — per-project e-mail recipients for new CRITICAL findings from the scheduled rescan, idempotent per scan run
- [Protocol Adapters](adapters.md) — PyPI, npm, NuGet, Docker, Maven, RubyGems, Go Modules proxy implementations and routing
- [Policy Engine](policy.md) — evaluation order, overrides, allowlists, aggregation rules, policy tiers (v1.2), AI triage
- [Configuration](configuration.md) — full `config.yaml` reference, environment variables, Go structs
  - [Authentication](configuration.md) — OIDC admin API authentication (v1.1) — see the `auth:` block in the config reference
  - [Alerts](configuration.md) — webhook, Slack, and email notification channels — see the `alerts:` block in the config reference
- [Deployment](deployment.md) — Docker Compose, Kubernetes (Helm), local development, client configuration, testing, [Prometheus metrics](deployment.md#prometheus-metrics)
- [Upgrading to this release](deployment.md#upgrading-to-this-release) — upgrade checklist for per-project overrides (epic #382): before and after the upgrade, behaviour changes
- [Continuous Integration & Security Scanning](development/ci.md) — the `ci.yml` (build/lint/test) and `codeql.yml` (CodeQL + govulncheck) workflows, plus UI ESLint config
- [E2E Testing](development/e2e-testing.md) — the E2E shell suite: stack architecture, the test harness, full test inventory, and an in-depth guide to how **multi-upstream-index** behaviour is tested (the scan+cache release gate)
- [UI Test Suite](development/ui-e2e.md) — the standalone Playwright suite for the admin UI: visual-regression baselines + interaction flows, run against a dedicated deterministic gate in a pinned browser container (`make test-ui`)
- [Local Keycloak (OIDC) dev environment](development/local-keycloak.md) — run Keycloak locally to test the admin-UI login/logout flow

### Reference

- [API Reference](api/) — OpenAPI 3.1 spec for the REST API
- [`shdg` CLI](cli/shdg.md) — push CycloneDX SBOMs to the vulnerability-scan API from CI
- [Architecture Decision Records](adr/) — ADR-001 through ADR-024 (latest accepted: [ADR-024 — Admin session lifetime](adr/ADR-024-admin-session-lifetime.md) and [ADR-023 — Per-project override precedence](adr/ADR-023-per-project-override-precedence.md); [ADR-020 — Verdict semantics when the threat feed is empty](adr/ADR-020-threat-feed-empty-verdict.md) is **proposed/draft**)
- [`SECURITY.md`](../SECURITY.md) — how to report a vulnerability (GitHub Private Vulnerability Reporting), SLA, safe harbor, scope
- [Planned Features](features/index.md) — re-baselined roadmap (2026-06-24): where Shieldoo Gate sits vs the package-firewall and ASPM tool families, plus the prioritized, forward-looking backlog (version cooldown, developer CLI, inbound provenance, dependency graph, then compliance/SIEM/RBAC)

## Architecture

```
Client (pip / docker / npm / dotnet)
    │
    ▼
Shieldoo Gate Protocol Adapter
    │
    ├── Cached? → quarantine check → SHA256 integrity check → serve
    │                                → mismatch? → re-check under the artifact lock
    │                                  → still a mismatch? → INTEGRITY_VIOLATION → quarantine (403)
    │
    └── Not cached → download → upstream integrity check → scan → policy
                                → SHA256 changed? → INTEGRITY_VIOLATION → quarantine (403)
                                                    → clean? → cache & serve
                                                    → malicious? → block (403)
```

### Core Components

| Component | Description |
|---|---|
| **Protocol Adapters** | Native protocol implementations (Docker/OCI, PyPI PEP 503, npm, NuGet V3, Maven, RubyGems, Go Modules) |
| **Scan Engine** | Pluggable scanner framework (GuardDog, Trivy, OSV, AI/LLM, built-in heuristics, dynamic sandbox) |
| **Cache Store** | Local filesystem, S3/MinIO, Azure Blob Storage, or GCS with per-ecosystem TTL |
| **Policy Engine** | Block / quarantine / warn / allow rules with allowlists and policy tiers (strict/balanced/permissive) |
| **Policy Overrides** | Dynamic false-positive management and audit trail via UI/API |
| **Threat Feed** | Periodic threat feed refresh + manual rescan via API |
| **Integrity Gate** | SHA256 verification on every cache serve and upstream re-download — fail-closed, auto-quarantine on mismatch |
| **Rescan Scheduler** | Background re-scanning of cached artifacts to detect newly discovered threats |
| **Alerting** | Real-time notifications via webhook, Slack, and email for security events (v1.1) |
| **Authentication** | OIDC admin API authentication with Authorization Code + PKCE flow (v1.1) |
| **Proxy Auth** | Per-user PAT and global token for proxy endpoint authentication (v1.1) |
| **Admin UI + REST API** | Dashboard, artifact management, audit log, user profile & API key management |

## Technology Stack

- **Go 1.27+** — core proxy, API, built-in scanners
- **TypeScript + React 19** — admin UI
- **Python 3.13+** — GuardDog scanner bridge (gRPC sidecar)
- **SQLite** (default single-node) / **PostgreSQL** (HA mode, v1.1)

## Implementation Status

| Phase | Module | Status |
|---|---|---|
| 1 | Skeleton (config, DB, interfaces) | Done |
| 2 | Scanner engine + built-in scanners | Done |
| 3 | External scanners (GuardDog, Trivy, OSV) | Done |
| 4 | Cache (local) & policy engine | Done |
| 5 | Protocol adapters (PyPI, npm, Docker, NuGet, Maven, RubyGems, Go Modules) | Done |
| 6 | Admin REST API | Done |
| 7 | Admin UI (React) | Done |
| 8 | Main entrypoint, Docker Compose, E2E tests | Done |
| — | Cloud cache backends (S3, Azure Blob, GCS) | Done |
| — | PostgreSQL HA backend | Done |
| — | Docker scheduled sync/rescan | Done |
| — | Helm chart | Done |
| — | Rescan scheduler | Done |
| — | Alerting (webhook, Slack, email) | Done |
| — | OIDC admin authentication | Done |
| — | Proxy API key auth (PAT) | Done |
| — | User profile & API key management UI | Done |
| — | Tag mutability detection | Done |
| — | Dynamic sandbox (gVisor) | Done |
| — | AI Scanner (LLM-based, Azure OpenAI) | Done |
| — | E2E PostgreSQL + S3 (versitygw) testing | Done |
| — | Typosquatting & namespace confusion detection | Done |
| — | Version diff analysis | Done |
| — | Maintainer reputation risk scoring | Done |
| — | SHA256 integrity verification gate | Done |
| — | Project registry (Basic-auth username → project) — see [Client Authentication](#client-authentication--how-basic-auth-maps-to-projects-v12) | Done (v1.2) |
| — | SBOM generation (CycloneDX via Trivy single-run) — see [Scanners](scanners.md) | Done (v1.2) |
| — | Per-project SBOM export (CycloneDX 1.5, on-demand) — see [SBOM Export](sbom.md) | Done |
| — | License policy enforcement (SPDX, per-project overrides) — see [Policy Engine](policy.md) | Done (v1.2) |
| — | Per-project, per-package overrides — whitelist or blacklist a single package within one project, with revoke (see [ADR-006](adr/ADR-006-per-project-package-overrides.md) and the [Policy Engine](policy.md#policy-overrides) doc) | Done |
| — | Per-project license overrides — release a license-blocked artifact for one project only, without touching global policy (see [ADR-008](adr/ADR-008-license-overrides-per-project.md) and the [License-block releases live per-project](policy.md#policy-overrides) section) | Done |
| — | Project Overrides tab — every active exception of a project on one screen (overrides grouped by ecosystem with revoke, CVE ignores read-only) plus the components that pull in each overridden package (see [Policy Engine](policy.md#admin-ui-overrides-page-project-overrides-tab-and-release-dialog)) | Done |
| — | [Vulnerability scan](vulnerability-scan.md) — push-from-CI CycloneDX SBOM scanning with OSV+Trivy, scheduled rescans, per-component CVE ignore lifecycle, optional AI surfaces (anomaly detection, ignore-reason drafting, fix-path insights) — see [ADR-007](adr/ADR-007-vulnerability-scan.md) | Done |
| — | [`shdg` CLI](cli/shdg.md) — cross-platform CI helper that bundles a SHA-256-pinned Trivy, generates the CycloneDX SBOM from a project directory or a built container image (`--image <ref>` runs `trivy image` to capture OS-layer packages), uploads it, and exits non-zero on new criticals/highs (linux/darwin amd64+arm64, windows/amd64) | Done |

## Client Authentication — How Basic Auth Maps to Projects (v1.2+)

Every proxy request authenticates with **HTTP Basic Auth**: `PROJECT:TOKEN`. The password is a PAT (or the global shared token). The **username is interpreted as a project label** — a free-form identifier that Shieldoo Gate uses to segment audit events, track per-project usage, and apply per-project license policy.

- **Don't care about projects?** Use `default` as the username. Migration 018 seeds this project on first boot.
- **Want segmentation?** Pick any label matching `[a-z0-9][a-z0-9_-]{0,63}` (e.g. `backend-team`, `data-pipeline`, `ci-jenkins`). In **lazy** mode (default) the project auto-creates on first use.
- **Need strong separation?** Run in **strict** mode and have an admin pre-create projects at `POST /api/v1/projects`. Per-project license policy overrides — see [Policy Engine](policy.md) — work in both modes.
- **Disabled projects are refused.** After an admin disables a project (`DELETE /api/v1/projects/{id}` or `PATCH {"enabled": false}`), every proxy request with that label gets **403 `project_disabled`** (audited as `PROJECT_DISABLED`); the gate never falls back to `default` or another project. Re-enable with `PATCH {"enabled": true}`. With proxy auth off (`proxy_auth.enabled=false`) there is no project context, so disabling `default` has no effect.

```bash
# pip / uv
uv pip install --index-url http://myteam:$SGW_TOKEN@proxy:5000/simple/ requests

# npm
npm config set //proxy:4873/:_auth $(printf "myteam:$SGW_TOKEN" | base64)

# docker
echo $SGW_TOKEN | docker login proxy:5002 -u myteam --password-stdin
```

**Why the username instead of a custom header?** All seven proxy protocols we support (pip, npm, docker, NuGet, Maven, Go mod, RubyGems) natively carry HTTP Basic Auth, but none support arbitrary custom headers. Reusing the username field requires **zero client-side changes** — see [ADR-001](adr/ADR-001-project-identification-via-basic-auth.md) for the rationale and the S-01 anti-spoofing mitigation.

Configuration reference: see the `projects:` block in [config.example.yaml](../config.example.yaml).

## Getting Started

See the [Quick Start in README](../README.md#quick-start) or the [Deployment guide](deployment.md) for detailed setup instructions.

### Example Projects

The [`examples/`](../examples/) directory contains minimal projects (Python, npm, .NET, Maven, RubyGems, Go) configured to install dependencies through the local proxy. Each has one dependency and a tiny script — a quick way to verify the proxy works.

### Running with Docker Compose

```bash
# Copy and edit the example config
cp config.example.yaml docker/config.yaml

# Start the full stack (Shieldoo Gate + scanner-bridge)
docker compose -f docker/docker-compose.yml up -d

# Point pip and npm at the proxy
pip config set global.index-url http://localhost:5010/simple/
npm config set registry http://localhost:4873/

# Open the Admin API
curl http://localhost:8080/api/v1/health
```

### Local Development (without Docker)

Prerequisites: Go 1.27+, Node.js 20+, Python 3.13+ with [uv](https://docs.astral.sh/uv/), `protoc` (Protocol Buffers compiler).

```bash
# Generate gRPC code (requires protoc + Go gRPC plugins)
make proto

# Build the binary
make build

# Run with a config file
./bin/shieldoo-gate -config config.example.yaml

# Unit tests
make test

# E2E tests — host-based (requires uv, npm, dotnet, crane, etc.)
./tests/e2e-shell/run.sh

# E2E tests — containerized (recommended, only requires Docker)
make test-e2e-containerized

# Lint
make lint
```

The scanner bridge must be started separately (host-based development only):

```bash
cd scanner-bridge
uv venv .venv && source .venv/bin/activate
uv pip install -r requirements.txt
python main.py
```

### Running E2E Tests

```bash
# Containerized (recommended — no host tools needed beyond Docker)
make test-e2e-containerized

# Host-based (requires all package managers installed locally)
./tests/e2e-shell/run.sh

# Go E2E tests
make test-e2e

# UI suite — visual regression + interaction flows (own fresh gate, pinned browser)
make test-ui
```

## Contributing

Shieldoo Gate welcomes contributions under Apache 2.0. See [`CONTRIBUTING.md`](../CONTRIBUTING.md) for the development workflow and PR conventions, [`CODE_OF_CONDUCT.md`](../CODE_OF_CONDUCT.md) (Contributor Covenant 2.1) for community standards, and [`SECURITY.md`](../SECURITY.md) for responsible disclosure. Threat intelligence contributions (malicious package reports) are especially welcome — submit as OSV-format JSON with evidence.

## Security

Found a vulnerability? **Do not open a public issue.** Report it privately through
[GitHub Private Vulnerability Reporting](https://github.com/cloudfieldcz/shieldoo-gate/security)
("Report a vulnerability"). See [`SECURITY.md`](../SECURITY.md) for the policy
(SLA, safe harbor, scope).
