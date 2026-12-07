# Dogfood Vulnerability Remediation — 2026-12-07

This plan records a snapshot of the `shieldoo-gate` project's own vulnerability
findings and the remediation for them. The snapshot comes from the production
gate (`ssh shieldoo-gate` → `shieldoo-gate-postgres-1`) on 2026-12-07. The
format follows [2026-11-23](2026-11-23-dogfood-vuln-remediation.md).

**Data source:** `scan_findings` joined to `components.last_scan_id` for
`projects.label = 'shieldoo-gate'`, unsuppressed rows only. Production runs
`0.19.15`, and `main` was equal to the `v0.19.15` tag.

## 1. Snapshot

| Component | CRIT | HIGH | MED | LOW | INFO |
|---|---:|---:|---:|---:|---:|
| `gate-image` | 0 | 7 | 7 | 6 | 8 |
| `scanner-bridge-image` | 0 | 53 | 79 | 88 | 112 |

The `gate` (Go), `scanner-bridge` (pypi) and `ui` (npm) components had no
findings. All 28 `gate-image` findings have a fixed version. In
`scanner-bridge-image`, 42 findings have a fixed version (7 HIGH).

GitHub had one open Dependabot alert (minimatch, LOW, dev dependency of the UI)
and no open code scanning alerts. `govulncheck ./...` found no vulnerabilities.

## 2. Findings by origin and fix

| Origin | Packages (version in prod) | Fix |
|---|---|---|
| Alpine base (`gate-image`) | busybox/ssl_client 1.37.0-r31, libcrypto3/libssl3 3.5.9-r1 (HIGH) | No code change. A rebuild runs the existing `apk upgrade`, which installs busybox 1.37.0-r32 and openssl 3.5.10-r0 from the alpine 3.24 repository. |
| Trivy binary bundled in `gate-image` | otel 1.46.0, klauspost/compress 1.20.1, x/crypto 0.58.0, stdlib go1.27.3 (MEDIUM/INFO) | trivy 0.76.2 → 0.77.0 (otel 1.47.0, compress 1.20.3, x/crypto 0.59.0, go1.27.4). This clears the residue that the 2026-11-23 plan left open. |
| Debian base (`scanner-bridge-image`) | openssl/libssl3t64 3.5.9, libzstd1 1.5.7+dfsg-1, passwd/login.defs 4.17.4-2 | Rebuilt `python:3.13.18-slim` digest + the existing `apt-get upgrade` (openssl 3.5.10-1~deb13u1, libzstd1 +deb13u1, passwd +deb13u1). |
| UI dev dependency | minimatch 11.0.9 (GHSA-3924-r96c-gp9w, LOW) | minimatch 11.0.10 in `ui/package-lock.json`. |
| UI dev dependency (`npm audit` only) | cross-spawn 7.0.6 (GHSA-ghv9-86vm-4v8m and two related Windows injection advisories) | cross-spawn 7.1.2 in `ui/package-lock.json`. `npm audit` reports 0 vulnerabilities. |

The remaining `scanner-bridge-image` findings are Debian trixie OS packages
without a fixed version in Debian (util-linux, sqlite, ncurses, systemd, gcc,
glibc). Only Debian updates can clear them.

## 3. Result

The local `scanner-bridge` image build from this branch contains libssl3t64
3.5.10-1~deb13u1, libzstd1 1.5.7+dfsg-1+deb13u1 and passwd 1:4.17.4-2+deb13u1.
Trivy 0.77.0 still emits CycloneDX 1.7, so the SBOM decoding note in
`docker/Dockerfile` stays valid.

The production numbers change only after the next release, because only
`release.yml` refreshes the SBOM.

## 4. Dependabot PRs in the same branch

This branch supersedes all open dependabot PRs, because several of them break
a lockstep invariant:

- Go: #363 (gomod group).
- Docker: #357 (trivy, needs the `cmd/shdg/trivy.go` pin and the docs).
- scanner-bridge: #354, #359, #361, #362 (regenerated from `requirements.in`
  with hashes, 52 pinned distributions).
- UI: #360 (npm group), #364 (minimatch).
- GitHub Actions: #347, #348, #349, #350 (codeql-action, moved together),
  #346, #356, #358.
