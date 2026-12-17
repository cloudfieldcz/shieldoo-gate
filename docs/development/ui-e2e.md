# UI Test Suite (visual regression + interaction flows)

The admin UI has a standalone end-to-end test suite under [`ui/e2e/`](../../ui/e2e),
driven by [Playwright](https://playwright.dev). It covers two things:

1. **Visual regression** — a full-page screenshot of every top-level page in its
   empty/default state, diffed against a committed baseline. Catches silent
   layout/style breakage (e.g. the React 19 / Tailwind 4 upgrade).
2. **Interaction flows** — sidebar navigation across every page, the active-link
   highlight, the root redirect, a console-error guard, and the richer
   functional flows (license badge, typosquat override, vuln-scan lifecycle).

## Why it is separate from the shell e2e

This suite is **intentionally decoupled** from the shell e2e harness
([`tests/e2e-shell/run_all.sh`](e2e-testing.md)). The shell suite leaves the
gate's database full of arbitrary artifacts, scans, and timestamps — which would
make screenshots flap. The UI suite instead brings up its **own fresh,
open-mode (no-auth) gate with an empty DB**, so the rendered pages are
deterministic by construction. The two suites share only the gate Docker image,
never a database.

The gate config is also derived rather than shared: [`run.sh`](../../tests/ui-e2e/run.sh)
`sed`s [`config.e2e.yaml`](../../tests/e2e-shell/config.e2e.yaml) into a
git-ignored `config.ui.yaml`, downgrading the AI-backed scanners (`ai-scanner`,
`version-diff`) from `required` to `best_effort`, and the
[`docker-compose.ui.yml`](../../tests/ui-e2e/docker-compose.ui.yml) overlay mounts
it in place of the original. This lets the gate boot **without Azure OpenAI
credentials** — a `required` AI scanner that cannot register would FATAL at
startup, and those credentials must never be committed. The derivation runs every
invocation, so it always tracks `config.e2e.yaml`.

## Determinism

Visual baselines are only stable if rendering is reproducible:

- **Pinned browser environment.** Baselines are generated and verified inside
  the pinned `mcr.microsoft.com/playwright` container (digest-pinned in
  [`tests/ui-e2e/run.sh`](../../tests/ui-e2e/run.sh)), whose tag matches the
  `@playwright/test` version in [`ui/package.json`](../../ui/package.json). This
  is what keeps a baseline generated on a macOS laptop byte-identical to the one
  CI compares against on Linux — **never** run `--update-snapshots` outside this
  container.

  Bumping `@playwright/test` across a **minor** (e.g. 1.61.x → 1.62.0) ships a
  new bundled Chromium revision, so `PW_IMAGE` in `run.sh` **and**
  [`run-proxy.sh`](../../tests/ui-e2e/run-proxy.sh) must move in the same
  commit — the tag *and* the amd64 manifest digest. Leaving the image behind
  fails every test at launch with
  `browserType.launch: Executable doesn't exist at /ms-playwright/…`. Dependabot
  only bumps `ui/package.json`, so its Playwright PRs always need this follow-up.
  A new Chromium usually also shifts font metrics slightly, so expect to refresh
  baselines with `make test-ui-update` after the bump.
- **Pinned rendering inputs.** [`playwright.config.ts`](../../ui/playwright.config.ts)
  fixes the viewport (1280×800), device scale, `colorScheme: light`,
  `timezoneId: UTC`, and `locale: en-US`, and disables animations/caret.
- **Masking.** Genuinely volatile regions are masked (rendered as solid blocks
  that do not participate in the diff) by [`e2e/support/visual.ts`](../../ui/e2e/support/visual.ts):
  the header (identity), the sidebar footer (build version), the sidebar vuln
  badge (live count), and all charts (time-relative axes). Per-page volatile
  regions — e.g. the audit log's timestamped rows and event counter — are masked
  in the spec.

## Empty vs seeded views

Empty-state pages need no data. The data-driven detail pages
(`/projects/:id`, `/vulnerabilities/components/:id`, `/vulnerabilities/scan-runs/:id`,
`/docker/repositories/:id`) and the functional flows require seeded data and a
`scan:upload`-scoped token. When `SGW_PROXY_TOKEN` is set, the global setup
([`e2e/support/seed.ts`](../../ui/e2e/support/seed.ts)) pushes a known SBOM and
those specs run; without it they **self-skip** rather than fail. The default CI
run is token-less (empty-state visual + flow coverage only).

## Mocked endpoints

The gate under test runs without auth, so endpoints that need OIDC are not
registered. [`flows/api-keys.spec.ts`](../../ui/e2e/flows/api-keys.spec.ts) covers the
API-key edit and token regeneration dialogs anyway by mocking `/api/v1/api-keys` with Playwright's `page.route`
and asserting on the requests the page sends. [`flows/notification-recipients.spec.ts`](../../ui/e2e/flows/notification-recipients.spec.ts)
mocks the project and `/notification-recipients` endpoints the same way, because the test
gate has no SMTP configured (so `delivery_enabled: true` is unreachable) and the spec must
not leave recipients on the shared default project. [`flows/overrides.spec.ts`](../../ui/e2e/flows/overrides.spec.ts)
(Overrides list: Project and Created-by columns, `?project=` filter, auto-added badge) and
[`flows/release-dialog.spec.ts`](../../ui/e2e/flows/release-dialog.spec.ts) (per-project release:
project required, reason sent, 409 `hard_quarantine` message) mock the override, project and
artifact endpoints, because the open API cannot produce quarantined artifacts, author e-mails or
migration 041 markers. [`flows/project-overrides.spec.ts`](../../ui/e2e/flows/project-overrides.spec.ts)
(Project Detail Overrides tab: ecosystem groups collapse/expand, revoke dialog sends the POST and
the list refreshes, read-only CVE ignores with a component link, Components column on both the tab
and the Overrides page) mocks `/projects/{id}/exceptions` and the revoke endpoint for the same
reason: component SBOM inventories and CVE ignores need a scan-upload token.
[`flows/component-rescan.spec.ts`](../../ui/e2e/flows/component-rescan.spec.ts) (Component Detail
"Rescan now": the 409 and other server errors are shown, the button is disabled while the newest
run is pending or running) mocks the component endpoints, because a 409 needs a scan in flight at
the right moment. Mocked tokens must be obviously fake, because
CI uploads the traces of failed runs. Use this pattern only when the real
endpoint is unreachable here, and cover the server side with Go tests: a mock does not
notice when the API contract changes.

## Running

```bash
# Verify against committed baselines (builds + boots a fresh gate, runs the
# suite in the pinned container, tears the gate down):
make test-ui

# Regenerate baselines after an INTENTIONAL UI change, then review the diff
# in git before committing:
make test-ui-update

# Leave the gate running for debugging:
bash tests/ui-e2e/run.sh --keep

# Per-project release flow through the real proxy (own throwaway gate with
# proxy auth on; runs on SQLite and on PostgreSQL; local only, not in CI):
make test-ui-proxy
bash tests/ui-e2e/run-proxy.sh --db postgres   # one backend only
```

`make test-ui-update` regenerates **every** baseline
(`--update-snapshots=all`). Playwright's default mode rewrites only snapshots
that fail the comparison, and a small intended change (one new filter
control) stays under `maxDiffPixelRatio`, so the stale baseline would be kept.
Review every changed PNG before committing.

The dashboard baseline (`dashboard.png`) must show all scanners healthy, with
no "Scanner Degraded" banner. A banner in it means the scanner-bridge was down
when the baseline was captured, so do not commit it. On any failure
`tests/ui-e2e/run.sh` prints the scanner health map and dumps the
scanner-bridge and gate logs.

### Proxy-backed spec (`typosquat-override.spec.ts`)

The per-project release flow needs the npm proxy and creates projects, a
typosquat block and overrides, so it cannot share the empty-state gate of
`make test-ui`; there it self-skips. `make test-ui-proxy`
([`tests/ui-e2e/run-proxy.sh`](../../tests/ui-e2e/run-proxy.sh)) brings up the
same UI gate with proxy auth on and a random token, runs only this spec and
tears the stack down. The target runs it twice, on SQLite and on PostgreSQL
(`--db postgres` layers `tests/ui-e2e/docker-compose.ui-pg.yml`): the release
503 of the 0.20 cycle only showed on PostgreSQL. It covers: release without `project_id` → 400; the
release dialog releases for one project, the artifact stays a soft quarantine,
the override is listed for that project only (Overrides page with
`?project=`), the releasing project passes the proxy and another project stays
blocked; a DENY in the project → 409 `project_deny_override` shown in the
dialog; a manual (hard) quarantine → 409 `hard_quarantine`, no Release
button.

| Variable | Meaning |
|---|---|
| `SGW_UI_E2E_PROXY` | any value enables the spec |
| `SGW_UI_E2E_PROXY_AUTH` | any value: proxy auth must be on, otherwise `beforeAll` fails (set by `run-proxy.sh`, so the proxy isolation checks cannot silently skip) |
| `PLAYWRIGHT_BASE_URL` / `PLAYWRIGHT_ADMIN_URL` | admin UI/API |
| `PLAYWRIGHT_NPM_PROXY_URL` | npm proxy port (default `http://localhost:4873`) |
| `PLAYWRIGHT_PROXY_TOKEN` | proxy Basic-auth password (the global token) |
| `PLAYWRIGHT_ADMIN_TOKEN` | Bearer token for the admin API and the UI; needed when proxy auth is on and OIDC is off |

Without proxy auth the proxy-side checks are skipped (a request without a
project never matches an override).

Baselines live in `ui/e2e/__screenshots__/` and **are committed**. A failing
visual test in CI uploads the Playwright HTML report (diff images + traces) as a
`playwright-report` artifact.

## CI

The [`ui-e2e` job in `ci.yml`](ci.md) runs `make test-ui` on every pull request,
in parallel with the Go and UI lint/build jobs.

## Adding a page

1. Add a `PageCase` entry to [`e2e/visual/pages.spec.ts`](../../ui/e2e/visual/pages.spec.ts)
   (with `maskSelectors` for any volatile body regions) and a `NAV` entry to
   [`e2e/flows/navigation.spec.ts`](../../ui/e2e/flows/navigation.spec.ts).
2. Run `make test-ui-update` to generate the baseline.
3. Eyeball the new PNG under `ui/e2e/__screenshots__/` before committing.
