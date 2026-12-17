import { test, expect, request as playwrightRequest, type APIRequestContext, type Page } from '@playwright/test'

// Per-project release of a typosquat block against a REAL gate (ADR-023, epic
// #382). The npm typosquat pre-scan persists a synthetic soft-quarantined row
// (npm:<name>:*); releasing it from the UI creates an ALLOW override for ONE
// project and leaves the shared status QUARANTINED. The mocked contract of the
// dialog is in flows/release-dialog.spec.ts; this spec checks the real stack.
//
// Why it self-skips by default: the standard UI suite (tests/ui-e2e/run.sh)
// runs against an EMPTY open-mode gate and the visual baselines
// (visual/pages.spec.ts, which runs after this file) expect empty Artifacts /
// Overrides / Projects pages. This spec writes artifacts, projects and
// overrides, so it only runs when SGW_UI_E2E_PROXY points it at a disposable
// proxy-capable stack.
//
// Environment:
//   SGW_UI_E2E_PROXY          any value enables the spec
//   SGW_UI_E2E_PROXY_AUTH     any value: proxy_auth MUST be on (run-proxy.sh
//                             sets it), so the proxy checks cannot be skipped
//   PLAYWRIGHT_BASE_URL       admin UI/API (also the page baseURL)
//   PLAYWRIGHT_ADMIN_URL      admin API override (default: PLAYWRIGHT_BASE_URL)
//   PLAYWRIGHT_NPM_PROXY_URL  npm proxy port (default http://localhost:4873)
//   PLAYWRIGHT_PROXY_TOKEN    proxy Basic-auth password (global token)
//   PLAYWRIGHT_ADMIN_TOKEN    Bearer token for the admin API + UI. Needed when
//                             proxy_auth is on and OIDC is off: the admin API
//                             then fails closed for anonymous requests.
//
// Project isolation through the proxy needs proxy_auth: the request project is
// the Basic-auth user name. In open mode a proxy request has no project and no
// override applies, so those assertions are skipped (detected at runtime: an
// anonymous proxy request gets 401 only when proxy_auth is on).
//
// Re-runs: each run uses fresh project labels, so overrides from earlier runs
// never match. The synthetic rows are never deleted: the gate skips
// re-persisting a typosquat row for 5 minutes after the last write, so a
// delete + re-fetch in a quick re-run would leave no row to release.

const ADMIN = process.env.PLAYWRIGHT_ADMIN_URL ?? process.env.PLAYWRIGHT_BASE_URL ?? 'http://localhost:8080'
const NPM_PROXY = process.env.PLAYWRIGHT_NPM_PROXY_URL ?? 'http://localhost:4873'
// docker/docker-compose.yml well-known dev token.
const PROXY_TOKEN = process.env.PLAYWRIGHT_PROXY_TOKEN ?? process.env.SGW_PROXY_TOKEN ?? 'test-token-123'
const ADMIN_TOKEN = process.env.PLAYWRIGHT_ADMIN_TOKEN ?? ''
const ADMIN_HEADERS: Record<string, string> = ADMIN_TOKEN ? { Authorization: `Bearer ${ADMIN_TOKEN}` } : {}

// Edit distance 2 from "lodash"; npm's "security holding package", harmless.
// Its row stays soft: it is the release target.
const TYPO_NAME = 'lodsah'
const TYPO_ID = `npm:${TYPO_NAME}:*`
// Edit distance 1 from "express". This row is made a manual (hard) quarantine
// and stays hard across runs; never use it as a release target elsewhere.
const HARD_NAME = 'expresss'
const HARD_ID = `npm:${HARD_NAME}:*`

const RUN = Date.now().toString(36)
const LABEL_A = `ui-e2e-rel-a-${RUN}`
const LABEL_B = `ui-e2e-rel-b-${RUN}`

test.skip(
  !process.env.SGW_UI_E2E_PROXY,
  'per-project release flow needs a disposable proxy-capable stack — set SGW_UI_E2E_PROXY to enable',
)

test.use({ extraHTTPHeaders: ADMIN_HEADERS })
test.describe.configure({ mode: 'serial' })

type Project = { id: number; label: string }
type ArtifactDetail = { status: { status: string; quarantine_reason?: string } }

let admin: APIRequestContext
let proxyAuthOn = false
let projectA: Project
let projectB: Project

const enc = (id: string) => encodeURIComponent(id)

async function createProject(label: string): Promise<Project> {
  const resp = await admin.post(`${ADMIN}/api/v1/projects`, {
    data: { label, display_name: label, description: 'ui e2e: per-project release' },
  })
  expect(resp.status(), `create project ${label}: ${await resp.text()}`).toBe(201)
  return (await resp.json()) as Project
}

/** GET through the npm proxy as `label`; true when the gate itself blocked it. */
async function proxyFetch(label: string, name: string): Promise<{ status: number; gateBlock: boolean }> {
  const ctx = await playwrightRequest.newContext({
    extraHTTPHeaders: { Authorization: `Basic ${btoa(`${label}:${PROXY_TOKEN}`)}` },
  })
  try {
    const resp = await ctx.get(`${NPM_PROXY}/${name}`)
    let error = ''
    try {
      error = ((await resp.json()) as { error?: string }).error ?? ''
    } catch {
      // Upstream metadata or a non-JSON error page.
    }
    return { status: resp.status(), gateBlock: resp.status() === 403 && error === 'blocked' }
  } finally {
    await ctx.dispose()
  }
}

async function getArtifact(id: string): Promise<ArtifactDetail | null> {
  const resp = await admin.get(`${ADMIN}/api/v1/artifacts/${enc(id)}`)
  if (resp.status() === 404) return null
  expect(resp.ok(), `GET artifact ${id}`).toBeTruthy()
  return (await resp.json()) as ArtifactDetail
}

/** Opens the artifact detail panel from the Artifacts page. */
async function openArtifact(page: Page, name: string) {
  // Filter through the URL, not the search box: the box is debounced and a
  // filter change after the row click clears the selection (Artifacts.tsx).
  await page.goto(`/artifacts?name=${encodeURIComponent(name)}`)
  const row = page.locator('tr', { hasText: name }).filter({ hasText: '(any version)' }).first()
  await expect(row).toBeVisible({ timeout: 10_000 })
  await expect(row).toContainText(/quarantined/i)
  await row.click()
  await expect(page.locator('h2', { hasText: name })).toBeVisible()
}

test.beforeAll(async () => {
  admin = await playwrightRequest.newContext({ extraHTTPHeaders: ADMIN_HEADERS })

  // proxy_auth answers an anonymous request with 401; open mode runs the
  // typosquat pre-scan and answers 403.
  const anon = await playwrightRequest.newContext()
  proxyAuthOn = (await anon.get(`${NPM_PROXY}/${TYPO_NAME}`)).status() === 401
  await anon.dispose()
  if (process.env.SGW_UI_E2E_PROXY_AUTH) {
    expect(proxyAuthOn, 'SGW_UI_E2E_PROXY_AUTH is set, so the proxy must answer an anonymous request with 401').toBe(true)
  }

  projectA = await createProject(LABEL_A)
  projectB = await createProject(LABEL_B)

  // Fresh projects have no override: the pre-scan blocks both and persists
  // the synthetic rows (or they exist from an earlier run).
  for (const name of [TYPO_NAME, HARD_NAME]) {
    const r = await proxyFetch(LABEL_A, name)
    expect(r.gateBlock, `expected the typosquat pre-scan to block ${name}, got HTTP ${r.status}`).toBe(true)
  }
  const typo = await getArtifact(TYPO_ID)
  expect(typo, `synthetic row ${TYPO_ID} missing`).not.toBeNull()
  // A hard quarantine on the release target cannot be undone by this spec.
  expect(typo!.status.status).toBe('QUARANTINED')
  expect(typo!.status.quarantine_reason ?? '').toMatch(/^soft quarantine: /)
})

test.afterAll(async () => {
  await admin?.dispose()
})

test('release API requires a project', async () => {
  for (const data of [{}, { reason: 'no project' }, { project_id: 0 }]) {
    const resp = await admin.post(`${ADMIN}/api/v1/artifacts/${enc(TYPO_ID)}/release`, { data })
    expect(resp.status(), `release with ${JSON.stringify(data)}`).toBe(400)
    expect(((await resp.json()) as { error: string }).error).toContain('project_id is required')
  }
  const unknown = await admin.post(`${ADMIN}/api/v1/artifacts/${enc(TYPO_ID)}/release`, {
    data: { project_id: 999_999_999 },
  })
  expect(unknown.status()).toBe(404)

  // A rejected release creates nothing: the status is unchanged.
  expect((await getArtifact(TYPO_ID))!.status.status).toBe('QUARANTINED')
})

test('release dialog allows the typosquat for one project only', async ({ page }) => {
  await openArtifact(page, TYPO_NAME)
  await expect(page.getByText(/typosquat/i).first()).toBeVisible()
  await expect(page.getByText('soft', { exact: true })).toBeVisible()

  await page.getByRole('button', { name: 'Release', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Release for a project' })
  await expect(dialog).toBeVisible()
  const submit = dialog.getByRole('button', { name: 'Release', exact: true })
  await expect(submit).toBeDisabled()

  await dialog.getByLabel('Project').selectOption(String(projectA.id))
  await dialog.getByLabel('Reason (optional)').fill(`ui e2e: typosquat false positive (${RUN})`)
  const released = page.waitForResponse(
    (r) => r.url().includes('/release') && r.request().method() === 'POST',
  )
  await submit.click()
  const resp = await released
  expect(resp.status()).toBe(200)
  const body = (await resp.json()) as { status: string; project_id: number; override_id: number }
  // The shared status stays QUARANTINED: the release is an override, not a status flip.
  expect(body).toMatchObject({ status: 'QUARANTINED', artifact_id: TYPO_ID, project_id: projectA.id })
  const overrideId = body.override_id
  await expect(dialog).toHaveCount(0)

  // The panel keeps the soft quarantine and shows A's package-wide ALLOW.
  await expect(page.getByText(/^Active Overrides?$/)).toBeVisible({ timeout: 10_000 })
  await expect(page.getByRole('link', { name: LABEL_A, exact: true })).toBeVisible()
  await expect(page.getByRole('link', { name: LABEL_B, exact: true })).toHaveCount(0)
  await expect(page.getByText('All versions').first()).toBeVisible()
  await expect(page.getByText('Quarantined', { exact: true }).first()).toBeVisible()
  await expect(page.getByText('soft', { exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Release', exact: true })).toBeVisible()

  const after = await getArtifact(TYPO_ID)
  expect(after!.status.status).toBe('QUARANTINED')
  expect(after!.status.quarantine_reason ?? '').toMatch(/^soft quarantine: /)

  // The override is A's only: API project filter ...
  const listA = await admin.get(`${ADMIN}/api/v1/overrides?project_id=${projectA.id}&name=${TYPO_NAME}&per_page=200`)
  const rowsA = ((await listA.json()) as { data: { id: number; project_id: number; kind: string; scope: string }[] }).data
  expect(rowsA.find((o) => o.id === overrideId)).toMatchObject({ project_id: projectA.id, kind: 'allow', scope: 'package' })
  const listB = await admin.get(`${ADMIN}/api/v1/overrides?project_id=${projectB.id}&name=${TYPO_NAME}&per_page=200`)
  expect(((await listB.json()) as { data: { id: number }[] }).data).toEqual([])

  // ... and the Overrides page with the project filter.
  await page.goto(`/overrides?project=${LABEL_A}`)
  await expect(page.getByRole('combobox', { name: 'Project' })).toHaveValue(LABEL_A)
  await page.getByPlaceholder('Search name...').fill(TYPO_NAME)
  const row = page.getByTestId(`override-row-${overrideId}`)
  await expect(row).toBeVisible({ timeout: 10_000 })
  await expect(row).toContainText(`npm/${TYPO_NAME}`)
  await expect(row).toContainText('All versions')
  await expect(row).toContainText('allow')
  await expect(row.getByRole('link', { name: LABEL_A, exact: true })).toBeVisible()
  await expect(row).toContainText(`typosquat false positive (${RUN})`)
  await expect(row.getByText('Active', { exact: true })).toBeVisible()

  await page.goto(`/overrides?project=${LABEL_B}`)
  await page.getByPlaceholder('Search name...').fill(TYPO_NAME)
  await expect(page.getByText('No overrides found.')).toBeVisible({ timeout: 10_000 })
  await expect(page.getByTestId(`override-row-${overrideId}`)).toHaveCount(0)

  // Through the proxy: A passes, B stays blocked by the pre-scan.
  if (!proxyAuthOn) {
    test.info().annotations.push({ type: 'skipped-part', description: 'proxy isolation needs proxy_auth (no project in open mode)' })
    return
  }
  const a = await proxyFetch(LABEL_A, TYPO_NAME)
  expect(a.status, `project A should be served after its release (gate block: ${a.gateBlock})`).toBe(200)
  const b = await proxyFetch(LABEL_B, TYPO_NAME)
  expect(b.gateBlock, `project B must stay blocked, got HTTP ${b.status}`).toBe(true)
})

test('a deny override in the project refuses the release with 409', async ({ page }) => {
  const created = await admin.post(`${ADMIN}/api/v1/overrides`, {
    data: {
      project_id: projectB.id,
      ecosystem: 'npm',
      name: TYPO_NAME,
      scope: 'package',
      kind: 'deny',
      reason: `ui e2e: deny (${RUN})`,
    },
  })
  expect(created.status(), await created.text()).toBe(201)
  const denyId = ((await created.json()) as { id: number }).id

  const resp = await admin.post(`${ADMIN}/api/v1/artifacts/${enc(TYPO_ID)}/release`, {
    data: { project_id: projectB.id },
  })
  expect(resp.status()).toBe(409)
  expect(await resp.json()).toMatchObject({ error: 'project_deny_override', deny_override_id: denyId })

  // The dialog shows the 409 and stays open.
  await openArtifact(page, TYPO_NAME)
  await page.getByRole('button', { name: 'Release', exact: true }).click()
  const dialog = page.getByRole('dialog', { name: 'Release for a project' })
  await dialog.getByLabel('Project').selectOption(String(projectB.id))
  await dialog.getByRole('button', { name: 'Release', exact: true }).click()
  await expect(dialog.getByRole('alert')).toContainText('active deny override')
  await expect(dialog.getByRole('alert')).toContainText('Revoke the deny override')
  await expect(dialog).toBeVisible()

  // Still soft: the panel keeps offering Release for other projects.
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await expect(dialog).toHaveCount(0)
  await expect(page.getByText('soft', { exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Release', exact: true })).toBeVisible()

  // B's ALLOW was never created; A's release still works.
  const listB = await admin.get(`${ADMIN}/api/v1/overrides?project_id=${projectB.id}&name=${TYPO_NAME}&per_page=200`)
  const rowsB = ((await listB.json()) as { data: { id: number; kind: string }[] }).data
  expect(rowsB.map((o) => o.kind)).toEqual(['deny'])

  if (!proxyAuthOn) return
  expect((await proxyFetch(LABEL_B, TYPO_NAME)).gateBlock, 'B is denied').toBe(true)
  expect((await proxyFetch(LABEL_A, TYPO_NAME)).status, "B's deny does not touch A: A is served").toBe(200)
})

test('a hard quarantine cannot be released', async ({ page }) => {
  const before = await getArtifact(HARD_ID)
  expect(before, `synthetic row ${HARD_ID} missing`).not.toBeNull()
  const wasSoft = (before!.status.quarantine_reason ?? '').startsWith('soft quarantine: ')

  await openArtifact(page, HARD_NAME)
  if (wasSoft) {
    // The quarantine turns hard while the dialog is open (manual quarantine
    // via the API): the server answers 409 hard_quarantine and the dialog
    // shows it.
    await page.getByRole('button', { name: 'Release', exact: true }).click()
    const dialog = page.getByRole('dialog', { name: 'Release for a project' })
    await dialog.getByLabel('Project').selectOption(String(projectA.id))
    const q = await admin.post(`${ADMIN}/api/v1/artifacts/${enc(HARD_ID)}/quarantine`)
    expect(q.status(), await q.text()).toBe(200)
    await dialog.getByRole('button', { name: 'Release', exact: true }).click()
    await expect(dialog.getByRole('alert')).toContainText('hard quarantine')
    await expect(dialog.getByRole('alert')).toContainText('cannot be released')
    await dialog.getByRole('button', { name: 'Cancel' }).click()
    await expect(dialog).toHaveCount(0)
  } else {
    // An earlier run already made it hard; the dialog part needs a soft row.
    test.info().annotations.push({ type: 'skipped-part', description: `${HARD_ID} already hard: dialog 409 not exercised` })
  }

  // The panel shows the hard quarantine and offers no Release.
  await expect(page.getByText('hard', { exact: true })).toBeVisible({ timeout: 10_000 })
  await expect(page.getByTestId('quarantine-reason')).toContainText('manual quarantine')
  await expect(page.getByText(/Hard quarantine: blocks every project/)).toBeVisible()
  await expect(page.getByRole('button', { name: 'Release', exact: true })).toHaveCount(0)

  const resp = await admin.post(`${ADMIN}/api/v1/artifacts/${enc(HARD_ID)}/release`, {
    data: { project_id: projectA.id, reason: 'should be refused' },
  })
  expect(resp.status()).toBe(409)
  const body = (await resp.json()) as { error: string; reason: string }
  expect(body.error).toBe('hard_quarantine')
  expect(body.reason).toMatch(/^manual quarantine/)

  // No override was created for A.
  const list = await admin.get(`${ADMIN}/api/v1/overrides?project_id=${projectA.id}&name=${HARD_NAME}&per_page=200`)
  expect(((await list.json()) as { data: unknown[] }).data).toEqual([])
})
