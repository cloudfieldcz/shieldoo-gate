import { test, expect, type Page } from '@playwright/test'

// Per-project release from the artifact detail panel (ADR-023). The dialog needs
// a project, sends the typed reason (or "manual release" when empty), and shows
// the server's 409 hard_quarantine and 409 project_deny_override as messages. Quarantined artifacts cannot be
// produced through the deterministic test gate's open API, so the artifact,
// project and release endpoints are mocked with page.route. Server behaviour
// (project required, 409 on hard quarantine, reason stored) is covered by the
// Go tests in internal/api.

const ARTIFACT_ID = 'pypi:python-jose:3.3.0'

const PROJECTS = [
  { id: 7, label: 'team-a', display_name: 'Team A', created_at: '2026-01-01T00:00:00Z', created_via: 'api', enabled: true },
  { id: 8, label: 'team-b', display_name: 'team-b', created_at: '2026-01-01T00:00:00Z', created_via: 'api', enabled: true },
  { id: 9, label: 'old', display_name: 'old', created_at: '2026-01-01T00:00:00Z', created_via: 'api', enabled: false },
]

const OVERRIDE_ROW = {
  id: 21, project_id: 7, project_label: 'team-a', kind: 'allow', ecosystem: 'pypi', name: 'python-jose',
  version: '3.3.0', scope: 'version', reason: 'fp', created_by: 'alice@example.com',
  created_at: '2026-12-01T10:00:00Z', revoked: false,
}

function artifact(reason: string) {
  return {
    id: ARTIFACT_ID,
    ecosystem: 'pypi',
    name: 'python-jose',
    version: '3.3.0',
    upstream_url: 'https://files.example/python-jose-3.3.0.tar.gz',
    sha256: 'a'.repeat(64),
    size_bytes: 1024,
    cached_at: '2026-12-01T10:00:00Z',
    last_accessed_at: '2026-12-01T10:00:00Z',
    status: { status: 'QUARANTINED', quarantine_reason: reason },
    scan_results: [],
    active_overrides: [],
    used_by_projects: [{ id: 8, label: 'team-b', display_name: 'team-b', last_used_at: '2026-12-10T10:00:00Z' }],
  }
}

type MockServer = {
  reason: string
  releaseReply: { status: number; json: object }
  releases: unknown[]
}

async function mockGate(page: Page): Promise<MockServer> {
  const server: MockServer = {
    reason: 'soft quarantine: verdict SUSPICIOUS meets quarantine threshold',
    releaseReply: { status: 200, json: { status: 'QUARANTINED', artifact_id: ARTIFACT_ID, project_id: 8, override_id: 30 } },
    releases: [],
  }
  await page.route('**/api/v1/projects', (route) => route.fulfill({ json: { projects: PROJECTS } }))
  await page.route('**/api/v1/overrides?**', (route) =>
    route.fulfill({ json: { data: [OVERRIDE_ROW], page: 1, per_page: 20, total: 1 } }),
  )
  await page.route(/\/api\/v1\/artifacts(\/|\?)/, (route) => {
    const req = route.request()
    const path = decodeURIComponent(new URL(req.url()).pathname)
    if (path === '/api/v1/artifacts') {
      return route.fulfill({ json: { data: [artifact(server.reason)], page: 1, per_page: 1, total: 1 } })
    }
    if (path === `/api/v1/artifacts/${ARTIFACT_ID}/release` && req.method() === 'POST') {
      server.releases.push(req.postDataJSON())
      // A 409 hard_quarantine means the artifact became hard-quarantined meanwhile.
      if ((server.releaseReply.json as { error?: string }).error === 'hard_quarantine') server.reason = 'threat feed: known malicious'
      return route.fulfill(server.releaseReply)
    }
    if (path === `/api/v1/artifacts/${ARTIFACT_ID}/licenses`) {
      return route.fulfill({ status: 404, json: { error: 'no sbom' } })
    }
    if (path === `/api/v1/artifacts/${ARTIFACT_ID}`) {
      return route.fulfill({ json: artifact(server.reason) })
    }
    return route.abort()
  })
  return server
}

/** Opens the artifact detail panel from the Overrides list. */
async function openPanel(page: Page) {
  await page.goto('/overrides')
  await page.getByRole('button', { name: /python-jose/ }).first().click()
  await expect(page.getByTestId('quarantine-reason')).toBeVisible()
}

test('soft quarantine shows a badge and the reason without the marker', async ({ page }) => {
  await mockGate(page)
  await openPanel(page)

  await expect(page.getByTestId('quarantine-reason')).toHaveText('verdict SUSPICIOUS meets quarantine threshold')
  await expect(page.getByText('soft', { exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Release' })).toBeVisible()
})

test('release needs a project and sends the typed reason', async ({ page }) => {
  const server = await mockGate(page)
  await openPanel(page)
  await page.getByRole('button', { name: 'Release' }).click()

  const dialog = page.getByRole('dialog', { name: 'Release for a project' })
  await expect(dialog).toBeVisible()
  const submit = dialog.getByRole('button', { name: 'Release' })
  await expect(submit).toBeDisabled()

  // Projects that requested the artifact come first; disabled projects are not offered.
  const select = dialog.getByLabel('Project')
  await expect(select.locator('optgroup').first()).toHaveAttribute('label', 'Requested this artifact')
  await expect(select.locator('optgroup').first().locator('option')).toHaveText(['team-b'])
  await expect(select.locator('optgroup').nth(1).locator('option')).toHaveText(['team-a (Team A)'])
  await expect(select.locator('option', { hasText: 'old' })).toHaveCount(0)

  await select.selectOption('8')
  await dialog.getByLabel('Reason (optional)').fill('verified false positive')
  await submit.click()

  await expect(dialog).toHaveCount(0)
  expect(server.releases).toEqual([{ project_id: 8, reason: 'verified false positive' }])
})

test('empty reason sends "manual release"', async ({ page }) => {
  const server = await mockGate(page)
  await openPanel(page)
  await page.getByRole('button', { name: 'Release' }).click()

  const dialog = page.getByRole('dialog', { name: 'Release for a project' })
  await dialog.getByLabel('Project').selectOption('7')
  await dialog.getByRole('button', { name: 'Release' }).click()

  await expect(dialog).toHaveCount(0)
  expect(server.releases).toEqual([{ project_id: 7, reason: 'manual release' }])
})

test('409 hard_quarantine is shown in the dialog', async ({ page }) => {
  const server = await mockGate(page)
  server.releaseReply = {
    status: 409,
    json: {
      error: 'hard_quarantine',
      reason: 'threat feed: known malicious',
      next_action: { hint: 'a hard quarantine blocks every project and cannot be released or rescanned; delete the artifact to re-fetch it' },
    },
  }
  await openPanel(page)
  await page.getByRole('button', { name: 'Release' }).click()

  const dialog = page.getByRole('dialog', { name: 'Release for a project' })
  await dialog.getByLabel('Project').selectOption('8')
  await dialog.getByRole('button', { name: 'Release' }).click()

  await expect(dialog.getByRole('alert')).toContainText('hard quarantine')
  await expect(dialog.getByRole('alert')).toContainText('cannot be released')
  await expect(dialog).toBeVisible()

  // The panel behind the dialog refetches and drops the soft badge.
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await expect(page.getByText('hard', { exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Release' })).toHaveCount(0)
})

test('409 project_deny_override is shown in the dialog', async ({ page }) => {
  const server = await mockGate(page)
  server.releaseReply = {
    status: 409,
    json: {
      error: 'project_deny_override',
      message: 'project 8 has an active DENY override #5 for this artifact; DENY wins over a release, revoke the DENY override first',
      deny_override_id: 5,
    },
  }
  await openPanel(page)
  await page.getByRole('button', { name: 'Release' }).click()

  const dialog = page.getByRole('dialog', { name: 'Release for a project' })
  await dialog.getByLabel('Project').selectOption('8')
  await dialog.getByRole('button', { name: 'Release' }).click()

  await expect(dialog.getByRole('alert')).toContainText('active deny override')
  await expect(dialog.getByRole('alert')).toContainText('Revoke the deny override')
  await expect(dialog).toBeVisible()
  expect(server.releases).toEqual([{ project_id: 8, reason: 'manual release' }])

  // The quarantine is still soft: the panel keeps offering Release.
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await expect(page.getByText('soft', { exact: true })).toBeVisible()
  await expect(page.getByRole('button', { name: 'Release' })).toBeVisible()
})

test('hard quarantine offers no Release button', async ({ page }) => {
  const server = await mockGate(page)
  server.reason = 'threat feed: known malicious package'
  await openPanel(page)

  await expect(page.getByTestId('quarantine-reason')).toHaveText('threat feed: known malicious package')
  await expect(page.getByText('hard', { exact: true })).toBeVisible()
  await expect(page.getByText(/Hard quarantine: blocks every project/)).toBeVisible()
  await expect(page.getByRole('button', { name: 'Release' })).toHaveCount(0)
})
