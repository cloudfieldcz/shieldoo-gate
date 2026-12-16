import { test, expect, type Page } from '@playwright/test'

// Overrides tab of Project Detail (#387) and the Components column (#392).
// GET /projects/{id}/exceptions, the revoke endpoint and the global overrides
// list are mocked with page.route: the deterministic test gate cannot produce
// component SBOM inventories, CVE ignores or migration 041 copies through its
// open API, and mutating the shared default project would leak into other
// specs. Server behaviour (active rows only, owning-project components, one
// batch per response, revoke audit) is covered by
// internal/api/project_exceptions_test.go.

const MARKER = ' (auto-added to this project by migration 041)'

const PROJECT = {
  id: 42,
  label: 'shop',
  display_name: 'Shop',
  created_at: '2026-01-01T00:00:00Z',
  created_via: 'api',
  enabled: true,
}

const WEB = { id: 5, project_id: 42, project_label: 'shop', name: 'web', display_name: 'Web frontend' }
const API = { id: 6, project_id: 42, project_label: 'shop', name: 'api' }

function overrides() {
  return [
    {
      id: 101, project_id: 42, ecosystem: 'pypi', name: 'requests', version: '2.32.3', scope: 'version', kind: 'allow',
      reason: 'verified false positive', created_by: 'alice@example.com', created_at: '2026-11-01T10:00:00Z',
      expires_at: '2027-06-01T00:00:00Z', revoked: false, components: [API],
    },
    {
      id: 102, project_id: 42, ecosystem: 'pypi', name: 'python-jose', version: '', scope: 'package', kind: 'allow',
      reason: 'manual release' + MARKER, created_by: 'bob@example.com', created_at: '2026-10-01T10:00:00Z',
      revoked: false, components: [],
    },
    {
      id: 103, project_id: 42, ecosystem: 'npm', name: 'left-pad', version: '', scope: 'package', kind: 'deny',
      reason: 'replaced by internal fork', created_by: 'carol@example.com', created_at: '2026-09-01T10:00:00Z',
      expires_at: '2026-01-01T00:00:00Z', revoked: false, components: [WEB, API],
    },
  ]
}

const IGNORES = [
  {
    id: 7, component_id: 5, component_name: 'web', component_display_name: 'Web frontend', cve_id: 'CVE-2024-0001',
    package_name: 'lodash', package_version: '4.17.20', reason: 'not reachable from user input',
    created_by_email: 'dave@example.com', created_at: '2026-12-01T10:00:00Z', component_enabled: true,
  },
  {
    id: 8, component_id: 9, component_name: 'legacy', cve_id: 'CVE-2023-4444', package_name: 'urllib3',
    reason: 'mitigated by WAF', created_by_email: 'erin@example.com', created_at: '2026-11-11T10:00:00Z',
    component_enabled: false,
  },
]

type MockServer = {
  rows: ReturnType<typeof overrides>
  revokes: { url: string; body: unknown }[]
  exceptionsCalls: number
}

async function mockProject(page: Page, opts: { ignores?: typeof IGNORES } = {}): Promise<MockServer> {
  const server: MockServer = { rows: overrides(), revokes: [], exceptionsCalls: 0 }
  await page.route('**/api/v1/projects/42', (route) => route.fulfill({ json: PROJECT }))
  await page.route('**/api/v1/projects/42/artifacts', (route) => route.fulfill({ json: { items: [] } }))
  await page.route('**/api/v1/projects/42/exceptions', (route) => {
    server.exceptionsCalls++
    return route.fulfill({
      json: { project_id: 42, project_label: 'shop', overrides: server.rows, cve_ignores: opts.ignores ?? IGNORES },
    })
  })
  await page.route('**/api/v1/projects/42/overrides/*/revoke', (route) => {
    const req = route.request()
    if (req.method() !== 'POST') return route.abort()
    server.revokes.push({ url: req.url(), body: req.postDataJSON() })
    const id = Number(req.url().split('/').at(-2))
    server.rows = server.rows.filter((r) => r.id !== id) // the endpoint lists active rows only
    return route.fulfill({ json: { id, revoked: true } })
  })
  return server
}

async function openTab(page: Page) {
  await page.goto('/projects/42')
  await page.getByRole('button', { name: 'Overrides' }).click()
  await expect(page.getByRole('heading', { name: 'Policy overrides' })).toBeVisible()
}

test('overrides are grouped by ecosystem and groups collapse and expand', async ({ page }) => {
  await mockProject(page)
  await openTab(page)

  const pypi = page.getByTestId('overrides-group-pypi')
  const npm = page.getByTestId('overrides-group-npm')
  // Groups are sorted by ecosystem label: npm before PyPI.
  await expect(page.locator('[data-testid^="overrides-group-"]')).toHaveCount(2)
  await expect(page.locator('[data-testid^="overrides-group-"]').first()).toHaveAttribute('data-testid', 'overrides-group-npm')

  const pypiToggle = pypi.getByRole('button', { name: /PyPI/ })
  await expect(pypiToggle).toHaveAttribute('aria-expanded', 'true')
  await expect(pypiToggle).toContainText('(2)')
  await expect(pypi.getByTestId('override-row-101')).toBeVisible()
  await expect(pypi.getByTestId('override-row-102')).toBeVisible()
  await expect(npm.getByTestId('override-row-103')).toBeVisible()

  await pypiToggle.click()
  await expect(pypiToggle).toHaveAttribute('aria-expanded', 'false')
  await expect(page.getByTestId('override-row-101')).toHaveCount(0)
  await expect(page.getByTestId('override-row-103')).toBeVisible() // other group untouched

  await pypiToggle.click()
  await expect(pypiToggle).toHaveAttribute('aria-expanded', 'true')
  await expect(page.getByTestId('override-row-101')).toBeVisible()
})

test('rows show reason without the migration marker, author, dates, kind and expiry', async ({ page }) => {
  await mockProject(page)
  await openTab(page)

  const own = page.getByTestId('override-row-101')
  await expect(own).toContainText('verified false positive')
  await expect(own).toContainText('alice@example.com')
  await expect(own).toContainText('allow')
  await expect(own).toContainText('Exact version')
  await expect(own).toContainText('2027')
  await expect(own.getByText('auto-added', { exact: true })).toHaveCount(0)

  const copied = page.getByTestId('override-row-102')
  await expect(copied).toContainText('manual release')
  await expect(copied).not.toContainText('migration 041')
  await expect(copied.getByText('auto-added', { exact: true })).toBeVisible()
  await expect(copied).toContainText('never')

  const deny = page.getByTestId('override-row-103')
  await expect(deny).toContainText('deny')
  await expect(deny).toContainText('(expired)')
  // The status pill follows expires_at: an expired row is not "Active".
  await expect(deny).toContainText('Expired')
  await expect(deny.getByText('Active', { exact: true })).toHaveCount(0)
  await expect(own.getByText('Active', { exact: true })).toBeVisible()
  await expect(page.getByText('3 active · 1 auto-added by migration 041')).toBeVisible()
})

test('components column links the components that pull the package in', async ({ page }) => {
  await mockProject(page)
  await openTab(page)

  await expect(page.getByTestId('overrides-group-pypi').getByRole('columnheader', { name: 'Components' })).toBeVisible()
  const deny = page.getByTestId('override-row-103')
  await expect(deny.getByRole('link', { name: 'Web frontend' })).toHaveAttribute('href', '/vulnerabilities/components/5')
  await expect(deny.getByRole('link', { name: 'api' })).toHaveAttribute('href', '/vulnerabilities/components/6')
  // No component SBOM lists the package: an em dash, no links.
  await expect(page.getByTestId('override-row-102').getByTestId('override-components')).toHaveCount(0)
})

test('revoke asks for a reason, sends POST and refreshes the list', async ({ page }) => {
  const server = await mockProject(page)
  await openTab(page)

  await page.getByTestId('override-row-101').getByRole('button', { name: 'Revoke' }).click()
  const dialog = page.getByRole('dialog', { name: 'Revoke override' })
  await expect(dialog).toContainText('pypi/requests@2.32.3')
  const submit = dialog.getByRole('button', { name: 'Revoke' })
  await expect(submit).toBeDisabled() // reason is mandatory

  await dialog.getByLabel('Reason').fill('no longer needed')
  const callsBefore = server.exceptionsCalls
  await submit.click()

  await expect(dialog).toHaveCount(0)
  await expect(page.getByTestId('override-row-101')).toHaveCount(0)
  await expect(page.getByTestId('override-row-102')).toBeVisible()
  expect(server.revokes).toEqual([
    { url: expect.stringMatching(/\/api\/v1\/projects\/42\/overrides\/101\/revoke$/), body: { reason: 'no longer needed' } },
  ])
  expect(server.exceptionsCalls).toBeGreaterThan(callsBefore)
  await expect(page.getByText('2 active · 1 auto-added by migration 041')).toBeVisible()
})

test('cancelling the revoke dialog sends nothing', async ({ page }) => {
  const server = await mockProject(page)
  await openTab(page)

  await page.getByTestId('override-row-103').getByRole('button', { name: 'Revoke' }).click()
  await page.getByRole('dialog', { name: 'Revoke override' }).getByRole('button', { name: 'Cancel' }).click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
  expect(server.revokes).toEqual([])
  await expect(page.getByTestId('override-row-103')).toBeVisible()
})

test('CVE ignores are listed read-only with a link to the component', async ({ page }) => {
  await mockProject(page)
  await openTab(page)

  await expect(page.getByRole('heading', { name: 'Ignored CVEs' })).toBeVisible()
  const row = page.getByTestId('cve-ignore-row-7')
  await expect(row).toContainText('CVE-2024-0001')
  await expect(row).toContainText('lodash@4.17.20')
  await expect(row).toContainText('not reachable from user input')
  await expect(row).toContainText('dave@example.com')
  await expect(row.getByRole('button')).toHaveCount(0) // read-only
  await expect(row.getByRole('link', { name: 'Web frontend' })).toHaveAttribute('href', '/vulnerabilities/components/5')
  await expect(row.getByText('disabled', { exact: true })).toHaveCount(0)
  // A disabled component's ignore stays listed, marked.
  const disabled = page.getByTestId('cve-ignore-row-8')
  await expect(disabled).toContainText('CVE-2023-4444')
  await expect(disabled).toContainText('urllib3 (all versions)')
  await expect(disabled.getByText('disabled', { exact: true })).toBeVisible()
})

test('empty project shows both empty states', async ({ page }) => {
  const server = await mockProject(page, { ignores: [] })
  server.rows = []
  await openTab(page)

  await expect(page.getByText('No active policy overrides.')).toBeVisible()
  await expect(page.getByText('No component of this project ignores a CVE.')).toBeVisible()
  await expect(page.getByRole('link', { name: 'Open in Overrides list' })).toHaveAttribute('href', '/overrides?project=shop')
})

test('Overrides page shows the Components column', async ({ page }) => {
  await page.route('**/api/v1/projects', (route) => route.fulfill({ json: { projects: [PROJECT] } }))
  await page.route('**/api/v1/overrides?**', (route) =>
    route.fulfill({
      json: {
        data: overrides().map((o) => ({ ...o, project_label: 'shop' })),
        page: 1,
        per_page: 20,
        total: 3,
      },
    }),
  )
  await page.goto('/overrides')

  const t = page.getByRole('table', { name: 'Policy overrides' })
  await expect(t.getByRole('columnheader', { name: 'Components' })).toBeVisible()
  await expect(page.getByTestId('override-row-101').getByRole('link', { name: 'api' })).toHaveAttribute(
    'href',
    '/vulnerabilities/components/6',
  )
  await expect(page.getByTestId('override-row-103').getByTestId('override-components').getByRole('link')).toHaveCount(2)
  await expect(page.getByTestId('override-row-102').getByTestId('override-components')).toHaveCount(0)
})
