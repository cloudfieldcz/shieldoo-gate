import { test, expect, type Page } from '@playwright/test'

// The cross-project Overrides list (/overrides): Project and Created-by columns,
// the ?project=<label> filter, and the auto-added badge for rows copied by
// migration 041. The list and project endpoints are mocked with page.route so
// the spec controls row content (author e-mails, migration markers, a legacy
// global row) that the deterministic test gate cannot produce through its open
// API. The server side (project_label, ?project filter, created_by) is covered
// by internal/api/overrides_list_test.go.

const MARKER = ' (auto-added to this project by migration 041)'

const PROJECTS = [
  { id: 7, label: 'team-a', display_name: 'Team A', created_at: '2026-01-01T00:00:00Z', created_via: 'api', enabled: true },
  { id: 8, label: 'team-b', display_name: 'Team B', created_at: '2026-01-01T00:00:00Z', created_via: 'api', enabled: true },
]

const ROWS = [
  {
    id: 11, project_id: 7, project_label: 'team-a', kind: 'allow', ecosystem: 'pypi', name: 'python-jose',
    version: '3.3.0', scope: 'version', reason: 'manual release' + MARKER, created_by: 'alice@example.com',
    created_at: '2026-11-01T10:00:00Z', revoked: false,
  },
  {
    id: 12, project_id: 8, project_label: 'team-b', kind: 'allow', ecosystem: 'pypi', name: 'python-jose',
    version: '3.3.0', scope: 'version', reason: 'verified false positive', created_by: 'bob@example.com',
    created_at: '2026-12-01T10:00:00Z', revoked: false,
  },
  {
    id: 13, project_id: 8, project_label: 'team-b', kind: 'deny', ecosystem: 'npm', name: 'left-pad',
    version: '', scope: 'package', reason: 'replaced by internal fork', created_by: 'bob@example.com',
    created_at: '2026-12-02T10:00:00Z', revoked: false,
  },
  {
    id: 3, project_id: null, project_label: '', kind: 'allow', ecosystem: 'npm', name: 'lodash',
    version: '4.17.21', scope: 'version', reason: 'manual release (revoked by migration 041: overrides are per project now)',
    created_by: 'carol@example.com', created_at: '2026-06-01T10:00:00Z', revoked: true,
  },
]

type MockServer = { listQueries: URLSearchParams[] }

async function mockOverrides(page: Page): Promise<MockServer> {
  const server: MockServer = { listQueries: [] }
  await page.route('**/api/v1/projects', (route) => route.fulfill({ json: { projects: PROJECTS } }))
  await page.route('**/api/v1/overrides?**', (route) => {
    const q = new URL(route.request().url()).searchParams
    server.listQueries.push(q)
    let rows = ROWS
    if (q.get('active') === 'true') rows = rows.filter((r) => !r.revoked)
    if (q.get('project')) rows = rows.filter((r) => r.project_label === q.get('project'))
    return route.fulfill({ json: { data: rows, page: 1, per_page: 20, total: rows.length } })
  })
  return server
}

function table(page: Page) {
  return page.getByRole('table', { name: 'Policy overrides' })
}

test('list shows project and author columns, auto-added rows are badged', async ({ page }) => {
  await mockOverrides(page)
  await page.goto('/overrides')

  const t = table(page)
  await expect(t.getByRole('columnheader', { name: 'Project' })).toBeVisible()
  await expect(t.getByRole('columnheader', { name: 'Created by' })).toBeVisible()

  const autoAdded = page.getByTestId('override-row-11')
  await expect(autoAdded.getByRole('link', { name: 'team-a' })).toHaveAttribute('href', '/projects/7')
  await expect(autoAdded).toContainText('alice@example.com')
  await expect(autoAdded).toContainText('manual release')
  await expect(autoAdded.getByText('auto-added', { exact: true })).toBeVisible()
  // The migration marker is a badge, not part of the reason text.
  await expect(autoAdded).not.toContainText('migration 041')

  const own = page.getByTestId('override-row-12')
  await expect(own.getByRole('link', { name: 'team-b' })).toHaveAttribute('href', '/projects/8')
  await expect(own).toContainText('bob@example.com')
  await expect(own).toContainText('verified false positive')
  await expect(own.getByText('auto-added', { exact: true })).toHaveCount(0)

  // The same package in two projects is two rows, one per project (#389).
  await expect(t.locator('tbody tr', { hasText: 'python-jose' })).toHaveCount(2)
  await expect(page.getByTestId('override-row-13')).toContainText('deny')
})

test('project filter narrows the list and lands in the URL', async ({ page }) => {
  const server = await mockOverrides(page)
  await page.goto('/overrides')
  await expect(page.getByTestId('override-row-11')).toBeVisible()

  await page.getByLabel('Project').selectOption('team-b')

  await expect(page).toHaveURL(/\/overrides\?project=team-b$/)
  await expect(page.getByTestId('override-row-11')).toHaveCount(0)
  await expect(page.getByTestId('override-row-12')).toBeVisible()
  await expect(page.getByTestId('override-row-13')).toBeVisible()
  await expect(page.getByText('2 overrides')).toBeVisible()
  expect(server.listQueries.at(-1)?.get('project')).toBe('team-b')

  await page.getByLabel('Project').selectOption('')
  await expect(page).toHaveURL(/\/overrides$/)
  await expect(page.getByTestId('override-row-11')).toBeVisible()
})

test('deep link with ?project= preselects the filter', async ({ page }) => {
  const server = await mockOverrides(page)
  await page.goto('/overrides?project=team-a')

  await expect(page.getByLabel('Project')).toHaveValue('team-a')
  await expect(page.getByTestId('override-row-11')).toBeVisible()
  await expect(page.getByTestId('override-row-12')).toHaveCount(0)
  expect(server.listQueries.every((q) => q.get('project') === 'team-a')).toBe(true)
})

test('revoked legacy global row is labelled when "Active only" is off', async ({ page }) => {
  await mockOverrides(page)
  await page.goto('/overrides')
  await page.getByLabel('Active only').uncheck()

  const legacy = page.getByTestId('override-row-3')
  await expect(legacy).toContainText('global (legacy)')
  await expect(legacy).toContainText('Revoked')
  await expect(legacy.getByRole('button', { name: 'Revoke' })).toHaveCount(0)
})

// Revoke on the Overrides page asks for confirmation; a failed DELETE is
// shown in the dialog instead of being swallowed.
test('revoke asks for confirmation and shows a failure', async ({ page }) => {
  await mockOverrides(page)
  const deletes: string[] = []
  let reply = 500
  await page.route('**/api/v1/overrides/13', (route) => {
    if (route.request().method() !== 'DELETE') return route.fallback()
    deletes.push(route.request().url())
    return reply === 200
      ? route.fulfill({ json: { status: 'revoked', id: '13' } })
      : route.fulfill({ status: 500, json: { error: 'failed to revoke override' } })
  })
  await page.goto('/overrides')

  await page.getByTestId('override-row-13').getByRole('button', { name: 'Revoke' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('npm/left-pad')
  await dialog.getByRole('button', { name: 'Cancel' }).click()
  await expect(dialog).toHaveCount(0)
  expect(deletes).toHaveLength(0)

  await page.getByTestId('override-row-13').getByRole('button', { name: 'Revoke' }).click()
  await page.getByRole('dialog').getByRole('button', { name: 'Revoke' }).click()
  await expect(page.getByRole('dialog').getByRole('alert')).toContainText('Revoke failed')
  expect(deletes).toHaveLength(1)

  reply = 200
  await page.getByRole('dialog').getByRole('button', { name: 'Revoke' }).click()
  await expect(page.getByRole('dialog')).toHaveCount(0)
  expect(deletes).toHaveLength(2)
})
