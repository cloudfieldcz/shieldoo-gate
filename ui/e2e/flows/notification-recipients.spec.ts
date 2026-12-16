import { test, expect, type Page } from '@playwright/test'

// Per-project notification recipients on /projects/:id (Vulnerabilities tab). The
// endpoints are mocked with page.route: the deterministic test gate has no SMTP, so
// delivery_enabled=true is unreachable there, and mutating the shared default project
// would leak into other specs. The spec covers the UI side only (what it shows and
// what it sends); validation and persistence are covered by the Go tests in
// internal/api and internal/notification.

const PROJECT = {
  id: 42,
  label: 'shop',
  display_name: 'Shop',
  created_at: '2026-01-01T00:00:00Z',
  created_via: 'api',
  enabled: true,
}

type MockServer = {
  recipients: string[]
  deliveryEnabled: boolean
  puts: unknown[]
  putError: string | null
}

async function mockProject(page: Page): Promise<MockServer> {
  const server: MockServer = { recipients: ['ops@example.com'], deliveryEnabled: true, puts: [], putError: null }
  await page.route('**/api/v1/projects/42', (route) => route.fulfill({ json: PROJECT }))
  await page.route('**/api/v1/vulnerabilities/components**', (route) =>
    route.fulfill({ json: { items: [], next_cursor: null } }),
  )
  await page.route('**/api/v1/projects/42/notification-recipients', async (route) => {
    const req = route.request()
    const view = () => ({ project_id: 42, recipients: server.recipients, delivery_enabled: server.deliveryEnabled })
    if (req.method() === 'GET') return route.fulfill({ json: view() })
    if (req.method() === 'PUT') {
      const body = req.postDataJSON() as { recipients: string[] }
      server.puts.push(body)
      if (server.putError) return route.fulfill({ status: 400, json: { error: server.putError } })
      server.recipients = [...new Set(body.recipients.map((r) => r.toLowerCase()))].sort()
      return route.fulfill({ json: view() })
    }
    return route.abort()
  })
  return server
}

async function openPanel(page: Page) {
  await page.goto('/projects/42')
  await page.getByRole('button', { name: 'Vulnerabilities' }).click()
  const panel = page.getByRole('region', { name: 'E-mail notifications' })
  await expect(panel).toBeVisible()
  return panel
}

test('adding an address sends the whole list', async ({ page }) => {
  const server = await mockProject(page)
  const panel = await openPanel(page)

  await expect(panel.getByRole('list', { name: 'Notification recipients' })).toContainText('ops@example.com')
  await panel.getByLabel('Recipient e-mail address').fill('Dev@Example.com')
  await panel.getByRole('button', { name: 'Add' }).click()

  await expect(panel.getByRole('list', { name: 'Notification recipients' })).toContainText('dev@example.com')
  await expect(panel.getByLabel('Recipient e-mail address')).toHaveValue('')
  expect(server.puts).toEqual([{ recipients: ['ops@example.com', 'Dev@Example.com'] }])
})

test('removing an address sends the list without it', async ({ page }) => {
  const server = await mockProject(page)
  const panel = await openPanel(page)

  await panel.getByRole('button', { name: 'Remove ops@example.com' }).click()

  await expect(panel.getByText('No recipients. Nobody is notified.')).toBeVisible()
  expect(server.puts).toEqual([{ recipients: [] }])
})

test('server validation error is shown and the list stays', async ({ page }) => {
  const server = await mockProject(page)
  server.putError = 'invalid e-mail address: "nope@"'
  const panel = await openPanel(page)

  await panel.getByLabel('Recipient e-mail address').fill('nope@x')
  await panel.getByRole('button', { name: 'Add' }).click()

  await expect(panel.getByRole('alert')).toContainText('invalid e-mail address')
  await expect(panel.getByRole('list', { name: 'Notification recipients' })).toContainText('ops@example.com')
})

test('delivery disabled in config shows a warning', async ({ page }) => {
  const server = await mockProject(page)
  server.deliveryEnabled = false
  const panel = await openPanel(page)

  await expect(panel).toContainText('Delivery is turned off in the gate configuration')
})
