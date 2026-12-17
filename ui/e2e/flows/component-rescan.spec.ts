import { test, expect, type Page } from '@playwright/test'

// "Rescan now" on the component detail page (#423). The server refuses a
// rescan with 409 while a scan is in flight or when a newer SBOM was scanned
// since the component's last scan; the UI must show that message (and the
// server text of any other error) instead of silently doing nothing, and must
// not offer the button while the newest run is pending or running. The
// component API is mocked with page.route; the 409 itself is covered by the Go
// tests in internal/api and internal/component.

const COMPONENT = {
  id: 42, project_id: 1, name: 'gate-image', display_name: 'gate-image', ecosystem: 'oci',
  ai_enabled: false, enabled: true, created_at: '2026-12-01T10:00:00Z', created_via: 'api', last_scan_id: 7,
}

function run(id: number, status: string) {
  return {
    id, component_id: 42, trigger: 'upload', status, sbom_sha256: 'a'.repeat(64), sbom_size_bytes: 10,
    sbom_format: 'cyclonedx-json', started_at: '2026-12-01T10:00:00Z', critical_count: 0, high_count: 0,
    medium_count: 0, low_count: 0, new_critical_count: 0, new_high_count: 0, component_count: 1,
    integrity_violated: false,
  }
}

type MockServer = { latestStatus: string; rescanReply: { status: number; json: object }; rescans: number }

async function mockGate(page: Page): Promise<MockServer> {
  const server: MockServer = { latestStatus: 'done', rescanReply: { status: 202, json: { scan_run_id: 8 } }, rescans: 0 }
  await page.route(/\/api\/v1\/(vulnerabilities|ai)\//, (route) => {
    const req = route.request()
    const path = new URL(req.url()).pathname
    if (path === '/api/v1/vulnerabilities/components/42/rescan' && req.method() === 'POST') {
      server.rescans++
      return route.fulfill(server.rescanReply)
    }
    if (path === '/api/v1/vulnerabilities/components/42') return route.fulfill({ json: COMPONENT })
    if (path === '/api/v1/vulnerabilities/components/42/scans') {
      return route.fulfill({ json: { items: [run(7, server.latestStatus)] } })
    }
    if (path === '/api/v1/vulnerabilities/scan-runs/7/findings') return route.fulfill({ json: { items: [] } })
    if (path === '/api/v1/vulnerabilities/components/42/ignores') return route.fulfill({ json: { items: [], expired: [] } })
    return route.fulfill({ status: 404, json: { error: 'not found' } })
  })
  return server
}

test('409 from the rescan endpoint is shown to the user', async ({ page }) => {
  const server = await mockGate(page)
  const message = 'a scan of this component is in progress or a newer SBOM was scanned since its last scan; retry once it has finished'
  server.rescanReply = { status: 409, json: { error: message } }

  await page.goto('/vulnerabilities/components/42')
  await page.getByRole('button', { name: 'Rescan now' }).click()

  await expect(page.getByRole('alert')).toHaveText(message)
  expect(server.rescans).toBe(1)
})

test('another rescan error shows the server message', async ({ page }) => {
  const server = await mockGate(page)
  server.rescanReply = { status: 500, json: { error: 'scan_service: sbom integrity violation on download' } }

  await page.goto('/vulnerabilities/components/42')
  await page.getByRole('button', { name: 'Rescan now' }).click()

  await expect(page.getByRole('alert')).toHaveText('scan_service: sbom integrity violation on download')
})

test('rescan is disabled while the newest run is in flight', async ({ page }) => {
  const server = await mockGate(page)
  server.latestStatus = 'running'

  await page.goto('/vulnerabilities/components/42')

  const button = page.getByRole('button', { name: 'Rescanning…' })
  await expect(button).toBeDisabled()
  await expect(button).toHaveAttribute('title', 'A scan of this component is in progress')
  expect(server.rescans).toBe(0)
})

test('a successful rescan shows no error', async ({ page }) => {
  const server = await mockGate(page)

  await page.goto('/vulnerabilities/components/42')
  // Wait for the 202 to reach the page before asserting no alert: a
  // toHaveCount(0) checked before the response would pass trivially.
  const replied = page.waitForResponse(
    (r) => r.url().endsWith('/api/v1/vulnerabilities/components/42/rescan') && r.status() === 202,
  )
  await page.getByRole('button', { name: 'Rescan now' }).click()
  await replied

  expect(server.rescans).toBe(1)
  await expect(page.getByRole('alert')).toHaveCount(0)
})
