import { test, expect, type Page } from '@playwright/test'

// Editing API keys on /profile. The gate under test runs without auth, where the
// /api-keys routes are not registered, so this spec mocks them with page.route and
// covers only the UI's side: what it shows and what it sends. The server side is
// covered by the Go tests in internal/api.

const KEYS = [
  { id: 3, name: 'ci', scopes: 'proxy:fetch,keys:manage', enabled: true },
  { id: 1, name: 'deploy', scopes: 'proxy:fetch', enabled: true },
  { id: 2, name: 'retired', scopes: 'proxy:fetch', enabled: false },
].map((k) => ({ ...k, owner_email: 'user@example.com', created_at: '2026-01-01T00:00:00Z' }))

type PatchReply = { status: number; json: object }

/** Mocks the key endpoints and returns the PATCH requests the page sends. */
async function mockAPIKeys(page: Page, reply: PatchReply = { status: 200, json: KEYS[0] }) {
  const patches: { path: string; body: unknown }[] = []
  await page.route('**/api/v1/api-keys**', async (route) => {
    const req = route.request()
    if (req.method() === 'GET') return route.fulfill({ json: KEYS })
    if (req.method() === 'PATCH') {
      patches.push({ path: new URL(req.url()).pathname, body: req.postDataJSON() })
      return route.fulfill(reply)
    }
    return route.abort()
  })
  return patches
}

const keyRow = (page: Page, name: string) =>
  page.getByRole('row').filter({ has: page.getByRole('cell', { name, exact: true }) })

async function openEditor(page: Page, name: string) {
  await page.goto('/profile')
  await keyRow(page, name).getByRole('button', { name: 'Edit key' }).click()
  return page.getByRole('dialog', { name: 'Edit API key' })
}

test('rename sends only name', async ({ page }) => {
  const patches = await mockAPIKeys(page)
  const dialog = await openEditor(page, 'ci')
  const save = dialog.getByRole('button', { name: 'Save changes' })

  await expect(save).toBeDisabled()
  await dialog.getByLabel('Key name').fill('  ci-main  ')
  await save.click()

  await expect(dialog).toBeHidden()
  expect(patches).toEqual([{ path: '/api/v1/api-keys/3', body: { name: 'ci-main' } }])
})

test('toggling one scope keeps keys:manage', async ({ page }) => {
  const patches = await mockAPIKeys(page)
  const dialog = await openEditor(page, 'ci')

  // keys:manage is shown, but only the four UI scopes are interactive.
  await expect(dialog.getByText('keys:manage (managed via API only)')).toBeVisible()
  await expect(dialog.getByRole('checkbox')).toHaveCount(4)
  await expect(dialog.getByRole('checkbox', { name: /keys:manage/ })).toHaveCount(0)

  await dialog.getByRole('checkbox', { name: /scan:upload/ }).check()
  await expect(dialog.getByRole('alert')).toHaveCount(0)
  await dialog.getByRole('checkbox', { name: /proxy:fetch/ }).uncheck()
  await expect(dialog.getByRole('alert')).toContainText('will get 403 immediately')
  await dialog.getByRole('button', { name: 'Save changes' }).click()

  await expect(dialog).toBeHidden()
  expect(patches).toHaveLength(1)
  const body = patches[0].body as { scopes: string[] }
  expect(Object.keys(body)).toEqual(['scopes'])
  expect([...body.scopes].sort()).toEqual(['keys:manage', 'scan:upload'])
})

test('revoked rows have no edit button', async ({ page }) => {
  await mockAPIKeys(page)
  await page.goto('/profile')

  await expect(keyRow(page, 'deploy').getByRole('button', { name: 'Edit key' })).toBeVisible()
  await expect(keyRow(page, 'retired')).toContainText('Revoked')
  await expect(keyRow(page, 'retired').getByRole('button')).toHaveCount(0)
})

test('a 409 shows the server error', async ({ page }) => {
  await mockAPIKeys(page, { status: 409, json: { error: 'revoked keys cannot be edited' } })
  const dialog = await openEditor(page, 'deploy')

  // A key without keys:manage does not mention it.
  await expect(dialog.getByText('managed via API only')).toHaveCount(0)
  await dialog.getByLabel('Key name').fill('deploy-2')
  await dialog.getByRole('button', { name: 'Save changes' }).click()

  await expect(dialog.getByRole('alert')).toHaveText('revoked keys cannot be edited')
  await expect(dialog).toBeVisible()
})
