import { test, expect, type Page } from '@playwright/test'

// Editing API keys and regenerating their tokens on /profile. The gate under test runs without auth, where the
// /api-keys routes are not registered, so this spec mocks them with page.route and
// covers only the UI's side: what it shows and what it sends. The server side is
// covered by the Go tests in internal/api.

const KEYS = [
  { id: 3, name: 'ci', scopes: 'proxy:fetch,keys:manage', enabled: true },
  { id: 1, name: 'deploy', scopes: 'proxy:fetch', enabled: true },
  { id: 2, name: 'retired', scopes: 'proxy:fetch', enabled: false },
].map((k) => ({ ...k, owner_email: 'user@example.com', created_at: '2026-01-01T00:00:00Z' }))

// Obviously fake: CI uploads traces of failed runs.
const FAKE_TOKEN = 'sgw_FAKE-not-a-real-token'

type MockServer = {
  keys: typeof KEYS
  listStatus: number
  listRequests: number
  patchReply: { status: number; json: object }
  patches: { path: string; body: unknown }[]
  regenerateReply: { status: number; json: object }
  /** Awaited before the regenerate reply is sent, to keep the request pending. */
  regenerateGate: Promise<void>
  regenerations: string[]
}

/** Mocks the key endpoints. Tests change the returned state to simulate edits made elsewhere. */
async function mockAPIKeys(page: Page): Promise<MockServer> {
  const server: MockServer = {
    keys: structuredClone(KEYS),
    listStatus: 200,
    listRequests: 0,
    patchReply: { status: 200, json: KEYS[0] },
    patches: [],
    // The scopes differ from the cached row on purpose: the server's answer must be shown.
    regenerateReply: { status: 200, json: { ...KEYS[0], scopes: ['proxy:fetch', 'admin:read'], token: FAKE_TOKEN } },
    regenerateGate: Promise.resolve(),
    regenerations: [],
  }
  await page.route('**/api/v1/api-keys**', async (route) => {
    const req = route.request()
    if (req.method() === 'GET') {
      server.listRequests++
      return server.listStatus === 200
        ? route.fulfill({ json: server.keys })
        : route.fulfill({ status: server.listStatus, json: { error: 'failed to list keys' } })
    }
    if (req.method() === 'PATCH') {
      server.patches.push({ path: new URL(req.url()).pathname, body: req.postDataJSON() })
      return route.fulfill(server.patchReply)
    }
    if (req.method() === 'POST' && req.url().endsWith('/regenerate')) {
      server.regenerations.push(new URL(req.url()).pathname)
      await server.regenerateGate
      return route.fulfill(server.regenerateReply)
    }
    return route.abort()
  })
  return server
}

/** Changes one key on the mock server only; the page keeps its cached list. */
function changeKeyElsewhere(server: MockServer, name: string, change: Partial<(typeof KEYS)[number]>) {
  server.keys = server.keys.map((k) => (k.name === name ? { ...k, ...change } : k))
}

const keyRow = (page: Page, name: string) =>
  page.getByRole('row').filter({ has: page.getByRole('cell', { name, exact: true }) })

const editDialog = (page: Page) => page.getByRole('dialog', { name: 'Edit API key' })

const clickEdit = (page: Page, name: string) =>
  keyRow(page, name).getByRole('button', { name: 'Edit key' }).click()

async function openEditor(page: Page, name: string) {
  await page.goto('/profile')
  await clickEdit(page, name)
  const dialog = editDialog(page)
  await expect(dialog).toBeVisible()
  return dialog
}

test('rename sends only name', async ({ page }) => {
  const server = await mockAPIKeys(page)
  const dialog = await openEditor(page, 'ci')
  const save = dialog.getByRole('button', { name: 'Save changes' })

  await expect(save).toBeDisabled()
  await dialog.getByLabel('Key name').fill('  ci-main  ')
  await save.click()

  await expect(dialog).toBeHidden()
  expect(server.patches).toEqual([{ path: '/api/v1/api-keys/3', body: { name: 'ci-main' } }])
})

test('toggling one scope keeps keys:manage', async ({ page }) => {
  const server = await mockAPIKeys(page)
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
  expect(server.patches).toEqual([
    {
      path: '/api/v1/api-keys/3',
      body: { scopes: ['keys:manage', 'scan:upload'], expected_scopes: ['proxy:fetch', 'keys:manage'] },
    },
  ])
})

test('revoked rows have no edit or regenerate button', async ({ page }) => {
  await mockAPIKeys(page)
  await page.goto('/profile')

  await expect(keyRow(page, 'deploy').getByRole('button', { name: 'Edit key' })).toBeVisible()
  await expect(keyRow(page, 'deploy').getByRole('button', { name: 'Regenerate token' })).toBeVisible()
  await expect(keyRow(page, 'retired')).toContainText('Revoked')
  await expect(keyRow(page, 'retired').getByRole('button')).toHaveCount(0)
})

test('the dialog starts from refetched data, not from the cached row', async ({ page }) => {
  const server = await mockAPIKeys(page)
  await page.goto('/profile')
  await expect(keyRow(page, 'ci')).toContainText('keys:manage')

  // Elsewhere, keys:manage is removed and admin:read added. The page still shows the old row.
  changeKeyElsewhere(server, 'ci', { scopes: 'proxy:fetch,admin:read' })
  await expect(keyRow(page, 'ci')).toContainText('keys:manage')
  await clickEdit(page, 'ci')

  const dialog = editDialog(page)
  await expect(dialog.getByRole('checkbox', { name: /admin:read/ })).toBeChecked()
  await expect(dialog.getByText('managed via API only')).toHaveCount(0)
  await dialog.getByRole('checkbox', { name: /scan:upload/ }).check()
  await dialog.getByRole('button', { name: 'Save changes' }).click()

  await expect(dialog).toBeHidden()
  expect(server.patches.map((p) => p.body)).toEqual([
    { scopes: ['proxy:fetch', 'admin:read', 'scan:upload'], expected_scopes: ['proxy:fetch', 'admin:read'] },
  ])
})

test('a failed refetch, a revoked key and a missing key do not open the dialog', async ({ page }) => {
  const server = await mockAPIKeys(page)
  await page.goto('/profile')
  await expect(keyRow(page, 'ci')).toBeVisible()
  const alert = page.getByRole('alert')

  server.listStatus = 500
  await clickEdit(page, 'ci')
  await expect(alert).toHaveText('Could not load the current state of "ci". Please try again.')
  await expect(editDialog(page)).toHaveCount(0)

  server.listStatus = 200
  changeKeyElsewhere(server, 'ci', { enabled: false })
  await clickEdit(page, 'ci')
  await expect(alert).toHaveText('"ci" has been revoked and can no longer be edited.')
  await expect(keyRow(page, 'ci')).toContainText('Revoked')
  await expect(editDialog(page)).toHaveCount(0)

  server.keys = server.keys.filter((k) => k.name !== 'deploy')
  await clickEdit(page, 'deploy')
  await expect(alert).toHaveText('"deploy" no longer exists.')
  await expect(editDialog(page)).toHaveCount(0)
})

test('a 409 refreshes the list and blocks saving on the stale baseline', async ({ page }) => {
  const server = await mockAPIKeys(page)
  const dialog = await openEditor(page, 'deploy')
  const save = dialog.getByRole('button', { name: 'Save changes' })

  // A key without keys:manage does not mention it.
  await expect(dialog.getByText('managed via API only')).toHaveCount(0)

  changeKeyElsewhere(server, 'deploy', { scopes: 'admin:read' })
  server.patchReply = { status: 409, json: { error: 'scopes were changed in the meantime' } }
  await dialog.getByRole('checkbox', { name: /scan:upload/ }).check()
  await save.click()

  const alert = dialog.getByRole('alert')
  await expect(alert).toContainText('scopes were changed in the meantime')
  // The row behind the dialog is current, while the dialog keeps its own baseline.
  await expect(keyRow(page, 'deploy')).toContainText('admin:read')
  await expect(dialog.getByRole('checkbox', { name: /proxy:fetch/ })).toBeChecked()
  await expect(dialog.getByRole('checkbox', { name: /admin:read/ })).not.toBeChecked()

  // Further edits neither hide the error nor allow another save.
  await dialog.getByLabel('Key name').fill('deploy-2')
  await dialog.getByLabel('Key name').press('Enter')
  await expect(save).toBeDisabled()
  await expect(alert).toContainText('scopes were changed in the meantime')
  expect(server.patches).toHaveLength(1)

  // Reopening starts from the current state and can be saved again.
  await page.keyboard.press('Escape')
  await expect(dialog).toBeHidden()
  await clickEdit(page, 'deploy')
  await expect(dialog.getByRole('checkbox', { name: /admin:read/ })).toBeChecked()
  await dialog.getByRole('checkbox', { name: /scan:upload/ }).check()
  await expect(save).toBeEnabled()
})

/** Walks the focus back out of the dialog and presses Enter on the row's pencil if it gets there. */
async function pressBackgroundEdit(page: Page, name: string) {
  const pencil = keyRow(page, name).getByTitle('Edit key')
  await editDialog(page).getByLabel('Key name').focus()
  for (let i = 0; i < 12; i++) {
    await page.keyboard.press('Shift+Tab')
    if (await pencil.evaluate((el) => el === document.activeElement)) {
      await page.keyboard.press('Enter')
      // Reached only when the page is broken: give the refetch time to swap the baseline.
      await page.waitForTimeout(500)
      return
    }
  }
}

test('the keyboard cannot swap the baseline of an open dialog for a fresher one', async ({ page }) => {
  const server = await mockAPIKeys(page)
  changeKeyElsewhere(server, 'deploy', { scopes: 'proxy:fetch,admin:write' })
  const dialog = await openEditor(page, 'deploy')

  changeKeyElsewhere(server, 'deploy', { scopes: 'proxy:fetch' })
  await pressBackgroundEdit(page, 'deploy')
  await dialog.getByRole('checkbox', { name: /scan:upload/ }).check()
  await dialog.getByRole('button', { name: 'Save changes' }).click()

  // The outdated expectation is what lets the server refuse to restore admin:write.
  await expect(dialog).toBeHidden()
  expect(server.patches.map((p) => p.body)).toEqual([
    { scopes: ['proxy:fetch', 'admin:write', 'scan:upload'], expected_scopes: ['proxy:fetch', 'admin:write'] },
  ])
})

test('the keyboard cannot point an open dialog at another key', async ({ page }) => {
  const server = await mockAPIKeys(page)
  const dialog = await openEditor(page, 'ci')

  await pressBackgroundEdit(page, 'deploy')
  await dialog.getByLabel('Key name').fill('ci-main')
  await dialog.getByRole('button', { name: 'Save changes' }).click()

  await expect(dialog).toBeHidden()
  expect(server.patches).toEqual([{ path: '/api/v1/api-keys/3', body: { name: 'ci-main' } }])
})

test('row actions are disabled while a dialog is open', async ({ page }) => {
  await mockAPIKeys(page)
  const dialog = await openEditor(page, 'ci')
  const actions = keyRow(page, 'deploy').getByRole('button')

  await expect(actions).toHaveCount(3)
  for (const action of await actions.all()) await expect(action).toBeDisabled()
  await page.keyboard.press('Escape')
  await expect(dialog).toBeHidden()
  for (const action of await actions.all()) await expect(action).toBeEnabled()

  await keyRow(page, 'ci').getByRole('button', { name: 'Regenerate token' }).click()
  for (const action of await actions.all()) await expect(action).toBeDisabled()
  await page.keyboard.press('Escape')

  await keyRow(page, 'ci').getByRole('button', { name: 'Revoke key' }).click()
  for (const action of await actions.all()) await expect(action).toBeDisabled()
})

test('Enter saves, and changing a field clears an ordinary error', async ({ page }) => {
  const server = await mockAPIKeys(page)
  const dialog = await openEditor(page, 'deploy')
  const name = dialog.getByLabel('Key name')

  // Nothing to save yet.
  await name.press('Enter')
  server.patchReply = { status: 400, json: { error: 'name rejected' } }
  await name.fill('deploy-2')
  await name.press('Enter')
  await expect(dialog.getByRole('alert')).toHaveText('name rejected')
  expect(server.patches).toHaveLength(1)

  server.patchReply = { status: 200, json: KEYS[1] }
  await name.fill('deploy-3')
  await expect(dialog.getByRole('alert')).toHaveCount(0)
  await name.press('Enter')
  await expect(dialog).toBeHidden()
  expect(server.patches.map((p) => p.body)).toEqual([{ name: 'deploy-2' }, { name: 'deploy-3' }])
})

test('scope help texts fit inside their boxes', async ({ page }) => {
  await mockAPIKeys(page)
  const dialog = await openEditor(page, 'deploy')
  const overflowing = await dialog.locator('label').evaluateAll((labels) =>
    labels.filter((l) => l.scrollWidth > l.clientWidth).map((l) => l.textContent),
  )
  expect(overflowing).toEqual([])
})

async function openRegenerate(page: Page, name: string) {
  await page.goto('/profile')
  await keyRow(page, name).getByRole('button', { name: 'Regenerate token' }).click()
  const dialog = page.getByRole('dialog', { name: 'Regenerate token' })
  await expect(dialog).toBeVisible()
  return dialog
}

const tokenDialog = (page: Page) => page.getByRole('dialog', { name: 'New token for "ci"' })

test('regenerate asks for confirmation, then shows the new token once', async ({ page }) => {
  const server = await mockAPIKeys(page)
  const confirm = await openRegenerate(page, 'ci')

  await expect(confirm).toContainText('the current one stops working immediately')
  await expect(confirm.getByRole('alert')).toContainText('This key holds keys:manage')
  expect(server.regenerations).toEqual([])
  await confirm.getByRole('button', { name: 'Regenerate token' }).click()

  const shown = tokenDialog(page)
  await expect(shown.getByText(FAKE_TOKEN, { exact: true })).toBeVisible()
  await expect(shown).toContainText('The previous token no longer works')
  // The scopes come from the response, not from the cached row.
  await expect(shown.getByText('admin:read', { exact: true })).toBeVisible()
  await expect(shown.getByText('keys:manage', { exact: true })).toHaveCount(0)
  expect(server.regenerations).toEqual(['/api/v1/api-keys/3/regenerate'])

  // The list is refreshed only once the token is no longer needed on screen.
  const listRequests = server.listRequests
  await page.waitForTimeout(300)
  expect(server.listRequests).toBe(listRequests)
  await shown.getByRole('button', { name: 'I have copied this token' }).click()
  await expect(shown).toBeHidden()
  await expect(page.getByText(FAKE_TOKEN)).toHaveCount(0)
  await expect.poll(() => server.listRequests).toBe(listRequests + 1)
})

test('cancelling the regenerate confirmation sends nothing', async ({ page }) => {
  const server = await mockAPIKeys(page)
  const confirm = await openRegenerate(page, 'deploy')

  await expect(confirm.getByRole('alert')).toHaveCount(0)
  await confirm.getByRole('button', { name: 'Cancel' }).click()
  await expect(confirm).toBeHidden()

  await keyRow(page, 'deploy').getByRole('button', { name: 'Regenerate token' }).click()
  await expect(confirm).toBeVisible()
  await page.keyboard.press('Escape')
  await expect(confirm).toBeHidden()
  expect(server.regenerations).toEqual([])
})

test('a regenerate 409 shows the server error and no token', async ({ page }) => {
  const server = await mockAPIKeys(page)
  server.regenerateReply = { status: 409, json: { error: 'revoked keys cannot be regenerated' } }
  const confirm = await openRegenerate(page, 'deploy')
  changeKeyElsewhere(server, 'deploy', { enabled: false })
  await confirm.getByRole('button', { name: 'Regenerate token' }).click()

  await expect(confirm.getByRole('alert')).toContainText('revoked keys cannot be regenerated')
  await expect(confirm.getByRole('button', { name: 'Regenerate token' })).toBeDisabled()
  await expect(page.getByRole('dialog', { name: /New token/ })).toHaveCount(0)
  await expect(keyRow(page, 'deploy')).toContainText('Revoked')
  await confirm.getByRole('button', { name: 'Cancel' }).click()
  await expect(confirm).toBeHidden()
})

test('a pending regeneration cannot be dismissed and the token is shown once', async ({ page }) => {
  const server = await mockAPIKeys(page)
  let reply = () => {}
  server.regenerateGate = new Promise((resolve) => { reply = resolve })
  const confirm = await openRegenerate(page, 'ci')

  // Two clicks in one task, before the button can be rendered as disabled.
  await confirm.getByRole('button', { name: 'Regenerate token' }).evaluate((b: HTMLButtonElement) => { b.click(); b.click() })
  await expect(confirm.getByRole('button', { name: 'Regenerating…' })).toBeDisabled()
  await page.keyboard.press('Escape')
  await expect(confirm.getByRole('button', { name: 'Cancel' })).toBeDisabled()
  await confirm.getByRole('button', { name: 'Cancel' }).click({ force: true })
  await expect(confirm).toBeVisible()

  reply()
  await expect(tokenDialog(page).getByText(FAKE_TOKEN, { exact: true })).toHaveCount(1)
  await expect(page.getByRole('dialog')).toHaveCount(1)
  expect(server.regenerations).toHaveLength(1)
})

test('the token dialog cannot be dismissed with Escape', async ({ page }) => {
  await mockAPIKeys(page)
  const confirm = await openRegenerate(page, 'ci')
  await confirm.getByRole('button', { name: 'Regenerate token' }).click()
  await expect(tokenDialog(page)).toBeVisible()

  await page.keyboard.press('Escape')
  await page.waitForTimeout(200)
  await expect(tokenDialog(page).getByText(FAKE_TOKEN, { exact: true })).toBeVisible()
})
