import { test, expect } from '@playwright/test'

test('edit text around variables, preview examples and save a SIEM webhook', async ({ page }) => {
  await page.goto('/#Destinations')
  await page.getByRole('button', { name: /HTTPS webhook/ }).click()
  const dialog = page.getByRole('dialog')
  const name = `siem-${Date.now()}`
  await dialog.getByLabel('Destination name').fill(name)
  await dialog.getByLabel('Webhook URL').fill('https://receiver.example.test/events')
  await dialog.getByLabel('Enable delivery').uncheck()
  const format = dialog.getByRole('combobox', { name: 'Alert format' })
  await format.selectOption('text')
  const template = dialog.getByLabel('Message template')
  const preview = dialog.getByLabel('Message preview')
  await expect(template).toHaveValue('{{message}}')
  await template.fill('Investigate  now')
  await template.evaluate((el: HTMLTextAreaElement) => el.setSelectionRange(12, 12))
  await dialog.getByLabel('Insert variable').selectOption('canary')
  await expect(preview).toHaveText('Investigate files-01 now')
  await template.fill('Source {{invalid}}')
  await expect(dialog.getByRole('alert')).toContainText('Unknown variable')
  await template.fill('From {{source}} to {{scan_targets}}')
  await dialog.getByLabel('Sample alert').selectOption('port_scan')
  await expect(preview).toContainText('From 192.0.2.10 to ssh:22, http:80')
  await format.selectOption('json')
  await template.fill('SOC: {{summary}} on {{canary}}')
  const sample = JSON.parse(await preview.innerText())
  expect(sample.action).toBe('port_scan')
  expect(sample.message).toBe('SOC: reconnaissance detected on files-01')
  await dialog.getByText('Save destination').click()
  const row = page.getByRole('article').filter({ hasText: name })
  await expect(row).toContainText('SIEM JSON')
  await page.setViewportSize({ width: 390, height: 844 })
  await row.getByText('Edit').click()
  await expect(format).toHaveValue('json')
  await expect(template).toHaveValue('SOC: {{summary}} on {{canary}}')
  expect(await dialog.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBeTruthy()
  await dialog.getByText('Cancel').click()
  await row.getByLabel(`Delete ${name}`).click()
  await dialog.getByRole('button', { name: 'Delete destination' }).click()
  await expect(row).toHaveCount(0)
})

test('configure, filter, test and remove a destination without exposing its credentials', async ({
  page,
}) => {
  await page.goto('/')
  await page.getByRole('button', { name: 'Destinations' }).click()
  await page.getByRole('button', { name: /Email \(SMTP\)/ }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog.getByLabel('SMTP host')).toBeVisible()
  await dialog.getByLabel('Transport').selectOption('587')
  await dialog.getByRole('combobox', { name: 'Type' }).selectOption('webhook')
  await expect(dialog.getByLabel('SMTP host')).toHaveCount(0)
  const name = `ops-${Date.now()}`
  await dialog.getByLabel('Destination name').fill(name)
  await dialog.getByLabel('Webhook URL').fill('https://receiver.example.test/private-path')
  await dialog.getByLabel('Bearer token').fill('private-token')
  await dialog.getByLabel('Send notifications for').selectOption('selected')
  await dialog.getByLabel('File downloaded').check()
  await dialog.getByLabel('Enable delivery').uncheck()
  await dialog.getByText('Save destination').click()
  const row = page.getByRole('article').filter({ hasText: name })
  await expect(row).toContainText('Paused')
  await expect(row).toContainText('File downloaded')
  const snapshot = await page.request.get('/api/dashboard')
  expect(await snapshot.text()).not.toMatch(/private-token|private-path|sealed/)
  await row.getByText('Send test').click()
  await expect(row.getByRole('status')).toContainText('ALERT_HOSTS')
  await page.setViewportSize({ width: 390, height: 844 })
  await row.getByText('Edit').click()
  await expect(dialog.getByLabel('Webhook URL')).toHaveCount(0)
  await expect(dialog.getByLabel('File downloaded')).toBeChecked()
  await dialog.getByLabel('Enable delivery').check()
  await dialog.getByText('Save changes').click()
  await expect(row).toContainText('Enabled')
  expect(await page.evaluate(() => document.body.scrollWidth)).toBeLessThanOrEqual(390)
  await row.getByLabel(`Delete ${name}`).click()
  await dialog.getByRole('button', { name: 'Delete destination' }).click()
  await expect(row).toHaveCount(0)
})

test('configure, copy, edit and remove a canary', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  await page.goto('/')
  const name = `linux-${Date.now()}`
  await page.getByRole('button', { name: 'Add canary' }).click()
  await page.getByLabel('Canary name').fill(name)
  await page.getByLabel('Location').fill('HQ')
  await page.getByLabel('Listen address').fill('127.0.0.1')
  await page.getByRole('checkbox', { name: 'FTP' }).check()
  await page.getByLabel('FTP port').fill('2211')
  await page.getByRole('button', { name: 'Create canary' }).click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('Install on Linux')
  await dialog.getByText('Copy command').click()
  await expect(dialog).toContainText('Copied')
  expect(await page.evaluate(() => navigator.clipboard.readText())).toMatch(/yb_[a-f0-9]{64}/)
  await dialog.getByText('Done').click()
  const row = page.getByRole('row').filter({ hasText: name })
  await expect(row).toContainText('Pending')
  await row.click()
  await expect(dialog).toContainText('FTP :2211')
  await dialog.getByText('Edit').click()
  await page.getByLabel('Location').fill('Branch')
  await dialog.getByText('Save changes').click()
  await expect(row).toContainText('Branch')
  await row.click()
  await dialog.getByText('Delete').click()
  await dialog.getByRole('button', { name: 'Delete canary' }).click()
  await expect(row).toHaveCount(0)
})

test('enrolled canary provides a token-free SSH upgrade command', async ({ page, context }) => {
  await context.grantPermissions(['clipboard-read', 'clipboard-write'])
  await page.goto('/')
  await page.getByRole('row').filter({ hasText: 'prod-web-01' }).first().click()
  const dialog = page.getByRole('dialog')
  await dialog.getByRole('button', { name: 'Upgrade agent' }).click()
  await expect(dialog).toContainText('Upgrade on Linux')
  await expect(dialog).toContainText('prod-web-01')
  await expect(dialog).toContainText('at boot')
  await dialog.getByText('Copy command').click()
  await expect(dialog).toContainText('Copied')
  const cmd = await page.evaluate(() => navigator.clipboard.readText())
  expect(cmd).toContain('/install.sh')
  expect(cmd).toContain("'demo-0' </dev/null")
  expect(cmd).not.toContain('yb_')
})

test('mobile filters, chart range and alert details', async ({ page }) => {
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/')
  await page.getByLabel('Activity period').selectOption('168')
  await page.getByLabel('Filter status').selectOption('Offline')
  await expect(page.locator('tbody tr').first()).toContainText('Offline')
  await page.getByText('View all').click()
  await page.locator('.alert-row').first().click()
  await expect(page.getByRole('dialog')).toContainText('Source')
  expect(await page.evaluate(() => document.body.scrollWidth)).toBeLessThanOrEqual(390)
})

test('new file actions notify once, filter independently and show context on mobile', async ({ page }) => {
  let incoming = false
  await page.route('**/api/dashboard', async (route) => {
    const response = await route.fetch()
    const data = await response.json()
    if (incoming) {
      const alerts = ['file_download', 'file_read', 'file_open', 'delete_denied'].map((action) => ({
        ...data.alerts[0],
        agent_id: data.canaries[0].id,
        id: `test-${action}`,
        protocol: 'smb',
        action,
        decoy_hostname: 'files-03.example.test',
        share_name: 'Receipts',
        decoy_path: '/Reports/April.csv',
        file_size: 42,
        received_at: data.now,
        acknowledged_at: null,
      }))
      data.alerts = [...alerts, ...data.alerts].slice(0, 100)
    }
    await route.fulfill({ response, json: data })
  })
  await page.setViewportSize({ width: 390, height: 844 })
  await page.goto('/')
  await expect(page.locator('.alert-row').first()).toBeVisible()
  const notice = page.locator('.alert-notice')
  await expect(notice).toHaveCount(0)
  incoming = true
  await page.getByLabel('Refresh').click()
  await expect(notice).toContainText('4 new alerts')
  await expect(notice).toContainText('SMB file downloaded')
  await expect(notice).toContainText('SMB delete blocked')
  await notice.getByText('4 new alerts').click()
  await page.getByLabel('Filter action').selectOption({ label: 'File downloaded' })
  await page.getByLabel('Search alerts...').fill('files-03')
  await expect(page.locator('.alert-row')).toHaveCount(1)
  await page.locator('.alert-row').click()
  const dialog = page.getByRole('dialog')
  for (const label of ['Receipts', '42 bytes', '/Reports/April.csv', 'sent the entire file'])
    await expect(dialog).toContainText(label)
  await page.keyboard.press('Escape')
  const refreshed = page.waitForResponse('**/api/dashboard')
  await page.getByLabel('Refresh').click()
  await refreshed
  await expect(notice).toHaveCount(0)
  expect(await page.evaluate(() => document.body.scrollWidth)).toBeLessThanOrEqual(390)
})

test('high priority scan notice, targeted services and monitoring coverage', async ({ page }) => {
  let incoming = false
  await page.route('**/api/dashboard', async (route) => {
    const response = await route.fetch()
    const data = await response.json()
    data.canaries[0].scan_coverage = 'connect'
    if (incoming)
      data.alerts.unshift({
        id: 'group',
        agent_id: data.canaries[0].id,
        source: '192.0.2.7',
        destination: '192.0.2.9',
        action: 'port_scan',
        protocol: 'tcp',
        received_at: data.now,
        occurred_at: data.now,
        scan: {
          targets: [
            { port: 22, protocol: 'ssh' },
            { port: 445, protocol: 'smb' },
          ],
          connected: 1,
          duration_ms: 250,
        },
      })
    await route.fulfill({ response, json: data })
  })
  await page.goto('/')
  await page.locator('tbody tr').first().click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('SYN monitoring unavailable')
  await page.keyboard.press('Escape')
  incoming = true
  await page.getByLabel('Refresh').click()
  const notice = page.getByRole('alert')
  await expect(notice).toContainText('High priority')
  await notice.getByText('Port scan detected').click()
  await page.getByLabel('Filter action').selectOption({ label: 'Port scan detected' })
  await page.getByLabel('Search alerts...').fill('445')
  await page.locator('.alert-row').first().click()
  for (const label of ['192.0.2.7', 'SSH :22', 'SMB :445', '250 ms', 'Accepted on 1 of 2 ports'])
    await expect(dialog).toContainText(label)
})

test('ICMP coverage, discovery and ping before a scan', async ({ page }) => {
  await page.route('**/api/dashboard', async (route) => {
    const response = await route.fetch()
    const data = await response.json()
    data.canaries[0].icmp_coverage = 'dual'
    const base = {
      agent_id: data.canaries[0].id,
      received_at: data.now,
      occurred_at: data.now,
      source: '2001:db8::7',
      destination: '2001:db8::1',
    }
    data.canaries.push({ ...data.canaries[0], id: 'other', name: 'Branch canary' })
    data.alerts = [
      {
        ...base,
        id: 'discover',
        action: 'network_discovery',
        protocol: 'icmp',
        icmp: { agents: [base.agent_id, 'other'], count: 5, duration_ms: 320, type: 128 },
      },
      {
        ...base,
        id: 'sweep',
        action: 'port_scan',
        protocol: 'tcp',
        scan: {
          targets: [
            { port: 22, protocol: 'ssh' },
            { port: 445, protocol: 'smb' },
          ],
          connected: 1,
          duration_ms: 250,
          ping_before_scan_ms: 500,
        },
      },
      {
        ...base,
        id: 'ping',
        action: 'ping',
        protocol: 'icmp',
        icmp: { type: 128, count: 1, duration_ms: 0 },
      },
    ]
    await route.fulfill({ response, json: data })
  })
  await page.goto('/')
  await page.locator('tbody tr').first().click()
  const dialog = page.getByRole('dialog')
  await expect(dialog).toContainText('IPv4 and IPv6')
  await page.keyboard.press('Escape')
  await page.getByText('View all').click()
  await page.getByLabel('Filter action').selectOption({ label: 'Network discovery detected' })
  const row = page.locator('.alert-row')
  await expect(row).toContainText('2001:db8::7')
  await row.click()
  for (const label of ['Branch canary', 'IPv6 echo request (128)', '320 ms'])
    await expect(dialog).toContainText(label)
  await page.keyboard.press('Escape')
  await page.getByLabel('Filter action').selectOption({ label: 'Reconnaissance detected' })
  await expect(row).toContainText('High')
  await row.click()
  await expect(dialog).toContainText('Ping 500 ms before the port scan')
})

test('advanced files and hostnames survive mode changes, editing and mobile layout', async ({ page }) => {
  await page.goto('/')
  const name = `reports-${Date.now()}`
  await page.getByRole('button', { name: 'Add canary' }).click()
  const dialog = page.getByRole('dialog')
  const button = (name: string) => dialog.getByRole('button', { name, exact: true })
  await expect(button('Simple')).toHaveAttribute('aria-pressed', 'true')
  await page.getByLabel('Canary name').fill(name)
  await button('Advanced').click()
  await page.getByLabel('Decoy hostname').fill('nas.example.test')
  await expect(page.getByLabel('Detect ICMP requests')).toBeChecked()
  await page.getByLabel('Probe threshold').fill('6')
  await page.getByLabel('Window (seconds)').fill('8')
  await page.getByLabel('Trusted monitoring IPs').fill('192.0.2.4, 2001:db8::1')
  await page.getByLabel('Page title').fill('Reports on {hostname}')
  await expect(dialog.locator('.page-preview')).toContainText('Reports on nas.example.test')
  await dialog.getByRole('checkbox', { name: 'FTP' }).check()
  await button('Add file').click()
  await page.getByLabel('File path').fill('Exports/Friday.txt')
  await page.getByLabel('File contents').fill('Monthly totals')
  await dialog.getByRole('checkbox', { name: 'SMB' }).check()
  await page.getByLabel('Hostname override').fill('finance.example.test')
  await button('Finance').click()
  await page.getByLabel('Share name').fill('Accounting')
  await button('Simple').click()
  await button('Create canary').click()
  await button('Done').click()
  const row = page.getByRole('row').filter({ hasText: name })
  await row.click()
  await expect(dialog).toContainText('Accounting · 3 files')
  await button('Edit').click()
  await page.setViewportSize({ width: 390, height: 844 })
  await button('Advanced').click()
  await expect(page.getByLabel('Decoy hostname')).toHaveValue('nas.example.test')
  await expect(page.getByLabel('Probe threshold')).toHaveValue('6')
  await expect(page.getByLabel('Window (seconds)')).toHaveValue('8')
  await expect(page.getByLabel('Trusted monitoring IPs')).toHaveValue('192.0.2.4, 2001:db8::1')
  await expect(page.getByLabel('File contents')).toHaveValue('Monthly totals')
  await dialog.getByRole('button', { name: /^SMB/ }).click()
  await expect(page.getByLabel('Hostname override')).toHaveValue('finance.example.test')
  expect(await dialog.evaluate((el) => el.scrollWidth <= el.clientWidth)).toBe(true)
  await button('Remove file').click()
  await button('Save changes').click()
  await expect(dialog).toHaveCount(0)
  await row.click()
  await expect(dialog).toContainText('Accounting · 2 files')
  await button('Delete').click()
  await button('Delete canary').click()
  await expect(row).toHaveCount(0)
})
