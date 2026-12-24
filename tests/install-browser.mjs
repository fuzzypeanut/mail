// Run by tests/install.sh in the platform's browser test image, after the platform's own `suite-browser.mjs enroll`
// enrolled the first administrator (/state/account.json, /state/session.json). The platform installed its own build
// of Mail (1.0.0-dev.N). With /state/install.json (the test-only values tools/release.sh dry-run wrote):
//   0. in the workspace Shell, the administrator keeps a Mail template through the installed Mail's API;
// then, in the Administrative Shell only:
//   1. adds this release's local directory source, trusted by its index key fingerprint;
//   2. trusts the release's publisher key for the org.fuzzypeanut namespace, by its fingerprint;
//   3. disables and uninstalls the platform's Mail with its data retained (a stateful application cannot change
//      release in place), then installs Mail from the release's source with one confirmation and waits until the
//      platform reports it installed.
// Then, in the workspace Shell: Mail's API answers through the Gateway from the released workload, finds the template
// in Mail's retained database and stores a change, and the release's signed module mounts and shows both.
import assert from 'node:assert/strict'
import {createHmac, randomUUID} from 'node:crypto'
import {readFile} from 'node:fs/promises'
import {chromium} from 'playwright-core'

const origin = process.env.FP_APP_ORIGIN
const admin = process.env.FP_ADMIN_ORIGIN
const organization = process.env.FP_ORGANIZATION
const plugin = JSON.parse(await readFile('/state/install.json', 'utf8'))
const account = JSON.parse(await readFile('/state/account.json', 'utf8'))
const pass = text => console.log('PASS ' + text)
assert.equal(plugin.pluginId, 'org.fuzzypeanut.mail')

// Chromium aborts a navigation with ERR_NETWORK_CHANGED while Docker attaches containers on the test host.
async function open(page, url) {
  for (let attempt = 1; ; attempt++) {
    try {
      return await page.goto(url)
    } catch (error) {
      if (attempt >= 5 || !String(error?.message).includes('net::ERR_NETWORK_CHANGED')) throw error
      await new Promise(resolve => setTimeout(resolve, 2000))
    }
  }
}
function totp(input) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  const bits = input.toUpperCase().replace(/[^A-Z2-7]/g, '').split('').map(c => alphabet.indexOf(c).toString(2).padStart(5, '0')).join('')
  const secret = Buffer.from((bits.match(/.{8}/g) || []).map(value => parseInt(value, 2)))
  const time = Buffer.alloc(8)
  time.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)))
  const hash = createHmac('sha1', secret).update(time).digest()
  return String((hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}
// Each authenticator code is accepted once; enrollment used the current one, so wait for the next interval.
async function freshCode(key) {
  await new Promise(resolve => setTimeout(resolve, 30_000 - Date.now() % 30_000 + 500))
  return totp(key)
}

const browser = await chromium.launch({args: ['--no-sandbox']})
const failures = []
try {
  const context = await browser.newContext({ignoreHTTPSErrors: true, viewport: {width: 1440, height: 900},
    reducedMotion: 'reduce', storageState: '/state/session.json'})
  const call = async (method, path, data, extra = {}) => {
    const headers = {'X-FP-Organization': organization, Origin: origin, ...extra}
    if (method !== 'GET') headers['Idempotency-Key'] = randomUUID()
    const response = await context.request.fetch(`${origin}/api/v1/plugins/${plugin.pluginId}${path}`, {method, data, headers})
    assert.equal(response.status(), 200, `${method} ${path}: ${response.status()} ${await response.text()}`)
    return response.json()
  }
  // Adds a Mail template through the preferences API (revision-checked replace).
  const keep = async name => {
    const current = await call('GET', '/preferences')
    const value = {...current.value, templates: [...current.value.templates,
      {id: randomUUID(), name, subject: name, html: `<p>${name}</p>`}]}
    return call('PUT', '/preferences', value, {'If-Match': `"${current.revision}"`})
  }
  const before = 'Kept before the reinstallation'
  assert.equal((await keep(before)).revision, 1)
  pass(`the platform's own Mail build stored the template "${before}" through the Gateway`)

  const shellContext = await browser.newContext({ignoreHTTPSErrors: true, viewport: {width: 1440, height: 900}, reducedMotion: 'reduce'})
  const shell = await shellContext.newPage()
  shell.setDefaultTimeout(30000)
  shell.on('pageerror', error => failures.push(error.message))
  await open(shell, admin)
  await shell.getByLabel('Sign-in name').fill(account.login)
  await shell.getByLabel('Password', {exact: true}).fill(account.password)
  await shell.getByLabel('Verification code').fill(await freshCode(account.key))
  const signedIn = shell.waitForResponse(response => response.url().endsWith('/api/v1/auth/local/login'))
  await shell.getByRole('button', {name: 'Sign in', exact: true}).click()
  assert.equal((await signedIn).status(), 200)
  const nav = shell.getByRole('navigation', {name: 'Workspace'})
  const organizations = nav.getByRole('combobox', {name: 'Organization'})
  if (await organizations.count()) await organizations.selectOption(organization)

  await nav.getByRole('button', {name: 'Sources', exact: true}).click()
  await shell.getByLabel('Source name').fill(plugin.source)
  await shell.getByLabel('Source address').fill(`file:///sources/${plugin.source}/`)
  await shell.getByLabel('Index key fingerprint (SHA-256)').fill(plugin.indexFingerprint)
  await shell.keyboard.press('Enter')
  const sourceDialog = shell.getByRole('dialog', {name: 'Add source'})
  await sourceDialog.getByText(plugin.indexFingerprint, {exact: true}).waitFor()
  await sourceDialog.getByRole('button', {name: 'Confirm source change'}).click()
  await shell.getByRole('status').filter({hasText: `Added source ${plugin.source}.`}).waitFor()
  pass(`the Administrative Shell added the source ${plugin.source}, trusted by its index key fingerprint`)

  await nav.getByRole('button', {name: 'Publishers', exact: true}).click()
  await shell.getByLabel('Key ID').fill(plugin.keyId)
  await shell.getByLabel('Publisher', {exact: true}).fill(plugin.publisher)
  await shell.getByLabel('Namespace').fill(plugin.namespace)
  await shell.getByLabel('Public key (Ed25519, base64url)').fill(plugin.publisherKey)
  await shell.getByLabel('Key fingerprint (SHA-256)').fill(plugin.publisherFingerprint)
  await shell.getByRole('button', {name: 'Review publisher'}).click()
  const trustDialog = shell.getByRole('dialog', {name: 'Trust publisher'})
  await trustDialog.getByText(plugin.publisherFingerprint, {exact: true}).waitFor()
  await trustDialog.getByRole('checkbox').check()
  await trustDialog.getByRole('button', {name: 'Trust publisher'}).click()
  await shell.getByRole('status').filter({hasText: `Trusted ${plugin.publisher} for ${plugin.namespace}.`}).waitFor()
  pass(`the Administrative Shell trusted the publisher key ${plugin.keyId} for ${plugin.namespace} by its fingerprint`)

  // A stateful application changes release only through recovery, so the platform's Mail is disabled and uninstalled
  // with its data retained in Manage plugins (the Registry keeps its installation and database for a reinstall).
  await nav.getByRole('button', {name: 'Manage plugins', exact: true}).click()
  await shell.getByRole('button', {name: `Disable ${plugin.name}`, exact: true}).click()
  await shell.getByRole('dialog', {name: 'Disable plugin'}).getByRole('button', {name: 'Confirm plugin disablement'}).click()
  await shell.getByText(`Disabled ${plugin.name}.`, {exact: true}).waitFor()
  await shell.getByRole('button', {name: `Uninstall ${plugin.pluginId}`, exact: true}).click()
  const uninstallDialog = shell.getByRole('dialog', {name: 'Uninstall plugin and keep its data'})
  const uncertain = uninstallDialog.getByText('Uninstall could not be confirmed. Retry to check the same request.', {exact: true})
  const rejected = shell.getByText('Uninstall was rejected. Review the current plugin status.', {exact: true})
  // Confirms in the dialog and returns what identifies the command, so that a replay can be compared with the original.
  async function confirmUninstall() {
    const [request] = await Promise.all([
      shell.waitForRequest(r => r.method() === 'PUT' && r.url() === `${admin}/api/v1/admin/plugins/uninstall`),
      uninstallDialog.getByRole('button', {name: 'Confirm uninstall', exact: true}).click()
    ])
    const headers = request.headers()
    assert.equal(headers['x-fp-organization'], organization)
    assert.deepEqual(request.postDataJSON(), {pluginId: plugin.pluginId})
    assert.ok(headers['idempotency-key'] && headers['if-match'])
    return {key: headers['idempotency-key'], generation: headers['if-match']}
  }
  const original = await confirmUninstall()
  let retried = false
  // Until the controller has removed the workload, the Registry reports the uninstall's cleanup as pending.
  const retained = shell.getByRole('table', {name: 'Disabled and uninstalled plugins'}).getByRole('row').filter({hasText: plugin.pluginId})
  const deadline = Date.now() + 600_000
  while (!await retained.getByText('Uninstalled, data retained', {exact: true}).count()) {
    if (Date.now() >= deadline) {
      await shell.screenshot({path: '/evidence/uninstall-failure.png'})
      throw new Error('Mail was not uninstalled. Manage plugins shows: ' + await shell.locator('body').innerText())
    }
    await new Promise(resolve => setTimeout(resolve, 3000))
    assert.equal(await rejected.isVisible(), false, 'uninstall rejected')
    if (await uncertain.isVisible()) {
      // A lost response leaves the command in the dialog and no cleanup row appears. The same command is sent once more,
      // as a person would with the dialog's own button. A second unconfirmed result fails.
      assert.equal(retried, false, 'uninstall still unconfirmed after replay')
      retried = true
      assert.deepEqual(await confirmUninstall(), original, 'replay must reuse the key and generation')
      continue
    }
    const check = retained.getByRole('button', {name: `Check uninstall for ${plugin.pluginId}`, exact: true})
    if (await check.count()) await check.click()
    else if (!await retained.count()) {
      await nav.getByRole('button', {name: 'Available plugins', exact: true}).click()
      await nav.getByRole('button', {name: 'Manage plugins', exact: true}).click()
    }
  }
  assert.equal(await rejected.count(), 0)
  pass(`the platform's own Mail build was disabled and uninstalled with its data retained in the Administrative Shell`)

  await nav.getByRole('button', {name: 'Available plugins', exact: true}).click()
  const install = shell.getByRole('table', {name: 'Available plugins'})
    .getByRole('button', {name: `Install ${plugin.name} ${plugin.version}`, exact: true})
  try {
    await install.waitFor({timeout: 180_000})
  } finally {
    await shell.screenshot({path: '/evidence/available.png', fullPage: true})
  }
  await install.click()
  const dialog = shell.getByRole('dialog', {name: 'Review plugin installation'})
  const architecture = dialog.getByLabel('Architecture')
  if (await architecture.count()) await architecture.selectOption(plugin.architecture)
  await dialog.getByText(`${plugin.pluginId}.mailbox`, {exact: true}).waitFor({timeout: 120_000})
  await dialog.getByLabel('Allow the signed frontend to run in the application Shell').check()
  const members = dialog.getByLabel(`Allow members to open ${plugin.name}`)
  if (await members.count()) {
    await members.check()
    await dialog.getByLabel('Group').selectOption('members')
  }
  await dialog.getByRole('button', {name: 'Confirm installation'}).click()
  await dialog.waitFor({state: 'hidden'})
  const row = shell.getByRole('table', {name: 'Installation progress'}).getByRole('row')
    .filter({hasText: plugin.pluginId}).filter({hasText: plugin.version})
  try {
    await row.getByText('Installed').waitFor({timeout: 600_000})
  } finally {
    await shell.screenshot({path: '/evidence/install.png', fullPage: true})
  }
  pass(`one confirmation installed ${plugin.pluginId} ${plugin.version} from the ${plugin.source} source for ${plugin.architecture}: fetched, verified, admitted, provisioned, enrolled and activated by the platform`)
  await shellContext.close()

  assert.ok(Array.isArray((await call('GET', '/accounts')).items), 'GET /accounts lists the accounts')
  assert.ok((await call('GET', '/preferences')).value.templates.some(item => item.name === before),
    'the released Mail found the template kept before the reinstallation')
  const after = 'Kept after the reinstallation'
  assert.equal((await keep(after)).revision, 2)
  pass('the released Mail answered through the Gateway after Authorization allowed the member, reached the retained database with the earlier data and stored a change')

  const tab = await context.newPage()
  tab.setDefaultTimeout(30000)
  tab.on('pageerror', error => failures.push(error.message))
  const loaded = tab.waitForResponse(response => response.url().endsWith(`/api/v1/plugins/${plugin.pluginId}/preferences`), {timeout: 60000})
  await open(tab, `${origin}/apps/${encodeURIComponent(organization)}/${plugin.pluginId}`)
  assert.equal((await loaded).status(), 200)
  try {
    await tab.getByRole('heading', {name: 'Bring your email into FuzzyPeanut'}).waitFor()
    await tab.getByRole('button', {name: 'Mail settings'}).click()
    for (const name of [before, after]) await tab.locator('.mail-template-list li', {hasText: name}).waitFor()
  } finally {
    await tab.screenshot({path: '/evidence/application.png'})
  }
  pass('the signed Mail module mounted in the workspace Shell and showed both templates from the Mail API')
  await context.close()
  assert.deepEqual(failures, [], 'no page errors')
} finally {
  await browser.close()
}
