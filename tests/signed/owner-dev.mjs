// Owner-dev integration check through the persistent loopback Shell with temporary synthetic accounts.
// Phases: signin USER | apps USER | mail USER | member USER (expects the group grant) |
//         withdrawn USER (expects no group-derived access) | cleanup USER
import assert from 'node:assert/strict'
import {createHmac} from 'node:crypto'
import {readFile, writeFile} from 'node:fs/promises'
import {chromium} from 'playwright-core'

const origin = 'https://fp-app.localhost:18443'
const [phase, user] = process.argv.slice(2)
const pass = text => console.log(`PASS ${user}: ${text}`)
const apps = [
  ['owner-mail', 'org.fuzzypeanut.mail', '/accounts'],
  ['owner-contacts', 'org.fuzzypeanut.contacts', '/books'],
  ['owner-calendar', 'org.fuzzypeanut.calendar', '/calendars'],
  ['owner-documents', 'org.fuzzypeanut.documents', '/library'],
]

function totp(input) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  const bits = input.toUpperCase().replace(/[^A-Z2-7]/g, '').split('').map(c => alphabet.indexOf(c).toString(2).padStart(5, '0')).join('')
  const secret = Buffer.from((bits.match(/.{8}/g) || []).map(value => parseInt(value, 2)))
  const time = Buffer.alloc(8)
  time.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)))
  const hash = createHmac('sha1', secret).update(time).digest()
  return String((hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}

const account = JSON.parse(await readFile(`/check/${user}.json`, 'utf8'))
const session = `/check/${user}-session.json`
const browser = await chromium.launch({args: ['--no-sandbox']})
try {
  const context = await browser.newContext({ignoreHTTPSErrors: true, viewport: {width: 1440, height: 900},
    storageState: phase === 'signin' ? undefined : session})
  const tab = await context.newPage()
  tab.setDefaultTimeout(30000)
  const errors = []
  tab.on('pageerror', error => errors.push(error.message))
  const api = async (method, org, plugin, path, data, expected = 200, extra = {}) => {
    const response = await context.request.fetch(`${origin}/api/v1/plugins/${plugin}${path}`, {method, data,
      headers: {'X-FP-Organization': org, Origin: origin, ...extra}})
    assert.equal(response.status(), expected, `${method} ${plugin}${path}: ${await response.text()}`)
    return response.json()
  }
  const mailAccounts = async () => (await api('GET', 'owner-mail', 'org.fuzzypeanut.mail', '/accounts')).items

  if (phase === 'signin') {
    await new Promise(resolve => setTimeout(resolve, 30_000 - Date.now() % 30_000 + 500))
    const response = await context.request.post(`${origin}/api/v1/auth/local/login`, {headers: {Origin: origin},
      data: {login: account.login, password: account.password, code: totp(account.seed)}})
    assert.equal(response.status(), 200, await response.text())
    await writeFile(session, JSON.stringify(await context.storageState()), {mode: 0o600})
    pass('signed in to the loopback Workspace Shell with password and authenticator code')
  } else if (phase === 'apps') {
    for (const [org, plugin, path] of apps) {
      const loaded = tab.waitForResponse(r => r.url().includes(`/api/v1/plugins/${plugin}/`) && r.status() === 200)
      await tab.goto(`${origin}/apps/${org}/${plugin}`)
      await loaded
      await api('GET', org, plugin, path)
      await tab.waitForTimeout(1000)
      await tab.screenshot({path: `/evidence/${plugin.split('.').pop()}.png`})
      pass(`${plugin} mounted from its signed module in ${org} and answered an authenticated request`)
    }
    assert.deepEqual(errors, [], 'no page errors')
  } else if (phase === 'mail') {
    await tab.goto(`${origin}/apps/owner-mail/org.fuzzypeanut.mail`)
    if (!(await mailAccounts()).some(a => a.email === 'alice@example.test')) {
    await tab.getByRole('button', {name: 'Connect a mailbox'}).first().click()
    await tab.getByLabel('Your name').fill('Alice Example')
    await tab.getByLabel('Email address').fill('alice@example.test')
    await tab.getByLabel('Password', {exact: true}).fill(account.mailbox)
    assert.equal(await tab.getByLabel('Mail server').inputValue(), 'household')
    await tab.getByRole('button', {name: 'Test connection'}).click()
    await tab.getByRole('list', {name: 'Connection test results'}).getByText('Connected securely').nth(1).waitFor()
    await tab.getByRole('button', {name: 'Connect', exact: true}).click()
    }
    await tab.getByText('alice@example.test', {exact: true}).first().waitFor({timeout: 60000})
    await tab.getByRole('button', {name: 'New message'}).click()
    const compose = tab.getByRole('dialog', {name: 'New message'})
    await compose.getByLabel('To', {exact: true}).fill('bob@example.test')
    await compose.getByPlaceholder('Subject').fill('Owner-dev integration check')
    await compose.getByRole('textbox', {name: 'Message body'}).click()
    await tab.keyboard.type('Synthetic message from the owner-dev integration check.')
    await compose.getByText(/^Saved /).waitFor()
    await compose.getByRole('button', {name: 'Send', exact: true}).click()
    await tab.getByRole('button', {name: /^Outbox/}).click()
    await tab.locator('.mail-outbox-row', {hasText: 'Owner-dev integration check'}).getByText(/Sent/).waitFor({timeout: 120000})
    await tab.getByRole('button', {name: /^Sent/}).first().click()
    await tab.locator('.mail-row', {hasText: 'Owner-dev integration check'}).first().waitFor({timeout: 120000})
    await tab.screenshot({path: '/evidence/mail-sent.png'})
    pass('connected the synthetic mailbox through the operator egress profile and sent through TLS SMTP; Sent copy reconciled')
    const [mailbox] = (await mailAccounts()).filter(a => a.email === 'alice@example.test')
    const denied = await context.request.post(`${origin}/api/v1/plugins/org.fuzzypeanut.mail/accounts/grants?account=${mailbox.id}`,
      {headers: {'X-FP-Organization': 'owner-mail', Origin: origin}, data: {groupId: 'not-admitted', access: 'read'}})
    assert.equal(denied.status(), 403)
    await api('POST', 'owner-mail', 'org.fuzzypeanut.mail', `/accounts/grants?account=${mailbox.id}`, {groupId: 'mail-review', access: 'read'})
    await writeFile('/check/shared-account', mailbox.id)
    pass('Authorization refused an unadmitted group and admitted the mail-review group grant')
    assert.deepEqual(errors, [], 'no page errors')
  } else if (phase === 'member' || phase === 'withdrawn') {
    const shared = (await readFile('/check/shared-account', 'utf8')).trim()
    const visible = (await mailAccounts()).filter(a => a.id === shared)
    if (phase === 'member') {
      assert.equal(visible.length, 1, 'group member sees the shared account')
      assert.equal(visible[0].send, false, 'group-derived access cannot send')
      assert.ok((await api('GET', 'owner-mail', 'org.fuzzypeanut.mail', `/folders?account=${shared}`)).items.length > 0, 'shared folders readable')
      pass('current mail-review member read the shared mailbox through the integrated Authorization membership check, without send access')
    } else {
      assert.equal(visible.length, 0, 'withdrawn member no longer sees the shared account')
      assert.equal((await api('GET', 'owner-mail', 'org.fuzzypeanut.mail', `/folders?account=${shared}`)).items.length, 0, 'no folders visible')
      pass('removing the membership withdrew group-derived access on the next request')
    }
  } else if (phase === 'cleanup') {
    for (const item of await mailAccounts()) {
      await api('DELETE', 'owner-mail', 'org.fuzzypeanut.mail', `/accounts?id=${item.id}`, undefined, 200, {'If-Match': String(item.revision)})
    }
    assert.equal((await mailAccounts()).length, 0)
    pass('removed the temporary Mail account and its cached mail')
  } else throw new Error('Unknown phase')
} catch (error) {
  for (const page of browser.contexts().flatMap(c => c.pages())) await page.screenshot({path: `/evidence/failure-${phase}.png`}).catch(() => {})
  throw error
} finally {
  await browser.close()
}
