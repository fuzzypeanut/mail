// Chromium through the real signed Shell: native enrollment and sign-in, then Mail mounted from the
// Registry-verified module against the controller-deployed workload and a synthetic TLS mail server.
import assert from 'node:assert/strict'
import {createHmac, randomUUID} from 'node:crypto'
import {readFile, writeFile} from 'node:fs/promises'
import {chromium} from 'playwright-core'

const origin = process.env.MAIL_APP_ORIGIN
const admin = process.env.MAIL_ADMIN_ORIGIN
const organization = process.env.MAIL_ORGANIZATION
assert.ok(origin && organization, 'Supply the isolated Shell origin and organization')
const app = origin + '/apps/' + encodeURIComponent(organization) + '/org.fuzzypeanut.mail'
const route = '/api/v1/plugins/org.fuzzypeanut.mail'
const shots = '/evidence'
const phase = process.argv[2]
const subject = process.env.MAIL_SUBJECT || 'Signed qualification message'
const pass = text => console.log('PASS ' + text)

function totp(input) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  const bits = input.toUpperCase().replace(/[^A-Z2-7]/g, '').split('').map(c => alphabet.indexOf(c).toString(2).padStart(5, '0')).join('')
  const secret = Buffer.from((bits.match(/.{8}/g) || []).map(value => parseInt(value, 2)))
  const time = Buffer.alloc(8)
  time.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)))
  const hash = createHmac('sha1', secret).update(time).digest()
  return String((hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}
// Each authenticator code is accepted once; wait for the next interval.
async function freshCode(key) {
  await new Promise(resolve => setTimeout(resolve, 30_000 - Date.now() % 30_000 + 500))
  return totp(key)
}

const args = ['--no-sandbox']
if (process.env.MAIL_APP_ADDRESS) args.push('--host-resolver-rules=MAP ' + new URL(origin).hostname + ' ' + process.env.MAIL_APP_ADDRESS)
const browser = await chromium.launch({args})
const failures = []
const external = []
try {
  const session = '/state/session-' + new URL(origin).port + '.json'
  const fresh = phase === 'enroll' || phase === 'signin'
  const context = await browser.newContext({ignoreHTTPSErrors: true, viewport: {width: 1440, height: 900}, reducedMotion: 'reduce',
    storageState: fresh ? undefined : session})
  await context.addInitScript(() => {
    window.__csp = []
    document.addEventListener('securitypolicyviolation', event => window.__csp.push(event.violatedDirective + ' ' + event.blockedURI))
  })
  const tab = await context.newPage()
  tab.setDefaultTimeout(20000)
  tab.on('pageerror', error => failures.push(error.message))
  tab.on('request', request => {
    const url = new URL(request.url())
    if (!['blob:', 'data:'].includes(url.protocol) && url.origin !== origin && url.origin !== admin) external.push(request.url())
  })
  const row = subject => tab.locator('.mail-row', {hasText: subject}).first()
  const finish = async () => {
    assert.deepEqual(failures, [], 'no page errors')
    assert.deepEqual(external, [], 'the browser contacted only the Shell')
    assert.deepEqual(await tab.evaluate(() => window.__csp), [], 'no Content-Security-Policy violations')
  }

  if (phase === 'enroll') {
    const anonymous = await context.request.get(origin + route + '/accounts', {headers: {'X-FP-Organization': organization}})
    assert.equal(anonymous.status(), 401)
    const login = 'mail-qualification-owner'
    const password = 'Mail qualification ' + randomUUID()
    await tab.goto(admin)
    await tab.getByRole('button', {name: 'Use an enrollment invitation'}).click()
    await tab.getByLabel('Invitation code', {exact: true}).fill((await readFile('/state/enrollment-invitation', 'utf8')).trim())
    await tab.getByRole('button', {name: 'Open invitation'}).click()
    await tab.getByText('Enter the setup key manually', {exact: true}).click()
    const key = await tab.getByLabel('Authenticator setup key').inputValue()
    await tab.getByLabel('Choose a sign-in name').fill(login)
    await tab.getByLabel('Choose a password').fill(password)
    if (Date.now() % 30000 > 27000) await new Promise(resolve => setTimeout(resolve, 3500))
    await tab.getByLabel('Authenticator verification code').fill(totp(key))
    await tab.getByRole('checkbox', {name: 'I saved the recovery codes'}).check()
    await tab.getByRole('button', {name: 'Finish enrollment'}).click()
    await tab.getByText('Enrollment complete.', {exact: false}).waitFor()
    await writeFile('/state/account.json', JSON.stringify({login, password, key}), {mode: 0o600})
    pass('native enrollment through the administrative Shell with password and authenticator')
  }
  if (phase === 'enroll' || phase === 'signin') {
    const account = JSON.parse(await readFile('/state/account.json', 'utf8'))
    const signedIn = await context.request.post(origin + '/api/v1/auth/local/login', {headers: {Origin: origin},
      data: {login: account.login, password: account.password, code: await freshCode(account.key)}})
    assert.equal(signedIn.status(), 200, await signedIn.text())
    await writeFile(session, JSON.stringify(await context.storageState()), {mode: 0o600})
    pass('signed in to the workspace Shell with password and a fresh authenticator code')
  } else if (phase === 'compose') {
    await tab.goto(app)
    await tab.getByRole('heading', {name: 'Bring your email into FuzzyPeanut'}).waitFor({timeout: 30000})
    await tab.getByRole('button', {name: 'Connect a mailbox'}).first().click()
    await tab.getByLabel('Your name').fill('Alice Example')
    await tab.getByLabel('Email address').fill('alice@example.test')
    await tab.getByLabel('Password', {exact: true}).fill('alice-secret')
    assert.equal(await tab.getByLabel('Mail server').inputValue(), 'household', 'operator-approved provider detected from the domain')
    await tab.getByRole('button', {name: 'Test connection'}).click()
    const results = tab.getByRole('list', {name: 'Connection test results'})
    await results.getByText('Connected securely').nth(1).waitFor({timeout: 30000})
    await tab.getByRole('button', {name: 'Connect', exact: true}).click()
    await row('Signed plain hello').waitFor({timeout: 120000})
    await tab.screenshot({path: `${shots}/signed-01-inbox.png`})
    pass('Mail mounted in the signed Shell; guided setup used the operator egress profile and synchronized the Inbox over TLS IMAP')

    await row('Signed newsletter').click()
    await tab.getByRole('heading', {name: 'Signed newsletter'}).waitFor()
    const html = await tab.locator('.mail-body').first().evaluate(host => host.shadowRoot.innerHTML)
    assert.ok(!/<script|tracker\.invalid/i.test(html), 'sanitized, remote content removed')
    await tab.getByText("Images from the sender's servers are hidden").waitFor()
    const consent = tab.waitForRequest(request => request.url().endsWith(route + '/remote-image') && request.method() === 'POST')
    await tab.getByRole('button', {name: 'Show images'}).click()
    const response = await (await consent).response()
    assert.equal(response.status(), 502, 'an unreachable tracker host is refused by the Mail service')
    pass('sanitized HTML; remote image fetched only after consent, by the Mail service, and refused for an unreachable host')

    await tab.getByRole('button', {name: 'New message'}).click()
    const compose = tab.getByRole('dialog', {name: 'New message'})
    await compose.getByLabel('To', {exact: true}).fill('bob@example.test')
    await compose.getByPlaceholder('Subject').fill(subject)
    await compose.getByRole('textbox', {name: 'Message body'}).click()
    await tab.keyboard.type('Sent through the signed Mail installation.')
    await compose.getByText(/^Saved /).waitFor({timeout: 15000})
    await compose.getByRole('button', {name: 'Send', exact: true}).click()
    await tab.getByRole('button', {name: /^Outbox/}).click()
    await tab.locator('.mail-outbox-row', {hasText: subject}).getByText(/Sent/).waitFor({timeout: 120000})
    await tab.getByRole('button', {name: /^Sent/}).first().click()
    await row(subject).waitFor({timeout: 120000})
    await tab.screenshot({path: `${shots}/signed-02-sent.png`})
    pass('composed and sent through SMTP submission; the Sent copy reconciled in the Sent folder')

    await tab.setViewportSize({width: 390, height: 844})
    await tab.getByRole('button', {name: /Inbox/}).first().click().catch(() => {})
    await tab.waitForTimeout(500)
    const overflow = await tab.evaluate(() => document.documentElement.scrollWidth > window.innerWidth)
    assert.equal(overflow, false, 'no horizontal scrolling at 390 px')
    await tab.screenshot({path: `${shots}/signed-03-narrow.png`})
    pass('narrow layout at 390 px without horizontal scrolling')
    await finish()
  } else if (phase === 'persisted') {
    await tab.goto(app)
    await row('Signed plain hello').waitFor({timeout: 60000})
    await tab.getByRole('button', {name: /^Sent/}).first().click()
    await row(subject).waitFor({timeout: 60000})
    await tab.reload()
    await row('Signed plain hello').waitFor({timeout: 60000})
    await finish()
    pass('account, cached mail and the Sent copy persisted across workload replacement and Shell reload')
  } else if (phase === 'denied') {
    const denied = await context.request.get(origin + route + '/accounts', {headers: {'X-FP-Organization': organization}})
    assert.ok([403, 404].includes(denied.status()), 'route denied for an organization without Mail access: ' + denied.status())
    pass('signed Mail route denied in an organization where the account has no Mail entitlement')
  } else throw new Error('Use enroll, signin, compose, persisted or denied')
} finally {
  await browser.close()
}
