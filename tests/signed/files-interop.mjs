// Chromium through the real signed Shell: Mail and Files, both signed and controller-deployed in one organization,
// exchanging content through org.fuzzypeanut.files.resources with the member's own session. Synthetic data only.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {readFile} from 'node:fs/promises'
import {chromium} from 'playwright-core'

const origin = process.env.MAIL_APP_ORIGIN
const admin = process.env.MAIL_ADMIN_ORIGIN
const organization = process.env.MAIL_ORGANIZATION
assert.ok(origin && organization, 'Supply the isolated Shell origin and organization')
const mail = origin + '/apps/' + encodeURIComponent(organization) + '/org.fuzzypeanut.mail'
const files = origin + '/apps/' + encodeURIComponent(organization) + '/org.fuzzypeanut.files'
const shots = '/evidence'
const pass = text => console.log('PASS ' + text)
const CHUNK = 4128768
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')
// 6.5 MB of deterministic content: two Files chunks and four Mail chunks.
const content = Buffer.alloc(6_500_000)
for (let i = 0, block = createHash('sha256').update('interop').digest(); i < content.length; i += 32) {
  block.copy(content, i)
  block = createHash('sha256').update(block).digest()
}

const browser = await chromium.launch({args: ['--no-sandbox']})
const failures = []
const external = []
try {
  const context = await browser.newContext({ignoreHTTPSErrors: true, viewport: {width: 1440, height: 900}, reducedMotion: 'reduce',
    storageState: '/state/session-' + new URL(origin).port + '.json'})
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
  // Files' own API, called from the Shell page with the member's session (the Gateway authorizes every request).
  const filesApi = (method, path, body, raw) => tab.evaluate(async ([organization, method, path, body, raw]) => {
    const headers = {'X-FP-Organization': organization, Accept: 'application/json'}
    let payload
    if (raw) { headers['Content-Type'] = 'application/octet-stream'; payload = Uint8Array.from(atob(raw), c => c.charCodeAt(0)) }
    else if (body !== undefined) { headers['Content-Type'] = 'application/json'; payload = JSON.stringify(body) }
    const response = await fetch('/api/v1/plugins/org.fuzzypeanut.files' + path, {method, headers, body: payload, credentials: 'same-origin'})
    return {status: response.status, body: await response.json().catch(() => null)}
  }, [organization, method, path, body, raw])
  const ok = async (...args) => { const r = await filesApi(...args); assert.ok(r.status < 300, `${args[0]} ${args[1]} -> ${r.status} ${JSON.stringify(r.body)}`); return r.body }
  const upload = async (parent, name, bytes) => {
    const begun = await ok('POST', '/uploads', {parent, name, size: bytes.length})
    for (let offset = 0; offset < bytes.length; offset += CHUNK) {
      const part = bytes.subarray(offset, offset + CHUNK)
      await ok('PUT', `/upload?id=${begun.id}&offset=${offset}&sha256=${sha256(part)}`, undefined, part.toString('base64'))
    }
    return ok('POST', `/upload/complete?id=${begun.id}`)
  }
  const download = async id => {
    const parts = []
    for (let seq = 0, chunks = 1; seq < chunks; seq++) {
      const part = await ok('GET', `/content/chunk?id=${id}&seq=${seq}`)
      chunks = part.chunks
      parts.push(Buffer.from(part.data, 'base64'))
    }
    return Buffer.concat(parts)
  }

  // Files: a folder holding the content to attach.
  await tab.goto(files)
  await tab.getByRole('heading', {name: 'My files'}).waitFor({timeout: 30000})
  const folder = await ok('POST', '/folders', {parent: 'root', name: 'Interop'})
  const stored = await upload(folder.id, 'interop.bin', content)
  const withdrawn = await upload(folder.id, 'withdrawn.txt', Buffer.from('This file is trashed before it can be attached.\n'))
  pass('signed Files stored a 6.5 MB file in two verified chunks in the approved S3-compatible storage')

  // Mail: connect the synthetic account.
  await tab.goto(mail)
  await tab.getByRole('heading', {name: 'Bring your email into FuzzyPeanut'}).waitFor({timeout: 30000})
  await tab.getByRole('button', {name: 'Connect a mailbox'}).first().click()
  await tab.getByLabel('Your name').fill('Alice Example')
  await tab.getByLabel('Email address').fill('alice@example.test')
  await tab.getByLabel('Password', {exact: true}).fill('alice-secret')
  await tab.getByRole('button', {name: 'Test connection'}).click()
  await tab.getByRole('list', {name: 'Connection test results'}).getByText('Connected securely').nth(1).waitFor({timeout: 30000})
  await tab.getByRole('button', {name: 'Connect', exact: true}).click()
  const row = subject => tab.locator('.mail-row', {hasText: subject}).first()
  await row('Signed attachment for Files').waitFor({timeout: 120000})

  // Attach from Files and send.
  await tab.getByRole('button', {name: 'New message'}).click()
  const compose = tab.getByRole('dialog', {name: 'New message'})
  await compose.getByLabel('To', {exact: true}).fill('bob@example.test')
  await compose.getByPlaceholder('Subject').fill('Signed Files attachment')
  await compose.getByRole('textbox', {name: 'Message body'}).click()
  await tab.keyboard.type('A copy of the stored file is attached.')
  await compose.getByText(/^Saved /).waitFor({timeout: 15000})
  await compose.getByRole('button', {name: 'Attach from Files'}).click()
  let picker = tab.getByRole('dialog', {name: 'Attach from Files'})
  await picker.getByRole('button', {name: /Interop/}).click()
  await picker.locator('label', {hasText: 'interop.bin'}).getByRole('checkbox').check()
  await tab.screenshot({path: `${shots}/interop-01-attach-from-files.png`})
  await picker.getByRole('button', {name: 'Attach 1'}).click()
  await compose.getByRole('list', {name: 'Attachments'}).getByText('interop.bin', {exact: true}).waitFor({timeout: 60000})
  await tab.waitForFunction(() => !document.querySelector('.mail-uploads progress'), null, {timeout: 120000})
  // Mail's own record, not only the page: the draft holds the complete copy.
  const mailApi = path => tab.evaluate(async ([organization, path]) => (await fetch('/api/v1/plugins/org.fuzzypeanut.mail' + path,
    {headers: {'X-FP-Organization': organization, Accept: 'application/json'}})).json(), [organization, path])
  const drafts = await mailApi('/drafts')
  const draftId = (drafts.items ?? drafts).find(d => d.subject === 'Signed Files attachment').id
  assert.deepEqual((await mailApi('/draft?id=' + draftId)).attachments.map(a => [a.name, a.received, a.size]), [['interop.bin', content.length, content.length]])
  pass('Attach from Files copied the stored file into the draft through the member-authorized Files capability')

  // Access is checked when the bytes move: a file trashed after it was listed cannot be attached.
  await compose.getByRole('button', {name: 'Attach from Files'}).click()
  picker = tab.getByRole('dialog', {name: 'Attach from Files'})
  await picker.getByRole('button', {name: /Interop/}).click()
  await picker.locator('label', {hasText: 'withdrawn.txt'}).getByRole('checkbox').check()
  await ok('POST', '/nodes/trash', {ids: [withdrawn.id]})
  await picker.getByRole('button', {name: 'Attach 1'}).click()
  await compose.getByRole('alert').getByText('withdrawn.txt is no longer available to you.').waitFor({timeout: 30000})
  assert.equal(await compose.getByRole('list', {name: 'Attachments'}).locator('li').count(), 1, 'the refused file left no attachment')
  pass('a file whose access ended between listing and transfer was refused at transfer time and left nothing in the draft')

  const submitted = tab.waitForResponse(r => r.url().endsWith('/api/v1/plugins/org.fuzzypeanut.mail/send') && r.request().method() === 'POST', {timeout: 60000})
  await compose.getByRole('button', {name: 'Send', exact: true}).click()
  const response = await submitted
  assert.ok(response.ok(), `send returned ${response.status()} ${await response.text().catch(() => '')}`)
  await compose.waitFor({state: 'detached', timeout: 30000})
  await tab.getByRole('button', {name: /^Outbox/}).click()
  await tab.locator('.mail-outbox-row', {hasText: 'Signed Files attachment'}).getByText(/Sent/).waitFor({timeout: 120000})
  const shares = await ok('GET', `/shares?id=${stored.id}`)
  assert.deepEqual([shares.people.length, shares.groups.length], [0, 0], 'sending a copy granted nobody access to the original')
  pass('sent through SMTP with Mail’s own copy; the original in Files gained no grants')

  // Save a received attachment into Files, twice.
  const expected = JSON.parse(await readFile('/state/seeded-attachment.json', 'utf8'))
  await tab.getByRole('button', {name: /^Inbox/}).first().click()
  await row('Signed attachment for Files').click()
  for (const [attempt, status] of [[1, 'Saved to Interop.'], [2, `Saved to Interop as minutes (1).pdf (a file with that name already exists).`]]) {
    await tab.getByRole('button', {name: 'Save minutes.pdf to Files'}).click()
    const destination = tab.getByRole('dialog', {name: 'Save to Files'})
    await destination.getByRole('button', {name: /Interop/}).click()
    if (attempt === 1) await tab.screenshot({path: `${shots}/interop-02-save-to-files.png`})
    await destination.getByRole('button', {name: 'Save in Interop'}).click()
    await tab.getByRole('status').getByText(status).waitFor({timeout: 60000})
  }
  const listing = await ok('GET', `/resources?parent=${folder.id}&kinds=file`)
  const saved = listing.items.filter(i => i.name.startsWith('minutes'))
  assert.deepEqual(saved.map(i => i.name).sort(), ['minutes (1).pdf', 'minutes.pdf'])
  for (const item of saved) {
    assert.deepEqual(item.source, {provider: 'org.fuzzypeanut.mail', label: 'Mail attachment'})
    assert.equal(sha256(await download(item.reference.id)), expected.sha256, 'identical bytes in Files')
  }
  await tab.screenshot({path: `${shots}/interop-03-saved.png`})
  pass('saved a received attachment into a chosen Files folder with an identical SHA-256 and a Mail source label; the duplicate was numbered')

  assert.deepEqual(failures, [], 'no page errors')
  assert.deepEqual(external, [], 'the browser contacted only the Shell')
  assert.deepEqual(await tab.evaluate(() => window.__csp), [], 'no Content-Security-Policy violations')
  console.log(JSON.stringify({sentSha256: sha256(content)}))
  pass('no page errors, external requests or CSP violations')
} catch (error) {
  for (const page of browser.contexts().flatMap(c => c.pages())) {
    await page.screenshot({path: `${shots}/interop-failure.png`}).catch(() => {})
    console.log('DIAGNOSTIC url', page.url(), 'text', JSON.stringify((await page.locator('body').innerText().catch(() => '')).slice(0, 1500)))
  }
  console.log('DIAGNOSTIC errors', JSON.stringify(failures), 'external', JSON.stringify(external))
  throw error
} finally {
  await browser.close()
}
