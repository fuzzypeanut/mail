// Chromium through the real signed Shell: Mail, Files and the Documents, Spreadsheets and Presentations providers,
// all signed and controller-deployed in one organization, with two synthetic members. Synthetic data only.
//   members  create, invite and enroll the second member through the administrative Shell; sign both in
//   office   Office copies in Mail, provider formats, transfer-time withdrawal and Files link privacy
import assert from 'node:assert/strict'
import {createHash, createHmac, randomBytes, randomUUID} from 'node:crypto'
import {access, readFile, writeFile} from 'node:fs/promises'
import {chromium} from 'playwright-core'

const origin = process.env.MAIL_APP_ORIGIN
const admin = process.env.MAIL_ADMIN_ORIGIN
const org = process.env.MAIL_ORGANIZATION
assert.ok(origin && admin && org, 'Supply the isolated Shell origins and organization')
const phase = process.argv[2]
const app = name => origin + '/apps/' + encodeURIComponent(org) + '/org.fuzzypeanut.' + name
const api = name => '/api/v1/plugins/org.fuzzypeanut.' + name
const shots = '/evidence'
const pass = text => console.log('PASS ' + text)
const sha256 = bytes => createHash('sha256').update(bytes).digest('hex')
const CHUNK = 4128768
const SUBJECT = 'Signed Office copies'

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

const browser = await chromium.launch({args: ['--no-sandbox']})
const failures = []
const external = []
async function member(storageState) {
  const context = await browser.newContext({ignoreHTTPSErrors: true, viewport: {width: 1440, height: 900}, reducedMotion: 'reduce', storageState})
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
  // The member's own session calls an application's API through the Gateway, which authorizes every request.
  const call = (path, {method = 'GET', body, raw, headers = {}, organization = org} = {}) => tab.evaluate(async ([path, method, body, raw, headers, organization]) => {
    const options = {method, headers: {'X-FP-Organization': organization, Accept: 'application/json', ...headers}, credentials: 'same-origin'}
    if (raw) { options.headers['Content-Type'] = 'application/octet-stream'; options.body = Uint8Array.from(atob(raw), c => c.charCodeAt(0)) }
    else if (body !== undefined) { options.headers['Content-Type'] = 'application/json'; options.body = JSON.stringify(body) }
    const response = await fetch(path, options)
    return {status: response.status, body: await response.json().catch(() => null)}
  }, [path, method, body, raw, headers, organization])
  const ok = async (path, options) => {
    const result = await call(path, options)
    assert.ok(result.status < 300, `${options?.method ?? 'GET'} ${path} -> ${result.status} ${JSON.stringify(result.body)}`)
    return result.body
  }
  const finish = async () => assert.deepEqual(await tab.evaluate(() => window.__csp), [], 'no Content-Security-Policy violations')
  return {context, tab, call, ok, finish}
}
const idempotent = () => ({'Idempotency-Key': randomUUID()})

async function enroll(tab, invitation, login, password) {
  await tab.goto(admin)
  await tab.getByRole('button', {name: 'Use an enrollment invitation'}).click()
  await tab.getByLabel('Invitation code', {exact: true}).fill(invitation)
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
  return key
}

async function connectMailbox(tab, name, address, password) {
  await tab.goto(app('mail'))
  await tab.getByRole('heading', {name: 'Bring your email into FuzzyPeanut'}).waitFor({timeout: 30000})
  await tab.getByRole('button', {name: 'Connect a mailbox'}).first().click()
  await tab.getByLabel('Your name').fill(name)
  await tab.getByLabel('Email address').fill(address)
  await tab.getByLabel('Password', {exact: true}).fill(password)
  await tab.getByRole('button', {name: 'Test connection'}).click()
  await tab.getByRole('list', {name: 'Connection test results'}).getByText('Connected securely').nth(1).waitFor({timeout: 30000})
  await tab.getByRole('button', {name: 'Connect', exact: true}).click()
}

/** Pause the first matching request until `during` finishes, then let it reach the provider. */
async function pausedAt(tab, pattern, matches, during) {
  let release
  const paused = new Promise(resolve => { release = resolve })
  let held = false
  await tab.route(pattern, async route => {
    if (!held && matches(new URL(route.request().url()))) {
      held = true
      await during()
      release()
    }
    await route.continue()
  })
  return {paused, done: async () => { await paused; await tab.unroute(pattern) }}
}

async function signal(name) {
  await writeFile(`/state/${name}-ready`, '1', {mode: 0o600})
  for (let attempt = 0; attempt < 240; attempt++) {
    try { await access(`/state/${name}-done`); return } catch {}
    await new Promise(resolve => setTimeout(resolve, 250))
  }
  throw new Error('the operator did not finish ' + name)
}

try {
  if (phase === 'members') {
    const owner = JSON.parse(await readFile('/state/account.json', 'utf8'))
    const operator = await browser.newContext({ignoreHTTPSErrors: true})
    const signedIn = await operator.request.post(admin + '/api/v1/auth/local/login', {headers: {Origin: admin},
      data: {login: owner.login, password: owner.password, code: await freshCode(owner.key)}})
    assert.equal(signedIn.status(), 200, await signedIn.text())
    const created = await operator.request.post(admin + '/api/v1/admin/accounts', {headers: {Origin: admin, ...idempotent()},
      data: {displayName: 'Bob Member'}})
    assert.ok(created.ok(), await created.text())
    const {accountId} = await created.json()
    const token = randomBytes(32).toString('base64url')
    const invited = await operator.request.post(admin + '/api/v1/admin/accounts/invitations', {headers: {Origin: admin, ...idempotent()},
      data: {accountId, token}})
    assert.ok(invited.ok(), await invited.text())
    pass('the owner created a second account and issued its enrollment invitation through the administrative Shell')

    const {context, tab} = await member()
    const login = 'office-qualification-member'
    const password = 'Office qualification ' + randomUUID()
    const key = await enroll(tab, token, login, password)
    await writeFile('/state/member.json', JSON.stringify({actor: accountId, login, password, key}), {mode: 0o600})
    const session = await context.request.post(origin + '/api/v1/auth/local/login', {headers: {Origin: origin},
      data: {login, password, code: await freshCode(key)}})
    assert.equal(session.status(), 200, await session.text())
    await writeFile('/state/member-session.json', JSON.stringify(await context.storageState()), {mode: 0o600})
    pass('the second member enrolled with a password and authenticator and signed in to the workspace Shell')
  } else if (phase === 'office') {
    const memberAccount = JSON.parse(await readFile('/state/member.json', 'utf8'))
    const alice = await member('/state/session-' + new URL(origin).port + '.json')
    const bob = await member('/state/member-session.json')
    const docs = api('documents'), sheets = api('spreadsheets'), decks = api('presentations'), files = api('files')

    // The actual export formats each signed provider advertises.
    await alice.tab.goto(app('files'))
    await bob.tab.goto(app('files'))
    const formats = {}
    for (const name of ['documents', 'spreadsheets', 'presentations']) {
      const advertised = await alice.ok(api(name) + '/resources/formats')
      formats[name] = advertised.export
      assert.equal(advertised.export.length, 1, `${name} advertises one export format`)
    }
    assert.deepEqual(Object.fromEntries(Object.entries(formats).map(([k, v]) => [k, [v[0].extension, v[0].contentType]])), {
      documents: ['.fpdoc', 'application/vnd.fuzzypeanut.document+json'], spreadsheets: ['.json', 'application/json'],
      presentations: ['.fpslides', 'application/json']})
    await writeFile('/evidence/provider-formats.json', JSON.stringify(formats, null, 2))
    pass('the signed providers advertise exactly one editable native export format each: Documents .fpdoc, Spreadsheets .json, Presentations .fpslides')

    // Alice's own resources, created through each provider.
    const create = async (base, title) => (await alice.ok(base + '/resources', {method: 'POST', headers: idempotent(), body: {title}})).reference
    const doc = await create(docs, 'Quarterly plan')
    await alice.ok(docs + '/documents?id=' + doc.id, {method: 'PUT', headers: {...idempotent(), 'If-Match': '"1"'},
      body: {title: 'Quarterly plan', content: {type: 'doc', content: [{type: 'paragraph', content: [{type: 'text', text: 'Signed Office copy through Mail.'}]}]}}})
    const book = await create(sheets, 'Budget')
    const workbook = await alice.ok(sheets + '/workbooks?id=' + book.id)
    const sheet = workbook.content.sheets[0].id
    await alice.ok(sheets + '/workbooks?id=' + book.id + '&operation=edit', {method: 'PUT', headers: {...idempotent(), 'If-Match': '"1"'},
      body: {cells: [{sheet, entries: [[0, 0, {v: 2}], [0, 1, {f: '=A1*2'}]]}]}})
    const deck = await create(decks, 'Roadmap')
    // A two-chunk workbook, imported through the provider's own verified import.
    const large = Buffer.from(JSON.stringify({...workbook.content, title: 'Big budget',
      sheets: [{...workbook.content.sheets[0], cells: Array.from({length: 150}, (_, i) => [i, 0, {v: 'x'.repeat(30000)}])}]}))
    assert.ok(large.length > CHUNK && large.length < 8 * 1024 * 1024)
    const upload = await alice.ok(sheets + '/imports', {method: 'POST', headers: idempotent(),
      body: {name: 'Big budget.json', contentType: 'application/json', title: 'Big budget', size: large.length}})
    for (let offset = 0; offset < large.length; offset += CHUNK) {
      const part = large.subarray(offset, offset + CHUNK)
      await alice.ok(`${sheets}/import?id=${upload.id}&offset=${offset}&sha256=${sha256(part)}`, {method: 'PUT', raw: part.toString('base64')})
    }
    const bigBook = (await alice.ok(`${sheets}/import/complete?id=${upload.id}`, {method: 'POST'})).reference
    pass('created a document, a workbook with a formula, a presentation and a two-chunk workbook through the signed providers')

    // Files stores references with neutral aliases; Office titles appear only through the provider.
    await alice.tab.goto(app('files'))
    await alice.tab.getByRole('navigation', {name: 'File views'}).getByRole('button', {name: 'Office', exact: true}).click()
    await alice.tab.getByRole('region', {name: 'Documents', exact: true}).getByRole('button', {name: 'Add Quarterly plan to My files'}).click()
    await alice.tab.getByText('Added “Quarterly plan” to My files.').waitFor()
    await alice.tab.getByRole('region', {name: 'Spreadsheets', exact: true}).getByRole('button', {name: 'Add Budget to My files'}).click()
    await alice.tab.getByText('Added “Budget” to My files.').waitFor()
    const rootLinks = (await alice.ok(files + '/resources?parent=root&kinds=link')).items
    assert.deepEqual(rootLinks.map(i => i.name).sort(), ['Linked document', 'Linked spreadsheet'])
    pass('Files added links to a document and a workbook from its Office view, storing neutral aliases rather than the provider titles')

    // Alice attaches copies in Mail: a Documents export, a Presentations export and a Spreadsheets export through a Files link.
    const prepared = {}
    alice.tab.on('response', async response => {
      const url = new URL(response.url())
      if (response.request().method() === 'POST' && url.pathname.endsWith('/exports') && response.ok()) {
        const body = await response.json().catch(() => null)
        if (body) prepared[body.name] = body.sha256
      }
    })
    await alice.tab.goto(app('mail'))
    await alice.tab.getByRole('button', {name: 'New message'}).click()
    const compose = alice.tab.getByRole('dialog', {name: 'New message'})
    await compose.getByLabel('To', {exact: true}).fill('bob@example.test')
    await compose.getByPlaceholder('Subject').fill(SUBJECT)
    await compose.getByRole('textbox', {name: 'Message body'}).click()
    await alice.tab.keyboard.type('Copies of the plan, budget and roadmap.')
    await compose.getByText(/^Saved /).waitFor({timeout: 15000})

    // An export format the provider does not produce is refused by the provider and explained.
    const forged = '**' + decks + '/exports'
    await alice.tab.route(forged, route => route.continue({postData: JSON.stringify({id: deck.id,
      contentType: 'application/vnd.openxmlformats-officedocument.presentationml.presentation'})}))
    await compose.getByRole('button', {name: 'Attach from Files'}).click()
    let picker = alice.tab.getByRole('dialog', {name: 'Attach from Files'})
    await picker.getByRole('tab', {name: 'Presentations'}).click()
    await picker.getByRole('checkbox', {name: 'Attach a copy of Roadmap'}).check()
    await picker.getByRole('button', {name: 'Attach 1'}).click()
    await compose.getByRole('alert').getByText('Roadmap.fpslides cannot be exported in that format.').waitFor({timeout: 30000})
    await alice.tab.unroute(forged)
    assert.equal(await compose.getByRole('list', {name: 'Attachments'}).locator('li').count(), 0, 'the refused export left nothing in the draft')
    for (const [base, ref] of [[docs, doc], [sheets, book], [decks, deck]]) {
      const refused = await alice.call(base + '/exports', {method: 'POST', body: {id: ref.id, contentType: 'application/pdf'}})
      assert.deepEqual([refused.status, refused.body?.code], [415, 'UNSUPPORTED_FORMAT'], base)
    }
    pass('an unsupported export format was refused by the real provider with UNSUPPORTED_FORMAT and Mail explained it without keeping a partial attachment')

    await compose.getByRole('button', {name: 'Attach from Files'}).click()
    picker = alice.tab.getByRole('dialog', {name: 'Attach from Files'})
    await picker.locator('.mail-files-entry', {hasText: 'Budget'}).getByText('Copy as .json').waitFor()
    await picker.getByRole('checkbox', {name: 'Attach a copy of Budget'}).check()
    await picker.getByRole('tab', {name: 'Documents'}).click()
    await picker.getByRole('checkbox', {name: 'Attach a copy of Quarterly plan'}).check()
    await picker.getByRole('tab', {name: 'Presentations'}).click()
    await picker.getByRole('checkbox', {name: 'Attach a copy of Roadmap'}).check()
    await alice.tab.screenshot({path: `${shots}/office-01-attach-copies.png`})
    await picker.getByRole('button', {name: 'Attach 3'}).click()
    const attached = compose.getByRole('list', {name: 'Attachments'})
    for (const name of ['Budget.json', 'Quarterly plan.fpdoc', 'Roadmap.fpslides']) await attached.getByText(name, {exact: true}).waitFor({timeout: 60000})
    await alice.tab.waitForFunction(() => !document.querySelector('.mail-uploads progress'), null, {timeout: 120000})
    assert.deepEqual(Object.keys(prepared).sort(), ['Budget.json', 'Quarterly plan.fpdoc', 'Roadmap.fpslides'])
    const drafts = await alice.ok(api('mail') + '/drafts')
    const draftId = (drafts.items ?? drafts).find(d => d.subject === SUBJECT).id
    const held = (await alice.ok(api('mail') + '/draft?id=' + draftId)).attachments
    assert.deepEqual(held.map(a => a.name).sort(), ['Budget.json', 'Quarterly plan.fpdoc', 'Roadmap.fpslides'])
    assert.ok(held.every(a => a.received === a.size && a.size > 0), JSON.stringify(held))
    pass('attached native copies of a Documents resource, a Presentations resource and a workbook reached through a Files link; Mail checked each provider SHA-256 while streaming')

    const submitted = alice.tab.waitForResponse(r => r.url().endsWith(api('mail') + '/send') && r.request().method() === 'POST', {timeout: 60000})
    await compose.getByRole('button', {name: 'Send', exact: true}).click()
    const response = await submitted
    assert.ok(response.ok(), `send returned ${response.status()} ${await response.text().catch(() => '')}`)
    await compose.waitFor({state: 'detached', timeout: 30000})
    await alice.tab.getByRole('button', {name: /^Outbox/}).click()
    await alice.tab.locator('.mail-outbox-row', {hasText: SUBJECT}).getByText(/Sent/).waitFor({timeout: 120000})
    assert.equal((await alice.ok(api('mail') + '/submissions')).items.filter(s => s.subject === SUBJECT).length, 1)
    await writeFile('/state/office-sent.json', JSON.stringify(prepared), {mode: 0o600})
    // Independent readback: the provider's current export of each original has the same digest Mail verified.
    for (const [base, ref, name] of [[docs, doc, 'Quarterly plan.fpdoc'], [decks, deck, 'Roadmap.fpslides'], [sheets, book, 'Budget.json']]) {
      const format = formats[base.split('.').at(-1)][0]
      const again = await alice.ok(base + '/exports', {method: 'POST', body: {id: ref.id, contentType: format.contentType}})
      const parts = []
      for (let seq = 0; seq < again.chunks; seq++) parts.push(Buffer.from((await alice.ok(`${base}/export/chunk?id=${again.id}&seq=${seq}`)).data, 'base64'))
      assert.equal(sha256(Buffer.concat(parts)), again.sha256)
      assert.equal(again.sha256, prepared[name], `${name} export is stable`)
    }
    for (const [base, ref] of [[docs, doc], [sheets, book], [decks, deck]]) {
      assert.equal((await bob.call(base + '/resources/resolve?id=' + ref.id)).status, 404, 'the recipient gained no access to the original')
    }
    pass('sent once through SMTP; the copies match fresh provider exports and the recipient gained no access to any original')

    // Bob receives the copies and saves one into Files twice.
    await connectMailbox(bob.tab, 'Bob Member', 'bob@example.test', 'bob-secret')
    await bob.tab.locator('.mail-row', {hasText: SUBJECT}).first().waitFor({timeout: 120000})
    await bob.tab.locator('.mail-row', {hasText: SUBJECT}).first().click()
    for (const status of ['Saved to My files.', 'Saved to My files as Quarterly plan (1).fpdoc (a file with that name already exists).']) {
      await bob.tab.getByRole('button', {name: 'Save Quarterly plan.fpdoc to Files'}).click()
      await bob.tab.getByRole('dialog', {name: 'Save to Files'}).getByRole('button', {name: 'Save in My files'}).click()
      await bob.tab.getByRole('status').getByText(status).waitFor({timeout: 60000})
    }
    const saved = (await bob.ok(files + '/resources?parent=root&kinds=file')).items.filter(i => i.name.startsWith('Quarterly plan'))
    assert.deepEqual(saved.map(i => i.name).sort(), ['Quarterly plan (1).fpdoc', 'Quarterly plan.fpdoc'])
    for (const item of saved) {
      const parts = []
      for (let seq = 0, chunks = 1; seq < chunks; seq++) {
        const part = await bob.ok(`${files}/content/chunk?id=${item.reference.id}&seq=${seq}`)
        chunks = part.chunks
        parts.push(Buffer.from(part.data, 'base64'))
      }
      assert.equal(sha256(Buffer.concat(parts)), prepared['Quarterly plan.fpdoc'])
    }
    pass('the recipient saved a received Office copy into Files with an identical SHA-256; the second save was numbered')

    // A Files folder shared with Bob holds links to resources he cannot open: no titles anywhere.
    const folder = await alice.ok(files + '/folders', {method: 'POST', body: {parent: 'root', name: 'Team references'}})
    for (const [name, target] of [['Linked document', doc], ['Linked spreadsheet', bigBook], ['Linked presentation', deck]]) {
      await alice.ok(files + '/links', {method: 'POST', body: {parent: folder.id, name, target}})
    }
    await alice.ok(files + '/shares?id=' + folder.id, {method: 'POST', body: {granteeId: memberAccount.actor, role: 'viewer'}})
    const titles = ['Quarterly plan', 'Big budget', 'Roadmap']
    const folderView = async () => {
      await bob.tab.goto(app('files') + '/folder/' + folder.id)
      await bob.tab.getByRole('list', {name: 'Items', exact: true}).waitFor()
      await bob.tab.locator('.files-body[aria-busy=false]').waitFor()
    }
    const row = name => bob.tab.getByRole('list', {name: 'Items', exact: true}).locator('li', {hasText: name})
    const noTitles = async label => {
      const text = await bob.tab.locator('body').innerText()
      for (const title of titles) assert.ok(!text.includes(title), `${label}: ${title} disclosed`)
      for (const title of titles) assert.deepEqual((await bob.ok(files + '/resources/search?kinds=link&q=' + encodeURIComponent(title))).items, [], `${label}: search`)
    }
    await folderView()
    for (const name of ['Linked document', 'Linked spreadsheet', 'Linked presentation']) await row(name).getByText('Not available').waitFor()
    await noTitles('before any grant')
    await bob.tab.screenshot({path: `${shots}/office-02-unavailable-links.png`})
    pass('a shared folder showed Bob only neutral aliases marked Not available for resources he cannot open; listing, search and page text disclosed no title')

    // Individual grant: the title appears; revoking it during Bob's transfer refuses the copy and hides the title again.
    await alice.ok(docs + '/sharing/' + doc.id, {method: 'PUT', headers: idempotent(), body: {recipient: memberAccount.actor, role: 'viewer'}})
    await folderView()
    await row('Quarterly plan').waitFor()
    await bob.tab.goto(app('mail'))
    await bob.tab.getByRole('button', {name: 'New message'}).click()
    const draft = bob.tab.getByRole('dialog', {name: 'New message'})
    await draft.getByPlaceholder('Subject').fill('Withdrawn copies')
    await draft.getByText(/^Saved /).waitFor({timeout: 15000})
    await draft.getByRole('button', {name: 'Attach from Files'}).click()
    picker = bob.tab.getByRole('dialog', {name: 'Attach from Files'})
    await picker.getByRole('tab', {name: 'Shared with me'}).click()
    await picker.getByRole('button', {name: /Team references/}).click()
    await picker.locator('.mail-files-entry', {hasText: 'Linked presentation'}).getByText('Not available').waitFor()
    await picker.getByRole('checkbox', {name: 'Attach a copy of Quarterly plan'}).check()
    const revoke = await pausedAt(bob.tab, '**' + docs + '/export/chunk*', url => url.searchParams.get('seq') === '0', () =>
      alice.ok(docs + '/sharing/' + doc.id, {method: 'PUT', headers: idempotent(), body: {recipient: memberAccount.actor, role: 'revoked'}}))
    await picker.getByRole('button', {name: 'Attach 1'}).click()
    await revoke.done()
    await draft.getByRole('alert').getByText('Quarterly plan.fpdoc is no longer available to you.').waitFor({timeout: 30000})
    assert.equal(await draft.getByRole('list', {name: 'Attachments'}).locator('li').count(), 0)
    assert.equal((await bob.call(docs + '/resources/resolve?id=' + doc.id)).status, 404)
    pass('revoking Bob’s individual grant while his copy was being prepared refused the next chunk; Mail kept nothing')

    // Group grant on the two-chunk workbook: withdrawing membership between chunks refuses the rest.
    await alice.ok(sheets + '/workbooks?id=' + bigBook.id + '&operation=sharing', {method: 'PUT', headers: idempotent(), body: {groupId: 'office-team', role: 'viewer'}})
    await draft.getByRole('button', {name: 'Attach from Files'}).click()
    picker = bob.tab.getByRole('dialog', {name: 'Attach from Files'})
    await picker.getByRole('tab', {name: 'Shared with me'}).click()
    await picker.getByRole('button', {name: /Team references/}).click()
    await picker.getByRole('checkbox', {name: 'Attach a copy of Big budget'}).check()
    const withdraw = await pausedAt(bob.tab, '**' + sheets + '/export/chunk*', url => url.searchParams.get('seq') === '1', () => signal('withdraw-group'))
    await picker.getByRole('button', {name: 'Attach 1'}).click()
    await withdraw.done()
    await draft.getByRole('alert').getByText('Big budget.json is no longer available to you.').waitFor({timeout: 60000})
    assert.equal(await draft.getByRole('list', {name: 'Attachments'}).locator('li').count(), 0)
    assert.equal((await bob.call(sheets + '/resources/resolve?id=' + bigBook.id)).status, 404)
    await draft.getByRole('button', {name: 'Discard draft'}).click()
    await draft.getByRole('button', {name: 'Discard', exact: true}).click()
    pass('withdrawing Bob’s office-team membership after the first chunk of a group-shared workbook refused the second chunk; Mail kept nothing')

    // After both withdrawals, in-page navigation and fresh loads show only aliases again.
    await bob.tab.goto(app('files'))
    await bob.tab.getByRole('navigation', {name: 'File views'}).getByRole('button', {name: 'Shared with me'}).click()
    await bob.tab.getByRole('list', {name: 'Items', exact: true}).locator('li', {hasText: 'Team references'}).locator('.files-open').click()
    for (const name of ['Linked document', 'Linked spreadsheet', 'Linked presentation']) await row(name).getByText('Not available').waitFor()
    await noTitles('after withdrawal (in-page navigation)')
    await folderView()
    await noTitles('after withdrawal (fresh load)')
    pass('after individual and group withdrawal, listings, search and in-page navigation showed only neutral aliases without any provider title')

    // Cross-organization: references and providers are bound to their organization.
    const link = (await alice.ok(files + '/resources?parent=' + folder.id + '&kinds=link')).items[0]
    for (const [who, label] of [[alice, 'a member of both organizations'], [bob, 'a non-member']]) {
      for (const path of [docs + '/resources/resolve?id=' + doc.id, files + '/resources/resolve?id=' + link.reference.id,
                          files + '/content/chunk?id=' + link.reference.id + '&seq=0']) {
        const result = await who.call(path, {organization: 'elsewhere'})
        assert.ok([401, 403, 404].includes(result.status), `${label} ${path} -> ${result.status}`)
        assert.equal(result.body?.title, undefined)
        assert.equal(result.body?.name, undefined)
      }
    }
    const linkContent = await alice.call(files + '/content/chunk?id=' + link.reference.id + '&seq=0')
    assert.deepEqual([linkContent.status, linkContent.body?.code], [404, 'NOT_FOUND'])
    pass('requests naming another organization were denied without metadata, and link content is NOT_FOUND in the link’s own organization')

    for (const who of [alice, bob]) await who.finish()
    assert.deepEqual(failures, [], 'no page errors')
    assert.deepEqual(external, [], 'the browser contacted only the Shell')
    pass('no page errors, external requests or CSP violations for either member')
  } else throw new Error('Use members or office')
} catch (error) {
  for (const page of browser.contexts().flatMap(c => c.pages())) {
    await page.screenshot({path: `${shots}/office-failure-${browser.contexts().indexOf(page.context())}.png`}).catch(() => {})
    console.log('DIAGNOSTIC url', page.url(), 'text', JSON.stringify((await page.locator('body').innerText().catch(() => '')).slice(0, 1500)))
  }
  console.log('DIAGNOSTIC errors', JSON.stringify(failures), 'external', JSON.stringify(external))
  throw error
} finally {
  await browser.close()
}
