// Run by tests/installed.sh in the platform's browser test image: PRD 0067's settings pages, diagnosis and check of a
// sender through the installed platform's own Shells and Gateways. Phases, in order:
//   members   the first administrator enrolls and adds a second account to the organization and to `members`; that
//             member connects a mailbox, blocks a sender, and has a rule and a private signature
//   levels    the administrator sets the server's and the organization's lists on the Shell's settings pages
//   diagnose  the administrator views the member's settings and checks senders in the Shell, and requests that must be
//             refused are refused
//   denied    the same administrator without platform.settings.diagnose (tests/installed.sh withdrew it)
//   outage    the permission is back and Audit is stopped: nothing is answered
//   again     Audit runs again: the next check is answered and recorded
//   seen      the member sees every view, in the account and in Mail
//   pages     with a second organization on the server: the Organization settings page, the member's Personal settings
//             page and Mail's own screen show and store the same values
// /state/answered counts the views that were answered; tests/installed.sh compares it with Audit's own records.
import assert from 'node:assert/strict'
import {createHmac, randomUUID} from 'node:crypto'
import {readFile, writeFile} from 'node:fs/promises'
import {chromium} from 'playwright-core'

const origin = process.env.FP_APP_ORIGIN
const admin = process.env.FP_ADMIN_ORIGIN
const organization = process.env.FP_ORGANIZATION
const mail = 'org.fuzzypeanut.mail'
const setting = name => `${mail}.${name}`
const PRIVATE = 'SYNTHETIC-PRIVATE-SIGNATURE'
const MAILBOX = 'alice@example.test'
const phase = process.argv[2]
const pass = text => console.log('PASS ' + text)
const stored = async name => JSON.parse(await readFile(`/state/${name}.json`, 'utf8'))
const store = (name, value) => writeFile(`/state/${name}.json`, JSON.stringify(value), {mode: 0o600})

function totp(input) {
  const alphabet = 'ABCDEFGHIJKLMNOPQRSTUVWXYZ234567'
  const bits = input.toUpperCase().replace(/[^A-Z2-7]/g, '').split('').map(c => alphabet.indexOf(c).toString(2).padStart(5, '0')).join('')
  const secret = Buffer.from((bits.match(/.{8}/g) || []).map(value => parseInt(value, 2)))
  const time = Buffer.alloc(8)
  time.writeBigUInt64BE(BigInt(Math.floor(Date.now() / 30_000)))
  const hash = createHmac('sha1', secret).update(time).digest()
  return String((hash.readUInt32BE(hash[19] & 15) & 0x7fffffff) % 1_000_000).padStart(6, '0')
}
// Each code is accepted once across both Shells: wait for the next interval.
async function freshCode(key) {
  await new Promise(resolve => setTimeout(resolve, 30_000 - Date.now() % 30_000 + 500))
  return totp(key)
}

const browser = await chromium.launch({args: ['--no-sandbox']})
const failures = []
const contexts = {}
async function open(who, start) {
  const context = contexts[who] ??= await browser.newContext({ignoreHTTPSErrors: true, viewport: {width: 1440, height: 1000},
    reducedMotion: 'reduce', storageState: phase === 'members' ? undefined : `/state/session-${who}.json`})
  const page = await context.newPage()
  page.setDefaultTimeout(30000)
  page.on('pageerror', error => failures.push(error.message))
  if (start) await page.goto(start)
  return page
}
async function login(who, at, {login, password, key}) {
  const response = await contexts[who].request.post(at + '/api/v1/auth/local/login', {headers: {Origin: at},
    data: {login, password, code: await freshCode(key)}})
  assert.equal(response.status(), 200, await response.text())
  return (await response.json()).actorId
}
async function enroll(page, token, login) {
  const password = 'Installed settings ' + randomUUID()
  await page.goto(admin)
  await page.getByRole('button', {name: 'Use an enrollment invitation'}).click()
  await page.getByLabel('Invitation code', {exact: true}).fill(token)
  await page.getByRole('button', {name: 'Open invitation'}).click()
  await page.getByText('Enter the setup key manually', {exact: true}).click()
  const key = await page.getByLabel('Authenticator setup key').inputValue()
  await page.getByLabel('Choose a sign-in name').fill(login)
  await page.getByLabel('Choose a password').fill(password)
  if (Date.now() % 30000 > 27000) await new Promise(resolve => setTimeout(resolve, 3500))
  await page.getByLabel('Authenticator verification code').fill(totp(key))
  await page.getByRole('checkbox', {name: 'I saved the recovery codes'}).check()
  await page.getByRole('button', {name: 'Finish enrollment'}).click()
  await page.getByText('Enrollment complete.', {exact: false}).waitFor()
  return {login, password, key}
}
const nav = (page, name) => page.getByRole('navigation', {name: 'Workspace'}).getByRole('button', {name, exact: true}).click()

// One request to the administrative Gateway, as the page sends it.
async function ask(who, method, path, data, {at = admin, org = organization} = {}) {
  const response = await contexts[who].request.fetch(at + '/api/v1/admin/' + path,
    {method, data, headers: {Origin: at, 'X-FP-Organization': org}})
  return {status: response.status(), text: await response.text()}
}
const diagnosisOf = member => `application-diagnosis/${member}/${mail}`
const senderCheck = member => `${diagnosisOf(member)}/${setting('blocked-senders')}`
const inputs = (sender, more = {}) => ({inputs: {mailbox: MAILBOX, sender, ...more}})

// The Gateway gives each application's check two seconds. On a loaded host one can take longer, and then the page says
// that the list is not complete and offers to read it again, which is what a person would do.
async function offered(section, wanted, again) {
  for (let attempt = 0; attempt < 10; attempt++) {
    const reload = section.getByRole('button', {name: again, exact: true})
    await wanted.or(reload).first().waitFor({state: 'attached'})
    if (await wanted.count()) return
    console.log(`NOTE the page offered "${again}"`)
    await reload.click()
    await new Promise(resolve => setTimeout(resolve, 3000))
  }
  assert.fail(`${again} did not help`)
}

// The application's page of one level, on the Shell's settings page. With one organization, the Server settings page also has
// the organization's, as defaults; with several, the Organization settings page has them ('page').
async function level(page, name) {
  const section = page.getByRole('region', {name: name === 'organization' ? 'Workspace application defaults' : 'Application settings', exact: true})
  const button = section.getByRole('button', {name: name === 'organization' ? 'Mail defaults' : 'Mail settings', exact: true})
  await offered(section, button, 'Reload application list')
  await button.click()
  const dialog = page.getByRole('dialog', {name: name === 'organization' ? 'Mail defaults' : 'Mail settings', exact: true})
  const choose = value => dialog.getByRole('combobox', {name: 'Setting', exact: true}).selectOption({label: value})
  await dialog.getByRole('button', {name: 'Save application setting'}).waitFor()
  return {dialog, choose,
    save: async (title, entries) => {
      await choose(title)
      await dialog.getByRole('textbox', {name: title, exact: true}).fill(entries.join('\n'))
      await dialog.getByRole('button', {name: 'Save application setting'}).click()
      await dialog.getByText('Application setting saved.', {exact: true}).waitFor()
    },
    close: () => dialog.getByRole('button', {name: 'Close', exact: true}).click()}
}
async function memberSettings(page, member) {
  await nav(page, 'Server settings')
  const section = page.getByRole('region', {name: 'Member settings', exact: true})
  await offered(section, section.getByLabel('Member account ID'), 'Reload applications')
  await section.getByLabel('Member account ID').fill(member)
  await section.getByRole('combobox', {name: 'Application', exact: true}).selectOption({label: 'Mail'})
  await section.getByRole('button', {name: 'View settings'}).click()
  return section
}

try {
  if (phase === 'members') {
    const page = await open('admin')
    const account = await enroll(page, (await readFile('/state/enrollment-invitation', 'utf8')).trim(), 'installed-administrator')
    const actorId = await login('admin', admin, account)
    await login('admin', origin, account)
    await page.goto(admin)
    await nav(page, 'Manage accounts')
    await page.getByRole('textbox', {name: 'Account display name'}).fill('Alice Member')
    const creation = page.waitForResponse(r => r.url().endsWith('/api/v1/admin/accounts') && r.request().method() === 'POST')
    await page.getByRole('button', {name: 'Create account', exact: true}).click()
    const {accountId: member} = await (await creation).json()
    await page.getByRole('button', {name: 'Look up account'}).click()
    await page.getByRole('button', {name: 'Issue enrollment invitation'}).click()
    const invitation = page.getByRole('textbox', {name: 'Enrollment invitation code'})
    await invitation.waitFor()
    const theirs = await open('member')
    const second = await enroll(theirs, await invitation.inputValue(), 'installed-member')
    await login('member', origin, second)
    await login('member', admin, second)
    await nav(page, 'Membership')
    await page.getByLabel('Account ID to add').fill(member)
    await page.getByRole('button', {name: 'Add membership', exact: true}).click()
    await page.getByText('Membership added.', {exact: true}).waitFor()
    await nav(page, 'Groups')
    await page.getByRole('combobox', {name: 'Group', exact: true}).selectOption('members')
    await page.getByLabel('Organization member account ID').fill(member)
    await page.getByLabel('Membership change').selectOption({label: 'Add to group'})
    await page.getByRole('button', {name: 'Update membership'}).click()
    await page.getByText('Added the account to the group.').waitFor()

    const call = async (method, path, data, expected = [200, 201], headers = {}) => {
      const response = await contexts.member.request.fetch(`${origin}/api/v1/plugins/${mail}${path}`, {method, data,
        headers: {Origin: origin, 'X-FP-Organization': organization, ...(method === 'GET' ? {} : {'Idempotency-Key': randomUUID()}), ...headers}})
      if (response.status() === 422 && expected.includes(422)) return undefined
      assert.ok(expected.includes(response.status()), `${method} ${path}: ${response.status()} ${await response.text()}`)
      return response.json()
    }
    let box
    for (let attempt = 0; !box && attempt < 20; attempt++) {
      box = await call('POST', '/accounts', {displayName: 'Alice', email: MAILBOX, provider: 'household', username: MAILBOX,
        password: process.env.FP_TEST_MAIL_PASSWORD}, [201, 422])
      if (!box) await new Promise(resolve => setTimeout(resolve, 3000))
    }
    assert.ok(box, 'the mailbox could not be connected')
    let folder
    for (let attempt = 0; !folder && attempt < 40; attempt++) {
      if ((await call('GET', `/folders?account=${box.id}`)).items.length) folder = await call('POST', '/folders', {account: box.id, name: 'Clubs'})
      else await new Promise(resolve => setTimeout(resolve, 1500))
    }
    assert.ok(folder, 'the mailbox has no folders')
    const rules = await call('GET', `/rules?account=${box.id}`)
    await call('PUT', `/rules?account=${box.id}`, {rules: [{id: randomUUID(), name: 'Club mail', matching: 'any',
      conditions: [{field: 'from', op: 'is', value: 'club@fine.test'}], actions: {folder: folder.id}}]}, [200], {'If-Match': `"${rules.revision}"`})
    const own = await call('GET', '/settings/personal')
    await call('PUT', '/settings/personal', {requestId: randomUUID(), revision: own.revision, values: {[setting('blocked-senders')]: ['personal.test']}})
    const preferences = await call('GET', '/preferences')
    await call('PUT', '/preferences', {...preferences.value, signatures: [{id: randomUUID(), name: PRIVATE, text: PRIVATE}]},
      [200], {'If-Match': `"${preferences.revision}"`})
    await store('people', {member, actorId})
    await store('answered', 0)
    await contexts.admin.storageState({path: '/state/session-admin.json'})
    await contexts.member.storageState({path: '/state/session-member.json'})
    pass('a second member, added in the Administrative Shell, connected a mailbox and has a blocked sender, a rule and a private signature')
  }

  const {member, actorId} = await stored('people')
  let answered = await stored('answered')

  if (phase === 'levels') {
    const page = await open('admin', admin)
    await nav(page, 'Server settings')
    const server = await level(page, 'server')
    await server.choose('Blocked senders')
    await server.dialog.getByText('if no mail domain is set, they have no effect', {exact: false}).waitFor()
    await server.save('Blocked senders', ['server.test', 'both.test'])
    await page.screenshot({path: '/evidence/1-server.png'})
    await server.close()
    const early = await ask('admin', 'POST', senderCheck(member), inputs('a@server.test'))
    assert.equal(early.status, 200, early.text)
    assert.match(JSON.parse(early.text).result, /^No blocked sender matches/)
    answered++
    const again = await level(page, 'server')
    await again.save('Mail domains', ['example.test'])
    await again.close()
    pass('the Server settings page says that the list has no effect without a mail domain, and it had none until the domain was saved there (B-4)')

    const defaults = await level(page, 'organization')
    await defaults.choose('Blocked senders')
    await defaults.dialog.getByText('Server entries (2)', {exact: true}).click()
    assert.equal((await defaults.dialog.locator('pre').innerText()).trim(), 'server.test\nboth.test')
    assert.equal(await defaults.dialog.getByRole('textbox', {name: 'Blocked senders', exact: true}).inputValue(), '', 'the server entries are not in the editable list')
    await defaults.save('Blocked senders', ['org.test', 'both.test'])
    await defaults.dialog.getByText('Server entries (2)', {exact: true}).waitFor()
    await page.screenshot({path: '/evidence/2-organization.png'})
    await defaults.dialog.getByRole('button', {name: 'Clear application setting'}).click()
    await defaults.dialog.getByText('Application setting saved.', {exact: true}).waitFor()
    await defaults.dialog.getByText('Server entries (2)', {exact: true}).waitFor()
    await defaults.save('Blocked senders', ['org.test'])
    await defaults.close()
    const kept = JSON.parse((await ask('admin', 'GET', `application-settings/server/${mail}`)).text).snapshot.values
    assert.deepEqual(kept[setting('blocked-senders')], ['server.test', 'both.test'])
    pass('the organization page shows the server entries read-only beside its own list, and clearing its own list left them in force (B-3)')
  }

  if (phase === 'diagnose') {
    const page = await open('admin', admin)
    const read = page.waitForResponse(r => r.url().endsWith('/api/v1/admin/' + diagnosisOf(member)))
    const section = await memberSettings(page, member)
    const body = await (await read).text()
    answered++
    const report = section.getByRole('region', {name: 'Effective settings', exact: true})
    const choose = title => report.getByRole('combobox', {name: 'Setting', exact: true}).selectOption({label: title})
    await choose('Blocked senders')
    for (const [name, entries] of [['Server', 'server.test\nboth.test'], ['Organization', 'org.test'], ['Personal', 'personal.test']]) {
      const group = report.locator('details').filter({hasText: `${name} entries (`})
      await group.locator('summary').click()
      assert.equal((await group.locator('pre').innerText()).trim(), entries, name)
    }
    await page.screenshot({path: '/evidence/3-diagnosis.png'})
    await choose('Signatures')
    await report.getByText('Private value set.', {exact: true}).waitFor()
    await choose('Templates')
    await report.getByText('No private value set.', {exact: true}).waitFor()
    assert.ok(!body.includes(PRIVATE) && !(await page.content()).includes(PRIVATE), 'a private value reached the administrator')
    assert.deepEqual(JSON.parse(body).diagnosis.values[setting('signatures')], {private: true, set: true})
    pass('Member settings showed each blocked sender with its level, and of signatures and templates only whether they are set')

    await choose('Blocked senders')
    const form = report.getByRole('region', {name: 'Check a sender', exact: true})
    const check = async (sender, expected, {mailbox = MAILBOX, name = ''} = {}) => {
      await form.getByLabel('The member\'s mailbox address').fill(mailbox)
      await form.getByLabel('Sender\'s address').fill(sender)
      await form.getByLabel('Sender\'s name (optional)').fill(name)
      await form.getByRole('button', {name: 'Run check'}).click()
      const status = form.getByRole('status').filter({hasNotText: 'Checking…'})
      await status.waitFor()
      answered++
      const text = await status.innerText()
      for (const part of [expected].flat()) assert.match(text, part, sender)
      return text
    }
    const blocked = /This sender is blocked: new mail is moved to Junk when it arrives\. It is not refused\./
    for (const [sender, name] of [['a@server.test', 'Server'], ['b@org.test', 'Organization'], ['c@personal.test', 'Personal']]) {
      const text = await check(sender, [blocked, new RegExp(`Blocked entry: ${sender.split('@')[1]} · ${name}\\s*· Added `)])
      if (name === 'Server') await page.screenshot({path: '/evidence/4-sender.png'})
      assert.match(text, /The member's rules do not run on mail from a blocked sender\./)
    }
    await check('club@fine.test', [/the member's rules move the message/, /The rule “Club mail” moves it to the folder “Clubs”\./])
    await check('someone@fine.test', [/can't be told from what was entered/, /It depends on the rule “Club mail” and on the sender name\./])
    await check('someone@fine.test', /the member's rules do not move the message/, {name: 'Someone'})
    const unknown = await check('a@server.test', /The member owns no mailbox with this address\./, {mailbox: 'nobody@example.test'})
    assert.ok(!unknown.includes('Blocked entry'), unknown)
    pass('the check of a sender in the Shell named the entry, its level and when it was added for all three levels, the rule and its folder, what is missing to tell, no match, and an unknown mailbox as an ordinary answer')

    // Refused before anything is answered, so none of these may leave a record.
    await open('member')
    const good = inputs('a@server.test')
    for (const [what, expected, got] of [
      ['a member without the permission, a diagnosis', 403, await ask('member', 'GET', diagnosisOf(member))],
      ['a member without the permission, a check', 403, await ask('member', 'POST', senderCheck(member), good)],
      ['an account that is no member', 403, await ask('admin', 'POST', senderCheck(randomUUID()), good)],
      ['an organization that does not exist', 403, await ask('admin', 'POST', senderCheck(member), good, {org: 'elsewhere'})],
      ['the workspace origin', 404, await ask('admin', 'POST', senderCheck(member), good, {at: origin})],
      ['a setting without a check', 403, await ask('admin', 'POST', `${diagnosisOf(member)}/${setting('domains')}`, good)],
      ['a private setting', 403, await ask('admin', 'POST', `${diagnosisOf(member)}/${setting('signatures')}`, good)],
      ['an undeclared input', 400, await ask('admin', 'POST', senderCheck(member), inputs('a@server.test', {subject: 'x'}))],
      ['no sender', 400, await ask('admin', 'POST', senderCheck(member), {inputs: {mailbox: MAILBOX}})],
      ['a sender that is no address', 400, await ask('admin', 'POST', senderCheck(member), inputs('no address'))],
    ]) {
      assert.equal(got.status, expected, `${what}: ${got.status} ${got.text}`)
      assert.ok(!/Blocked entry|server\.test|personal\.test/.test(got.text), `${what}: ${got.text}`)
    }
    const direct = await contexts.member.request.post(`${origin}/api/v1/plugins/${mail}/settings/diagnosis/${member}/test/${setting('blocked-senders')}`,
      {data: good, headers: {Origin: origin, 'X-FP-Organization': organization, 'Idempotency-Key': randomUUID()}})
    assert.ok([403, 404].includes(direct.status()), `Mail's own route through the workspace Gateway: ${direct.status()}`)
    pass('ten requests without the permission, for no member, from an unknown organization or another origin, for a setting without a check or with other inputs were refused without an answer, and so was the member on the workspace origin')
  }

  if (phase === 'denied' || phase === 'outage') {
    const page = await open('admin', admin)
    if (phase === 'denied') {
      await nav(page, 'Server settings')
      await page.getByRole('region', {name: 'Application settings', exact: true}).waitFor()
      await page.waitForTimeout(3000)
      assert.equal(await page.getByRole('region', {name: 'Member settings', exact: true}).count(), 0)
    } else {
      const section = await memberSettings(page, member)
      await section.getByText('Settings unavailable. Check the account ID, selected workspace and your access.').waitFor()
      assert.equal(await section.getByRole('region', {name: 'Effective settings', exact: true}).count(), 0)
    }
    for (const got of [await ask('admin', 'GET', diagnosisOf(member)), await ask('admin', 'POST', senderCheck(member), inputs('a@server.test')),
      await ask('admin', 'POST', senderCheck(member), inputs('a@server.test', {mailbox: 'nobody@example.test'}))]) {
      assert.equal(got.status, phase === 'denied' ? 403 : 503, got.text)
      assert.ok(!/server\.test|personal\.test|mailbox/.test(got.text), got.text)
    }
    pass(phase === 'denied' ? 'without platform.settings.diagnose the Shell offers no Member settings, and a diagnosis and a check were refused'
      : 'with Audit stopped neither a diagnosis nor a check was answered, for a known or an unknown mailbox')
  }

  if (phase === 'again') {
    await open('admin')
    const got = await ask('admin', 'POST', senderCheck(member), inputs('a@server.test'))
    assert.equal(got.status, 200, got.text)
    assert.match(JSON.parse(got.text).result, /^This sender is blocked/)
    answered++
    pass('with Audit running again the next check of a sender was answered')
  }

  if (phase === 'seen') {
    const page = await open('member', origin)
    await page.getByRole('button', {name: 'Account', exact: true}).first().click()
    const access = page.getByRole('region', {name: 'Settings access', exact: true})
    await access.getByRole('button', {name: 'View settings access'}).click()
    const items = access.getByRole('listitem')
    await items.first().waitFor()
    assert.equal(await items.count(), answered, 'Settings access lists every answered view and no other')
    for (const text of await items.allInnerTexts()) assert.ok(text.includes(actorId) && text.includes(mail), text)
    await page.screenshot({path: '/evidence/5-access.png'})
    await page.goto(`${origin}/apps/${organization}/${mail}`)
    await page.getByRole('button', {name: 'Mail settings'}).click()
    const views = page.getByRole('list', {name: 'Views of your settings'}).getByRole('listitem')
    await views.first().waitFor()
    const texts = await views.allInnerTexts()
    assert.ok(texts.length >= answered && texts.every(text => text.startsWith(`Administrator ${actorId} `)), texts.join('\n'))
    assert.ok(texts.some(text => text.includes('viewed your Mail settings')) && texts.some(text => text.includes('checked a sender')))
    await page.screenshot({path: '/evidence/6-mail.png'})
    pass(`the member saw all ${answered} answered views under Settings access, with the administrator and the application, and in Mail's own settings (B-10)`)
  }

  // Platform PRD 0066 S-6. There are two organizations now, so the organization's settings have a page of their own.
  if (phase === 'pages') {
    const notifications = 'New-mail notifications'
    const administration = await open('admin', admin)
    const choice = administration.getByRole('navigation', {name: 'Workspace'}).getByRole('combobox', {name: 'Organization'})
    await choice.waitFor()
    await choice.selectOption(organization)
    await nav(administration, 'Organization settings')
    await administration.getByRole('heading', {name: 'Organization settings', exact: true}).waitFor()
    const defaults = await level(administration, 'page')
    await defaults.choose('Blocked senders')
    await defaults.dialog.getByText('Server entries (2)', {exact: true}).waitFor()
    assert.equal(await defaults.dialog.getByRole('textbox', {name: 'Blocked senders', exact: true}).inputValue(), 'org.test')
    await defaults.save('Blocked senders', ['org.test', 'team.test'])
    await defaults.choose(notifications)
    await defaults.dialog.getByRole('combobox', {name: notifications, exact: true}).selectOption({label: 'Off'})
    await defaults.dialog.getByLabel('Lock this setting for lower levels').check()
    await defaults.dialog.getByRole('button', {name: 'Save application setting'}).click()
    await defaults.dialog.getByText('Application setting saved.', {exact: true}).waitFor()
    await administration.screenshot({path: '/evidence/7-organization-page.png'})
    pass('the Organization settings page showed what the organization had stored for Mail, and stored a change of a list and a locked default there')

    // The member's page in the account area, and Mail's own screen, in turns: each shows what the other stored.
    const page = await open('member', origin)
    const personal = async () => {
      await page.goto(origin)
      await page.getByRole('button', {name: 'Account', exact: true}).first().click()
      await page.getByRole('heading', {name: 'Personal settings', exact: true}).waitFor()
      await page.getByRole('region', {name: 'Application settings', exact: true}).getByRole('button', {name: 'Mail settings', exact: true}).click()
      const dialog = page.getByRole('dialog', {name: 'Mail settings', exact: true})
      const setting = dialog.getByRole('combobox', {name: 'Setting', exact: true})
      await setting.waitFor()
      return {dialog, choose: label => setting.selectOption({label})}
    }
    const own = async () => {
      await page.goto(`${origin}/apps/${organization}/${mail}`)
      await page.getByRole('button', {name: 'Mail settings'}).click()
      const list = page.getByRole('list', {name: 'Your blocked senders'})
      await list.getByRole('listitem').first().waitFor()
      return {list, senders: () => list.locator('li > span').allInnerTexts()}
    }
    const first = await personal()
    await first.choose('Blocked senders')
    const box = first.dialog.getByRole('textbox', {name: 'Blocked senders', exact: true})
    assert.equal(await box.inputValue(), 'personal.test')
    for (const [name, entries] of [['Server', 'server.test\nboth.test'], ['Organization', 'org.test\nteam.test'], ['Personal', 'personal.test']]) {
      const group = first.dialog.locator('details').filter({hasText: `${name} entries (`})
      await group.locator('summary').click()
      assert.equal((await group.locator('pre').innerText()).trim(), entries, name)
    }
    await box.fill('personal.test\npages.test')
    await first.dialog.getByRole('button', {name: 'Save personal setting'}).click()
    await first.dialog.getByText('Personal setting saved.', {exact: true}).waitFor()
    await first.choose(notifications)
    await first.dialog.getByText('Locked by Organization. Your personal choice is preserved.', {exact: true}).waitFor()
    await page.screenshot({path: '/evidence/8-personal-page.png'})

    const screen = await own()
    assert.deepEqual(await screen.senders(), ['personal.test', 'pages.test'], 'Mail shows what the Personal settings page stored')
    const notify = page.getByRole('checkbox', {name: /^Notify me about new Inbox mail/})
    assert.ok(await notify.isDisabled() && !await notify.isChecked(), 'the locked default applies in Mail')
    await page.getByText('Your administrator has set this.', {exact: true}).waitFor()
    await page.getByLabel('Address or domain to block').fill('own.test')
    await page.getByRole('button', {name: 'Block', exact: true}).click()
    await screen.list.getByText('own.test', {exact: true}).waitFor()
    await screen.list.getByRole('button', {name: 'Remove pages.test', exact: true}).click()
    await screen.list.getByText('pages.test', {exact: true}).waitFor({state: 'detached'})
    await page.screenshot({path: '/evidence/9-mail-screen.png'})

    const second = await personal()
    await second.choose('Blocked senders')
    const shown = second.dialog.getByRole('textbox', {name: 'Blocked senders', exact: true})
    await shown.waitFor()
    assert.equal(await shown.inputValue(), 'personal.test\nown.test', 'the Personal settings page shows what Mail stored')
    pass("the Personal settings page and Mail's own screen showed and stored the same blocked senders, and both showed the organization's locked choice")
  }

  await store('answered', answered)
  assert.deepEqual(failures, [], 'no page errors')
} finally {
  await browser.close()
}
