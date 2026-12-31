// Chromium verification of the Mail module mounted under the Shell CSP against the real Mail service.
import assert from 'node:assert/strict'
import {createHash} from 'node:crypto'
import {readFile, stat, writeFile} from 'node:fs/promises'
import {chromium} from 'playwright-core'

const origin = 'http://localhost:8080'
const shots = process.env.FP_MAIL_SCREENSHOTS || '/evidence'
const browser = await chromium.launch({args: ['--no-sandbox']})
const failures = []
const external = []
const pass = text => console.log('PASS ' + text)
// Written down when it happens, so that the log shows after which check. The suite fails at its end if there was one.
const pageError = error => { failures.push(error.message); console.log('DIAGNOSTIC page error', error.stack || error.message) }
let current

async function page(viewport) {
  const context = await browser.newContext({viewport, acceptDownloads: true, reducedMotion: 'reduce'})
  const tab = await context.newPage()
  tab.on('pageerror', pageError)
  tab.on('request', request => { if (!request.url().startsWith(origin) && !request.url().startsWith('blob:') && !request.url().startsWith('data:')) external.push(request.url()) })
  await tab.goto(origin + '/')
  await tab.locator('html[data-mounted=true]').waitFor()
  current = tab
  return tab
}
async function wait(check, seconds = 60) {
  for (const deadline = Date.now() + seconds * 1000; Date.now() < deadline; await new Promise(done => setTimeout(done, 500))) if (await check()) return
  throw new Error('Timed out waiting for the mail service')
}
async function csp(tab) { return tab.evaluate(() => window.__csp) }
const row = (tab, subject) => tab.locator('.mail-row', {hasText: subject}).first()
// Scroll the virtualized list until the row is rendered.
async function reveal(tab, subject, seconds = 30) {
  const list = tab.locator('.mail-list')
  const deadline = Date.now() + seconds * 1000
  while (Date.now() < deadline) {
    await list.evaluate(el => { el.scrollTop = 0 })
    for (let i = 0; i < 60; i++) {
      if (await row(tab, subject).count()) return row(tab, subject)
      const end = await list.evaluate(el => { el.scrollBy(0, el.clientHeight * 0.8); return el.scrollTop + el.clientHeight >= el.scrollHeight - 2 })
      await tab.waitForTimeout(60)
      if (end && !await row(tab, subject).count()) break
    }
    await tab.waitForTimeout(1000)
  }
  throw new Error(`Row not found: ${subject}`)
}

try {
  const tab = await page({width: 1440, height: 900})
  await tab.getByRole('heading', {name: 'Bring your email into FuzzyPeanut'}).waitFor()
  await tab.screenshot({path: `${shots}/01-welcome.png`})
  await tab.getByRole('button', {name: 'Connect a mailbox'}).first().click()
  await tab.getByLabel('Your name').fill('Alice Example')
  await tab.getByLabel('Email address').fill('alice@example.test')
  await tab.getByLabel('Password', {exact: true}).fill('alice-secret')
  assert.equal(await tab.getByLabel('Mail server').inputValue(), 'fixture', 'Provider detected from the email domain')
  await tab.getByRole('button', {name: 'Test connection'}).click()
  const results = tab.getByRole('list', {name: 'Connection test results'})
  await results.waitFor()
  await assert.doesNotReject(results.getByText('Connected securely').nth(1).waitFor())
  await tab.screenshot({path: `${shots}/02-account-setup.png`})
  await tab.getByRole('button', {name: 'Connect', exact: true}).click()
  await reveal(tab, 'Plain hello', 120)
  pass('guided account setup tested both servers and connected; Inbox populated from real IMAP')

  const columns = await tab.locator('.mail-app').evaluate(el => getComputedStyle(el).gridTemplateColumns.split(' ').length)
  assert.equal(columns, 4, 'navigation, list, splitter and reader')
  assert.ok(await tab.locator('.mail-row.unread').count() > 0, 'unread indicators')
  await tab.screenshot({path: `${shots}/03-inbox.png`})
  pass('three-pane desktop workspace with unread indicators')

  await (await reveal(tab, 'Rich newsletter')).click()
  await tab.getByRole('heading', {name: 'Rich newsletter'}).waitFor()
  await tab.getByText("Images from the sender's servers are hidden").waitFor()
  const shadow = await tab.locator('.mail-body').first().evaluate(host => ({
    html: host.shadowRoot.innerHTML, bold: host.shadowRoot.querySelector('b')?.textContent,
    color: getComputedStyle(host.shadowRoot.querySelector('p')).color, canvases: host.shadowRoot.querySelectorAll('canvas').length}))
  assert.equal(shadow.bold, 'Alice')
  assert.equal(shadow.color, 'rgb(18, 52, 86)', 'sanitized inline style applied through CSSOM')
  assert.ok(!/script|onclick|tracker\.invalid/i.test(shadow.html), 'no active or remote content')
  assert.equal(shadow.canvases, 2, 'remote and inline images rendered as canvases')
  await tab.waitForFunction(() => !document.querySelector('.mail-body').shadowRoot.querySelectorAll('canvas')[1].classList.contains('pending'))
  await tab.screenshot({path: `${shots}/04-reader-protected.png`})
  const remote = tab.waitForRequest(request => request.url().includes('/remote-image'))
  await tab.getByRole('button', {name: 'Show images'}).click()
  await remote
  assert.deepEqual(external, [], 'the browser never contacted an external server')
  pass('sanitized HTML in an isolated shadow root, inline image drawn, remote images blocked until requested and fetched by Mail')

  await (await reveal(tab, 'Report attached')).click()
  const download = tab.waitForEvent('download')
  await tab.getByRole('button', {name: /report\.bin/}).click()
  const file = await download
  assert.equal(file.suggestedFilename(), 'report.bin')
  assert.equal((await stat(await file.path())).size, 2_600_000)
  pass('attachment downloaded through authorized chunked requests')

  await tab.getByRole('button', {name: 'New message'}).click()
  const compose = tab.getByRole('dialog', {name: 'New message'})
  await compose.getByLabel('To', {exact: true}).fill('Bob Example <bob@example.test>')
  await compose.getByLabel('To', {exact: true}).press('Enter')
  await compose.getByRole('button', {name: 'Cc', exact: true}).click()
  await compose.getByLabel('Cc', {exact: true}).fill('carol@example.test,')
  await compose.getByPlaceholder('Subject').fill('Browser compose')
  const body = compose.getByRole('textbox', {name: 'Message body'})
  await body.click()
  await tab.keyboard.type('Hello from the browser ')
  await tab.keyboard.press('Control+b')
  await tab.keyboard.type('in bold')
  await tab.keyboard.press('Control+b')
  await compose.locator('input[type=file]').setInputFiles({name: 'notes.txt', mimeType: 'text/plain', buffer: Buffer.alloc(300_000, 'n')})
  await compose.getByText('notes.txt').waitFor()
  await tab.waitForFunction(() => !document.querySelector('.mail-uploads progress'))
  await compose.getByText(/^Saved /).waitFor({timeout: 15000})
  await tab.screenshot({path: `${shots}/05-compose.png`})
  await compose.getByRole('button', {name: 'Send', exact: true}).click()
  await tab.locator('.mail-toast', {hasText: 'Sending'}).waitFor()
  await tab.getByRole('button', {name: /^Outbox/}).click()
  await tab.locator('.mail-outbox-row', {hasText: 'Browser compose'}).getByText(/Sent/).waitFor({timeout: 120000})
  pass('rich-text compose with Cc and attachment autosaved, sent after the undo window and reported Sent')

  await tab.getByRole('button', {name: 'New message'}).click()
  await compose.getByLabel('To', {exact: true}).fill('bob@example.test')
  await compose.getByPlaceholder('Subject').fill('Undo me')
  await compose.getByText(/^Saved /).waitFor({timeout: 15000})
  await compose.getByRole('button', {name: 'Send', exact: true}).click()
  await tab.locator('.mail-toast').getByRole('button', {name: 'Undo'}).click()
  await compose.getByPlaceholder('Subject').waitFor()
  assert.equal(await compose.getByPlaceholder('Subject').inputValue(), 'Undo me')
  await compose.getByRole('button', {name: 'Discard draft'}).click()
  await compose.getByRole('button', {name: 'Discard', exact: true}).click()
  await compose.waitFor({state: 'detached'})
  pass('undo send cancelled delivery, reopened the draft, and the draft was discarded')

  await tab.getByRole('button', {name: /Inbox/}).first().click()
  await (await reveal(tab, 'Plain hello')).click()
  await tab.getByRole('heading', {name: 'Plain hello'}).waitFor()
  await tab.locator('.mail-message-actions').getByRole('button', {name: 'Reply', exact: true}).click()
  await compose.getByText('Re: Plain hello').first().waitFor()
  assert.equal(await compose.getByPlaceholder('Subject').inputValue(), 'Re: Plain hello')
  await compose.locator('.mail-chip', {hasText: 'Bob Example'}).waitFor()
  await compose.getByRole('textbox', {name: 'Message body'}).click()
  await tab.keyboard.press('Control+Home')
  await tab.keyboard.type('Thanks, Bob.')
  await tab.keyboard.press('Control+Enter')
  await compose.waitFor({state: 'detached'})
  pass('reply prefilled recipient, subject and quote and sent with Ctrl+Enter')

  // A recipient that was typed but not confirmed. Send runs when the mouse button comes up, a moment after the field lost the focus.
  {
    const to = compose.getByLabel('To', {exact: true}), chip = name => compose.locator('.mail-chip', {hasText: name})
    const press = async button => {
      const box = await button.boundingBox()
      await tab.mouse.move(box.x + box.width / 2, box.y + box.height / 2)
      await tab.mouse.down()
      await tab.waitForTimeout(80)
      await tab.mouse.up()
    }
    const start = async (subject, typed) => {
      await tab.getByRole('button', {name: 'New message'}).click()
      await compose.getByPlaceholder('Subject').fill(subject)
      await to.fill('bob@example.test')
      await to.press('Enter')
      await chip('bob@example.test').waitFor()
      await compose.locator('.mail-save-state', {hasText: /^Saved/}).waitFor()
      await to.click()
      await tab.keyboard.type(typed)
    }
    const send = compose.getByRole('button', {name: 'Send', exact: true}), sending = '**/api/v1/plugins/org.fuzzypeanut.mail/send'
    await start('Browser typed recipient', 'carol@example.test')
    await press(send)
    await compose.waitFor({state: 'detached'})
    const recipients = async subject => (await tab.evaluate(async () => (await fetch('/api/v1/plugins/org.fuzzypeanut.mail/submissions',
      {headers: {'X-FP-Organization': 'org-first'}})).json())).items.filter(s => s.subject === subject).map(s => s.recipients)
    assert.deepEqual(await recipients('Browser typed recipient'), [2], 'sent to the typed recipient too')
    // An address that can't be used stops sending and closing, and stays where the member sees it.
    let sends = 0
    const count = route => { sends++; return route.continue() }
    await tab.route(sending, count)
    await start('Browser typed draft', 'carol')
    await press(send)
    await compose.getByRole('alert').filter({hasText: 'Correct or remove the highlighted address. The message was not sent.'}).waitFor()
    await press(compose.getByRole('button', {name: 'Save and close'}))
    await compose.getByRole('alert').filter({hasText: 'The draft was not closed.'}).waitFor()
    await compose.getByRole('button', {name: 'Remove carol', exact: true}).click()
    assert.equal(sends, 0)
    await tab.unroute(sending, count)
    // The draft has the typed recipient as soon as the window is closed.
    await to.click()
    await tab.keyboard.type('carol@example.test')
    await press(compose.getByRole('button', {name: 'Save and close'}))
    await compose.waitFor({state: 'detached'})
    await tab.getByRole('navigation', {name: 'Mailboxes'}).getByRole('button', {name: /^Drafts/}).first().click()
    await tab.getByRole('button', {name: /Browser typed draft/}).first().click()
    await chip('bob@example.test').waitFor()
    assert.equal(await chip('carol@example.test').count(), 1, 'the closed draft has the typed recipient')
    await compose.getByRole('button', {name: 'Discard draft'}).click()
    await compose.getByRole('button', {name: 'Discard', exact: true}).click()
    await compose.waitFor({state: 'detached'})
    // Closing keeps the window once if the draft could not be saved, or was changed in another window. Send then saves again.
    const saving = '**/api/v1/plugins/org.fuzzypeanut.mail/draft?id=*'
    const answer = (status, code) => route => route.request().method() === 'PUT' ? route.fulfill({status, contentType: 'application/json', body: JSON.stringify({code})}) : route.continue()
    const stale = answer(412, 'STALE_REVISION'), down = answer(503, 'MAIL_UNAVAILABLE')
    await start('Browser saved late', 'carol@example.test')
    await tab.route(saving, stale)
    await press(compose.getByRole('button', {name: 'Save and close'}))
    await compose.getByRole('button', {name: 'Keep my version'}).waitFor()
    await tab.unroute(saving, stale)
    await compose.getByRole('button', {name: 'Keep my version'}).click()
    await compose.locator('.mail-save-state', {hasText: /^Saved/}).waitFor()
    await compose.getByPlaceholder('Subject').fill('Browser saved late again')
    await tab.route(saving, down)
    await press(compose.getByRole('button', {name: 'Save and close'}))
    await compose.getByRole('alert').filter({hasText: 'Mail is temporarily unavailable.'}).waitFor()
    await tab.unroute(saving, down)
    await press(send)
    await compose.waitFor({state: 'detached'})
    assert.deepEqual(await recipients('Browser saved late again'), [2])
    pass('a recipient that was only typed was sent to and saved, an address that can’t be used stopped sending and closing, and a draft that was not saved stayed open')
  }

  // A note to oneself is in Inbox and in Sent, and the conversation shows it once.
  await tab.getByRole('button', {name: 'New message'}).click()
  await compose.getByLabel('To', {exact: true}).fill('alice@example.test')
  await compose.getByPlaceholder('Subject').fill('Browser note to self')
  await compose.getByText(/^Saved /).waitFor({timeout: 15000})
  await compose.getByRole('button', {name: 'Send', exact: true}).click()
  const place = name => tab.getByRole('navigation', {name: 'Mailboxes'}).getByRole('button', {name}).first().click()
  // The second round finds both copies with their content in Mail.
  for (const name of [/^Sent/, /^Inbox/, /^Sent/, /^Inbox/]) {
    await place(name)
    await (await reveal(tab, 'Browser note to self', 120)).click()
    await tab.getByRole('heading', {name: 'Browser note to self'}).waitFor()
    await tab.locator('.mail-reply-bar').waitFor()
    await tab.locator('.mail-message-meta').first().waitFor()
  }
  assert.equal(await tab.locator('.mail-message').count(), 1, 'one message for the two copies')
  // Starred from Sent, the copy in Inbox gets the star, so that Starred lists the note once.
  const starredFromSent = async button => {
    await place(/^Sent/)
    await (await reveal(tab, 'Browser note to self')).click()
    await tab.locator('.mail-reply-bar').waitFor()
    const saved = tab.waitForResponse(response => response.url().endsWith('/messages/flags') && response.ok())
    await tab.getByRole('toolbar', {name: 'Conversation actions'}).getByRole('button', {name: button, exact: true}).click()
    await saved
    await place(/^Starred/)
    await tab.getByRole('heading', {name: 'Starred'}).waitFor()
    return tab.locator('.mail-row', {hasText: 'Browser note to self'})
  }
  const starred = await starredFromSent('Star')
  await starred.first().waitFor()
  assert.equal(await starred.count(), 1, 'the note is under Starred once')
  await (await starredFromSent('Remove star')).waitFor({state: 'detached'})
  const bar = tab.getByRole('toolbar', {name: 'Conversation actions'})
  const threads = '**/api/v1/plugins/org.fuzzypeanut.mail/thread?*', flagging = '**/api/v1/plugins/org.fuzzypeanut.mail/messages/flags'
  const nextFlags = () => tab.waitForResponse(response => response.url().endsWith('/messages/flags') && response.request().postDataJSON().flagged !== undefined)
  // A change that is not saved goes back, in the reader and in the list, with a notice.
  const unsaved = async () => {
    const notice = tab.locator('.mail-toast', {hasText: 'The change could not be saved on the server.'})
    // The notice of an earlier failure goes first, so that this one has to show its own.
    await notice.waitFor({state: 'detached'})
    await tab.route(flagging, route => route.request().postDataJSON().flagged === undefined ? route.continue() : route.fulfill({status: 503, body: ''}))
    const failed = nextFlags()
    const button = bar.locator('button[aria-pressed]'), before = await button.getAttribute('aria-label')
    await button.click()
    assert.equal((await failed).status(), 503)
    await notice.waitFor()
    await bar.getByRole('button', {name: before, exact: true}).waitFor()
    await tab.waitForTimeout(500)
    assert.equal(await button.getAttribute('aria-label'), before, 'a star that was not saved goes back')
    await tab.unroute(flagging)
  }
  // A star on the other copy only: the conversation shows it, whichever copy is opened, and the first click removes it.
  for (const [starredIn, openedIn] of [[/^Sent/, /^Inbox/], [/^Inbox/, /^Sent/]]) {
    await place(starredIn)
    const saved = tab.waitForResponse(response => response.url().endsWith('/messages/flags') && response.ok())
    await (await reveal(tab, 'Browser note to self')).getByRole('button', {name: 'Star', exact: true}).click()
    await saved
    await place(openedIn)
    const loaded = tab.waitForResponse(response => response.url().includes('/thread?') && response.ok())
    await (await reveal(tab, 'Browser note to self')).click()
    await loaded
    const actions = bar
    await actions.getByRole('button', {name: 'Remove star', exact: true}).waitFor()
    await unsaved()
    const removed = tab.waitForRequest(request => request.url().endsWith('/messages/flags') && request.method() === 'POST')
    await actions.getByRole('button', {name: 'Remove star', exact: true}).click()
    const request = (await removed).postDataJSON()
    assert.ok(request.flagged === false && request.ids.length === 2, 'the star is removed from both copies')
    assert.ok((await (await removed).response()).ok())
    await actions.getByRole('button', {name: 'Star', exact: true}).waitFor()
    await place(starredIn)
    await (await reveal(tab, 'Browser note to self')).getByRole('button', {name: 'Star', exact: true}).waitFor()
  }
  pass('a star on the copy in Sent or in Inbox is shown and removed from the conversation of the other copy')
  // The copy in Sent is there already: moving the one in Inbox to Sent leaves it where it is, and says so.
  await place(/^Inbox/)
  await (await reveal(tab, 'Browser note to self')).click()
  await tab.locator('.mail-reply-bar').waitFor()
  await tab.getByRole('toolbar', {name: 'Conversation actions'}).getByRole('button', {name: 'Move to folder'}).click()
  await tab.getByRole('dialog').getByLabel('Folder').selectOption({label: 'Sent'})
  await tab.getByRole('dialog').getByRole('button', {name: 'Move', exact: true}).click()
  await tab.locator('.mail-toast', {hasText: 'Already in Sent. The message you chose stays where it is.'}).waitFor()
  for (const name of [/^Sent/, /^Inbox/]) {
    await place(name)
    await reveal(tab, 'Browser note to self')
    assert.equal(await tab.locator('.mail-row', {hasText: 'Browser note to self'}).count(), 1, 'one copy in each folder')
  }
  pass('a message is not moved to a folder that has a copy of it')
  // Snoozed from Sent, the copy in Inbox waits, and only that one.
  await place(/^Sent/)
  await (await reveal(tab, 'Browser note to self')).click()
  await tab.locator('.mail-reply-bar').waitFor()
  await tab.getByRole('toolbar', {name: 'Conversation actions'}).getByRole('button', {name: 'Snooze'}).click()
  await tab.getByRole('dialog').getByRole('button', {name: 'Tomorrow'}).click()
  await tab.getByRole('dialog').getByRole('button', {name: 'Snooze', exact: true}).click()
  await tab.locator('.mail-toast', {hasText: 'Snoozed until'}).waitFor()
  await place(/^Inbox/)
  await tab.locator('.mail-row').first().waitFor()
  assert.equal(await row(tab, 'Browser note to self').count(), 0, 'the copy in Inbox is snoozed')
  await place(/^Snoozed/)
  await row(tab, 'Browser note to self').waitFor()
  assert.equal(await tab.locator('.mail-row', {hasText: 'Browser note to self'}).count(), 1, 'the copy in Sent is not snoozed')
  await row(tab, 'Browser note to self').click()
  await tab.locator('.mail-reply-bar').waitFor()
  await tab.getByRole('button', {name: 'Move to Trash'}).click()
  await tab.locator('.mail-toast', {hasText: 'Moved to Trash.'}).waitFor()
  for (const name of [/^Sent/, /^Inbox/]) {
    await place(name)
    await tab.locator('.mail-row').first().waitFor()
    assert.equal(await row(tab, 'Browser note to self').count(), 0, 'no copy stays behind')
  }
  pass('a note to oneself is shown once, Star and Snooze take the copy in Inbox only, and Move to Trash takes the copies in Inbox and in Sent')

  // The star of the opened message, set and removed without leaving it. The conversation isn't loaded again for it.
  await tab.getByRole('button', {name: /Inbox/}).first().click()
  const loaded = tab.waitForResponse(response => response.url().includes('/thread?') && response.ok())
  await (await reveal(tab, 'Rich newsletter')).click()
  await loaded
  await tab.locator('.mail-reply-bar').waitFor()
  await tab.locator('.mail-message-meta').first().waitFor()
  let reloads = 0
  const count = request => { if (request.url().includes('/thread?')) reloads++ }
  tab.on('request', count)
  for (const [button, next, flagged] of [['Star', 'Remove star', true], ['Remove star', 'Star', false]]) {
    const saved = tab.waitForRequest(request => request.url().endsWith('/messages/flags') && request.method() === 'POST')
    await bar.getByRole('button', {name: button, exact: true}).click()
    assert.equal((await saved).postDataJSON().flagged, flagged)
    assert.ok((await (await saved).response()).ok())
    await tab.waitForTimeout(1000)
    assert.equal(await bar.getByRole('button', {name: next, exact: true}).count(), 1, `the button says "${next}" after "${button}"`)
  }
  tab.off('request', count)
  assert.equal(reloads, 0, 'the conversation was not loaded again for a star')
  pass('the star of the opened message was set and removed without leaving it')
  // Set while the conversation is still loading: the older answer does not take it back.
  await tab.getByRole('button', {name: /Inbox/}).first().click()
  let answer
  const answered = new Promise(resolve => { answer = resolve })
  await tab.route(threads, async route => { const response = await route.fetch(); await answered; await route.fulfill({response}) })
  const asked = tab.waitForRequest(request => request.url().includes('/thread?'))
  await (await reveal(tab, 'Rich newsletter')).click()
  await asked
  await tab.waitForTimeout(1000)
  const early = nextFlags()
  await bar.getByRole('button', {name: 'Star', exact: true}).click()
  assert.ok((await early).ok())
  const late = tab.waitForResponse(response => response.url().includes('/thread?'))
  answer()
  await late
  await tab.locator('.mail-reply-bar').waitFor()
  await tab.waitForTimeout(1000)
  assert.equal(await bar.getByRole('button', {name: 'Remove star', exact: true}).count(), 1, 'a star set during loading is still shown')
  await tab.unroute(threads)
  await unsaved()
  const taken = nextFlags()
  await bar.getByRole('button', {name: 'Remove star', exact: true}).click()
  assert.ok((await taken).ok())
  await unsaved()
  await (await reveal(tab, 'Rich newsletter')).getByRole('button', {name: 'Star', exact: true}).waitFor()
  pass('a star set while the conversation loads stays, and one that could not be saved goes back')

  const bulkSubjects = async () => (await tab.locator('.mail-row .mail-row-subject').allInnerTexts()).map(t => t.replace(/^Unread\.\s*/, '').trim()).filter(t => t.startsWith('Bulk'))
  const [target] = await bulkSubjects()
  await row(tab, target).click()
  await tab.locator('.mail-reader-pane').getByRole('heading', {name: target, exact: true}).waitFor()
  await tab.locator('.mail-list').focus()
  await tab.keyboard.press('j')
  await tab.keyboard.press('k')
  assert.equal(await tab.locator('.mail-row.active .mail-row-subject').innerText().then(t => t.replace(/^Unread\.\s*/, '').trim()), target)
  // The opened row is the current one. It is not selected for bulk actions.
  assert.deepEqual(await row(tab, target).evaluate(element => [element.ariaCurrent, element.ariaSelected]), ['true', 'false'])
  await tab.keyboard.press('e')
  await tab.locator('.mail-toast', {hasText: 'Archived.'}).waitFor()
  await row(tab, target).waitFor({state: 'detached'})
  pass('keyboard navigation and archive shortcut')

  // An opened message takes the focus when it is loaded, unless the member has moved on in the meantime.
  {
    const [next, slow] = await bulkSubjects()
    const search = tab.getByRole('searchbox', {name: 'Search mail'})
    const thread = '**/api/v1/plugins/org.fuzzypeanut.mail/thread?*'
    let release
    const held = new Promise(resolve => { release = resolve })
    await tab.route(thread, async route => { await held; await route.continue() })
    await row(tab, slow).click()
    await search.focus()
    release()
    await tab.locator('.mail-reader-pane').getByText(slow.replace('Bulk ', 'Bulk body ').replace(/0+(?=\d)/, '')).first().waitFor()
    await tab.waitForTimeout(500)
    assert.ok(await search.evaluate(element => element === document.activeElement), 'the search field keeps the focus')
    await tab.unroute(thread)
    await row(tab, next).click()
    await tab.waitForFunction(() => document.activeElement?.id === 'mail-reader-subject')
  }
  pass('a loaded message takes the focus only from a member who waits for it')

  // What a key pressed in a dialog or in the settings would do to the messages below them: every shortcut of Mail in turn.
  const shortcuts = ['e', '#', 'Delete', 's', 'u', 'I', 'v', 'b', 'l', 'r', 'a', 'f', 'c', '/', '?', 'g', 'i']
  const nothingBelow = async (page, where, focus, keys = shortcuts) => {
    const changes = []
    const note = request => { if (request.method() !== 'GET') changes.push(`${request.method()} ${new URL(request.url()).pathname}`) }
    const dialogs = await page.getByRole('dialog').count()
    page.on('request', note)
    for (const key of keys) {
      await focus()
      await page.keyboard.press(key)
      await page.waitForTimeout(150)
      assert.deepEqual(changes, [], `${key} ${where} changes nothing`)
      assert.equal(await page.getByRole('dialog').count(), dialogs, `${key} ${where} opens and closes nothing`)
    }
    await page.waitForTimeout(500)
    page.off('request', note)
    assert.deepEqual(changes, [], `no key ${where} changes anything`)
  }
  {
    const [below] = await bulkSubjects()
    const subject = tab.locator('#mail-reader-subject', {hasText: below})
    await row(tab, below).click()
    await tab.waitForFunction(() => document.activeElement?.id === 'mail-reader-subject')
    await tab.locator('.mail-row.unread', {hasText: below}).waitFor({state: 'detached'})
    await tab.waitForTimeout(500)
    await tab.keyboard.press('?')
    const shortcutHelp = tab.getByRole('dialog', {name: 'Keyboard shortcuts'})
    await nothingBelow(tab, 'in the keyboard help', () => shortcutHelp.getByRole('button', {name: 'Close'}).focus())
    await tab.keyboard.press('Escape')
    await shortcutHelp.waitFor({state: 'detached'})
    await tab.keyboard.press('v')
    const chooser = tab.getByRole('dialog', {name: 'Move to folder'})
    await nothingBelow(tab, 'on Cancel in the move dialog', () => chooser.getByRole('button', {name: 'Cancel'}).focus())
    await tab.keyboard.press('Escape')
    await chooser.waitFor({state: 'detached'})
    assert.ok(await subject.isVisible(), 'Escape closes the dialog, not the message')
    const entry = tab.getByRole('button', {name: 'Mail settings'})
    await entry.click()
    const save = tab.getByRole('button', {name: 'Save settings'})
    await save.waitFor()
    for (const [where, focus] of [['on Save settings', () => save.focus()], ['on the entry of the settings', () => entry.focus()],
      ['after a click beside the settings', () => tab.getByRole('heading', {name: 'Mail settings'}).click()]]) {
      await nothingBelow(tab, where, focus)
      await tab.keyboard.press('Escape')
    }
    await tab.locator('.mail-sheet-head').getByRole('button', {name: 'Close'}).click()
    await subject.waitFor()
    assert.ok(await row(tab, below).isVisible(), 'the message is still in the list')
    // The shortcuts still work in the reader.
    await subject.focus()
    await tab.keyboard.press('s')
    await row(tab, below).locator('.mail-star.on').waitFor()
    await tab.keyboard.press('s')
    await row(tab, below).locator('.mail-star.on').waitFor({state: 'detached'})
  }
  pass('no shortcut pressed in the keyboard help, the move dialog or the settings changes the messages below')

  // The focus when a message is closed, or gives way to the next one.
  {
    const listFocused = async why => assert.ok(await tab.waitForFunction(() => document.activeElement?.matches('.mail-list'), null, {timeout: 5000}).catch(() => false), why)
    const headingFocused = () => tab.waitForFunction(() => document.activeElement?.id === 'mail-reader-subject')
    const tool = name => tab.getByRole('toolbar', {name: 'Conversation actions'}).getByRole('button', {name, exact: true})
    const [closing] = await bulkSubjects()
    for (const [why, close] of [['Mark as unread', () => tool('Mark as unread').press('Enter')], ['Escape in the message', () => tab.keyboard.press('Escape')],
      ['Escape on a button of the message', () => tool('Archive').press('Escape')]]) {
      await row(tab, closing).click()
      await headingFocused()
      await close()
      await listFocused(`the list has the focus after ${why}`)
      assert.equal(await tab.locator('#mail-reader-subject').count(), 0)
    }
    const thread = '**/api/v1/plugins/org.fuzzypeanut.mail/thread?*'
    let release
    const hold = () => tab.route(thread, async route => { await held; await route.continue() })
    let held = new Promise(resolve => { release = resolve })
    await row(tab, closing).click()
    await tab.locator('#mail-reader-subject', {hasText: closing}).waitFor()
    await headingFocused()
    await hold()
    await tool('Archive').press('Enter')
    await tab.locator('#mail-reader-subject').filter({hasNotText: closing}).waitFor()
    await tab.waitForTimeout(300)
    assert.notEqual(await tab.evaluate(() => document.activeElement.tagName), 'BODY', 'the focus is not lost while the next message loads')
    release()
    await tab.locator('.mail-message-meta').first().waitFor()
    await headingFocused()
    await tab.unroute(thread)
    pass('closing a message gives the focus to the list, and archiving one to the next message, also while that loads')

    // Chosen again in the list, the message that is open already takes the focus.
    for (const choose of [() => tab.keyboard.press('Enter'), () => tab.locator('.mail-row.active .mail-row-main').click()]) {
      await tab.locator('.mail-list').focus()
      await choose()
      await headingFocused()
    }
    pass('the open message takes the focus when it is chosen again in the list')

    // Opened with Enter: the message takes the focus, unless the member has gone on in the list in the meantime.
    await tab.keyboard.press('Escape')
    await listFocused('the list has the focus')
    for (const goesOn of [true, false]) {
      held = new Promise(resolve => { release = resolve })
      await hold()
      await tab.keyboard.press('Enter')
      await tab.locator('#mail-reader-subject').waitFor()
      if (goesOn) await tab.keyboard.press('ArrowDown')
      release()
      await tab.locator('.mail-message-meta').first().waitFor()
      await tab.waitForTimeout(500)
      if (goesOn) await listFocused('a member who goes on with the arrow keys keeps the focus in the list')
      else await headingFocused()
      await tab.unroute(thread)
    }
    pass('a message opened with Enter leaves the focus in the list when the member goes on with the arrow keys')
  }

  // What the member types goes to the message window from the moment they ask for it, and to the questions it asks.
  {
    const plugin = '**/api/v1/plugins/org.fuzzypeanut.mail'
    const focused = (selector, why) => tab.waitForFunction(selector => document.activeElement?.matches(selector), selector, {timeout: 5000})
      .catch(async () => assert.fail(`${why}: the focus is on ${await tab.evaluate(() => document.activeElement?.outerHTML.slice(0, 200))}`))
    const heading = '#mail-reader-subject', surface = '.mail-compose .mail-editor-surface'
    const reply = tab.getByRole('dialog', {name: 'New message'})
    const [below] = await bulkSubjects()
    const subject = tab.locator(heading, {hasText: below})
    const others = []
    const note = request => {
      const path = new URL(request.url()).pathname
      if (request.method() !== 'GET' && !/\/drafts?$/.test(path)) others.push(`${request.method()} ${path}`)
    }
    const untouched = async why => {
      await tab.waitForTimeout(300)
      assert.deepEqual(others, [], why)
      assert.ok(await subject.isVisible() && await row(tab, below).isVisible(), `${why}: the message stays open and in the list`)
    }
    if (await tab.locator(heading).count()) { await tab.locator(heading).focus(); await tab.keyboard.press('Escape') }
    await row(tab, below).click()
    await focused(heading, 'an opened message')
    await tab.locator('.mail-row.unread', {hasText: below}).waitFor({state: 'detached'})
    await tab.waitForTimeout(500)
    tab.on('request', note)
    for (const key of ['r', 'a']) {
      // The draft is made slowly, and the member types on.
      await tab.route(plugin + '/drafts', async route => { await new Promise(resolve => setTimeout(resolve, 800)); await route.continue() })
      await tab.locator(heading).focus()
      await tab.keyboard.press(key)
      await tab.keyboard.type('else')
      await focused(surface, `after ${key}`)
      await tab.keyboard.type('else')
      assert.match(await tab.locator(surface).innerText(), /^else/, 'the text is written at the start of the reply')
      await untouched(`${key} and else`)
      assert.equal(await reply.count(), 1)
      await tab.unroute(plugin + '/drafts')
      if (key === 'r') {
        await reply.getByRole('button', {name: 'Discard draft'}).press('Enter')
        await reply.getByRole('button', {name: 'Discard', exact: true}).press('Enter')
        await reply.waitFor({state: 'detached'})
        await focused(heading, 'after the draft is discarded')
      }
    }
    pass('what is typed after r or a goes to the reply, not to the message below, also while the reply is being opened')

    const ask = reply.getByRole('button', {name: 'Discard draft'})
    for (const answer of ['Escape', 'Enter']) {
      await ask.press('Enter')
      await reply.getByText('Discard this draft?').waitFor()
      await tab.waitForFunction(() => document.activeElement?.textContent.trim() === 'Keep', null, {timeout: 5000})
      await tab.keyboard.press('e')
      await untouched('e in the question')
      await tab.keyboard.press(answer)
      await reply.getByText('Discard this draft?').waitFor({state: 'detached'})
      await focused('.mail-compose [aria-label="Discard draft"]', `after ${answer} on Keep`)
      await untouched(`${answer} on Keep`)
      assert.ok(await reply.isVisible(), 'the reply stays open')
    }
    pass('the question before a draft is discarded takes the focus on Keep, and Keep or Escape gives it back')

    await reply.getByRole('button', {name: 'Schedule send'}).click()
    await reply.getByRole('menuitem', {name: 'Monday morning'}).focus()
    await tab.keyboard.press('Escape')
    await reply.getByRole('menuitem', {name: 'Monday morning'}).waitFor({state: 'detached'})
    await focused('.mail-compose [aria-label="Schedule send"]', 'after Escape in the menu')
    await untouched('Escape in the menu of Schedule send')
    assert.ok(await reply.isVisible())

    const address = reply.getByLabel('Link address')
    await tab.locator(surface).focus()
    await tab.keyboard.press('Control+a')
    await tab.keyboard.press('Control+k')
    await address.press('Escape')
    await address.waitFor({state: 'detached'})
    await focused(surface, 'after Escape in the link address')
    await tab.keyboard.press('Control+k')
    await address.fill('https://example.test/applied')
    await address.press('Control+Enter')
    await address.waitFor({state: 'detached'})
    await tab.locator(surface).locator('a[href="https://example.test/applied"]').first().waitFor()
    await untouched('Ctrl+Enter in the link address')
    assert.ok(await reply.isVisible(), 'the reply is not sent')
    await ask.press('Enter')
    await reply.getByRole('button', {name: 'Discard', exact: true}).press('Enter')
    await reply.waitFor({state: 'detached'})
    pass('Escape closes the menu of Schedule send or the link address and not the reply, and Ctrl+Enter in the link address applies the link and sends nothing')

    // A member who is already at a control of the message window stays there.
    await tab.route(plugin + '/draft?*', async route => { if (route.request().method() === 'GET') await new Promise(resolve => setTimeout(resolve, 1500)); await route.continue() })
    await tab.locator(heading).focus()
    await tab.keyboard.press('r')
    await reply.waitFor()
    await focused('.mail-compose', 'the window has the focus while the draft loads')
    await tab.keyboard.press('Tab')
    await focused('.mail-compose [aria-label="Minimize"]', 'Tab in the message window')
    await tab.locator(surface).waitFor()
    await tab.waitForTimeout(500)
    await focused('.mail-compose [aria-label="Minimize"]', 'the draft has loaded')
    await tab.unroute(plugin + '/draft?*')
    await ask.press('Enter')
    await reply.getByRole('button', {name: 'Discard', exact: true}).press('Enter')
    await reply.waitFor({state: 'detached'})
    pass('a reply that has loaded does not take the focus from a control of its own window')

    // While the draft is being made, the list takes no key either, and Reply asked for again makes no second draft.
    const made = []
    const noteDraft = request => { if (request.method() === 'POST' && request.url().endsWith('/drafts')) made.push(request.url()) }
    const mark = () => tab.locator('.mail-row.active').getAttribute('id')
    tab.on('request', noteDraft)
    await tab.route(plugin + '/drafts', async route => { await new Promise(resolve => setTimeout(resolve, 2000)); await route.continue() })
    await tab.locator('.mail-list').focus()
    const standing = await mark()
    // Which keys the list keeps from the browser. A function key is not for the list; the event is made here, because a real F5 reloads the page.
    const taken = keys => tab.locator('.mail-list').evaluate((list, keys) => keys.filter(key => !list.dispatchEvent(new KeyboardEvent('keydown', {key, bubbles: true, cancelable: true}))), keys)
    await tab.keyboard.press('r')
    assert.deepEqual(await taken(['F5', 'F6', 'F12', 'ContextMenu', 'PageDown', 'j', 'z', ' ']), ['PageDown', 'j', 'z', ' '], 'only the keys of the list and single characters are blocked')
    for (const key of ['ArrowDown', 'j', 'Space', 'x', 'Enter', 'o', 'r', 'a', 'End']) await tab.keyboard.press(key)
    const opening = tab.locator('.mail-toasts[aria-live=polite] .mail-toast', {hasText: 'Opening the message'})
    await opening.waitFor()
    await tab.locator('.mail-message-actions').getByRole('button', {name: 'Reply', exact: true}).first().click()
    assert.equal(await reply.count(), 0, 'the draft is still being made')
    assert.equal(await mark(), standing, 'the list does not move')
    assert.equal(await tab.locator('.mail-row[aria-selected=true]').count(), 0, 'nothing is selected')
    await focused(surface, 'the reply')
    await tab.waitForTimeout(500)
    assert.equal(await opening.count(), 0, 'the notice goes away')
    assert.equal(made.length, 1, 'one draft is made')
    await untouched('keys in the list while the reply is being opened')
    await tab.unroute(plugin + '/drafts')
    tab.off('request', noteDraft)
    await ask.press('Enter')
    await reply.getByRole('button', {name: 'Discard', exact: true}).press('Enter')
    await reply.waitFor({state: 'detached'})
    pass('while a reply is being opened the list takes no key, and Reply asked for again makes no second draft')

    // A native dialog, of the Shell or another part of the page, counts as a dialog too.
    for (const open of ['show', 'showModal']) {
      await tab.evaluate(open => {
        const dialog = document.createElement('dialog')
        dialog.id = 'native-dialog'
        dialog.innerHTML = '<button type="button">Native</button>'
        document.body.append(dialog)
        dialog[open]()
      }, open)
      await nothingBelow(tab, `in a native dialog (${open})`, () => tab.locator('#native-dialog button').focus())
      if (open === 'show') await nothingBelow(tab, 'beside a native dialog', () => tab.locator(heading).focus())
      await tab.locator('#native-dialog button').focus()
      await tab.keyboard.press('Escape')
      await untouched('Escape in a native dialog')
      await tab.evaluate(() => document.getElementById('native-dialog').remove())
    }
    pass('no shortcut pressed while a native dialog is open changes the messages below')
    tab.off('request', note)

    // The settings, with no message open, give the focus back.
    await tab.locator(heading).focus()
    await tab.keyboard.press('Escape')
    await focused('.mail-list', 'after the message is closed')
    const settings = tab.getByRole('button', {name: 'Mail settings'})
    const closeSettings = () => tab.locator('.mail-sheet-head').getByRole('button', {name: 'Close'}).press('Enter')
    const atSettings = () => tab.waitForFunction(() => document.activeElement?.textContent.trim() === 'Mail settings', null, {timeout: 5000})
    await settings.press('Enter')
    await tab.getByRole('button', {name: 'Save settings'}).waitFor()
    await closeSettings()
    await atSettings()
    // g and o in the list: the letter o alone opens a message there.
    await tab.locator('.mail-list').focus()
    await tab.keyboard.press('g')
    await tab.keyboard.press('o')
    await tab.getByRole('heading', {name: 'Outbox'}).waitFor()
    assert.equal(await tab.locator(heading).count(), 0, 'no message was opened')
    await tab.keyboard.press('g')
    await tab.keyboard.press('i')
    await row(tab, below).waitFor()
    pass('closing the settings gives the focus back, and g then o in the list goes to the Outbox')

    // WCAG 2.1.4: the shortcuts of a single key can be turned off.
    const turn = async on => {
      await settings.press('Enter')
      await tab.getByRole('checkbox', {name: /^Keyboard shortcuts of a single key/}).setChecked(on)
      const answer = tab.waitForResponse(response => response.request().method() === 'PUT' && response.url().endsWith('/preferences'))
      await tab.getByRole('button', {name: 'Save settings'}).click()
      assert.equal((await answer).status(), 200)
      await tab.locator('.mail-toast', {hasText: 'Settings saved.'}).last().waitFor()
      await closeSettings()
      await atSettings()
    }
    await turn(false)
    const personal = () => tab.evaluate(async () => (await (await fetch('/api/v1/plugins/org.fuzzypeanut.mail/settings/personal',
      {headers: {'X-FP-Organization': 'org-first'}})).json()).values['org.fuzzypeanut.mail.keyboard-shortcuts'])
    assert.equal(await personal(), false, 'the choice is a personal setting')
    const single = [...shortcuts.filter(key => key.length === 1), 'j', 'k', 'x', 'o']
    const marked = () => tab.locator('.mail-row.active').getAttribute('id')
    await tab.locator('.mail-list').focus()
    await tab.keyboard.press('Home')
    const first = await marked()
    await nothingBelow(tab, 'in the list with the shortcuts off', () => tab.locator('.mail-list').focus(), single)
    assert.equal(await marked(), first, 'j and k do not move in the list')
    assert.equal(await tab.locator('.mail-row[aria-selected=true]').count(), 0, 'x selects nothing')
    assert.equal(await tab.locator(heading).count(), 0, 'o opens nothing')
    await tab.keyboard.press('Enter')
    await focused(heading, 'Enter still opens a message')
    await nothingBelow(tab, 'in a message with the shortcuts off', () => tab.locator(heading).focus(), single)
    assert.equal(await tab.locator(heading).count(), 1)
    const tips = () => tab.getByRole('toolbar', {name: 'Conversation actions'}).getByRole('button').evaluateAll(all => all.map(button => button.title))
    assert.ok((await tips()).includes('Archive') && !(await tips()).some(tip => /\(.\)$/.test(tip)), 'no tooltip names a key that does nothing')
    await tab.keyboard.press('Escape')
    await focused('.mail-list', 'Escape still closes the message')
    // The choice holds after a reload, from the first key.
    await tab.reload()
    await row(tab, below).waitFor()
    await nothingBelow(tab, 'after a reload with the shortcuts off', () => tab.locator('.mail-list').focus(), single)
    await tab.getByRole('button', {name: 'Keyboard shortcuts', exact: true}).press('Enter')
    const list = tab.getByRole('dialog', {name: 'Keyboard shortcuts'})
    await list.getByText('Shortcuts of a single key are off.').waitFor()
    assert.deepEqual(await list.locator('dt').allInnerTexts(), ['↑ / ↓', 'Enter', 'Space', 'Delete', 'Ctrl+Enter', 'Esc'])
    await tab.keyboard.press('Escape')
    await list.waitFor({state: 'detached'})
    await turn(true)
    assert.equal(await personal(), true)
    await tab.locator('.mail-list').focus()
    await tab.keyboard.press('?')
    await list.getByText('Archive', {exact: true}).waitFor()
    await tab.keyboard.press('Escape')
    await list.waitFor({state: 'detached'})
    await row(tab, below).click()
    await focused(heading, 'a message is open as before')
    assert.ok((await tips()).includes('Archive (e)'))
    pass('the shortcuts of a single key can be turned off in the personal settings, in the list, in a message and after a reload, and on again')

    // Turned off in another tab: it applies here as soon as the member comes back.
    const elsewhere = value => tab.evaluate(async value => {
      const path = '/api/v1/plugins/org.fuzzypeanut.mail/settings/personal', headers = {'X-FP-Organization': 'org-first'}
      const {revision} = await (await fetch(path, {headers})).json()
      return (await fetch(path, {method: 'PUT', headers: {...headers, 'Content-Type': 'application/json'},
        body: JSON.stringify({revision, requestId: crypto.randomUUID(), values: {'org.fuzzypeanut.mail.keyboard-shortcuts': value}})})).status
    }, value)
    const comeBack = async () => {
      const answer = tab.waitForResponse(response => response.request().method() === 'GET' && response.url().endsWith('/preferences'))
      await tab.evaluate(() => document.dispatchEvent(new Event('visibilitychange')))
      await answer
      await tab.waitForTimeout(300)
    }
    assert.equal(await elsewhere(false), 200)
    await comeBack()
    assert.ok((await tips()).includes('Archive'))
    await nothingBelow(tab, 'with the shortcuts turned off in another tab', () => tab.locator(heading).focus(), single)
    assert.equal(await elsewhere(true), 200)
    await comeBack()
    assert.ok((await tips()).includes('Archive (e)'))
    pass('shortcuts turned off in another tab are off here when the member comes back to this one')

    // The answer to a save comes late, and a newer choice made elsewhere is known here by then: the newer one stays.
    let deliver
    const lateSave = new Promise(resolve => { deliver = resolve })
    const slowly = async route => {
      if (route.request().method() !== 'PUT') return route.continue()
      const response = await route.fetch()
      await lateSave
      await route.fulfill({response})
    }
    await settings.press('Enter')
    const single1 = tab.getByRole('checkbox', {name: /^Keyboard shortcuts of a single key/})
    await single1.uncheck()
    await tab.route(plugin + '/preferences', slowly)
    await tab.getByRole('button', {name: 'Save settings'}).press('Enter')
    await wait(async () => await personal() === false, 20)
    assert.equal(await elsewhere(true), 200)
    await comeBack()
    const lateAnswer = tab.waitForResponse(response => response.request().method() === 'PUT' && response.url().endsWith('/preferences'))
    deliver()
    await lateAnswer
    await tab.getByRole('button', {name: 'Save settings'}).and(tab.locator(':enabled')).waitFor()
    await tab.unroute(plugin + '/preferences', slowly)
    assert.ok(await single1.isChecked(), 'the form shows the newer choice')
    await tab.locator('.mail-toast', {hasText: 'changed again somewhere else since'}).waitFor()
    await tab.waitForFunction(() => document.activeElement?.textContent.trim() === 'Save settings', null, {timeout: 5000})
    await closeSettings()
    assert.ok((await tips()).includes('Archive (e)'), 'the newer choice applies')
    pass('a late answer to a save does not replace a newer choice')

    // The preferences are late, or don't arrive: nothing is said about a choice that is not known.
    const preferences = plugin + '/preferences'
    const helpButton = tab.getByRole('button', {name: 'Keyboard shortcuts', exact: true})
    const keysBox = tab.getByRole('checkbox', {name: /^Keyboard shortcuts of a single key/})
    let arrive
    const late = new Promise(resolve => { arrive = resolve })
    await tab.route(preferences, async route => { await late; await route.continue() })
    await tab.reload()
    await helpButton.press('Enter')
    await list.getByText('Your settings are still loading.').waitFor()
    assert.equal(await list.getByText('are off').count(), 0)
    arrive()
    await list.getByText('Archive', {exact: true}).waitFor()
    assert.equal(await list.getByText('Your settings are still loading.').count(), 0)
    await tab.unroute(preferences)
    await tab.keyboard.press('Escape')
    await list.waitFor({state: 'detached'})
    await tab.route(preferences, route => route.abort('failed'))
    await tab.reload()
    await helpButton.press('Enter')
    await list.getByText('Your settings could not be loaded.').waitFor()
    assert.equal(await list.getByText('are off').count(), 0)
    await tab.keyboard.press('Escape')
    await list.waitFor({state: 'detached'})
    await settings.press('Enter')
    await tab.locator('.mail-sheet').getByText('Your settings could not be loaded.').waitFor()
    assert.equal(await keysBox.count() + await tab.getByRole('button', {name: 'Save settings'}).count(), 0, 'no value is shown and none can be saved')
    await tab.unroute(preferences)
    await tab.getByRole('button', {name: 'Try again'}).press('Enter')
    await keysBox.waitFor()
    assert.ok(await keysBox.isChecked())
    // The same when the preferences arrive by themselves while the button has the focus.
    await tab.route(preferences, route => route.abort('failed'))
    await tab.reload()
    await settings.press('Enter')
    await tab.getByRole('button', {name: 'Try again'}).focus()
    await tab.unroute(preferences)
    await comeBack()
    await keysBox.waitFor()
    await focused('#mail-settings-title', 'the settings recovered by themselves')
    await closeSettings()
    await row(tab, below).waitFor({timeout: 90000})
    await row(tab, below).click()
    await focused(heading, 'a message is open as before')
    pass('while the preferences are late or could not be loaded, the help and the settings say so and show no choice')
  }

  // Dialogs take the focus, keep Tab inside, close with Escape and give the focus back.
  const help = tab.getByRole('button', {name: 'Keyboard shortcuts', exact: true})
  await help.focus()
  await tab.keyboard.press('Enter')
  const helpDialog = tab.getByRole('dialog', {name: 'Keyboard shortcuts'})
  await helpDialog.waitFor()
  const inside = () => helpDialog.evaluate(element => element.contains(document.activeElement))
  for (const key of ['Tab', 'Tab', 'Shift+Tab', 'Shift+Tab']) {
    assert.ok(await inside(), 'the dialog holds the focus')
    await tab.keyboard.press(key)
  }
  assert.ok(await inside(), 'the dialog keeps the focus')
  await tab.keyboard.press('Escape')
  await helpDialog.waitFor({state: 'detached'})
  assert.ok(await help.evaluate(element => element === document.activeElement), 'the focus returned')
  const size = await tab.locator('.mail-star').first().boundingBox()
  assert.ok(size.width >= 24 && size.height >= 24, 'the star is a 24-pixel target')
  const star = row(tab, (await bulkSubjects())[0]).locator('.mail-star')
  for (const pressed of ['true', 'false']) {
    await star.focus()
    await tab.keyboard.press('Space')
    await row(tab, (await bulkSubjects())[0]).locator(`.mail-star[aria-pressed=${pressed}]`).waitFor()
  }
  assert.equal(await tab.getByRole('grid', {name: 'Messages'}).getByRole('row').first().getByRole('gridcell').count(), 3)
  // A click with Ctrl selects a row and leaves the focus on it. The keys of the list still work there.
  const clicked = row(tab, (await bulkSubjects())[0])
  await clicked.locator('.mail-row-main').click({modifiers: ['Control']})
  await tab.getByText('1 selected').waitFor()
  await tab.keyboard.press('ArrowDown')
  await tab.keyboard.press('Space')
  await tab.getByText('2 selected').waitFor()
  await tab.keyboard.press('Space')
  await clicked.locator('.mail-row-main').click({modifiers: ['Control']})
  await tab.getByText('1 selected').waitFor({state: 'detached'})
  // The toolbar goes away when its work is done. The focus then goes to the list, not to the page.
  const listFocused = () => tab.waitForFunction(() => document.activeElement?.matches('.mail-list'), null, {timeout: 5000})
  for (const button of ['Archive', 'Move to folder']) {
    const [subject] = await bulkSubjects()
    await row(tab, subject).locator('input[type=checkbox]').check()
    await tab.getByRole('toolbar', {name: 'Selected messages'}).getByRole('button', {name: button, exact: true}).press('Enter')
    if (button === 'Move to folder') {
      const chooser = tab.getByRole('dialog', {name: 'Move to folder'})
      await chooser.getByLabel('Folder').selectOption({label: 'Archive'})
      await chooser.locator('button[type=submit]').press('Enter')
    }
    await row(tab, subject).waitFor({state: 'detached'})
    await listFocused()
  }
  pass('dialog focus, pointer target size and controls inside a message row')

  const chosen = (await bulkSubjects()).slice(0, 3)
  for (const subject of chosen) await row(tab, subject).locator('input[type=checkbox]').check()
  await tab.getByText('3 selected').waitFor()
  assert.equal(await tab.locator('.mail-row[aria-selected=true]').count(), 3, 'only the chosen rows are selected')
  for (const subject of chosen) assert.equal(await row(tab, subject).getAttribute('aria-selected'), 'true')
  await tab.getByRole('toolbar', {name: 'Selected messages'}).getByRole('button', {name: 'Star'}).click()
  for (const subject of chosen) await row(tab, subject).locator('.mail-star.on').waitFor()
  pass('bulk selection and bulk star')
  // GreenMail 2.1.8 advertises \* in PERMANENTFLAGS, so Mail reports keywords as supported and offers labels (M2-07).
  assert.equal(await tab.getByRole('toolbar', {name: 'Selected messages'}).getByRole('button', {name: 'Add label'}).count(), 1)
  {
    // TEST FIXTURE: the account list is rewritten to keywordsSupported=false, as Mail reports for a server without \*
    // (verified against Dovecot in the performance suite); the module must then offer no labels.
    const context = await browser.newContext({viewport: {width: 1280, height: 860}, reducedMotion: 'reduce'})
    const hidden = await context.newPage()
    hidden.on('pageerror', pageError)
    await hidden.route('**/api/v1/plugins/org.fuzzypeanut.mail/accounts', async route => {
      const response = await route.fetch()
      const body = await response.json()
      assert.ok(body.items.every(a => a.keywordsSupported === true), 'GreenMail account reports keywords supported')
      await route.fulfill({response, json: {...body, items: body.items.map(a => ({...a, keywordsSupported: false}))}})
    })
    await hidden.goto(origin + '/')
    await (await reveal(hidden, 'Plain hello', 60)).locator('input[type=checkbox]').check()
    await hidden.getByRole('toolbar', {name: 'Selected messages'}).getByText('1 selected').waitFor()
    assert.equal(await hidden.getByRole('toolbar', {name: 'Selected messages'}).getByRole('button', {name: 'Add label'}).count(), 0)
    await context.close()
  }
  pass('labels offered for a server that permits custom keywords and hidden when the account reports them unsupported')

  await tab.getByRole('searchbox', {name: 'Search mail'}).fill('pineapples')
  await tab.keyboard.press('Enter')
  await tab.getByRole('heading', {name: 'Search results'}).waitFor()
  await reveal(tab, 'Plain hello')
  pass('full-text body search from the workspace')

  await tab.getByRole('button', {name: 'Mail settings'}).click()
  await tab.getByRole('button', {name: 'Add signature'}).click()
  await tab.getByLabel('Text').fill('Alice Example\nFixture Cooperative')
  await tab.getByLabel('All accounts', {exact: true}).selectOption({label: 'Signature 1'})
  await tab.getByRole('button', {name: 'Save settings'}).click()
  await tab.locator('.mail-toast', {hasText: 'Settings saved.'}).waitFor()
  await tab.getByRole('button', {name: 'New message'}).click()
  await compose.getByRole('textbox', {name: 'Message body'}).getByText('Fixture Cooperative').waitFor()
  await compose.getByRole('button', {name: 'Discard draft'}).click()
  await compose.getByRole('button', {name: 'Discard', exact: true}).click()
  pass('server-saved signature inserted as the default for new messages')

  // PRD 0101: a table is pasted and made in the message, kept in the draft, sent, read, answered and forwarded.
  {
    const surface = compose.getByRole('textbox', {name: 'Message body'})
    const paste = (html, text = '') => surface.evaluate((element, [html, text]) => {
      const data = new DataTransfer()
      data.setData('text/html', html)
      data.setData('text/plain', text)
      element.dispatchEvent(new ClipboardEvent('paste', {clipboardData: data, bubbles: true, cancelable: true}))
    }, [html, text])
    const grid = where => where.locator('table').first().evaluate(table => [...table.rows].map(row => [...row.cells].map(cell => cell.innerText.trim())))
    const costs = [['Item', '2026'], ['Paper', '1200'], ['Ink', '80']]
    await tab.getByRole('button', {name: 'New message'}).click()
    await compose.getByLabel('To', {exact: true}).fill('bob@example.test, alice@example.test,')
    await compose.getByPlaceholder('Subject').fill('Browser table')
    await surface.click()
    await tab.keyboard.press('Control+Home')
    await paste(`<style>.x1 {font-weight:700}</style><table onclick="window.ran = 1"><colgroup><col width="80"></colgroup><tr><th>Item</th><th>2026</th></tr>
      <tr><td class="x1" style="color:red;background:url(https://remote.example/a.png)">Paper<img src="https://remote.example/b.png" onerror="window.ran = 1"></td><td style="text-align:right">1200</td></tr>
      <tr style="display:none"><td>Hidden row</td><td>1</td></tr>
      <tr><td><a href="javascript:window.ran = 1">Ink</a><script>window.ran = 1</script></td><td>80</td></tr></table>`, 'Item\t2026')
    assert.deepEqual(await grid(surface), costs)
    assert.deepEqual(await surface.locator('table').evaluate(table => [table.querySelectorAll('img, script, a').length, table.querySelector('strong')?.textContent, window.ran,
      getComputedStyle(table.rows[1].cells[1]).textAlign]), [0, 'Paper', undefined, 'right'])
    // By keyboard: from cell to cell, to the tools and back, and out of the table after its last cell.
    await surface.locator('td', {hasText: 'Ink'}).click()
    await tab.keyboard.press('Tab')
    await tab.keyboard.press('Alt+F10')
    const tools = compose.getByRole('toolbar', {name: 'Table'})
    assert.equal(await tab.evaluate(() => document.activeElement.textContent.trim()), 'Row above')
    await tools.getByRole('button', {name: 'Row below'}).press('Enter')
    await compose.getByRole('status').filter({hasText: 'Row added. 4 rows, 2 columns.'}).waitFor()
    assert.deepEqual(await grid(surface), [...costs, ['', '']])
    await surface.locator('tr').nth(3).locator('td').first().click()
    await tools.getByRole('button', {name: 'Delete row'}).press('Enter')
    assert.deepEqual(await grid(surface), costs)
    await surface.locator('td', {hasText: '80'}).click()
    await tab.keyboard.press('Tab')
    assert.equal(await surface.evaluate(element => element.contains(document.activeElement)), false, 'Tab leaves the table after its last cell')
    await compose.getByText(/^Saved /).waitFor({timeout: 15000})
    await tab.screenshot({path: `${shots}/05-compose-table.png`})
    await compose.getByRole('button', {name: 'Save and close'}).click()
    await compose.waitFor({state: 'detached'})
    const mailboxes = tab.getByRole('navigation', {name: 'Mailboxes'})
    await mailboxes.getByRole('button', {name: /^Drafts/}).first().click()
    await tab.getByRole('button', {name: /Browser table/}).first().click()
    await surface.locator('table').waitFor()
    assert.deepEqual(await grid(surface), costs, 'the stored draft has the table')
    await compose.getByRole('button', {name: 'Send', exact: true}).click()
    await mailboxes.getByRole('button', {name: /Inbox/}).first().click()
    await (await reveal(tab, 'Browser table', 120)).click()
    await tab.getByRole('heading', {name: 'Browser table'}).waitFor()
    const read = tab.locator('.mail-message .mail-body').last()
    await read.locator('table').waitFor()
    assert.deepEqual(await grid(read), costs, 'the reader shows the table')
    assert.deepEqual(await read.locator('table').evaluate(table => [getComputedStyle(table.rows[1].cells[0]).borderTopStyle, table.rows[0].cells[0].tagName, table.rows[0].cells[0].scope]),
      ['solid', 'TH', 'col'])
    await tab.screenshot({path: `${shots}/05-read-table.png`})
    for (const [button, subject] of [['Reply', 'Re: Browser table'], ['Forward', 'Fwd: Browser table']]) {
      await tab.locator('.mail-message-actions').last().getByRole('button', {name: button, exact: true}).click()
      await surface.locator('table').waitFor()
      assert.equal(await compose.getByPlaceholder('Subject').inputValue(), subject)
      if (button === 'Forward') {
        await compose.getByLabel('To', {exact: true}).fill('bob@example.test')
        await compose.getByLabel('To', {exact: true}).press('Enter')
      }
      await surface.click()
      await tab.keyboard.press('Control+Home')
      await tab.keyboard.type('See the table.')
      assert.deepEqual(await grid(surface), costs, `${button} keeps the table`)
      await tab.keyboard.press('Control+Enter')
      await compose.waitFor({state: 'detached'})
    }
    pass('a pasted table came in clean, was edited by keyboard, survived the draft, showed in the reader and stayed a table in a reply and a forward')

    // A picture of the member's own is pasted, described, kept in the draft, sent, read and forwarded. No other image comes in.
    {
      const picture = surface.getByRole('img')
      const red = where => where.evaluate(canvas => canvas.width === 64 && canvas.getContext('2d').getImageData(5, 5, 1, 1).data[0] === 204)
      const drawn = async where => { for (let n = 0; n < 100 && !await red(where); n++) await tab.waitForTimeout(100); assert(await red(where), 'the picture is drawn') }
      const pastePicture = (html, name = 'chart.png') => surface.evaluate(async (element, [html, name]) => {
        const canvas = Object.assign(document.createElement('canvas'), {width: 64, height: 32})
        const context = canvas.getContext('2d')
        context.fillStyle = '#c00'
        context.fillRect(0, 0, 64, 32)
        const data = new DataTransfer()
        if (html) data.setData('text/html', html)
        data.items.add(new File([await new Promise(done => canvas.toBlob(done))], name, {type: name.endsWith('.png') ? 'image/png' : 'image/svg+xml'}))
        element.dispatchEvent(new ClipboardEvent('paste', {clipboardData: data, bubbles: true, cancelable: true}))
      }, [html, name])
      const outside = []
      const watch = request => { if (/remote\.example/.test(request.url())) outside.push(request.url()) }
      tab.on('request', watch)
      await tab.getByRole('button', {name: 'New message'}).click()
      await compose.getByLabel('To', {exact: true}).fill('bob@example.test, alice@example.test,')
      await compose.getByLabel('To', {exact: true}).press('Enter')
      await compose.getByPlaceholder('Subject').fill('Browser picture')
      await surface.click()
      await tab.keyboard.press('Control+Home')
      await paste('<p>Costs <img src="https://remote.example/c.png" alt="Web"></p>', 'Costs')
      await compose.getByRole('alert').filter({hasText: 'A picture was not pasted.'}).waitFor()
      assert.equal(await picture.count(), 0)
      await pastePicture('', 'chart.svg')
      await compose.getByRole('alert').filter({hasText: 'chart.svg can’t stand in the text'}).waitFor()
      await pastePicture('<img src="https://remote.example/chart.png">')
      await compose.getByRole('status').filter({hasText: 'Picture added.'}).waitFor()
      await drawn(picture)
      await tab.keyboard.press('Alt+F10')
      await tab.keyboard.type('Costs by month')
      await tab.keyboard.press('Enter')
      await tab.keyboard.type(' as agreed')
      assert.equal(await picture.getAttribute('aria-label'), 'Costs by month')
      // A second one is deleted again: it is not sent.
      await pastePicture('')
      await compose.getByRole('status').filter({hasText: 'Picture added.'}).waitFor()
      await compose.getByRole('button', {name: 'Remove picture'}).press('Enter')
      assert.deepEqual([await picture.count(), await compose.getByRole('list', {name: 'Attachments'}).count()], [1, 0])
      await compose.getByText(/^Saved /).waitFor({timeout: 15000})
      await tab.screenshot({path: `${shots}/05-compose-picture.png`})
      await compose.getByRole('button', {name: 'Save and close'}).click()
      await compose.waitFor({state: 'detached'})
      await mailboxes.getByRole('button', {name: /^Drafts/}).first().click()
      await tab.getByRole('button', {name: /Browser picture/}).first().click()
      await drawn(picture)
      assert.deepEqual([await picture.getAttribute('aria-label'), await compose.getByRole('list', {name: 'Attachments'}).count()], ['Costs by month', 0], 'the stored draft has the picture')
      await compose.getByRole('button', {name: 'Send', exact: true}).click()
      await mailboxes.getByRole('button', {name: /Inbox/}).first().click()
      await (await reveal(tab, 'Browser picture', 120)).click()
      await tab.getByRole('heading', {name: 'Browser picture'}).waitFor()
      const read = tab.locator('.mail-message .mail-body').last().getByRole('img', {name: 'Costs by month'})
      await drawn(read)
      await tab.screenshot({path: `${shots}/05-read-picture.png`})
      await tab.locator('.mail-message-actions').last().getByRole('button', {name: 'Forward', exact: true}).click()
      await drawn(picture)
      assert.equal(await picture.getAttribute('aria-label'), 'Costs by month', 'a forward keeps the picture in its place')
      await compose.getByLabel('To', {exact: true}).fill('bob@example.test')
      await compose.getByLabel('To', {exact: true}).press('Enter')
      await tab.keyboard.press('Control+Enter')
      await compose.waitFor({state: 'detached'})
      // The picture was deleted while another window changed the draft: that window's text is not sent from here.
      const one = '**/draft/attachment?*', sendRoute = '**/api/v1/plugins/org.fuzzypeanut.mail/send'
      let sends = 0
      const count = route => { sends++; return route.fulfill({status: 400, contentType: 'application/json', body: '{"code":"INVALID_REQUEST","message":"Check the request details.","requestId":"00000000-0000-4000-8000-000000000000"}'}) }
      const other = async route => {
        if (route.request().method() !== 'DELETE') return route.continue()
        const response = await route.fetch()
        const answer = await response.json()
        await route.fulfill({response, json: {...answer, revision: answer.revision + 1}})
      }
      const start = async subject => {
        await tab.getByRole('button', {name: 'New message'}).click()
        await compose.getByLabel('To', {exact: true}).fill('bob@example.test,')
        await compose.getByLabel('To', {exact: true}).press('Enter')
        await compose.getByPlaceholder('Subject').fill(subject)
        await surface.click()
        await pastePicture('')
        await drawn(picture)
        // Undo takes changes that follow each other within half a second as one.
        await tab.waitForTimeout(800)
        await compose.getByRole('button', {name: 'Remove picture'}).press('Enter')
        assert.equal(await picture.count(), 0)
      }
      const discard = async () => {
        await compose.getByRole('button', {name: 'Discard draft'}).click()
        await compose.getByRole('button', {name: 'Discard', exact: true}).click()
        await compose.waitFor({state: 'detached'})
      }
      await tab.route(sendRoute, count)
      await tab.route(one, other)
      await start('Browser two windows')
      await compose.getByRole('button', {name: 'Send', exact: true}).click()
      await compose.getByText('This draft was changed in another window.').waitFor()
      assert.equal(sends, 0, 'a text that this window did not show is not sent')
      await tab.unroute(one, other)
      await discard()
      // Sending failed after the deleted picture was cleaned up: undo shows that it is missing, and it can't be sent like that.
      await start('Browser undo')
      await compose.getByRole('button', {name: 'Send', exact: true}).click()
      await compose.getByRole('alert').filter({hasText: 'The message could not be sent.'}).waitFor()
      assert.equal(sends, 1)
      await surface.click()
      await tab.keyboard.press('Control+z')
      await surface.getByRole('img', {name: /This picture can’t be shown/}).waitFor()
      await compose.getByRole('button', {name: 'Send', exact: true}).click()
      await compose.getByRole('alert').filter({hasText: 'The selected picture is no longer part of this draft.'}).waitFor()
      await compose.getByRole('button', {name: 'Remove picture'}).waitFor()
      assert.equal(sends, 1)
      // It is scrolled to, also from outside of the text.
      await surface.click()
      await tab.keyboard.press('Control+Home')
      for (let n = 0; n < 40; n++) await tab.keyboard.press('Enter')
      await tab.keyboard.press('Control+Home')
      await compose.getByPlaceholder('Subject').press('Control+Enter')
      const missingPicture = surface.getByRole('img', {name: /This picture can’t be shown/})
      let visible = false
      for (let n = 0; n < 50 && !visible; n++) {
        visible = await missingPicture.evaluate(element => new Promise(resolve => new IntersectionObserver(([entry]) => resolve(entry.isIntersecting)).observe(element)))
        if (!visible) await tab.waitForTimeout(100)
      }
      assert(visible, 'the missing picture is in view')
      assert.equal(sends, 1)
      await discard()
      // Another window removed a picture that this one shows: with 'Keep my version' it is missing too.
      const draftRoute = '**/api/v1/plugins/org.fuzzypeanut.mail/draft?*'
      await tab.getByRole('button', {name: 'New message'}).click()
      await compose.getByLabel('To', {exact: true}).fill('bob@example.test,')
      await compose.getByLabel('To', {exact: true}).press('Enter')
      await compose.getByPlaceholder('Subject').fill('Browser keep mine')
      await surface.click()
      await pastePicture('')
      await drawn(picture)
      let refusals = 0
      const changedElsewhere = async route => {
        if (route.request().method() === 'PUT') return refusals++ ? route.continue() : route.fulfill({status: 412, contentType: 'application/json', body: '{"code":"STALE_REVISION"}'})
        const response = await route.fetch()
        await route.fulfill({response, json: {...await response.json(), attachments: []}})
      }
      await tab.route(draftRoute, changedElsewhere)
      await compose.getByPlaceholder('Subject').fill('Browser keep mine now')
      await compose.getByRole('button', {name: 'Keep my version'}).click({timeout: 20000})
      await compose.locator('.mail-save-state', {hasText: /^Saved/}).waitFor()
      await compose.getByRole('button', {name: 'Send', exact: true}).click()
      await compose.getByRole('alert').filter({hasText: 'The selected picture is no longer part of this draft.'}).waitFor()
      assert.equal(sends, 1)
      await tab.unroute(draftRoute, changedElsewhere)
      await tab.unroute(sendRoute, count)
      await discard()
      // The picture was removed, but the answer was lost: the message is sent all the same.
      const lostAnswer = async route => { if (route.request().method() !== 'DELETE') return route.continue(); await route.fetch(); await route.abort('failed') }
      await tab.route(one, lostAnswer)
      await start('Browser lost answer')
      await compose.getByRole('button', {name: 'Send', exact: true}).click()
      await compose.waitFor({state: 'detached'})
      await tab.unroute(one, lostAnswer)
      // A draft from before pictures has images without an address, which the editor never showed. It can be sent.
      const old = async route => {
        if (route.request().method() !== 'GET') return route.continue()
        const response = await route.fetch()
        await route.fulfill({response, json: {...await response.json(), html: '<p>Old draft <img alt="Logo"></p>'}})
      }
      await tab.route(draftRoute, old)
      await tab.getByRole('button', {name: 'New message'}).click()
      await surface.getByText('Old draft').waitFor()
      await compose.getByLabel('To', {exact: true}).fill('bob@example.test,')
      await compose.getByLabel('To', {exact: true}).press('Enter')
      await compose.getByPlaceholder('Subject').fill('Browser old draft')
      await compose.getByRole('button', {name: 'Send', exact: true}).click()
      await compose.waitFor({state: 'detached'})
      await tab.unroute(draftRoute, old)
      // Writing goes on while deleted pictures are removed: the text is sent with it, and none of the pictures.
      let go
      const paused = new Promise(resolve => { go = resolve })
      const slowly = async route => { if (route.request().method() === 'DELETE') await paused; await route.continue() }
      await start('Browser deleted pictures')
      await pastePicture('')
      await drawn(picture)
      await compose.getByRole('button', {name: 'Remove picture'}).press('Enter')
      await tab.route(one, slowly)
      const deleting = tab.waitForRequest(request => request.method() === 'DELETE' && request.url().includes('/draft/attachment?'))
      await compose.getByRole('button', {name: 'Send', exact: true}).click()
      await deleting
      await surface.click()
      await tab.keyboard.type('Written meanwhile')
      go()
      await compose.waitFor({state: 'detached'})
      await tab.unroute(one, slowly)
      // Nothing is sent while a picture is being added.
      const begin = '**/draft/attachments?*'
      let release
      const held = new Promise(resolve => { release = resolve })
      const hold = async route => { await held; await route.continue() }
      await tab.route(begin, hold)
      await tab.getByRole('button', {name: 'New message'}).click()
      await compose.getByLabel('To', {exact: true}).fill('bob@example.test,')
      await compose.getByLabel('To', {exact: true}).press('Enter')
      await compose.getByPlaceholder('Subject').fill('Browser early')
      await surface.click()
      await pastePicture('')
      await tab.keyboard.press('Control+Enter')
      await compose.getByRole('alert').filter({hasText: 'Wait for attachments to finish uploading.'}).waitFor()
      release()
      await drawn(picture)
      await tab.unroute(begin, hold)
      await discard()
      // A deleted picture and a recipient that is only typed, together: closing and sending take over the one and remove the other.
      await start('Browser picture and recipient')
      await compose.getByLabel('To', {exact: true}).click()
      await tab.keyboard.type('carol@example.test')
      await compose.getByRole('button', {name: 'Save and close'}).click({delay: 80})
      await compose.waitFor({state: 'detached'})
      await mailboxes.getByRole('button', {name: /^Drafts/}).first().click()
      await tab.getByRole('button', {name: /Browser picture and recipient/}).first().click()
      await compose.locator('.mail-chip', {hasText: 'carol@example.test'}).waitFor()
      assert.deepEqual([await picture.count(), await compose.getByRole('list', {name: 'Attachments'}).count()], [0, 0], 'the closed draft has no picture')
      await surface.click()
      await pastePicture('')
      await drawn(picture)
      await compose.getByRole('button', {name: 'Remove picture'}).press('Enter')
      await compose.getByLabel('To', {exact: true}).click()
      await tab.keyboard.type('alice@example.test')
      await compose.getByRole('button', {name: 'Send', exact: true}).click({delay: 80})
      await compose.waitFor({state: 'detached'})
      // The steps after this one look for messages in the Inbox.
      await mailboxes.getByRole('button', {name: /Inbox/}).first().click()
      await tab.locator('.mail-list').waitFor()
      tab.off('request', watch)
      assert.deepEqual(outside, [], 'nothing was loaded from another address')
      pass('a pasted picture was described, survived the draft, showed in the reader and kept its place in a forward; no other image came in')
    }

    await tab.getByRole('button', {name: 'New message'}).click()
    await surface.click()
    await paste(`<table>${'<tr><td>a</td><td>b</td></tr>'.repeat(201)}</table>`, 'a\tb\n'.repeat(201))
    await compose.getByRole('alert').filter({hasText: 'too large for a message, so it was pasted as text'}).waitFor()
    assert.equal(await surface.locator('table').count(), 0)
    // Three tables that would each fit are too large together.
    await compose.getByRole('button', {name: 'Dismiss'}).press('Enter')
    await compose.getByRole('alert').filter({hasText: 'too large'}).waitFor({state: 'detached'})
    await tab.keyboard.press('Control+a')
    await tab.keyboard.press('Delete')
    await paste(`<table>${`<tr>${'<td>a</td>'.repeat(50)}</tr>`.repeat(200)}</table>`.repeat(3), 'Three tables')
    await compose.getByRole('alert').filter({hasText: 'too large for a message, so it was pasted as text'}).waitFor()
    assert.equal(await surface.locator('table').count(), 0)
    await surface.getByText('Three tables').waitFor()
    await tab.keyboard.press('Control+a')
    await tab.keyboard.press('Delete')
    await compose.getByRole('button', {name: 'Insert table'}).press('Enter')
    await compose.getByLabel('Rows').fill('2')
    await compose.getByLabel('Columns').fill('3')
    await tab.keyboard.press('Enter')
    await tab.keyboard.type('First')
    assert.deepEqual(await grid(surface), [['First', '', ''], ['', '', '']])
    assert.equal(await tools.getByRole('button', {name: 'Row above'}).isDisabled(), true, 'no row above the header row')
    await tools.getByRole('button', {name: 'Delete table'}).press('Enter')
    // A header column is not a header row, and stays when a header row is added and taken away.
    await paste('<table><tr><th>Paper</th><td>12</td></tr><tr><th>Ink</th><td>8</td></tr></table>', 'Paper\t12')
    await surface.locator('td').first().click()
    const headers = () => surface.locator('table').evaluate(table => [...table.querySelectorAll('th')].map(cell => `${cell.textContent} ${cell.scope}`))
    const toggle = tools.getByRole('button', {name: 'Header row'})
    assert.deepEqual([await toggle.getAttribute('aria-pressed'), await headers()], ['false', ['Paper row', 'Ink row']])
    // A row and a column that are added have the right headers too.
    for (const [add, all] of [['Row below', ['Paper row', ' row', 'Ink row']], ['Delete row', ['Paper row', 'Ink row']]]) {
      if (add === 'Delete row') await surface.locator('tr').nth(1).locator('td').click()
      await tools.getByRole('button', {name: add}).press('Enter')
      assert.deepEqual(await headers(), all, add)
    }
    await surface.locator('td').first().click()
    await toggle.press('Enter')
    await compose.getByRole('status').filter({hasText: 'Header row on. 2 rows, 2 columns.'}).waitFor()
    assert.deepEqual([await toggle.getAttribute('aria-pressed'), await headers()], ['true', ['Paper col', '12 col', 'Ink row']])
    await toggle.press('Enter')
    await compose.getByRole('status').filter({hasText: 'Header row off. 2 rows, 2 columns.'}).waitFor()
    assert.deepEqual([await toggle.getAttribute('aria-pressed'), await headers()], ['false', ['Paper row', 'Ink row']])
    await tools.getByRole('button', {name: 'Delete table'}).press('Enter')
    assert.equal(await surface.locator('table').count(), 0)
    // A cell merged over many rows keeps every value beside it in its column.
    await paste(`<table>${Array.from({length: 200}, (_, n) => `<tr>${n ? '' : '<td rowspan="150">M</td>'}${n < 150 ? '' : '<td>-</td>'}<td>v${n + 1}</td></tr>`).join('')}</table>`, 'x')
    assert.deepEqual(await surface.locator('table').evaluate(table => [table.rows[0].cells[0].rowSpan, table.rows.length,
      [...table.rows].every((row, n) => row.cells.length === (n === 0 || n >= 150 ? 2 : 1) && row.cells[row.cells.length - 1].innerText.trim() === `v${n + 1}`)]), [150, 200, true])
    await surface.locator('td').first().click()
    await tools.getByRole('button', {name: 'Delete table'}).press('Enter')
    // Merged cells over a hidden row or column get shorter, and every value stays below its heading.
    const spans = () => surface.locator('table').evaluate(table => [...table.rows].map(row => [...row.cells].map(cell => [cell.innerText.trim(), cell.colSpan, cell.rowSpan].join(' '))))
    for (const [html, expected] of [
      ['<tr><td rowspan="2">North</td><td>Jan</td><td>1</td></tr><tr style="display:none"><td>Feb</td><td>2</td></tr><tr><td>South</td><td>Jan</td><td>3</td></tr>',
        [['North 1 1', 'Jan 1 1', '1 1 1'], ['South 1 1', 'Jan 1 1', '3 1 1']]],
      ['<tr><td colspan="3">2025</td><td>2026</td></tr><tr><td>a</td><td style="display:none">b</td><td>c</td><td>d</td></tr>',
        [['2025 2 1', '2026 1 1'], ['a 1 1', 'c 1 1', 'd 1 1']]],
      ['<tr style="display:none"><td rowspan="2">Both</td><td>x</td></tr><tr><td>y</td></tr><tr><td>u</td><td>v</td></tr>', [['Both 1 1', 'y 1 1'], ['u 1 1', 'v 1 1']]]]) {
      await paste(`<table>${html}</table>`, 'x')
      assert.deepEqual(await spans(), expected)
      await surface.locator('td').first().click()
      await tools.getByRole('button', {name: 'Delete table'}).press('Enter')
    }
    await compose.getByRole('button', {name: 'Discard draft'}).click()
    await compose.getByRole('button', {name: 'Discard', exact: true}).click()
    await compose.waitFor({state: 'detached'})
    pass('a table that is too large was pasted as text with a notice, and a table was made and deleted by keyboard')
  }

  await tab.evaluate(() => { document.documentElement.dataset.theme = 'dark' })
  await (await reveal(tab, 'Plain hello')).click()
  await tab.locator('.mail-message-actions').first().waitFor()
  const dark = await tab.locator('.mail-list-pane').evaluate(el => getComputedStyle(el).backgroundColor)
  assert.equal(dark, 'rgb(24, 35, 41)')
  await tab.screenshot({path: `${shots}/06-dark.png`})
  pass('dark theme from shared design tokens')
  assert.deepEqual(await csp(tab), [], 'no Content-Security-Policy violations under the Shell policy')

  const narrow = await page({width: 390, height: 844})
  await reveal(narrow, 'Plain hello', 60)
  assert.equal(await narrow.locator('.mail-reader-pane').isVisible(), false)
  const overflow = await narrow.evaluate(() => ({vertical: document.documentElement.scrollHeight - innerHeight, horizontal: document.documentElement.scrollWidth - innerWidth}))
  assert.ok(overflow.vertical <= 1 && overflow.horizontal <= 1, `page scrolls at 390 px: ${JSON.stringify(overflow)}`)
  await narrow.screenshot({path: `${shots}/07-narrow-list.png`})
  await (await reveal(narrow, 'Plain hello')).click()
  await narrow.getByRole('heading', {name: 'Plain hello'}).waitFor()
  await narrow.locator('.mail-message-actions').first().waitFor()
  assert.equal(await narrow.locator('.mail-list-pane').isVisible(), false)
  await narrow.screenshot({path: `${shots}/08-narrow-reader.png`})
  await narrow.getByRole('button', {name: 'Back to messages'}).click()
  await reveal(narrow, 'Plain hello')
  // On a narrow screen the list is hidden behind the message. It has the focus when it comes back, however the message is closed.
  for (const close of [undefined, () => narrow.keyboard.press('Escape'), () => narrow.getByRole('button', {name: 'Mark as unread'}).press('Enter')]) {
    if (close) {
      await (await reveal(narrow, 'Plain hello')).click()
      await narrow.waitForFunction(() => document.activeElement?.id === 'mail-reader-subject')
      await close()
    }
    await narrow.waitForFunction(() => document.activeElement?.matches('.mail-list'), null, {timeout: 5000})
  }
  await narrow.getByRole('button', {name: 'Show mailboxes'}).click()
  await narrow.getByRole('navigation', {name: 'Mailboxes'}).getByRole('button', {name: 'Starred'}).click()
  await narrow.getByRole('heading', {name: 'Starred'}).waitFor()
  assert.deepEqual(await csp(narrow), [])
  pass('narrow-screen single-pane navigation with reader, back and navigation drawer')

  // Optional Contacts capability bound (host fixture standing in for the unmerged Contacts lookup).
  await narrow.request.post(origin + '/fixture/bindings', {data: {'org.fuzzypeanut.contacts.lookup': '1.0.0'}})
  const bound = await page({width: 1280, height: 860})
  await reveal(bound, 'Plain hello', 60)
  await bound.getByRole('button', {name: 'New message'}).click()
  const draft = bound.getByRole('dialog', {name: 'New message'})
  await draft.getByLabel('To', {exact: true}).fill('car')
  await draft.getByRole('option', {name: /Carol Example/}).waitFor()
  await bound.keyboard.press('Enter')
  await draft.locator('.mail-chip', {hasText: 'Carol Example'}).waitFor()
  await draft.getByLabel('To', {exact: true}).fill('zed@example.test')
  await bound.keyboard.press('Enter')
  await draft.locator('.mail-chip', {hasText: 'zed@example.test'}).waitFor()
  // A complete address is sent to as it was typed, although a suggestion contains it.
  await draft.getByLabel('To', {exact: true}).fill('b@example.test')
  await draft.getByRole('option', {name: /Bob Example/}).waitFor()
  const unsent = '**/api/v1/plugins/org.fuzzypeanut.mail/send'
  const refuse = route => route.fulfill({status: 400, contentType: 'application/json', body: '{"code":"INVALID_REQUEST"}'})
  await bound.route(unsent, refuse)
  await bound.keyboard.press('Control+Enter')
  await draft.getByRole('alert').filter({hasText: 'The message could not be sent.'}).waitFor()
  assert.deepEqual((await draft.locator('.mail-chip').allInnerTexts()).map(text => text.replace('×', '').trim()), ['Carol Example', 'zed@example.test', 'b@example.test'])
  await bound.unroute(unsent, refuse)
  await draft.getByRole('button', {name: 'Discard draft'}).click()
  await draft.getByRole('button', {name: 'Discard', exact: true}).click()
  await bound.request.post(origin + '/fixture/bindings', {data: {}})
  pass('authorized Contacts suggestions offered when the optional lookup is bound, with manual entry still available and a complete address kept as typed')

  // New message while the account list is still loading opens Compose, not "Connect a mailbox".
  {
    const context = await browser.newContext({viewport: {width: 1280, height: 860}, reducedMotion: 'reduce'})
    const early = await context.newPage()
    early.on('pageerror', pageError)
    await early.route('**/api/v1/plugins/org.fuzzypeanut.mail/accounts', async route => { await new Promise(r => setTimeout(r, 2000)); await route.continue() })
    await early.goto(origin + '/')
    await early.getByRole('button', {name: 'New message'}).click()
    const opened = early.getByRole('dialog', {name: 'New message'})
    await opened.getByLabel('To', {exact: true}).waitFor()
    assert.equal(await early.getByRole('heading', {name: 'Connect a mailbox'}).count(), 0)
    await opened.getByRole('button', {name: 'Discard draft'}).click()
    await opened.getByRole('button', {name: 'Discard', exact: true}).click()
    await opened.waitFor({state: 'detached'})
    await context.close()
    pass('New message pressed before the account list arrived waited for it and opened Compose instead of offering to connect a mailbox')
  }

  // Optional Files and Documents capabilities, served by the clearly identified TEST FIXTURE providers in host.py.
  // The signed Compose qualification repeats these workflows against the real signed Files application.
  await bound.request.post(origin + '/fixture/bindings', {data: {'org.fuzzypeanut.files.resources': '1.0.0', 'org.fuzzypeanut.documents.resources': '1.0.0'}})
  const office = await page({width: 1440, height: 900})
  await reveal(office, 'Plain hello', 60)
  const api = (path, init) => office.evaluate(async ([path, init]) => {
    const response = await fetch('/api/v1/plugins/org.fuzzypeanut.mail' + path, {...init, headers: {'X-FP-Organization': 'org-first', 'Content-Type': 'application/json', ...init?.headers}})
    return response.json()
  }, [path, init])
  await office.getByRole('button', {name: 'New message'}).click()
  const outgoing = office.getByRole('dialog', {name: 'New message'})
  await outgoing.getByPlaceholder('Subject').fill('Files attachments')
  await outgoing.getByText(/^Saved /).waitFor({timeout: 15000})
  await outgoing.getByRole('button', {name: 'Attach from Files'}).click()
  let picker = office.getByRole('dialog', {name: 'Attach from Files'})
  // The picker lies over Compose. It keeps the focus, and Escape closes only the picker.
  const inPicker = () => picker.evaluate(element => element.contains(document.activeElement))
  await office.waitForFunction(() => document.querySelector('.mail-files-picker')?.contains(document.activeElement))
  await office.keyboard.press('Shift+Tab')
  assert.ok(await inPicker(), 'Shift+Tab stays in the picker')
  await office.keyboard.press('Tab')
  assert.ok(await inPicker(), 'Tab stays in the picker')
  await office.keyboard.press('Escape')
  await picker.waitFor({state: 'detached'})
  assert.ok(await outgoing.isVisible(), 'Compose stays open')
  assert.ok(await outgoing.getByRole('button', {name: 'Attach from Files'}).evaluate(element => element === document.activeElement), 'the focus returned')
  await outgoing.getByRole('button', {name: 'Attach from Files'}).click()
  await picker.locator('label', {hasText: 'huge.iso'}).getByText(/too large to attach/).waitFor()
  assert.ok(await picker.locator('label', {hasText: 'huge.iso'}).getByRole('checkbox').isDisabled(), 'oversized file cannot be chosen')
  await picker.locator('label', {hasText: 'big.bin'}).getByRole('checkbox').check()
  // A Files link shows the provider's current title only when the provider resolves it for this member.
  await picker.locator('.mail-files-entry', {hasText: 'Quarterly plan'}).getByText('Copy as .fpdoc').waitFor()
  const withdrawnLink = picker.locator('.mail-files-entry', {hasText: 'Linked document (1)'})
  await withdrawnLink.getByText('Not available').waitFor()
  assert.equal(await withdrawnLink.getByRole('checkbox').count(), 0, 'an unresolvable link cannot be attached')
  await picker.getByRole('checkbox', {name: 'Attach a copy of Quarterly plan'}).check()
  await picker.getByRole('tab', {name: 'Documents'}).click()
  await picker.getByRole('checkbox', {name: 'Attach a copy of Board minutes'}).check()
  await picker.getByText('Attachments are copies. Recipients do not get access to the original in Files.').waitFor()
  await office.screenshot({path: `${shots}/09-attach-from-files.png`})
  await picker.getByRole('button', {name: 'Attach 3'}).click()
  const attached = outgoing.getByRole('list', {name: 'Attachments'})
  for (const name of ['big.bin', 'Quarterly plan.fpdoc', 'Board minutes.fpdoc']) await attached.getByText(name, {exact: true}).waitFor({timeout: 60000})
  await office.waitForFunction(() => !document.querySelector('.mail-uploads progress'), null, {timeout: 60000})
  const drafts = await api('/drafts')
  const draftId = (drafts.items ?? drafts).find(d => d.subject === 'Files attachments').id
  let stored = await api(`/draft?id=${draftId}`)
  assert.deepEqual(stored.attachments.map(a => [a.name, a.size, a.received]).sort(),
    [['Board minutes.fpdoc', 5_000_000, 5_000_000], ['Quarterly plan.fpdoc', 5_000_000, 5_000_000], ['big.bin', 9_000_000, 9_000_000]])
  pass('attached a 9 MB stored file and native .fpdoc copies of a Documents resource and of a Files link to one, each copied into the draft completely in bounded chunks; an unresolvable link showed only its alias as not available')

  await outgoing.getByRole('button', {name: 'Attach from Files'}).click()
  picker = office.getByRole('dialog', {name: 'Attach from Files'})
  await picker.locator('label', {hasText: 'revoked.pdf'}).getByRole('checkbox').check()
  // The cleanup request fails too: the partial attachment stays visible with its error and can be removed later.
  const cleanup = '**/api/v1/plugins/org.fuzzypeanut.mail/draft/attachment?id=*'
  await office.route(cleanup, route => route.request().method() === 'DELETE' ? route.abort('failed') : route.continue())
  await picker.getByRole('button', {name: 'Attach 1'}).click()
  await outgoing.getByRole('alert').getByText('revoked.pdf is no longer available to you.').waitFor()
  await outgoing.getByRole('list', {name: 'Attachments'}).locator('li.failed', {hasText: 'revoked.pdf'}).waitFor()
  await office.unroute(cleanup)
  await outgoing.getByRole('button', {name: 'Remove revoked.pdf'}).click()
  await outgoing.getByRole('list', {name: 'Attachments'}).locator('li', {hasText: 'revoked.pdf'}).waitFor({state: 'detached'})
  await outgoing.getByRole('button', {name: 'Attach from Files'}).click()
  picker = office.getByRole('dialog', {name: 'Attach from Files'})
  await picker.getByRole('tab', {name: 'Documents'}).click()
  await picker.getByRole('checkbox', {name: 'Attach a copy of Damaged export'}).check()
  await picker.getByRole('button', {name: 'Attach 1'}).click()
  await outgoing.getByRole('alert').getByText('Damaged export.fpdoc did not arrive intact and was not kept. Try again.').waitFor({timeout: 60000})
  // The application can't put everything into a copy: the member reads what they can do.
  await outgoing.getByRole('button', {name: 'Attach from Files'}).click()
  picker = office.getByRole('dialog', {name: 'Attach from Files'})
  await picker.getByRole('tab', {name: 'Documents'}).click()
  await picker.getByRole('checkbox', {name: 'Attach a copy of Discussed table'}).check()
  await picker.getByRole('button', {name: 'Attach 1'}).click()
  await outgoing.getByRole('alert').getByText(/^Discussed table.*: This item has content that a copy cannot keep\. .* choose File > Make a copy, and attach that copy instead\. You can also download the file in its application\.$/).waitFor({timeout: 60000})
  assert.equal(await outgoing.getByText('Provider text').count(), 0, 'the text of the application itself is not shown')
  stored = await api(`/draft?id=${draftId}`)
  assert.equal(stored.attachments.length, 3, 'refused and corrupted transfers left nothing in the draft')
  pass('access withdrawn at transfer time and a failed whole-file checksum were reported, and their partial attachments were removed; one whose cleanup failed stayed visible with its error and was removed on request')
  await outgoing.getByLabel('To', {exact: true}).fill('bob@example.test')
  await outgoing.getByLabel('To', {exact: true}).press('Enter')
  await outgoing.getByText(/^Saved /).waitFor({timeout: 15000})
  // The draft could be sent now. The shortcut for that does nothing while the picker is open.
  await outgoing.getByRole('button', {name: 'Attach from Files'}).click()
  await office.waitForFunction(() => document.querySelector('.mail-files-picker')?.contains(document.activeElement))
  const sends = []
  const noteSend = request => { if (new URL(request.url()).pathname.endsWith('/send')) sends.push(request.url()) }
  office.on('request', noteSend)
  for (const keys of ['Control+Enter', 'Meta+Enter']) {
    await office.keyboard.press(keys)
    await office.waitForTimeout(1500)
    assert.deepEqual(sends, [], `${keys} in the picker sends nothing`)
    assert.ok(await picker.isVisible() && await outgoing.isVisible(), `the picker and Compose stay open after ${keys}`)
  }
  assert.ok(!(await api('/submissions')).items.some(s => s.subject === 'Files attachments'), 'no submission exists')
  office.off('request', noteSend)
  await office.keyboard.press('Escape')
  await picker.waitFor({state: 'detached'})
  pass('Ctrl+Enter and Meta+Enter in the Files picker send nothing and leave the picker open')
  // The same while a time to send is being chosen, and while Mail asks whether to discard the draft.
  office.on('request', noteSend)
  const subjectField = outgoing.getByPlaceholder('Subject')
  const sendsNothing = async (control, where) => {
    for (const keys of ['Control+Enter', 'Meta+Enter']) {
      await control.press(keys)
      await office.waitForTimeout(1000)
      assert.deepEqual(sends, [], `${keys} ${where} sends nothing`)
      assert.ok(await outgoing.isVisible(), `Compose stays open after ${keys} ${where}`)
    }
  }
  await outgoing.getByRole('button', {name: 'Schedule send'}).click()
  const sendTime = outgoing.getByLabel('Pick date and time')
  await sendTime.fill('2099-01-02T08:00')
  await sendsNothing(sendTime, 'in the date of Schedule send')
  await sendsNothing(subjectField, 'in the subject while Schedule send is open')
  assert.equal(await sendTime.inputValue(), '2099-01-02T08:00', 'the date is kept')
  await outgoing.getByRole('button', {name: 'Schedule send'}).click()
  await outgoing.getByRole('button', {name: 'Discard draft'}).click()
  await sendsNothing(outgoing.getByRole('button', {name: 'Keep', exact: true}), 'on Keep')
  await sendsNothing(subjectField, 'in the subject while Mail asks whether to discard the draft')
  await outgoing.getByRole('button', {name: 'Keep', exact: true}).click()
  office.off('request', noteSend)
  pass('Ctrl+Enter and Meta+Enter send nothing while a time to send is chosen or Mail asks whether to discard the draft')
  // Delivery reliability: Mail accepts the message but the answer is lost on the way back (as a Gateway failure
  // would). Compose must recognize the accepted submission rather than report a failure that invites a resend.
  const sendRoute = '**/api/v1/plugins/org.fuzzypeanut.mail/send'
  await office.route(sendRoute, async route => { await route.fetch(); await route.fulfill({status: 503, body: ''}) })
  await outgoing.getByRole('button', {name: 'Send', exact: true}).click()
  await outgoing.waitFor({state: 'detached', timeout: 30000})
  await office.unroute(sendRoute)
  await office.getByRole('button', {name: /^Outbox/}).click()
  await office.locator('.mail-outbox-row', {hasText: 'Files attachments'}).getByText(/Sent/).waitFor({timeout: 120000})
  const submissions = async subject => (await api('/submissions')).items.filter(s => s.subject === subject)
  assert.equal((await submissions('Files attachments')).length, 1)
  pass('the draft with Files and Documents copies was sent; when its accepted response was lost, compose confirmed the submission and closed without an error')

  // The request never reaches Mail: compose stays open, says the outcome is unconfirmed, and a retry sends once.
  await office.getByRole('button', {name: 'New message'}).click()
  await outgoing.getByLabel('To', {exact: true}).fill('bob@example.test')
  await outgoing.getByLabel('To', {exact: true}).press('Enter')
  await outgoing.getByPlaceholder('Subject').fill('Lost request')
  await outgoing.getByText(/^Saved /).waitFor({timeout: 15000})
  await office.route(sendRoute, route => route.abort('failed'))
  await outgoing.getByRole('button', {name: 'Send', exact: true}).click()
  await outgoing.getByRole('alert').getByText('Mail could not confirm that the message was sent. Check the Outbox. Sending this draft again will not send it twice.').waitFor()
  await office.unroute(sendRoute)
  assert.equal((await submissions('Lost request')).length, 0)
  await outgoing.getByRole('button', {name: 'Send', exact: true}).click()
  await outgoing.waitFor({state: 'detached', timeout: 30000})
  await office.locator('.mail-outbox-row', {hasText: 'Lost request'}).getByText(/Sent/).waitFor({timeout: 120000})
  assert.equal((await submissions('Lost request')).length, 1)
  pass('a send request that never arrived kept the draft open with an unconfirmed-outcome message; sending again delivered it exactly once')

  // PRD 0063: trying a failed message again when its draft was edited, and while its draft is open in the editor.
  const login = (login, remove = false) => office.request.post(origin + '/fixture/login', {data: {login, remove}})
  const outboxAccount = (await api('/accounts', {method: 'POST', body: JSON.stringify({displayName: 'Grace Example', email: 'grace@example.test',
    provider: 'fixture', username: 'grace@example.test', password: 'grace-secret'})})).id
  await login('grace@example.test', true)
  const failedSend = async subject => {
    const draft = await api('/drafts', {method: 'POST', body: JSON.stringify({account: outboxAccount,
      fields: {to: [{name: '', address: 'bob@example.test'}], subject, html: '<p>First version</p>'}})})
    await api('/send', {method: 'POST', body: JSON.stringify({draft: draft.id, revision: draft.revision})})
  }
  await failedSend('Edited after failing')
  await failedSend('Open while sending')
  const retrying = await page({width: 1440, height: 900})
  await retrying.getByRole('button', {name: /^Outbox/}).click()
  const editing = retrying.getByRole('dialog', {name: 'New message'})
  const text = editing.getByRole('textbox', {name: 'Message body'})
  const entry = subject => retrying.locator('.mail-outbox-row', {hasText: subject})
  const press = async (subject, name) => { await entry(subject).getByRole('button', {name}).focus(); await retrying.keyboard.press('Enter') }
  await entry('Edited after failing').getByRole('button', {name: 'Try again'}).waitFor({timeout: 60000})
  await press('Edited after failing', 'Edit')
  await text.click()
  await retrying.keyboard.type('Corrected. ')
  // The edit can't be saved, but trying again would reach Mail: nothing may be sent.
  const saveRoute = '**/api/v1/plugins/org.fuzzypeanut.mail/draft?id=*'
  let retries = 0
  retrying.on('request', request => { if (request.url().includes('/submission/retry')) retries++ })
  await retrying.route(saveRoute, route => route.request().method() === 'PUT' ? route.fulfill({status: 503, body: ''}) : route.continue())
  await press('Edited after failing', 'Try again')
  await retrying.locator('.mail-toast', {hasText: 'Your latest changes could not be saved, so the message was not sent again.'}).waitFor()
  await text.getByText('Corrected.').waitFor()
  assert.equal(retries, 0)
  assert.equal((await submissions('Edited after failing'))[0].status, 'failed')
  await retrying.unroute(saveRoute)
  pass('trying again while the open editor could not save its edits sent nothing and kept the text')
  await text.click()
  await retrying.keyboard.type('Again. ')
  // No pause for the autosave: the edit must still count.
  await press('Edited after failing', 'Try again')
  await entry('Edited after failing').getByRole('alert').getByText('You edited this message after it failed, so it was not sent again. Choose Edit to send the current version.').waitFor()
  await editing.getByRole('button', {name: 'Save and close'}).click()
  await retrying.screenshot({path: `${shots}/13-outbox-draft-changed.png`})
  await press('Edited after failing', 'Edit')
  await text.getByText('Corrected.').waitFor()
  await editing.getByRole('button', {name: 'Save and close'}).click()
  assert.equal((await submissions('Edited after failing'))[0].status, 'failed')
  pass('trying again after an edit sent nothing, explained that the draft was edited and offered Edit, with the keyboard')

  // The Outbox reports the retried message as waiting until released, so that the short sending state can be checked.
  await entry('Open while sending').getByRole('button', {name: 'Try again'}).waitFor({timeout: 60000})
  let held = false
  await retrying.route('**/api/v1/plugins/org.fuzzypeanut.mail/submissions', async route => {
    const response = await route.fetch()
    const value = await response.json()
    if (held) for (const item of value.items) if (item.subject === 'Open while sending') Object.assign(item, {status: 'queued', errorCode: null})
    await route.fulfill({response, json: value})
  })
  const locked = async () => {
    await editing.getByRole('status').getByText('This message is being sent and can’t be edited.').waitFor()
    await text.getByText('First version').waitFor()
    assert.equal(await text.getAttribute('contenteditable'), 'false')
    assert.ok(await editing.getByPlaceholder('Subject').isDisabled())
    assert.equal(await editing.getByRole('button', {name: 'Send', exact: true}).count(), 0)
  }
  await press('Open while sending', 'Edit')
  await text.getByText('First version').waitFor()
  held = true
  await press('Open while sending', 'Try again')
  await locked()
  await retrying.screenshot({path: `${shots}/14-compose-being-sent.png`})
  await retrying.evaluate(() => { document.documentElement.dataset.theme = 'dark' })
  await retrying.screenshot({path: `${shots}/15-compose-being-sent-dark.png`})
  // Grace's login is still missing, so sending fails again and the draft can be edited again.
  await wait(async () => (await submissions('Open while sending'))[0].status === 'failed')
  held = false
  await retrying.waitForFunction(() => document.querySelector('.mail-compose [aria-label="Message body"]')?.getAttribute('contenteditable') === 'true', null, {timeout: 30000})
  await editing.getByRole('button', {name: 'Send', exact: true}).waitFor()
  await text.getByText('First version').waitFor()
  await login('grace.renewed@example.test')
  const refused = (await api('/accounts')).items.find(a => a.id === outboxAccount)
  await api(`/accounts?id=${outboxAccount}`, {method: 'PUT', headers: {'If-Match': `"${refused.revision}"`}, body: JSON.stringify({
    displayName: 'Grace Example', email: 'grace@example.test', provider: 'fixture', username: 'grace.renewed@example.test', password: 'synthetic'})})
  held = true
  await press('Open while sending', 'Try again')
  await locked()
  await wait(async () => (await submissions('Open while sending'))[0].status === 'relayed')
  held = false
  await editing.getByRole('status').getByText('This message was sent.').waitFor({timeout: 30000})
  await text.getByText('First version').waitFor()
  await editing.getByRole('button', {name: 'Save and close'}).click()
  await editing.waitFor({state: 'detached'})
  assert.deepEqual(await csp(retrying), [])
  await retrying.context().close()
  current = office
  const finished = (await api('/accounts')).items.find(a => a.id === outboxAccount)
  await api(`/accounts?id=${outboxAccount}`, {method: 'DELETE', headers: {'If-Match': `"${finished.revision}"`}})
  pass('an open editor kept its text and said that the message was being sent, could be edited again after a failure, and said when the message was sent')

  // PRD 0064: an invitation in a mailbox that the member may not send from. The account list answers as it does for a
  // member whose full access comes from a group; tests/run.sh covers the real group.
  const delegate = await page({width: 1440, height: 900})
  await (await reveal(delegate, 'Invitation: Planning', 60)).click()
  const reply = delegate.getByRole('group', {name: 'Reply to the invitation'})
  const answers = ['Accept', 'Maybe', 'Decline'].map(name => reply.getByRole('button', {name}))
  for (const answer of answers) assert.ok(await answer.isEnabled())
  const explanation = 'Ask the mailbox owner for individual full access to send from this address.'
  assert.equal(await delegate.getByText(explanation).count(), 0)
  await delegate.route('**/api/v1/plugins/org.fuzzypeanut.mail/accounts', async route => {
    const response = await route.fetch()
    const value = await response.json()
    await route.fulfill({response, json: {...value, items: value.items.map(a => ({...a, access: 'full', send: false}))}})
  })
  await delegate.reload()
  await delegate.locator('html[data-mounted=true]').waitFor()
  await (await reveal(delegate, 'Invitation: Planning', 60)).click()
  await delegate.getByText(explanation).waitFor()
  for (const answer of answers) {
    assert.ok(await answer.isDisabled())
    assert.equal(await answer.evaluate(el => document.getElementById(el.getAttribute('aria-describedby'))?.textContent), explanation)
  }
  await delegate.screenshot({path: `${shots}/16-invitation-no-send.png`})
  await delegate.context().close()
  current = office
  pass('invitation replies are offered to a member who may send, and disabled with a described reason for one who may not')
  await office.getByRole('button', {name: /^Inbox/}).first().click()

  await (await reveal(office, 'Report attached')).click()
  const fetched = office.waitForEvent('download')
  await office.getByRole('button', {name: /^report\.bin/}).click()
  const expected = createHash('sha256').update(await readFile(await (await fetched).path())).digest('hex')
  const state = async () => (await (await office.request.get(origin + '/fixture/files-state')).json())
  const saveTo = async (folder, {shared = false} = {}) => {
    await office.getByRole('button', {name: 'Save report.bin to Files'}).click()
    const destination = office.getByRole('dialog', {name: 'Save to Files'})
    if (shared) await destination.getByRole('tab', {name: 'Shared with me'}).click()
    await destination.getByRole('button', {name: new RegExp(folder)}).first().click()
    return destination
  }
  let destination = await saveTo('Projects')
  await nothingBelow(office, 'in the Files picker of a message', () => destination.getByRole('button', {name: 'Cancel'}).focus())
  await office.keyboard.press('Escape')
  await destination.waitFor({state: 'detached'})
  assert.ok(await office.getByRole('button', {name: 'Save report.bin to Files'}).isVisible(), 'Escape closes the picker, not the message')
  pass('no shortcut pressed in the Files picker changes the message below')
  destination = await saveTo('Projects')
  await office.screenshot({path: `${shots}/10-save-to-files.png`})
  await destination.getByRole('button', {name: 'Save in Projects'}).click()
  await office.getByRole('status').getByText('Saved to Projects.').waitFor({timeout: 60000})
  destination = await saveTo('Projects')
  await destination.getByRole('button', {name: 'Save in Projects'}).click()
  await office.getByRole('status').getByText('Saved to Projects as report (1).bin (a file with that name already exists).').waitFor({timeout: 60000})
  const saved = (await state()).files.filter(f => f.parent === 'Projects' && f.name.startsWith('report'))
  assert.deepEqual(saved.map(f => [f.name, f.size, f.sha256]).sort(), [['report (1).bin', 2_600_000, expected], ['report.bin', 2_600_000, expected]])
  pass('saved a received attachment into a chosen Files folder with an identical SHA-256, and a second save was numbered predictably')

  destination = await saveTo('Team share', {shared: true})
  assert.ok(await destination.getByRole('button', {name: 'Save in Team share'}).isDisabled(), 'view-only folder is not a destination')
  await destination.getByText('You can only save into folders you can edit.').waitFor()
  await destination.getByRole('button', {name: 'Cancel'}).click()
  destination = await saveTo('Full')
  await destination.getByRole('button', {name: 'Save in Full'}).click()
  await office.getByRole('alert').getByText('There is not enough storage space in Files for report.bin.').waitFor()
  assert.equal((await state()).uploads, 0, 'the refused upload left nothing behind')
  destination = await saveTo('Team drop', {shared: true})
  await destination.getByRole('button', {name: 'Save in Team drop'}).click()
  await office.getByRole('status').getByText('Saved to Team drop.').waitFor({timeout: 60000})
  pass('view-only folders cannot be chosen, a quota refusal is explained without leaving a partial upload, and a shared folder the member can edit accepts the copy')

  // Files stores the copy but the answer is lost: Mail must not discard it or report a plain failure.
  const completeRoute = '**/api/v1/plugins/org.fuzzypeanut.files/upload/complete*'
  await office.route(completeRoute, async route => { await route.fetch(); await route.fulfill({status: 502, body: ''}) })
  destination = await saveTo('Team drop', {shared: true})
  await destination.getByRole('button', {name: 'Save in Team drop'}).click()
  await office.getByText('Mail could not confirm the save. report.bin may already be in Files; check the folder before saving again.').first().waitFor({timeout: 60000})
  await office.unroute(completeRoute)
  const drop = (await state()).files.filter(f => f.parent === 'Team drop' && f.name.startsWith('report'))
  assert.deepEqual(drop.map(f => f.name).sort(), ['report (1).bin', 'report.bin'])
  assert.equal((await state()).uploads, 0)
  pass('a save whose completion answer was lost was reported as unconfirmed, and the stored copy was kept rather than discarded')

  await office.request.post(origin + '/fixture/bindings', {data: {}})
  const unbound = await page({width: 1280, height: 860})
  await (await reveal(unbound, 'Report attached', 60)).click()
  await unbound.getByRole('button', {name: /^report\.bin/}).waitFor()
  assert.equal(await unbound.getByRole('button', {name: 'Save report.bin to Files'}).count(), 0)
  await unbound.getByRole('button', {name: 'New message'}).click()
  const plain = unbound.getByRole('dialog', {name: 'New message'})
  await plain.getByRole('button', {name: 'Attach files'}).waitFor()
  assert.equal(await plain.getByRole('button', {name: 'Attach from Files'}).count(), 0)
  await plain.getByRole('button', {name: 'Discard draft'}).click()
  await plain.getByRole('button', {name: 'Discard', exact: true}).click()
  pass('without the Files capability, Mail hides Attach from Files and Save to Files and keeps local attachments working')

  // Multiple accounts (M2-01): a second mailbox joins the unified Inbox; each account's Inbox shows only its own mail.
  await unbound.getByRole('button', {name: 'Add account'}).click()
  await unbound.getByLabel('Your name').fill('Dave Example')
  await unbound.getByLabel('Email address').fill('dave@example.test')
  await unbound.getByLabel('Password', {exact: true}).fill('dave-secret')
  await unbound.getByRole('button', {name: 'Connect', exact: true}).click()
  const allInboxes = unbound.getByRole('navigation', {name: 'Mailboxes'}).getByRole('button', {name: /^All inboxes/})
  await allInboxes.waitFor({timeout: 60000})
  await allInboxes.click()
  await unbound.getByRole('heading', {name: 'Inbox'}).waitFor()
  const daveRow = await reveal(unbound, 'Dave only', 120)
  assert.equal((await daveRow.locator('.mail-account-tag').innerText()).trim(), 'dave')
  assert.equal((await (await reveal(unbound, 'Plain hello')).locator('.mail-account-tag').innerText()).trim(), 'alice')
  await unbound.screenshot({path: `${shots}/11-all-inboxes.png`})
  const listed = async () => {
    const seen = new Set()
    const list = unbound.locator('.mail-list')
    await list.evaluate(el => { el.scrollTop = 0 })
    for (let i = 0; i < 200; i++) {
      for (const text of await unbound.locator('.mail-row .mail-row-subject').allInnerTexts()) seen.add(text.replace(/^Unread\.\s*/, '').trim())
      const end = await list.evaluate(el => { el.scrollBy(0, el.clientHeight * 0.8); return el.scrollTop + el.clientHeight >= el.scrollHeight - 2 })
      await unbound.waitForTimeout(80)
      if (end && await list.getAttribute('aria-rowcount') !== '-1') break
    }
    return seen
  }
  const accountInbox = email => unbound.getByRole('region', {name: email}).getByRole('button', {name: /^Inbox/})
  await accountInbox('dave@example.test').click()
  await row(unbound, 'Dave only').waitFor()
  const daves = await listed()
  assert.deepEqual([...daves], ['Dave only'], 'Dave\'s Inbox lists only Dave\'s mail')
  assert.equal(await unbound.locator('.mail-account-tag').count(), 0, 'no account tag inside one account')
  await unbound.screenshot({path: `${shots}/12-account-inbox.png`})
  await accountInbox('alice@example.test').click()
  await reveal(unbound, 'Plain hello')
  const alices = await listed()
  assert.ok(alices.has('Plain hello') && alices.has('Rich newsletter') && !alices.has('Dave only'), [...alices].join(', '))
  pass('a second account joined through Add account; All inboxes showed both accounts\' mail with account tags; each account\'s Inbox listed only its own mail')
  // PRD 0101: a draft with a picture that goes to another account and back keeps it, also when it is opened again.
  {
    await unbound.getByRole('button', {name: 'New message'}).click()
    const surface = plain.getByRole('textbox', {name: 'Message body'}), picture = surface.getByRole('img', {name: 'Costs by month'}), from = plain.getByLabel('From')
    const drawn = async () => {
      await picture.waitFor()
      for (let n = 0; n < 100; n++) {
        if (await picture.evaluate(canvas => canvas.getContext('2d').getImageData(5, 5, 1, 1).data[0] === 204)) return
        await unbound.waitForTimeout(100)
      }
      assert.fail('the picture is drawn')
    }
    await plain.getByPlaceholder('Subject').fill('Browser two accounts')
    await surface.click()
    await surface.evaluate(async element => {
      const canvas = Object.assign(document.createElement('canvas'), {width: 64, height: 32})
      const context = canvas.getContext('2d')
      context.fillStyle = '#c00'
      context.fillRect(0, 0, 64, 32)
      const data = new DataTransfer()
      data.items.add(new File([await new Promise(done => canvas.toBlob(done))], 'chart.png', {type: 'image/png'}))
      element.dispatchEvent(new ClipboardEvent('paste', {clipboardData: data, bubbles: true, cancelable: true}))
    })
    await plain.getByRole('textbox', {name: 'Alternative text'}).fill('Costs by month')
    const first = await from.inputValue()
    const values = await from.locator('option').evaluateAll(options => options.map(option => option.value))
    assert.equal(values.length, 2)
    for (const value of [values.find(other => other !== first), first]) {
      const saved = unbound.waitForResponse(response => response.request().method() === 'PUT' && response.url().includes('/draft?') && response.ok()
        && response.request().postDataJSON().account === value)
      await from.selectOption(value)
      await saved
      await drawn()
      await plain.getByRole('button', {name: 'Save and close'}).click()
      await plain.waitFor({state: 'detached'})
      await unbound.getByRole('navigation', {name: 'Mailboxes'}).getByRole('button', {name: /^Drafts/}).first().click()
      await unbound.getByRole('button', {name: /Browser two accounts/}).first().click()
      await drawn()
      assert.equal(await from.inputValue(), value)
    }
    await plain.getByRole('button', {name: 'Discard draft'}).click()
    await plain.getByRole('button', {name: 'Discard', exact: true}).click()
    await plain.waitFor({state: 'detached'})
    pass('a draft that went to another account and back kept its picture')
  }
  // Remove the second account again so the notification check below starts from Alice's single mailbox.
  await unbound.getByRole('button', {name: 'Settings for dave@example.test'}).click()
  await unbound.getByRole('button', {name: 'Remove account…'}).click()
  await unbound.getByRole('button', {name: 'Remove dave@example.test'}).click()
  await unbound.locator('.mail-toast', {hasText: 'Account removed.'}).waitFor()
  await unbound.getByRole('navigation', {name: 'Mailboxes'}).getByRole('button', {name: /^Inbox/}).first().waitFor()

  // PRD 0067 B-6, B-7 and B-8: blocking from the reader, with an undo, and what a blocked message in Junk says.
  {
    const tab = await page({width: 1280, height: 860})
    await reveal(tab, 'Plain hello', 60)
    const route = '/api/v1/plugins/org.fuzzypeanut.mail/settings/personal'
    const setting = 'org.fuzzypeanut.mail.blocked-senders'
    const personal = () => tab.evaluate(async route => (await fetch(route, {headers: {'X-FP-Organization': 'org-first'}})).json(), route)
    const mine = async () => (await personal()).values[setting] ?? []
    const elsewhere = entries => tab.evaluate(async ({route, setting, entries}) => {
      const headers = {'X-FP-Organization': 'org-first'}
      const {revision} = await (await fetch(route, {headers})).json()
      return (await fetch(route, {method: 'PUT', headers: {...headers, 'Content-Type': 'application/json'},
        body: JSON.stringify({revision, requestId: crypto.randomUUID(), values: {[setting]: entries}})})).status
    }, {route, setting, entries})
    const deliver = async (subject, from) => {
      const response = await tab.request.post(origin + '/fixture/deliver', {data: {subject, body: `Synthetic body of ${subject}`, from}})
      assert.equal(response.status(), 204)
    }
    const nav = tab.getByRole('navigation', {name: 'Mailboxes'})
    // Synchronize and open the folder until the message is listed there.
    const listed = async (folder, subject, seconds = 150) => {
      for (const deadline = Date.now() + seconds * 1000; Date.now() < deadline;) {
        await tab.getByRole('button', {name: 'Check for new mail'}).click()
        await tab.waitForTimeout(1500)
        const button = nav.getByRole('button', {name: new RegExp('^' + folder)}).first()
        if (!await button.count()) continue
        await button.click()
        await tab.waitForTimeout(700)
        if (await row(tab, subject).count()) return row(tab, subject)
      }
      throw new Error(`${subject} did not appear in ${folder}`)
    }
    const open = async (folder, subject, sender) => {
      await (await listed(folder, subject)).click()
      const message = tab.getByRole('region', {name: `Message from ${sender}`})
      await message.getByRole('button', {name: 'Reply', exact: true}).waitFor()
      return message
    }
    const provider = 'synthetic-fixture-not-a-real-mailbox-0067@gmail.com'
    await deliver('Pest before the block', ['Pat Pest <pat@pest.test>'])
    await deliver('Bulk before the block', ['Bulk News <news@mail.bulkmail.test>'])
    await deliver('Provider before the block', [`Provider Person <${provider}>`])
    await deliver('Fullwidth before the block', ['Wide Person <fullwidth-0067@gmail.com>'])
    await deliver('Separator before the block', ['Stop Person <separator-0067@gmail.com>'])
    assert.deepEqual(await mine(), [])

    // B-7: Block sender, and its undo.
    let message = await open('Inbox', 'Pest before the block', 'Pat Pest')
    await message.getByRole('button', {name: 'Block sender'}).click()
    let status = message.getByRole('status')
    await status.getByText('pat@pest.test is blocked.').waitFor()
    assert.deepEqual(await mine(), ['pat@pest.test'])
    // B-6 and the PRD's wording: later mail only, moved to Junk, and no claim that delivery is refused.
    let text = await status.innerText()
    assert.match(text, /arrives from now on is moved to Junk/)
    assert.match(text, /already arrived stay where they are/)
    assert.doesNotMatch(text, /refus|reject|bounc|deliver/i)
    assert.equal(await row(tab, 'Pest before the block').count(), 1, 'the message that was already there stayed in the Inbox')
    await status.getByRole('button', {name: 'Undo'}).click()
    await status.getByText('pat@pest.test is no longer blocked.').waitFor()
    assert.match(await status.innerText(), /already moved to Junk stay there/)
    assert.deepEqual(await mine(), [])
    pass('Block sender in the reader stored the From address in the member\'s own blocked senders, said that later mail is moved to Junk and earlier mail stays, and Undo took it off again')

    // B-7: Block domain. An ordinary domain needs no question; Undo removes only what this block added.
    message = await open('Inbox', 'Bulk before the block', 'Bulk News')
    assert.equal(await elsewhere(['kept.test']), 200)
    await message.getByRole('button', {name: 'Block domain'}).click()
    status = message.getByRole('status')
    await status.getByText('mail.bulkmail.test is blocked.').waitFor()
    assert.equal(await message.getByRole('alertdialog').count(), 0)
    assert.deepEqual(await mine(), ['kept.test', 'mail.bulkmail.test'])
    await status.getByRole('button', {name: 'Undo'}).click()
    await status.getByText('mail.bulkmail.test is no longer blocked.').waitFor()
    assert.deepEqual(await mine(), ['kept.test'], 'Undo left the entry that was made elsewhere')
    assert.equal(await elsewhere([]), 200)
    pass('Block domain stored the sender\'s domain without a question for an ordinary domain, beside an entry made elsewhere, and Undo removed only its own entry')

    // B-7: a widely used provider's domain is blocked only after the member confirms.
    message = await open('Inbox', 'Provider before the block', 'Provider Person')
    await message.getByRole('button', {name: 'Block domain'}).click()
    const question = message.getByRole('alertdialog', {name: 'Block everyone at gmail.com?'})
    await question.waitFor()
    assert.match(await question.innerText(), /Very many people use gmail\.com/)
    await tab.waitForTimeout(1000)
    assert.deepEqual(await mine(), [], 'nothing is blocked before the member confirms')
    // The question has the focus on Cancel. No shortcut acts on the message, and Escape closes the question only.
    const atButton = name => tab.waitForFunction(name => document.activeElement?.textContent.trim() === name, name, {timeout: 5000})
    const reading = await tab.locator('#mail-reader-subject').innerText()
    await atButton('Cancel')
    await tab.keyboard.press('e')
    await tab.waitForTimeout(500)
    assert.ok(await question.isVisible(), 'e does nothing in the question')
    await tab.keyboard.press('Escape')
    await question.waitFor({state: 'detached'})
    await atButton('Block domain')
    assert.equal(await tab.locator('#mail-reader-subject').innerText(), reading, 'the message stays open')
    assert.deepEqual(await mine(), [], 'Escape blocked nothing')
    await tab.keyboard.press('Enter')
    await question.waitFor()
    await question.getByRole('button', {name: 'Cancel'}).click()
    await question.waitFor({state: 'detached'})
    await tab.waitForTimeout(1000)
    assert.deepEqual(await mine(), [], 'Cancel blocked nothing')
    await message.getByRole('button', {name: 'Block domain'}).click()
    await question.getByRole('button', {name: 'Block gmail.com'}).click()
    status = message.getByRole('status')
    await status.getByText('gmail.com is blocked.').waitFor()
    assert.deepEqual(await mine(), ['gmail.com'])
    await status.getByRole('button', {name: 'Undo'}).click()
    await status.getByText('gmail.com is no longer blocked.').waitFor()
    assert.deepEqual(await mine(), [])
    // One sender at that provider is blocked without a question.
    await message.getByRole('button', {name: 'Block sender'}).click()
    await status.getByText(`${provider} is blocked.`).waitFor()
    assert.equal(await message.getByRole('alertdialog').count(), 0)
    await status.getByRole('button', {name: 'Undo'}).click()
    await status.getByText(`${provider} is no longer blocked.`).waitFor()
    assert.deepEqual(await mine(), [])
    pass('Block domain for gmail.com asked first: nothing was stored before the answer or after Cancel, and the domain was stored after confirming; one sender there was blocked without a question')

    // B-7: the question is asked about the entry as it will be stored. A sender can spell a provider's domain so that it
    // reads differently and is stored the same: fullwidth letters, or the ideographic full stop. The test mail server
    // turns those characters into question marks, so the two From addresses get their spelling where the module reads
    // them, in the answers of the Mail API; everything from the click to the stored entry is the real module and service.
    const spellings = [['Fullwidth before the block', 'Wide Person', 'fullwidth-0067@gmail.com', 'fullwidth-0067@\uff47\uff4d\uff41\uff49\uff4c.com'],
      ['Separator before the block', 'Stop Person', 'separator-0067@gmail.com', 'separator-0067@gmail\u3002com']]
    const respell = async intercepted => {
      // Only what the module reads about messages. The settings are read as the service stored them.
      if (intercepted.request().method() !== 'GET' || intercepted.request().url().includes('/settings/')) return intercepted.fallback()
      const response = await intercepted.fetch()
      if (!(response.headers()['content-type'] ?? '').includes('json')) return intercepted.fulfill({response})
      let body = await response.text()
      for (const [, , delivered, spelled] of spellings) body = body.replaceAll(delivered, spelled)
      return intercepted.fulfill({response, body})
    }
    // Every write of the personal settings that the module sends, with the list it carries.
    const puts = []
    tab.on('request', request => { if (request.method() === 'PUT' && request.url().endsWith(route)) puts.push(request.postDataJSON().values[setting]) })
    await tab.route('**/api/v1/plugins/org.fuzzypeanut.mail/**', respell)
    for (const [subject, name, delivered, spelled] of spellings) {
      message = await open('Inbox', subject, name)
      assert.equal(await message.getByRole('button', {name: 'Block sender'}).getAttribute('title'), `Block ${spelled}`, 'the reader has the From address as the sender spelled it')
      const revision = (await personal()).revision
      puts.length = 0
      await message.getByRole('button', {name: 'Block domain'}).click()
      const asks = message.getByRole('alertdialog', {name: 'Block everyone at gmail.com?'})
      await asks.waitFor()
      await tab.waitForTimeout(1000)
      assert.deepEqual(puts, [], 'nothing is sent before the member confirms')
      assert.equal((await personal()).revision, revision)
      await asks.getByRole('button', {name: 'Cancel'}).click()
      await asks.waitFor({state: 'detached'})
      await tab.waitForTimeout(1000)
      assert.deepEqual(puts, [], 'Cancel sent nothing')
      assert.equal((await personal()).revision, revision)
      assert.deepEqual(await mine(), [])
      await message.getByRole('button', {name: 'Block domain'}).click()
      await asks.getByRole('button', {name: 'Block gmail.com'}).click()
      status = message.getByRole('status')
      await status.getByText('gmail.com is blocked.').waitFor()
      assert.deepEqual(puts, [['gmail.com']], 'one write, with the entry that was confirmed')
      assert.deepEqual(await mine(), ['gmail.com'])
      assert.equal((await personal()).revision, revision + 1)
      await status.getByRole('button', {name: 'Undo'}).click()
      await status.getByText('gmail.com is no longer blocked.').waitFor()
      assert.deepEqual(await mine(), [])
      // One sender is blocked without a question, in whatever spelling; the service stores the address in its own form.
      await message.getByRole('button', {name: 'Block sender'}).click()
      await status.getByText(`${spelled} is blocked.`).waitFor()
      assert.equal(await message.getByRole('alertdialog').count(), 0)
      assert.deepEqual(await mine(), [delivered])
      await status.getByRole('button', {name: 'Undo'}).click()
      await status.getByText(`${spelled} is no longer blocked.`).waitFor()
      assert.deepEqual(await mine(), [])
    }
    await tab.unroute('**/api/v1/plugins/org.fuzzypeanut.mail/**', respell)
    pass('Block domain for a From address that spells gmail.com with fullwidth letters, or with an ideographic full stop, asked about gmail.com: no write and no new revision before the answer or after Cancel, one write of exactly gmail.com after confirming, and Undo took it off; the one sender was blocked without a question')

    // The write follows the personal settings contract. 1. Another editor changes the list between this window's read
    // and its write: the service refuses the old revision, and the block is made again on top of the latest list.
    message = await open('Inbox', 'Pest before the block', 'Pat Pest')
    const writes = []
    tab.on('response', response => { if (response.request().method() === 'PUT' && response.url().endsWith('/settings/personal')) writes.push(response.status()) })
    let held = 0
    const staleOnce = async intercepted => {
      if (intercepted.request().method() !== 'PUT' || ++held !== 1) return intercepted.fallback()
      assert.equal(await elsewhere(['elsewhere.test']), 200)
      writes.length = 0
      return intercepted.fallback()
    }
    await tab.route('**' + route, staleOnce)
    await message.getByRole('button', {name: 'Block sender'}).click()
    status = message.getByRole('status')
    await status.getByText('pat@pest.test is blocked.').waitFor()
    await tab.unroute('**' + route, staleOnce)
    assert.deepEqual(writes, [409, 200])
    assert.deepEqual(await mine(), ['elsewhere.test', 'pat@pest.test'], 'the entry made elsewhere was kept')
    await status.getByRole('button', {name: 'Undo'}).click()
    await status.getByText('pat@pest.test is no longer blocked.').waitFor()
    assert.deepEqual(await mine(), ['elsewhere.test'])
    // 2. The answer to a write is lost after the service stored it. Nothing is claimed; Try again sends the same request
    //    again, the service answers with what it stored, and the list changed exactly once.
    let before = (await personal()).revision
    const bodies = []
    held = 0
    const lostOnce = async intercepted => {
      if (intercepted.request().method() !== 'PUT') return intercepted.fallback()
      bodies.push(intercepted.request().postData())
      if (++held !== 1) return intercepted.fallback()
      await intercepted.fetch()
      return intercepted.abort('connectionfailed')
    }
    await tab.route('**' + route, lostOnce)
    await message.getByRole('button', {name: 'Block sender'}).click()
    const failed = message.getByRole('alert')
    await failed.getByText('Mail could not confirm that pat@pest.test is blocked.').waitFor()
    assert.equal(await message.getByRole('status').count(), 0, 'no success is reported for a write without an answer')
    await failed.getByRole('button', {name: 'Try again'}).click()
    await status.getByText('pat@pest.test is blocked.').waitFor()
    await tab.unroute('**' + route, lostOnce)
    assert.equal(bodies.length, 2)
    assert.equal(bodies[0], bodies[1], 'the same request, with its request ID, was sent again')
    assert.deepEqual(await mine(), ['elsewhere.test', 'pat@pest.test'])
    assert.equal((await personal()).revision, before + 1, 'the list changed once')
    // Undo still knows what this block added.
    await status.getByRole('button', {name: 'Undo'}).click()
    await status.getByText('pat@pest.test is no longer blocked.').waitFor()
    assert.deepEqual(await mine(), ['elsewhere.test'])
    // 3. A write that never reaches the service changes nothing, and says so.
    before = (await personal()).revision
    held = 0
    const cutOnce = async intercepted => intercepted.request().method() === 'PUT' && ++held === 1 ? intercepted.abort('connectionfailed') : intercepted.fallback()
    await tab.route('**' + route, cutOnce)
    await message.getByRole('button', {name: 'Block sender'}).click()
    await failed.getByText('Mail could not confirm that pat@pest.test is blocked.').waitFor()
    assert.equal((await personal()).revision, before)
    await failed.getByRole('button', {name: 'Try again'}).click()
    await status.getByText('pat@pest.test is blocked.').waitFor()
    await tab.unroute('**' + route, cutOnce)
    assert.deepEqual(await mine(), ['elsewhere.test', 'pat@pest.test'])
    assert.equal(await elsewhere(['pat@pest.test']), 200)
    pass('a block kept an entry that another editor stored between its read and its write; a write whose answer was lost reported a failure and, tried again, was sent as the same request and stored once; a write that was cut stored nothing until it was tried again')

    // B-6 and B-8: mail that arrives after the block is in Junk and says who blocks it; the earlier message stayed.
    await deliver('Pest after the block', ['Pat Pest <pat@pest.test>'])
    message = await open('Junk', 'Pest after the block', 'Pat Pest')
    let note = message.getByRole('note', {name: 'Blocked sender'})
    await note.waitFor()
    assert.deepEqual(await note.getByRole('listitem').allInnerTexts().then(items => items.map(item => item.replace(/\s+/g, ' ').trim())), ['Blocked by you pat@pest.test'])
    assert.match(await note.innerText(), /is moved to Junk when it arrives/)
    assert.doesNotMatch(await note.innerText(), /refus|reject|bounc/i)
    await tab.screenshot({path: `${shots}/b8-blocked-by-you.png`})
    // The link leads to that entry in the member's own list.
    await note.getByRole('button', {name: 'Show pat@pest.test in your blocked senders'}).click()
    const list = tab.getByRole('list', {name: 'Your blocked senders'})
    await list.waitFor()
    assert.deepEqual(await list.locator('li[aria-current="true"]').allInnerTexts().then(items => items.map(item => item.replace(/\s+/g, ' ').trim())), ['pat@pest.test Remove'])
    assert.equal(await tab.evaluate(() => document.activeElement?.getAttribute('aria-label')), 'Remove pat@pest.test', 'the entry has the focus')
    const section = tab.getByRole('group', {name: 'Blocked senders', exact: true})
    text = (await section.innerText()).replace(/\s+/g, ' ')
    assert.match(text, /is moved to Junk\. It is not refused/)
    assert.match(text, /applies to mail that arrives from now on/)
    assert.match(text, /removing a sender does not move earlier messages back from Junk/)
    await tab.screenshot({path: `${shots}/b8-blocked-senders.png`})
    // The settings list adds and removes entries too.
    await section.getByLabel('Address or domain to block').fill('MineList-UI.test')
    await section.getByRole('button', {name: 'Block', exact: true}).click()
    await list.getByText('minelist-ui.test').waitFor()
    assert.deepEqual(await mine(), ['pat@pest.test', 'minelist-ui.test'])
    await section.getByLabel('Address or domain to block').fill('not an address')
    await section.getByRole('button', {name: 'Block', exact: true}).click()
    await section.getByRole('alert').getByText('could not be blocked').waitFor()
    assert.deepEqual(await mine(), ['pat@pest.test', 'minelist-ui.test'])
    // B-7: a domain typed here is asked about like one from the reader, in the form in which it is stored.
    const typed = section.getByLabel('Address or domain to block')
    const add = section.getByRole('button', {name: 'Block', exact: true})
    const asks = section.getByRole('alertdialog', {name: 'Block everyone at gmail.com?'})
    before = (await personal()).revision
    puts.length = 0
    for (const spelled of ['gmail.com', '\uff27\uff2d\uff21\uff29\uff2c\u3002\uff43\uff4f\uff4d']) {
      await typed.fill(spelled)
      await add.click()
      await asks.waitFor()
      assert.match(await asks.innerText(), /Very many people use gmail\.com/)
      await tab.waitForTimeout(1000)
      assert.deepEqual(puts, [], 'nothing is sent before the member confirms')
      await asks.getByRole('button', {name: 'Cancel'}).click()
      await asks.waitFor({state: 'detached'})
      await tab.waitForTimeout(1000)
      assert.deepEqual(puts, [], 'Cancel sent nothing')
      assert.equal((await personal()).revision, before)
      assert.deepEqual(await mine(), ['pat@pest.test', 'minelist-ui.test'])
    }
    await add.click()
    await asks.getByRole('button', {name: 'Block gmail.com'}).click()
    await list.getByText('gmail.com', {exact: true}).waitFor()
    assert.deepEqual(puts, [['pat@pest.test', 'minelist-ui.test', 'gmail.com']], 'one write, with the entry that was confirmed')
    assert.deepEqual(await mine(), ['pat@pest.test', 'minelist-ui.test', 'gmail.com'])
    assert.equal((await personal()).revision, before + 1)
    // B-7: the question does not depend on the list that this window loaded. A second window takes gmail.com off the list;
    // this one still shows it. Blocking it here writes on the latest list, where it is new, so it is asked about first.
    const second = await tab.context().newPage()
    await second.goto(origin + '/')
    await second.locator('html[data-mounted=true]').waitFor()
    await second.getByRole('button', {name: 'Mail settings'}).click()
    await second.getByRole('list', {name: 'Your blocked senders'}).getByRole('button', {name: 'Remove gmail.com'}).click()
    await second.locator('.mail-toast', {hasText: 'gmail.com is no longer blocked.'}).waitFor()
    await second.close()
    assert.deepEqual(await mine(), ['pat@pest.test', 'minelist-ui.test'])
    assert.equal(await list.getByText('gmail.com', {exact: true}).count(), 1, 'this window still shows the entry that the other one removed')
    before = (await personal()).revision
    puts.length = 0
    await typed.fill('gmail.com')
    await add.click()
    await asks.waitFor()
    await tab.waitForTimeout(1000)
    assert.deepEqual(puts, [], 'nothing is sent before the member confirms')
    assert.equal((await personal()).revision, before)
    await asks.getByRole('button', {name: 'Cancel'}).click()
    await asks.waitFor({state: 'detached'})
    await tab.waitForTimeout(1000)
    assert.deepEqual(puts, [], 'Cancel sent nothing')
    assert.equal((await personal()).revision, before)
    assert.deepEqual(await mine(), ['pat@pest.test', 'minelist-ui.test'])
    await add.click()
    // The toast of the first block may still be shown, so the write itself is awaited.
    const [written] = await Promise.all([tab.waitForResponse(response => response.request().method() === 'PUT' && response.url().endsWith(route)),
      asks.getByRole('button', {name: 'Block gmail.com'}).click()])
    assert.equal(written.status(), 200)
    await asks.waitFor({state: 'detached'})
    await tab.waitForTimeout(1000)
    assert.deepEqual(puts, [['pat@pest.test', 'minelist-ui.test', 'gmail.com']], 'one write, with the entry that was confirmed')
    assert.deepEqual(await mine(), ['pat@pest.test', 'minelist-ui.test', 'gmail.com'])
    assert.equal((await personal()).revision, before + 1)
    pass('a provider\'s domain that another window had removed, typed in a settings window that still listed it, was asked about: no write and no new revision before the answer or after Cancel, and one write of exactly gmail.com after confirming')
    // One sender at the provider is blocked without a question.
    await typed.fill('someone-0067@gmail.com')
    await add.click()
    await list.getByText('someone-0067@gmail.com', {exact: true}).waitFor()
    assert.equal(await section.getByRole('alertdialog').count(), 0)
    assert.equal(puts.length, 2)
    for (const entry of ['gmail.com', 'someone-0067@gmail.com']) {
      await list.getByRole('button', {name: `Remove ${entry}`}).click()
      await tab.locator('.mail-toast', {hasText: `${entry} is no longer blocked.`}).waitFor()
    }
    assert.deepEqual(await mine(), ['pat@pest.test', 'minelist-ui.test'])
    pass('a widely used provider\'s domain typed in the settings, plainly or in fullwidth letters with an ideographic full stop, was asked about as gmail.com: no write and no new revision before the answer or after Cancel, and one write of exactly gmail.com after confirming; an address there was blocked without a question')
    await list.getByRole('button', {name: 'Remove pat@pest.test'}).click()
    await tab.locator('.mail-toast', {hasText: 'pat@pest.test is no longer blocked.'}).waitFor()
    assert.deepEqual(await mine(), ['minelist-ui.test'])
    await tab.locator('.mail-sheet').getByRole('button', {name: 'Close', exact: true}).first().click()
    // B-6: removing the entry moved nothing back, and the message no longer names a level.
    message = await open('Inbox', 'Pest before the block', 'Pat Pest')
    message = await open('Junk', 'Pest after the block', 'Pat Pest')
    assert.equal(await message.getByRole('note', {name: 'Blocked sender'}).count(), 0)
    await nav.getByRole('button', {name: /^Inbox/}).first().click()
    await row(tab, 'Pest before the block').waitFor()
    assert.equal(await row(tab, 'Pest after the block').count(), 0, 'removing the entry moved nothing back to the Inbox')
    pass('mail that arrived after the block was in Junk and said Blocked by you with a link to the entry in the settings, which say that mail is moved to Junk and not refused, that blocking applies to later mail and that removing an entry moves nothing back; after the entry was removed the message stayed in Junk and named no level')

    // B-8: every level that blocks the message is named. The lists of the server and the organization are not shown.
    assert.equal((await tab.request.post(origin + '/fixture/levels', {data: {server: ['serverlist-ui.test'], organization: ['orglist-ui.test'], domains: ['example.test']}})).status(), 204)
    await deliver('Three levels', ['Server Sender <a@serverlist-ui.test>, Organization Sender <b@orglist-ui.test>, My Sender <c@minelist-ui.test>'])
    await deliver('Server level only', ['Server Sender <a@serverlist-ui.test>'])
    message = await open('Junk', 'Three levels', 'Server Sender')
    note = message.getByRole('note', {name: 'Blocked sender'})
    await note.waitFor()
    assert.deepEqual(await note.getByRole('listitem').allInnerTexts().then(items => items.map(item => item.replace(/\s+/g, ' ').trim())),
      ['Blocked by the server', 'Blocked by your organization', 'Blocked by you minelist-ui.test'])
    assert.doesNotMatch(await note.innerText(), /serverlist-ui|orglist-ui/, 'no entry of the server or the organization is shown')
    assert.equal(await note.getByRole('button').count(), 1, 'only the personal entry has a link')
    await tab.screenshot({path: `${shots}/b8-three-levels.png`})
    message = await open('Junk', 'Server level only', 'Server Sender')
    note = message.getByRole('note', {name: 'Blocked sender'})
    await note.waitFor()
    assert.deepEqual(await note.getByRole('listitem').allInnerTexts().then(items => items.map(item => item.trim())), ['Blocked by the server'])
    assert.equal(await note.getByRole('button').count(), 0)

    // PRD 0067 B-9 and B-10: an administrator checks a sender for a member, and the member sees who looked. The form is the
    // platform's, on the administration origin, so this suite sends what the Gateway sends (the host stands for it) and
    // looks at the member's side. Alice has the diagnosis permission and checks her own mailbox. tests/mail.py has every answer.
    {
      const prefix = '/api/v1/plugins/org.fuzzypeanut.mail'
      const call = (method, path, body) => tab.evaluate(async ({prefix, method, path, body}) => {
        const response = await fetch(prefix + path, {method, headers: {'X-FP-Organization': 'org-first', ...(body ? {'Content-Type': 'application/json'} : {})},
          body: body ? JSON.stringify(body) : undefined})
        return {status: response.status, body: await response.json().catch(() => null)}
      }, {prefix, method, path, body})
      const me = 'bffffa2f-48e8-4113-9d7c-d0c24c34b64e'
      const seen = (await call('GET', '/settings/viewed')).body.views.length
      const ask = (member, sender) => call('POST', `/settings/diagnosis/${member}/test/org.fuzzypeanut.mail.blocked-senders`,
        {inputs: {mailbox: 'alice@example.test', sender}})
      for (const [sender, source, entry] of [['A@ServerList-UI.test', 'server', 'serverlist-ui.test'], ['b@mail.orglist-ui.test', 'organization', 'orglist-ui.test'],
        ['c@minelist-ui.test', 'personal', 'minelist-ui.test']]) {
        const answer = await ask(me, sender)
        assert.equal(answer.status, 200)
        assert.deepEqual(answer.body.details.filter(detail => detail.source).map(({text, source}) => [text, source]), [[`Blocked entry: ${entry}`, source]])
      }
      assert.equal((await ask(crypto.randomUUID(), 'pat@pest.test')).status, 403)
      await tab.getByRole('button', {name: 'Mail settings'}).click()
      // B-10: the member's own view of who looked. The refused request left no record.
      const views = tab.getByRole('group', {name: 'Who looked at your settings', exact: true})
      const list = views.getByRole('list', {name: 'Views of your settings'})
      await wait(async () => await list.getByRole('listitem').count() === seen + 3)
      const items = (await list.getByRole('listitem').allInnerTexts()).map(item => item.replace(/\s+/g, ' ').trim())
      for (const item of items.slice(0, 3)) assert.match(item, /^You checked a sender for one of your mailboxes .*20\d\d/)
      assert.doesNotMatch(items.join(' '), /pest|serverlist|orglist|minelist|example\.test|UI rule/)
      const text = (await views.innerText()).replace(/\s+/g, ' ')
      assert.match(text, /An administrator with the permission to diagnose settings can see your Mail settings/)
      assert.equal(await tab.getByText('Check a sender for a member').count(), 0)
      assert.match(text, /can’t see your signatures or templates, or any message/)
      await views.scrollIntoViewIfNeeded()
      await tab.screenshot({path: `${shots}/b10-who-looked.png`})
      assert.equal((await call('GET', `/settings/diagnosis/${me}`)).status, 200)
      await tab.locator('.mail-sheet').getByRole('button', {name: 'Close', exact: true}).first().click()
      await tab.getByRole('button', {name: 'Mail settings'}).click()
      await tab.getByRole('list', {name: 'Views of your settings'}).getByRole('listitem').first().getByText('You viewed your Mail settings').waitFor()
      await tab.locator('.mail-sheet').getByRole('button', {name: 'Close', exact: true}).first().click()
      // Regression: the settings are closed before the member's blocked senders have loaded. The load used to read the
      // entry to show from the sheet, which was gone by then, and failed with a page error.
      const errors = []
      const noted = error => errors.push(error.message)
      tab.on('pageerror', noted)
      const slow = async held => { await new Promise(done => setTimeout(done, 1500)); await held.fallback() }
      await tab.route('**' + route, slow)
      await tab.getByRole('button', {name: 'Mail settings'}).click()
      await tab.locator('.mail-sheet').getByRole('button', {name: 'Close', exact: true}).first().click()
      await tab.waitForTimeout(3000)
      await tab.unroute('**' + route, slow)
      tab.off('pageerror', noted)
      assert.deepEqual(errors, [], 'closing the settings before the blocked senders loaded raised no error')
      pass('closing Mail settings before the blocked senders had loaded raised no page error')
      pass('Mail settings told the member that administrators can view the settings but no signature, template or message, and listed each check of a sender and each view of the settings with who made it and when, without what was asked; a refused check left no record')
    }
    assert.equal((await tab.request.post(origin + '/fixture/levels', {data: {server: null, organization: null, domains: null}})).status(), 204)
    assert.equal(await elsewhere([]), 200)
    await tab.context().close()
    pass('a message in Junk named the server, the organization and the member together, and the server alone, with a link only to the member\'s own entry and no entry of the levels above')
  }

  // A request that Mail makes beside what the member does can be refused or cut like any other. What is on the screen
  // stays or the member is told, and nothing is left without an answer, which the browser reports as a page error.
  {
    const context = await browser.newContext({viewport: {width: 1280, height: 860}, reducedMotion: 'reduce'})
    const tab = await context.newPage()
    tab.on('pageerror', pageError)
    await tab.goto(origin + '/')
    current = tab
    await reveal(tab, 'Plain hello', 60)
    const before = failures.length
    const mail = '**/api/v1/plugins/org.fuzzypeanut.mail'
    const answers = {refused: route => route.fulfill({status: 403, contentType: 'application/json', body: '{"code":"ACCESS_DENIED"}'}), cut: route => route.abort('failed')}
    const nav = tab.getByRole('navigation', {name: 'Mailboxes'})
    const check = tab.getByRole('button', {name: 'Check for new mail', exact: true})
    const refused = tab.getByRole('alert').getByText('You no longer have access to Mail.')
    const toast = text => tab.locator('.mail-toast', {hasText: text})
    // A message that is closed before it has loaded, or before its star is saved: the answer comes when it is gone.
    const late = async (path, act) => {
      let release
      const held = new Promise(resolve => { release = resolve })
      const hold = async route => { await held; await route.continue() }
      await tab.route(mail + path, hold)
      const asked = tab.waitForRequest(request => request.url().includes('/org.fuzzypeanut.mail' + path.replace('?*', '')))
      await act()
      await asked
      await tab.keyboard.press('Escape')
      await tab.locator('.mail-reader').waitFor({state: 'detached'})
      const answered = tab.waitForResponse(response => response.url().includes('/org.fuzzypeanut.mail' + path.replace('?*', '')))
      release()
      await answered
      await tab.waitForTimeout(700)
      await tab.unroute(mail + path, hold)
    }
    const open = () => row(tab, 'Plain hello').locator('.mail-row-main').click()
    const star = tab.getByRole('toolbar', {name: 'Conversation actions'}).getByRole('button', {name: /^(Remove star|Star)$/})
    await late('/thread?*', open)
    await late('/message?*', open)
    await late('/messages/flags', async () => {
      await open()
      await tab.locator('.mail-message-actions').first().waitFor()
      await star.click()
    })
    assert.equal(failures.length, before, 'closing a message before its answers came raised no page error')
    pass('a message that was closed before it had loaded, or before its star was saved, raised no page error')

    // What the member does, the request that shows that they did it, and the one that is then refused or cut. Access that has
    // ended is refused for every later read, not for one path only: a poll that still went through would take the notice away.
    const cases = [
      ['the refresh after a star', '/messages/flags', '/accounts', () => row(tab, 'Plain hello').locator('.mail-star').click()],
      ['Check for new mail', '/accounts/sync', '/accounts/sync', () => check.click(), 'Mail could not check for new messages.'],
      ['the status of an account', '/accounts/sync', '/accounts/sync', () => nav.locator('.mail-account-status').first().click(), 'Mail could not check for new messages.'],
      ['the refresh after a message was opened', '/messages/flags', '/folders', open],
      ['Drafts', '/drafts', '/drafts', () => nav.getByRole('button', {name: /^Drafts/}).first().click(), 'The drafts could not be loaded.'],
      ['Outbox', '/submissions', '/submissions', () => nav.getByRole('button', {name: /^Outbox/}).first().click(), 'The Outbox could not be loaded.'],
    ]
    for (const [name, starts, path, act, told] of cases) for (const [how, answer] of Object.entries(answers)) {
      const step = `${name}, ${how}`
      await nav.getByRole('button', {name: /^(All inboxes|Inbox)/}).first().click()
      await reveal(tab, 'Plain hello')
      if (act === open) {
        // Only opening an unread message changes something and refreshes the counts.
        await row(tab, 'Plain hello').locator('input[type=checkbox]').check()
        const kept = tab.waitForResponse(response => response.url().endsWith('/messages/flags') && response.ok())
        await tab.getByRole('toolbar', {name: 'Selected messages'}).getByRole('button', {name: 'Mark as unread'}).click()
        await kept
        await row(tab, 'Plain hello').locator('input[type=checkbox]').uncheck()
      }
      let started = false, met = 0
      const handler = async route => {
        const asked = new URL(route.request().url()).pathname.split('/org.fuzzypeanut.mail')[1]
        if (asked === starts) started = true
        if (!started || asked !== path && (how === 'cut' || route.request().method() !== 'GET')) return route.continue()
        if (asked === path) met++
        await answer(route)
      }
      await tab.route(mail + '/**', handler)
      await act()
      await wait(() => met > 0, 20).catch(() => { throw new Error(`${step}: nothing was asked`) })
      if (how === 'refused') await refused.waitFor({timeout: 45000}).catch(e => { throw new Error(`${step}: ${e.message}`) })
      else if (told) await toast(told).last().waitFor().catch(e => { throw new Error(`${step}: ${e.message}`) })
      await tab.waitForTimeout(500)
      await tab.unroute(mail + '/**', handler)
      assert.equal(failures.length, before, `${step}: no page error`)
      await nav.getByRole('button', {name: /^(All inboxes|Inbox)/}).first().click()
      await check.click()
      await refused.waitFor({state: 'detached'})
    }
    pass('requests that were refused or cut after a star, on opening a message, Drafts and the Outbox and on Check for new mail raised no page error; a refusal was shown and the rest worked on')

    // A change that was made is not reported as failed when only the refresh after it fails.
    const lost = request => tab.waitForEvent('requestfailed', failed => new URL(failed.url()).pathname.endsWith('/org.fuzzypeanut.mail' + request))
    const json = body => ({status: 200, contentType: 'application/json', body: JSON.stringify(body)})
    const told = async (text, never) => {
      await toast(text).last().waitFor()
      await tab.waitForTimeout(500)
      assert.equal(await tab.getByText(never).count(), 0, `"${text}" is not followed by "${never}"`)
      assert.equal(failures.length, before, `${text}: no page error`)
    }
    // Lets the change through (or answers it) and cuts every later read of `read`.
    const cutAfter = async (change, read, answer, act) => {
      let made = false
      const handler = async route => {
        const asked = new URL(route.request().url()).pathname.split('/org.fuzzypeanut.mail')[1], method = route.request().method()
        if (method === 'POST' && asked === change) { made = true; return answer ? route.fulfill(json(answer)) : route.continue() }
        return made && method === 'GET' && asked === read ? route.abort('failed') : route.continue()
      }
      await tab.route(mail + '/**', handler)
      const gone = lost(read)
      await act()
      await gone
      return () => tab.unroute(mail + '/**', handler)
    }
    let restoreRoute = await cutAfter('/folders', '/accounts', undefined, async () => {
      await nav.getByRole('button', {name: 'New folder'}).first().click()
      await tab.getByRole('dialog').getByLabel('Name').fill('Refresh cut')
      await tab.getByRole('dialog').getByRole('button', {name: 'Create'}).click()
    })
    await told('Folder created.', 'The folder could not be changed.')
    await restoreRoute()

    const outbox = nav.getByRole('button', {name: /^Outbox/}).first()
    const account = (await tab.evaluate(async () => (await (await fetch('/api/v1/plugins/org.fuzzypeanut.mail/accounts', {headers: {'X-FP-Organization': 'org-first'}})).json()).items))[0]
    const now = new Date().toISOString()
    const failedSubmission = {id: '00000000-0000-4000-8000-000000000001', accountId: account.id, draftId: null, subject: 'Sent again', status: 'failed',
      sentCopy: 'none', errorCode: 'CONNECTION_FAILED', notBefore: now, attempts: 1, createdAt: now, updatedAt: now, recipients: 1}
    const listing = route => route.fulfill(json({items: [failedSubmission]}))
    await tab.route(mail + '/submissions', listing)
    await outbox.click()
    await tab.getByRole('button', {name: 'Try again', exact: true}).waitFor()
    await tab.unroute(mail + '/submissions', listing)
    restoreRoute = await cutAfter('/submission/retry', '/submissions', {}, () => tab.getByRole('button', {name: 'Try again', exact: true}).click())
    await told('Sending again', 'Something went wrong.')
    await restoreRoute()

    await nav.getByRole('button', {name: 'Add account'}).click()
    restoreRoute = await cutAfter('/accounts/join', '/accounts', {account: account.id}, async () => {
      await tab.getByRole('button', {name: 'Have an invitation code?'}).click()
      await tab.getByLabel('Invitation code').fill('used-by-now')
      await tab.getByLabel('Invitation code').press('Enter')
    })
    await told('The mailbox was added.', 'This invitation code is not valid')
    await restoreRoute()
    await nav.getByRole('button', {name: /^(All inboxes|Inbox)/}).first().click()

    // A snooze that was not saved leaves the message in the list.
    await reveal(tab, 'Plain hello')
    const unsaved = route => route.abort('failed')
    await open()
    await tab.locator('.mail-message-actions').first().waitFor()
    await tab.waitForTimeout(500)
    await tab.route(mail + '/messages/flags', unsaved)
    await tab.getByRole('toolbar', {name: 'Conversation actions'}).getByRole('button', {name: 'Snooze'}).click()
    await tab.getByRole('dialog').getByRole('button', {name: 'Tomorrow'}).click()
    await tab.getByRole('dialog').getByRole('button', {name: 'Snooze', exact: true}).click()
    await toast('The change could not be saved').last().waitFor()
    assert.equal(await row(tab, 'Plain hello').count(), 1, 'the message stays in the list')
    await tab.unroute(mail + '/messages/flags', unsaved)

    // Two mailboxes, of which one can't be checked: the other is, the list is refreshed, and only the one is named.
    const second = {...account, id: '00000000-0000-4000-8000-000000000002', email: 'second@example.test'}
    const both = async route => {
      const response = await route.fetch(), body = await response.json()
      await route.fulfill({response, json: {...body, items: [...body.items, second]}})
    }
    await tab.route(mail + '/accounts', both)
    await nav.getByText('second@example.test').first().waitFor({timeout: 60000})
    let synced = 0
    const oneFails = route => { if (route.request().url().includes(second.id)) return route.abort('failed'); synced++; return route.continue() }
    await tab.route(mail + '/accounts/sync?*', oneFails)
    // The check waits for its own refresh before it says anything: while the list is held back, nothing is said.
    let release
    const list = new Promise(resolve => { release = resolve })
    const holdList = async route => { await list; await route.continue() }
    await tab.route(mail + '/messages?*', holdList)
    const partly = toast('Mail could not check second@example.test for new messages.')
    await check.click()
    await wait(() => synced === 1, 20)
    await tab.waitForTimeout(1500)
    assert.equal(await partly.count(), 0, 'the list is refreshed before the notice')
    release()
    await partly.waitFor()
    await tab.unroute(mail + '/messages?*', holdList)
    assert.equal(synced, 1, 'the other mailbox was checked')
    assert.equal(await toast(account.email).count() + await toast('Mail could not check for new messages.').count(), 0, 'only the mailbox that failed is named')
    await tab.unroute(mail + '/accounts/sync?*', oneFails)
    // Accepted, and the refresh after it cut: nothing is said, the next poll shows what came.
    const quiet = () => tab.locator('.mail-toast').count().then(count => count === 0)
    await wait(quiet, 30)
    const accepts = route => route.fulfill(json({}))
    await tab.route(mail + '/accounts/sync?*', accepts)
    await tab.unroute(mail + '/accounts', both)
    await tab.route(mail + '/accounts', unsaved)
    const gone = lost('/accounts')
    await check.click()
    await gone
    await tab.waitForTimeout(500)
    assert.ok(await quiet(), 'nothing is said')
    await tab.unroute(mail + '/accounts', unsaved)
    await tab.unroute(mail + '/accounts/sync?*', accepts)
    await nav.getByText('second@example.test').first().waitFor({state: 'detached', timeout: 60000})
    assert.equal(failures.length, before, 'no page error')
    pass('a change that was made is not reported as failed when the refresh after it is cut, a snooze that was not saved keeps the message, and Check for new mail names only the mailbox that failed')

    // The same for a draft that was changed in another window.
    await tab.getByRole('button', {name: 'New message'}).click()
    const editor = tab.locator('.mail-compose')
    await editor.getByLabel('Subject').waitFor()
    const changed = async route => route.request().method() === 'PUT' ? route.fulfill({status: 412, contentType: 'application/json', body: '{"code":"REVISION_CONFLICT"}'}) : route.abort('failed')
    await tab.route(mail + '/draft?*', changed)
    await editor.getByLabel('Subject').fill('Changed in two windows')
    for (const choice of ['Load the latest version', 'Keep my version']) {
      await editor.getByRole('button', {name: choice}).click({timeout: 20000})
      await editor.getByText('The latest version of the draft could not be loaded.').waitFor()
      assert.equal(await editor.getByLabel('Subject').inputValue(), 'Changed in two windows')
    }
    await tab.unroute(mail + '/draft?*', changed)
    await editor.getByRole('button', {name: 'Keep my version'}).click()
    await editor.locator('.mail-save-state', {hasText: /saved/i}).waitFor()
    assert.equal(await editor.getByText('could not be loaded').count(), 0)
    assert.equal(failures.length, before, 'no page error')
    await editor.getByRole('button', {name: 'Save and close'}).click()
    await context.close()
    pass('a draft that was changed in another window and could not be read then stayed as it was, with a message, and was saved afterwards')
  }

  // M4-02 new-mail notifications. Runs last: it ends by withdrawing Alice's Mail permission.
  {
    const context = await browser.newContext({viewport: {width: 1280, height: 860}, reducedMotion: 'reduce'})
    await context.addInitScript(() => {
      // TEST INSTRUMENTATION ONLY: headless Chromium has no notification UI or permission prompt. This records each
      // Notification the module creates and lets the test set the browser permission, the prompt's answer and
      // whether the page is in the background.
      const state = window.__fpNotify = {permission: 'default', answer: 'denied', hidden: false, prompts: 0, shown: []}
      class RecordingNotification {
        static get permission() { return state.permission }
        static async requestPermission() { state.prompts++; state.permission = state.answer; return state.answer }
        constructor(title, options) { state.shown.push({title, options: JSON.parse(JSON.stringify(options ?? {}))}) }
      }
      Object.defineProperty(window, 'Notification', {value: RecordingNotification, configurable: true, writable: true})
      Object.defineProperty(document, 'hidden', {get: () => state.hidden, configurable: true})
    })
    const watch = await context.newPage()
    watch.on('pageerror', pageError)
    watch.on('request', request => { if (!/^(blob|data):/.test(request.url()) && !request.url().startsWith(origin)) external.push(request.url()) })
    await watch.goto(origin + '/')
    await watch.locator('html[data-mounted=true]').waitFor()
    current = watch
    await reveal(watch, 'Plain hello', 60)
    const browserState = values => watch.evaluate(values => Object.assign(window.__fpNotify, values), values)
    const shown = () => watch.evaluate(() => window.__fpNotify.shown)
    const preference = () => watch.evaluate(async () => (await (await fetch('/api/v1/plugins/org.fuzzypeanut.mail/preferences',
      {headers: {'X-FP-Organization': 'org-first'}})).json()).value.notifications)
    const deliver = async subject => {
      const response = await watch.request.post(origin + '/fixture/deliver', {data: {subject, body: `Private body of ${subject}`}})
      assert.equal(response.status(), 204)
    }
    // The row is rendered after the list update that runs the notification decision.
    const arrive = async subject => {
      await deliver(subject)
      await watch.getByRole('button', {name: 'Check for new mail'}).click()
      await reveal(watch, subject, 120)
    }
    // Click Save and wait until the new value is stored. The notice of an earlier save can still be on the screen.
    const store = async () => {
      const stored = watch.waitForResponse(response => response.request().method() === 'PUT' && response.ok() &&
        response.url().endsWith('/plugins/org.fuzzypeanut.mail/preferences'))
      await watch.getByRole('button', {name: 'Save settings'}).click()
      await stored
      await watch.getByRole('button', {name: 'Save settings'}).and(watch.locator(':enabled')).waitFor()
      await watch.locator('.mail-sheet-head').getByRole('button', {name: 'Close'}).click()
    }
    const settings = async checked => {
      await watch.getByRole('button', {name: 'Mail settings'}).click()
      const box = watch.getByRole('checkbox', {name: /Notify me about new Inbox mail/})
      if (checked) await box.check(); else await box.uncheck()
      await store()
      assert.equal(await preference(), checked)
    }

    const applies = () => watch.evaluate(async () => (await (await fetch('/api/v1/plugins/org.fuzzypeanut.mail/preferences',
      {headers: {'X-FP-Organization': 'org-first'}})).json()).effective.notifications)
    assert.equal(await preference(), null, 'the member has made no choice by default')
    assert.deepEqual(await applies(), {value: false, source: null, locked: false, default: false}, 'notifications are off by default')
    // PRD 0067: saving another setting makes no notification choice, so a value set above the member keeps reaching them.
    for (const checked of [false, true]) {
      await watch.getByRole('button', {name: 'Mail settings'}).click()
      await watch.getByRole('checkbox', {name: /Mark messages as read/}).setChecked(checked)
      await store()
      assert.equal(await preference(), null, 'saving another setting left the notification choice unset')
    }
    pass('saving another setting left the notification choice unset')

    // PRD 0067: the settings routes write the same preferences document as this form. A save from the form never
    // sends its old copy of the document over a change that another editor made in the meantime.
    const plugin = 'org.fuzzypeanut.mail.'
    const stored = () => watch.evaluate(async () => {
      const read = async path => (await fetch('/api/v1/plugins/org.fuzzypeanut.mail' + path, {headers: {'X-FP-Organization': 'org-first'}})).json()
      return {document: (await read('/preferences')).value, personal: (await read('/settings/personal')).values}
    })
    // Another editor, such as the Shell's: one key through /settings/personal at the current revision.
    const elsewhere = values => watch.evaluate(async values => {
      const path = '/api/v1/plugins/org.fuzzypeanut.mail/settings/personal', headers = {'X-FP-Organization': 'org-first'}
      const {revision} = await (await fetch(path, {headers})).json()
      const response = await fetch(path, {method: 'PUT', headers: {...headers, 'Content-Type': 'application/json'},
        body: JSON.stringify({revision, requestId: crypto.randomUUID(), values})})
      return response.status
    }, values)
    // Click Save and return the status of every preferences write it made.
    const answers = []
    watch.on('response', response => {
      if (response.request().method() === 'PUT' && response.url().endsWith('/plugins/org.fuzzypeanut.mail/preferences')) answers.push(response.status())
    })
    const saved = () => watch.locator('.mail-toast', {hasText: 'Settings saved.'})
    const save = async () => {
      // Two saves shortly before this leave two notices.
      await saved().last().waitFor({state: 'hidden', timeout: 15000})
      answers.length = 0
      await watch.getByRole('button', {name: 'Save settings'}).click()
      await watch.getByRole('button', {name: 'Save settings'}).and(watch.locator(':enabled')).waitFor()
      await Promise.race([saved().waitFor(), watch.locator('.mail-sheet').getByRole('alert').waitFor()])
      return [...answers]
    }
    const markRead = watch.getByRole('checkbox', {name: /Mark messages as read/})
    const notifyBox = watch.getByRole('checkbox', {name: /Notify me about new Inbox mail/})
    const undo = watch.getByLabel('Undo send window')
    const conflict = watch.locator('.mail-sheet').getByRole('alert').filter({hasText: 'changed somewhere else'})

    // (a) The form is open with notifications unset; the member unticks only "mark as read". Meanwhile the
    //     notification choice is made through /settings/personal. Saving the form keeps both.
    await watch.getByRole('button', {name: 'Mail settings'}).click()
    await markRead.uncheck()
    assert.equal(await elsewhere({[plugin + 'notifications']: {value: true, locked: false}}), 200)
    assert.deepEqual(await save(), [412, 200], 'the stale document was refused, and the change was saved once on top of the latest')
    assert.equal(await saved().count(), 1)
    let now = await stored()
    assert.equal(now.document.markRead, false, 'the change made in the form is stored')
    assert.equal(now.document.notifications, true, 'the notification choice made through /settings/personal survived the save of the open form')
    assert.equal(now.personal[plugin + 'mark-read'], false)
    assert.deepEqual(now.personal[plugin + 'notifications'], {value: true, locked: false},
      'the notification choice made through /settings/personal survived the save of the open form')
    assert.equal(await notifyBox.isChecked(), true, 'the open form shows the choice made elsewhere')
    pass('a save from an open settings form kept a notification choice that /settings/personal stored meanwhile: both changes are at both endpoints')

    // (c) A second save from the same open form works and still loses nothing.
    await watch.getByRole('checkbox', {name: /Open the next message/}).uncheck()
    assert.deepEqual(await save(), [200])
    now = await stored()
    assert.deepEqual([now.document.markRead, now.document.advanceAfterAction, now.document.notifications], [false, false, true])
    assert.deepEqual(now.personal[plugin + 'notifications'], {value: true, locked: false})
    assert.equal(now.personal[plugin + 'advance-after-action'], false)
    pass('a second save from the same open form was saved at once and lost nothing')

    // (b) The same field changed in the form and elsewhere: nothing is saved, the member is told, the form shows the latest.
    assert.equal(now.document.undoSeconds, 10)
    await undo.selectOption('20')
    await markRead.check()
    assert.equal(await elsewhere({[plugin + 'undo-seconds']: 5}), 200)
    assert.deepEqual(await save(), [412], 'an overlapping edit is not saved, and not retried')
    await conflict.waitFor()
    assert.equal(await saved().count(), 0, 'no success is reported')
    now = await stored()
    assert.deepEqual([now.document.undoSeconds, now.document.markRead, now.document.notifications], [5, false, true], 'nothing was overwritten')
    assert.equal(now.personal[plugin + 'undo-seconds'], 5)
    assert.equal(await undo.inputValue(), '5', 'the form shows the latest value')
    assert.equal(await markRead.isChecked(), false, 'the form shows what is stored')
    // The member decides again on the latest values, and that save goes through.
    await undo.selectOption('20')
    assert.deepEqual(await save(), [200])
    assert.equal(await conflict.count(), 0)
    assert.equal((await stored()).document.undoSeconds, 20)
    pass('a field changed in the form and through /settings/personal at once was not overwritten: the form reported the conflict, showed the latest value and saved only when asked again')

    // (d) The other things this form saves take the same path: a new signature, with another setting changed elsewhere.
    const signatures = now.document.signatures.map(signature => signature.text)
    await watch.getByRole('button', {name: 'Add signature'}).click()
    await watch.locator('.mail-signature').last().getByLabel('Text').fill('Synthetic signature')
    assert.equal(await elsewhere({[plugin + 'undo-seconds']: 30}), 200)
    assert.deepEqual(await save(), [412, 200])
    now = await stored()
    assert.deepEqual(now.document.signatures.map(signature => signature.text), [...signatures, 'Synthetic signature'])
    assert.deepEqual([now.document.undoSeconds, now.document.notifications, now.document.markRead], [30, true, false])
    assert.equal(await undo.inputValue(), '30')
    pass('a signature added in the open form was saved beside an undo time that /settings/personal stored meanwhile')

    // A save that fails part-way leaves the form where it was: its document and the revision it was loaded with stay
    // together, so a later save can't send the old document under a newer revision.
    const failed = watch.locator('.mail-sheet').getByRole('alert').filter({hasText: 'Settings could not be saved.'})
    const preferencesRoute = '**/plugins/org.fuzzypeanut.mail/preferences'
    await watch.getByRole('button', {name: 'Use the default setting'}).click()
    assert.deepEqual(await save(), [200])
    assert.equal((await stored()).document.notifications, null)
    // 1. The first write is stale (412); the one retry on top of the latest document fails before it reaches the
    //    service (503). Saving again, with no further edit, must not lose the choice made elsewhere.
    await markRead.check()
    assert.equal(await elsewhere({[plugin + 'notifications']: {value: true, locked: false}}), 200)
    let writes = 0
    const unavailableOnce = async route => {
      if (route.request().method() === 'PUT' && ++writes === 2) return route.fulfill({status: 503, contentType: 'application/json', body: '{}'})
      return route.fallback()
    }
    await watch.route(preferencesRoute, unavailableOnce)
    assert.deepEqual(await save(), [412, 503])
    await failed.waitFor()
    assert.equal(await saved().count(), 0, 'no success is reported for a save that failed')
    await watch.unroute(preferencesRoute, unavailableOnce)
    now = await stored()
    assert.deepEqual([now.document.markRead, now.document.notifications], [false, true], 'the failed save stored nothing')
    assert.equal(await markRead.isChecked(), true, 'the form keeps what the member entered')
    assert.deepEqual(await save(), [412, 200], 'the next save starts from the revision the form was loaded with, and reconciles')
    now = await stored()
    assert.equal(now.document.markRead, true, 'the change made in the form is stored')
    assert.equal(now.document.notifications, true, 'the notification choice made through /settings/personal survived a failed retry and the save after it')
    assert.equal(now.personal[plugin + 'mark-read'], true)
    assert.deepEqual(now.personal[plugin + 'notifications'], {value: true, locked: false},
      'the notification choice made through /settings/personal survived a failed retry and the save after it')
    pass('after a stale write and a failed retry, saving the same form again kept the notification choice that /settings/personal stored meanwhile')

    // 2. The first write does not reach the service at all. Saving again reconciles in the same way.
    await watch.getByRole('checkbox', {name: /Open the next message/}).check()
    assert.equal(await elsewhere({[plugin + 'undo-seconds']: 5}), 200)
    writes = 0
    const cutOnce = async route => {
      if (route.request().method() === 'PUT' && ++writes === 1) return route.abort('connectionfailed')
      return route.fallback()
    }
    await watch.route(preferencesRoute, cutOnce)
    assert.deepEqual(await save(), [], 'the write was cut before any answer')
    await failed.waitFor()
    assert.equal(await saved().count(), 0)
    await watch.unroute(preferencesRoute, cutOnce)
    now = await stored()
    assert.deepEqual([now.document.advanceAfterAction, now.document.undoSeconds], [false, 5])
    assert.deepEqual(await save(), [412, 200])
    now = await stored()
    assert.deepEqual([now.document.advanceAfterAction, now.document.undoSeconds, now.document.notifications, now.document.markRead], [true, 5, true, true],
      'the undo time stored through /settings/personal survived a cut write and the save after it')
    assert.equal(now.personal[plugin + 'undo-seconds'], 5)
    pass('after a write that was cut before it reached the service, saving the same form again kept the undo time that /settings/personal stored meanwhile')

    // Back to where this part began: no notification choice, no signature.
    await watch.getByRole('button', {name: 'Remove signature'}).last().click()
    await watch.getByRole('button', {name: 'Use the default setting'}).click()
    await markRead.check()
    await watch.getByRole('checkbox', {name: /Open the next message/}).check()
    await undo.selectOption('10')
    assert.deepEqual(await save(), [200])
    await watch.locator('.mail-sheet-head').getByRole('button', {name: 'Close'}).click()
    now = await stored()
    assert.deepEqual([now.document.notifications, now.document.signatures.map(signature => signature.text), now.document.markRead, now.document.undoSeconds],
      [null, signatures, true, 10])
    assert.deepEqual(await applies(), {value: false, source: null, locked: false, default: false})
    await browserState({permission: 'granted', hidden: true})
    await arrive('Notify without opt-in')
    assert.deepEqual(await shown(), [], 'no notification without opt-in, even with browser permission granted')
    pass('without opt-in, new Inbox mail in a background page raised no notification')

    await browserState({permission: 'default', answer: 'denied'})
    await watch.getByRole('button', {name: 'Mail settings'}).click()
    const box = watch.getByRole('checkbox', {name: /Notify me about new Inbox mail/})
    await box.click()
    await watch.locator('.mail-sheet').getByRole('alert').getByText('Your browser blocked notifications for this site.').waitFor()
    assert.equal(await box.isChecked(), false, 'a refused browser prompt leaves notifications off')
    await browserState({answer: 'granted'})
    await box.click()
    await watch.waitForFunction(() => window.__fpNotify.prompts === 2)
    assert.equal(await box.isChecked(), true)
    // Wait for this save's own answer: the toast of the save before it can still be showing.
    const optedIn = watch.waitForResponse(response => response.request().method() === 'PUT' && response.url().endsWith('/preferences') && response.ok())
    await watch.getByRole('button', {name: 'Save settings'}).click()
    await optedIn
    await watch.locator('.mail-toast', {hasText: 'Settings saved.'}).last().waitFor()
    await watch.locator('.mail-sheet-head').getByRole('button', {name: 'Close'}).click()
    assert.equal(await preference(), true)
    assert.equal(await watch.evaluate(() => window.__fpNotify.prompts), 2, 'opting in asked the browser for permission')
    await arrive('Notify after opt-in')
    await watch.waitForFunction(() => window.__fpNotify.shown.length === 1)
    const [first] = await shown()
    assert.equal(first.title, 'Bob Example', 'the sender')
    assert.deepEqual(Object.keys(first.options).sort(), ['body', 'tag'])
    assert.equal(first.options.body, 'Notify after opt-in', 'the subject')
    assert.ok(!JSON.stringify(first).includes('Private body'), 'the message body is not disclosed')
    assert.ok(!JSON.stringify(first).includes('@example.test'), 'no address is disclosed when the sender has a name')
    pass('explicit opt-in asked for browser permission (a refusal left it off) and new mail raised one notification with only sender and subject')

    await browserState({hidden: false})
    await arrive('Notify while visible')
    await browserState({hidden: true, permission: 'denied'})
    await arrive('Notify after browser permission withdrawn')
    assert.equal((await shown()).length, 1)
    pass('no notification while Mail is in the foreground or after the browser permission was withdrawn')

    await browserState({permission: 'granted'})
    await settings(false)
    await arrive('Notify after opt-out')
    assert.equal((await shown()).length, 1)
    // The member's choice can be given up again: the default applies, which is off here.
    await watch.getByRole('button', {name: 'Mail settings'}).click()
    await watch.getByRole('button', {name: 'Use the default setting'}).click()
    await store()
    assert.equal(await preference(), null, 'the choice was cleared')
    assert.equal((await applies()).source, null)
    await settings(true)
    assert.deepEqual(await applies(), {value: true, source: 'personal', locked: false, default: false})
    assert.equal(await watch.evaluate(() => window.__fpNotify.prompts), 2, 'permission already granted: no new prompt')
    await arrive('Notify after opting in again')
    await watch.waitForFunction(() => window.__fpNotify.shown.length === 2)
    assert.equal((await shown())[1].options.body, 'Notify after opting in again')
    pass('opting out stopped notifications; opting in again resumed them')

    // PRD 0067 B-2: new mail from a blocked sender causes no notification. Notifications are on, the browser allows them
    // and the page is in the background. The blocked message arrives first and is waited for until Mail has it in Junk;
    // the notification for the message after it shows that the page kept deciding about new mail.
    {
      const route = '/api/v1/plugins/org.fuzzypeanut.mail', setting = 'org.fuzzypeanut.mail.blocked-senders'
      const block = entries => watch.evaluate(async ({route, setting, entries}) => {
        const headers = {'X-FP-Organization': 'org-first'}
        const {revision} = await (await fetch(route + '/settings/personal', {headers})).json()
        return (await fetch(route + '/settings/personal', {method: 'PUT', headers: {...headers, 'Content-Type': 'application/json'},
          body: JSON.stringify({revision, requestId: crypto.randomUUID(), values: {[setting]: entries}})})).status
      }, {route, setting, entries})
      const inJunk = subject => watch.evaluate(async ({route, subject}) => {
        const headers = {'X-FP-Organization': 'org-first'}
        const junk = (await (await fetch(route + '/folders', {headers})).json()).items.find(folder => folder.role === 'junk')
        if (!junk) return false
        const found = await (await fetch(`${route}/messages?folder=${junk.id}&limit=100`, {headers})).json()
        return found.items.some(item => item.subject === subject)
      }, {route, subject})
      assert.equal(await block(['notify-blocked.test']), 200)
      const blocked = 'Notify from a blocked sender'
      assert.equal((await watch.request.post(origin + '/fixture/deliver', {data: {subject: blocked, body: `Private body of ${blocked}`,
        from: ['Blocked Sender <x@notify-blocked.test>']}})).status(), 204)
      await wait(async () => {
        await watch.getByRole('button', {name: 'Check for new mail'}).click()
        await watch.waitForTimeout(1500)
        return inJunk(blocked)
      }, 150)
      await arrive('Notify after the blocked sender')
      await watch.waitForFunction(() => window.__fpNotify.shown.length === 3)
      const all = await shown()
      assert.equal(all[2].options.body, 'Notify after the blocked sender')
      assert.ok(!all.some(note => note.title === 'Blocked Sender' || note.options.body === blocked),
        'the blocked message raised no notification')
      assert.equal(await watch.locator('.mail-row', {hasText: blocked}).count(), 0, 'the blocked message is not in the Inbox')
      assert.equal(await block([]), 200)
      pass('with notifications on, new mail from a blocked sender went to Junk without a notification, and the message after it raised one')

      // PRD 0093 E-12: the same for a message that the mail server itself filed in Junk as spam.
      const spam = 'Notify from the spam filter'
      assert.equal((await watch.request.post(origin + '/fixture/deliver', {data: {subject: spam, body: `Private body of ${spam}`, folder: 'Junk'}})).status(), 204)
      await wait(async () => {
        await watch.getByRole('button', {name: 'Check for new mail'}).click()
        await watch.waitForTimeout(1500)
        return inJunk(spam)
      }, 150)
      await arrive('Notify after the spam')
      await watch.waitForFunction(() => window.__fpNotify.shown.length === 4)
      const later = await shown()
      assert.equal(later[3].options.body, 'Notify after the spam')
      assert.ok(!later.some(note => note.options.body === spam), 'the message filed in Junk by the server raised no notification')
      assert.equal(await watch.locator('.mail-row', {hasText: spam}).count(), 0, 'the spam is not in the Inbox')
      pass('with notifications on, a message the mail server filed in Junk raised no notification, and the message after it raised one')
    }

    // run.sh installs a real Authorization policy without Alice when asked.
    const refused = watch.waitForResponse(response => response.url().includes('/plugins/org.fuzzypeanut.mail/') && response.status() === 403,
      {timeout: 180000})
    await writeFile('/evidence/withdraw-requested', '')
    for (let i = 0; !(await stat('/evidence/withdrawn').catch(() => null)); i++) {
      assert.ok(i < 120, 'the fixture withdrew Mail permission')
      await watch.waitForTimeout(1000)
    }
    await refused
    await deliver('Notify after access withdrawn')
    // What the member can still press is refused by the service, and the page says so.
    await watch.locator('.mail-account-status').first().click()
    await watch.getByRole('alert').getByText('You no longer have access to Mail.').waitFor()
    await watch.waitForTimeout(45000)
    assert.equal((await shown()).length, 4, 'no notification after Mail access was withdrawn')
    assert.equal(await watch.locator('.mail-row', {hasText: 'Notify after access withdrawn'}).count(), 0)
    await context.close()
    pass('after Authorization withdrew Mail access, requests were refused and new mail raised no notification')
  }

  assert.deepEqual(failures, [], 'no page errors')
  assert.deepEqual(external, [], 'no external requests')
  pass('no page errors, no CSP violations and no external requests')
} catch (error) {
  // First what went wrong: the page may be closed already, and then nothing can be read from it.
  console.log('DIAGNOSTIC errors', JSON.stringify(failures), 'external', JSON.stringify(external))
  if (current) {
    await current.screenshot({path: `${shots}/failure.png`}).catch(() => {})
    console.log('DIAGNOSTIC csp', JSON.stringify(await current.evaluate(() => window.__csp).catch(() => null)))
    console.log('DIAGNOSTIC rows', await current.locator('.mail-row').count().catch(() => null), 'text', JSON.stringify((await current.locator('.mail-app').innerText().catch(() => '')).slice(0, 600)))
  }
  throw error
} finally {
  await browser.close()
}
