// Chromium verification of the page for an organization's mailboxes (PRD 0099) against the real Mail service.
// The platform's connections and the application that takes mail are answered here: neither exists in this suite. Mail itself
// has no way to ask for a connection yet (PRD 0100), so the states after an activation are answered here too, and say so.
import assert from 'node:assert/strict'
import {chromium} from 'playwright-core'

const origin = 'http://localhost:8080'
const shots = process.env.FP_MAIL_SCREENSHOTS || '/evidence'
const MAIL = '/api/v1/plugins/org.fuzzypeanut.mail'
const pass = text => console.log('PASS ' + text)
const browser = await chromium.launch({args: ['--no-sandbox']})
const failures = []
const label = '<img src=x onerror=alert(1)> Support'
let tab
try {
  const context = await browser.newContext({viewport: {width: 1440, height: 900}, reducedMotion: 'reduce'})
  tab = await context.newPage()
  tab.on('pageerror', error => failures.push(error.message))
  const json = (route, body, status = 200) => route.fulfill({status, contentType: 'application/json', body: JSON.stringify(body)})
  const place = {destinationId: 'support', label, availability: 'available', limits: {}}
  await tab.route('**/api/v1/plugins/test.fuzzypeanut.receiver/**', route => new URL(route.request().url()).pathname.endsWith('/destinations')
    ? json(route, {items: [place, {destinationId: 'closed', label: 'Closed', availability: 'unavailable', limits: {}}]}) : json(route, place))
  const requests = []
  let connections = 403
  await tab.route('**/api/v1/services/grants**', route => {
    const request = route.request()
    if (connections !== 200) return json(route, {code: 'PERMISSION_DENIED'}, connections)
    if (request.method() === 'GET') return json(route, {grants: []})
    requests.push(request.postDataJSON())
    return json(route, {grantId: '6f1d0a0e-0000-4000-8000-00000000000a'})
  })

  await tab.goto(origin + '/')
  await tab.locator('html[data-mounted=true]').waitFor()
  await tab.getByRole('button', {name: 'Mail for applications'}).click()
  await tab.getByText('No mailbox of the organization is connected yet.').waitFor()

  // The mailbox, with the test of its connection.
  assert.equal((await tab.request.post(origin + '/fixture/login', {data: {login: 'support@example.test', remove: false}})).status(), 204)
  await tab.getByRole('button', {name: 'Connect a mailbox of the organization'}).click()
  await tab.getByRole('heading', {name: 'Connect a mailbox of the organization'}).waitFor()
  assert.equal(await tab.getByText('Have an invitation code?').count(), 0)
  await tab.getByLabel('Sender name').fill('Support')
  await tab.getByLabel('Email address').fill('support@example.test')
  await tab.getByLabel('Password', {exact: true}).fill('wrong')
  await tab.getByRole('button', {name: 'Connect', exact: true}).click()
  await tab.getByRole('alert').getByText('The connection test failed.').waitFor()
  await tab.getByLabel('Password', {exact: true}).fill('synthetic')
  await tab.getByRole('button', {name: 'Connect', exact: true}).click()
  const card = tab.getByRole('region', {name: 'support@example.test'})
  await card.getByText('Its new mail goes to no application.').waitFor()
  assert.equal(await tab.locator('.mail-account', {hasText: 'support@example.test'}).count(), 0, 'the mailbox is not among the member\'s accounts')
  pass('an administrator connected a mailbox of the organization after a failed connection test; it is not among their own accounts')

  // Choose, review, save. Without the right to manage connections the route stays a draft.
  await card.getByRole('button', {name: 'Send new mail to an application…'}).click()
  const destination = card.getByLabel('Destination')
  await destination.selectOption({label})
  // Not isDisabled(): for an option within a label, Playwright answers about the whole field.
  assert.ok(await destination.locator('option', {hasText: 'Closed (not available)'}).evaluate(option => option.disabled))
  await card.getByRole('button', {name: 'Review'}).click()
  await card.getByText('Attachments go along. They are not scanned.').waitFor()
  await tab.screenshot({path: `${shots}/routing-review.png`})
  await card.getByRole('button', {name: 'Connect', exact: true}).click()
  await tab.getByRole('alert').getByText('The route is saved, but not connected. You need the permission to manage connections').waitFor()
  await card.getByText('Not connected. Mail stays in the mailbox.').waitFor()
  await card.getByText(label).waitFor()
  assert.equal(await tab.locator('.mail-app img').count(), 0, 'the label of an application is text')
  pass('a route was chosen and reviewed; without the permission for connections it was saved and not connected, and the page said so')

  // Connect asks for both directions of exactly this destination. A repeat uses the same request.
  connections = 200
  for (let i = 1; i <= 2; i++) {
    await card.getByRole('button', {name: 'Connect', exact: true}).click()
    await tab.getByRole('alert').getByText('Mail is temporarily unavailable.').waitFor()
    for (let n = 0; requests.length < i && n < 50; n++) await tab.waitForTimeout(100)
    await tab.waitForTimeout(500)
  }
  const {requestId, ...asked} = requests[0]
  assert.deepEqual(asked, {consumer: 'org.fuzzypeanut.mail', provider: 'test.fuzzypeanut.receiver', interface: 'fp.mail.receiver', major: 1, destinationId: 'support', directions: ['call', 'return']})
  assert.deepEqual(requests.map(r => r.requestId), [requestId, requestId])
  pass('the request for a connection names Mail, the application and the destination, and a repeat is the same request; real Mail refuses to activate without the platform')

  // Applications as senders: open, and closed only after a question.
  const senders = card.getByLabel('Applications may send from this address')
  await senders.click()
  await tab.waitForFunction(() => document.querySelector('.mail-routing input[type=checkbox]')?.checked)
  await senders.click()
  await tab.getByRole('dialog').getByRole('button', {name: 'Cancel'}).click()
  assert.ok(await senders.isChecked())
  await senders.click()
  await tab.getByRole('dialog').getByRole('button', {name: 'Stop sending'}).click()
  await tab.waitForFunction(() => !document.querySelector('.mail-routing input[type=checkbox]')?.checked)
  pass('the address was opened to applications and closed again after a question')

  // Not from the real service: an active route that waits for its confirmation, with messages in several states.
  const saved = (await (await tab.request.get(origin + MAIL + '/routing/routes', {headers: {'X-FP-Organization': 'org-first'}})).json()).items[0]
  let blockedCode = 'NOT_CONFIRMED'
  const sent = []
  const delivery = (id, status, more) => ({id: `6f1d0a0e-0000-4000-8000-0000000000${id}`, status, holdCode: null, errorCode: null, attempts: 0, nextAttemptAt: '2026-12-30T10:00:00Z', provider: saved.provider,
    destination: saved.destination, reference: null, replaces: null, size: 2048, test: false, contentAvailable: true, takenAt: '2026-12-30T09:00:00Z', changedAt: '2026-12-30T09:00:00Z', ...more})
  await tab.route('**' + MAIL + '/routing/routes', route => json(route, {items: [{...saved, state: 'active', blockedCode, deliveries: {accepted: 1, held: 2}}]}))
  await tab.route('**' + MAIL + '/routing/deliveries**', async route => {
    const request = route.request()
    if (request.method() === 'GET') return json(route, {next: null, items: [delivery('01', 'accepted', {reference: '<b>TICKET-1</b>'}),
      delivery('02', 'failed', {errorCode: 'OUTCOME_UNKNOWN', attempts: 9}), delivery('03', 'held', {holdCode: 'DESTINATION_CHANGED', destination: 'earlier'}),
      delivery('04', 'held', {holdCode: 'WAITED_FOR_EARLIER_DESTINATION', contentAvailable: false})]})
    const body = request.postDataJSON()
    sent.push([new URL(request.url()).pathname.split('/').pop(), body])
    return body.confirmDuplicate || !request.url().endsWith('/repeat') ? json(route, {delivery: body.delivery}) : json(route, {code: 'DUPLICATE_RISK_UNCONFIRMED'}, 409)
  })
  const removed = []
  let keepers = [{application: saved.provider, messages: 500, bytes: 5242880, failed: 498, mostMessages: 500, mostBytes: 1073741824}]
  await tab.route('**' + MAIL + '/routing/applications**', route => {
    if (route.request().method() === 'GET') return json(route, {items: keepers})
    removed.push(route.request().postDataJSON())
    keepers = [{...keepers[0], messages: 2, failed: 0}]
    return json(route, {discarded: 498})
  })
  await tab.getByRole('button', {name: 'Close', exact: true}).click()
  await tab.getByRole('button', {name: 'Mail for applications'}).click()
  const space = tab.getByRole('list', {name: 'Messages that applications send'})
  await space.getByText('Its space is used up.').waitFor()
  await space.getByRole('button', {name: 'Remove messages not sent…'}).click()
  await tab.getByRole('dialog').getByRole('button', {name: 'Remove messages'}).click()
  await space.getByText('2 of 500 messages').waitFor()
  assert.deepEqual(removed, [{application: saved.provider}])
  assert.equal(await space.getByRole('button').count(), 0)
  pass('with answers of this test: the page names the application that used up its space and removes its failed messages after a question')
  await card.getByText('The connection is not confirmed yet.').waitFor()
  await card.getByRole('button', {name: 'Messages'}).click()
  const messages = card.getByRole('list', {name: 'Messages of support@example.test'})
  await messages.getByText('<b>TICKET-1</b>').waitFor()
  await messages.getByText('The application may or may not have this message.').waitFor()
  const without = messages.getByRole('listitem').filter({hasText: 'Mail has no copy of it'})
  assert.deepEqual(await without.getByRole('button').allInnerTexts(), ['Discard…'])
  await tab.screenshot({path: `${shots}/routing-messages.png`})
  await messages.getByRole('button', {name: 'Deliver again'}).click()
  await tab.getByRole('dialog').getByText('The application may already have this message.').waitFor()
  await tab.getByRole('dialog').getByRole('button', {name: 'Deliver again'}).click()
  await tab.getByRole('dialog').waitFor({state: 'detached'})
  await messages.getByRole('button', {name: 'Send to the present destination'}).click()
  for (let n = 0; sent.length < 3 && n < 50; n++) await tab.waitForTimeout(100)
  const failed = delivery('02').id, held = delivery('03').id
  assert.deepEqual(sent, [['repeat', {delivery: failed}], ['repeat', {delivery: failed, confirmDuplicate: true}], ['reassign', {delivery: held}]])
  pass('with answers of this test for an active route: it says that it waits for a confirmation, shows references as text, asks before a possible duplicate and sends held mail to the present destination on request')
  await tab.setViewportSize({width: 390, height: 844})
  assert.ok(await tab.evaluate(() => document.documentElement.scrollWidth <= innerWidth), 'no horizontal scrolling on a narrow screen')
  await tab.screenshot({path: `${shots}/routing-narrow.png`})
  await tab.setViewportSize({width: 1440, height: 900})

  // Against the real service again: remove the route, then the mailbox.
  await tab.unroute('**' + MAIL + '/routing/applications**')
  await tab.unroute('**' + MAIL + '/routing/routes')
  await tab.unroute('**' + MAIL + '/routing/deliveries**')
  await tab.getByRole('button', {name: 'Close', exact: true}).click()
  await tab.getByRole('button', {name: 'Mail for applications'}).click()
  await card.getByRole('button', {name: 'Remove route…'}).click()
  await tab.getByRole('dialog').getByRole('button', {name: 'Remove route'}).click()
  await card.getByRole('button', {name: 'Remove mailbox…'}).click()
  await tab.getByRole('dialog').getByRole('button', {name: 'Remove mailbox'}).click()
  await tab.getByText('No mailbox of the organization is connected yet.').waitFor()
  assert.deepEqual(failures, [], 'no page errors')
  assert.deepEqual(await tab.evaluate(() => window.__csp), [], 'no CSP violations')
  pass('the route and the mailbox were removed after a question each; no page errors and no CSP violations')
} catch (error) {
  console.log('DIAGNOSTIC errors', JSON.stringify(failures))
  await tab?.screenshot({path: `${shots}/routing-failure.png`}).catch(() => {})
  console.log('DIAGNOSTIC text', JSON.stringify((await tab?.locator('.mail-app').innerText().catch(() => '') ?? '').slice(0, 1500)))
  throw error
} finally {
  await browser.close()
}
