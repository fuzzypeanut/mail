// M2-09: browser frame timing while scrolling a Dovecot Inbox of 10,000 messages through the virtualized list,
// with the Mail module mounted by the fixture host against the real Mail service. Also adds a label (M2-07).
import assert from 'node:assert/strict'
import {chromium} from 'playwright-core'

const origin = 'http://localhost:8080'
const shots = process.env.FP_MAIL_SCREENSHOTS || '/evidence'
const browser = await chromium.launch({args: ['--no-sandbox']})
const failures = []
const pass = text => console.log('PASS ' + text)
let tab

try {
  const context = await browser.newContext({viewport: {width: 1440, height: 900}})
  tab = await context.newPage()
  tab.on('pageerror', error => failures.push(error.message))
  await tab.goto(origin + '/')
  await tab.locator('html[data-mounted=true]').waitFor()
  await tab.getByRole('region', {name: 'perf@example.test'}).getByRole('button', {name: /^Inbox/}).click()
  await tab.locator('.mail-row').first().waitFor({timeout: 60000})

  // Scroll at a constant 144 px (two rows) per animation frame, about 8,600 px/s at 60 Hz, from the top to the last
  // message. Pages of 100 messages load from Mail as the reader approaches the end of what is loaded; frames spent
  // waiting at the loaded end are counted. Every frame interval is recorded, including those during page loads.
  const result = await tab.evaluate(async ({step, seconds}) => {
    const list = document.querySelector('.mail-list')
    const intervals = []
    const longTasks = []
    let maxRows = 0, waiting = 0, last
    const observer = new PerformanceObserver(entries => { for (const entry of entries.getEntries()) longTasks.push(entry.duration) })
    observer.observe({type: 'longtask'})
    list.scrollTop = 0
    const started = performance.now()
    const outcome = await new Promise(resolve => {
      const frame = now => {
        if (last !== undefined) intervals.push(now - last)
        last = now
        const rows = list.querySelectorAll('.mail-row')
        maxRows = Math.max(maxRows, rows.length)
        // The grid gives its number of rows once all are loaded (-1 before), and each row its place.
        const total = Number(list.getAttribute('aria-rowcount') ?? -1)
        const position = Number(rows[rows.length - 1]?.getAttribute('aria-rowindex') ?? 0)
        const atEnd = list.scrollTop + list.clientHeight >= list.scrollHeight - 1
        if (atEnd && total > 0 && position === total) { resolve({complete: true, total}); return }
        if (atEnd) waiting++
        if (now - started > seconds * 1000) { resolve({complete: false, total: position}); return }
        list.scrollTop += step
        requestAnimationFrame(frame)
      }
      requestAnimationFrame(frame)
    })
    observer.disconnect()
    return {...outcome, seconds: (performance.now() - started) / 1000, intervals, longTasks, maxRows, waiting}
  }, {step: 144, seconds: 600})

  const sorted = [...result.intervals].sort((a, b) => a - b)
  const at = q => Math.round(sorted[Math.min(sorted.length - 1, Math.floor(sorted.length * q))] * 10) / 10
  const measure = {
    messages: result.total, complete: result.complete, scroll_seconds: Math.round(result.seconds * 10) / 10, frames: sorted.length,
    frame_ms: {p50: at(0.5), p95: at(0.95), p99: at(0.99), max: Math.round(sorted.at(-1) * 10) / 10},
    frames_over_33ms: sorted.filter(v => v > 33.4).length, frames_over_50ms: sorted.filter(v => v > 50).length,
    long_tasks: result.longTasks.length, long_task_max_ms: Math.round(Math.max(0, ...result.longTasks)),
    frames_waiting_for_next_page: result.waiting, max_rows_in_dom: result.maxRows,
  }
  console.log('MEASURE ' + JSON.stringify(measure))
  await tab.screenshot({path: `${shots}/scroll-end.png`})
  assert.ok(result.complete && result.total >= 10000, `reached the end of ${result.total} messages`)
  // Only the visible rows plus overscan are in the document: 900 px / 72 px rows + 2 × 8 overscan.
  assert.ok(result.maxRows <= 40, `at most 40 rows rendered, saw ${result.maxRows}`)
  // Responsiveness budget: 95 % of frames within 50 ms, the long-task threshold.
  assert.ok(measure.frame_ms.p95 <= 50, `p95 frame interval ${measure.frame_ms.p95} ms`)
  pass(`scrolled all ${result.total} messages of a Dovecot Inbox with at most ${result.maxRows} rows rendered; frame p95 ${measure.frame_ms.p95} ms`)

  // Labels are offered because Dovecot permits custom keywords; the label is stored on the server (verified by labels_verify).
  await tab.locator('.mail-list').evaluate(el => { el.scrollTop = 0 })
  const first = tab.locator('.mail-row').first()
  await first.locator('input[type=checkbox]').check()
  await tab.getByRole('toolbar', {name: 'Selected messages'}).getByRole('button', {name: 'Add label'}).click()
  const dialog = tab.getByRole('dialog', {name: 'Add label'})
  await dialog.getByLabel('Label', {exact: true}).fill('Browser-label')
  await dialog.getByRole('button', {name: 'Add label', exact: true}).click()
  await tab.locator('.mail-toast', {hasText: 'Label "Browser-label" added.'}).waitFor()
  await tab.locator('.mail-row').first().locator('.mail-label-tag', {hasText: 'Browser-label'}).waitFor()
  pass('label added from the bulk toolbar on a Dovecot account and shown on the message')
  assert.deepEqual(failures, [], 'no page errors')
} catch (error) {
  if (tab) await tab.screenshot({path: `${shots}/scroll-failure.png`}).catch(() => {})
  console.log('DIAGNOSTIC errors', JSON.stringify(failures))
  throw error
} finally {
  await browser.close()
}
