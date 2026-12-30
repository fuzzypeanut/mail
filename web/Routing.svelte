<script lang="ts">
  import {onMount} from 'svelte'
  import AccountSetup from './AccountSetup.svelte'
  import Icon from './Icon.svelte'
  import {type Api, codeText, longDate, size} from './api'
  import {modal} from './modal'
  import {MAJOR, Receivers, explainRouting, lost, reason, statusNames, type Delivery, type DeliveryStatus, type Destination, type OrganizationMailbox, type Route, type RouteChoice, type Sender} from './routing'
  import type {Account, Context} from './types'

  // PRD 0099: mailboxes of the organization, the application that gets their new mail, and what became of each message.
  // Metadata only. Names, references and labels of other applications are shown as text.
  let {api, context, onclose, notice}: {api: Api; context: Context; onclose: () => void; notice: (text: string) => void} = $props()
  // svelte-ignore state_referenced_locally
  const receivers = new Receivers(context)

  let mailboxes = $state<OrganizationMailbox[]>([])
  let routes = $state<Route[]>([])
  let senders = $state<Sender[]>([])
  let applications = $state<{pluginId: string; name: string}[]>([])
  let labels = $state<Record<string, string>>({})
  let loaded = $state(false)
  let error = $state('')
  let busy = $state(false)
  let editing = $state<{mailbox?: OrganizationMailbox}>()

  const routeOf = (mailbox: OrganizationMailbox) => routes.find(route => route.mailbox === mailbox.id)
  const nameOf = (provider: string) => applications.find(a => a.pluginId === provider)?.name ?? provider
  const place = (provider: string, destination: string) => labels[`${provider} ${destination}`] ?? destination

  async function load() {
    const [found, prepared, sending] = await Promise.all([api.get<{items: OrganizationMailbox[]}>('/routing/mailboxes'), api.get<{items: Route[]}>('/routing/routes'),
      api.get<{items: Sender[]}>('/routing/applications')])
    mailboxes = found.items
    routes = prepared.items
    senders = sending.items
  }
  // A destination has the name that its application gives it now. Without an answer its ID is shown.
  async function name(provider: string, destination: string) {
    const key = `${provider} ${destination}`
    if (labels[key]) return
    try { labels[key] = (await receivers.destination(provider, destination)).label } catch { /* the ID stays */ }
  }
  onMount(() => {
    void (async () => {
      try { await load() } catch (e) { error = explainRouting(e, 'The mailboxes could not be loaded.') }
      loaded = true
      try { applications = await receivers.applications() } catch { /* the plugin IDs stay */ }
      for (const route of routes) void name(route.provider, route.destination)
    })()
    const timer = setInterval(() => { if (!busy && document.visibilityState === 'visible') void load().then(() => { if (shown) return refreshDeliveries() }).catch(() => undefined) }, 10_000)
    return () => clearInterval(timer)
  })

  /** One change at a time. What the server says afterwards is shown, also after a failure. */
  async function change(run: () => Promise<unknown>, done?: string): Promise<boolean> {
    if (busy) return false
    busy = true
    error = ''
    let ok = true
    try { await run(); if (done) notice(done) } catch (e) { ok = false; error = explainRouting(e) }
    try { await load(); if (shown) await refreshDeliveries() } catch (e) { if (ok) error = explainRouting(e, 'The mailboxes could not be loaded.') }
    busy = false
    return ok
  }
  const match = (item: {revision: number}) => ({'If-Match': `"${item.revision}"`})

  // ---- Where the mail goes ----
  let choosing = $state<{mailbox: OrganizationMailbox; route?: Route; step: 'choose' | 'review'}>()
  let choice = $state<RouteChoice>({provider: '', interfaceMajor: MAJOR, destination: '', mailboxCopy: false, attachments: true})
  let destinations = $state<Destination[]>()
  let chooseError = $state('')
  let asked = 0
  // The same ID for the same choice, so that a repeat after a lost answer creates no second request.
  let request = {key: '', id: ''}
  async function choose(mailbox: OrganizationMailbox, route?: Route) {
    choosing = {mailbox, route, step: 'choose'}
    choice = route ? {provider: route.provider, interfaceMajor: route.interfaceMajor, destination: route.destination, mailboxCopy: route.mailboxCopy, attachments: route.attachments}
      : {provider: '', interfaceMajor: MAJOR, destination: '', mailboxCopy: false, attachments: true}
    destinations = undefined
    chooseError = ''
    try { applications = await receivers.applications() } catch { chooseError = 'The applications could not be loaded. Try again.' }
    if (!choice.provider && applications.length === 1) choice.provider = applications[0].pluginId
    if (choice.provider) await listDestinations()
  }
  async function listDestinations() {
    const mine = ++asked
    destinations = undefined
    chooseError = ''
    try {
      const found = await receivers.destinations(choice.provider)
      if (mine !== asked) return
      destinations = found
      if (!found.some(d => d.destinationId === choice.destination)) choice.destination = ''
    } catch { if (mine === asked) chooseError = 'The destinations could not be loaded. You need access to them in the application.' }
  }
  const moved = $derived(!!choosing?.route && (choosing.route.provider !== choice.provider || choosing.route.destination !== choice.destination || choosing.route.interfaceMajor !== choice.interfaceMajor))
  /** Connect a draft: with a connection that exists already for this destination, or with a new request. */
  async function connect(route: Route) {
    for (const grant of await receivers.existing(route)) {
      try { await api.send('POST', `/routing/routes/activate?id=${route.id}`, {grant}, match(route)); return } catch (e) {
        if (!['GRANT_IN_USE', 'GRANT_MISMATCH'].includes((e as {code?: string}).code ?? '')) throw e
      }
    }
    const key = `${route.id} ${route.revision} ${route.provider} ${route.destination}`
    if (request.key !== key) request = {key, id: crypto.randomUUID()}
    const grant = await receivers.ask(request.id, route)
    try { await api.send('POST', `/routing/routes/activate?id=${route.id}`, {grant}, match(route)) } catch (e) {
      // The connection of this request is over. The next attempt asks for a new one.
      if (['GRANT_WITHDRAWN', 'GRANT_UNKNOWN'].includes((e as {code?: string}).code ?? '')) request = {key: '', id: ''}
      throw e
    }
  }
  async function start(route: Route) {
    try { await connect(route) } catch (e) {
      const {status, connection} = e as {status?: number; connection?: boolean}
      if (!connection || status !== 403) throw e
      // The route itself is saved, so this is no failure of the whole change.
      error = 'The route is saved, but not connected. You need the permission to manage connections, and access to the destination in the application.'
    }
  }
  async function save(event: SubmitEvent) {
    event.preventDefault()
    if (!choosing) return
    if (choosing.step === 'choose') { choosing.step = 'review'; return }
    const {mailbox, route} = choosing
    const chosen = destinations?.find(d => d.destinationId === choice.destination)
    if (chosen) labels[`${choice.provider} ${choice.destination}`] = chosen.label
    choosing = undefined
    const body = $state.snapshot(choice)
    await change(async () => {
      const saved = route ? await api.send<Route>('PUT', `/routing/routes?id=${route.id}`, body, match(route))
        : await api.send<Route>('POST', '/routing/routes', {mailbox: mailbox.id, route: body})
      if (saved.state === 'draft') await start(saved)
    })
  }

  // ---- A question before something that cannot be taken back ----
  let ask = $state<{title: string; text: string; label: string; danger?: boolean; run: () => Promise<unknown>; done?: string}>()
  async function answer(event: SubmitEvent) {
    event.preventDefault()
    const question = ask
    ask = undefined
    if (question) await change(question.run, question.done)
  }
  function removeRoute(route: Route) {
    const waiting = (['held', 'queued', 'sending', 'failed'] as const).reduce((sum, status) => sum + (route.deliveries?.[status] ?? 0), 0)
    ask = {title: 'Remove this route?', danger: true, label: waiting ? 'Discard messages and remove' : 'Remove route', done: 'The route was removed.',
      text: `New mail stays in the mailbox and goes to no application.${waiting ? ` ${waiting === 1 ? '1 message that waits or was not delivered is' : `${waiting} messages that wait or were not delivered are`} discarded here. They stay in the mailbox.` : ''} The connection stays in Administration, under Connections, until somebody withdraws it there.`,
      run: () => api.send('DELETE', `/routing/routes?id=${route.id}${waiting ? '&discard=true' : ''}`, undefined, match(route))}
  }
  function removeMailbox(mailbox: OrganizationMailbox) {
    ask = {title: `Remove ${mailbox.email}?`, danger: true, label: 'Remove mailbox', done: 'The mailbox was removed.',
      text: 'Mail forgets this mailbox, its cached messages and its password. Messages on the mail server are not deleted.',
      run: () => api.send('DELETE', `/routing/mailboxes?id=${mailbox.id}`, undefined, match(mailbox))}
  }
  function openToApplications(mailbox: OrganizationMailbox, open: boolean) {
    const run = () => api.send('PUT', `/routing/mailboxes/applications?id=${mailbox.id}`, {open}, match(mailbox))
    if (open) return void change(run, 'Applications can be connected to this address now.')
    ask = {title: 'Stop applications from sending?', danger: true, label: 'Stop sending', run,
      text: `Applications can no longer send from ${mailbox.email}. Their messages that still wait are not sent.`}
  }

  // ---- What became of the messages ----
  let shown = $state<string>()
  let filter = $state<DeliveryStatus | ''>('')
  let deliveries = $state<Delivery[]>([])
  let next = $state<string | null>(null)
  let pages = 1
  async function refreshDeliveries() {
    const route = shown, status = filter
    const rows: Delivery[] = []
    let before: string | null = null
    for (let page = 0; page < pages; page++) {
      const answer: {items: Delivery[]; next: string | null} = await api.get('/routing/deliveries', {route, status, before})
      rows.push(...answer.items)
      before = answer.next
      if (!before) break
    }
    if (route !== shown || status !== filter) return
    deliveries = rows
    next = before
    const current = routes.find(r => r.id === route)
    for (const row of rows) if (current && (row.provider !== current.provider || row.destination !== current.destination)) void name(row.provider, row.destination)
  }
  async function show(route?: Route) {
    shown = route?.id
    filter = ''
    await list()
  }
  async function list(more = false) {
    pages = more ? pages + 1 : 1
    if (!more) { deliveries = []; next = null }
    if (shown) try { await refreshDeliveries() } catch (e) { error = explainRouting(e, 'The messages could not be loaded.') }
  }
  const elsewhere = (route: Route, delivery: Delivery) => delivery.provider !== route.provider || delivery.destination !== route.destination
  async function decide(what: 'repeat' | 'reassign', delivery: Delivery) {
    const path = `/routing/deliveries/${what}`
    await change(async () => {
      try { await api.send('POST', path, {delivery: delivery.id}) } catch (e) {
        if ((e as {code?: string}).code !== 'DUPLICATE_RISK_UNCONFIRMED') throw e
        ask = {title: 'Deliver again?', label: 'Deliver again', text: 'The application may already have this message. Delivering it again could create a second record.',
          run: () => api.send('POST', path, {delivery: delivery.id, confirmDuplicate: true})}
      }
    })
  }
  function discard(delivery: Delivery) {
    ask = {title: 'Discard this message?', danger: true, label: 'Discard', done: 'The message was discarded.',
      text: 'It is never delivered, and Mail removes its own copy. The message in the mailbox stays.',
      run: () => api.send('POST', '/routing/deliveries/discard', {delivery: delivery.id})}
  }
  const full = (sender: Sender) => sender.messages >= sender.mostMessages || sender.bytes >= sender.mostBytes * 0.95
  function discardFailed(sender: Sender) {
    ask = {title: `Remove the messages of ${nameOf(sender.application)} that were not sent?`, danger: true, label: 'Remove messages', done: 'The messages were removed.',
      text: `${sender.failed === 1 ? '1 message' : `${sender.failed} messages`} failed, or nobody knows whether they were sent. The application can no longer send them again.`,
      run: () => api.send('POST', '/routing/applications/discard', {application: sender.application})}
  }

  function stateText(route: Route): string {
    if (route.state === 'draft') return 'Not connected. Mail stays in the mailbox.'
    if (route.state === 'paused') return 'Paused. New mail stays in the mailbox.'
    if (route.blockedCode) return reason(route.blockedCode)
    return route.intakeCode ? reason(route.intakeCode) : 'Active'
  }
  const accountOf = (mailbox?: OrganizationMailbox) => mailbox && {...mailbox, access: 'owner', shared: false, keywordsSupported: false, syncPending: false, hasCredential: true} as Account
</script>

{#if editing}
  {#key editing.mailbox?.id}
    <AccountSetup {api} organization account={accountOf(editing.mailbox)} onclose={() => editing = undefined}
      ondone={async account => { editing = undefined; await change(async () => undefined, `${account.email} saved.`) }} />
  {/key}
{:else}
  <section class="mail-sheet" aria-labelledby="mail-routing-title">
    <header class="mail-sheet-head">
      <h2 id="mail-routing-title">Mail for applications</h2>
      <button type="button" class="mail-icon-button" aria-label="Close" onclick={onclose}><Icon name="close" /></button>
    </header>
    <p class="mail-muted">New mail in a mailbox of the organization can go to an application, for example support@ to a tracker. Applications can also send from such an address.</p>
    {#if error}<p class="mail-banner error" role="alert">{error}</p>{/if}
    {#if !loaded}<p class="mail-muted" role="status">Loading…</p>{/if}
    {#each mailboxes as mailbox (mailbox.id)}
      {@const route = routeOf(mailbox)}
      <section class="mail-danger-zone mail-routing" aria-labelledby={`mail-routing-${mailbox.id}`}>
        <h3 id={`mail-routing-${mailbox.id}`}>{mailbox.email}</h3>
        {#if mailbox.statusCode}<p class="mail-banner warning">{codeText(mailbox.statusCode)}</p>{/if}
        {#if route}
          <p><strong>{nameOf(route.provider)}</strong> · {place(route.provider, route.destination)}</p>
          <p class={route.blockedCode || route.intakeCode ? 'mail-banner warning' : 'mail-muted'} role="status">{stateText(route)}</p>
          <p class="mail-hint">{route.attachments ? 'Attachments go along. They are not scanned.' : 'Attachments are left out.'}
            {#if route.lastSuccessAt}Last delivered {longDate(route.lastSuccessAt)}.{/if}</p>
          <div class="mail-actions">
            {#if route.state === 'active'}
              <button type="button" class="fp-button mail-button" disabled={busy} onclick={() => change(() => api.send('POST', `/routing/routes/test?id=${route.id}`), 'A test message is on its way. See Messages.')}>Send a test</button>
              <button type="button" class="fp-button mail-button" disabled={busy} onclick={() => change(() => api.send('POST', `/routing/routes/pause?id=${route.id}`, undefined, match(route)))}>Pause</button>
            {:else if route.state === 'paused'}
              <button type="button" class="fp-button mail-button" disabled={busy} onclick={() => change(() => api.send('POST', `/routing/routes/resume?id=${route.id}`, undefined, match(route)))}>Resume</button>
            {/if}
            {#if route.state === 'draft' || route.blockedCode === 'GRANT_WITHDRAWN' || route.blockedCode === 'GRANT_UNKNOWN'}
              <button type="button" class="fp-button mail-button primary" data-variant="primary" disabled={busy || !receivers.available} onclick={() => change(() => start(route))}>Connect</button>
            {/if}
            <button type="button" class="fp-button mail-button" disabled={busy || !receivers.available} onclick={() => choose(mailbox, route)}>Change…</button>
            <button type="button" class="fp-button mail-button" aria-expanded={shown === route.id} onclick={() => show(shown === route.id ? undefined : route)}>Messages</button>
            <button type="button" class="fp-button mail-button" disabled={busy} onclick={() => removeRoute(route)}>Remove route…</button>
          </div>
        {:else}
          <p class="mail-muted">Its new mail goes to no application.</p>
          <div class="mail-actions">
            <button type="button" class="fp-button mail-button primary" data-variant="primary" disabled={busy || !receivers.available} onclick={() => choose(mailbox)}>Send new mail to an application…</button>
          </div>
        {/if}
        {#if choosing?.mailbox.id === mailbox.id}
          <form class="mail-setup" onsubmit={save} aria-label={`Where new mail of ${mailbox.email} goes`}>
            {#if choosing.step === 'choose'}
              <label>Application
                <select bind:value={choice.provider} required onchange={() => { choice.destination = ''; void listDestinations() }}>
                  <option value="" disabled>Choose an application</option>
                  {#each applications as application (application.pluginId)}<option value={application.pluginId}>{application.name}</option>{/each}
                </select>
              </label>
              {#if !applications.length && !chooseError}<p class="mail-hint">No installed application that you may use takes mail.</p>{/if}
              <label>Destination
                <select bind:value={choice.destination} required disabled={!destinations?.length}>
                  <option value="" disabled>{choice.provider && !destinations && !chooseError ? 'Loading…' : 'Choose a destination'}</option>
                  {#each destinations ?? [] as destination (destination.destinationId)}
                    <option value={destination.destinationId} disabled={destination.availability !== 'available'}>{destination.label}{destination.availability === 'available' ? '' : ' (not available)'}</option>
                  {/each}
                </select>
              </label>
              {#if destinations && !destinations.length}<p class="mail-hint">You may open no destination of this application.</p>{/if}
              <label class="mail-check"><input type="checkbox" bind:checked={choice.attachments} /> Send attachments along</label>
              <p class="mail-hint">Attachments are not scanned for harmful content. The application is told so.</p>
              <label class="mail-check"><input type="checkbox" bind:checked={choice.mailboxCopy} /> Also copy the other folders of the mailbox to this server</label>
              <p class="mail-hint">Nobody can read them in Mail yet. Without it, Mail reads only the Inbox list and the messages that it takes.</p>
            {:else}
              <h4 class="mail-subhead">Check before you {moved || !choosing.route ? 'connect' : 'save'}</h4>
              <ul class="mail-routing-review">
                <li>New mail to <strong>{mailbox.email}</strong> goes to <strong>{destinations?.find(d => d.destinationId === choice.destination)?.label ?? choice.destination}</strong> in <strong>{nameOf(choice.provider)}</strong>.</li>
                <li>Everybody who can open that destination can read the messages there.</li>
                <li>{choice.attachments ? 'Attachments go along. They are not scanned.' : 'Attachments are left out.'}</li>
                {#if choice.mailboxCopy}<li>The other folders of the mailbox are copied to this server.</li>{/if}
                <li>Mail that is in the Inbox now stays there. The messages in the mailbox are never changed.</li>
                {#if moved}<li>Messages that still wait are held. You decide about each of them.</li>{/if}
                {#if moved || !choosing.route}<li>An administrator then confirms the connection in Administration, under Connections. New mail waits until then.</li>{/if}
              </ul>
            {/if}
            {#if chooseError}<p class="mail-banner error" role="alert">{chooseError}</p>{/if}
            <div class="mail-actions">
              <button type="submit" class="fp-button mail-button primary" data-variant="primary" disabled={busy || !choice.provider || !choice.destination}>
                {choosing.step === 'choose' ? 'Review' : moved || !choosing.route ? 'Connect' : 'Save'}</button>
              {#if choosing.step === 'review'}<button type="button" class="fp-button mail-button" onclick={() => { if (choosing) choosing.step = 'choose' }}>Back</button>{/if}
              <button type="button" class="fp-button mail-button" onclick={() => choosing = undefined}>Cancel</button>
            </div>
          </form>
        {/if}
        {#if route && shown === route.id}
          <div class="mail-field">
            <label for={`mail-routing-filter-${route.id}`}>Messages</label>
            <select id={`mail-routing-filter-${route.id}`} bind:value={filter} onchange={() => list()}>
              <option value="">All</option>
              {#each Object.entries(statusNames) as [status, text] (status)}<option value={status}>{text} ({route.deliveries?.[status as DeliveryStatus] ?? 0})</option>{/each}
            </select>
          </div>
          <ul class="mail-simple-list" aria-label={`Messages of ${mailbox.email}`}>
            {#each deliveries as delivery (delivery.id)}
              <li class="mail-outbox-row" data-status={delivery.status}>
                <div>
                  <strong>{delivery.test ? 'Test message' : 'Message'} of {longDate(delivery.takenAt)}</strong>
                  <span class="mail-muted">{size(delivery.size)}{elsewhere(route, delivery) ? ` · for ${nameOf(delivery.provider)}, ${place(delivery.provider, delivery.destination)}` : ''}{delivery.reference ? ` · ${delivery.reference}` : ''}</span>
                  <span class="mail-outbox-status">{statusNames[delivery.status]}{delivery.holdCode || delivery.errorCode ? ` — ${reason(delivery.holdCode ?? delivery.errorCode)}` : ''}{lost(delivery, elsewhere(route, delivery)) ? ' Mail has no copy of it, because it could not be read or is too large. It is still in the mailbox. Here it can only be discarded.' : ''}
                    {#if delivery.status === 'queued' && delivery.attempts}Tried {delivery.attempts === 1 ? 'once' : `${delivery.attempts} times`}. Next try {longDate(delivery.nextAttemptAt)}.{/if}</span>
                </div>
                <div class="mail-actions">
                  {#if (delivery.status === 'held' || delivery.status === 'failed') && !lost(delivery, elsewhere(route, delivery))}
                    {#if elsewhere(route, delivery)}
                      <button type="button" class="fp-button mail-button" disabled={busy} onclick={() => decide('reassign', delivery)}>Send to the present destination</button>
                    {:else}
                      <button type="button" class="fp-button mail-button" disabled={busy} onclick={() => decide('repeat', delivery)}>Deliver again</button>
                    {/if}
                  {/if}
                  {#if ['held', 'failed', 'queued'].includes(delivery.status)}
                    <button type="button" class="fp-button mail-button" disabled={busy} onclick={() => discard(delivery)}>Discard…</button>
                  {/if}
                </div>
              </li>
            {:else}<li class="mail-empty">No messages.</li>{/each}
          </ul>
          {#if next}<div class="mail-actions"><button type="button" class="fp-button mail-button" onclick={() => list(true)}>Show more</button></div>{/if}
        {/if}
        <label class="mail-check"><input type="checkbox" checked={mailbox.applications} disabled={busy}
          onclick={event => { event.preventDefault(); openToApplications(mailbox, !mailbox.applications) }} /> Applications may send from this address</label>
        <p class="mail-hint">Each application also needs its own connection, which it asks for and an administrator confirms.</p>
        <div class="mail-actions">
          <button type="button" class="fp-button mail-button" disabled={busy} onclick={() => editing = {mailbox}}>Mailbox settings</button>
          {#if !route}<button type="button" class="fp-button mail-button" disabled={busy} onclick={() => removeMailbox(mailbox)}>Remove mailbox…</button>{/if}
        </div>
      </section>
    {:else}{#if loaded && !error}<p class="mail-empty">No mailbox of the organization is connected yet.</p>{/if}{/each}
    {#if senders.length}
      <section class="mail-danger-zone mail-routing" aria-labelledby="mail-routing-senders">
        <h3 id="mail-routing-senders">Messages that applications send</h3>
        <p class="mail-hint">Mail keeps those that wait, and for 90 days those that were not sent. Each application has its own share of the space.</p>
        <ul class="mail-simple-list" aria-labelledby="mail-routing-senders">
          {#each senders as sender (sender.application)}
            <li class="mail-outbox-row">
              <div>
                <strong>{nameOf(sender.application)}</strong>
                <span class="mail-muted">{sender.messages} of {sender.mostMessages} messages · {size(sender.bytes)} of {size(sender.mostBytes)}{sender.failed ? ` · ${sender.failed} not sent` : ''}</span>
                {#if full(sender)}<span class="mail-outbox-status">Its space is used up. It cannot send new messages until some are sent, cancelled or removed.</span>{/if}
              </div>
              {#if sender.failed}<div class="mail-actions"><button type="button" class="fp-button mail-button" disabled={busy} onclick={() => discardFailed(sender)}>Remove messages not sent…</button></div>{/if}
            </li>
          {/each}
        </ul>
      </section>
    {/if}
    {#if loaded && !receivers.available}<p class="mail-banner info">This version of FuzzyPeanut cannot connect applications to Mail yet.</p>{/if}
    <div class="mail-actions"><button type="button" class="fp-button mail-button" disabled={!loaded || busy} onclick={() => editing = {}}><Icon name="plus" size={16} /> Connect a mailbox of the organization</button></div>
  </section>
{/if}

{#if ask}
  <div class="mail-dialog-backdrop" role="presentation" onclick={event => { if (event.target === event.currentTarget) ask = undefined }}>
    <div role="dialog" aria-modal="true" aria-labelledby="mail-routing-ask" class="mail-dialog-frame" use:modal={() => ask = undefined}>
      <form class="mail-dialog" onsubmit={answer}>
        <h2 id="mail-routing-ask">{ask.title}</h2>
        <p>{ask.text}</p>
        <div class="mail-actions">
          <button type="submit" class="fp-button mail-button primary" data-variant="primary" class:danger={ask.danger}>{ask.label}</button>
          <button type="button" class="fp-button mail-button" onclick={() => ask = undefined}>Cancel</button>
        </div>
      </form>
    </div>
  </div>
{/if}
