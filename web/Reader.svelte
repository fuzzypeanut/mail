<script lang="ts">
  import {onDestroy, tick, untrack} from 'svelte'
  import Icon from './Icon.svelte'
  import MessageBody from './MessageBody.svelte'
  import FilesPicker, {type Destination} from './FilesPicker.svelte'
  import {type Api, base64ToBytes, codeText, explain, failure, longDate, patiently, person, size} from './api'
  import {FILES_CHUNK, Files, rechunk, transferError, type Remote} from './files'
  import type {Context, Copy, Detail, Mailbox, Summary} from './types'
  import {asked, BlockedFull, type BlockedSenders, domainEntry, senderEntry} from './blocking'
  import BlockConfirm from './BlockConfirm.svelte'

  let {api, context, filesBound = false, canSend, canBlock, blocked, onentry, seed, current, letters, markRead, onreply, onaction, onread, onback, onmailto, onnotice}: {
    api: Api; context: Context; filesBound?: boolean; canSend: (account: string) => boolean; seed: Summary; markRead: boolean
    // Whether the member's own blocked senders apply to this mailbox: they own it (PRD 0067 B-5).
    canBlock: (account: string) => boolean; blocked: BlockedSenders
    // Show one of the member's own blocked senders in the settings.
    onentry: (entry: string) => void
    // Whether the list still stands on this message.
    current: boolean
    // Whether the shortcuts of a single key work, so that the tooltips may name them.
    letters: boolean
    onread: (ids: string[]) => void
    onreply: (mode: 'reply' | 'reply-all' | 'forward', id: string) => void
    onaction: (action: 'archive' | 'trash' | 'unread' | 'star' | 'unstar' | 'move' | 'snooze' | 'label' | 'delete', ids: string[], about?: {shown: number; elsewhere: Copy[]}) => void | Promise<boolean>
    onback: () => void; onmailto: (address: string) => void; onnotice: (text: string) => void
  } = $props()

  let thread = $state<Summary[]>([])
  let details = $state<Record<string, Detail>>({})
  let expanded = $state<Set<string>>(new Set())
  let errors = $state<Record<string, string>>({})
  let remote = $state<Set<string>>(new Set())
  let plain = $state<Set<string>>(new Set())
  let loadingThread = $state(true)
  let responding = $state('')
  let heading = $state<HTMLHeadingElement>()
  const attachmentCache = new Map<string, Promise<Uint8Array>>()
  type Saving = {message: string; index: number; name: string; size: number}
  let choosing = $state<Saving>()
  let saves = $state<Record<string, {done: number; total: number; state: 'saving' | 'saved' | 'failed'; text: string}>>({})

  async function detail(id: string) {
    if (details[id]) return
    try {
      details = {...details, [id]: await api.get<Detail>('/message', {id})}
      delete errors[id]
    } catch (e) { errors = {...errors, [id]: explain(e, 'This message could not be loaded.')} }
  }

  // The opened message is replaced when its star changes. Only another message loads another conversation: a reload would
  // bring back the state from before the change is saved.
  const seedId = $derived(seed.id)
  $effect(() => {
    const id = seedId
    let stale = false
    loadingThread = true
    thread = []
    details = {}
    errors = {}
    expanded = new Set([id])
    const focused = document.activeElement
    void (async () => {
      try {
        const result = await api.get<{items: Summary[]}>('/thread', {id})
        if (stale) return
        thread = result.items
        starLoaded()
        // Expand the opened message and any unread messages in the conversation.
        expanded = new Set([id, ...result.items.filter(m => !m.seen).map(m => m.id)])
      } catch { if (!stale) thread = [seed] }
      loadingThread = false
      await Promise.all([...expanded].map(detail))
      // The member closed the message meanwhile. Then there is no message, and what comes from it can't be read.
      if (stale) return
      // Loading takes time. A member who went on to another row of the list, the search field or Compose keeps the focus there.
      if (document.activeElement === document.body || current && document.activeElement === focused) heading?.focus()
      const unread = thread.filter(m => !m.seen && expanded.has(m.id)).flatMap(every)
      if (markRead && unread.length) {
        try {
          await api.send('POST', '/messages/flags', {ids: unread, seen: true})
          thread = thread.map(m => unread.includes(m.id) ? {...m, seen: true} : m)
          onread(unread)
        } catch { /* keeps unread; the list shows the server state */ }
      }
    })()
    return () => { stale = true }
  })

  function toggle(id: string) {
    const next = new Set(expanded)
    if (next.has(id)) next.delete(id); else { next.add(id); void detail(id) }
    expanded = next
  }

  function loadAttachment(message: string, index: number): Promise<Uint8Array> {
    const key = `${message}:${index}`
    if (!attachmentCache.has(key)) attachmentCache.set(key, (async () => {
      const parts: Uint8Array[] = []
      let offset = 0
      for (;;) {
        const part = await patiently(() => api.get<{data: string; done: boolean; offset: number}>('/attachment', {message, index, offset}))
        const bytes = base64ToBytes(part.data)
        parts.push(bytes)
        offset += bytes.length
        if (part.done) break
      }
      const out = new Uint8Array(offset)
      let at = 0
      for (const p of parts) { out.set(p, at); at += p.length }
      return out
    })())
    return attachmentCache.get(key)!
  }

  async function download(message: string, index: number, name: string, type: string) {
    try {
      onnotice(`Downloading ${name}…`)
      const bytes = await loadAttachment(message, index)
      const url = URL.createObjectURL(new Blob([bytes as BlobPart], {type: type || 'application/octet-stream'}))
      const link = document.createElement('a')
      link.href = url
      link.download = name
      document.body.append(link)
      link.click()
      link.remove()
      setTimeout(() => URL.revokeObjectURL(url), 30000)
      onnotice(`${name} downloaded.`)
    } catch (e) { onnotice(explain(e, `${name} could not be downloaded.`)) }
  }

  /** Mail's own attachment bytes, read in bounded chunks without caching the whole attachment. */
  async function* attachmentChunks(message: string, index: number) {
    for (let offset = 0; ;) {
      const part = await patiently(() => api.get<{data: string; done: boolean}>('/attachment', {message, index, offset}))
      const bytes = base64ToBytes(part.data)
      offset += bytes.length
      yield bytes
      if (part.done) return
    }
  }

  /** Upload a received attachment into the chosen Files folder. Files checks the member's access to the folder on every
   * request, charges the folder owner's quota and numbers the name if it is already taken. */
  async function saveToFiles(item: Saving, destination: Destination) {
    choosing = undefined
    const key = `${item.message}:${item.index}`
    const files = new Files(context)
    saves = {...saves, [key]: {done: 0, total: item.size, state: 'saving', text: `Saving ${item.name} to ${destination.name}…`}}
    let upload: string | undefined
    try {
      upload = (await files.begin(destination.parent, item.name, item.size)).id
      let offset = 0
      for await (const chunk of rechunk(attachmentChunks(item.message, item.index), FILES_CHUNK)) {
        offset = (await files.put(upload, offset, chunk)).received
        saves = {...saves, [key]: {...saves[key], done: offset}}
      }
      const stored = await files.complete(upload).catch(async e => {
        const {status, code} = e as Remote
        if (code === 'OPERATION_NOT_DISPATCHED') throw e
        if (code && code !== 'NETWORK' && code !== 'OPERATION_OUTCOME_UNKNOWN' && (status ?? 0) < 500) throw e
        const receipt = await files.status(upload!).catch(() => undefined)
        if (receipt?.completed) return receipt.completed
        // The status read can also fail. Leave the operation alone while its result is uncertain.
        upload = undefined
        throw {code: 'SAVE_UNCONFIRMED'} satisfies Remote
      })
      upload = undefined
      const renamed = stored.name !== item.name ? ` as ${stored.name} (a file with that name already exists)` : ''
      saves = {...saves, [key]: {done: item.size, total: item.size, state: 'saved', text: `Saved to ${destination.name}${renamed}.`}}
      onnotice(`${item.name} saved to ${destination.name}${renamed}.`)
    } catch (e) {
      if (upload) await files.cancel(upload).catch(() => {})
      const text = transferError(e, item.name)
      saves = {...saves, [key]: {done: 0, total: item.size, state: 'failed', text}}
      onnotice(text)
    }
  }

  async function respond(message: string, response: 'accept' | 'tentative' | 'decline') {
    responding = response
    try {
      await api.send('POST', '/invitation/respond', {message, response})
      onnotice(response === 'decline' ? 'Your decline is being sent.' : response === 'accept' ? 'Your acceptance is being sent.' : 'Your tentative reply is being sent.')
    } catch (e) { onnotice(explain(e, 'The response could not be sent.')) }
    finally { responding = '' }
  }

  // PRD 0067 B-7: block the sender or the sender's domain from the reader, with an undo. What the member is told about
  // each message they acted on: the question before a widely used domain, the result, or the failure with what to try again.
  type Block = {entry: string} & ({state: 'confirm'; provider: string} | {state: 'working'} | {state: 'blocked'; added: string[]} | {state: 'already'}
    | {state: 'undone'} | {state: 'failed'; text: string; again: 'block' | 'undo'; added: string[]})
  let blocks = $state<Record<string, Block>>({})
  function offer(message: Summary) {
    return canBlock(message.accountId) && message.folderRole !== 'sent' && message.folderRole !== 'drafts' ? senderEntry(message.from.address) : undefined
  }
  // `domain` is in its stored form (`domainEntry`): the question is about the entry that would be written.
  function blockDomain(message: string, domain: string) {
    const {entry, provider} = asked(domain) ?? {entry: domain}
    if (provider) blocks = {...blocks, [message]: {entry, state: 'confirm', provider}}
    else void block(message, entry)
  }
  async function block(message: string, entry: string) {
    blocks = {...blocks, [message]: {entry, state: 'working'}}
    try {
      const {before, after} = await blocked.add(entry)
      // What this change put on the list, in the form the service stored it: only that is taken off again by Undo.
      const added = after.filter(stored => !before.includes(stored))
      blocks = {...blocks, [message]: added.length ? {entry, state: 'blocked', added} : {entry, state: 'already'}}
    } catch (e) {
      const text = e instanceof BlockedFull ? 'Your blocked senders list is full, so nothing was added. Remove an entry in Mail settings first.'
        : explain(e, refused(e) ? `${entry} could not be blocked. Nothing was changed.` : `Mail could not confirm that ${entry} is blocked. Try again to make sure.`)
      blocks = {...blocks, [message]: {entry, state: 'failed', text, again: 'block', added: []}}
    }
  }
  async function unblock(message: string, entry: string, added: string[]) {
    blocks = {...blocks, [message]: {entry, state: 'working'}}
    try {
      await blocked.remove(added)
      blocks = {...blocks, [message]: {entry, state: 'undone'}}
    } catch (e) {
      const text = explain(e, refused(e) ? `The block of ${entry} could not be undone. It is still on your list.`
        : `Mail could not confirm that ${entry} is no longer blocked. Try again to make sure.`)
      blocks = {...blocks, [message]: {entry, state: 'failed', text, again: 'undo', added}}
    }
  }
  // The service answered and refused, so nothing was stored. Without an answer the change may have been stored.
  function refused(error: unknown) {
    const {status} = failure(error)
    return !!status && status >= 400 && status < 500
  }
  function dismiss(message: string) {
    const next = {...blocks}
    delete next[message]
    blocks = next
  }
  const levelNames = {server: 'Blocked by the server', organization: 'Blocked by your organization', personal: 'Blocked by you'}

  function recipients(list: Mailbox[]) { return list.map(person).join(', ') }
  function when(value: string | null) {
    if (!value) return ''
    const m = value.match(/^(\d{4})(\d{2})(\d{2})(?:T(\d{2})(\d{2}))?/)
    if (!m) return value
    const utc = value.endsWith('Z')
    const date = utc ? new Date(Date.UTC(+m[1], +m[2] - 1, +m[3], +(m[4] ?? 0), +(m[5] ?? 0))) : new Date(+m[1], +m[2] - 1, +m[3], +(m[4] ?? 0), +(m[5] ?? 0))
    return m[4] ? date.toLocaleString([], {dateStyle: 'full', timeStyle: 'short'}) : date.toLocaleDateString([], {dateStyle: 'full'})
  }
  function unsubscribeTarget(value: string | null) {
    if (!value) return null
    const targets = [...value.matchAll(/<([^>]+)>/g)].map(m => m[1])
    return targets.find(t => t.startsWith('https://')) ?? targets.find(t => t.startsWith('mailto:')) ?? null
  }
  // The conversation shows a message once that is in several folders. Moving to Trash, read state, labels and
  // removing a star reach every copy. Snoozing and starring list a message under Snoozed or Starred, where one copy is enough:
  // they act on the copy in Inbox, or else on the shown one. Archiving and moving act on the shown one, so that a folder does
  // not get the message twice, and the service leaves it where it is if another copy is in the destination already; the notice
  // names where the others stay.
  function every(message: Summary) { return [message.id, ...(message.copies ?? []).map(c => c.id)] }
  const shown = $derived(thread.length ? thread : [seed])
  const ids = $derived(shown.map(m => m.id))
  const all = $derived(shown.flatMap(every))
  const opened = $derived(every(shown.find(m => m.id === seed.id) ?? seed))
  const listed = $derived.by(() => {
    const message = shown.find(m => m.id === seed.id) ?? seed
    return message.folderRole === 'inbox' ? [message.id] : [(message.copies ?? []).find(c => c.folderRole === 'inbox')?.id ?? message.id]
  })
  // In the conversation, a message has a star if any copy has one.
  const flagged = $derived((shown.find(m => m.id === seed.id) ?? seed).flagged)
  function mark(on: boolean) { changed = on; thread = thread.map(m => m.id === seed.id ? {...m, flagged: on} : m) }
  // What was chosen here, which counts more than an answer that was asked for before it, and what the server has: a star
  // that could not be saved goes back to that.
  let changed: boolean | undefined
  let saved = false, savedTurn = 0, turns = 0, pending = 0
  const seedFlagged = $derived(seed.flagged)
  let known = untrack(() => seed.flagged)
  // Changed with the keyboard, or put back after an error there.
  $effect(() => { const on = seedFlagged; if (on !== known) { known = on; if (!pending) untrack(() => mark(on)) } })
  let closed = false
  onDestroy(() => closed = true)
  async function setStar(on: boolean) {
    const turn = ++turns
    if (!pending++) saved = flagged
    const result = onaction(on ? 'star' : 'unstar', on ? listed : opened)
    mark(on)
    if (await result && turn > savedTurn) { saved = on; savedTurn = turn }
    await tick()
    if (closed) return
    if (--pending || flagged === saved) return
    mark(saved)
    if (!savedTurn) changed = undefined
  }
  function star() { void setStar(!flagged) }
  /** The conversation has arrived: keep a star that was changed while it was loading. */
  function starLoaded() {
    if (changed === undefined) return
    const on = changed
    if (!savedTurn) saved = flagged
    mark(on)
    // The other copies were not known yet when the star was removed.
    if (!on && opened.length > 1) void setStar(false)
  }
  const about = $derived({shown: shown.length, elsewhere: shown.flatMap(m => m.copies ?? [])})
  const last = $derived(thread.at(-1) ?? seed)
</script>

<article class="mail-reader" aria-labelledby="mail-reader-subject">
  <div class="mail-reader-bar" role="toolbar" aria-label="Conversation actions">
    <button type="button" class="mail-icon-button mail-only-narrow" aria-label="Back to messages" onclick={onback}><Icon name="back" /></button>
    <button type="button" class="mail-icon-button" aria-label="Archive" title={letters ? 'Archive (e)' : 'Archive'} onclick={() => onaction('archive', ids, about)}><Icon name="archive" /></button>
    <button type="button" class="mail-icon-button" aria-label="Move to Trash" title={letters ? 'Delete (#)' : 'Delete'} onclick={() => onaction('trash', all, about)}><Icon name="trash" /></button>
    <button type="button" class="mail-icon-button" aria-label="Mark as unread" title={letters ? 'Mark unread (u)' : 'Mark unread'} onclick={() => onaction('unread', all)}><Icon name="mail" /></button>
    <button type="button" class="mail-icon-button" aria-label="Move to folder" title={letters ? 'Move (v)' : 'Move'} onclick={() => onaction('move', ids, about)}><Icon name="move" /></button>
    <button type="button" class="mail-icon-button" aria-label="Snooze" title={letters ? 'Snooze (b)' : 'Snooze'} onclick={() => onaction('snooze', listed)}><Icon name="clock" /></button>
    <button type="button" class="mail-icon-button" aria-label="Labels" title={letters ? 'Labels (l)' : 'Labels'} onclick={() => onaction('label', all)}><Icon name="label" /></button>
    <span class="mail-grow"></span>
    <button type="button" class="mail-icon-button" aria-label={flagged ? 'Remove star' : 'Star'} aria-pressed={flagged} onclick={star}><Icon name="star" /></button>
  </div>
  <h2 id="mail-reader-subject" class="mail-reader-subject" tabindex="-1" bind:this={heading}>{seed.subject || '(no subject)'}</h2>
  {#if loadingThread}<p class="mail-muted mail-pad">Loading conversation…</p>{/if}
  {#each thread as message (message.id)}
    {@const info = details[message.id]}
    <section class="mail-message" class:collapsed={!expanded.has(message.id)} aria-label={`Message from ${person(message.from)}`}>
      <button type="button" class="mail-message-head" aria-expanded={expanded.has(message.id)} onclick={() => toggle(message.id)}>
        <span class="mail-avatar" aria-hidden="true">{(message.from.name || message.from.address || '?').slice(0, 1).toUpperCase()}</span>
        <span class="mail-message-who">
          <strong>{person(message.from)}</strong>
          {#if expanded.has(message.id)}<span class="mail-muted">&lt;{message.from.address}&gt;</span>
          {:else}<span class="mail-muted mail-ellipsis">{message.preview}</span>{/if}
        </span>
        <time class="mail-muted" datetime={message.sentAt}>{longDate(message.sentAt)}</time>
      </button>
      {#if expanded.has(message.id)}
        {#if errors[message.id]}
          <p class="mail-banner error" role="alert">{errors[message.id]}
            <button type="button" class="fp-button mail-button" onclick={() => { delete errors[message.id]; errors = {...errors}; void detail(message.id) }}>Try again</button></p>
        {:else if !info}
          <p class="mail-muted mail-pad">Loading message…</p>
        {:else}
          <div class="mail-message-meta">
            <span>To: {recipients(info.body.to) || recipients(info.recipients.to) || '—'}</span>
            {#if info.body.cc.length}<span>Cc: {recipients(info.body.cc)}</span>{/if}
            {#if info.body.bcc.length}<span>Bcc: {recipients(info.body.bcc)}</span>{/if}
          </div>
          <div class="mail-message-actions">
            <button type="button" class="fp-button mail-button" onclick={() => onreply('reply', message.id)}><Icon name="reply" size={16} /> Reply</button>
            <button type="button" class="fp-button mail-button" onclick={() => onreply('reply-all', message.id)}><Icon name="replyAll" size={16} /> Reply all</button>
            <button type="button" class="fp-button mail-button" onclick={() => onreply('forward', message.id)}><Icon name="forward" size={16} /> Forward</button>
            {#if info.body.html}
              <button type="button" class="mail-link-button" aria-pressed={plain.has(message.id)}
                onclick={() => { const next = new Set(plain); if (next.has(message.id)) next.delete(message.id); else next.add(message.id); plain = next }}>
                {plain.has(message.id) ? 'Show formatted' : 'Show plain text'}</button>
            {/if}
            {#if unsubscribeTarget(info.body.listUnsubscribe)}
              {@const target = unsubscribeTarget(info.body.listUnsubscribe)!}
              {#if target.startsWith('mailto:')}
                <button type="button" class="mail-link-button" onclick={() => onmailto(target.slice(7).split('?')[0])}>Unsubscribe</button>
              {:else}
                <a class="mail-link-button" href={target} target="_blank" rel="noopener noreferrer">Unsubscribe</a>
              {/if}
            {/if}
            {#if offer(message)}
              {@const sender = offer(message)!}
              {@const domain = domainEntry(sender)}
              {@const busy = blocks[message.id]?.state === 'working'}
              <button type="button" class="mail-link-button" disabled={busy} title={`Block ${sender}`} onclick={() => block(message.id, sender)}>Block sender</button>
              {#if domain}
                <button type="button" class="mail-link-button" disabled={busy} title={`Block everyone at ${domain}`} onclick={() => blockDomain(message.id, domain)}>Block domain</button>
              {/if}
            {/if}
          </div>
          {#if blocks[message.id]}
            {@const change = blocks[message.id]}
            {#if change.state === 'confirm'}
              <BlockConfirm id={message.id} entry={change.entry} provider={change.provider} onconfirm={() => block(message.id, change.entry)} oncancel={() => dismiss(message.id)} />
            {:else if change.state === 'failed'}
              <p class="mail-banner error" role="alert">{change.text}
                <button type="button" class="fp-button mail-button" onclick={() => change.again === 'undo' ? unblock(message.id, change.entry, change.added) : block(message.id, change.entry)}>Try again</button>
              </p>
            {:else}
              <p class="mail-banner info" role="status">
                {#if change.state === 'working'}Saving…
                {:else if change.state === 'blocked'}
                  {change.entry} is blocked. Mail from {change.entry} that arrives from now on is moved to Junk. Messages that have already arrived stay where they are.
                  <button type="button" class="fp-button mail-button" onclick={() => unblock(message.id, change.entry, change.added)}>Undo</button>
                {:else if change.state === 'already'}
                  {change.entry} is already on your blocked senders list. Mail from {change.entry} that arrives from now on is moved to Junk.
                  <button type="button" class="mail-link-button" onclick={() => onentry(change.entry)}>Show blocked senders</button>
                {:else}
                  {change.entry} is no longer blocked. Messages that were already moved to Junk stay there.
                {/if}
              </p>
            {/if}
          {/if}
          {#if info.blockedBy?.levels.length}
            {@const by = info.blockedBy}
            <div class="mail-banner info" role="note" aria-label="Blocked sender">
              <ul class="mail-blocked-by">
                {#each by.levels as level (level)}
                  <li>{levelNames[level]}{#if level === 'personal'}{#each by.entries as entry (entry)}{' '}
                    <button type="button" class="mail-link-button" aria-label={`Show ${entry} in your blocked senders`} onclick={() => onentry(entry)}>{entry}</button>{/each}{/if}</li>
                {/each}
              </ul>
              <span class="mail-hint">Mail from a blocked sender is moved to Junk when it arrives.</span>
            </div>
          {/if}
          {#if info.body.invitation}
            {@const invite = info.body.invitation}
            <div class="mail-invite" role="group" aria-label="Meeting invitation">
              <Icon name="calendar" size={22} />
              <div>
                <strong>{invite.summary || 'Meeting'}</strong>
                <div>{when(invite.start)}{invite.startZone ? ` (${invite.startZone})` : ''}</div>
                {#if invite.location}<div class="mail-muted">{invite.location}</div>{/if}
                {#if invite.organizer}<div class="mail-muted">Organizer: {invite.organizer}</div>{/if}
                {#if invite.method === 'REQUEST'}
                  {@const allowed = canSend(message.accountId)}
                  {@const reason = allowed ? undefined : `mail-invite-reason-${message.id}`}
                  {#if reason}<p class="mail-invite-reason" id={reason}>{codeText('SEND_NOT_PERMITTED')}</p>{/if}
                  <div class="mail-actions" role="group" aria-label="Reply to the invitation" aria-describedby={reason}>
                    <button type="button" class="fp-button mail-button primary" data-variant="primary" disabled={!!responding || !allowed} aria-describedby={reason} onclick={() => respond(message.id, 'accept')}>Accept</button>
                    <button type="button" class="fp-button mail-button" disabled={!!responding || !allowed} aria-describedby={reason} onclick={() => respond(message.id, 'tentative')}>Maybe</button>
                    <button type="button" class="fp-button mail-button" disabled={!!responding || !allowed} aria-describedby={reason} onclick={() => respond(message.id, 'decline')}>Decline</button>
                  </div>
                {/if}
              </div>
            </div>
          {/if}
          {#if info.body.remoteBlocked > 0 && !remote.has(message.id) && !plain.has(message.id)}
            <div class="mail-banner info" role="note">
              <Icon name="image" size={16} /> Images from the sender's servers are hidden. Showing them lets the sender know when this message was opened.
              <button type="button" class="fp-button mail-button" onclick={() => remote = new Set([...remote, message.id])}>Show images</button>
            </div>
          {/if}
          <MessageBody body={info.body} plain={plain.has(message.id)} showRemote={remote.has(message.id)}
            loadAttachment={index => loadAttachment(message.id, index)}
            loadRemote={index => api.send('POST', '/remote-image', {message: message.id, index})} {onmailto} />
          {#if info.body.attachments.length}
            <ul class="mail-attachments" aria-label="Attachments">
              {#each info.body.attachments as file (file.index)}
                {@const saving = saves[`${message.id}:${file.index}`]}
                <li>
                  <button type="button" class="mail-attachment" onclick={() => download(message.id, file.index, file.name, file.contentType)}>
                    <Icon name="download" size={16} />
                    <span class="mail-attachment-name">{file.name}</span>
                    <span class="mail-muted">{size(file.size)}</span>
                  </button>
                  {#if filesBound}
                    <button type="button" class="fp-button mail-button" disabled={saving?.state === 'saving'} aria-label={`Save ${file.name} to Files`}
                      onclick={() => choosing = {message: message.id, index: file.index, name: file.name, size: file.size}}><Icon name="folder" size={16} /> Save to Files</button>
                  {/if}
                  {#if saving}
                    <span class="mail-save-status" class:mail-danger={saving.state === 'failed'} role={saving.state === 'failed' ? 'alert' : 'status'}>
                      {#if saving.state === 'saving'}<progress max={Math.max(1, saving.total)} value={saving.done} aria-label={`Saving ${file.name}`}></progress>{/if}
                      {saving.text}
                    </span>
                  {/if}
                </li>
              {/each}
            </ul>
          {/if}
        {/if}
      {/if}
    </section>
  {/each}
  {#if !loadingThread}
    <div class="mail-reply-bar">
      <button type="button" class="fp-button mail-button" onclick={() => onreply('reply', last.id)}><Icon name="reply" size={16} /> Reply</button>
      <button type="button" class="fp-button mail-button" onclick={() => onreply('reply-all', last.id)}><Icon name="replyAll" size={16} /> Reply all</button>
      <button type="button" class="fp-button mail-button" onclick={() => onreply('forward', last.id)}><Icon name="forward" size={16} /> Forward</button>
    </div>
  {/if}
</article>
{#if choosing}
  <FilesPicker {context} mode="folder" onfolder={destination => { if (choosing) void saveToFiles(choosing, destination) }} onclose={() => choosing = undefined} />
{/if}
