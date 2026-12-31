<script lang="ts">
  import {onDestroy, onMount, tick, untrack} from 'svelte'
  import type {Editor as TipTap} from '@tiptap/core'
  import Editor from './Editor.svelte'
  import Icon from './Icon.svelte'
  import RecipientField, {valid, type Suggest} from './RecipientField.svelte'
  import FilesPicker, {type Choice} from './FilesPicker.svelte'
  import {missingPicture, type Pictures} from './pictures'
  import {type Api, base64ToBytes, bytesToBase64, explain, failure, patiently, size} from './api'
  import {Files, Office, exportSource, fileSource, rechunk, transferError, type OfficeProvider, type Source} from './files'
  import type {Account, Context, Draft, DraftAttachment, Mailbox, Submission} from './types'

  type Upload = DraftAttachment & {progress?: number; error?: string}
  let {api, context, filesBound = false, office = [], draftId, accounts, suggest, undoSeconds, signatureFor, templates = [], submission, onclose, onsent}: {
    api: Api; context: Context; filesBound?: boolean; office?: OfficeProvider[]
    draftId: string; accounts: Account[]; suggest?: Suggest; undoSeconds: number
    signatureFor?: (account: string) => string | undefined
    templates?: {id: string; name: string; subject: string; html: string}[]
    /** The latest attempt to send this draft, which may have been started from the Outbox or another window. */
    submission?: Submission
    onclose: () => void; onsent: (submission: Submission, draft: string) => void
  } = $props()

  let draft = $state<Draft>()
  let to = $state<Mailbox[]>([])
  let cc = $state<Mailbox[]>([])
  let bcc = $state<Mailbox[]>([])
  let subject = $state('')
  let html = $state('')
  let account = $state('')
  let revision = 0
  let uploads = $state<Upload[]>([])
  let showCc = $state(false)
  let showBcc = $state(false)
  let saveState = $state<'saved' | 'dirty' | 'saving' | 'conflict' | 'error' | 'submitted' | 'sent'>('saved')
  // Text in this window that is not part of the message being sent.
  let unsent = $state(false)
  const locked = $derived(saveState === 'submitted' || saveState === 'sent')
  let savedAt = $state<Date>()
  let error = $state('')
  let sending = $state(false)
  let expanded = $state(false)
  let minimized = $state(false)
  let confirmDiscard = $state(false)
  let scheduleOpen = $state(false)
  let scheduleToggle = $state<HTMLButtonElement>()
  let keepButton = $state<HTMLButtonElement>()
  let discardButton = $state<HTMLButtonElement>()
  let scheduleAt = $state('')
  let dragging = $state(false)
  let editor = $state<TipTap>()
  let editorKey = $state(0)
  const fields = $state<(ReturnType<typeof RecipientField> | undefined)[]>([])
  let saving: Promise<void> | undefined
  let timer: ReturnType<typeof setTimeout> | undefined
  let frame = $state<HTMLDivElement>()
  let fileInput = $state<HTMLInputElement>()
  let picking = $state(false)
  const transfers = new Map<string, AbortController>()
  const ATTACHMENT_LIMIT = 20 * 1024 * 1024
  const MESSAGE_LIMIT = 25 * 1024 * 1024

  function apply(value: Draft) {
    draft = value
    to = value.to; cc = value.cc; bcc = value.bcc; subject = value.subject; html = value.html; account = value.accountId
    revision = value.revision
    uploads = value.attachments
    // A picture that the text does not show, for example since an older Mail saved it, is listed as an attachment.
    pictured = new Set(uploads.flatMap(u => inText(u) ? [u.id] : []))
    showCc = showCc || value.cc.length > 0
    showBcc = showBcc || value.bcc.length > 0
    editorKey++
    if (value.state !== 'editing') lock('submitted')
  }

  // The window has the focus from the start, so that nothing typed here acts on the message below.
  onMount(() => frame?.focus())
  // A reply has its recipients, so writing starts in the text, unless the member has already chosen another place.
  let placed = false
  $effect(() => {
    if (!editor || placed) return
    placed = true
    const surface = editor.view
    untrack(() => {
      if (draft?.mode && draft.mode !== 'forward' && !locked && (document.activeElement === frame || document.activeElement === document.body)) surface.focus()
    })
  })
  onMount(async () => {
    try { apply(await api.get<Draft>('/draft', {id: draftId})) } catch (e) { error = explain(e, 'This draft could not be opened.') }
  })
  onDestroy(() => { takeTyped(true); clearTimeout(timer); if (saveState === 'dirty') void save() })

  $effect(() => { editor?.setEditable(!locked, false) })
  $effect(() => {
    const status = submission?.status
    if (!draft || sending || !status) return
    untrack(() => {
      if (status === 'relayed') lock('sent')
      else if (status === 'failed') { if (saveState === 'submitted') void reopen() }
      else if (status !== 'cancelled') lock('submitted')
    })
  })

  /** Keep the text visible but stop editing while the message is sent, and afterwards. */
  function lock(state: 'submitted' | 'sent') {
    if (saveState === state) return
    clearTimeout(timer)
    if (saveState === 'dirty') unsent = true
    // A disabled control loses the focus, so keep it in the window.
    if (frame?.contains(document.activeElement)) frame.focus()
    error = ''
    saveState = state
  }
  /** Sending failed, so the draft can be edited again. */
  async function reopen() {
    try {
      const latest = await api.get<Draft>('/draft', {id: draftId})
      if (latest.state !== 'editing' || saveState !== 'submitted') return
      if (!unsent) { apply(latest); saveState = 'saved' }
      else if (latest.revision === revision + 1) { revision = latest.revision; saveState = 'dirty'; void save() }
      else saveState = 'conflict'
      unsent = false
    } catch (e) { error = explain(e, 'This draft could not be opened.') }
  }
  /** Save pending edits now, also those made meanwhile. False when the stored draft is not what this window shows. */
  export async function flush(): Promise<boolean> {
    takeTyped()
    clearTimeout(timer)
    if (saving) await saving
    if (saveState === 'error') saveState = 'dirty'
    while (saveState === 'dirty') { clearTimeout(timer); await save() }
    return saveState === 'saved' || locked
  }

  /** Recipients that were typed but not confirmed belong to the message before anything reads its recipients. */
  function takeTyped(onlyComplete = false) {
    for (const field of fields) field?.take(onlyComplete)
  }
  const highlighted = () => [...to, ...cc, ...bcc].some(r => !valid(r.address))
  /** An address that can't be used is never left out: the member is told, and corrects or removes it. */
  function unusable(result: string): boolean {
    if (!highlighted()) return false
    minimized = false
    error = `Correct or remove the highlighted address. ${result}`
    return true
  }

  function changed() {
    if (saveState === 'conflict' || locked) return
    saveState = 'dirty'
    clearTimeout(timer)
    timer = setTimeout(() => void save(), 1200)
  }

  /** A change of the attachments, one after the other with saving. The answer has the draft's new revision. If another window has
   * changed the draft meanwhile, this one must not take that revision over: it would send or replace a text nobody saw here. */
  async function revise<T extends {revision: number}>(request: () => Promise<T>): Promise<T> {
    while (saving) await saving
    let done = () => {}
    saving = new Promise(resolve => done = resolve)
    try {
      const result = await request()
      if (result.revision === revision + 1) revision = result.revision
      else if (!locked) { clearTimeout(timer); saveState = 'conflict' }
      return result
    } finally { saving = undefined; done() }
  }

  async function save(): Promise<void> {
    while (saving) await saving
    if (saveState !== 'dirty' || !draft) return
    saveState = 'saving'
    const body = {to: $state.snapshot(to), cc: $state.snapshot(cc), bcc: $state.snapshot(bcc), subject, html, account}
    saving = (async () => {
      try {
        const result = await api.send<{revision: number}>('PUT', `/draft?id=${encodeURIComponent(draftId)}`, body, {'If-Match': `"${revision}"`})
        revision = result.revision
        if (saveState === 'saving') { saveState = 'saved'; savedAt = new Date() }
      } catch (e) {
        const {status, code} = failure(e)
        if (code === 'DRAFT_SUBMITTED') { saveState = 'dirty'; lock('submitted'); return }
        saveState = status === 412 ? 'conflict' : 'error'
        error = status === 412 ? '' : highlighted() ? error || 'Correct or remove the highlighted address. Your changes are kept in this window.'
          : explain(e, 'The draft could not be saved. Your changes are kept in this window.')
      } finally { saving = undefined }
    })()
    await saving
  }

  /** The draft as it is stored now. If it can't be read, the editor stays as it is and says so. */
  async function stored(): Promise<Draft | undefined> {
    try {
      const latest = await api.get<Draft>('/draft', {id: draftId})
      error = ''
      return latest
    } catch (e) { error = explain(e, 'The latest version of the draft could not be loaded.'); return undefined }
  }
  async function loadLatest() {
    const latest = await stored()
    if (!latest) return
    apply(latest)
    saveState = 'saved'
  }
  async function keepMine() {
    const latest = await stored()
    if (!latest) return
    revision = latest.revision
    // The attachments are those of the draft, and what this window is still adding or could not add.
    const own = uploads.filter(u => u.error || transfers.has(u.id))
    // An upload may have ended here after the draft was read.
    const received = (a: Upload) => Math.max(a.received, uploads.find(u => u.id === a.id)?.received ?? 0)
    uploads = [...latest.attachments.filter(a => !own.some(u => u.id === a.id)).map(a => ({...a, received: received(a)})), ...own]
    saveState = 'dirty'
    await save()
  }

  const used = () => uploads.filter(u => !u.error).reduce((sum, upload) => sum + upload.size, 0)

  const inText = (u: Upload) => !!u.contentId && html.includes(` src="cid:${u.contentId}"`)
  /** The attachments that are, or were, pictures in the text of this window. They are not listed. */
  let pictured = $state.raw(new Set<string>())
  const listed = $derived(uploads.filter(u => u.error || !pictured.has(u.id)))
  const loaded = new Map<string, Promise<Blob>>()
  /** The attachment is gone, but undo can bring the picture back into the text, or another window has removed it. Then the
   * picture is selected and the member is told. The text in the editor counts: a stored one can have images that Mail never showed. */
  function missing(): boolean {
    const at = editor && missingPicture(editor.state, pictures)
    if (at === undefined) return false
    editor!.commands.setNodeSelection(at)
    // The editor itself scrolls only while the focus is in the text. The message and the picture's field take their room first.
    const shown = editor!.view.nodeDOM(at)
    if (shown instanceof HTMLElement) void tick().then(() => shown.scrollIntoView({block: 'nearest'}))
    error = 'The selected picture is no longer part of this draft. Remove it or paste it again, then send.'
    return true
  }
  /** Attachments and pictures that are being added and may not be in `uploads` yet. */
  let adding = 0
  const pictures: Pictures = {
    busy: async work => { adding++; try { return await work } finally { adding-- } },
    unplaced: name => { error = `${name || 'The picture'} is attached, but not in the text, because the text was loaded again meanwhile. To have it in the text, paste it again and remove the attachment.` },
    has: cid => uploads.some(u => u.contentId === cid),
    load: cid => {
      if (!pictures.has(cid)) return Promise.reject(new Error('no such picture'))
      const known = loaded.get(cid) ?? download(cid)
      loaded.set(cid, known)
      known.catch(() => loaded.delete(cid))
      return known
    },
    add: async file => {
      const name = file.name || 'picture'
      const created = await attach(fromDisk(file, name), e => explain(e, `${name} could not be added.`), true)
      if (!created?.contentId) return undefined
      loaded.set(created.contentId, Promise.resolve(file))
      return created.contentId
    },
  }
  async function download(cid: string): Promise<Blob> {
    const id = uploads.find(u => u.contentId === cid)?.id
    if (!id) throw new Error('no such picture')
    const parts: BlobPart[] = []
    for (let offset = 0; ;) {
      const part = await patiently(() => api.get<{data: string; done: boolean}>('/draft/attachment', {id, offset: String(offset)}))
      const bytes = base64ToBytes(part.data)
      parts.push(bytes as BlobPart)
      offset += bytes.length
      if (part.done || !bytes.length) return new Blob(parts)
    }
  }
  async function remove(id: string) {
    await revise(() => api.send<{revision: number}>('DELETE', `/draft/attachment?id=${encodeURIComponent(id)}`).catch(async e => {
      // The answer may be lost, or another window has removed it. If it is gone, the draft's revision says whether that is all.
      const latest = await api.get<Draft>('/draft', {id: draftId}).catch(() => { throw e })
      if (latest.attachments.some(a => a.id === id)) throw e
      return latest
    }))
    uploads = uploads.filter(u => u.id !== id)
  }
  /** Remove the pictures that were deleted from the text. Until then they can come back with undo. */
  async function removeUnused() {
    for (const {id} of unused()) if (saveState === 'saved') await remove(id)
  }
  const unused = () => uploads.filter(u => pictured.has(u.id) && !inText(u) && u.received >= u.size)
  function edited(value: string) {
    html = value
    const now = uploads.filter(u => !pictured.has(u.id) && inText(u))
    if (now.length) pictured = new Set([...pictured, ...now.map(u => u.id)])
    changed()
  }

  /** Copy one source into the draft as Mail's own attachment, one bounded chunk at a time. Any failure or cancellation
   * removes the partial attachment, so nothing incomplete can be sent. */
  const attach = (source: Source | (() => Promise<Source>), failed: (e: unknown) => string, inline = false) => pictures.busy(transfer(source, failed, inline))
  async function transfer(source: Source | (() => Promise<Source>), failed: (e: unknown) => string, inline: boolean): Promise<Upload | undefined> {
    error = ''
    let resolved: Source
    try { resolved = typeof source === 'function' ? await source() : source } catch (e) { error = failed(e); return }
    await save()
    // Pictures that were deleted from the text take room only as long as there is enough.
    if (used() + resolved.size > MESSAGE_LIMIT || uploads.length >= 100) await removeUnused().catch(() => {})
    if (resolved.size > ATTACHMENT_LIMIT || used() + resolved.size > MESSAGE_LIMIT) {
      error = `${resolved.name} is too large. Attachments are limited to 20 MB each and 25 MB per message.`
      return
    }
    let created: {id: string; revision: number; contentId?: string | null}
    try {
      created = await revise(() => api.send<{id: string; revision: number; contentId?: string | null}>('POST', `/draft/attachments?draft=${encodeURIComponent(draftId)}`,
        {name: resolved.name, contentType: resolved.contentType || 'application/octet-stream', size: resolved.size, ...(inline ? {inline} : {})}))
    } catch (e) { error = explain(e, `${resolved.name} could not be attached.`); return }
    const controller = new AbortController()
    transfers.set(created.id, controller)
    uploads = [...uploads.filter(u => u.id !== created.id), {id: created.id, name: resolved.name, contentType: resolved.contentType, size: resolved.size, received: 0, progress: 0, contentId: created.contentId}]
    let offset = 0
    try {
      for await (const chunk of rechunk(resolved.chunks(controller.signal), 2 * 1024 * 1024)) {
        const result = await patiently(() => api.send<{received: number}>('PUT', `/draft/attachment?id=${created.id}&offset=${offset}`, {data: bytesToBase64(chunk)},
          undefined, controller.signal), controller.signal)
        offset += chunk.length
        uploads = uploads.map(u => u.id === created.id ? {...u, received: result.received, progress: result.received / Math.max(1, resolved.size)} : u)
      }
      if (offset !== resolved.size) throw {code: 'CHECKSUM_MISMATCH'}
      return uploads.find(u => u.id === created.id)
    } catch (e) {
      const cancelled = controller.signal.aborted
      const message = cancelled ? `${resolved.name} was cancelled.` : failed(e)
      const removed = await remove(created.id).then(() => true, () => false)
      // A partial attachment Mail could not remove stays visible with its error, so it can be removed later
      // instead of silently blocking the send.
      if (!removed) uploads = uploads.map(u => u.id === created.id ? {...u, error: message} : u)
      if (!cancelled) error = message
    } finally {
      transfers.delete(created.id)
    }
  }

  const fromDisk = (file: File, name: string): Source => ({name, contentType: file.type || 'application/octet-stream', size: file.size,
    async *chunks() { const step = 2 * 1024 * 1024; for (let at = 0; at < file.size; at += step) yield new Uint8Array(await file.slice(at, at + step).arrayBuffer()) }})

  async function addFiles(files: FileList | File[]) {
    if (locked) return
    for (const file of Array.from(files)) {
      await attach(fromDisk(file, file.name), e => explain(e, `${file.name} could not be attached.`))
    }
  }

  async function attachChoices(choices: Choice[]) {
    picking = false
    const client = new Files(context)
    for (const choice of choices) {
      if (choice.kind === 'file') await attach(fileSource(client, choice.item), e => transferError(e, choice.item.name))
      else {
        const name = `${choice.title}.${choice.format.extension.replace(/^\./, '')}`
        await attach(() => exportSource(new Office(context, choice.provider), choice.reference, choice.format, ATTACHMENT_LIMIT), e => transferError(e, name))
      }
    }
  }

  async function removeAttachment(id: string) {
    const transfer = transfers.get(id)
    if (transfer) { transfer.abort(); return }
    try {
      await remove(id)
    } catch (e) { error = explain(e) }
  }

  async function send(at?: Date) {
    if (locked) return
    takeTyped()
    error = ''
    if (!to.length && !cc.length && !bcc.length) { error = 'Add at least one recipient.'; return }
    if (unusable('The message was not sent.')) return
    if (uploads.some(u => u.error)) { error = 'Remove the attachments that could not be added, then send.'; return }
    if (adding || uploads.some(u => u.received < u.size)) { error = 'Wait for attachments to finish uploading.'; return }
    if (missing()) return
    // Send is disabled meanwhile and would lose the focus.
    const pressed = document.activeElement
    if (pressed instanceof HTMLButtonElement && frame?.contains(pressed)) frame.focus()
    sending = true
    try {
      clearTimeout(timer)
      // A save that failed is tried again, or Send would do nothing and say nothing.
      if (['dirty', 'saving', 'error'].includes(saveState)) { saveState = 'dirty'; await save() }
      if (saveState === 'conflict' || saveState === 'error' || locked) { sending = false; return }
      // What was written meanwhile is part of the message too, and may have left another picture unused.
      while (unused().length) {
        try { await removeUnused() } catch (e) { error = `A deleted picture could not be removed, so the message was not sent. ${explain(e)}`; return }
        if (!await flush() || locked) return
      }
      if (missing()) return
      const sendAt = at ?? (undoSeconds > 0 ? new Date(Date.now() + undoSeconds * 1000) : undefined)
      const submission = await api.send<Submission>('POST', '/send', {draft: draftId, revision, sendAt: sendAt?.toISOString()})
      onsent(submission, draftId)
    } catch (e) {
      const {status, code} = failure(e)
      if (code === 'OPERATION_OUTCOME_UNKNOWN' || !code ||
          ((status ?? 0) >= 500 && code !== 'OPERATION_NOT_DISPATCHED')) {
        // The answer was lost or the service failed, so Mail may already have accepted the message. Submissions are
        // keyed to this draft, so ask Mail instead of inviting a second send.
        const accepted = await acceptedSubmission()
        if (accepted) { onsent(accepted, draftId); return }
        error = 'Mail could not confirm that the message was sent. Check the Outbox. Sending this draft again will not send it twice.'
        return
      }
      error = explain(e, 'The message could not be sent.')
      if (status === 412) await loadLatest()
    } finally {
      sending = false
      await tick()
      if (pressed instanceof HTMLButtonElement && pressed.isConnected && document.activeElement === frame) pressed.focus()
    }
  }

  async function acceptedSubmission(): Promise<Submission | undefined> {
    try {
      const {items} = await api.get<{items: Submission[]}>('/submissions')
      return items.find(s => s.draftId === draftId && s.status !== 'cancelled' && s.status !== 'failed')
    } catch { return undefined }
  }

  async function discard() {
    try {
      clearTimeout(timer)
      await api.send('DELETE', `/draft?id=${encodeURIComponent(draftId)}`, undefined, {'If-Match': `"${revision}"`})
      onclose()
    } catch (e) {
      if (failure(e).status !== 412) { error = explain(e); return }
      const latest = await stored()
      if (latest) { revision = latest.revision; await discard() }
    }
  }

  async function close() {
    takeTyped()
    if (!locked && unusable('The draft was not closed.')) return
    clearTimeout(timer)
    if (saveState === 'dirty') {
      await save()
      // The changes are kept in this window, and it says so. Closing again closes it.
      if (['error', 'conflict'].includes(saveState)) { minimized = false; return }
    }
    if (saveState === 'saved') await removeUnused().catch(() => {})
    onclose()
  }

  function insertTemplate(id: string) {
    const template = templates.find(t => t.id === id)
    if (!template) return
    if (!subject.trim()) subject = template.subject
    editor?.chain().focus().insertContent(template.html).run()
    changed()
  }

  function changeAccount(value: string) {
    const previous = signatureFor?.(account)
    account = value
    const next = signatureFor?.(value)
    if (previous && html.includes(previous) && next !== undefined) {
      html = html.replace(previous, next)
      editorKey++
    }
    changed()
  }

  function schedulePreset(days: number, hour: number) {
    const date = new Date()
    date.setDate(date.getDate() + days)
    date.setHours(hour, 0, 0, 0)
    return date
  }
  function nextMonday() {
    const date = new Date()
    date.setDate(date.getDate() + ((8 - date.getDay()) % 7 || 7))
    date.setHours(8, 0, 0, 0)
    return date
  }
  function closeSchedule() {
    scheduleOpen = false
    scheduleToggle?.focus()
  }
  async function askDiscard() {
    confirmDiscard = true
    await tick()
    keepButton?.focus()
  }
  async function keep() {
    confirmDiscard = false
    await tick()
    discardButton?.focus()
  }
  function keydown(event: KeyboardEvent) {
    // The keys of the Files picker arrive here too. The draft under it is not sent, and no button of the picker is pressed.
    // Nor is it sent at once while a time to send it is being chosen, or while Mail asks whether to discard it.
    if ((event.ctrlKey || event.metaKey) && event.key === 'Enter') { event.preventDefault(); if (!picking && !scheduleOpen && !confirmDiscard) void send() }
    if (event.key === 'Escape') {
      event.preventDefault()
      if (scheduleOpen) closeSchedule()
      else if (confirmDiscard) void keep()
      else void close()
    }
  }
  const status = $derived(saveState === 'saving' ? 'Saving…' : saveState === 'dirty' ? 'Unsaved changes'
    : saveState === 'saved' && savedAt ? `Saved ${savedAt.toLocaleTimeString([], {hour: 'numeric', minute: '2-digit'})}`
    : saveState === 'submitted' ? 'Sending' : saveState === 'sent' ? 'Sent'
    : saveState === 'error' ? 'Not saved' : saveState === 'conflict' ? 'Changed elsewhere' : 'Draft')
</script>

<!-- svelte-ignore a11y_no_static_element_interactions -->
<div class="mail-compose" class:expanded class:minimized aria-label="New message" role="dialog" aria-modal="false" tabindex="-1" bind:this={frame} onkeydown={keydown}
  ondragover={event => { if (event.dataTransfer?.types.includes('Files')) { event.preventDefault(); dragging = true } }}
  ondragleave={() => dragging = false}
  ondrop={event => { event.preventDefault(); dragging = false; if (event.dataTransfer?.files.length) void addFiles(event.dataTransfer.files) }}>
  <header class="mail-compose-head">
    <h2>{subject.trim() || (draft?.mode === 'forward' ? 'Forward' : draft?.mode ? 'Reply' : 'New message')}</h2>
    <span class="mail-save-state" aria-live="polite">{status}</span>
    <button type="button" class="mail-icon-button" aria-label={minimized ? 'Restore' : 'Minimize'} onclick={() => { takeTyped(); minimized = !minimized }}>
      <Icon name={minimized ? 'open' : 'back'} size={16} />
    </button>
    <button type="button" class="mail-icon-button mail-hide-narrow" aria-label={expanded ? 'Exit full size' : 'Full size'} onclick={() => expanded = !expanded}>
      <Icon name="move" size={16} />
    </button>
    <button type="button" class="mail-icon-button" aria-label="Save and close" onclick={close}><Icon name="close" size={16} /></button>
  </header>
  {#if !minimized}
    {#if !draft && !error}
      <p class="mail-muted mail-pad">Opening draft…</p>
    {:else if draft}
      {#if saveState === 'conflict'}
        <div class="mail-banner warning" role="alert">
          This draft was changed in another window.
          <button type="button" class="fp-button mail-button" onclick={loadLatest}>Load the latest version</button>
          <button type="button" class="fp-button mail-button" onclick={keepMine}>Keep my version</button>
        </div>
      {/if}
      {#if locked}
        <div class="mail-banner info" role="status">
          {saveState === 'sent' ? 'This message was sent.' : 'This message is being sent and can’t be edited.'}
          {#if unsent}Your latest changes here are not part of it. Copy them if you need them.{/if}
        </div>
      {/if}
      <fieldset class="mail-compose-body" disabled={locked}>
      <div class="mail-compose-fields">
        {#if accounts.length > 1}
          <label class="mail-from">From
            <select value={account} onchange={event => changeAccount(event.currentTarget.value)}>
              {#each accounts as option (option.id)}<option value={option.id}>{option.displayName} &lt;{option.email}&gt;</option>{/each}
            </select>
          </label>
        {/if}
        <div class="mail-recipient-row">
          <RecipientField bind:this={fields[0]} label="To" bind:recipients={to} {suggest} onchange={changed} autofocus={!draft.mode || draft.mode === 'forward'} />
          <span class="mail-cc-toggles">
            {#if !showCc}<button type="button" class="mail-link-button" onclick={() => showCc = true}>Cc</button>{/if}
            {#if !showBcc}<button type="button" class="mail-link-button" onclick={() => showBcc = true}>Bcc</button>{/if}
          </span>
        </div>
        {#if showCc}<RecipientField bind:this={fields[1]} label="Cc" bind:recipients={cc} {suggest} onchange={changed} />{/if}
        {#if showBcc}
          <RecipientField bind:this={fields[2]} label="Bcc" bind:recipients={bcc} {suggest} onchange={changed} />
          <p class="mail-hint">Bcc recipients are hidden from everyone else.</p>
        {/if}
        <label class="mail-subject"><span class="mail-visually-hidden">Subject</span>
          <input bind:value={subject} oninput={changed} placeholder="Subject" maxlength="900" />
        </label>
      </div>
      {#key editorKey}
        <Editor {html} {pictures} bind:editor onchange={edited} />
      {/key}
      {#if listed.length}
        <ul class="mail-uploads" aria-label="Attachments">
          {#each listed as upload (upload.id)}
            <li class:failed={upload.error}>
              <Icon name="clip" size={14} />
              <span class="mail-upload-name">{upload.name}</span>
              <span class="mail-muted">{size(upload.size)}</span>
              {#if upload.error}<span class="mail-danger">{upload.error}</span>
              {:else if upload.received < upload.size}
                <progress max="1" value={upload.progress ?? upload.received / Math.max(1, upload.size)} aria-label={`Uploading ${upload.name}`}></progress>
              {/if}
              <button type="button" class="mail-icon-button" aria-label={upload.received < upload.size && !upload.error ? `Cancel ${upload.name}` : `Remove ${upload.name}`} onclick={() => removeAttachment(upload.id)}>
                <Icon name="close" size={14} />
              </button>
            </li>
          {/each}
        </ul>
      {/if}
      </fieldset>
      {#if dragging && !locked}<div class="mail-drop" aria-hidden="true">Drop files to attach</div>{/if}
      {#if error}<p class="mail-banner error" role="alert">{error}</p>{/if}
      {#if !locked}
      <footer class="mail-compose-actions">
        <div class="mail-send-group">
          <button type="button" class="fp-button mail-button primary" data-variant="primary" disabled={sending} onclick={() => send()} title="Send (Ctrl+Enter)">
            <Icon name="send" size={16} /> {sending ? 'Sending…' : 'Send'}
          </button>
          <button type="button" class="fp-button mail-button primary mail-split" data-variant="primary" aria-label="Schedule send" aria-expanded={scheduleOpen} bind:this={scheduleToggle}
            onclick={() => scheduleOpen = !scheduleOpen}><Icon name="clock" size={16} /></button>
          {#if scheduleOpen}
            <div class="mail-popover" role="menu" aria-label="Schedule send">
              <button type="button" role="menuitem" onclick={() => { closeSchedule(); void send(schedulePreset(1, 8)) }}>Tomorrow morning</button>
              <button type="button" role="menuitem" onclick={() => { closeSchedule(); void send(schedulePreset(1, 13)) }}>Tomorrow afternoon</button>
              <button type="button" role="menuitem" onclick={() => { closeSchedule(); void send(nextMonday()) }}>Monday morning</button>
              <form onsubmit={event => { event.preventDefault(); if (scheduleAt) { closeSchedule(); void send(new Date(scheduleAt)) } }}>
                <label>Pick date and time <input type="datetime-local" bind:value={scheduleAt} required /></label>
                <button type="submit" class="fp-button mail-button">Schedule</button>
              </form>
            </div>
          {/if}
        </div>
        <input bind:this={fileInput} type="file" multiple class="mail-visually-hidden" tabindex="-1" aria-hidden="true"
          onchange={event => { if (event.currentTarget.files) void addFiles(event.currentTarget.files); event.currentTarget.value = '' }} />
        <button type="button" class="mail-icon-button" aria-label="Attach files" title="Attach files" onclick={() => fileInput?.click()}>
          <Icon name="clip" />
        </button>
        {#if filesBound || office.length}
          <button type="button" class="fp-button mail-button" onclick={() => picking = true}><Icon name="folder" size={16} /> Attach from Files</button>
        {/if}
        {#if templates.length}
          <label class="mail-template-pick"><span class="mail-visually-hidden">Insert template</span>
            <select onchange={event => { insertTemplate(event.currentTarget.value); event.currentTarget.value = '' }}>
              <option value="">Templates…</option>
              {#each templates as template (template.id)}<option value={template.id}>{template.name}</option>{/each}
            </select>
          </label>
        {/if}
        <span class="mail-grow"></span>
        {#if confirmDiscard}
          <span role="alert">Discard this draft?</span>
          <button type="button" class="fp-button mail-button danger" data-variant="destructive" onclick={discard}>Discard</button>
          <button type="button" class="fp-button mail-button" bind:this={keepButton} onclick={keep}>Keep</button>
        {:else}
          <button type="button" class="mail-icon-button" aria-label="Discard draft" title="Discard draft" bind:this={discardButton} onclick={askDiscard}>
            <Icon name="trash" />
          </button>
        {/if}
      </footer>
      {/if}
    {:else}
      <p class="mail-banner error mail-pad" role="alert">{error}</p>
    {/if}
  {/if}
  {#if picking}
    <FilesPicker {context} mode="attach" {office} limit={ATTACHMENT_LIMIT} onattach={attachChoices} onclose={() => picking = false} />
  {/if}
</div>
