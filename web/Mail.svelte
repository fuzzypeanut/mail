<script lang="ts">
  import {onDestroy, onMount, tick} from 'svelte'
  import './mail.css'
  import AccountSetup from './AccountSetup.svelte'
  import Compose from './Compose.svelte'
  import Icon, {type IconName} from './Icon.svelte'
  import MessageList from './MessageList.svelte'
  import Reader from './Reader.svelte'
  import Routing from './Routing.svelte'
  import Settings from './Settings.svelte'
  import {Api, codeText, explain, failure, longDate, shortDate} from './api'
  import type {Account, Context, Copy, DraftSummary, Filters, Folder, Mailbox, Page, Role, Submission, Summary, View} from './types'
  import {PreferenceConflict, PreferenceStore, signatureText, unloaded, type Loaded, type Preferences} from './preferences'
  import {BlockedSenders} from './blocking'
  import {modal, restore, returnsFocus} from './modal'
  import {FILES_CAPABILITY, OFFICE, type OfficeProvider} from './files'

  let {context}: {context: Context} = $props()
  // svelte-ignore state_referenced_locally
  const api = new Api(context)

  let accounts = $state<Account[]>([])
  let folders = $state<Folder[]>([])
  let loaded = $state(false)
  let initialAccounts: Promise<void> | undefined
  let loadError = $state('')
  let view = $state<View>({kind: 'unified', name: 'inbox'})
  // Replaced, never mutated in place: a raw array avoids proxying every loaded message on each change.
  let items = $state.raw<Summary[]>([])
  let cursor = $state<string | null>(null)
  let listLoading = $state(false)
  let listError = $state('')
  let opened = $state<Summary>()
  let active = $state<string>()
  let selection = $state<Set<string>>(new Set())
  let drafts = $state<DraftSummary[]>([])
  let submissions = $state<Submission[]>([])
  // Failed submissions that were not sent again because their draft was edited since.
  let changedDrafts = $state<string[]>([])
  let composeId = $state<string>()
  // Closing the message window gives the focus back to the control that opened it.
  $effect.pre(() => {
    if (!composeId) return
    const opener = document.activeElement
    return () => void tick().then(() => restore(opener))
  })
  // Closing the reader gives the focus to the list. When the next message takes its place, that one gets the focus, if it was
  // in the reader: the button that archived or deleted the message is gone.
  const openedId = $derived(opened?.id)
  let earlier: string | undefined
  $effect.pre(() => {
    const next = openedId, inReader = !!document.activeElement?.closest('.mail-reader')
    if (earlier) void tick().then(() => {
      if (!next) restore()
      else if (inReader && document.activeElement === document.body) document.getElementById('mail-reader-subject')?.focus()
    })
    earlier = next
  })
  let composer = $state<{flush: () => Promise<boolean>}>()
  let sheet = $state<{kind: 'setup'} | {kind: 'account'; account: Account} | {kind: 'settings'; entry?: string} | {kind: 'routing'}>()
  // Whether this person may manage the mailboxes of the organization (PRD 0099). The server decides again on every request.
  let routing = $state(false)
  // The same for the settings and the account forms.
  $effect.pre(() => {
    if (!sheet) return
    const opener = document.activeElement
    return () => void tick().then(() => { if (!sheet) restore(opener) })
  })
  let navOpen = $state(false)
  let notices = $state<{id: number; text: string; action?: {label: string; run: () => void}}[]>([])
  const store = new PreferenceStore(api)
  const blocked = new BlockedSenders(api)
  // The preferences as they were last read or written, with the revision that belongs to them. A settings form takes
  // its own copy of this when it opens.
  let current = $state.raw<Loaded>(unloaded)
  const prefs = $derived(current.value)
  // The shortcuts of a single key (WCAG 2.1.4). Until the member's choice is known they do nothing.
  const letters = $derived(current !== unloaded && prefs.keyboardShortcuts)
  let prefsFailed = $state(false)
  // Read again when the member comes back to this tab: they may have changed the settings in another one.
  // Answers can overtake each other: an older one never replaces what is known already.
  function newest(answer: Loaded) { return current = current === unloaded || answer.revision > current.revision ? answer : current }
  async function refreshPreferences() {
    try {
      newest(await store.load())
      prefsFailed = false
    } catch (error) { prefsFailed = current === unloaded; throw error }
  }
  function visible() { if (document.visibilityState === 'visible') void refreshPreferences().catch(() => undefined) }
  // The effective new-mail notifications: the member's choice, or what the organization or the server set.
  const notify = $derived(current.notifications)
  let filters = $state<Filters>({q: '', from: '', to: '', after: '', before: '', attachment: false, unread: false, account: '', label: ''})
  let filtersOpen = $state(false)
  let searchInput = $state<HTMLInputElement>()
  let dialog = $state<{kind: 'move'; ids: string[]; note: string} | {kind: 'snooze'; ids: string[]} | {kind: 'label'; ids: string[]} | {kind: 'folder'; account: string; folder?: Folder; mode: 'create' | 'rename' | 'delete'} | {kind: 'help'} | {kind: 'confirm-delete'; ids: string[]} | {kind: 'resend'; submission: Submission}>()
  let dialogValue = $state('')
  let dialogParent = $state('')
  let contactsLookup = $state(false)
  let filesBound = $state(false)
  let officeBound = $state<OfficeProvider[]>([])
  let listWidth = $state(Number(readLocal('fp.mail.listWidth')) || 400)
  let noticeSeq = 0
  let root = $state<HTMLDivElement>()
  let poll: ReturnType<typeof setInterval> | undefined
  let knownUnread = new Set<string>()
  let firstInboxLoad = true

  function readLocal(key: string): string | null { try { return localStorage.getItem(key) } catch { return null } }
  function writeLocal(key: string, value: string) { try { localStorage.setItem(key, value) } catch { /* optional convenience */ } }

  function notice(text: string, action?: {label: string; run: () => void}, seconds = 6) {
    const id = ++noticeSeq
    notices = [...notices.slice(-2), {id, text, action}]
    setTimeout(() => notices = notices.filter(n => n.id !== id), seconds * 1000)
  }

  const accountById = $derived(new Map(accounts.map(a => [a.id, a])))
  const folderById = $derived(new Map(folders.map(f => [f.id, f])))
  const roleIcons: Record<string, IconName> = {inbox: 'inbox', drafts: 'draft', sent: 'send', archive: 'archive', junk: 'junk', trash: 'trash', all: 'mail', flagged: 'star'}
  const roleNames: Record<string, string> = {inbox: 'Inbox', drafts: 'Server drafts', sent: 'Sent', archive: 'Archive', junk: 'Junk', trash: 'Trash', all: 'All mail', flagged: 'Flagged'}
  const unifiedUnread = $derived(folders.filter(f => f.role === 'inbox').reduce((sum, f) => sum + f.unread, 0))
  const composeSubmission = $derived(submissions.find(s => s.draftId === composeId && s.status !== 'cancelled'))
  const outboxCount = $derived(submissions.filter(s => ['scheduled', 'queued', 'sending', 'failed', 'unknown'].includes(s.status)).length)
  const currentFolder = $derived(view.kind === 'folder' ? folderById.get(view.folder) : undefined)
  const anyKeywords = $derived(accounts.some(a => a.keywordsSupported))
  const viewTitle = $derived(view.kind === 'folder' ? (currentFolder ? (currentFolder.role ? roleNames[currentFolder.role] : currentFolder.name) : 'Folder')
    : view.kind === 'unified' ? ({inbox: 'Inbox', flagged: 'Starred', snoozed: 'Snoozed'})[view.name]
    : view.kind === 'drafts' ? 'Drafts' : view.kind === 'outbox' ? 'Outbox' : 'Search results')
  const selectedIds = $derived([...selection])

  function accountFolders(account: string) {
    return folders.filter(f => f.accountId === account && f.selectable && !(f.role === 'drafts' && f.total === 0 && f.cached === 0))
  }
  function depth(folder: Folder) { return folder.delimiter ? folder.path.split(folder.delimiter).length - 1 : 0 }
  function leaf(folder: Folder) { return folder.delimiter ? folder.name.split(folder.delimiter).at(-1) ?? folder.name : folder.name }

  async function refreshAccounts() {
    const [a, f] = await Promise.all([api.get<{items: Account[]}>('/accounts'), api.get<{items: Folder[]}>('/folders')])
    accounts = a.items
    folders = f.items
  }
  async function refreshOutbox() {
    submissions = (await api.get<{items: Submission[]}>('/submissions')).items
  }
  async function refreshDrafts() {
    drafts = (await api.get<{items: DraftSummary[]}>('/drafts')).items
  }

  function listParams(): Record<string, string | number | boolean | undefined> | undefined {
    if (view.kind === 'folder') return {folder: view.folder, q: filters.q || undefined, unread: filters.unread || undefined}
    if (view.kind === 'unified') return {view: view.name, unread: filters.unread || undefined}
    if (view.kind === 'search') return {view: 'all', q: filters.q || undefined, from: filters.from || undefined, to: filters.to || undefined,
      after: filters.after || undefined, before: filters.before || undefined, attachment: filters.attachment || undefined,
      unread: filters.unread || undefined, account: filters.account || undefined, label: filters.label || undefined}
    return undefined
  }

  let listToken = 0
  async function loadList(reset = true) {
    const params = listParams()
    if (!params) return
    const token = reset ? ++listToken : listToken
    if (reset) { items = []; cursor = null; selection = new Set() }
    listLoading = true
    listError = ''
    try {
      const page = await api.get<Page<Summary>>('/messages', {...params, limit: 100, cursor: reset ? undefined : cursor ?? undefined})
      if (token !== listToken) return
      const loaded = new Set(items.map(i => i.id))
      items = reset ? page.items : [...items, ...page.items.filter(i => !loaded.has(i.id))]
      cursor = page.nextCursor
      notifyNew(page.items)
    } catch (e) { if (token === listToken) listError = explain(e, 'Messages could not be loaded.') }
    finally { if (token === listToken) listLoading = false }
  }

  /** Merge the newest page into the loaded list without losing the reader's position. */
  async function refreshList() {
    const params = listParams()
    if (!params || listLoading) return
    const token = listToken
    try {
      const page = await api.get<Page<Summary>>('/messages', {...params, limit: 100})
      if (token !== listToken) return
      const fresh = new Map(page.items.map(i => [i.id, i]))
      const oldest = page.nextCursor ? page.items.at(-1)?.sentAt : undefined
      const kept = items.filter(i => fresh.has(i.id) || (oldest !== undefined && i.sentAt < oldest)).map(i => fresh.get(i.id) ?? i)
      const loaded = new Set(items.map(i => i.id))
      const added = page.items.filter(i => !loaded.has(i.id))
      items = [...added, ...kept].sort((a, b) => a.sentAt < b.sentAt ? 1 : a.sentAt > b.sentAt ? -1 : a.id < b.id ? 1 : -1)
      if (!items.length || items.length === page.items.length) cursor = page.nextCursor
      notifyNew(page.items)
      if (opened && !items.some(i => i.id === opened!.id) && view.kind !== 'search') opened = undefined
    } catch { /* the next poll retries; cached items remain visible */ }
  }

  function notifyNew(page: Summary[]) {
    if (!(view.kind === 'unified' && view.name === 'inbox')) return
    const fresh = page.filter(i => !i.seen && !knownUnread.has(i.id))
    page.filter(i => !i.seen).forEach(i => knownUnread.add(i.id))
    if (firstInboxLoad) { firstInboxLoad = false; return }
    if (!notify.value || typeof Notification === 'undefined' || Notification.permission !== 'granted' || !document.hidden) return
    // Notifications disclose only the sender and subject, and only after explicit opt-in.
    for (const item of fresh.slice(0, 3)) {
      try { new Notification(item.from.name || item.from.address, {body: item.subject || '(no subject)', tag: item.id}) } catch { /* unsupported */ }
    }
  }

  async function select(next: View) {
    view = next
    navOpen = false
    opened = undefined
    active = undefined
    if (next.kind === 'drafts') { await orTell(refreshDrafts(), 'The drafts could not be loaded.'); return }
    if (next.kind === 'outbox') { await orTell(refreshOutbox(), 'The Outbox could not be loaded.'); return }
    await loadList(true)
  }

  async function refreshAll() {
    try {
      await refreshAccounts()
      if (current === unloaded) void refreshPreferences().catch(() => undefined)
      await Promise.all([refreshList(), refreshOutbox(), view.kind === 'drafts' ? refreshDrafts() : Promise.resolve()])
      loadError = ''
    } catch (e) { refused(e) }
  }
  function refused(e: unknown) { if (failure(e).status === 403) loadError = explain(e) }
  /** A refresh nobody asked for. If it fails, what is on the screen stays and the next poll asks again. */
  function quietly(refresh: Promise<unknown>) { return refresh.catch(refused) }
  /** Something the member asked for: they are told that it failed. */
  function orTell(work: Promise<unknown>, text: string) {
    return work.catch(e => { refused(e); if (failure(e).status !== 403) notice(explain(e, text)) })
  }
  /** Each mailbox is checked by itself. Only those that failed are named; a failed refresh is left to the next poll. */
  async function check(ids: string[]) {
    const results = await Promise.allSettled(ids.map(id => api.send('POST', `/accounts/sync?id=${id}`)))
    const failed = ids.flatMap((id, i) => { const result = results[i]; return result.status === 'rejected' ? [{email: accountById.get(id)?.email, reason: result.reason}] : [] })
    await refreshAll()
    // Access to Mail itself has ended: the refresh has said so.
    if (!failed.length || (loadError && failed.some(f => failure(f.reason).status === 403))) return
    if (failed.length < ids.length) notice(`Mail could not check ${failed.map(f => f.email).join(', ')} for new messages. Try again.`)
    else {
      const text = 'Mail could not check for new messages. Try again.', reason = failed[0].reason
      notice(failure(reason).status === 403 ? text : explain(reason, text))
    }
  }

  onMount(() => {
    const unsubscribe = context.subscribeOptionalCapabilities?.(bindings => {
      contactsLookup = 'org.fuzzypeanut.contacts.lookup' in bindings
      filesBound = FILES_CAPABILITY in bindings
      officeBound = OFFICE.filter(provider => provider.capability in bindings)
    })
    void (async () => {
      try {
        await (initialAccounts = refreshAccounts())
        await Promise.all([refreshOutbox(), refreshDrafts(), refreshPreferences()])
        if (accounts.length) await loadList(true)
      } catch (e) { loadError = explain(e, 'Mail could not be loaded.') }
      loaded = true
      void api.get('/routing/routes').then(() => { routing = true }, () => undefined)
      // PRD 0042: Compose email from the Contacts contact view. The values are untrusted input and only fill To; the
      // composer behaves as New message and nothing is sent until the member sends it.
      const action = context.action
      if (action?.handler === 'compose-email' && !loadError) {
        const address = typeof action.values.email === 'string' ? action.values.email.trim() : ''
        const name = typeof action.values.displayName === 'string' ? action.values.displayName.trim().slice(0, 200) : ''
        if (address.length <= 254 && /^[^\s@]+@[^\s@]+$/.test(address)) void compose({to: [name ? {name, address} : {address}]})
      }
    })()
    let ticks = 0
    poll = setInterval(() => {
      ticks++
      const busy = accounts.some(a => a.syncPending) || submissions.some(s => ['queued', 'sending'].includes(s.status))
      if (busy || ticks % 6 === 0) void refreshAll()
    }, 5000)
    return () => unsubscribe?.()
  })
  onDestroy(() => clearInterval(poll))

  // Fill the viewport below whatever the Shell places above the application.
  $effect(() => {
    if (!root) return
    const element = root
    const fit = () => {
      const top = element.getBoundingClientRect().top + window.scrollY
      element.style.setProperty('--mail-height', `${Math.max(448, Math.floor(window.innerHeight - top))}px`)
    }
    fit()
    const observer = new ResizeObserver(fit)
    observer.observe(document.documentElement)
    window.addEventListener('resize', fit)
    return () => { observer.disconnect(); window.removeEventListener('resize', fit) }
  })

  const suggest = $derived(contactsLookup ? async (query: string, signal: AbortSignal): Promise<Mailbox[]> => {
    // The Gateway authorizes this request against the Contacts permission of the signed-in member.
    const response = await fetch(`/api/v1/plugins/org.fuzzypeanut.contacts/suggestions?q=${encodeURIComponent(query)}`, {
      headers: {Accept: 'application/json', 'X-FP-Organization': context.organization}, credentials: 'same-origin', redirect: 'error', cache: 'no-store',
      signal: AbortSignal.any([signal, context.signal])})
    if (!response.ok) return []
    const result = await response.json() as {items: {name: string; email: string}[]}
    return result.items.map(i => ({name: i.name, address: i.email}))
  } : undefined)

  // ---- Message operations ----
  async function flags(ids: string[], change: Record<string, unknown>, message?: string): Promise<boolean> {
    if (!ids.length) return true
    const before = items
    items = items.map(i => ids.includes(i.id) ? {...i, ...('seen' in change ? {seen: change.seen as boolean} : {}),
      ...('flagged' in change ? {flagged: change.flagged as boolean} : {})} : i)
    try {
      await api.send('POST', '/messages/flags', {ids, ...change})
      if (message) notice(message)
      void quietly(refreshAccounts())
      if ('snoozeUntil' in change || 'addLabel' in change || 'removeLabel' in change) void refreshList()
      return true
    } catch (e) { items = before; notice(explain(e, 'The change could not be saved on the server.')); return false }
  }

  /** Star or unstar messages. If that cannot be saved, the opened message goes back to what it was. */
  async function star(ids: string[], on: boolean): Promise<boolean> {
    const before = opened && ids.includes(opened.id) ? opened : undefined
    if (before) opened = {...before, flagged: on}
    const saved = await flags(ids, {flagged: on})
    if (!saved && before && opened?.id === before.id) opened = {...opened, flagged: before.flagged}
    return saved
  }

  function removeFromList(ids: string[]) {
    const index = items.findIndex(i => i.id === opened?.id)
    items = items.filter(i => !ids.includes(i.id))
    selection = new Set([...selection].filter(id => !ids.includes(id)))
    if (opened && ids.includes(opened.id)) {
      const next = items[Math.min(Math.max(index, 0), items.length - 1)]
      opened = prefs.advanceAfterAction && next ? next : undefined
      active = opened?.id
    }
  }

  async function move(ids: string[], target: {role?: Role; folder?: string}, message: string) {
    if (!ids.length) return
    try {
      // "present" are messages with a copy in the destination already. They stay, so that it does not get them twice.
      const {moved, present} = await api.send<{moved: string[]; present: string[]}>('POST', '/messages/move', {ids, ...target})
      removeFromList(moved)
      const folder = target.folder ? folderById.get(target.folder) : undefined
      const place = target.role ? roleNames[target.role] : folder?.role ? roleNames[folder.role] : folder?.name
      notice(present.length === ids.length ? `Already in ${place}. ${ids.length === 1 ? 'The message you chose stays' : 'The messages you chose stay'} where ${ids.length === 1 ? 'it is' : 'they are'}.`
        : present.length ? `${moved.length} of ${ids.length} messages moved. ${present.length} already in ${place} stayed where ${present.length === 1 ? 'it was' : 'they were'}.`
        : moved.length < ids.length ? `${message} Some messages were not moved.` : message)
      void quietly(refreshAccounts())
    } catch (e) { notice(explain(e, 'The messages could not be moved.')) }
  }

  async function destroy(ids: string[]) {
    try {
      const result = await api.send<{deleted: string[]}>('POST', '/messages/delete', {ids})
      removeFromList(result.deleted)
      notice(`${result.deleted.length} ${result.deleted.length === 1 ? 'message' : 'messages'} deleted permanently.`)
      void quietly(refreshAccounts())
    } catch (e) { notice(explain(e, 'The messages could not be deleted.')) }
  }

  /** Says where the copies stay that an action on a conversation does not move. */
  function staying(copies: Copy[]) {
    const names = [...new Set(copies.map(c => { const folder = folderById.get(c.folderId); return folder ? (folder.role ? roleNames[folder.role] : folder.name) : '' }).filter(Boolean))]
    return names.length ? ` The copy in ${names.join(' and in ')} stays there.` : ''
  }

  function trash(ids: string[], shown = ids.length) {
    const inTrash = ids.every(id => items.find(i => i.id === id)?.folderRole === 'trash')
    if (inTrash) { dialog = {kind: 'confirm-delete', ids}; return }
    void move(ids, {role: 'trash'}, shown === 1 ? 'Moved to Trash.' : `${shown} messages moved to Trash.`)
  }

  function action(kind: string, ids: string[], about?: {shown: number; elsewhere: Copy[]}): void | Promise<boolean> {
    if (!ids.length) return
    // Read-only shared mailboxes cannot be organized.
    const writable = ids.filter(id => { const item = items.find(i => i.id === id) ?? opened
      return !item || accountById.get(item.accountId)?.access !== 'read' })
    if (!writable.length) { notice('This shared mailbox is read-only.'); return }
    ids = writable
    switch (kind) {
      case 'archive': void move(ids, {role: 'archive'}, (ids.length === 1 ? 'Archived.' : `${ids.length} messages archived.`) + staying(about?.elsewhere ?? [])); break
      case 'trash': trash(ids, about?.shown); break
      case 'delete': dialog = {kind: 'confirm-delete', ids}; break
      case 'unread': void flags(ids, {seen: false}); opened = undefined; break
      case 'read': void flags(ids, {seen: true}); break
      case 'star': return star(ids, true)
      case 'unstar': return star(ids, false)
      case 'move': dialogValue = ''; dialog = {kind: 'move', ids, note: staying(about?.elsewhere ?? [])}; break
      case 'snooze': dialogValue = ''; dialog = {kind: 'snooze', ids}; break
      case 'label': dialogValue = ''; dialog = {kind: 'label', ids}; break
      case 'inbox': void move(ids, {role: 'inbox'}, 'Moved to Inbox.'); break
      case 'junk': void move(ids, {role: 'junk'}, 'Marked as junk.'); break
    }
  }

  // ---- Compose ----
  type Start = {mode?: 'reply' | 'reply-all' | 'forward'; source?: string; to?: Mailbox[]; account?: string}
  // While the message window is on its way, what the member types is meant for it and not for the messages.
  let starting = $state(false)
  let slow = $state(false)
  async function compose(options: Start = {}) {
    if (starting) return
    starting = true
    // Said only if it takes a moment.
    const timer = setTimeout(() => slow = true, 400)
    try { await start(options) } finally { clearTimeout(timer); starting = slow = false }
  }
  async function start(options: Start) {
    // Before the account list arrives, "no accounts" is unknown: wait rather than offer to connect a mailbox.
    if (!loaded) await initialAccounts?.catch(() => undefined)
    const writable = accounts.filter(a => a.access !== 'read' && a.send !== false)
    const candidate = options.account ?? (options.source ? items.find(i => i.id === options.source)?.accountId ?? opened?.accountId : undefined)
      ?? (view.kind === 'folder' ? view.account : undefined)
    const account = (writable.some(a => a.id === candidate) ? candidate : undefined)
      ?? writable.find(a => a.id === prefs.defaultAccount)?.id ?? writable.find(a => a.access === 'owner')?.id ?? writable[0]?.id
    if (!account) { sheet = {kind: 'setup'}; return }
    const signature = signatureText(prefs, account)
    const fields: Record<string, unknown> = {}
    if (options.to) fields.to = options.to
    try {
      const body: Record<string, unknown> = {account}
      if (options.mode) { body.mode = options.mode; body.source = options.source }
      if (Object.keys(fields).length || (signature && !options.mode)) body.fields = {...fields, html: signature ? `<p></p>${signatureBlock(signature)}` : ''}
      const draft = await api.send<{id: string; html: string; revision: number}>('POST', '/drafts', body)
      if (options.mode && signature) {
        // Place the signature above the quoted text in replies and forwards.
        await api.send('PUT', `/draft?id=${draft.id}`, {...await api.get<Record<string, unknown>>('/draft', {id: draft.id}).then(d => ({
          to: d.to, cc: d.cc, bcc: d.bcc, subject: d.subject, account})), html: `<p></p>${signatureBlock(signature)}${draft.html.replace(/^<p><\/p>/, '')}`},
          {'If-Match': `"${draft.revision}"`})
      }
      composeId = draft.id
    } catch (e) { notice(explain(e, 'A new message could not be started.')) }
  }
  function signatureBlock(signature: string) {
    return `<p>-- </p>${signature.split('\n').map(line => `<p>${line.replace(/&/g, '&amp;').replace(/</g, '&lt;')}</p>`).join('')}`
  }
  function signatureFor(account: string) {
    const signature = signatureText(prefs, account)
    return signature ? signatureBlock(signature) : undefined
  }

  function sent(submission: Submission, draft: string) {
    composeId = undefined
    submissions = [submission, ...submissions.filter(s => s.id !== submission.id)]
    const later = new Date(submission.notBefore).getTime() - Date.now() > 31000
    notice(later ? `Scheduled for ${longDate(submission.notBefore)}.` : 'Sending…', {label: 'Undo', run: async () => {
      try {
        await api.send('POST', `/submission/cancel?id=${submission.id}`)
        markCancelled(submission.id)
        composeId = draft
        void quietly(refreshOutbox())
      } catch (e) { notice(explain(e, 'The message was already sent.')) }
    }}, later ? 8 : Math.max(4, prefs.undoSeconds))
    void quietly(refreshDrafts())
  }

  // The open editor locks while its message is being sent, so it must not see the cancelled attempt as still waiting.
  function markCancelled(id: string) { submissions = submissions.map(s => s.id === id ? {...s, status: 'cancelled'} : s) }

  async function submissionAction(submission: Submission, kind: 'retry' | 'confirm' | 'cancel' | 'edit') {
    try {
      if (kind === 'cancel') {
        const result = await api.send<{draftId: string | null}>('POST', `/submission/cancel?id=${submission.id}`)
        markCancelled(submission.id)
        if (result.draftId) composeId = result.draftId
      } else if (kind === 'edit' && submission.draftId) {
        composeId = submission.draftId
      } else {
        // Save an open editor first, so edits made there count as a changed draft instead of being left out.
        if (submission.draftId && submission.draftId === composeId && composer && !await composer.flush()) {
          notice('Your latest changes could not be saved, so the message was not sent again.')
          return
        }
        try {
          await api.send('POST', `/submission/retry?id=${submission.id}`, {confirmPossibleDuplicate: kind === 'confirm'})
          notice('Sending again…')
        } catch (e) {
          if (failure(e).code !== 'DRAFT_CHANGED') throw e
          changedDrafts = [...changedDrafts, submission.id]
        }
      }
      await quietly(refreshOutbox())
    } catch (e) { notice(explain(e)) }
  }

  // ---- Dialog actions ----
  async function runDialog(event: SubmitEvent) {
    event.preventDefault()
    const current = dialog
    if (!current) return
    dialog = undefined
    if (current.kind === 'move') {
      const folder = folderById.get(dialogValue)
      if (folder) await move(current.ids, {folder: folder.id}, `Moved to ${folder.role ? roleNames[folder.role] : folder.name}.${current.note}`)
    } else if (current.kind === 'snooze') {
      const until = new Date(dialogValue)
      if (!isNaN(until.getTime())) {
        const snoozed = await flags(current.ids, {snoozeUntil: until.toISOString()}, `Snoozed until ${longDate(until.toISOString())}.`)
        if (snoozed && (view.kind === 'unified' && view.name === 'inbox' || currentFolder?.role === 'inbox')) removeFromList(current.ids)
      }
    } else if (current.kind === 'label') {
      const label = dialogValue.trim()
      if (label) await flags(current.ids, {addLabel: label}, `Label "${label}" added.`)
    } else if (current.kind === 'folder') {
      try {
        if (current.mode === 'create') await api.send('POST', '/folders', {account: current.account, name: dialogValue.trim(), parent: dialogParent || undefined})
        else if (current.mode === 'rename' && current.folder) await api.send('PUT', `/folders?id=${current.folder.id}`, {name: dialogValue.trim()})
        else if (current.mode === 'delete' && current.folder) {
          await api.send('DELETE', `/folders?id=${current.folder.id}`)
          if (view.kind === 'folder' && view.folder === current.folder.id) await select({kind: 'unified', name: 'inbox'})
        }
        notice(current.mode === 'create' ? 'Folder created.' : current.mode === 'rename' ? 'Folder renamed.' : 'Folder deleted.')
        await quietly(refreshAccounts())
      } catch (e) { notice(explain(e, 'The folder could not be changed.')) }
    } else if (current.kind === 'confirm-delete') {
      await destroy(current.ids)
    } else if (current.kind === 'resend') {
      await submissionAction(current.submission, 'confirm')
    }
  }
  function snoozeAt(hours?: number, day?: number, hour = 8) {
    const date = new Date()
    if (hours) date.setHours(date.getHours() + hours, 0, 0, 0)
    else { date.setDate(date.getDate() + (day ?? 1)); date.setHours(hour, 0, 0, 0) }
    const pad = (n: number) => String(n).padStart(2, '0')
    dialogValue = `${date.getFullYear()}-${pad(date.getMonth() + 1)}-${pad(date.getDate())}T${pad(date.getHours())}:${pad(date.getMinutes())}`
  }

  // ---- Search ----
  async function search(event?: SubmitEvent) {
    event?.preventDefault()
    filtersOpen = false
    const any = filters.q || filters.from || filters.to || filters.after || filters.before || filters.attachment || filters.label || filters.account
    if (!any) { await select({kind: 'unified', name: 'inbox'}); return }
    await select({kind: 'search'})
  }
  async function clearSearch() {
    filters = {q: '', from: '', to: '', after: '', before: '', attachment: false, unread: false, account: '', label: ''}
    await select({kind: 'unified', name: 'inbox'})
  }

  // ---- Selection ----
  function toggle(id: string) {
    const next = new Set(selection)
    if (next.has(id)) next.delete(id); else next.add(id)
    selection = next
  }
  function range(from: string, to: string) {
    const a = items.findIndex(i => i.id === from), b = items.findIndex(i => i.id === to)
    if (a < 0 || b < 0) return
    selection = new Set([...selection, ...items.slice(Math.min(a, b), Math.max(a, b) + 1).map(i => i.id)])
  }
  function selectAll(checked: boolean) { selection = checked ? new Set(items.map(i => i.id)) : new Set() }
  function open(item: Summary) {
    // The message that is open already is not loaded again. It only takes the focus.
    if (!sheet && opened?.id === item.id) document.getElementById('mail-reader-subject')?.focus()
    sheet = undefined; opened = item; active = item.id
  }

  // ---- Keyboard ----
  let goPrefix = $state(false)
  function shortcuts(event: KeyboardEvent) {
    const target = event.target as HTMLElement
    if (event.defaultPrevented || event.ctrlKey || event.metaKey || event.altKey) return
    if (target.closest('input, textarea, select, [contenteditable=true], .mail-compose')) return
    // A dialog, the Files picker and the settings lie over the messages. A key pressed there must not change what is below.
    const key = event.key
    if (starting || (!letters && key.length === 1)) return
    if (sheet && !target.closest('.mail-list-pane')) return
    const over = document.querySelector('[aria-modal=true], dialog[open]')
    if (key === 'Escape' ? !dialog && over : over || target.closest('dialog, [role=dialog], [role=alertdialog]')) return
    const shown = sheet ? undefined : opened
    const ids = selection.size ? selectedIds : shown ? [shown.id] : active ? [active] : []
    if (goPrefix) {
      goPrefix = false
      if (key === 'i') void select({kind: 'unified', name: 'inbox'})
      else if (key === 's') void select({kind: 'unified', name: 'flagged'})
      else if (key === 'd') void select({kind: 'drafts'})
      else if (key === 'o') void select({kind: 'outbox'})
      return
    }
    const handled = (() => {
      switch (key) {
        case 'c': void compose(); return true
        case '/': searchInput?.focus(); return true
        case '?': dialog = {kind: 'help'}; return true
        case 'g': goPrefix = true; setTimeout(() => goPrefix = false, 1500); return true
        case 'e': action('archive', ids); return true
        case '#': case 'Delete': action('trash', ids); return true
        case 's': { const item = items.find(i => i.id === ids[0]); if (item) action(item.flagged ? 'unstar' : 'star', ids); return true }
        case 'u': action('unread', ids); return true
        case 'I': action('read', ids); return true
        case 'v': action('move', ids); return true
        case 'b': action('snooze', ids); return true
        case 'l': action('label', ids); return true
        case 'r': if (shown) void compose({mode: 'reply', source: shown.id}); return !!shown
        case 'a': if (shown) void compose({mode: 'reply-all', source: shown.id}); return !!shown
        case 'f': if (shown) void compose({mode: 'forward', source: shown.id}); return !!shown
        case 'Escape': if (dialog) { dialog = undefined; return true } if (shown) { opened = undefined; return true } if (selection.size) { selection = new Set(); return true } return false
        default: return false
      }
    })()
    if (handled) event.preventDefault()
  }

  function startResize(event: PointerEvent) {
    const startX = event.clientX, startWidth = listWidth
    const target = event.currentTarget as HTMLElement
    target.setPointerCapture(event.pointerId)
    const moveHandler = (e: PointerEvent) => { listWidth = Math.max(280, Math.min(720, startWidth + e.clientX - startX)) }
    const up = () => { target.removeEventListener('pointermove', moveHandler); writeLocal('fp.mail.listWidth', String(listWidth)) }
    target.addEventListener('pointermove', moveHandler)
    target.addEventListener('pointerup', up, {once: true})
  }
  function resizeKey(event: KeyboardEvent) {
    if (event.key === 'ArrowLeft' || event.key === 'ArrowRight') {
      event.preventDefault()
      listWidth = Math.max(280, Math.min(720, listWidth + (event.key === 'ArrowRight' ? 24 : -24)))
      writeLocal('fp.mail.listWidth', String(listWidth))
    }
  }

  // `baseline` is what the settings form was loaded with, document and revision. A conflict brings the latest stored
  // preferences with it. Any other failure changes nothing here or in the form.
  async function updatePrefs(next: Preferences, baseline: Loaded) {
    try {
      const saved = await store.save(next, baseline), stored = newest(saved)
      return {stored, overtaken: stored.revision > saved.revision}
    }
    catch (error) { if (error instanceof PreferenceConflict) newest(error.latest); throw error }
  }
  function accountLabel(id: string) { return accountById.get(id)?.email.split('@')[0] ?? '' }
  function statusText(account: Account) {
    if (account.paused) return 'Paused. If this lasts, ask your administrator.'
    if (account.status === 'credentials') return 'Password needed'
    if (account.status === 'error') return codeText(account.statusCode)
    if (account.status === 'disabled') return account.statusCode ? codeText(account.statusCode) : 'Disabled'
    if (account.syncPending || account.status === 'syncing') return 'Updating…'
    return account.lastSyncAt ? `Updated ${shortDate(account.lastSyncAt)}` : 'Waiting to update'
  }
  const submissionText: Record<Submission['status'], string> = {scheduled: 'Scheduled', queued: 'Waiting to send', sending: 'Sending',
    relayed: 'Sent', failed: 'Not sent', unknown: 'Delivery unknown', cancelled: 'Cancelled'}
</script>

<svelte:window onkeydown={shortcuts} />
<svelte:document onvisibilitychange={visible} />

<div class="mail-app" bind:this={root} class:reading={!!opened} class:nav-open={navOpen} style:--mail-list-width={`${listWidth}px`}>
  <nav class="mail-nav" aria-label="Mailboxes">
    <button type="button" class="fp-button mail-button primary mail-compose-button" data-variant="primary" onclick={() => compose()}><Icon name="pen" /> New message</button>
    <ul class="mail-nav-list">
      <li><button type="button" class="mail-nav-item" aria-current={view.kind === 'unified' && view.name === 'inbox' ? 'page' : undefined}
        onclick={() => select({kind: 'unified', name: 'inbox'})}><Icon name="inbox" /><span>{accounts.length > 1 ? 'All inboxes' : 'Inbox'}</span>
        {#if unifiedUnread}<span class="mail-badge" aria-label={`${unifiedUnread} unread`}>{unifiedUnread}</span>{/if}</button></li>
      <li><button type="button" class="mail-nav-item" aria-current={view.kind === 'unified' && view.name === 'flagged' ? 'page' : undefined}
        onclick={() => select({kind: 'unified', name: 'flagged'})}><Icon name="star" /><span>Starred</span></button></li>
      <li><button type="button" class="mail-nav-item" aria-current={view.kind === 'unified' && view.name === 'snoozed' ? 'page' : undefined}
        onclick={() => select({kind: 'unified', name: 'snoozed'})}><Icon name="clock" /><span>Snoozed</span></button></li>
      <li><button type="button" class="mail-nav-item" aria-current={view.kind === 'drafts' ? 'page' : undefined}
        onclick={() => select({kind: 'drafts'})}><Icon name="draft" /><span>Drafts</span>
        {#if drafts.length}<span class="mail-badge subtle">{drafts.length}</span>{/if}</button></li>
      <li><button type="button" class="mail-nav-item" aria-current={view.kind === 'outbox' ? 'page' : undefined}
        onclick={() => select({kind: 'outbox'})}><Icon name="send" /><span>Outbox</span>
        {#if outboxCount}<span class="mail-badge subtle">{outboxCount}</span>{/if}</button></li>
    </ul>
    {#each accounts as account (account.id)}
      <section class="mail-account" aria-labelledby={`mail-account-${account.id}`}>
        <div class="mail-account-head">
          <h2 id={`mail-account-${account.id}`} title={account.email}>{account.email}{#if account.access !== 'owner'}<span class="mail-shared-tag">{account.access === 'read' ? 'Shared · read only' : 'Shared'}</span>{/if}</h2>
          <button type="button" class="mail-icon-button small" aria-label={`Settings for ${account.email}`} onclick={() => sheet = {kind: 'account', account}}>
            <Icon name="settings" size={15} />
          </button>
        </div>
        <button type="button" class="mail-account-status" data-status={account.syncPending ? 'syncing' : account.status}
          onclick={() => account.status === 'credentials' ? sheet = {kind: 'account', account} : check([account.id])}
          title={account.status === 'credentials' ? 'Update the password' : 'Check for new mail'}>
          <span class="mail-dot" aria-hidden="true"></span>{statusText(account)}
        </button>
        <ul class="mail-nav-list">
          {#each accountFolders(account.id) as folder (folder.id)}
            <li class="mail-folder" style:--depth={depth(folder)}>
              <button type="button" class="mail-nav-item" aria-current={view.kind === 'folder' && view.folder === folder.id ? 'page' : undefined}
                onclick={() => select({kind: 'folder', folder: folder.id, account: account.id})}>
                <Icon name={folder.role ? roleIcons[folder.role] : 'folder'} />
                <span>{folder.role ? roleNames[folder.role] : leaf(folder)}</span>
                {#if folder.unread && folder.role !== 'sent' && folder.role !== 'trash' && folder.role !== 'drafts'}
                  <span class="mail-badge subtle" aria-label={`${folder.unread} unread`}>{folder.unread}</span>{/if}
              </button>
              {#if !folder.role && account.access === 'owner'}
                <span class="mail-folder-tools">
                  <button type="button" class="mail-icon-button small" aria-label={`Rename ${folder.name}`}
                    onclick={() => { dialogValue = leaf(folder); dialog = {kind: 'folder', account: account.id, folder, mode: 'rename'} }}><Icon name="pen" size={13} /></button>
                  <button type="button" class="mail-icon-button small" aria-label={`Delete ${folder.name}`}
                    onclick={() => dialog = {kind: 'folder', account: account.id, folder, mode: 'delete'}}><Icon name="trash" size={13} /></button>
                </span>
              {/if}
            </li>
          {/each}
        </ul>
        {#if account.access === 'owner'}
          <button type="button" class="mail-link-button small" onclick={() => { dialogValue = ''; dialogParent = ''; dialog = {kind: 'folder', account: account.id, mode: 'create'} }}>
            <Icon name="plus" size={14} /> New folder</button>
        {/if}
      </section>
    {/each}
    <div class="mail-nav-footer">
      <button type="button" class="mail-nav-item" onclick={() => sheet = {kind: 'setup'}}><Icon name="plus" /><span>Add account</span></button>
      <button type="button" class="mail-nav-item" onclick={() => sheet = {kind: 'settings'}}><Icon name="settings" /><span>Mail settings</span></button>
      {#if routing}<button type="button" class="mail-nav-item" onclick={() => sheet = {kind: 'routing'}}><Icon name="send" /><span>Mail for applications</span></button>{/if}
      <button type="button" class="mail-nav-item" onclick={() => dialog = {kind: 'help'}}><Icon name="keyboard" /><span>Keyboard shortcuts</span></button>
    </div>
  </nav>
  {#if navOpen}<button type="button" class="mail-scrim" aria-label="Close navigation" onclick={() => navOpen = false}></button>{/if}

  <section class="mail-list-pane" aria-label={viewTitle}>
    <header class="mail-list-head">
      <button type="button" class="mail-icon-button mail-nav-toggle" aria-label="Show mailboxes" aria-expanded={navOpen} onclick={() => navOpen = !navOpen}><Icon name="menu" /></button>
      <form class="fp-toolbar mail-search" role="search" onsubmit={search}>
        <Icon name="search" size={16} />
        <input bind:this={searchInput} type="search" bind:value={filters.q} placeholder="Search mail" aria-label="Search mail" maxlength="200" />
        <button type="button" class="mail-icon-button small" aria-label="Search options" aria-expanded={filtersOpen} onclick={() => filtersOpen = !filtersOpen}><Icon name="settings" size={15} /></button>
      </form>
    </header>
    {#if filtersOpen}
      <form class="mail-filters" onsubmit={search} aria-label="Search options">
        <label>From <input bind:value={filters.from} maxlength="200" /></label>
        <label>To <input bind:value={filters.to} maxlength="200" /></label>
        <label>After <input type="date" bind:value={filters.after} /></label>
        <label>Before <input type="date" bind:value={filters.before} /></label>
        {#if accounts.length > 1}
          <label>Account <select bind:value={filters.account}><option value="">All accounts</option>
            {#each accounts as a (a.id)}<option value={a.id}>{a.email}</option>{/each}</select></label>
        {/if}
        {#if anyKeywords}<label>Label <input bind:value={filters.label} maxlength="64" /></label>{/if}
        <label class="mail-check"><input type="checkbox" bind:checked={filters.attachment} /> Has attachment</label>
        <label class="mail-check"><input type="checkbox" bind:checked={filters.unread} /> Unread only</label>
        <div class="mail-actions">
          <button type="submit" class="fp-button mail-button primary" data-variant="primary">Search</button>
          <button type="button" class="fp-button mail-button" onclick={clearSearch}>Clear</button>
        </div>
      </form>
    {/if}
    <div class="mail-list-title">
      {#if view.kind !== 'drafts' && view.kind !== 'outbox'}
        <input type="checkbox" aria-label="Select all loaded messages" checked={items.length > 0 && selection.size === items.length}
          indeterminate={selection.size > 0 && selection.size < items.length} onchange={event => selectAll(event.currentTarget.checked)} />
      {/if}
      {#if selection.size}
        <div class="mail-bulk" role="toolbar" aria-label="Selected messages" use:returnsFocus>
          <span class="mail-muted">{selection.size} selected</span>
          <button type="button" class="mail-icon-button" aria-label="Mark as read" title="Mark as read" onclick={() => action('read', selectedIds)}><Icon name="open" /></button>
          <button type="button" class="mail-icon-button" aria-label="Mark as unread" title="Mark as unread" onclick={() => action('unread', selectedIds)}><Icon name="mail" /></button>
          <button type="button" class="mail-icon-button" aria-label="Star" title="Star" onclick={() => action('star', selectedIds)}><Icon name="star" /></button>
          <button type="button" class="mail-icon-button" aria-label="Archive" title="Archive" onclick={() => action('archive', selectedIds)}><Icon name="archive" /></button>
          <button type="button" class="mail-icon-button" aria-label="Move to Trash" title="Move to Trash" onclick={() => action('trash', selectedIds)}><Icon name="trash" /></button>
          <button type="button" class="mail-icon-button" aria-label="Move to folder" title="Move to folder" onclick={() => action('move', selectedIds)}><Icon name="move" /></button>
          {#if anyKeywords}<button type="button" class="mail-icon-button" aria-label="Add label" title="Add label" onclick={() => action('label', selectedIds)}><Icon name="label" /></button>{/if}
          {#if currentFolder?.role === 'junk'}<button type="button" class="fp-button mail-button" onclick={() => action('inbox', selectedIds)}>Not junk</button>
          {:else}<button type="button" class="mail-icon-button" aria-label="Mark as junk" title="Mark as junk" onclick={() => action('junk', selectedIds)}><Icon name="junk" /></button>{/if}
          {#if currentFolder?.role === 'trash'}<button type="button" class="fp-button mail-button danger" data-variant="destructive" onclick={() => action('delete', selectedIds)}>Delete forever</button>{/if}
        </div>
      {:else}
        <h1>{viewTitle}</h1>
        {#if view.kind === 'search'}<button type="button" class="mail-link-button small" onclick={clearSearch}>Clear search</button>{/if}
        <span class="mail-grow"></span>
        <button type="button" class="mail-icon-button" aria-label="Check for new mail" title="Check for new mail"
          onclick={() => check(accounts.map(a => a.id))}><Icon name="refresh" /></button>
      {/if}
    </div>
    {#if loadError}
      <p class="fp-status mail-banner error" data-kind="error" role="alert">{loadError}</p>
    {:else if !loaded}
      <p class="fp-status mail-empty" role="status" data-kind="loading" aria-busy="true">Loading Mail…</p>
    {:else if !accounts.length}
      <div class="mail-welcome">
        <Icon name="mail" size={40} />
        <h2>Bring your email into FuzzyPeanut</h2>
        <p>Connect an existing mailbox to read, write and organize mail alongside your other work.</p>
        <button type="button" class="fp-button mail-button primary" data-variant="primary" onclick={() => sheet = {kind: 'setup'}}>Connect a mailbox</button>
      </div>
    {:else if view.kind === 'drafts'}
      <ul class="mail-simple-list" aria-label="Drafts">
        {#each drafts as draft (draft.id)}
          <li><button type="button" class="mail-simple-row" onclick={() => composeId = draft.id}>
            <strong>{draft.to.map(t => t.name || t.address).join(', ') || '(no recipients)'}</strong>
            <span>{draft.subject || '(no subject)'}</span><time class="mail-muted" datetime={draft.updatedAt}>{shortDate(draft.updatedAt)}</time>
          </button></li>
        {:else}<li class="mail-empty">No drafts. Drafts save automatically while you write.</li>{/each}
      </ul>
    {:else if view.kind === 'outbox'}
      <ul class="mail-simple-list" aria-label="Outbox">
        {#each submissions as submission (submission.id)}
          <li class="mail-outbox-row" data-status={submission.status}>
            <div>
              <strong>{submission.subject || '(no subject)'}</strong>
              <span class="mail-muted">{accountById.get(submission.accountId)?.email} · {submission.recipients} {submission.recipients === 1 ? 'recipient' : 'recipients'}</span>
              <span class="mail-outbox-status">{submissionText[submission.status]}{submission.status === 'scheduled' ? ` for ${longDate(submission.notBefore)}` : ''}
                {#if submission.errorCode && submission.status !== 'relayed'} — {codeText(submission.errorCode)}{submission.errorCode === 'SERVER_UNAVAILABLE' && submission.status === 'queued' ? ' Mail will try again by itself.' : ''}{/if}
                {#if submission.status === 'relayed' && submission.sentCopy === 'reconciled'} · Saved in Sent{/if}</span>
              {#if submission.status === 'failed' && changedDrafts.includes(submission.id)}
                <span class="mail-outbox-note" role="alert">{codeText('DRAFT_CHANGED')}</span>
              {/if}
            </div>
            <div class="mail-actions">
              {#if submission.status === 'scheduled' || submission.status === 'queued'}
                <button type="button" class="fp-button mail-button" onclick={() => submissionAction(submission, 'cancel')}>Cancel and edit</button>
              {:else if submission.status === 'failed'}
                <button type="button" class="fp-button mail-button" onclick={() => submissionAction(submission, 'retry')}>Try again</button>
                {#if submission.draftId}<button type="button" class="fp-button mail-button" onclick={() => submissionAction(submission, 'edit')}>Edit</button>{/if}
              {:else if submission.status === 'unknown'}
                <button type="button" class="fp-button mail-button" onclick={() => dialog = {kind: 'resend', submission}}>Send again…</button>
              {/if}
            </div>
          </li>
        {:else}<li class="mail-empty">Nothing waiting to be sent.</li>{/each}
      </ul>
    {:else}
      {#if listError}<p class="fp-status mail-banner error" data-kind="error" role="alert">{listError} <button type="button" class="fp-button mail-button" onclick={() => loadList(true)}>Try again</button></p>{/if}
      {#if accounts.some(a => a.paused || a.status === 'error' || a.status === 'credentials')}
        <p class="mail-banner warning">Some accounts are not updating. Cached mail is shown. {#each accounts.filter(a => a.paused || a.status === 'error' || a.status === 'credentials') as a (a.id)}<span>{a.email}: {statusText(a)}. </span>{/each}</p>
      {/if}
      <MessageList {items} active={active} {selection} hasMore={!!cursor} loading={listLoading} showAccount={accounts.length > 1 && view.kind !== 'folder'}
        {accountLabel} emptyText={view.kind === 'search' ? 'No messages match this search.' : accounts.some(a => a.syncPending) ? 'Checking for mail…' : 'No messages here.'}
        letters={letters && !goPrefix} waiting={starting} onopen={open} onloadmore={() => loadList(false)} ontoggle={toggle} onrange={range} onactive={id => active = id}
        onstar={item => action(item.flagged ? 'unstar' : 'star', [item.id])} />
    {/if}
  </section>
  <!-- A focusable separator is an interactive splitter in WAI-ARIA. -->
  <!-- svelte-ignore a11y_no_noninteractive_tabindex, a11y_no_noninteractive_element_interactions -->
  <div class="mail-resize mail-hide-narrow" role="separator" aria-orientation="vertical" aria-label="Resize message list" aria-valuenow={listWidth}
    aria-valuemin={280} aria-valuemax={720} tabindex="0" onpointerdown={startResize} onkeydown={resizeKey}></div>

  <section class="mail-reader-pane" aria-label="Reading pane">
    {#if sheet?.kind === 'setup'}
      <AccountSetup {api} {notice} onclose={() => sheet = undefined}
        ondone={async account => { sheet = undefined; notice(`${account.email} connected. Mail is downloading.`); await quietly(refreshAccounts()); await loadList(true) }} />
    {:else if sheet?.kind === 'account'}
      {#key sheet.account.id}
        <AccountSetup {api} {notice} account={sheet.account} actorId={context.user?.actorId} onclose={() => sheet = undefined}
          ondone={async () => { sheet = undefined; notice('Account updated.'); await quietly(refreshAccounts()) }}
          onremoved={async () => { sheet = undefined; notice('Account removed.'); await quietly(refreshAccounts()); await select({kind: 'unified', name: 'inbox'}) }} />
      {/key}
    {:else if sheet?.kind === 'routing'}
      <Routing {api} {context} {notice} onclose={() => sheet = undefined} />
    {:else if sheet?.kind === 'settings'}
      {#key sheet.entry}
        <Settings {api} {accounts} {folders} {current} failed={prefsFailed} onretry={refreshPreferences} {notify} {blocked} entry={sheet.entry} actorId={context.user?.actorId} onchange={updatePrefs} onclose={() => sheet = undefined} {notice} />
      {/key}
    {:else if opened}
      {#key opened.id}
        <Reader {api} {context} {filesBound} canSend={id => accountById.get(id)?.send !== false} seed={opened}
          canBlock={id => accountById.get(id)?.access === 'owner'} {blocked} current={active === opened.id} onentry={entry => sheet = {kind: 'settings', entry}} {letters} markRead={prefs.markRead}
          onreply={(mode, id) => compose({mode, source: id})}
          onaction={action} onread={ids => { items = items.map(i => ids.includes(i.id) ? {...i, seen: true} : i); void quietly(refreshAccounts()) }}
          onback={() => opened = undefined} onmailto={address => compose({to: [{address}]})} onnotice={text => notice(text)} />
      {/key}
    {:else}
      <div class="mail-reader-empty">
        <Icon name="open" size={44} />
        <p>{selection.size ? `${selection.size} selected` : 'Select a message to read it.'}</p>
        {#if letters}<p class="mail-muted">Press <kbd>?</kbd> for keyboard shortcuts.</p>{/if}
      </div>
    {/if}
  </section>

  {#if composeId}
    {#key composeId}
      <Compose bind:this={composer} submission={composeSubmission} {api} {context} {filesBound} office={officeBound} draftId={composeId} accounts={accounts.filter(a => a.access !== 'read' && a.send !== false)} {suggest} undoSeconds={prefs.undoSeconds} {signatureFor} templates={prefs.templates}
        onclose={() => { composeId = undefined; void quietly(refreshDrafts()) }} onsent={sent} />
    {/key}
  {/if}

  {#if dialog}
    <div class="mail-dialog-backdrop" role="presentation" onclick={event => { if (event.target === event.currentTarget) dialog = undefined }}>
      <div role="dialog" aria-modal="true" aria-labelledby="mail-dialog-title" class="mail-dialog-frame" use:modal={() => dialog = undefined}>
      <form class="mail-dialog" onsubmit={runDialog}>
        {#if dialog.kind === 'move'}
          {@const source = items.find(i => dialog?.kind === 'move' && dialog.ids.includes(i.id))?.accountId ?? opened?.accountId}
          <h2 id="mail-dialog-title">Move to folder</h2>
          <label>Folder <select bind:value={dialogValue} required>
            <option value="" disabled>Choose a folder</option>
            {#each folders.filter(f => f.accountId === source && f.selectable) as folder (folder.id)}
              <option value={folder.id}>{folder.role ? roleNames[folder.role] : folder.name}</option>{/each}
          </select></label>
        {:else if dialog.kind === 'snooze'}
          <h2 id="mail-dialog-title">Snooze until</h2>
          <div class="mail-choice-row">
            <button type="button" class="fp-button mail-button" onclick={() => snoozeAt(3)}>Later today</button>
            <button type="button" class="fp-button mail-button" onclick={() => snoozeAt(undefined, 1, 8)}>Tomorrow</button>
            <button type="button" class="fp-button mail-button" onclick={() => snoozeAt(undefined, 7, 8)}>Next week</button>
          </div>
          <label>Date and time <input type="datetime-local" bind:value={dialogValue} required /></label>
          <p class="mail-hint">Snoozed messages leave your Inbox and return at the chosen time.</p>
        {:else if dialog.kind === 'label'}
          <h2 id="mail-dialog-title">Add label</h2>
          <label>Label <input bind:value={dialogValue} required maxlength="64" pattern={'[^\\s()\\{%*"\\\\\\]]+'} title="One word without spaces or brackets" /></label>
          <p class="mail-hint">Labels are stored on the mail server as keywords and appear in other mail apps that support them.</p>
        {:else if dialog.kind === 'folder'}
          <h2 id="mail-dialog-title">{dialog.mode === 'create' ? 'New folder' : dialog.mode === 'rename' ? 'Rename folder' : 'Delete folder'}</h2>
          {#if dialog.mode === 'delete'}
            <p>Delete <strong>{dialog.folder?.name}</strong> and the messages in it from the mail server? This cannot be undone.</p>
          {:else}
            <label>Name <input bind:value={dialogValue} required maxlength="100" /></label>
            {#if dialog.mode === 'create'}
              <label>Inside <select bind:value={dialogParent}><option value="">Top level</option>
                {#each folders.filter(f => dialog?.kind === 'folder' && f.accountId === dialog.account && f.selectable && f.role !== 'inbox') as f (f.id)}
                  <option value={f.id}>{f.role ? roleNames[f.role] : f.name}</option>{/each}</select></label>
            {/if}
          {/if}
        {:else if dialog.kind === 'confirm-delete'}
          <h2 id="mail-dialog-title">Delete forever?</h2>
          <p>{dialog.ids.length === 1 ? 'This message' : `${dialog.ids.length} messages`} will be permanently deleted from the mail server.</p>
        {:else if dialog.kind === 'resend'}
          <h2 id="mail-dialog-title">Send again?</h2>
          <p>The connection to the mail server ended while “{dialog.submission.subject || '(no subject)'}” was being accepted. It may already have been delivered.
            Sending again could deliver a duplicate.</p>
        {:else if dialog.kind === 'help'}
          <h2 id="mail-dialog-title">Keyboard shortcuts</h2>
          {#if prefsFailed}<p role="status">Your settings could not be loaded. Until they are, shortcuts of a single key do nothing.</p>
          {:else if current === unloaded}<p role="status">Your settings are still loading. Until then, shortcuts of a single key do nothing.</p>
          {:else if !letters}<p>Shortcuts of a single key are off. You can turn them on in Mail settings.</p>{/if}
          <dl class="mail-shortcuts">
            {#each [...letters ? [['c', 'New message'], ['/', 'Search'], ['j / k', 'Next / previous message'], ['x', 'Select'], ['e', 'Archive'], ['#', 'Move to Trash'],
              ['s', 'Star'], ['u', 'Mark unread'], ['Shift+I', 'Mark read'], ['r', 'Reply'], ['a', 'Reply all'], ['f', 'Forward'], ['v', 'Move'],
              ['b', 'Snooze'], ['l', 'Label'], ['g then i', 'Go to Inbox'], ['g then o', 'Go to Outbox']] : [],
              ['↑ / ↓', 'Previous / next message'], ['Enter', 'Open'], ['Space', 'Select'], ['Delete', 'Move to Trash'], ['Ctrl+Enter', 'Send'], ['Esc', 'Close']] as [key, text] (key)}
              <dt><kbd>{key}</kbd></dt><dd>{text}</dd>
            {/each}
          </dl>
        {/if}
        <div class="mail-actions">
          {#if dialog.kind === 'help'}
            <button type="button" class="fp-button mail-button primary" data-variant="primary" onclick={() => dialog = undefined}>Close</button>
          {:else}
            <button type="submit" class="fp-button mail-button primary" data-variant="primary" class:danger={dialog.kind === 'confirm-delete' || (dialog.kind === 'folder' && dialog.mode === 'delete')}>
              {dialog.kind === 'move' ? 'Move' : dialog.kind === 'snooze' ? 'Snooze' : dialog.kind === 'label' ? 'Add label' : dialog.kind === 'confirm-delete' ? 'Delete forever'
                : dialog.kind === 'resend' ? 'Send again' : dialog.mode === 'delete' ? 'Delete folder' : dialog.mode === 'rename' ? 'Rename' : 'Create'}</button>
            <button type="button" class="fp-button mail-button" onclick={() => dialog = undefined}>Cancel</button>
          {/if}
        </div>
      </form>
      </div>
    </div>
  {/if}

  <div class="mail-toasts" aria-live="polite">
    {#if slow}<div class="mail-toast">Opening the message…</div>{/if}
    {#each notices as item (item.id)}
      <div class="mail-toast">{item.text}
        {#if item.action}<button type="button" class="mail-link-button" onclick={() => { item.action?.run(); notices = notices.filter(n => n.id !== item.id) }}>{item.action.label}</button>{/if}
      </div>
    {/each}
  </div>
</div>
