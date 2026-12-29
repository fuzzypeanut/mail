<script lang="ts" module>
  import type {Format, Item, OfficeProvider, Reference} from './files'
  export type Choice = {kind: 'file'; item: Item}
    | {kind: 'office'; provider: OfficeProvider; reference: Reference; title: string; format: Format}
  export type Destination = {parent: string; name: string}
</script>

<script lang="ts">
  // Browse Files (and bound Office providers) with the member's own access. Attach mode picks files or Office
  // resources to copy into a draft; folder mode picks an existing folder the member can add files to.
  import {onMount} from 'svelte'
  import Icon from './Icon.svelte'
  import {size} from './api'
  import {modal} from './modal'
  import {Files, Office, OFFICE, transferError, type Listing, type Resource} from './files'
  import type {Context} from './types'

  let {context, mode, office = [], limit = Infinity, onattach, onfolder, onclose}: {
    context: Context; mode: 'attach' | 'folder'; office?: OfficeProvider[]; limit?: number
    onattach?: (choices: Choice[]) => void; onfolder?: (destination: Destination) => void; onclose: () => void
  } = $props()

  const files = $derived(new Files(context))
  const providers = $derived(mode === 'attach' ? office : [])
  let tab = $state<string>('root')
  let parent = $state('root')
  let listing = $state<Listing>()
  let items = $state<Item[]>([])
  let resources = $state<Resource[]>([])
  let next = $state<string | null>(null)
  let query = $state('')
  let searching = $state(false)
  let loading = $state(true)
  let error = $state('')
  let formats = $state<Record<string, Format[]>>({})
  let picked = $state<Choice[]>([])
  // Link targets resolved through their provider for this viewer, never from Files' stored name.
  let linked = $state<Record<string, Resource | null>>({})
  let controller: AbortController | undefined

  onMount(() => {
    void open('root', 'root')
    for (const provider of providers) {
      new Office(context, provider).formats().then(f => formats = {...formats, [provider.plugin]: f.export}).catch(() => formats = {...formats, [provider.plugin]: []})
    }
  })

  async function open(nextTab: string, nextParent: string, more = false) {
    controller?.abort()
    controller = new AbortController()
    const signal = controller.signal
    tab = nextTab; parent = nextParent; error = ''; loading = true
    if (!more) { items = []; resources = []; next = null }
    try {
      const provider = OFFICE.find(p => p.plugin === nextTab)
      if (provider) {
        const page = await new Office(context, provider).list(query, more ? next ?? undefined : undefined, signal)
        resources = more ? [...resources, ...page.items] : page.items
        next = page.nextCursor
      } else if (searching && query.trim()) {
        const page = await files.search(query.trim(), signal)
        items = page.items; next = null; listing = undefined
        void resolve(page.items, signal)
      } else {
        const page = await files.list(nextParent, mode === 'folder' ? 'folder' : 'folder,file,link', more ? next ?? undefined : undefined, signal)
        listing = page
        items = more ? [...items, ...page.items] : page.items
        next = page.nextCursor
        void resolve(page.items, signal)
      }
    } catch (e) {
      if (signal.aborted) return
      error = transferError(e, OFFICE.find(p => p.plugin === nextTab)?.label ?? 'Files')
      if (!OFFICE.some(p => p.plugin === nextTab)) error = (e as {status?: number}).status === 404 ? 'This folder is no longer available to you.' : 'Files could not be loaded. Try again.'
    }
    loading = false
  }

  /** A link shows its current title only when the provider authorizes this member now; otherwise "Not available". */
  async function resolve(list: Item[], signal: AbortSignal) {
    for (const item of list.filter(i => i.kind === 'link' && i.target)) {
      const provider = providers.find(p => p.plugin === item.target!.provider)
      let found: Resource | null = null
      if (provider) try { found = await new Office(context, provider).resolve(item.target!.id, signal) } catch { if (signal.aborted) return }
      linked = {...linked, [item.reference.id]: found}
    }
  }

  function search(event: SubmitEvent) {
    event.preventDefault()
    searching = !OFFICE.some(p => p.plugin === tab) && query.trim().length > 0
    void open(searching ? 'root' : tab, 'root')
  }

  const key = (c: Choice) => c.kind === 'file' ? `f:${c.item.reference.id}` : `o:${c.provider.plugin}:${c.reference.id}`
  const isPicked = (k: string) => picked.some(c => key(c) === k)
  function toggle(choice: Choice) {
    const k = key(choice)
    picked = isPicked(k) ? picked.filter(c => key(c) !== k) : [...picked, choice]
  }
  /** Copies use the provider's own export format: each provider advertises the format it actually produces. */
  function officeChoice(provider: OfficeProvider, reference: Reference, title: string): Choice | undefined {
    const format = (formats[provider.plugin] ?? [])[0]
    return format ? {kind: 'office', provider, reference, title, format} : undefined
  }
  const tooLarge = (item: Item) => (item.size ?? 0) > limit
  const writable = $derived(mode === 'folder' && !searching && parent !== 'shared'
    && ((parent === 'root' && tab === 'root') || listing?.folder.access === 'owner' || listing?.folder.access === 'editor'))
  const folderName = $derived(parent === 'root' ? 'My files' : parent === 'shared' ? 'Shared with me' : listing?.folder.name ?? 'Folder')
  const title = $derived(mode === 'attach' ? 'Attach from Files' : 'Save to Files')
</script>

<div class="mail-dialog-backdrop mail-files-backdrop" role="presentation" onclick={event => { if (event.target === event.currentTarget) onclose() }}>
  <div role="dialog" aria-modal="true" aria-labelledby="mail-files-title" class="mail-dialog-frame" use:modal={onclose}>
    <div class="mail-dialog mail-files-picker">
      <h2 id="mail-files-title">{title}</h2>
      <div class="mail-choice-row" role="tablist" aria-label="Locations">
        <button type="button" role="tab" class="fp-button mail-button" aria-selected={tab === 'root' && !searching} onclick={() => { searching = false; query = ''; void open('root', 'root') }}>My files</button>
        <button type="button" role="tab" class="fp-button mail-button" aria-selected={tab === 'shared'} onclick={() => { searching = false; query = ''; void open('shared', 'shared') }}>Shared with me</button>
        {#each providers as provider (provider.plugin)}
          <button type="button" role="tab" class="fp-button mail-button" aria-selected={tab === provider.plugin} onclick={() => { searching = false; void open(provider.plugin, 'root') }}>{provider.label}</button>
        {/each}
      </div>
      {#if mode === 'attach'}
        <form class="mail-files-search" role="search" onsubmit={search}>
          <label><span class="mail-visually-hidden">Search</span><input type="search" bind:value={query} placeholder="Search by name" /></label>
          <button type="submit" class="fp-button mail-button"><Icon name="search" size={16} /> Search</button>
        </form>
      {/if}
      {#if listing && !searching && !OFFICE.some(p => p.plugin === tab)}
        <nav class="mail-files-path" aria-label="Folder path">
          <button type="button" class="mail-link-button" onclick={() => void open(tab, tab === 'shared' ? 'shared' : 'root')}>{tab === 'shared' ? 'Shared with me' : 'My files'}</button>
          {#each listing.folder.path as crumb (crumb.id)}<span aria-hidden="true">›</span><button type="button" class="mail-link-button" onclick={() => void open(tab, crumb.id)}>{crumb.name}</button>{/each}
          {#if listing.folder.reference}<span aria-hidden="true">›</span><span aria-current="page">{listing.folder.name}</span>{/if}
        </nav>
      {/if}
      {#if error}<p class="mail-banner error" role="alert">{error}</p>{/if}
      <ul class="mail-files-list" aria-label={mode === 'attach' ? 'Files and documents' : 'Folders'} aria-busy={loading}>
        {#each items as item (item.reference.id)}
          <li>
            {#if item.kind === 'folder'}
              <button type="button" class="mail-files-entry" onclick={() => { searching = false; void open(tab === 'shared' ? 'shared' : 'root', item.reference.id) }}>
                <Icon name="folder" size={16} /><span class="mail-files-name">{item.name}</span>
                {#if item.access !== 'owner'}<span class="mail-muted">{item.access === 'editor' ? 'Can edit' : 'View only'}</span>{/if}
              </button>
            {:else if item.kind === 'file'}
              {@const choice = {kind: 'file', item} as Choice}
              <label class="mail-files-entry" class:disabled={tooLarge(item)}>
                <input type="checkbox" checked={isPicked(key(choice))} disabled={tooLarge(item)} onchange={() => toggle(choice)} />
                <Icon name="clip" size={16} /><span class="mail-files-name">{item.name}</span>
                <span class="mail-muted">{tooLarge(item) ? `${size(item.size ?? 0)} — too large to attach` : size(item.size ?? 0)}{item.location ? ` · ${item.location}` : ''}</span>
              </label>
            {:else if item.target}
              {@const provider = providers.find(p => p.plugin === item.target?.provider)}
              {@const target = linked[item.reference.id]}
              {@const name = target ? target.title : item.name}
              {@const choice = provider && target ? officeChoice(provider, item.target, target.title) : undefined}
              <div class="mail-files-entry" class:disabled={!choice}>
                {#if choice}<input type="checkbox" aria-label={`Attach a copy of ${name}`} checked={isPicked(key(choice))} onchange={() => toggle(choice)} />{/if}
                <Icon name="draft" size={16} /><span class="mail-files-name">{name}</span>
                {#if choice && choice.kind === 'office'}<span class="mail-muted">Copy as {choice.format.extension}</span>
                {:else if target === undefined && provider}<span class="mail-muted">Checking…</span>
                {:else if target === null || !provider}<span class="mail-muted">Not available</span>
                {:else}<span class="mail-muted">Cannot be attached</span>{/if}
              </div>
            {/if}
          </li>
        {/each}
        {#each resources as resource (resource.reference.id)}
          {@const provider = providers.find(p => p.plugin === tab)!}
          {@const choice = officeChoice(provider, resource.reference, resource.title)}
          <li>
            <div class="mail-files-entry" class:disabled={!choice}>
              {#if choice}<input type="checkbox" aria-label={`Attach a copy of ${resource.title}`} checked={isPicked(key(choice))} onchange={() => toggle(choice)} />{/if}
              <Icon name="draft" size={16} /><span class="mail-files-name">{resource.title}</span>
              {#if choice && choice.kind === 'office'}<span class="mail-muted">Copy as {choice.format.extension}</span>
              {:else}<span class="mail-muted">{provider.label} offers no export format</span>{/if}
            </div>
          </li>
        {/each}
        {#if !loading && !items.length && !resources.length && !error}
          <li class="mail-muted mail-files-empty">{searching ? 'No matching files.' : mode === 'folder' ? 'No folders here.' : 'Nothing here yet.'}</li>
        {/if}
        {#if loading}<li class="mail-muted mail-files-empty" role="status">Loading…</li>{/if}
      </ul>
      {#if next && !loading}<button type="button" class="fp-button mail-button" onclick={() => void open(tab, parent, true)}>Load more</button>{/if}
      {#if mode === 'attach'}<p class="mail-hint">Attachments are copies. Recipients do not get access to the original in Files.</p>{/if}
      <div class="mail-actions">
        {#if mode === 'attach'}
          <button type="button" class="fp-button mail-button primary" data-variant="primary" disabled={!picked.length} onclick={() => onattach?.(picked)}>
            {picked.length ? `Attach ${picked.length}` : 'Attach'}</button>
        {:else}
          <button type="button" class="fp-button mail-button primary" data-variant="primary" disabled={!writable || loading}
            onclick={() => onfolder?.({parent, name: folderName})}>Save in {folderName}</button>
          {#if !writable && !loading}<span class="mail-muted">You can only save into folders you can edit.</span>{/if}
        {/if}
        <button type="button" class="fp-button mail-button" onclick={onclose}>Cancel</button>
      </div>
    </div>
  </div>
</div>
