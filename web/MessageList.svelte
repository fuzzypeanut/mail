<script lang="ts">
  import Icon from './Icon.svelte'
  import {shortDate} from './api'
  import type {Summary} from './types'

  let {items, active, selection, hasMore, loading, showAccount, accountLabel, emptyText, letters, waiting, onopen, onloadmore, ontoggle, onrange, onactive, onstar}: {
    items: Summary[]; active?: string; selection: Set<string>; hasMore: boolean; loading: boolean; showAccount: boolean
    accountLabel: (id: string) => string; emptyText: string
    /** False while single letters are not for the list: the member turned them off, or pressed g and Mail waits for the next key. */
    letters: boolean
    /** True while a message window is on its way: what the member types is meant for it. */
    waiting: boolean
    onopen: (item: Summary) => void; onloadmore: () => void; ontoggle: (id: string) => void
    onrange: (from: string, to: string) => void; onactive: (id: string) => void; onstar: (item: Summary) => void
  } = $props()

  const ROW = 72
  const OVERSCAN = 8
  /** The keys the list uses, besides letters and Space. */
  const KEYS = ['ArrowDown', 'ArrowUp', 'Home', 'End', 'PageDown', 'PageUp', 'Enter']
  let viewport = $state<HTMLDivElement>()
  let scrollTop = $state(0)
  let height = $state(600)
  let anchor: string | undefined

  const first = $derived(Math.max(0, Math.floor(scrollTop / ROW) - OVERSCAN))
  const last = $derived(Math.min(items.length, Math.ceil((scrollTop + height) / ROW) + OVERSCAN))
  const visible = $derived(items.slice(first, last))
  const activeIndex = $derived(items.findIndex(item => item.id === active))

  $effect(() => {
    // Fetch the next server page before the reader reaches the end of what is loaded.
    if (hasMore && !loading && last >= items.length - OVERSCAN) onloadmore()
  })
  $effect(() => {
    if (!viewport || activeIndex < 0) return
    const top = activeIndex * ROW
    if (top < viewport.scrollTop) viewport.scrollTop = top
    else if (top + ROW > viewport.scrollTop + viewport.clientHeight) viewport.scrollTop = top + ROW - viewport.clientHeight
  })

  function click(event: MouseEvent, item: Summary) {
    if (event.shiftKey && anchor) { onrange(anchor, item.id); return }
    if (event.ctrlKey || event.metaKey) { ontoggle(item.id); anchor = item.id; return }
    anchor = item.id
    onopen(item)
  }
  function keydown(event: KeyboardEvent) {
    if (waiting && (event.key.length === 1 || KEYS.includes(event.key)) && !event.ctrlKey && !event.metaKey && !event.altKey) { event.preventDefault(); return }
    if (!items.length) return
    // The checkbox and the star of a row answer these keys themselves.
    if ((event.key === ' ' || event.key === 'Enter') && (event.target as Element).closest('button, input')) return
    if (!letters && event.key.length === 1 && event.key !== ' ') return
    const index = activeIndex < 0 ? 0 : activeIndex
    const move = (to: number) => {
      event.preventDefault()
      const target = items[Math.max(0, Math.min(items.length - 1, to))]
      if (event.shiftKey && anchor) onrange(anchor, target.id)
      else anchor = target.id
      onactive(target.id)
    }
    if (event.key === 'ArrowDown' || event.key === 'j') move(index + 1)
    else if (event.key === 'ArrowUp' || event.key === 'k') move(index - 1)
    else if (event.key === 'Home') move(0)
    else if (event.key === 'End') move(items.length - 1)
    else if (event.key === 'PageDown') move(index + Math.floor(height / ROW))
    else if (event.key === 'PageUp') move(index - Math.floor(height / ROW))
    else if (event.key === 'Enter' || event.key === 'o') { event.preventDefault(); onopen(items[index]) }
    else if (event.key === ' ' || event.key === 'x') { event.preventDefault(); ontoggle(items[index].id); anchor = items[index].id }
  }
</script>

<div class="mail-list" bind:this={viewport} bind:clientHeight={height} onscroll={() => scrollTop = viewport?.scrollTop ?? 0}
  role="grid" tabindex="0" aria-label="Messages" aria-multiselectable="true" aria-rowcount={hasMore ? -1 : items.length} onkeydown={keydown}
  aria-activedescendant={active && activeIndex >= 0 ? `mail-row-${active}` : undefined}>
  {#if !items.length && !loading}
    <p class="mail-empty">{emptyText}</p>
  {/if}
  <div class="mail-list-spacer" role="rowgroup" style:height={`${items.length * ROW + (hasMore ? ROW : 0)}px`}>
    {#each visible as item, offset (item.id)}
      {@const index = first + offset}
      <div id={`mail-row-${item.id}`} class="mail-row" class:unread={!item.seen} class:active={item.id === active}
        class:checked={selection.has(item.id)} role="row" aria-selected={selection.has(item.id)}
        aria-current={item.id === active ? 'true' : undefined}
        aria-rowindex={index + 1} style:transform={`translateY(${index * ROW}px)`}
        onclick={event => click(event, item)} onkeydown={() => {}} tabindex="-1">
        <!-- A grid, because a row holds controls of its own and an option of a list box may not. -->
        <div role="gridcell" class="mail-row-select"><input type="checkbox" class="mail-row-check" aria-label={`Select message from ${item.from.name || item.from.address}`}
          checked={selection.has(item.id)} onclick={event => { event.stopPropagation(); if (event.shiftKey && anchor) onrange(anchor, item.id); else { ontoggle(item.id); anchor = item.id } }} /></div>
        <div role="gridcell" class="mail-row-main">
          <div class="mail-row-top">
            <span class="mail-row-from">{item.folderRole === 'sent' ? `To: ${item.recipients.to.map(r => r.name || r.address).join(', ')}` : (item.from.name || item.from.address || '(unknown sender)')}</span>
            {#if item.threadCount > 1}<span class="mail-count" aria-label={`${item.threadCount} messages in conversation`}>{item.threadCount}</span>{/if}
            <span class="mail-row-date"><time datetime={item.sentAt}>{shortDate(item.sentAt)}</time></span>
          </div>
          <div class="mail-row-subject">
            {#if !item.seen}<span class="mail-visually-hidden">Unread. </span>{/if}
            {item.subject || '(no subject)'}
          </div>
          <div class="mail-row-preview">
            {#if showAccount}<span class="mail-account-tag">{accountLabel(item.accountId)}</span>{/if}
            {#each item.keywords.filter(k => !k.startsWith('$')).slice(0, 3) as keyword (keyword)}<span class="mail-label-tag">{keyword}</span>{/each}
            {item.preview}
          </div>
        </div>
        <div role="gridcell" class="mail-row-icons">
          {#if item.hasAttachments}<Icon name="clip" size={14} label="Has attachments" />{/if}
          {#if item.answered}<Icon name="reply" size={14} label="Replied" />{/if}
          <button type="button" class="mail-star" class:on={item.flagged} aria-pressed={item.flagged} aria-label={item.flagged ? 'Remove star' : 'Star'}
            onclick={event => { event.stopPropagation(); onstar(item) }}><Icon name="star" size={16} /></button>
        </div>
      </div>
    {/each}
    {#if hasMore}
      <div class="mail-row mail-row-loading" style:transform={`translateY(${items.length * ROW}px)`} aria-hidden="true">Loading more…</div>
    {/if}
  </div>
</div>
