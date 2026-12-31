<script module lang="ts">
  export const valid = (address: string) => /^[^\s@<>(),;:"]+@[^\s@<>(),;:"]+\.[^\s@<>(),;:"]+$/.test(address) && address.length <= 254
</script>

<script lang="ts">
  import type {Mailbox} from './types'

  export type Suggest = (query: string, signal: AbortSignal) => Promise<Mailbox[]>
  let {label, recipients = $bindable(), suggest, onchange, autofocus = false}: {
    label: string; recipients: Mailbox[]; suggest?: Suggest; onchange: () => void; autofocus?: boolean
  } = $props()
  let text = $state('')
  let options = $state<Mailbox[]>([])
  let active = $state(-1)
  // The member went to a suggestion with the arrow keys.
  let moved = false
  let input = $state<HTMLInputElement>()
  const id = $props.id()
  let pending: AbortController | undefined
  let timer: ReturnType<typeof setTimeout> | undefined
  let leaving: ReturnType<typeof setTimeout> | undefined

  function parse(value: string): Mailbox[] {
    return value.split(/[,;\n]+/).map(part => part.trim()).filter(Boolean).map(part => {
      const match = part.match(/^(.*?)\s*<([^>]+)>$/)
      return match ? {name: match[1].replace(/^"|"$/g, '').trim(), address: match[2].trim()} : {name: '', address: part}
    })
  }
  /** What was typed is complete: every address in it can be used as it is. */
  function complete(): boolean {
    const typed = parse(text)
    return typed.length > 0 && typed.every(m => valid(m.address))
  }
  /** Take over what was typed, now. The field does it itself only a moment after it loses the focus, which can be too late. */
  export function take(onlyComplete = false) {
    if (text.trim() && (!onlyComplete || complete())) commit()
  }
  function commit(value = text) {
    clearTimeout(timer)
    pending?.abort()
    const parsed = parse(value).filter(m => !recipients.some(r => r.address.toLowerCase() === m.address.toLowerCase()))
    if (parsed.length) { recipients = [...recipients, ...parsed]; onchange() }
    text = ''
    options = []
    active = -1
  }
  function choose(option: Mailbox) {
    if (!recipients.some(r => r.address.toLowerCase() === option.address.toLowerCase())) {
      recipients = [...recipients, option]
      onchange()
    }
    text = ''
    options = []
    active = -1
    input?.focus()
  }
  function remove(index: number) {
    recipients = recipients.filter((_, i) => i !== index)
    onchange()
    input?.focus()
  }
  function lookup() {
    clearTimeout(timer)
    pending?.abort()
    const query = text.trim()
    // A complete address is what the member wants, so no suggestion is marked for Enter beside it.
    moved = false
    if (complete()) active = -1
    if (!suggest || query.length < 2) { options = []; return }
    timer = setTimeout(async () => {
      pending = new AbortController()
      try {
        options = (await suggest(query, pending.signal)).slice(0, 8)
        active = options.length && !complete() ? 0 : -1
        moved = false
      } catch { options = [] }
    }, 180)
  }
  function keydown(event: KeyboardEvent) {
    if (options.length && (event.key === 'ArrowDown' || event.key === 'ArrowUp')) {
      event.preventDefault()
      active = active < 0 ? (event.key === 'ArrowDown' ? 0 : options.length - 1) : (active + (event.key === 'ArrowDown' ? 1 : options.length - 1)) % options.length
      moved = true
    } else if (event.key === 'Enter' && options.length && active >= 0 && (moved || !(event.ctrlKey || event.metaKey))) {
      // Ctrl+Enter sends at once, so it takes a suggestion only if the member went to it.
      event.preventDefault()
      choose(options[active])
    } else if (event.key === 'Enter' || event.key === ',' || event.key === ';') {
      if (text.trim()) { event.preventDefault(); commit() }
    } else if (event.key === 'Tab' && text.trim()) {
      commit()
    } else if (event.key === 'Backspace' && !text && recipients.length) {
      remove(recipients.length - 1)
    } else if (event.key === 'Escape' && options.length) {
      event.stopPropagation()
      options = []
    }
  }
  $effect(() => { if (autofocus) input?.focus() })
</script>

<div class="mail-recipients">
  <label for={id} class="mail-recipients-label">{label}</label>
  <div class="mail-chips">
    {#each recipients as recipient, index (recipient.address)}
      <span class="mail-chip" class:invalid={!valid(recipient.address)} title={recipient.address}>
        {recipient.name || recipient.address}
        <button type="button" aria-label={`Remove ${recipient.name || recipient.address}`} onclick={() => remove(index)}>×</button>
      </span>
    {/each}
    <input id={id} bind:this={input} bind:value={text} autocomplete="off" spellcheck="false" role="combobox"
      aria-expanded={options.length > 0} aria-controls={`${id}-list`} aria-autocomplete="list"
      aria-activedescendant={active >= 0 ? `${id}-option-${active}` : undefined}
      oninput={lookup} onkeydown={keydown} onfocus={() => clearTimeout(leaving)}
      onblur={() => leaving = setTimeout(() => { if (text.trim()) commit(); options = [] }, 150)}
      onpaste={event => { const value = event.clipboardData?.getData('text') ?? ''; if (/[,;\n]/.test(value)) { event.preventDefault(); commit(text + value) } }} />
  </div>
  {#if options.length}
    <ul class="mail-suggestions" id={`${id}-list`} role="listbox" aria-label={`${label} suggestions`}>
      {#each options as option, index (option.address)}
        <li id={`${id}-option-${index}`} role="option" aria-selected={index === active}>
          <button type="button" tabindex="-1" onmousedown={event => { event.preventDefault(); choose(option) }}>
            <strong>{option.name || option.address}</strong> <span>{option.address}</span>
          </button>
        </li>
      {/each}
    </ul>
  {/if}
  {#if recipients.some(r => !valid(r.address))}
    <p class="mail-field-error" role="alert">Check the highlighted address.</p>
  {/if}
</div>
