<script lang="ts">
  import {onMount} from 'svelte'

  // PRD 0067 B-7: the question before the domain of a widely used provider is blocked, wherever the member asked for it
  // (the reader, the settings). Nothing is sent until the member answers. `entry` is the domain in the form in which it
  // will be stored (`canonicalDomain` in blocking.ts), so the member confirms exactly the entry that is written.
  let {id, entry, provider, onconfirm, oncancel}: {id: string; entry: string; provider: string; onconfirm: () => void; oncancel: () => void} = $props()
  let cancel: HTMLButtonElement
  // The question takes the focus and gives it back. After the answer the opener can be disabled: then the message takes it.
  onMount(() => {
    const opener = document.activeElement
    cancel.focus()
    return () => queueMicrotask(() => {
      if (document.activeElement !== document.body) return
      if (opener instanceof HTMLElement && opener.isConnected) opener.focus()
      if (document.activeElement === document.body) document.getElementById('mail-reader-subject')?.focus()
    })
  })
  function keydown(event: KeyboardEvent) {
    if (event.key !== 'Escape') return
    // Only the question closes, not the message or the window it is in.
    event.preventDefault()
    event.stopPropagation()
    oncancel()
  }
</script>

<div class="mail-banner warning" role="alertdialog" tabindex="-1" onkeydown={keydown} aria-labelledby={`mail-block-title-${id}`} aria-describedby={`mail-block-text-${id}`}>
  <strong id={`mail-block-title-${id}`}>Block everyone at {entry}?</strong>
  <span id={`mail-block-text-${id}`}>Very many people use {provider}. Mail from every address at {entry} that arrives from now on will be moved to Junk.</span>
  <button type="button" class="fp-button mail-button" onclick={onconfirm}>Block {entry}</button>
  <button type="button" class="fp-button mail-button" bind:this={cancel} onclick={oncancel}>Cancel</button>
</div>
