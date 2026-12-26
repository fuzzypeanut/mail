<script lang="ts">
  // PRD 0067 B-7: the question before the domain of a widely used provider is blocked, wherever the member asked for it
  // (the reader, the settings). Nothing is sent until the member answers. `entry` is the domain in the form in which it
  // will be stored (`canonicalDomain` in blocking.ts), so the member confirms exactly the entry that is written.
  let {id, entry, provider, onconfirm, oncancel}: {id: string; entry: string; provider: string; onconfirm: () => void; oncancel: () => void} = $props()
</script>

<div class="mail-banner warning" role="alertdialog" aria-labelledby={`mail-block-title-${id}`} aria-describedby={`mail-block-text-${id}`}>
  <strong id={`mail-block-title-${id}`}>Block everyone at {entry}?</strong>
  <span id={`mail-block-text-${id}`}>Very many people use {provider}. Mail from every address at {entry} that arrives from now on will be moved to Junk.</span>
  <button type="button" class="fp-button mail-button" onclick={onconfirm}>Block {entry}</button>
  <!-- svelte-ignore a11y_autofocus -->
  <button type="button" class="fp-button mail-button" autofocus onclick={oncancel}>Cancel</button>
</div>
