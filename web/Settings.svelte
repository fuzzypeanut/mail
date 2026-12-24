<script lang="ts">
  import Icon from './Icon.svelte'
  import Rules from './Rules.svelte'
  import {type Api, explain} from './api'
  import type {Account, Folder} from './types'
  import {PreferenceConflict, type Loaded, type Notifications, type Preferences, type Signature, type Template} from './preferences'

  let {api, accounts, folders, current, notify, onchange, onclose, notice}: {
    api: Api; accounts: Account[]; folders: Folder[]; current: Loaded; notify: Notifications; onchange: (next: Preferences, baseline: Loaded) => Promise<Loaded>; onclose: () => void
    notice: (text: string) => void
  } = $props()

  // What the form was loaded with: the document and the revision that belongs to it, always together. A save sends what
  // differs from this document, and names this revision first. Only a successful save or a reported conflict replaces
  // it, with what the server stored; a save that fails in any other way leaves it, and the draft, as they were.
  // svelte-ignore state_referenced_locally
  let baseline: Loaded = structuredClone($state.snapshot(current))
  let draft = $state<Preferences>(structuredClone(baseline.value))
  function loaded(stored: Loaded) {
    baseline = structuredClone(stored)
    draft = structuredClone(stored.value)
    editingTemplate = undefined
  }
  let saving = $state(false)
  let error = $state('')
  let editingTemplate = $state<Template>()

  async function save() {
    saving = true
    error = ''
    try { loaded(await onchange($state.snapshot(draft), baseline)); notice('Settings saved.') }
    catch (e) {
      if (e instanceof PreferenceConflict) {
        // Nothing was saved. The form now shows what is stored, and the member decides again.
        loaded(e.latest)
        error = 'These settings were changed somewhere else while you were editing, so nothing was saved. The form now shows the latest settings. Make your change again and save.'
      } else error = explain(e, 'Settings could not be saved.')
    }
    finally { saving = false }
  }
  function addSignature() {
    draft.signatures = [...draft.signatures, {id: crypto.randomUUID(), name: `Signature ${draft.signatures.length + 1}`, text: ''}]
  }
  function removeSignature(signature: Signature) {
    draft.signatures = draft.signatures.filter(s => s.id !== signature.id)
    draft.accountSignatures = Object.fromEntries(Object.entries(draft.accountSignatures).filter(([, id]) => id !== signature.id))
  }
  function setDefault(account: string, id: string) {
    const next = {...draft.accountSignatures}
    if (id) next[account] = id; else delete next[account]
    draft.accountSignatures = next
  }
  function addTemplate() {
    editingTemplate = {id: crypto.randomUUID(), name: '', subject: '', html: ''}
  }
  function keepTemplate(event: SubmitEvent) {
    event.preventDefault()
    if (!editingTemplate) return
    const value = $state.snapshot(editingTemplate)
    value.html = value.html.split('\n').map(line => `<p>${line.replace(/&/g, '&amp;').replace(/</g, '&lt;')}</p>`).join('')
    draft.templates = [...draft.templates.filter(t => t.id !== value.id), value]
    editingTemplate = undefined
  }
  function textOf(html: string) {
    const doc = new DOMParser().parseFromString(html, 'text/html')
    return [...doc.body.querySelectorAll('p')].map(p => p.textContent ?? '').join('\n') || doc.body.textContent || ''
  }
  async function notifications(input: HTMLInputElement) {
    const enabled = input.checked
    if (enabled && typeof Notification !== 'undefined' && Notification.permission !== 'granted') {
      const permission = await Notification.requestPermission()
      // The preference may already be false, so reset the box directly rather than through the binding.
      if (permission !== 'granted') { input.checked = false; draft.notifications = false; error = 'Your browser blocked notifications for this site.'; return }
      error = ''
    }
    draft.notifications = enabled
  }
</script>

<section class="mail-sheet" aria-labelledby="mail-settings-title">
  <header class="mail-sheet-head">
    <h2 id="mail-settings-title">Mail settings</h2>
    <button type="button" class="mail-icon-button" aria-label="Close" onclick={onclose}><Icon name="close" /></button>
  </header>
  <div class="mail-settings">
    <fieldset>
      <legend>Reading</legend>
      <label class="mail-check"><input type="checkbox" bind:checked={draft.markRead} /> Mark messages as read when opened</label>
      <label class="mail-check"><input type="checkbox" bind:checked={draft.advanceAfterAction} /> Open the next message after archiving or deleting</label>
    </fieldset>
    <fieldset>
      <legend>Sending</legend>
      <label>Undo send window
        <select bind:value={draft.undoSeconds}>
          {#each [0, 5, 10, 20, 30] as seconds (seconds)}<option value={seconds}>{seconds ? `${seconds} seconds` : 'Off'}</option>{/each}
        </select>
      </label>
      {#if accounts.length > 1}
        <label>Default account
          <select value={draft.defaultAccount ?? ''} onchange={event => draft.defaultAccount = event.currentTarget.value || null}>
            <option value="">First account</option>
            {#each accounts as account (account.id)}<option value={account.id}>{account.email}</option>{/each}
          </select>
        </label>
      {/if}
    </fieldset>
    <fieldset>
      <legend>Notifications</legend>
      <!-- The box shows what applies. Only changing it makes a choice of the member's own; saving other settings does not. -->
      <label class="mail-check"><input type="checkbox" checked={notify.locked ? notify.value : draft.notifications ?? notify.default}
        disabled={notify.locked} onchange={event => notifications(event.currentTarget)} />
        Notify me about new Inbox mail while Mail is open in the background</label>
      {#if notify.locked}
        <p class="mail-hint">Your administrator has set this.</p>
      {:else if draft.notifications !== null}
        <button type="button" class="mail-link-button" onclick={() => draft.notifications = null}>Use the default setting</button>
      {/if}
      <p class="mail-hint">Notifications show only the sender and subject, and stay on this device.</p>
    </fieldset>
    <fieldset>
      <legend>Signatures</legend>
      {#each draft.signatures as signature (signature.id)}
        <div class="mail-signature">
          <label>Name <input bind:value={signature.name} maxlength="80" required /></label>
          <label>Text <textarea bind:value={signature.text} rows="4" maxlength="2000"></textarea></label>
          <button type="button" class="mail-link-button" onclick={() => removeSignature(signature)}>Remove signature</button>
        </div>
      {/each}
      <button type="button" class="fp-button mail-button" onclick={addSignature}><Icon name="plus" size={16} /> Add signature</button>
      {#if draft.signatures.length}
        <h3 class="mail-subhead">Default signature</h3>
        <div class="mail-field">
          <label for="mail-signature-all">All accounts</label>
          <select id="mail-signature-all" value={draft.accountSignatures['*'] ?? ''} onchange={event => setDefault('*', event.currentTarget.value)}>
            <option value="">No signature</option>
            {#each draft.signatures as s (s.id)}<option value={s.id}>{s.name}</option>{/each}
          </select>
        </div>
        {#each accounts as account (account.id)}
          <div class="mail-field">
            <label for={`mail-signature-${account.id}`}>{account.email}</label>
            <select id={`mail-signature-${account.id}`} value={draft.accountSignatures[account.id] ?? ''} onchange={event => setDefault(account.id, event.currentTarget.value)}>
              <option value="">Use the default for all accounts</option>
              {#each draft.signatures as s (s.id)}<option value={s.id}>{s.name}</option>{/each}
            </select>
          </div>
        {/each}
      {/if}
    </fieldset>
    <fieldset>
      <legend>Templates</legend>
      <ul class="mail-template-list">
        {#each draft.templates as template (template.id)}
          <li><span>{template.name}</span>
            <button type="button" class="mail-link-button" onclick={() => editingTemplate = {...template, html: textOf(template.html)}}>Edit</button>
            <button type="button" class="mail-link-button" onclick={() => draft.templates = draft.templates.filter(t => t.id !== template.id)}>Remove</button></li>
        {:else}<li class="mail-muted">Templates let you insert prepared text while composing.</li>{/each}
      </ul>
      {#if editingTemplate}
        <form class="mail-template-form" onsubmit={keepTemplate}>
          <label>Template name <input bind:value={editingTemplate.name} required maxlength="80" /></label>
          <label>Subject (optional) <input bind:value={editingTemplate.subject} maxlength="900" /></label>
          <label>Text <textarea bind:value={editingTemplate.html} rows="6" maxlength="60000"></textarea></label>
          <div class="mail-actions"><button type="submit" class="fp-button mail-button">Keep template</button>
            <button type="button" class="fp-button mail-button" onclick={() => editingTemplate = undefined}>Cancel</button></div>
        </form>
      {:else}
        <button type="button" class="fp-button mail-button" onclick={addTemplate}><Icon name="plus" size={16} /> Add template</button>
      {/if}
    </fieldset>
    {#if error}<p class="mail-banner error" role="alert">{error}</p>{/if}
    <div class="mail-actions">
      <button type="button" class="fp-button mail-button primary" data-variant="primary" disabled={saving} onclick={save}>{saving ? 'Saving…' : 'Save settings'}</button>
      <button type="button" class="fp-button mail-button" onclick={onclose}>Close</button>
    </div>
    {#if accounts.length}<Rules {api} {accounts} {folders} {notice} />{/if}
  </div>
</section>
