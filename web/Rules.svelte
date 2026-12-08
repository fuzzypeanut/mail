<script lang="ts">
  import Icon from './Icon.svelte'
  import {type Api, explain, failure} from './api'
  import type {Account, Folder} from './types'

  type Condition = {field: 'from' | 'to' | 'subject'; op: 'contains' | 'is'; value: string}
  type Rule = {id: string; name: string; enabled: boolean; matching: 'all' | 'any'; conditions: Condition[]
    actions: {folder?: string | null; markRead: boolean; star: boolean; label?: string | null; stop: boolean}}
  let {api, accounts, folders, notice}: {api: Api; accounts: Account[]; folders: Folder[]; notice: (text: string) => void} = $props()
  // svelte-ignore state_referenced_locally
  let account = $state(accounts[0]?.id ?? '')
  let rules = $state<Rule[]>([])
  let revision = 0
  let loading = $state(false)
  let error = $state('')
  let saving = $state(false)
  const fields = {from: 'Sender', to: 'Recipient', subject: 'Subject'}

  async function load() {
    if (!account) return
    loading = true
    try {
      const result = await api.get<{revision: number; rules: Rule[]}>('/rules', {account})
      revision = result.revision
      rules = result.rules
      error = ''
    } catch (e) { error = explain(e, 'Rules could not be loaded.') }
    finally { loading = false }
  }
  $effect(() => { void account; void load() })

  function add() {
    rules = [...rules, {id: crypto.randomUUID(), name: `Rule ${rules.length + 1}`, enabled: true, matching: 'all',
      conditions: [{field: 'from', op: 'contains', value: ''}], actions: {folder: null, markRead: false, star: false, label: null, stop: false}}]
  }
  function move(index: number, by: number) {
    const next = [...rules]
    const [rule] = next.splice(index, 1)
    next.splice(index + by, 0, rule)
    rules = next
  }
  async function save() {
    saving = true
    error = ''
    const body = {rules: $state.snapshot(rules).map(r => ({...r, conditions: r.conditions.filter(c => c.value.trim()),
      actions: {...r.actions, folder: r.actions.folder || null, label: r.actions.label?.trim() || null}}))}
    try {
      const result = await api.send<{revision: number; rules: Rule[]}>('PUT', `/rules?account=${encodeURIComponent(account)}`, body, {'If-Match': `"${revision}"`})
      revision = result.revision
      rules = result.rules
      notice('Rules saved. They apply to new Inbox messages.')
    } catch (e) {
      error = failure(e).status === 412 ? 'Rules changed in another window. Reload them before saving.'
        : failure(e).status === 400 ? 'Each rule needs a name, at least one condition and one action.' : explain(e, 'Rules could not be saved.')
    } finally { saving = false }
  }
  const accountFolders = $derived(folders.filter(f => f.accountId === account && f.selectable && f.role !== 'inbox'))
</script>

<fieldset class="mail-rules">
  <legend>Rules</legend>
  <p class="mail-hint">Rules run in order on new messages arriving in the Inbox. Mail applies them on the server, so other apps see the result.</p>
  {#if accounts.length > 1}
    <label>Account <select bind:value={account}>{#each accounts as a (a.id)}<option value={a.id}>{a.email}</option>{/each}</select></label>
  {/if}
  {#if loading}<p class="mail-muted">Loading rules…</p>{/if}
  {#each rules as rule, index (rule.id)}
    <div class="mail-rule" class:disabled={!rule.enabled}>
      <div class="mail-rule-head">
        <label class="mail-grow">Name <input bind:value={rule.name} maxlength="80" required /></label>
        <label class="mail-check"><input type="checkbox" bind:checked={rule.enabled} /> On</label>
        <button type="button" class="mail-icon-button small" aria-label={`Move ${rule.name} up`} disabled={index === 0} onclick={() => move(index, -1)}><Icon name="back" size={14} /></button>
        <button type="button" class="mail-icon-button small" aria-label={`Move ${rule.name} down`} disabled={index === rules.length - 1} onclick={() => move(index, 1)}><Icon name="forward" size={14} /></button>
        <button type="button" class="mail-icon-button small" aria-label={`Remove ${rule.name}`} onclick={() => rules = rules.filter(r => r.id !== rule.id)}><Icon name="trash" size={14} /></button>
      </div>
      <label>When <select bind:value={rule.matching}><option value="all">all conditions match</option><option value="any">any condition matches</option></select></label>
      {#each rule.conditions as condition, c (c)}
        <div class="mail-rule-condition">
          <select aria-label="Field" bind:value={condition.field}>{#each Object.entries(fields) as [value, text] (value)}<option {value}>{text}</option>{/each}</select>
          <select aria-label="Comparison" bind:value={condition.op}><option value="contains">contains</option><option value="is">is</option></select>
          <input aria-label="Value" bind:value={condition.value} maxlength="200" />
          <button type="button" class="mail-icon-button small" aria-label="Remove condition" disabled={rule.conditions.length === 1}
            onclick={() => rule.conditions = rule.conditions.filter((_, i) => i !== c)}><Icon name="close" size={14} /></button>
        </div>
      {/each}
      {#if rule.conditions.length < 10}
        <button type="button" class="mail-link-button small" onclick={() => rule.conditions = [...rule.conditions, {field: 'subject', op: 'contains', value: ''}]}>
          <Icon name="plus" size={14} /> Add condition</button>
      {/if}
      <div class="mail-rule-actions">
        <label>Move to <select value={rule.actions.folder ?? ''} onchange={event => rule.actions.folder = event.currentTarget.value || null}>
          <option value="">Keep in Inbox</option>
          {#each accountFolders as f (f.id)}<option value={f.id}>{f.name}</option>{/each}</select></label>
        <label class="mail-check"><input type="checkbox" bind:checked={rule.actions.markRead} /> Mark as read</label>
        <label class="mail-check"><input type="checkbox" bind:checked={rule.actions.star} /> Star</label>
        <label>Add label <input value={rule.actions.label ?? ''} oninput={event => rule.actions.label = event.currentTarget.value} maxlength="64" /></label>
        <label class="mail-check"><input type="checkbox" bind:checked={rule.actions.stop} /> Stop processing later rules</label>
      </div>
    </div>
  {/each}
  {#if error}<p class="mail-banner error" role="alert">{error}</p>{/if}
  <div class="mail-actions">
    {#if rules.length < 100}<button type="button" class="fp-button mail-button" onclick={add}><Icon name="plus" size={16} /> Add rule</button>{/if}
    <button type="button" class="fp-button mail-button primary" data-variant="primary" disabled={saving || !account} onclick={save}>{saving ? 'Saving…' : 'Save rules'}</button>
  </div>
</fieldset>
