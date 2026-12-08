<script lang="ts">
  import {onMount} from 'svelte'
  import RecipientPicker, {type ShareRecipient} from '../../design-system/src/RecipientPicker.svelte'
  import Icon from './Icon.svelte'
  import {type Api, explain, longDate} from './api'
  import type {Account} from './types'

  let {api, account, notice}: {api: Api; account: Account; notice: (text: string) => void} = $props()
  type Grant = {actor: string; access: 'read' | 'full'; label: string; createdAt: string; displayName?: string; disambiguator?: string}
  type GroupGrant = {groupId: string; access: 'read' | 'full'; createdAt: string; displayName?: string; disambiguator?: string}
  let shared = $state<'none' | 'read' | 'full'>('none')
  let grants = $state<Grant[]>([])
  let groups = $state<GroupGrant[]>([])
  let grantee = $state<ShareRecipient>()
  let pickerKey = $state(0)
  let grantAccess = $state<'read' | 'full'>('read')
  let busy = $state(false)
  let access = $state<'read' | 'full'>('read')
  let issued = $state<{code: string; expiresAt: string; access: string}>()
  let error = $state('')
  const names = {read: 'Can read', full: 'Can read, organize and send'}
  const groupNames = {read: 'Can read', full: 'Can read and organize'}
  const codes: Record<string, string> = {
    GROUP_NOT_ADMITTED: 'Your administrator has not approved this group for Mail sharing.',
    GROUP_SHARING_UNAVAILABLE: 'Group sharing is not available right now.',
  }

  async function load() {
    try {
      const result = await api.get<{shared: typeof shared; grants: Grant[]; groups: GroupGrant[]}>('/accounts/access', {account: account.id})
      shared = result.shared
      grants = result.grants
      groups = result.groups
    } catch (e) { error = explain(e, 'Sharing could not be loaded.') }
  }
  onMount(load)
  async function setShared(value: typeof shared) {
    try {
      await api.send('PUT', `/accounts/access?account=${account.id}`, {shared: value})
      shared = value
      notice(value === 'none' ? 'Organization sharing turned off.' : 'Mailbox shared with your organization.')
    } catch (e) { error = explain(e) }
  }
  async function invite() {
    try { issued = await api.send('POST', `/accounts/invitations?account=${account.id}`, {access}) }
    catch (e) { error = explain(e, 'An invitation could not be created.') }
  }
  async function add(event: SubmitEvent) {
    event.preventDefault()
    if (!grantee) return
    busy = true
    error = ''
    try {
      const body = grantee.kind === 'group' ? {groupId: grantee.id, access: grantAccess}
        : {granteeId: grantee.id, access: grantAccess}
      await api.send('POST', `/accounts/grants?account=${account.id}`, body)
      notice('Access granted.')
      grantee = undefined
      pickerKey += 1
      await load()
    } catch (e) {
      const code = (e as {code?: string})?.code
      error = (code && codes[code]) || explain(e, 'Access could not be saved. The recipient may no longer be eligible.')
    } finally { busy = false }
  }
  async function removeGroup(grant: GroupGrant) {
    try {
      await api.send('DELETE', `/accounts/access?account=${account.id}&group=${encodeURIComponent(grant.groupId)}`)
      groups = groups.filter(g => g.groupId !== grant.groupId)
      notice('The group no longer has access.')
    } catch (e) { error = explain(e) }
  }
  async function remove(grant: Grant) {
    try {
      await api.send('DELETE', `/accounts/access?account=${account.id}&actor=${grant.actor}`)
      grants = grants.filter(g => g.actor !== grant.actor)
      notice(`${grant.displayName || 'Member'} no longer has access.`)
    } catch (e) { error = explain(e) }
  }
  async function copy() {
    try { await navigator.clipboard.writeText(issued?.code ?? ''); notice('Invitation code copied.') }
    catch { notice('Select the code to copy it.') }
  }
</script>

<section class="mail-danger-zone" aria-labelledby="mail-sharing-title">
  <h3 id="mail-sharing-title">Sharing</h3>
  <p class="mail-muted">Shared mailboxes appear for people you choose. Your password and server settings stay private.</p>
  <div class="mail-field">
    <label for="mail-share-org">Everyone in your organization who uses Mail</label>
    <select id="mail-share-org" value={shared} onchange={event => setShared(event.currentTarget.value as typeof shared)}>
      <option value="none">No access</option>
      <option value="read">{names.read}</option>
      <option value="full">{names.full}</option>
    </select>
  </div>
  <h4 class="mail-subhead">People with access</h4>
  <ul class="mail-template-list">
    {#each grants as grant (grant.actor)}
      <li><span>{[grant.displayName ?? 'Unavailable person',grant.disambiguator].filter(Boolean).join(' · ')} · {names[grant.access]} · since {longDate(grant.createdAt)}</span>
        <button type="button" class="mail-link-button" onclick={() => remove(grant)}>Remove access</button></li>
    {:else}<li class="mail-muted">No one else has access.</li>{/each}
  </ul>
  <h4 class="mail-subhead">Groups with access</h4>
  <ul class="mail-template-list">
    {#each groups as grant (grant.groupId)}
      <li><span>{grant.displayName ?? 'Unavailable group'} · {groupNames[grant.access]} · since {longDate(grant.createdAt)}</span>
        <button type="button" class="mail-link-button" onclick={() => removeGroup(grant)}>Remove access</button></li>
    {:else}<li class="mail-muted">No groups have access.</li>{/each}
  </ul>
  <form class="mail-grant-form" onsubmit={add}>
    {#key pickerKey}
      <RecipientPicker disabled={busy} search={(query,cursor,signal) =>
        api.send('POST', `/accounts/access/recipients?account=${account.id}`, {query,cursor}, {'Content-Type':'application/json'}, signal)}
        onselect={value => grantee = value} />
    {/key}
    <div class="mail-field"><label for="mail-grant-access">Permission</label>
      <select class="fp-input" id="mail-grant-access" bind:value={grantAccess}>
        <option value="read">{names.read}</option>
        <option value="full">{grantee?.kind === 'group' ? groupNames.full : names.full}</option>
      </select>
    </div>
    <button type="submit" class="fp-button mail-button" data-variant="primary" disabled={busy || !grantee}><Icon name="user" size={16} /> Grant access</button>
  </form>
  {#if grantee?.kind === 'group'}<p class="mail-muted">Group members get access while they belong to the group. Sending from this address needs individual full access.</p>{/if}
  <h4 class="mail-subhead">Invitation code</h4>
  <div class="mail-actions">
    <label class="mail-visually-hidden" for="mail-invite-access">Access for the invited person</label>
    <select id="mail-invite-access" bind:value={access}><option value="read">{names.read}</option><option value="full">{names.full}</option></select>
    <button type="button" class="fp-button mail-button" onclick={invite}><Icon name="user" size={16} /> Create invitation code</button>
  </div>
  {#if issued}
    <div class="mail-banner info" role="status">
      <span>Give this code to one person. It works once until {longDate(issued.expiresAt)}:</span>
      <code class="mail-code">{issued.code}</code>
      <button type="button" class="fp-button mail-button" onclick={copy}>Copy</button>
    </div>
  {/if}
  {#if error}<p class="mail-banner error" role="alert">{error}</p>{/if}
</section>
