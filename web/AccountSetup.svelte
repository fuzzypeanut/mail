<script lang="ts">
  import {onMount} from 'svelte'
  import Icon from './Icon.svelte'
  import Sharing from './Sharing.svelte'
  import {type Api, codeText, explain, failure} from './api'
  import type {Account, Endpoint, Provider, Security} from './types'

  // organization: a mailbox that no member owns (PRD 0099). Its routes ask for the administrator's permission.
  let {api, account, actorId, organization = false, onclose, ondone, onremoved, notice}: {
    api: Api; account?: Account; actorId?: string; organization?: boolean; onclose: () => void; ondone: (account: Account) => void
    onremoved?: (id: string) => void; notice?: (text: string) => void
  } = $props()
  const base = $derived(organization ? '/routing/mailboxes' : '/accounts')
  let joining = $state(false)
  let joinCode = $state('')
  let joinName = $state('')

  // The sheet is re-created per account, so initial values are intended.
  // svelte-ignore state_referenced_locally
  const initial = account
  let providers = $state<Provider[]>([])
  let allowCustom = $state(false)
  let loaded = $state(false)
  let displayName = $state(initial?.displayName ?? '')
  let email = $state(initial?.email ?? '')
  let password = $state('')
  let username = $state(initial?.username ?? '')
  let usernameEdited = $state(!!initial)
  let provider = $state(initial?.provider ?? '')
  let sentCopy = $state<'append' | 'server'>(initial?.sentCopy ?? 'append')
  let retention = $state<string>(initial?.retentionDays ? String(initial.retentionDays) : '')
  let imap = $state<Endpoint>(initial?.imap ?? {host: '', port: 993, security: 'tls'})
  let smtp = $state<Endpoint>(initial?.smtp ?? {host: '', port: 465, security: 'tls'})
  let steps = $state<{step: string; outcome: string; code: string | null}[]>([])
  let testing = $state(false)
  let saving = $state(false)
  let error = $state('')
  let confirmRemove = $state(false)
  let advanced = $state(false)

  onMount(async () => {
    try {
      const result = await api.get<{providers: Provider[]; allowCustom: boolean}>(organization ? '/routing/providers' : '/providers')
      providers = result.providers
      allowCustom = result.allowCustom
      if (!provider) provider = providers[0]?.id ?? (allowCustom ? 'custom' : '')
    } catch (e) { error = explain(e, 'Mail server choices could not be loaded.') }
    loaded = true
  })

  function detect() {
    if (!usernameEdited) username = email.trim()
    const domain = email.split('@')[1]?.toLowerCase() ?? ''
    const match = providers.find(p => p.domains.some(d => domain === d || domain.endsWith('.' + d)))
    if (match && !account) provider = match.id
    if (provider === 'custom' && domain && !imap.host) { imap = {...imap, host: `imap.${domain}`}; smtp = {...smtp, host: `smtp.${domain}`} }
  }
  function securityPort(endpoint: Endpoint, kind: 'imap' | 'smtp', security: Security): Endpoint {
    const ports = kind === 'imap' ? {tls: 993, starttls: 143} : {tls: 465, starttls: 587}
    return {...endpoint, security, port: endpoint.port === ports[endpoint.security] ? ports[security] : endpoint.port}
  }
  function settings() {
    const body: Record<string, unknown> = {displayName: displayName.trim(), email: email.trim(), provider, username: username.trim(), sentCopy,
      retentionDays: retention ? Number(retention) : null}
    if (provider === 'custom') { body.imap = $state.snapshot(imap); body.smtp = $state.snapshot(smtp) }
    if (password) body.password = password
    return body
  }
  const labels: Record<string, string> = {imap: 'Incoming mail (IMAP)', smtp: 'Outgoing mail (SMTP)'}

  async function test() {
    error = ''; steps = []
    if (!password) { error = 'Enter the password to test the connection.'; return }
    testing = true
    try { steps = (await api.send<{passed: boolean; steps: typeof steps}>('POST', `${base}/test`, settings())).steps }
    catch (e) { error = explain(e, 'The connection could not be tested.') }
    finally { testing = false }
  }

  async function save(event: SubmitEvent) {
    event.preventDefault()
    error = ''
    saving = true
    try {
      const result = account
        ? await api.send<Account>('PUT', `${base}?id=${encodeURIComponent(account.id)}`, settings(), {'If-Match': `"${account.revision}"`})
        : await api.send<Account>('POST', base, settings())
      ondone(result)
    } catch (e) {
      const detail = failure(e)
      if (detail.code === 'CONNECTION_TEST_FAILED' || detail.status === 422) {
        await test()
        error = 'The connection test failed. Review the highlighted step.'
      } else if (detail.code === 'ROUTE_ACTIVE') error = 'Pause the route of this mailbox first. Another incoming server or user name is another Inbox.'
      else error = explain(e, 'The account could not be saved.')
    } finally { saving = false }
  }

  async function join(event: SubmitEvent) {
    event.preventDefault()
    error = ''
    try {
      const result = await api.send<{account: string}>('POST', '/accounts/join', {code: joinCode.trim(), label: joinName.trim()})
      // The code is used now. If the mailbox can't be read yet, the next poll shows it.
      const accounts = await api.get<{items: Account[]}>('/accounts').catch(() => undefined)
      const joined = accounts?.items.find(a => a.id === result.account)
      if (joined) ondone(joined)
      else { notice?.('The mailbox was added. It appears here in a moment.'); onclose() }
    } catch (e) { error = explain(e, 'This invitation code is not valid or has expired.') }
  }
  async function leave() {
    if (!account || !actorId) return
    try {
      await api.send('DELETE', `/accounts/access?account=${encodeURIComponent(account.id)}&actor=${encodeURIComponent(actorId)}`)
      onremoved?.(account.id)
    } catch (e) { error = explain(e, 'Could not leave the mailbox.') }
  }
  async function remove() {
    if (!account) return
    try {
      await api.send('DELETE', `/accounts?id=${encodeURIComponent(account.id)}`, undefined, {'If-Match': `"${account.revision}"`})
      onremoved?.(account.id)
    } catch (e) { error = explain(e, 'The account could not be removed.') }
  }
  const chosen = $derived(providers.find(p => p.id === provider))
</script>

<section class="mail-sheet" aria-labelledby="mail-setup-title">
  <header class="mail-sheet-head">
    <h2 id="mail-setup-title">{organization ? account ? 'Mailbox settings' : 'Connect a mailbox of the organization' : account ? 'Account settings' : 'Connect a mailbox'}</h2>
    <button type="button" class="mail-icon-button" aria-label="Close" onclick={onclose}><Icon name="close" /></button>
  </header>
  {#if !loaded}
    <p class="mail-muted">Loading approved mail servers…</p>
  {:else if !providers.length && !allowCustom}
    <p class="mail-banner warning">Your administrator has not approved any mail servers yet. Ask them to add your provider.</p>
  {:else if account && account.access !== 'owner'}
    <div class="mail-setup">
      <p>{account.email} is shared with you ({account.access === 'full' ? 'you can read, organize and send' : 'read only'}).</p>
      {#if error}<p class="mail-banner error" role="alert">{error}</p>{/if}
      <div class="mail-actions"><button type="button" class="fp-button mail-button" onclick={leave}>Leave this shared mailbox</button></div>
    </div>
  {:else if joining}
    <form class="mail-setup" onsubmit={join}>
      <p class="mail-muted">Enter the invitation code the mailbox owner gave you.</p>
      {#await api.get<{accountId: string}>('/accounts') then me}
        <p class="mail-muted">Or give the owner your account ID so they can share the mailbox with you directly: <code class="mail-code">{me.accountId}</code></p>
      {:catch}{/await}
      <label>Invitation code <input bind:value={joinCode} required maxlength="64" autocomplete="off" spellcheck="false" /></label>
      <label>Your name, shown to the owner <input bind:value={joinName} maxlength="80" /></label>
      {#if error}<p class="mail-banner error" role="alert">{error}</p>{/if}
      <div class="mail-actions">
        <button type="submit" class="fp-button mail-button primary" data-variant="primary">Join mailbox</button>
        <button type="button" class="fp-button mail-button" onclick={() => joining = false}>Back</button>
      </div>
    </form>
  {:else}
    <form class="mail-setup" onsubmit={save}>
      <p class="mail-muted">{account ? 'Changes to servers or user name require your password.' :
        organization ? 'Use a mailbox that belongs to the organization, such as support@. No member sees it among their accounts. The password is encrypted and never shown again.' :
        'Mail connects to your existing email provider. Your password is encrypted and never shown again.'}</p>
      {#if organization && account}
        <p class="mail-hint">Another incoming server or user name is another Inbox. Mail that still waits in the present one will not be taken, and the route has to be connected again.</p>
      {/if}
      <label>{organization ? 'Sender name' : 'Your name'} <input bind:value={displayName} required maxlength="120" autocomplete={organization ? 'off' : 'name'} /></label>
      <label>Email address
        <input type="email" bind:value={email} oninput={detect} required maxlength="254" autocomplete="email" disabled={!!account} />
      </label>
      <label>{account ? 'New password (optional)' : 'Password'}
        <input type="password" bind:value={password} required={!account} autocomplete="current-password" maxlength="1024" />
      </label>
      <p class="mail-hint">If your provider uses two-step verification, create an app password in its security settings.</p>
      <label>Mail server
        <select bind:value={provider}>
          {#each providers as option (option.id)}<option value={option.id}>{option.name}</option>{/each}
          {#if allowCustom}<option value="custom">Other provider (enter settings)</option>{/if}
        </select>
      </label>
      {#if chosen}
        <p class="mail-hint">{chosen.imap.host}:{chosen.imap.port} for incoming and {chosen.smtp.host}:{chosen.smtp.port} for outgoing mail, always encrypted.</p>
      {/if}
      <button type="button" class="mail-link-button" aria-expanded={advanced || provider === 'custom'} onclick={() => advanced = !advanced}>
        {advanced || provider === 'custom' ? 'Hide' : 'Show'} advanced settings
      </button>
      {#if advanced || provider === 'custom'}
        <fieldset class="mail-servers">
          <legend>Sign-in and servers</legend>
          <label>User name <input bind:value={username} oninput={() => usernameEdited = true} required maxlength="254" autocomplete="username" /></label>
          {#if provider === 'custom'}
            {#each [['imap', 'Incoming (IMAP)'], ['smtp', 'Outgoing (SMTP)']] as [kind, title] (kind)}
              {@const endpoint = kind === 'imap' ? imap : smtp}
              <div class="mail-server-row">
                <label>{title} server <input value={endpoint.host} required maxlength="253" spellcheck="false"
                  oninput={event => { const host = event.currentTarget.value.trim(); if (kind === 'imap') imap = {...imap, host}; else smtp = {...smtp, host} }} /></label>
                <label>Port <input type="number" min="1" max="65535" value={endpoint.port} required
                  oninput={event => { const port = Number(event.currentTarget.value); if (kind === 'imap') imap = {...imap, port}; else smtp = {...smtp, port} }} /></label>
                <label>Security
                  <select value={endpoint.security} onchange={event => {
                    const security = event.currentTarget.value as Security
                    if (kind === 'imap') imap = securityPort(imap, 'imap', security); else smtp = securityPort(smtp, 'smtp', security)
                  }}>
                    <option value="tls">SSL/TLS</option>
                    <option value="starttls">STARTTLS</option>
                  </select>
                </label>
              </div>
            {/each}
          {/if}
          <label>Sent messages
            <select bind:value={sentCopy}>
              <option value="append">Save a copy in the Sent folder</option>
              <option value="server">My provider saves sent messages automatically</option>
            </select>
          </label>
          <label>Keep downloaded message content on this server
            <select bind:value={retention}>
              <option value="">As long as the message exists</option>
              <option value="30">For 30 days</option>
              <option value="90">For 90 days</option>
              <option value="365">For one year</option>
            </select>
          </label>
          <p class="mail-hint">Older messages stay in your mailbox and are downloaded again when you open them. Removed content is no longer searchable.</p>
        </fieldset>
      {/if}
      {#if steps.length}
        <ul class="mail-steps" aria-label="Connection test results">
          {#each steps as step (step.step)}
            <li class={step.outcome}>
              <Icon name={step.outcome === 'ok' ? 'check' : 'alert'} size={16} />
              <strong>{labels[step.step] ?? step.step}</strong>
              <span>{step.outcome === 'ok' ? 'Connected securely' : codeText(step.code)}</span>
            </li>
          {/each}
        </ul>
      {/if}
      {#if error}<p class="mail-banner error" role="alert">{error}</p>{/if}
      <div class="mail-actions">
        {#if !account && !organization}<button type="button" class="mail-link-button" onclick={() => { joining = true; error = '' }}>Have an invitation code?</button><span class="mail-grow"></span>{/if}
        <button type="button" class="fp-button mail-button" disabled={testing || !password} onclick={test}>{testing ? 'Testing…' : 'Test connection'}</button>
        <button type="submit" class="fp-button mail-button primary" data-variant="primary" disabled={saving}>{saving ? 'Connecting…' : account ? 'Save changes' : 'Connect'}</button>
      </div>
    </form>
    {#if account && !organization}
      <Sharing {api} {account} notice={notice ?? (() => {})} />
      <section class="mail-danger-zone">
        <h3>Remove account</h3>
        <p class="mail-muted">Mail forgets this account, its cached messages, drafts and stored password. Messages on your provider are not deleted.</p>
        {#if confirmRemove}
          <button type="button" class="fp-button mail-button danger" data-variant="destructive" onclick={remove}>Remove {account.email}</button>
          <button type="button" class="fp-button mail-button" onclick={() => confirmRemove = false}>Cancel</button>
        {:else}
          <button type="button" class="fp-button mail-button" onclick={() => confirmRemove = true}>Remove account…</button>
        {/if}
      </section>
    {/if}
  {/if}
</section>
