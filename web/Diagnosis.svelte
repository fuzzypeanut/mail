<script lang="ts">
  import {type Api, failure, longDate} from './api'
  import {onMount} from 'svelte'

  // PRD 0067 B-9 and B-10. The first section is every member's own: who looked at their Mail settings. The second is for
  // an administrator with the platform's diagnosis permission, which Mail's service checks on every request; this page
  // can't know who has it, so it offers the form and reports a refusal.
  let {api, actorId}: {api: Api; actorId?: string} = $props()

  type View = {by: string; at: string; kind: 'settings' | 'sender'}
  type Level = 'server' | 'organization' | 'personal'
  type Rules = {checked: false} | {checked: true; moves: 'no'} | {checked: true; moves: 'yes'; rules: string[]; folder: string | null}
    | {checked: true; moves: 'unknown'; rule: string; missing: string[]}
  type Answer = {blocked: {entry: string; level: Level; addedAt: string}[]; rules: Rules}

  let views = $state<View[]>()
  let viewsError = $state('')
  async function loadViews() {
    try { views = (await api.get<{views: View[]}>('/settings/viewed')).views; viewsError = '' }
    catch { viewsError = 'The list could not be loaded.' }
  }
  onMount(loadViews)
  const kinds = {settings: 'viewed your Mail settings', sender: 'checked a sender for one of your mailboxes'}
  const who = (view: View) => view.by === actorId ? 'You' : `Administrator ${view.by}`

  let member = $state('')
  let mailbox = $state('')
  let sender = $state('')
  let senderName = $state('')
  let busy = $state(false)
  let error = $state('')
  let answer = $state<Answer>()
  let asked = $state({mailbox: '', sender: ''})
  const levels: Record<Level, string> = {server: 'Blocked by the server', organization: 'Blocked by the organization', personal: 'Blocked by the member'}
  const quoted = (names: string[]) => names.map(name => `“${name}”`).join(', ')

  async function check(event: SubmitEvent) {
    event.preventDefault()
    busy = true
    error = ''
    answer = undefined
    const body = {mailbox: mailbox.trim(), sender: sender.trim(), ...(senderName.trim() ? {senderName: senderName.trim()} : {})}
    try {
      answer = await api.send<Answer>('POST', `/settings/diagnosis/${encodeURIComponent(member.trim().toLowerCase())}/sender`, body)
      // As they were compared: matching ignores case.
      asked = {mailbox: body.mailbox.toLowerCase(), sender: body.sender.toLowerCase()}
    } catch (e) {
      const {status} = failure(e)
      error = status === 403 ? 'You do not have the permission to check a member’s settings, or this person is not a member of your organization.'
        : status === 404 ? 'This member has no mailbox with this address. Only a mailbox that the member owns can be checked.'
        : status === 400 ? 'Check the member ID, the mailbox and the sender’s address.'
        : 'The check could not be made. Try again.'
    } finally {
      busy = false
      void loadViews()
    }
  }
</script>

<fieldset>
  <legend>Who looked at your settings</legend>
  <p class="mail-hint">An administrator with the permission to diagnose settings can see your Mail settings and which level each comes from, and can check
    whether mail from a sender to one of your mailboxes is blocked or moved by a rule. They can’t see your signatures or templates, or any message.
    Each time is listed here.</p>
  {#if views}
    <ul class="mail-template-list" aria-label="Views of your settings">
      {#each views as view, index (index)}
        <li><span>{who(view)} {kinds[view.kind]}</span><time datetime={view.at}>{longDate(view.at)}</time></li>
      {:else}<li class="mail-muted">Nobody has looked at your Mail settings.</li>{/each}
    </ul>
  {:else if !viewsError}<p class="mail-muted">Loading…</p>{/if}
  {#if viewsError}<p class="mail-banner error" role="alert">{viewsError}</p>{/if}
</fieldset>
<fieldset>
  <legend>Check a sender for a member</legend>
  <p class="mail-hint">For administrators with the permission to diagnose settings. This check answers where mail from a sender to a member’s mailbox
    goes. It looks only at the blocked senders and the member’s rules, never at a message, and the member can see that you checked.</p>
  <form class="mail-template-form" onsubmit={check}>
    <label>Member ID <input bind:value={member} required maxlength="36" autocomplete="off" spellcheck="false" /></label>
    <label>The member’s mailbox <input bind:value={mailbox} required maxlength="254" autocomplete="off" spellcheck="false" placeholder="member@example.com" /></label>
    <label>Sender’s address <input bind:value={sender} required maxlength="320" autocomplete="off" spellcheck="false" placeholder="person@example.com" /></label>
    <label>Sender’s name (optional) <input bind:value={senderName} maxlength="200" autocomplete="off" /></label>
    <div class="mail-actions"><button type="submit" class="fp-button mail-button" disabled={busy}>{busy ? 'Checking…' : 'Check sender'}</button></div>
  </form>
  {#if error}<p class="mail-banner error" role="alert">{error}</p>{/if}
  {#if answer}
    <div class="mail-banner info" role="status" aria-label="Result of the check">
      {#if answer.blocked.length}
        <span>Mail from {asked.sender} to {asked.mailbox} is moved to Junk when it arrives. It is not refused.</span>
        <ul class="mail-blocked-by">
          {#each answer.blocked as entry (entry.level + entry.entry)}
            <li>{levels[entry.level]}: {entry.entry}, added <time datetime={entry.addedAt}>{longDate(entry.addedAt)}</time></li>
          {/each}
        </ul>
        <span class="mail-hint">Rules do not run on mail from a blocked sender.</span>
      {:else}
        <span>No blocked sender matches {asked.sender} for {asked.mailbox}.</span>
        <ul class="mail-blocked-by">
          {#if !answer.rules.checked}<li>The member’s rules were not checked.</li>
          {:else if answer.rules.moves === 'yes'}
            <li>Do the member’s rules move it? Yes: {answer.rules.rules.length > 1 ? 'one of the rules' : 'the rule'} {quoted(answer.rules.rules)}
              moves it to {answer.rules.folder ?? 'another folder'}.</li>
          {:else if answer.rules.moves === 'no'}<li>Do the member’s rules move it? No.</li>
          {:else}
            <li>Do the member’s rules move it? Can’t tell: it depends on the rule {quoted([answer.rules.rule])} and on the {answer.rules.missing.join(' and the ')},
              which this check does not know.</li>
          {/if}
        </ul>
      {/if}
    </div>
  {/if}
</fieldset>
