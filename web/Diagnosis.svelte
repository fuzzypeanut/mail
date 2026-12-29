<script lang="ts">
  import {type Api, longDate} from './api'
  import {onMount} from 'svelte'

  // PRD 0067 B-10: who looked at the member's own Mail settings. The administrator's check of a sender (B-9) is on the
  // platform's administration origin, with the member's settings: the only place from which Mail's service allows it.
  let {api, actorId}: {api: Api; actorId?: string} = $props()

  type View = {by: string; at: string; kind: 'settings' | 'sender'}

  let views = $state<View[]>()
  let viewsError = $state('')
  async function loadViews() {
    try { views = (await api.get<{views: View[]}>('/settings/viewed')).views; viewsError = '' }
    catch { viewsError = 'The list could not be loaded.' }
  }
  onMount(loadViews)
  const kinds = {settings: 'viewed your Mail settings', sender: 'checked a sender for one of your mailboxes'}
  const who = (view: View) => view.by === actorId ? 'You' : `Administrator ${view.by}`
</script>

<fieldset>
  <legend>Who looked at your settings</legend>
  <p class="mail-hint">An administrator with the permission to diagnose settings can see your Mail settings and which level each comes from, and can check
    whether mail from a sender to one of your mailboxes is blocked or moved by a rule. They can’t see your signatures or templates, or any message.
    Each time is listed here, and for every application in your account under Settings access.</p>
  {#if views}
    <ul class="mail-template-list" aria-label="Views of your settings">
      {#each views as view, index (index)}
        <li><span>{who(view)} {kinds[view.kind]}</span><time datetime={view.at}>{longDate(view.at)}</time></li>
      {:else}<li class="mail-muted">Nobody has looked at your Mail settings.</li>{/each}
    </ul>
  {:else if !viewsError}<p class="mail-muted">Loading…</p>{/if}
  {#if viewsError}<p class="mail-banner error" role="alert">{viewsError}</p>{/if}
</fieldset>
