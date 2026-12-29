<script lang="ts">
  import {onDestroy, onMount} from 'svelte'
  import {Editor} from '@tiptap/core'
  import StarterKit from '@tiptap/starter-kit'
  import Placeholder from '@tiptap/extension-placeholder'
  import Icon, {type IconName} from './Icon.svelte'

  let {html, onchange, label = 'Message body', editor = $bindable()}: {
    html: string; onchange: (html: string) => void; label?: string; editor?: Editor
  } = $props()
  let element = $state<HTMLDivElement>()
  let tick = $state(0)
  let linkOpen = $state(false)
  let linkValue = $state('')

  onMount(() => {
    editor = new Editor({
      element: element!,
      content: html,
      extensions: [
        StarterKit.configure({heading: {levels: [2, 3]}, link: {openOnClick: false, autolink: true, protocols: ['mailto'],
          HTMLAttributes: {rel: 'noopener noreferrer', target: '_blank'}}}),
        Placeholder.configure({placeholder: 'Write your message…'}),
      ],
      injectCSS: false,
      editorProps: {attributes: {'aria-label': label, 'aria-multiline': 'true', role: 'textbox', class: 'mail-editor-surface'}},
      onUpdate: ({editor}) => { tick++; onchange(editor.getHTML()) },
      onSelectionUpdate: () => { tick++ },
    })
  })
  onDestroy(() => editor?.destroy())

  type Action = {icon: IconName; label: string; key?: string; run: () => void; active?: () => boolean}
  const actions: Action[] = [
    {icon: 'bold', label: 'Bold', key: 'Ctrl+B', run: () => editor?.chain().focus().toggleBold().run(), active: () => !!editor?.isActive('bold')},
    {icon: 'italic', label: 'Italic', key: 'Ctrl+I', run: () => editor?.chain().focus().toggleItalic().run(), active: () => !!editor?.isActive('italic')},
    {icon: 'underline', label: 'Underline', key: 'Ctrl+U', run: () => editor?.chain().focus().toggleUnderline().run(), active: () => !!editor?.isActive('underline')},
    {icon: 'strike', label: 'Strikethrough', run: () => editor?.chain().focus().toggleStrike().run(), active: () => !!editor?.isActive('strike')},
    {icon: 'bullets', label: 'Bulleted list', run: () => editor?.chain().focus().toggleBulletList().run(), active: () => !!editor?.isActive('bulletList')},
    {icon: 'numbers', label: 'Numbered list', run: () => editor?.chain().focus().toggleOrderedList().run(), active: () => !!editor?.isActive('orderedList')},
    {icon: 'quote', label: 'Quote', run: () => editor?.chain().focus().toggleBlockquote().run(), active: () => !!editor?.isActive('blockquote')},
    {icon: 'link', label: 'Link', key: 'Ctrl+K', run: () => openLink(), active: () => !!editor?.isActive('link')},
    {icon: 'clear', label: 'Clear formatting', run: () => editor?.chain().focus().unsetAllMarks().clearNodes().run()},
  ]

  function openLink() {
    linkValue = editor?.getAttributes('link').href ?? 'https://'
    linkOpen = true
  }
  function applyLink(event: SubmitEvent) {
    event.preventDefault()
    const value = linkValue.trim()
    if (!value || value === 'https://') editor?.chain().focus().extendMarkRange('link').unsetLink().run()
    else if (/^(https?:\/\/|mailto:)/i.test(value)) editor?.chain().focus().extendMarkRange('link').setLink({href: value}).run()
    linkOpen = false
  }
  function closeLink() {
    linkOpen = false
    editor?.commands.focus()
  }
  // Compose sends with Ctrl+Enter and closes with Escape. In the link address the same keys apply the link and close this form.
  function linkKeys(event: KeyboardEvent & {currentTarget: HTMLFormElement}) {
    const apply = (event.ctrlKey || event.metaKey) && event.key === 'Enter'
    if (!apply && event.key !== 'Escape') return
    event.preventDefault()
    event.stopPropagation()
    if (apply) event.currentTarget.requestSubmit()
    else closeLink()
  }
  function keys(event: KeyboardEvent) {
    if ((event.ctrlKey || event.metaKey) && event.key.toLowerCase() === 'k') { event.preventDefault(); openLink() }
  }
</script>

<div class="mail-editor">
  <div class="mail-format" role="toolbar" aria-label="Formatting">
    {#each actions as action (action.label)}
      <button type="button" class="mail-icon-button" aria-label={action.label} title={action.key ? `${action.label} (${action.key})` : action.label}
        aria-pressed={action.active && tick >= 0 ? action.active() : undefined} onclick={action.run}>
        <Icon name={action.icon} size={16} />
      </button>
    {/each}
  </div>
  {#if linkOpen}
    <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
    <form class="mail-link-form" onsubmit={applyLink} onkeydown={linkKeys}>
      <label>Link address <input type="url" bind:value={linkValue} placeholder="https://example.com" /></label>
      <button type="submit" class="fp-button mail-button primary" data-variant="primary">Apply</button>
      <button type="button" class="fp-button mail-button" onclick={closeLink}>Cancel</button>
    </form>
  {/if}
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div class="mail-editor-host" bind:this={element} onkeydown={keys}></div>
</div>
