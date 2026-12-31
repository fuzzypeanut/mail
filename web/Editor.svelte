<script lang="ts">
  import {onDestroy, onMount, tick as rendered} from 'svelte'
  import {Editor, getSchema} from '@tiptap/core'
  import {DOMParser as Reader} from '@tiptap/pm/model'
  import StarterKit from '@tiptap/starter-kit'
  import Placeholder from '@tiptap/extension-placeholder'
  import {addColumnAfter, addColumnBefore, addRowAfter, addRowBefore, deleteColumn, deleteRow, deleteTable} from '@tiptap/pm/tables'
  import {TextSelection, type EditorState, type Transaction} from '@tiptap/pm/state'
  import Icon, {type IconName} from './Icon.svelte'
  import {ALTERNATIVE, addressed, imagesIn, picture, pictureAt, shown, TYPES, type Pictures} from './pictures'
  import {COLUMNS, ROWS, aboveHeader, compact, hasHeaderRow, insertTable, oversized, pasteTables, readTables, tableAt, tables, toggleHeaderRow, withScopes} from './tables'

  let {html, onchange, label = 'Message body', pictures, editor = $bindable()}: {
    html: string; onchange: (html: string) => void; label?: string; pictures: Pictures; editor?: Editor
  } = $props()
  const id = $props.id()
  let element = $state<HTMLDivElement>()
  let tick = $state(0)
  let linkOpen = $state(false)
  let linkValue = $state('')
  let tableOpen = $state(false)
  let rows = $state(3)
  let columns = $state(3)
  let header = $state(true)
  let rowsField = $state<HTMLInputElement>()
  let tools = $state<HTMLDivElement>()
  /** Read by a screen reader. */
  let said = $state('')
  /** Shown until it is dismissed or something else is pasted. */
  let warning = $state('')
  let inside = false
  /** Where the picture stands that the selection was at last. */
  let near: number | undefined
  /** Where pictures go that are being added. They move with the text. */
  const places = new Set<{pos: number}>()
  let alternative = $state<HTMLInputElement>()

  onMount(() => {
    const extensions = [
      StarterKit.configure({heading: {levels: [2, 3]}, link: {openOnClick: false, autolink: true, protocols: ['mailto'],
        HTMLAttributes: {rel: 'noopener noreferrer', target: '_blank'}}}),
      Placeholder.configure({placeholder: 'Write your message…'}),
      ...tables,
      picture(pictures),
    ]
    editor = new Editor({
      element: element!,
      content: Reader.fromSchema(getSchema(extensions)).parse(readTables(html)).toJSON(),
      extensions,
      injectCSS: false,
      editorProps: {attributes: {'aria-label': label, 'aria-multiline': 'true', role: 'textbox', class: 'mail-editor-surface'},
        transformPastedHTML: pasteTables, handleDOMEvents: {paste}},
      onTransaction: ({transaction}) => { for (const place of places) place.pos = transaction.mapping.map(place.pos) },
      onUpdate: ({editor, transaction}) => {
        tick++
        // After undo and redo the last change is not what was said.
        if (transaction.getMeta('history$')) said = ''
        onchange(addressed(compact(editor.getHTML())))
      },
      onSelectionUpdate: ({editor}) => {
        tick++
        const table = tableAt(editor.state.selection.$from)
        if (table && !inside) said = `Table, ${size(table)}. Tab goes to the next cell, Alt+F10 to the table tools.`
        else if (!table && inside) said = ''
        inside = !!table
        const beside = pictureAt(editor.state)
        if (beside && beside.pos !== near) said = `Picture, ${beside.node.attrs.alt || 'no alternative text'}. Alt+F10 goes to its alternative text.`
        near = beside?.pos
        if (table) tableOpen = false
      },
    })
  })
  onDestroy(() => editor?.destroy())

  /** Said again also if it is the same as before. */
  async function warn(text: string) {
    warning = ''
    await rendered()
    warning = text
  }
  /** What can't go in as it is goes in as far as it can, and the member is told. */
  function paste(view: Editor['view'], event: ClipboardEvent): boolean {
    warning = ''
    if (!view.editable) return false
    const pasted = event.clipboardData?.getData('text/html') ?? ''
    const files = [...event.clipboardData?.files ?? []]
    const {text: written, foreign} = imagesIn(pasted, pictures)
    // A program that copies cells or text often adds a picture of them. The text is what is wanted then.
    if (files.length && !written) {
      event.preventDefault()
      if (editor) void pictures.busy(addPictures(editor, files))
      return true
    }
    if (foreign) void warn(foreign === 1 ? 'A picture was not pasted. Copy the picture alone and paste it, or attach it as a file.'
      : `${foreign} pictures were not pasted. Copy each picture alone and paste it, or attach them as files.`)
    if (!oversized(pasted)) return false
    event.preventDefault()
    const text = event.clipboardData?.getData('text/plain') ?? ''
    if (text.length > 500_000) {
      void warn(`This table is too large for a message, so it was not pasted. A table can have ${ROWS} rows and ${COLUMNS} columns. Attach the file instead.`)
      return true
    }
    view.pasteText(text)
    void warn(`This table is too large for a message, so it was pasted as text. A table can have ${ROWS} rows and ${COLUMNS} columns.`)
    return true
  }

  async function addPictures(target: Editor, files: File[]) {
    const place = {pos: target.state.selection.from}
    if (!target.state.selection.empty) target.commands.deleteSelection()
    places.add(place)
    const refused: string[] = []
    let added = 0
    said = files.length === 1 ? 'Adding the picture…' : 'Adding the pictures…'
    for (const file of files) {
      const size = TYPES.includes(file.type) ? await createImageBitmap(file).then(bitmap => { const size = shown(bitmap.width, bitmap.height); bitmap.close(); return size }, () => undefined) : undefined
      if (!size) { refused.push(file.name || 'The picture'); continue }
      const cid = await pictures.add(file)
      if (!cid) continue
      if (target.isDestroyed) { pictures.unplaced(file.name); continue }
      const {state, view} = target
      const cursor = state.selection.empty && state.selection.from === place.pos
      const tr = state.tr.insert(place.pos, state.schema.nodes.picture.create({cid, alt: '', ...size}))
      // Whoever writes at this place goes on behind the picture. Whoever writes elsewhere, or the alternative text of the picture
      // before, stays there: the place before the new picture keeps the field with its picture.
      if (cursor) {
        const before = tr.doc.resolve(place.pos)
        tr.setSelection(view.hasFocus() ? TextSelection.near(tr.doc.resolve(tr.mapping.map(place.pos))) : new TextSelection(before))
        if (view.hasFocus()) tr.scrollIntoView()
      }
      view.dispatch(tr)
      added++
    }
    places.delete(place)
    if (refused.length) void warn(`${refused.join(', ')} can’t stand in the text: only PNG, JPEG, GIF and WebP pictures can. Use Attach files instead.`)
    const hint = added === 1 && !target.isDestroyed && target.view.hasFocus() ? 'Alt+F10 goes to the alternative text.' : 'Alt+F10 goes to the alternative text of the picture beside the cursor. Move the cursor to another picture to describe it.'
    said = added ? `${added === 1 ? 'Picture' : `${added} pictures`} added. ${hint}` : ''
  }
  const beside = $derived(tick >= 0 && editor ? pictureAt(editor.state) : undefined)
  function describe(text: string) {
    if (editor && beside) editor.view.dispatch(editor.state.tr.setNodeAttribute(beside.pos, 'alt', text))
  }
  function removePicture() {
    if (!editor || !beside) return
    editor.view.dispatch(editor.state.tr.delete(beside.pos, beside.pos + beside.node.nodeSize))
    editor.view.focus()
    said = 'Picture removed.'
  }
  function pictureKeys(event: KeyboardEvent) {
    if (event.key !== 'Escape' && !(event.key === 'Enter' && event.target === alternative && !event.ctrlKey && !event.metaKey && !event.isComposing)) return
    event.preventDefault()
    event.stopPropagation()
    editor?.view.focus()
  }

  const size = ({rows, columns}: {rows: number; columns: number}) => `${rows} ${rows === 1 ? 'row' : 'rows'}, ${columns} ${columns === 1 ? 'column' : 'columns'}`
  const table = $derived(tick >= 0 && editor ? tableAt(editor.state.selection.$from) : undefined)
  type Change = {label: string; done: string; run: (state: EditorState, dispatch: (tr: Transaction) => void) => boolean; grows?: 'rows' | 'columns'}
  const changes: Change[] = [
    {label: 'Row above', done: 'Row added', run: addRowBefore, grows: 'rows'},
    {label: 'Row below', done: 'Row added', run: addRowAfter, grows: 'rows'},
    {label: 'Delete row', done: 'Row deleted', run: deleteRow},
    {label: 'Column before', done: 'Column added', run: addColumnBefore, grows: 'columns'},
    {label: 'Column after', done: 'Column added', run: addColumnAfter, grows: 'columns'},
    {label: 'Delete column', done: 'Column deleted', run: deleteColumn},
    {label: 'Header row', done: 'Header row changed', run: toggleHeaderRow},
    {label: 'Delete table', done: 'Table deleted', run: deleteTable},
  ]
  const refused = (change: Change) => !!table && (change.run === addRowBefore && !!editor && aboveHeader(editor.state) ||
    (change.grows === 'rows' ? table.rows >= ROWS : change.grows === 'columns' && table.columns >= COLUMNS))
  function change(action: Change) {
    if (!editor) return
    // Deleting the only row or column deletes the table.
    if (action.run === deleteRow && table?.rows === 1 || action.run === deleteColumn && table?.columns === 1) action = changes[changes.length - 1]
    const {view} = editor
    action.run(view.state, tr => view.dispatch(withScopes(tr)))
    editor.commands.focus()
    const now = tableAt(editor.state.selection.$from)
    const done = action.run === toggleHeaderRow && now ? `Header row ${hasHeaderRow(now.node) ? 'on' : 'off'}` : action.done
    said = now && action.run !== deleteTable ? `${done}. ${size(now)}.` : `${done}.`
  }
  async function openTable() {
    linkOpen = false
    tableOpen = !tableOpen
    await rendered()
    if (tableOpen) rowsField?.focus()
  }
  function applyTable(event: SubmitEvent) {
    event.preventDefault()
    tableOpen = false
    if (editor && !table) insertTable(editor, rows, columns, header)
  }
  function closeTable() {
    tableOpen = false
    editor?.commands.focus()
  }
  function toolKeys(event: KeyboardEvent) {
    if (event.key !== 'Escape') return
    event.preventDefault()
    event.stopPropagation()
    editor?.commands.focus()
  }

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
    tableOpen = false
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
  function formKeys(event: KeyboardEvent & {currentTarget: HTMLFormElement}, close: () => void) {
    const apply = (event.ctrlKey || event.metaKey) && event.key === 'Enter'
    if (!apply && event.key !== 'Escape') return
    event.preventDefault()
    event.stopPropagation()
    if (apply) event.currentTarget.requestSubmit()
    else close()
  }
  function keys(event: KeyboardEvent) {
    if (event.altKey && event.key === 'F10' && beside) { event.preventDefault(); alternative?.focus() }
    else if (event.altKey && event.key === 'F10' && table) { event.preventDefault(); tools?.querySelector<HTMLButtonElement>('button:enabled')?.focus() }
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
    <button type="button" class="mail-icon-button" aria-label="Insert table" title="Insert table" aria-expanded={tableOpen} disabled={!!table} onclick={openTable}>
      <Icon name="table" size={16} />
    </button>
  </div>
  {#if table}
    <div class="mail-format mail-table-tools" role="toolbar" aria-label="Table" aria-keyshortcuts="Alt+F10" title="Table tools (Alt+F10)" tabindex="-1" bind:this={tools} onkeydown={toolKeys}>
      {#each changes as action (action.label)}
        <button type="button" class="mail-link-button small" disabled={refused(action)}
          aria-pressed={action.run === toggleHeaderRow ? hasHeaderRow(table.node) : undefined} onclick={() => change(action)}>{action.label}</button>
      {/each}
    </div>
  {:else if tableOpen}
    <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
    <form class="mail-link-form mail-table-form" aria-label="Insert table" onsubmit={applyTable} onkeydown={event => formKeys(event, closeTable)}>
      <label>Rows <input type="number" min="1" max={ROWS} step="1" required bind:value={rows} bind:this={rowsField} /></label>
      <label>Columns <input type="number" min="1" max={COLUMNS} step="1" required bind:value={columns} /></label>
      <label class="mail-table-header"><input type="checkbox" bind:checked={header} /> First row is a header</label>
      <button type="submit" class="fp-button mail-button primary" data-variant="primary">Insert</button>
      <button type="button" class="fp-button mail-button" onclick={closeTable}>Cancel</button>
    </form>
  {/if}
  {#if beside}
    <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
    <div class="mail-link-form mail-picture-form" role="group" aria-label="Picture" aria-keyshortcuts="Alt+F10" onkeydown={pictureKeys}>
      <label>Alternative text
        <input type="text" maxlength={ALTERNATIVE} value={beside.node.attrs.alt} aria-describedby={`${id}-alternative`} bind:this={alternative}
          oninput={event => describe(event.currentTarget.value)} /></label>
      <button type="button" class="fp-button mail-button" onclick={removePicture}>Remove picture</button>
      <p class="mail-hint" id={`${id}-alternative`}>Says what the picture shows, for people who can’t see it.</p>
    </div>
  {/if}
  {#if linkOpen}
    <!-- svelte-ignore a11y_no_noninteractive_element_interactions -->
    <form class="mail-link-form" onsubmit={applyLink} onkeydown={event => formKeys(event, closeLink)}>
      <label>Link address <input type="url" bind:value={linkValue} placeholder="https://example.com" /></label>
      <button type="submit" class="fp-button mail-button primary" data-variant="primary">Apply</button>
      <button type="button" class="fp-button mail-button" onclick={closeLink}>Cancel</button>
    </form>
  {/if}
  <!-- svelte-ignore a11y_no_static_element_interactions -->
  <div class="mail-editor-host" bind:this={element} onkeydown={keys}></div>
  <p class="mail-visually-hidden" role="status">{said}</p>
  <div role="alert">{#if warning}<div class="mail-banner warning">{warning}
    <button type="button" class="mail-link-button" onclick={() => { warning = ''; editor?.commands.focus() }}>Dismiss</button></div>{/if}</div>
</div>
