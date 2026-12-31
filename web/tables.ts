// Tables in the composer. What is pasted, and what a received message brought into a reply, is untrusted: it is read in a
// document that runs and loads nothing, and only the structure and the text with its emphasis are taken over. The Mail service
// cleans the draft again when it is saved.
import {Extension, Node, type Editor} from '@tiptap/core'
import type {Node as Content, ResolvedPos} from '@tiptap/pm/model'
import {TextSelection, type EditorState, type Transaction} from '@tiptap/pm/state'
import {CellSelection, deleteTable, goToNextCell, isInTable, selectedRect, tableEditing, TableMap} from '@tiptap/pm/tables'

export const ROWS = 200
export const COLUMNS = 50
/** For the tables of a received message, which often lay out a whole page: rows of one table, and cells of all together. */
const QUOTED_ROWS = 2000
const QUOTED_CELLS = 20_000
/** The columns that a cell can span, as in every browser, and the place in a row from which a cell takes only one, so that no table takes
 * more memory than its text suggests. */
const SPAN = 1000
const WIDEST = 10_000

/** The name that the attribute style has while a text is read, as in the reader. The Shell's policy refuses the attribute itself. */
const STYLE = 'data-fp-style'
const LINES = 'border:1px solid #767f88;padding:4px 8px;vertical-align:top'
const lined = (style: string) => /(^|[;\s])border(-(top|right|bottom|left))?\s*:[^;]*\b(solid|dashed|dotted|double)\b/i.test(style)
const styleOf = (element: Element) => element.getAttribute('style') ?? element.getAttribute(STYLE) ?? ''
const alignment = (element: Element) => {
  const value = (/(?:^|[;\s])text-align\s*:\s*(left|center|right)\b/i.exec(styleOf(element))?.[1] ?? element.getAttribute('align') ?? '').toLowerCase()
  return ['left', 'center', 'right'].includes(value) ? value : null
}
const span = (element: Element, name: string) => Math.max(1, Math.min(name === 'rowspan' ? QUOTED_ROWS : SPAN, Number.parseInt(element.getAttribute(name) ?? '', 10) || 1))

function cell(name: 'tableCell' | 'tableHeader', tag: 'td' | 'th') {
  return Node.create({
    name,
    content: 'block+',
    isolating: true,
    addAttributes: () => ({
      colspan: {default: 1, parseHTML: element => span(element, 'colspan'), renderHTML: a => a.colspan > 1 ? {colspan: a.colspan} : {}},
      rowspan: {default: 1, parseHTML: element => span(element, 'rowspan'), renderHTML: a => a.rowspan > 1 ? {rowspan: a.rowspan} : {}},
      // Widths are not kept: the text decides, in every mail program.
      colwidth: {default: null, parseHTML: () => null, rendered: false},
      align: {default: null, parseHTML: alignment, rendered: false},
      /** Whether lines are drawn. A table that only lays out a received message has none. */
      lines: {default: true, parseHTML: element => element.hasAttribute('data-lines') || lined(styleOf(element)), rendered: false},
      ...(tag === 'th' ? {scope: {default: 'col', parseHTML: (element: HTMLElement) => element.getAttribute('scope') === 'row' ? 'row' : 'col'}} : {}),
    }),
    parseHTML: () => [{tag}],
    renderHTML: ({node, HTMLAttributes}) => {
      const align = node.attrs.align ?? (tag === 'th' ? 'left' : null)
      const style = [node.attrs.lines ? LINES : '', align ? `text-align:${align}` : ''].filter(Boolean).join(';')
      return [tag, {...HTMLAttributes, ...(style ? {style} : {})}, 0]
    },
  })
}

const roles: Record<string, string> = {table: 'table', tableRow: 'row', tableCell: 'cell', tableHeader: 'header_cell'}

export const tables = [
  Node.create({
    name: 'table', group: 'block', content: 'tableRow+', isolating: true,
    parseHTML: () => [{tag: 'table'}],
    renderHTML: () => ['table', {style: 'border-collapse:collapse'}, ['tbody', 0]],
  }),
  Node.create({name: 'tableRow', content: '(tableCell | tableHeader)*', parseHTML: () => [{tag: 'tr'}], renderHTML: () => ['tr', 0]}),
  cell('tableCell', 'td'),
  cell('tableHeader', 'th'),
  Extension.create({
    name: 'tableEditing',
    extendNodeSchema: extension => roles[extension.name] ? {tableRole: roles[extension.name]} : {},
    addProseMirrorPlugins: () => [tableEditing()],
    addKeyboardShortcuts() {
      const step = (direction: 1 | -1) => () => goToNextCell(direction)(this.editor.state, this.editor.view.dispatch)
      const removeAll = () => {
        const {selection} = this.editor.state
        if (!(selection instanceof CellSelection) || !selection.isRowSelection() || !selection.isColSelection()) return false
        return deleteTable(this.editor.state, this.editor.view.dispatch)
      }
      // After the last cell and before the first, Tab leaves the text as it does everywhere else, so nobody is caught in a table.
      return {Tab: step(1), 'Shift-Tab': step(-1), Backspace: removeAll, Delete: removeAll}
    },
  }),
]

/** The table around a place, with its rows and columns. */
export function tableAt($pos: ResolvedPos): {node: Content; rows: number; columns: number} | undefined {
  for (let depth = $pos.depth; depth > 0; depth--) {
    const node = $pos.node(depth)
    if (node.type.name === 'table') { const map = TableMap.get(node); return {node, rows: map.height, columns: map.width} }
  }
  return undefined
}

/** Whether the first row is a header row. A header cell at the start of each row alone makes none. */
export const hasHeaderRow = (table: Content) => {
  let all = !!table.firstChild?.childCount
  table.firstChild?.forEach(cell => { all &&= cell.type.name === 'tableHeader' })
  return all
}

/** Makes the first row a header row, or an ordinary one in which a header column keeps its first cell. */
export function toggleHeaderRow(state: EditorState, dispatch?: (tr: Transaction) => void): boolean {
  if (!isInTable(state)) return false
  const {table, tableStart} = selectedRect(state)
  const on = !hasHeaderRow(table)
  let column = table.childCount > 1
  table.forEach((row, _, index) => { if (index && row.firstChild?.attrs.scope !== 'row') column = false })
  const tr = state.tr
  table.firstChild!.forEach((cell, offset, index) => {
    const type = on || (column && index === 0) ? 'tableHeader' : 'tableCell'
    tr.setNodeMarkup(tableStart + 1 + offset, state.schema.nodes[type], {...cell.attrs, scope: on ? 'col' : 'row'})
  })
  dispatch?.(tr)
  return true
}

/** Says of each header cell in the table around the cursor whether it stands for its column or its row, also after a row or column was added. */
export function withScopes(tr: Transaction): Transaction {
  const $from = tr.selection.$from
  for (let depth = $from.depth; depth > 0; depth--) {
    const table = $from.node(depth)
    if (table.type.name !== 'table') continue
    table.forEach((row, rowOffset, index) => {
      let all = row.childCount > 1 || index === 0
      row.forEach(cell => { all &&= cell.type.name === 'tableHeader' })
      const scope = all ? 'col' : 'row'
      row.forEach((cell, offset) => {
        if (cell.type.name === 'tableHeader' && cell.attrs.scope !== scope) tr.setNodeAttribute($from.start(depth) + rowOffset + 1 + offset, 'scope', scope)
      })
    })
    break
  }
  return tr
}

/** A row above the header row would leave the header in the middle. */
export const aboveHeader = (state: EditorState) => {
  if (!isInTable(state)) return false
  const {top, table} = selectedRect(state)
  return top === 0 && hasHeaderRow(table)
}

export function insertTable(editor: Editor, rows: number, columns: number, header: boolean) {
  const {schema, tr} = editor.state
  const row = (type: string) => schema.nodes.tableRow.create(null, Array.from({length: columns}, () => schema.nodes[type].createAndFill()!))
  const table = schema.nodes.table.create(null, Array.from({length: rows}, (_, n) => row(header && n === 0 ? 'tableHeader' : 'tableCell')))
  const at = tr.selection.from
  tr.replaceSelectionWith(table)
  let start: number | undefined
  tr.doc.nodesBetween(Math.max(0, at - 1), Math.min(tr.doc.content.size, at + table.nodeSize + 2), (node, pos) => {
    if (start === undefined && node.type === table.type && pos >= at - 1) start = pos
    return start === undefined
  })
  if (start !== undefined) tr.setSelection(TextSelection.near(tr.doc.resolve(start + 1)))
  editor.view.dispatch(tr.scrollIntoView())
  editor.view.focus()
}

/** The text of a cell without a paragraph around it: mail programs draw the space of a paragraph in every row. */
export function compact(html: string): string {
  return html.includes('<table') ? html.replace(/(<t[dh]\b[^>]*>)<p>((?:[^<]|<(?!\/?p>))*)<\/p>(?=<\/t[dh]>)/g, '$1$2') : html
}

/** Puts the text of a table in its place, one block for each cell. */
function unwrap(table: HTMLTableElement) {
  const block = table.ownerDocument.createElement('div')
  if (table.caption) block.append(...table.caption.childNodes)
  for (const row of [...table.rows]) for (const cell of [...row.cells]) {
    const text = table.ownerDocument.createElement('div')
    text.append(...cell.childNodes)
    block.append(text)
  }
  table.replaceWith(block)
}

type Place = {cell: HTMLTableCellElement; row: number; column: number; width: number; height: number}
/** The place of every cell, as the browser would lay it out. */
function places(rows: HTMLTableRowElement[]): Place[] {
  const taken: number[] = []
  const placed: Place[] = []
  rows.forEach((element, row) => {
    let column = 0
    for (const cell of element.cells) {
      while (taken[column] > row) column++
      const [width, height] = [column < WIDEST ? span(cell, 'colspan') : 1, Math.min(span(cell, 'rowspan'), rows.length - row)]
      for (let n = column; n < column + width; n++) taken[n] = row + height
      placed.push({cell, row, column, width, height})
      column += width
    }
  })
  return placed
}

/** Takes out the columns in which no cell starts, cuts spans at the edge and fills short rows, unless that makes more than `most` cells. */
function measure(table: HTMLTableElement, most: number): {rows: number; columns: number} {
  const rows = [...table.rows]
  const placed = places(rows)
  const order = [...new Set(placed.map(place => place.column))].sort((a, b) => a - b)
  const index = new Map(order.map((start, n) => [start, n]))
  for (const {cell, column, width, height} of placed) {
    let next = index.get(column)! + 1
    while (next < order.length && order[next] < column + width) next++
    cell.colSpan = next - index.get(column)!
    cell.rowSpan = height
  }
  // Cells that are missing go to the end of their row, as every program shows it. The editor could put them first.
  if (rows.length * order.length <= most) {
    const used = rows.map(() => 0)
    rows.forEach((row, y) => { for (const cell of row.cells) for (let n = y; n < y + cell.rowSpan; n++) used[n] += cell.colSpan })
    rows.forEach((row, y) => { for (let n = used[y]; n < order.length; n++) row.append(row.ownerDocument.createElement('td')) })
  }
  return {rows: rows.length, columns: order.length}
}

const hidden = (element: Element) => element.hasAttribute('hidden') || /display\s*:\s*none/i.test(styleOf(element))

/** Rows and columns that are hidden in a spreadsheet are on the clipboard too, and nobody would expect them in the message. Cells
 * that span them get shorter, so that every value stays in its row and column. A merged cell whose first row is hidden is still
 * seen in the spreadsheet, so it goes to the first row that is left. */
function dropHidden(table: HTMLTableElement) {
  const rows = [...table.rows]
  const placed = places(rows)
  const gone = rows.map(hidden)
  const columns = new Map<number, boolean>()
  for (const {cell, row, column, width} of placed) {
    if (!gone[row] && width === 1) columns.set(column, (columns.get(column) ?? true) && hidden(cell))
  }
  const end = placed.reduce((most, {column, width}) => Math.max(most, column + width), 0)
  let at = 0
  for (const element of table.querySelectorAll('col')) {
    if (at >= end) break
    const wide = span(element, 'span')
    if (hidden(element)) for (let n = at; n < Math.min(at + wide, end); n++) columns.set(n, true)
    at += wide
  }
  if (!gone.includes(true) && ![...columns.values()].includes(true) && !placed.some(({cell}) => hidden(cell))) return
  // How many rows and columns before each one stay.
  const above = [0]
  for (const row of gone) above.push(above[above.length - 1] + (row ? 0 : 1))
  const left = [0]
  for (let n = 0; n < end; n++) left.push(left[n] + (columns.get(n) ? 0 : 1))
  const kept: Place[][] = rows.map(() => [])
  for (const place of placed) {
    const {cell, row, column, width, height} = place
    const [wide, high] = [left[column + width] - left[column], above[row + height] - above[row]]
    if (!wide || !high) continue
    // A cell that is hidden by itself keeps its place, without its text.
    if (hidden(cell)) cell.replaceChildren()
    cell.colSpan = wide
    cell.rowSpan = high
    let target = row
    while (gone[target]) target++
    kept[target].push(place)
  }
  rows.forEach((row, n) => {
    if (gone[n]) row.remove()
    else row.replaceChildren(...kept[n].sort((a, b) => a.column - b.column).map(place => place.cell))
  })
}

/** Bold, italic, underline, line-through and alignment that office programs write as classes in a style sheet. */
function classStyles(page: DocumentFragment): Map<string, string> {
  const found = new Map<string, string>()
  for (const sheet of page.querySelectorAll('style')) {
    for (const [, name, style] of (sheet.textContent ?? '').slice(0, 200_000).matchAll(/\.([\w-]{1,64})\s*\{([^{}]{0,2000})\}/g)) found.set(name, style)
  }
  return found
}

function emphasize(cell: HTMLTableCellElement, classes: Map<string, string>) {
  const page = cell.ownerDocument
  for (const element of [cell, ...cell.querySelectorAll<HTMLElement>(`[${STYLE}], [class]`)]) {
    const style = [...element.classList].map(name => classes.get(name) ?? '').concat(styleOf(element)).join(';')
    const last = (property: string) => [...style.matchAll(new RegExp(`(?:^|[;\\s])${property}\\s*:\\s*([^;]*)`, 'gi'))].at(-1)?.[1].trim().toLowerCase() ?? ''
    const line = [...style.matchAll(/(?:^|[;\s])text-decoration(?:-line)?\s*:\s*([^;]*)/gi)].map(match => match[1].toLowerCase()).join(' ')
    const marks = [/^(bold|bolder|[6-9]00)\b/.test(last('font-weight')) && element.tagName !== 'TH' ? 'strong' : '', /^(italic|oblique)/.test(last('font-style')) ? 'em' : '',
      line.includes('underline') ? 'u' : '', line.includes('line-through') ? 's' : ''].filter(Boolean)
    if (element === cell) {
      const align = /^(left|center|right)\b/.exec(last('text-align'))?.[1] ?? alignment(cell)
      if (align) cell.setAttribute('align', align)
      cell.setAttribute('data-lines', '')
    }
    element.removeAttribute(STYLE)
    element.removeAttribute('class')
    if (!marks.length) continue
    // Emphasis goes around the text, not around paragraphs, which it could not contain.
    const texts: Text[] = []
    const walker = page.createTreeWalker(element, NodeFilter.SHOW_TEXT)
    while (walker.nextNode()) if (walker.currentNode.textContent?.trim()) texts.push(walker.currentNode as Text)
    for (const text of texts) for (const mark of marks) {
      const around = page.createElement(mark)
      text.replaceWith(around)
      around.append(text)
    }
  }
}

/** Renames the attributes style and on… inside of start tags. If this reads broken markup in another way than the browser, a
 * style is lost or the Shell's policy refuses the attribute; it protects nothing by itself. */
function inert(html: string): string {
  let out = ''
  let at = 0
  while (at < html.length) {
    const tag = html.indexOf('<', at)
    if (tag < 0) break
    out += html.slice(at, tag + 1)
    at = tag + 1
    if (!/[a-z]/i.test(html[at] ?? '')) continue
    while (at < html.length && html[at] !== '>') {
      const quote = html[at]
      if ((quote === '"' || quote === "'") && html[at - 1] === '=') {
        const end = html.indexOf(quote, at + 1)
        if (end < 0) return out + html.slice(at)
        out += html.slice(at, end + 1)
        at = end + 1
        continue
      }
      ATTRIBUTE.lastIndex = at
      const found = /[\s/"']/.test(html[at]) ? ATTRIBUTE.exec(html) : null
      if (found) { out += `${html[at]}data-fp-${found[1].toLowerCase()}`; at += found[0].length } else out += html[at++]
    }
  }
  return out + html.slice(at)
}
const ATTRIBUTE = /[\s/"'](style|on[a-z]{1,40})(?=[\s=/>])/iy

/** The content of a template belongs to a document that shows nothing, so nothing in it runs or is loaded. */
export function parse(html: string): DocumentFragment {
  const template = document.createElement('template')
  template.innerHTML = inert(html)
  return template.content
}
function write(page: DocumentFragment): string {
  const template = document.createElement('template')
  template.content.append(page)
  return template.innerHTML
}
/** Whether what is pasted has a table that is too large for a message, or more tables than one has room for. */
export function oversized(html: string): boolean {
  let cells = 0
  return /<table/i.test(html) && [...parse(html).querySelectorAll('table')].some(table => {
    if (table.rows.length > ROWS) return true
    if (table.querySelector('table')) return false
    const {rows, columns} = measure(table, 0)
    cells += rows * columns
    return columns > COLUMNS || cells > QUOTED_CELLS
  })
}

/** The tables of a stored draft or a quoted message, within what the editor can hold. */
export function readTables(html: string): DocumentFragment {
  const page = parse(html)
  let left = QUOTED_CELLS
  // From the inside out, so that a table that is taken apart holds only what was read already.
  for (const table of [...page.querySelectorAll('table')].reverse()) {
    const {rows, columns} = table.rows.length > QUOTED_ROWS ? {rows: 0, columns: 0} : measure(table, left)
    if (!rows || !columns || rows * columns > left) unwrap(table)
    else left -= rows * columns
  }
  return page
}

/** Pasted tables as plain data tables: lines, alignment, emphasis and header cells, and nothing else of their look. */
export function pasteTables(html: string): string {
  if (!/<table/i.test(html)) return html
  const page = parse(html)
  const classes = classStyles(page)
  for (const element of page.querySelectorAll('style, script, link, meta')) element.remove()
  let left = QUOTED_CELLS
  for (const table of [...page.querySelectorAll('table')].reverse()) {
    const apart = !!table.querySelector('table') || table.rows.length > ROWS
    if (!apart) dropHidden(table)
    else for (const element of table.querySelectorAll('tr, td, th')) if (hidden(element)) element.remove()
    const {rows, columns} = apart ? {rows: 0, columns: 0} : measure(table, left)
    // One cell is text, not a table.
    if (!rows || !columns || columns > COLUMNS || rows * columns > left || (rows === 1 && columns === 1)) { unwrap(table); continue }
    left -= rows * columns
    for (const row of [...table.rows]) {
      const heads = [...row.cells].every(cell => cell.tagName === 'TH')
      for (let cell of [...row.cells]) {
        if (cell.tagName === 'TD' && row.parentElement?.tagName === 'THEAD') {
          const head = table.ownerDocument.createElement('th')
          for (const {name, value} of cell.attributes) head.setAttribute(name, value)
          head.append(...cell.childNodes)
          cell.replaceWith(head)
          cell = head
        }
        if (cell.tagName === 'TH') cell.setAttribute('scope', heads || row.parentElement?.tagName === 'THEAD' ? 'col' : 'row')
        emphasize(cell, classes)
      }
    }
    if (table.caption) {
      const caption = table.ownerDocument.createElement('p')
      caption.append(...table.caption.childNodes)
      table.caption.remove()
      table.before(caption)
    }
  }
  return write(page)
}
