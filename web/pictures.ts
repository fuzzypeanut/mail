// Pictures in the text of a draft. A picture is an attachment of the draft, and the text refers to it by its content id. Only
// pictures of this draft can stand in the text, so nothing in it is ever loaded from another address.
import {mergeAttributes, Node} from '@tiptap/core'
import type {Node as Content} from '@tiptap/pm/model'
import {NodeSelection, type EditorState} from '@tiptap/pm/state'
import {parse} from './tables'

export const TYPES = ['image/png', 'image/jpeg', 'image/gif', 'image/webp']
/** Characters of the alternative text. */
export const ALTERNATIVE = 500
/** How wide a picture is shown, so that a large one is not wider than a message. */
const WIDTH = 640
/** The name of the content id while the text is in the editor: a browser would try to load the address in src. */
const ID = 'data-fp-cid'

export type Pictures = {
  /** Whether this draft has the picture. */
  has: (cid: string) => boolean
  load: (cid: string) => Promise<Blob>
  /** Makes a picture of the draft. Undefined if that failed; the composer has told the member then. */
  add: (file: File) => Promise<string | undefined>
  /** The message is not sent while this goes on. */
  busy: <T>(work: Promise<T>) => Promise<T>
  /** The text was loaded again while the picture was added, so it is an attachment only. The composer tells the member. */
  unplaced: (name: string) => void
}
type Attributes = {cid: string; alt: string; width: number | null; height: number | null}

const idOf = (element: Element) => element.getAttribute(ID) ?? /^cid:(.+)$/.exec(element.getAttribute('src') ?? '')?.[1] ?? ''
const pixels = (name: string) => (element: Element) => {
  const value = element.getAttribute(name) ?? ''
  return /^[1-9]\d{0,3}$/.test(value) ? Number(value) : null
}

/** The size at which a picture is shown. */
export function shown(width: number, height: number): {width: number; height: number} {
  const scale = Math.min(1, WIDTH / width)
  return {width: Math.max(1, Math.round(width * scale)), height: Math.max(1, Math.min(9999, Math.round(height * scale)))}
}

export const picture = (pictures: Pictures) => Node.create({
  name: 'picture',
  group: 'inline',
  inline: true,
  atom: true,
  selectable: true,
  addAttributes: () => ({
    cid: {default: '', parseHTML: idOf, renderHTML: a => ({[ID]: a.cid})},
    alt: {default: '', parseHTML: element => (element.getAttribute('alt') ?? '').slice(0, ALTERNATIVE), renderHTML: a => ({alt: a.alt})},
    width: {default: null, parseHTML: pixels('width')},
    height: {default: null, parseHTML: pixels('height')},
  }),
  parseHTML: () => [{tag: 'img', getAttrs: element => pictures.has(idOf(element)) ? null : false}],
  renderHTML: ({HTMLAttributes}) => ['img', mergeAttributes(HTMLAttributes)],
  renderText: ({node}) => node.attrs.alt,
  addNodeView: () => ({node}) => {
    const dom = document.createElement('span')
    dom.className = 'mail-picture'
    const canvas = document.createElement('canvas')
    canvas.className = 'pending'
    canvas.setAttribute('role', 'img')
    dom.append(canvas)
    let gone = false
    let state = ''
    let alt = ''
    const name = () => canvas.setAttribute('aria-label', [alt || 'Picture without alternative text', state].filter(Boolean).join('. '))
    const update = (next: Content) => {
      if (next.type !== node.type || next.attrs.cid !== node.attrs.cid) return false
      alt = next.attrs.alt
      name()
      return true
    }
    update(node)
    const {width, height} = node.attrs as Attributes
    canvas.width = width ?? 160
    canvas.height = height ?? 90
    // The reader draws pictures in the same way: the bytes, also those of a forwarded message, are only ever decoded as pixels.
    pictures.load(node.attrs.cid).then(blob => createImageBitmap(new Blob([blob]))).then(bitmap => {
      if (!gone) {
        const natural = shown(bitmap.width, bitmap.height)
        canvas.width = Math.min(width ?? (height ? Math.round(bitmap.width * height / bitmap.height) : natural.width), 4000) || 1
        canvas.height = Math.min(height ?? Math.round(bitmap.height * canvas.width / bitmap.width), 8000) || 1
        canvas.getContext('2d')?.drawImage(bitmap, 0, 0, canvas.width, canvas.height)
        canvas.classList.remove('pending')
      }
      bitmap.close()
    }).catch(() => { state = 'This picture can’t be shown'; dom.classList.add('failed'); dom.title = state; name() })
    return {dom, update, ignoreMutation: () => true, destroy: () => { gone = true }}
  },
})

/** The text as it is stored, where a picture has its address. */
export function addressed(html: string): string {
  return html.includes(`<img ${ID}="`) ? html.replace(/<img data-fp-cid="([^"]*)"/g, '<img src="cid:$1"') : html
}

/** The picture that is selected, or that stands beside the cursor. */
export function pictureAt({selection}: EditorState): {node: Content; pos: number} | undefined {
  if (selection instanceof NodeSelection) return selection.node.type.name === 'picture' ? {node: selection.node, pos: selection.from} : undefined
  const {$from: {nodeBefore, nodeAfter, pos}, empty} = selection
  if (!empty) return undefined
  if (nodeBefore?.type.name === 'picture') return {node: nodeBefore, pos: pos - nodeBefore.nodeSize}
  return nodeAfter?.type.name === 'picture' ? {node: nodeAfter, pos} : undefined
}

/** Where the text shows a picture that this draft does not have any more. */
export function missingPicture({doc}: EditorState, pictures: Pictures): number | undefined {
  let found: number | undefined
  doc.descendants((node, pos) => { if (found === undefined && node.type.name === 'picture' && !pictures.has(node.attrs.cid)) found = pos })
  return found
}

/** What HTML has: whether there is text or a table, and how many images are not pictures of this draft. */
export function imagesIn(html: string, pictures: Pictures): {text: boolean; foreign: number} {
  if (!/<(img|svg|picture|v:imagedata)\b/i.test(html)) return {text: !!html, foreign: 0}
  const page = parse(html)
  for (const element of page.querySelectorAll('style, script, title')) element.remove()
  return {text: !!page.textContent?.trim() || !!page.querySelector('table'),
    foreign: [...page.querySelectorAll('img, svg')].filter(image => !image.parentElement?.closest('svg') && !pictures.has(idOf(image))).length}
}
