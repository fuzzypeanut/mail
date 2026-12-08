<script lang="ts" module>
  // The reader stylesheet lives inside the shadow root. Email HTML is designed for a light page, so HTML
  // messages render on paper; plain text follows the workspace theme.
  let sheet: CSSStyleSheet | undefined
  function readerSheet(): CSSStyleSheet {
    if (sheet) return sheet
    sheet = new CSSStyleSheet()
    sheet.replaceSync(`
      :host { display:block; contain:content; overflow:auto; max-width:100%; }
      .paper { background:#fff; color:#1b1f23; padding:1rem 1.15rem; border-radius:.35rem; font:15px/1.5 system-ui,sans-serif;
        overflow-wrap:anywhere; position:relative; }
      .paper img, .paper canvas, .paper table { max-width:100% !important; height:auto; }
      .paper a { color:#0b57a4; }
      .paper blockquote { margin:.5rem 0 .5rem .25rem; padding-left:.75rem; border-left:3px solid #c8d1d8; color:#3d4a55; }
      pre.text { white-space:pre-wrap; font:15px/1.55 system-ui,sans-serif; margin:0; color:inherit; tab-size:4;
        overflow-wrap:anywhere; }
      canvas.pending { background:repeating-linear-gradient(45deg,#eef1f4 0 8px,#f7f9fa 8px 16px); }
    `)
    return sheet
  }
</script>

<script lang="ts">
  import {base64ToBytes} from './api'
  import type {Body} from './types'

  let {body, plain = false, showRemote = false, loadAttachment, loadRemote, onmailto}: {
    body: Body
    plain?: boolean
    showRemote?: boolean
    loadAttachment: (index: number) => Promise<Uint8Array>
    loadRemote: (image: number) => Promise<{contentType: string; data: string}>
    onmailto: (address: string) => void
  } = $props()
  let host = $state<HTMLDivElement>()

  async function paint(canvas: HTMLCanvasElement, bytes: Uint8Array, type?: string, cancelled?: () => boolean) {
    const bitmap = await createImageBitmap(new Blob([bytes as BlobPart], type ? {type} : undefined))
    if (cancelled?.()) { bitmap.close(); return }
    const widthAttr = Number(canvas.dataset.width) || 0
    const heightAttr = Number(canvas.dataset.height) || 0
    const width = widthAttr || bitmap.width
    const height = heightAttr || (widthAttr ? Math.round(bitmap.height * widthAttr / bitmap.width) : bitmap.height)
    canvas.width = Math.max(1, Math.min(width, 4000))
    canvas.height = Math.max(1, Math.min(height, 8000))
    canvas.getContext('2d')?.drawImage(bitmap, 0, 0, canvas.width, canvas.height)
    canvas.classList.remove('pending')
    bitmap.close()
  }

  $effect(() => {
    if (!host) return
    const root = host.shadowRoot ?? host.attachShadow({mode: 'open'})
    root.adoptedStyleSheets = [readerSheet()]
    root.replaceChildren()
    let cancelled = false
    const isCancelled = () => cancelled
    const container = document.createElement('div')
    if (plain || !body.html) {
      const pre = document.createElement('pre')
      pre.className = 'text'
      pre.textContent = body.text
      container.append(pre)
      root.append(container)
      return () => { cancelled = true }
    }
    container.className = 'paper'
    // The fragment is sanitized by the Mail service. Parsing in an inert template runs nothing, and the
    // Shell CSP forbids inline script regardless.
    const template = document.createElement('template')
    template.innerHTML = body.html
    container.append(document.importNode(template.content, true))
    root.append(container)
    for (const element of container.querySelectorAll<HTMLElement>('[data-fp-style]')) {
      element.style.cssText = element.dataset.fpStyle ?? ''
      element.removeAttribute('data-fp-style')
    }
    const remoteLoads: Promise<void>[] = []
    for (const image of container.querySelectorAll<HTMLImageElement>('img[data-fp-image]')) {
      const index = Number(image.dataset.fpImage)
      const info = body.images[index]
      const canvas = document.createElement('canvas')
      canvas.className = 'pending'
      canvas.setAttribute('role', 'img')
      canvas.setAttribute('aria-label', image.alt || 'Image')
      canvas.dataset.width = image.getAttribute('width') ?? ''
      canvas.dataset.height = image.getAttribute('height') ?? ''
      canvas.width = Number(canvas.dataset.width) || 1
      canvas.height = Number(canvas.dataset.height) || 1
      image.replaceWith(canvas)
      if (info?.source === 'inline' && info.attachment !== undefined) {
        loadAttachment(info.attachment).then(bytes => paint(canvas, bytes, undefined, isCancelled)).catch(() => {})
      } else if (info?.source === 'remote' && showRemote) {
        remoteLoads.push(loadRemote(index).then(r => paint(canvas, base64ToBytes(r.data), r.contentType, isCancelled)).catch(() => {}))
      }
    }
    container.addEventListener('click', event => {
      const anchor = (event.target as Element).closest?.('a')
      const href = anchor?.getAttribute('href') ?? ''
      if (href.toLowerCase().startsWith('mailto:')) {
        event.preventDefault()
        onmailto(decodeURIComponent(href.slice(7).split('?')[0]))
      }
    })
    return () => { cancelled = true }
  })
</script>

<div class="mail-body" bind:this={host}></div>
