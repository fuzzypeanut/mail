import {mount as mountComponent, unmount} from 'svelte'
import Mail from './Mail.svelte'
import type {Context} from './types'

declare const mailStyles: string

export async function mount(target: HTMLElement, context: Context) {
  const stylesheet = new CSSStyleSheet()
  stylesheet.replaceSync(mailStyles)
  const document = target.ownerDocument
  const detach = () => {
    document.adoptedStyleSheets = document.adoptedStyleSheets.filter(sheet => sheet !== stylesheet)
  }
  document.adoptedStyleSheets = [...document.adoptedStyleSheets, stylesheet]
  try {
    const instance = mountComponent(Mail, {target, props:{context}})
    return {async unmount() { try { await unmount(instance) } finally { detach() } }}
  } catch (error) {
    detach()
    throw error
  }
}
