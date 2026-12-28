/** When a control disappears with the focus, its opener takes the focus, or the message list when the opener is gone too. */
export function restore(opener?: Element | null) {
  if (document.activeElement !== document.body) return
  if (opener instanceof HTMLElement && opener.isConnected) opener.focus()
  if (document.activeElement === document.body) document.querySelector<HTMLElement>('.mail-list')?.focus({preventScroll: true})
}
/** For a group of controls that disappears when its work is done, such as the toolbar of the selected messages. */
export function returnsFocus(_: HTMLElement) {
  return {destroy: () => queueMicrotask(() => restore())}
}
/** A modal frame takes the focus, keeps Tab inside, closes with Escape and gives the focus back to the control that opened it. */
export function modal(frame: HTMLElement, onclose: () => void) {
  const opener = document.activeElement
  const stops = () => [...frame.querySelectorAll<HTMLElement>('button, input, select, textarea, a[href], summary, [tabindex="0"]')]
    .filter(element => !element.matches(':disabled') && element.getClientRects().length > 0)
  function keydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault()
      // The window below, such as Compose, closes with Escape too.
      event.stopPropagation()
      onclose()
    }
    if (event.key !== 'Tab') return
    const all = stops()
    const [from, to] = event.shiftKey ? [all[0], all.at(-1)] : [all.at(-1), all[0]]
    if (to && (document.activeElement === from || document.activeElement === frame)) {
      event.preventDefault()
      to.focus()
    }
  }
  // Opening a folder in the file picker replaces the button that had the focus.
  const changes = new MutationObserver(() => { if (document.activeElement === document.body) frame.focus() })
  frame.tabIndex = -1
  frame.addEventListener('keydown', keydown)
  changes.observe(frame, {childList: true, subtree: true})
  queueMicrotask(() => { if (!frame.contains(document.activeElement)) (stops()[0] ?? frame).focus() })
  return {
    destroy() {
      changes.disconnect()
      frame.removeEventListener('keydown', keydown)
      queueMicrotask(() => restore(opener))
    }
  }
}
