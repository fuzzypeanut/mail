/** A modal frame takes the focus, keeps Tab inside, closes with Escape and gives the focus back to the control that opened it. */
export function modal(frame: HTMLElement, onclose: () => void) {
  const opener = document.activeElement
  const stops = () => [...frame.querySelectorAll<HTMLElement>('button, input, select, textarea, a[href], summary, [tabindex="0"]')]
    .filter(element => !element.matches(':disabled') && element.getClientRects().length > 0)
  function keydown(event: KeyboardEvent) {
    if (event.key === 'Escape') {
      event.preventDefault()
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
  frame.tabIndex = -1
  frame.addEventListener('keydown', keydown)
  queueMicrotask(() => { if (!frame.contains(document.activeElement)) (stops()[0] ?? frame).focus() })
  return {
    destroy() {
      frame.removeEventListener('keydown', keydown)
      queueMicrotask(() => { if (document.activeElement === document.body && opener instanceof HTMLElement && opener.isConnected) opener.focus() })
    }
  }
}
