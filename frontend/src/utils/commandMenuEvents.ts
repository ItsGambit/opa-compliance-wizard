// Small helpers shared by the command menu's host and the top bar (kept out of component files so they hot-reload cleanly).

export const OPEN_EVENT = 'opa:open-command-menu'

/** The top-bar search button calls this; the host listens. */
export function openCommandMenu() { window.dispatchEvent(new Event(OPEN_EVENT)) }

/** True while the person is typing (or would be): the shortcut must not steal a key from a field. */
export function isTypingTarget(t: EventTarget | null): boolean {
  if (!(t instanceof HTMLElement)) return false
  if (t.isContentEditable || t.closest('[contenteditable=""], [contenteditable="true"]')) return true
  const tag = t.tagName
  if (tag === 'INPUT' || tag === 'TEXTAREA' || tag === 'SELECT') return true
  const role = t.getAttribute('role')
  return role === 'textbox' || role === 'combobox' || role === 'searchbox'
}

