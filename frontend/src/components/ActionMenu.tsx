import { useCallback, useEffect, useId, useLayoutEffect, useRef, useState, type ReactNode } from 'react'
import { ChevronDown } from 'lucide-react'

export interface ActionMenuItem {
  key: string
  label: string
  /** "menuitemradio" for a choice among several (paper size); the checked one says so to a screen reader. */
  kind?: 'item' | 'radio'
  checked?: boolean
  disabled?: boolean
  /** Draws a divider before this item. */
  separated?: boolean
  /** A link item (Log out): rendered as an <a role="menuitem"> so it is a real navigation. */
  href?: string
  onSelect: () => void
}

interface Props {
  label: string
  items: ActionMenuItem[]
  /** Accessible name of the menu itself. */
  menuLabel?: string
  /** 5.56.0: replaces the text label inside the button (the top bar's environment picker shows a health dot and the name). */
  buttonContent?: ReactNode
  /** Accessible name of the button when buttonContent is not plain text. */
  buttonLabel?: string
  buttonClassName?: string
  /** Which edge the menu lines up with. */
  align?: 'left' | 'right'
  /** Plain text shown above the items (the account menu names who is signed in). Not an item. */
  menuHeader?: ReactNode
  hideChevron?: boolean
  /** Gives the caller the menu's button (to return focus to it from something the menu opened, such as a dialog). */
  triggerRef?: React.MutableRefObject<HTMLButtonElement | null>
}

/** A menu button (the Overview's "Export…"): a real menu for a keyboard and a screen reader. Opening focuses the first item; Up, Down,
 * Home and End move; Escape closes and returns focus to the button; Tab and a click outside close; choosing returns focus to the button. */
export function ActionMenu({ label, items, menuLabel, buttonContent, buttonLabel, buttonClassName, align = 'right', menuHeader, hideChevron, triggerRef }: Props) {
  const [open, setOpen] = useState(false)
  const buttonRef = useRef<HTMLButtonElement>(null)
  const menuRef = useRef<HTMLDivElement>(null)
  const wrapRef = useRef<HTMLDivElement>(null)
  const menuId = useId()
  // Collision: if the menu would leave the screen on its preferred side it opens on the other (a "More actions" button at the left of a phone header).
  const [flip, setFlip] = useState(false)
  const list = () => Array.from(menuRef.current?.querySelectorAll<HTMLElement>('[role^="menuitem"]') ?? [])
  const close = useCallback((returnFocus: boolean) => { setOpen(false); if (returnFocus) buttonRef.current?.focus() }, [])

  useLayoutEffect(() => {
    if (!open) { setFlip(false); return }
    const r = menuRef.current?.getBoundingClientRect()
    if (!r || r.width === 0) return
    const vw = document.documentElement.clientWidth || window.innerWidth
    if (r.left < 8 || r.right > vw - 8) setFlip(f => !f)
  }, [open])

  useEffect(() => {
    if (!open) return
    const first = list().find(i => i.getAttribute('aria-disabled') !== 'true') ?? list()[0]
    first?.focus()
    const onDown = (e: MouseEvent) => { if (wrapRef.current && !wrapRef.current.contains(e.target as Node)) setOpen(false) }
    document.addEventListener('mousedown', onDown)
    return () => document.removeEventListener('mousedown', onDown)
  }, [open])

  const onKey = (e: React.KeyboardEvent) => {
    const els = list()
    const at = els.indexOf(document.activeElement as HTMLElement)
    const go = (i: number) => { e.preventDefault(); els[(i + els.length) % els.length]?.focus() }
    if (e.key === 'ArrowDown') go(at + 1)
    else if (e.key === 'ArrowUp') go(at <= 0 ? els.length - 1 : at - 1)
    else if (e.key === 'Home') go(0)
    else if (e.key === 'End') go(els.length - 1)
    else if (e.key === 'Escape') { e.preventDefault(); close(true) }
    else if (e.key === 'Tab') setOpen(false)
  }

  return (
    <div className="relative inline-flex" ref={wrapRef}>
      <button ref={el => { buttonRef.current = el; if (triggerRef) triggerRef.current = el }} type="button" className={buttonClassName ?? 'btn-secondary'} aria-label={buttonLabel} aria-haspopup="menu" aria-expanded={open} aria-controls={open ? menuId : undefined}
        onClick={() => setOpen(o => !o)} onKeyDown={e => { if (e.key === 'ArrowDown' && !open) { e.preventDefault(); setOpen(true) } }}>
        {buttonContent ?? label}{!hideChevron && <ChevronDown size={14} aria-hidden="true" />}
      </button>
      {open && (
        <div id={menuId} ref={menuRef} role="menu" aria-label={menuLabel ?? label} onKeyDown={onKey}
          className={`absolute ${(align === 'right') !== flip ? 'right-0' : 'left-0'} top-full mt-1 z-30 min-w-[13rem] max-w-[calc(100vw-1rem)] bg-bg-elevated border border-border rounded-lg shadow-[var(--shadow-xl)] p-1.5 flex flex-col gap-0.5`}>
          {menuHeader && <div className="px-2.5 py-1.5 text-xs text-text-faint">{menuHeader}</div>}
          {items.map(item => {
            const cls = 'text-left text-[0.8125rem] px-2.5 py-1.5 rounded-md text-text hover:bg-bg-hover aria-disabled:opacity-55 aria-disabled:cursor-not-allowed flex items-center justify-between gap-3'
            return (
              <div key={item.key} className="contents">
                {item.separated && <hr className="border-0 border-t border-border-sub my-1" />}
                {item.href ? (
                  <a role="menuitem" tabIndex={-1} href={item.href} className={cls} onClick={() => { setOpen(false); item.onSelect() }}><span>{item.label}</span></a>
                ) : (
                  <button type="button" tabIndex={-1} role={item.kind === 'radio' ? 'menuitemradio' : 'menuitem'} aria-checked={item.kind === 'radio' ? !!item.checked : undefined}
                    aria-disabled={!!item.disabled}
                    onClick={() => { if (item.disabled) return; setOpen(false); item.onSelect(); buttonRef.current?.focus() }}
                    className={cls}>
                    <span>{item.label}</span>{item.kind === 'radio' && item.checked && <span aria-hidden="true">✓</span>}
                  </button>
                )}
              </div>
            )
          })}
        </div>
      )}
    </div>
  )
}
