import { useRef, type ReactNode } from 'react'

/** A named group of toggle buttons (the Explorer's view switch). It is a group of buttons with aria-pressed, not a tablist.
 * Arrow keys, Home and End move focus; Enter or Space presses. */
export function Segmented<T extends string>({ label, value, options, onChange, nowrap }: {
  label: string
  value: T
  options: { value: T; label: ReactNode; count?: number; ariaLabel?: string }[]
  onChange: (v: T) => void
  /** One row that scrolls sideways instead of wrapping (a phone's time range). */
  nowrap?: boolean
}) {
  const ref = useRef<HTMLDivElement>(null)
  const onKeyDown = (e: React.KeyboardEvent) => {
    const els = Array.from(ref.current?.querySelectorAll<HTMLButtonElement>('button') ?? [])
    const at = els.indexOf(document.activeElement as HTMLButtonElement)
    if (at < 0) return
    let next = -1
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') next = (at + 1) % els.length
    else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') next = (at - 1 + els.length) % els.length
    else if (e.key === 'Home') next = 0
    else if (e.key === 'End') next = els.length - 1
    if (next < 0) return
    e.preventDefault()
    els[next].focus()
  }
  return (
    <div ref={ref} role="group" aria-label={label} onKeyDown={onKeyDown}
      className={`inline-flex ${nowrap ? 'max-w-full flex-nowrap overflow-x-auto' : 'flex-wrap'} items-center gap-0.5 rounded-[var(--radius)] border border-border-input bg-bg-card p-1`}>
      {options.map(o => {
        const on = o.value === value
        return (
          <button key={o.value} type="button" aria-label={o.ariaLabel} aria-pressed={on} onClick={() => onChange(o.value)}
            className={`inline-flex h-7 max-sm:h-11 items-center gap-1.5 rounded-[var(--radius-sm)] px-2.5 text-[0.8125rem] whitespace-nowrap ${
              on ? 'bg-accent-dim font-semibold text-accent-text' : 'text-text-dim hover:bg-bg-hover'}`}>
            {o.label}
            {o.count !== undefined && <span className="tabular-nums text-text-faint">{o.count}</span>}
          </button>
        )
      })}
    </div>
  )
}
