import { useRef } from 'react'

/** A tab strip following the ARIA tabs pattern: one tab stop (the selected tab), Left and Right (and Up and Down) move and select,
 * Home and End jump. Each tab's id is `${idBase}-tab-${value}`: the caller's `role="tabpanel"` (id = panelId) names itself by it. */
export function Tabs<T extends string>({ label, idBase, panelId, value, options, onChange }: {
  label: string
  idBase: string
  panelId: string
  value: T
  options: { value: T; label: string; count?: number }[]
  onChange: (v: T) => void
}) {
  const ref = useRef<HTMLDivElement>(null)
  const onKeyDown = (e: React.KeyboardEvent) => {
    const at = options.findIndex(o => o.value === value)
    let next = -1
    if (e.key === 'ArrowRight' || e.key === 'ArrowDown') next = (at + 1) % options.length
    else if (e.key === 'ArrowLeft' || e.key === 'ArrowUp') next = (at - 1 + options.length) % options.length
    else if (e.key === 'Home') next = 0
    else if (e.key === 'End') next = options.length - 1
    if (next < 0) return
    e.preventDefault()
    onChange(options[next].value)
    ref.current?.querySelectorAll<HTMLButtonElement>('[role="tab"]')[next]?.focus()
  }
  return (
    <div ref={ref} role="tablist" aria-label={label} onKeyDown={onKeyDown} className="flex flex-wrap gap-x-1 border-b border-border">
      {options.map(o => {
        const on = o.value === value
        return (
          <button key={o.value} type="button" role="tab" id={`${idBase}-tab-${o.value}`} aria-selected={on} aria-controls={panelId} tabIndex={on ? 0 : -1}
            onClick={() => onChange(o.value)}
            className={`-mb-px inline-flex min-h-9 items-center gap-1.5 border-b-2 px-3 text-[0.8125rem] whitespace-nowrap ${
              on ? 'border-accent font-semibold text-accent-text' : 'border-transparent text-text-dim hover:bg-bg-hover'}`}>
            {o.label}
            {o.count !== undefined && <span className="tabular-nums text-text-faint">{o.count}</span>}
          </button>
        )
      })}
    </div>
  )
}
