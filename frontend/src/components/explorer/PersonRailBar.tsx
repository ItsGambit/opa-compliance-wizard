import { useRef, useState, type ReactNode } from 'react'
import { ChevronDown } from 'lucide-react'

interface Props {
  personName: string | null
  userCount: number
  /** The full rail (search, status chips, saved views, the list), shown in a panel under the bar. `close` is called when a person is picked. */
  children: (close: () => void) => ReactNode
}

/** The person rail collapsed to a bar under 1120 px: "<Person> · change person (<n> users)". It opens the full rail in a panel; Esc closes it
 * and gives focus back to the bar. */
export function PersonRailBar({ personName, userCount, children }: Props) {
  const [open, setOpen] = useState(false)
  const btn = useRef<HTMLButtonElement>(null)
  const close = () => { setOpen(false); btn.current?.focus() }
  const users = `${userCount.toLocaleString()} user${userCount === 1 ? '' : 's'}`
  return (
    <div className="xp-railbar" onKeyDown={e => { if (e.key === 'Escape' && open) { e.stopPropagation(); close() } }}>
      <button ref={btn} type="button" className="xp-railbar-btn" aria-expanded={open} aria-controls="xp-railbar-panel" onClick={() => setOpen(o => !o)}>
        <span>{personName ?? 'No person selected'} · change person ({users})</span>
        <ChevronDown size={14} aria-hidden="true" />
      </button>
      {open && <div id="xp-railbar-panel" className="xp-railbar-panel" role="region" aria-label="Choose a person">{children(close)}</div>}
    </div>
  )
}
