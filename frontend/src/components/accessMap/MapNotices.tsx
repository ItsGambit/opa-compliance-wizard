import { useState, type ReactNode } from 'react'
import { ChevronDown, ChevronUp } from 'lucide-react'

// The notice area above the Access map (5.62.2): every note about how to read THIS map in one compact card, one item per note, each item
// with its own action. On a phone it is one line ("3 notes about this map") with a button that opens the list, so the map starts high.
export interface Notice { id: string; testId: string; node: ReactNode; /** Shown open until the reader closes it (a note that changes how the figures read). */ openByDefault?: boolean }

export function MapNotices({ notices, compact }: { notices: Notice[]; compact: boolean }) {
  const [chosen, setChosen] = useState<boolean | null>(null)
  const open = chosen ?? notices.some(n => n.openByDefault)
  const setOpen = (f: (o: boolean) => boolean) => setChosen(f(open))
  if (notices.length === 0) return null
  // two or more notes are one line on every screen ("3 notes about this map", Show): the map starts where the reader's eyes are
  const collapsible = compact || notices.length >= 2
  const collapsed = collapsible && !open
  return (
    <section className="card p-0 text-xs border-warn/40 bg-warn/10" aria-label="Notes about this map" data-testid="map-notices">
      {collapsible && (
        <div className="flex items-center justify-between gap-2 px-3 py-1">
          <span className="font-semibold">{notices.length === 1 ? '1 note about this map' : `${notices.length} notes about this map`}</span>
          <button type="button" className="btn-secondary min-h-11 !text-xs" aria-expanded={open} aria-controls="amap-notices-list" onClick={() => setOpen(o => !o)}>
            {open ? <>Hide <ChevronUp size={14} aria-hidden="true" /></> : <>Show <ChevronDown size={14} aria-hidden="true" /></>}
          </button>
        </div>
      )}
      {!collapsed && (
        <ul id="amap-notices-list" className="m-0 p-0 list-none">
          {notices.map(n => <li key={n.id} data-testid={n.testId} className="flex flex-wrap items-center gap-x-3 gap-y-1.5 px-3 py-2 border-t border-warn/25 first:border-t-0">{n.node}</li>)}
        </ul>
      )}
    </section>
  )
}
