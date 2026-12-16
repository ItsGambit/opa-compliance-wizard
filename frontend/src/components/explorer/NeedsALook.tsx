import { FILTER_NEVER, FILTER_NOT_IN_EFFECT, FILTER_NOT_NAMED, FILTER_RISK, type GrantsExplorer } from './useGrantsExplorer'

interface Chip { id: string; label: string; count: number | null; reason?: string }

/** "Needs a look": four toggles that narrow the list to what a reviewer checks first. The count is in the name. A chip with nothing behind it
 * is a static, dimmed span (not a button, out of the tab order); a count that is not known yet is never shown as 0: the chip stays static and
 * says why, in its accessible name and its tooltip. */
export function NeedsALook({ ex }: { ex: GrantsExplorer }) {
  const n = ex.needs
  const neverReason = n.neverState === 'loading' ? 'Loading last-used data…' : n.neverState === 'error' ? 'Last-used data could not be read' : undefined
  const chips: Chip[] = [
    { id: FILTER_RISK, label: 'No MFA or approval', count: n.risk },
    ...(n.neverState === 'none' ? [] : [{ id: FILTER_NEVER, label: 'Not used up to last sync', count: n.never, reason: neverReason }]),
    { id: FILTER_NOT_NAMED, label: 'Not named', count: n.notNamed },
    { id: FILTER_NOT_IN_EFFECT, label: 'Rows not in effect', count: n.notInEffect },
  ]
  const shown = ex.visible.length
  const named = ex.visible.filter(v => !v.resource.notNamed).length
  return (
    <div className="xp-needs">
      <div role="group" aria-label="Needs a look" className="xp-needs-chips">
        {chips.map(c => {
          const text = c.count === null ? c.label : `${c.label} ${c.count}`
          if (c.count === null || c.count === 0) {
            const why = c.reason ?? 'None in this person\'s list'
            return <span key={c.id} className="xp-need" data-static="true" aria-disabled="true" title={why} aria-label={`${text}: ${why}`}>{text}</span>
          }
          const on = ex.active.has(c.id)
          return <button key={c.id} type="button" className="xp-need" aria-pressed={on} onClick={() => ex.toggleFilter(c.id)}>{text}</button>
        })}
      </div>
      <p className="xp-note" role="status">{ex.filtering ? `Showing ${shown} of ${ex.total} rows (${named} named, ${shown - named} not named)` : ''}</p>
    </div>
  )
}
