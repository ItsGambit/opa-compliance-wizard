import type { MapNode } from '../../types/accessMap'
import { KIND_LABEL, resultSub } from '../../utils/accessMapText'

// The combobox behaviour of the Access map's two searches (5.62.2, QA M7): the input keeps the focus, Down and Up move an active option
// (named by aria-activedescendant), Enter picks it and Escape closes the list. Options are plain role=option rows, not buttons inside them.

/** The letters the person typed, marked in the name (each word of the query, any case). The mark is a style, never the only cue: the text is unchanged. */
function Marked({ text, query }: { text: string; query?: string }) {
  const words = (query ?? '').trim().split(/\s+/).filter(w => w.length >= 2).map(w => w.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))
  if (!words.length) return <>{text}</>
  const parts = text.split(new RegExp(`(${words.join('|')})`, 'ig'))
  return <>{parts.map((p, i) => (i % 2 === 1 ? <mark key={i} className="amap-mark">{p}</mark> : <span key={i}>{p}</span>))}</>
}

export function ComboList({ id, label, items, active, onPick, empty, problem, className, showKind, testId, more, query, hint }: {
  /** The text typed, to mark in each name. */
  query?: string
  /** The keys, said once under the list. */
  hint?: string
  testId?: string
  id: string; label: string; items: MapNode[]; active: number; onPick: (n: MapNode) => void
  /** What to say when nothing matched. */
  empty: string
  /** A failed or rebuilding search says so here, instead of "no match". */
  problem?: string | null
  className?: string
  showKind?: boolean
  /** The server says more than 25 matched. */
  more?: boolean
}) {
  return (
    <ul id={id} data-testid={testId} role="listbox" aria-label={label} className={className}>
      {problem && <li role="presentation" className="px-2 py-1.5 text-sm text-loss">{problem}</li>}
      {!problem && items.length === 0 && <li role="presentation" className="px-2 py-1.5 text-sm text-text-dim">{empty}</li>}
      {items.map((r, i) => (
        <li key={r.key} id={`${id}-opt-${i}`} role="option" aria-selected={i === active} tabIndex={-1}
          className={`cursor-pointer px-2 py-1.5 rounded ${i === active ? 'bg-bg-hover outline outline-2 -outline-offset-2 outline-[var(--color-focus)]' : 'hover:bg-bg-hover'}`}
          onMouseDown={e => e.preventDefault()} onClick={() => onPick(r)}>
          {showKind && <span className="text-xs text-text-faint mr-2">{KIND_LABEL[r.kind]}</span>}<Marked text={r.label} query={query} /><span className="block text-xs text-text-faint">{showKind ? resultSub(r).replace(new RegExp(`^${KIND_LABEL[r.kind]}(, | · |$)`, 'i'), '') || '\u00a0' : resultSub(r)}</span>
        </li>
      ))}
      {(more || items.length >= 25) && <li role="presentation" className="px-2 py-1.5 text-xs text-text-faint">Showing the first 25. Type more letters to narrow it down.</li>}
      {hint && items.length > 0 && <li role="presentation" className="px-2 py-1 text-xs text-text-faint border-t border-border-sub">{hint}</li>}
    </ul>
  )
}
