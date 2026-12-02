import { createContext, useContext, useEffect, useRef, useState, type ReactNode } from 'react'
import { ChevronRight } from 'lucide-react'

/** Table primitives, not a grid engine. Header band, row dividers and hover are plain CSS and never animate; the one animation is the
 * detail of the row being expanded (and it is off under reduced motion). */
type Compact = 'scroll' | 'hide' | undefined
const CompactContext = createContext<Compact>(undefined)

export function Table({ caption, 'aria-label': ariaLabel, compact, minWidth, children }: {
  caption?: string
  'aria-label'?: string
  /** scroll: the table keeps its width and the wrapper scrolls sideways. hide: under 760 px of table width, cells without `keep` are hidden. */
  compact?: 'scroll' | 'hide'
  minWidth?: number
  children: ReactNode
}) {
  const label = ariaLabel ?? caption
  const wrapRef = useRef<HTMLDivElement>(null)
  const [overflows, setOverflows] = useState(false)
  useEffect(() => {
    const el = wrapRef.current
    if (!el || compact !== 'scroll') return
    const measure = () => setOverflows(el.scrollWidth > el.clientWidth + 1)
    measure()
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    return () => ro.disconnect()
  }, [compact, minWidth, children])
  const scrollProps = compact === 'scroll' && overflows
    ? { role: 'region' as const, tabIndex: 0, 'aria-label': `${label ?? 'Table'}, scrolls sideways` }
    : {}
  return (
    <div ref={wrapRef} {...scrollProps}
      className={`@container rounded-[var(--radius)] border border-border bg-bg-card shadow-[var(--shadow-sm)] ${compact === 'scroll' ? 'overflow-x-auto' : 'overflow-hidden'}`}>
      <CompactContext.Provider value={compact}>
        <table aria-label={caption ? undefined : label} style={minWidth ? { minWidth } : undefined} className="w-full border-collapse text-left text-sm text-text-dim">
          {caption && <caption className="sr-only">{caption}</caption>}
          {children}
        </table>
      </CompactContext.Provider>
    </div>
  )
}

const HIDE = '@max-[760px]:hidden'

const NARROW_ONLY = '@min-[760px]:hidden'

/** `narrow` marks a column that exists only on a narrow table (the toggle column of an ExpandableRow with `narrowOnly`). */
export function TH({ align = 'left', keep, narrow, wrap, children, scope = 'col' }: { align?: 'left' | 'right'; keep?: boolean; narrow?: boolean; wrap?: boolean; children?: ReactNode; scope?: 'col' | 'row' }) {
  const compact = useContext(CompactContext)
  return (
    <th scope={scope} className={`bg-bg-subtle px-3.5 py-2.5 text-[0.8125rem] font-semibold ${wrap ? '' : 'whitespace-nowrap'} text-text-faint ${align === 'right' ? 'text-right' : 'text-left'} ${compact === 'hide' && !keep && !narrow ? HIDE : ''} ${narrow ? NARROW_ONLY : ''}`}>
      {children}
    </th>
  )
}

export function TD({ align = 'left', keep, num, children }: { align?: 'left' | 'right'; keep?: boolean; num?: boolean; children?: ReactNode }) {
  const compact = useContext(CompactContext)
  return (
    <td className={`px-3.5 py-3 align-top ${align === 'right' || num ? 'text-right' : 'text-left'} ${num ? 'tabular-nums' : ''} ${compact === 'hide' && !keep ? HIDE : ''}`}>
      {children}
    </td>
  )
}

export function TR({ selected, children }: { selected?: boolean; children: ReactNode }) {
  return <tr className={`border-t border-border-sub first:border-t-0 hover:bg-bg-subtle ${selected ? 'bg-accent-dim' : ''}`}>{children}</tr>
}

/** A full-width group heading inside a table body ("Access controls, CC6"). */
export function GroupRow({ colSpan, children }: { colSpan: number; children: ReactNode }) {
  return (
    <tr className="border-t border-border-sub bg-bg-subtle">
      <th scope="colgroup" colSpan={colSpan} className="px-3.5 py-2 text-left text-[0.8125rem] font-semibold text-text">{children}</th>
    </tr>
  )
}

/** A row with a detail that opens under it. The detail is mounted only while open (no hidden DOM). The first cell holds the toggle
 * (24 px, aria-expanded, aria-controls); `cells` are the remaining <TD>s and `detail` is the content of the full-width detail row. */
export function ExpandableRow({ id, expanded, onToggle, cells, detail, label, colSpan, narrowOnly }: {
  id: string
  expanded: boolean
  onToggle: () => void
  cells: ReactNode
  detail: ReactNode
  label: string
  colSpan: number
  /** The detail repeats columns that are hidden only on a narrow table: the toggle and the detail row exist only there (pair with `<TH narrow>`). */
  narrowOnly?: boolean
}) {
  const detailId = `${id}-detail`
  return (
    <>
      <tr id={id} className={`border-t border-border-sub first:border-t-0 hover:bg-bg-subtle ${expanded ? 'bg-bg-subtle' : ''}`}>
        <td className={`w-10 px-2 py-2.5 align-top ${narrowOnly ? NARROW_ONLY : ''}`}>
          <button type="button" aria-expanded={expanded} aria-controls={expanded ? detailId : undefined} aria-label={`Show details: ${label}`} onClick={onToggle}
            className="inline-flex h-6 w-6 items-center justify-center rounded text-text-faint hover:bg-bg-hover hover:text-text">
            <ChevronRight size={16} aria-hidden="true" className={`ocw-chevron ${expanded ? 'rotate-90' : ''}`} />
          </button>
        </td>
        {cells}
      </tr>
      {expanded && (
        <tr id={detailId} className={`bg-bg-subtle ${narrowOnly ? NARROW_ONLY : ''}`}>
          <td colSpan={colSpan} className="px-3.5 pb-4 pt-0">
            <div className="ocw-expand"><div className="ocw-expand-inner">{detail}</div></div>
          </td>
        </tr>
      )}
    </>
  )
}
