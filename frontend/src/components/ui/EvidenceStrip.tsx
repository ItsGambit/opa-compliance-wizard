import type { CSSProperties, ReactNode } from 'react'
import { Sparkline } from './Sparkline'

export interface StripCell {
  key: string
  label: string
  value: ReactNode
  unit?: string
  evidence?: ReactNode
  /** flag = the "bad" colour on the value; used only for the counts that need attention ("hold both", "left Okta"). */
  tone?: 'default' | 'flag' | 'warn'
  /** When set, the value is a button that opens the list behind the number; openLabel is its accessible name. */
  onOpen?: () => void
  openLabel?: string
  spark?: (number | null)[]
  sparkLabel?: string
  /** A figure that cannot be shown says so in plain text ("Not readable with this token"), not in 30 px type. */
  na?: boolean
  /** Takes a whole row below the single-row width, so a total that leads the band sits above an even grid of the rest (no cell is left alone on the last row). */
  lead?: boolean
}

/** The last cell takes the rest of its row at each width, so a count that does not fill the grid leaves no empty box (7 cells in 3 columns). */
function lastSpan(count: number): string {
  const two = count % 2 === 1 ? 'col-span-2' : ''
  const r = count % 3
  const three = r === 1 ? '@min-[760px]:col-span-3' : r === 2 ? '@min-[760px]:col-span-2' : '@min-[760px]:col-span-1'
  return `${two} ${three} @min-[1040px]:col-span-1`
}

const VALUE_TONE = { default: 'text-text', flag: 'text-loss', warn: 'text-warn' } as const

/** One band of figures, each with the sentence that backs it. The layout follows the strip's own width (a container query, because the
 * sidebar takes width): one row at 1040 px and up (the app's content area is about 1130 px wide at a 1440 px window, so the strip is one band there, as in the mock-up), the intro on its own row with three cells per row below that, two per row under 760 px. */
export function EvidenceStrip({ cells, intro, ...rest }: {
  'aria-label': string
  intro?: { title: string; body: ReactNode; when?: ReactNode }
  cells: StripCell[]
}) {
  const n = cells.length + (intro ? 1 : 0)
  return (
    <section aria-label={rest['aria-label']} className="card @container overflow-hidden" style={{ '--strip-cols': intro ? `minmax(0,1.25fr) repeat(${n - 1},minmax(0,1fr))` : `repeat(${n},minmax(0,1fr))` } as CSSProperties}>
      <div className="-mb-px -mr-px grid grid-cols-2 @min-[760px]:grid-cols-3 @min-[1040px]:grid-cols-[var(--strip-cols)]">
        {intro && (
          <div className="col-span-2 border-b border-r border-border-sub bg-bg-subtle p-4 @min-[1040px]:border-b-0 @min-[760px]:col-span-3 @min-[1040px]:col-span-1">
            <h2 className="text-[0.9375rem] font-semibold text-text">{intro.title}</h2>
            <p className="mt-1 text-[0.8125rem] leading-snug text-text-dim">{intro.body}</p>
            {intro.when && <p className="mt-2 text-xs text-text-faint">{intro.when}</p>}
          </div>
        )}
        {cells.map((c, i) => (
          <div key={c.key} className={`flex min-w-0 flex-col gap-1 border-b border-r border-border-sub p-4 @min-[1040px]:border-b-0 ${c.lead ? 'col-span-2 @min-[760px]:col-span-3 @min-[1040px]:col-span-1' : i === cells.length - 1 && !cells.some(x => x.lead) ? lastSpan(cells.length) : ''}`}>
            <div className="text-[0.8125rem] font-medium text-text-dim">{c.label}</div>
            {c.na ? <div className="text-sm font-medium leading-snug text-text-dim">{c.value}</div> : (
            <div className={`flex items-baseline gap-1.5 text-[1.875rem] font-semibold leading-[1.1] tabular-nums max-[760px]:text-2xl ${VALUE_TONE[c.tone ?? 'default']}`}>
              {c.onOpen
                ? <button type="button" onClick={c.onOpen} aria-label={`${c.value}: ${c.openLabel ?? c.label}`} className="font-[inherit] text-[length:inherit] text-inherit underline decoration-border-input underline-offset-4 hover:decoration-current cursor-pointer">{c.value}</button>
                : <span>{c.value}</span>}
              {c.unit && <span className="text-[0.8125rem] font-normal text-text-faint">{c.unit}</span>}
            </div>)}
            {c.evidence && <div className="text-xs leading-snug text-text-faint break-words">{c.evidence}</div>}
            {c.spark && <div className="mt-1"><Sparkline values={c.spark} label={c.sparkLabel ?? c.label} /></div>}
          </div>
        ))}
      </div>
    </section>
  )
}
