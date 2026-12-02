import { useId, useState, type KeyboardEvent } from 'react'
import type { HeatMapData } from '../types'
import { cellText, dayLong, heatLevel, heatMapSentence, moveCell } from '../utils/heatMap'

/** Widest a cell may be (5.58.1). Without a cap the 24 columns shared the whole card, so on a wide screen each cell grew to 50 px
 * or more and the grid ran 400 px tall for seven rows. Cells still shrink to fit a phone. */
export const HEAT_CELL_MAX = '1.75rem'
const LEVEL_BG = ['bg-neutral-soft', 'bg-heat-1', 'bg-heat-2', 'bg-heat-3', 'bg-heat-4'] as const

/** Archived events by weekday and hour (5.58.0; the Overview's "trends" row). The figures come from the server's precomputed rollup; this only
 * draws them. The grid takes focus: arrows move between cells (Home and End to the first and last hour), Esc clears, and the readout under it
 * is a live region. Each cell is also readable by hovering or tapping it, and a table for screen readers lists every cell. */
export function HeatMap({ map }: { map: HeatMapData }) {
  const id = useId()
  const [active, setActive] = useState<{ d: number; h: number } | null>(null)
  if (map.state === 'none') return <p role="status" className="m-0 text-sm text-text">No events archived yet. The heat map appears after the first sync.</p>
  if (map.state === 'failed') {
    const retry = map.error?.retry_at ? new Date(map.error.retry_at) : null
    const at = retry && !Number.isNaN(retry.getTime()) ? retry.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' }) : null
    return (
      <div role="status" className="flex flex-col gap-1">
        <p className="m-0 text-sm text-text">History couldn&apos;t be built: {map.error?.message ?? 'an unexpected error occurred'}.{at ? ` It will retry at ${at}.` : ' It will retry.'}</p>
        <p className="m-0 text-xs text-muted">Nothing else on this page depends on it. An administrator can run the support command described in the upgrade notes to rebuild it by hand.</p>
      </div>
    )
  }
  if (map.state !== 'ready' || !map.cells) {
    const pct = Math.round((map.progress || 0) * 100)
    return (
      <div role="status" className="flex flex-col gap-1.5">
        <p className="m-0 text-sm text-text">{`Building history… ${pct}%`}</p>
        <p className="m-0 text-xs text-muted">This server is counting the events already in its archive, in the background. The heat map appears here when that is done; nothing else waits for it.</p>
        <div aria-hidden="true" className="h-1.5 w-full max-w-sm overflow-hidden rounded-full bg-neutral-soft"><div className="h-full rounded-full bg-heat-2" style={{ width: `${pct}%` }} /></div>
      </div>
    )
  }
  const cells = map.cells
  const sentence = heatMapSentence(map)
  if (map.total === 0) return <p className="m-0 text-sm text-text">{sentence}</p>
  const onKey = (e: KeyboardEvent<HTMLDivElement>) => {
    if (e.key === 'Escape') { setActive(null); return }
    const next = moveCell(active, e.key)
    if (next) { e.preventDefault(); setActive(next) }
  }
  const events = active ? cells[active.d][active.h] : 0
  return (
    <figure className="ocw-reveal m-0">
      <p className="mb-2 text-sm text-text">{sentence}</p>
      <div role="img" tabIndex={0} aria-label={`${sentence} Use the arrow keys to read each hour.`} aria-describedby={`${id}-r`}
        onKeyDown={onKey} onBlur={() => setActive(null)} onMouseLeave={() => setActive(null)}
        className="grid gap-[3px] rounded-md text-xs text-text-dim focus-visible:outline-2 focus-visible:outline-offset-2 focus-visible:outline-focus" style={{ gridTemplateColumns: `max-content repeat(24, minmax(0, ${HEAT_CELL_MAX}))` }}>
        <span aria-hidden="true" />
        {Array.from({ length: 24 }, (_, h) => <span key={h} aria-hidden="true" className="overflow-visible whitespace-nowrap text-center">{h % 3 === 0 ? h : ''}</span>)}
        {cells.map((row, d) => (
          <div key={d} className="contents">
            <span aria-hidden="true" className="pr-1.5 text-right">{map.days[d]}</span>
            {row.map((n, h) => {
              const on = active?.d === d && active?.h === h
              return <i key={h} aria-hidden="true" data-level={heatLevel(n, map.max)} onMouseEnter={() => setActive({ d, h })} onClick={() => setActive({ d, h })}
                className={`ocw-heat-cell block aspect-square rounded-[3px] ${LEVEL_BG[heatLevel(n, map.max)]} ${on ? 'outline outline-2 outline-offset-1 outline-text' : ''}`} />
            })}
          </div>
        ))}
      </div>
      <p id={`${id}-r`} aria-live="polite" className="mt-2 min-h-5 text-xs text-text-dim">
        {active ? <strong className="font-semibold text-text">{cellText(active.d, active.h, events)}</strong> : 'Hover or tap a cell, or focus the grid and use the arrow keys, to read an hour.'}
      </p>
      <div className="mt-1.5 flex flex-wrap items-center gap-1.5 text-xs text-text-dim">
        <span>Fewer</span>
        {LEVEL_BG.map((c, i) => <i key={i} aria-hidden="true" className={`inline-block h-3 w-3 rounded-[3px] ${c}`} />)}
        <span>More</span>
        <span className="ml-2">Busiest cell: {map.max.toLocaleString('en-US')} {map.max === 1 ? 'event' : 'events'}</span>
      </div>
      <table className="sr-only">
        <caption>Archived events by weekday and hour, {map.timezone}</caption>
        <thead><tr><th>Day</th>{Array.from({ length: 24 }, (_, h) => <th key={h}>{String(h).padStart(2, '0')}:00</th>)}</tr></thead>
        <tbody>{cells.map((row, d) => <tr key={d}><th scope="row">{dayLong(d)}</th>{row.map((n, h) => <td key={h}>{n}</td>)}</tr>)}</tbody>
      </table>
    </figure>
  )
}

