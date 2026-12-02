import { useId, useState, type KeyboardEvent } from 'react'
import { Check, CircleAlert, Square } from 'lucide-react'
import type { RefreshHistoryRun } from '../types'
import { formatDateTimeZone } from '../utils/format'
import { OUTCOME_WORDS, durationText, refreshHistorySentence } from '../utils/refreshHistory'

const FILL = { ok: 'var(--color-win)', failed_part: 'var(--color-loss)', stopped: 'var(--color-warn)' } as const
const ICON = { ok: Check, failed_part: CircleAlert, stopped: Square } as const
// Drawn at its own pixel scale (5.58.1): one slot per run, a bar never wider than BAR_MAX, and a chart as wide as its runs need
// (never below MIN_W, never past its card), so one run is one slim bar and not a slab that grows with the card.
const SLOT = 14
const BAR_MAX = 12
const MIN_W = 160
const H = 72
const PAD_B = 2

/** The last refresh runs as bars (5.57.0): height is duration from a zero baseline, colour is the outcome, and the readout names the outcome
 * with an icon and a word. The chart takes focus; Left and Right read each run (like the other Overview charts), Esc clears. */
export function RefreshHistory({ runs }: { runs: readonly RefreshHistoryRun[] }) {
  const id = useId()
  const [active, setActive] = useState<number | null>(null)
  const n = runs.length
  const max = Math.max(...runs.map(r => r.seconds ?? 0), 1)
  const W = Math.max(n * SLOT, MIN_W)
  const slot = SLOT
  const bw = Math.max(Math.min(slot - 2, BAR_MAX), 2)
  const sentence = refreshHistorySentence(runs)
  const onKey = (e: KeyboardEvent<SVGSVGElement>) => {
    if (n === 0) return
    if (e.key === 'ArrowLeft') { e.preventDefault(); setActive(a => (a === null ? n - 1 : Math.max(0, a - 1))) }
    else if (e.key === 'ArrowRight') { e.preventDefault(); setActive(a => (a === null ? 0 : Math.min(n - 1, a + 1))) }
    else if (e.key === 'Escape') setActive(null)
  }
  const run = active === null ? null : runs[active]
  const Icon = run ? ICON[run.outcome] : null
  return (
    <figure className="m-0">
      <p className="mb-1.5 text-sm text-text">{sentence}</p>
      {n > 0 && (
        <>
          <svg viewBox={`0 0 ${W} ${H}`} className="block h-auto" style={{ width: W, maxWidth: '100%' }} role="img" tabIndex={0} aria-label={`${sentence}. Bar height is how long each run took. Use the left and right arrow keys to read each run.`}
            aria-describedby={`${id}-r`} onKeyDown={onKey} onBlur={() => setActive(null)}
            onMouseMove={e => { const r = e.currentTarget.getBoundingClientRect(); const i = Math.floor((((e.clientX - r.left) / r.width) * W) / slot); setActive(i >= 0 && i < n ? i : null) }}
            onMouseLeave={() => setActive(null)}>
            <line x1="0" x2={W} y1={H - PAD_B} y2={H - PAD_B} stroke="var(--color-axis)" strokeWidth="1" />
            {runs.map((r, i) => {
              const h = Math.max(((r.seconds ?? 0) / max) * (H - PAD_B - 6), r.seconds === null ? 0 : 2)
              return <rect key={`${r.started_at}-${i}`} x={i * slot + (slot - bw) / 2} y={H - PAD_B - h} width={bw} height={h} fill={FILL[r.outcome]} rx="1.5" opacity={active === null || active === i ? 1 : 0.55} />
            })}
          </svg>
          <p id={`${id}-r`} aria-live="polite" className="mt-1.5 flex min-h-5 items-center gap-1.5 text-xs text-text-dim">
            {run && Icon
              ? <><Icon size={14} aria-hidden="true" className="shrink-0" /><span><strong className="font-semibold text-text">{OUTCOME_WORDS[run.outcome]}</strong>, {formatDateTimeZone(run.started_at)}, {durationText(run.seconds)}, {run.trigger === 'scheduled' ? 'scheduled' : run.trigger === 'manual' ? 'started by hand' : 'other trigger'}</span></>
              : 'Hover a bar, or focus the chart and use the arrow keys, to read a run.'}
          </p>
          <div className="mt-1 flex flex-wrap gap-3 text-xs text-text-dim">
            <span className="inline-flex items-center gap-1.5"><i aria-hidden="true" className="inline-block h-2.5 w-2.5 rounded-sm bg-win" />Completed</span>
            <span className="inline-flex items-center gap-1.5"><i aria-hidden="true" className="inline-block h-2.5 w-2.5 rounded-sm bg-loss" />A part failed</span>
            <span className="inline-flex items-center gap-1.5"><i aria-hidden="true" className="inline-block h-2.5 w-2.5 rounded-sm bg-warn" />Stopped</span>
          </div>
          <table className="sr-only">
            <caption>Refresh history</caption>
            <thead><tr><th>Started</th><th>Outcome</th><th>Length</th></tr></thead>
            <tbody>{runs.map((r, i) => <tr key={`${r.started_at}-${i}`}><td>{formatDateTimeZone(r.started_at)}</td><td>{OUTCOME_WORDS[r.outcome]}</td><td>{durationText(r.seconds)}</td></tr>)}</tbody>
          </table>
        </>
      )}
    </figure>
  )
}
