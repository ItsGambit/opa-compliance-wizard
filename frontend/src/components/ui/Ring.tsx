import { useState, type ReactNode } from 'react'

export type RingTone = 'ok' | 'warn' | 'bad' | 'neutral'
export interface RingSegment { label: string; value: number; tone: RingTone }
export interface RingProps { segments: RingSegment[]; total: number; label: string; center: ReactNode }

const STROKE: Record<RingTone, string> = { ok: 'var(--color-win)', warn: 'var(--color-warn)', bad: 'var(--color-loss)', neutral: 'var(--color-axis)' }
const SWATCH: Record<RingTone, string> = { ok: 'bg-win', warn: 'bg-warn', bad: 'bg-loss', neutral: 'bg-axis' }
const R = 42
const C = 2 * Math.PI * R

// The ring fades in once, the first time one is drawn in this page load; never again, and not at all under reduced motion (the duration token is 0 there).
let revealed = false

/** A part-of-a-whole ring (5.57.0). The ring is one image with a sentence label; the same numbers are in a visible legend table, each with its
 * fraction ("84 of 90"), so colour is never the only signal and no percentage stands alone. Segments with no value are not drawn. */
export function Ring({ segments, total, label, center }: RingProps) {
  const [animate] = useState(() => { const first = !revealed; revealed = true; return first })
  const safeTotal = total > 0 ? total : 0
  let offset = 0
  const arcs = safeTotal === 0 ? [] : segments.filter(s => s.value > 0).map(s => {
    const len = Math.min(s.value / safeTotal, 1) * C
    const arc = { ...s, len, offset }
    offset += len
    return arc
  })
  return (
    <div className="flex flex-wrap items-center gap-4">
      <div className={`relative h-24 w-24 shrink-0 ${animate ? 'ocw-reveal' : ''}`} role="img" aria-label={label}>
        <svg viewBox="0 0 96 96" className="block h-full w-full" aria-hidden="true">
          <circle cx="48" cy="48" r={R} fill="none" stroke="var(--color-grid)" strokeWidth="9" />
          <g transform="rotate(-90 48 48)">
            {arcs.map(a => (
              <circle key={a.label} cx="48" cy="48" r={R} fill="none" stroke={STROKE[a.tone]} strokeWidth="9"
                strokeDasharray={`${a.len} ${C - a.len}`} strokeDashoffset={-a.offset} />
            ))}
          </g>
        </svg>
        <div aria-hidden="true" className="absolute inset-0 flex flex-col items-center justify-center text-center leading-tight">{center}</div>
      </div>
      <table className="min-w-0 text-xs text-text-dim">
        <caption className="sr-only">{label}</caption>
        <tbody>
          {segments.map(s => (
            <tr key={s.label}>
              <th scope="row" className="py-0.5 pr-3 text-left font-normal">
                <span className="inline-flex items-center gap-1.5">
                  <i aria-hidden="true" className={`inline-block h-2.5 w-2.5 shrink-0 rounded-sm ${SWATCH[s.tone]}`} />
                  {s.label}
                </span>
              </th>
              <td className="py-0.5 text-right tabular-nums text-text">{s.value.toLocaleString()} of {total.toLocaleString()}</td>
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  )
}
