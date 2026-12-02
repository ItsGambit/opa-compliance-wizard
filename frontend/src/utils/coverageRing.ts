import type { EvidenceCoverage } from '../types'
import type { RingSegment } from '../components/ui/Ring'

/** The coverage ring's segments: days with events, zero-event days and every other day of the period (a gap, pruned or before the archive began). */
export function coverageSegments(c: Pick<EvidenceCoverage, 'days' | 'counts'>): { segments: RingSegment[]; total: number; label: string } {
  const withEvents = c.counts.covered_with_events
  const zero = c.counts.covered_zero_events
  const gaps = Math.max(c.days - withEvents - zero, 0)
  const plural = (n: number, w: string) => `${n} ${w}${n === 1 ? '' : 's'}`
  return {
    total: c.days,
    segments: [
      { label: 'Days with events', value: withEvents, tone: 'ok' },
      { label: 'Days with zero events', value: zero, tone: 'neutral' },
      { label: 'Gap days', value: gaps, tone: 'bad' },
    ],
    label: `Audit coverage of the last ${c.days} days: ${withEvents} of ${c.days} days with events, ${plural(zero, 'day')} with zero events, ${plural(gaps, 'gap day')}.`,
  }
}
