import { describe, expect, it } from 'vitest'
import { coverageSegments } from './coverageRing'
import { last90Days } from './evidencePackage'

describe('coverage ring data', () => {
  it('splits 90 days into with events, zero events and everything else as gap days', () => {
    const r = coverageSegments({ days: 90, counts: { covered_with_events: 84, covered_zero_events: 3 } as never })
    expect(r.segments.map(s => s.value)).toEqual([84, 3, 3])
    expect(r.total).toBe(90)
    expect(r.label).toBe('Audit coverage of the last 90 days: 84 of 90 days with events, 3 days with zero events, 3 gap days.')
  })
  it('uses singular words for one day and never goes negative', () => {
    expect(coverageSegments({ days: 90, counts: { covered_with_events: 89, covered_zero_events: 0 } as never }).label).toContain('0 days with zero events, 1 gap day.')
    expect(coverageSegments({ days: 5, counts: { covered_with_events: 4, covered_zero_events: 4 } as never }).segments[2].value).toBe(0)
  })
  it('the period is the 90 UTC days ending yesterday', () => {
    expect(last90Days(new Date('2026-12-01T05:00:00Z'))).toEqual({ start: '2026-09-02', end: '2026-11-30' })
  })
})
