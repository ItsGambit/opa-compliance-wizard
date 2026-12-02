import { describe, expect, it } from 'vitest'
import { alignDailyPoints } from './adminHolders'

describe('alignDailyPoints (5.58.1)', () => {
  it('lines up two series whose snapshots were taken seconds apart on the same days', () => {
    const okta = [{ t: '2026-10-21T09:05:03.000Z', count: 14 }, { t: '2026-10-22T09:05:04.000Z', count: 15 }, { t: '2026-10-23T09:05:02.000Z', count: 15 }]
    const opa = [{ t: '2026-10-21T09:05:41.000Z', count: 9 }, { t: '2026-10-22T09:05:44.000Z', count: 9 }, { t: '2026-10-23T09:05:40.000Z', count: 10 }]
    const out = alignDailyPoints(okta, opa)
    expect(out.labels).toHaveLength(3)
    expect(out.okta).toEqual([14, 15, 15])
    expect(out.opa).toEqual([9, 9, 10])
    expect(out.okta.every(v => v !== null) && out.opa.every(v => v !== null)).toBe(true)
  })

  it('does not double the number of points (66 timestamps was 33 days)', () => {
    const days = Array.from({ length: 33 }, (_, i) => `2026-10-${String(i + 1).padStart(2, '0')}`.replace('2026-10-3', '2026-11-0'))
    const okta = days.map((d, i) => ({ t: `${d}T09:00:01.000Z`, count: 10 + i }))
    const opa = days.map((d, i) => ({ t: `${d}T09:00:30.000Z`, count: 5 + i }))
    const out = alignDailyPoints(okta, opa)
    expect(out.labels.length).toBe(new Set(days).size)
  })

  it('keeps a day with only one series as a gap for the other, and uses the newest point of a day', () => {
    const out = alignDailyPoints(
      [{ t: '2026-10-21T01:00:00.000Z', count: 1 }, { t: '2026-10-21T20:00:00.000Z', count: 2 }, { t: '2026-10-23T01:00:00.000Z', count: 3 }],
      [{ t: '2026-10-22T01:00:00.000Z', count: 7 }],
    )
    expect(out.labels).toEqual(['2026-10-21T20:00:00.000Z', '2026-10-22T01:00:00.000Z', '2026-10-23T01:00:00.000Z'])
    expect(out.okta).toEqual([2, null, 3])
    expect(out.opa).toEqual([null, 7, null])
  })

  it('handles no points', () => {
    expect(alignDailyPoints([], [])).toEqual({ labels: [], okta: [], opa: [] })
  })
})
