import { describe, expect, it } from 'vitest'
import { downtimeDetail, downtimeEstimate, downtimeShort } from './upgradeDowntime'

describe('the downtime shown before approval includes the backup', () => {
  it('adds the backup, from the archive size, to the release estimate', () => {
    const e = downtimeEstimate(35, 3_000_000_000)
    expect(e.restartSeconds).toBe(40)
    expect(e.backupSeconds).toBe(240)
    expect(e.totalSeconds).toBe(280)
    expect(downtimeShort(e)).toBe('about 5 minutes')
    expect(downtimeDetail(e)).toContain('Most of it is the backup')
    expect(downtimeDetail(e)).toContain("estimated from the archive's size")
  })
  it('a small archive is still about a minute', () => {
    const e = downtimeEstimate(35, 50_000_000)
    expect(e.totalSeconds).toBe(44)
    expect(downtimeShort(e)).toBe('about a minute')
    expect(downtimeDetail(e)).toContain('Part of it is the backup')
  })
  it('states no total when the size is not known', () => {
    for (const size of [null, undefined, 0, Number.NaN]) {
      const e = downtimeEstimate(35, size)
      expect(e.totalSeconds).toBeNull()
      expect(downtimeShort(e)).toBe('about a minute plus the backup')
      expect(downtimeDetail(e)).toContain('no total is shown')
    }
  })
})
