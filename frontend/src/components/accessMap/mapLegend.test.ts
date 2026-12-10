import { describe, expect, it } from 'vitest'
import { legendFor } from './mapLegend'

describe('the legend', () => {
  const all = legendFor(['member', 'member_rule', 'pushed', 'named', 'assignment', 'contains', 'grant', 'opa_unknown', 'push_error', 'policy_inactive'])
  it('has an entry for an inactive policy, in the shipped dashed-outline style, apart from To review', () => {
    expect(all.some(l => l.label.startsWith('Policy inactive, grants nothing'))).toBe(true)
    const inactive = all.find(l => l.id === 'inactive')!
    const review = legendFor(['push_error']).find(l => l.id === 'review')!
    expect(inactive.box).toBe(true)                                   // its sample is the card outline, not a dotted line
    expect(inactive.token).not.toBe(review.token)                     // grey, not the amber of To review
    expect(legendFor(['policy_inactive']).map(l => l.id)).toEqual(['inactive'])
  })
  it('no two entries look alike: entries that share a colour differ in their dash rhythm', () => {
    const rhythm = (d?: string) => (d ? d.split(' ').map(Number) : [0])
    for (let i = 0; i < all.length; i++) for (let j = i + 1; j < all.length; j++) {
      const a = all[i], b = all[j]
      if (a.token !== b.token) continue
      const ra = rhythm(a.dash), rb = rhythm(b.dash)
      const period = (r: number[]) => r.reduce((x, y) => x + y, 0)
      const same = ra.length === rb.length && ra.every((x, k) => Math.abs(x - rb[k]) < 1.5)
      expect(same, `${a.id} and ${b.id}`).toBe(false)
      expect(Math.abs(period(ra) - period(rb)) >= 2 || Math.abs(ra[0] - rb[0]) >= 2, `${a.id} and ${b.id}`).toBe(true)
    }
  })
})
