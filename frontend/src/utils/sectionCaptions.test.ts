import { describe, expect, it } from 'vitest'
import { captionLead, collapsedSummary, sectionCaption, type CaptionRow } from './sectionCaptions'

const row = (over: Partial<CaptionRow> = {}): CaptionRow => ({ via: 'Group One', lastUsed: 'Not used up to last sync (163 days)', verbs: ['List', 'View the password'], conditions: 'No condition is listed.', named: true, notInEffect: false, lastUsedKind: 'never', risky: true, ...over })

describe('section captions', () => {
  it('say what all rows share, and leave out what differs', () => {
    expect(sectionCaption([row(), row()])).toEqual({ via: 'Group One', lastUsed: 'Not used up to last sync (163 days)', verbs: 'List, View', conditions: 'No condition is listed.' })
    expect(sectionCaption([row(), row({ via: 'Group Two', lastUsed: 'Last used 2 days ago', lastUsedKind: 'used' })])).toMatchObject({ via: undefined, lastUsed: undefined })
  })
  it('have no caption for a single row, and never share a last-used text while it loads or failed', () => {
    expect(sectionCaption([row()])).toEqual({})
    expect(sectionCaption([row({ lastUsedKind: 'loading', lastUsed: 'Loading…' }), row({ lastUsedKind: 'loading', lastUsed: 'Loading…' })]).lastUsed).toBeUndefined()
  })
  it('lead with the count of named rows', () => expect(captionLead(8, 'Not used up to last sync (163 days)')).toBe('All 8 named: Not used up to last sync (163 days)'))
  it('summarise a collapsed section, leaving out what is zero', () => {
    const rows = [row({ lastUsedKind: 'untracked' }), row(), row({ risky: false })]
    expect(collapsedSummary(rows, 2)).toBe('1 of 3: Not tracked · No MFA or approval · 2 Not named')
    expect(collapsedSummary([row({ risky: false })], 0)).toBe('')
  })
})
