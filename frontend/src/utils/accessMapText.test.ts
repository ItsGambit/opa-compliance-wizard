import { describe, expect, it } from 'vitest'
import type { MapNode, MapTotals } from '../types/accessMap'
import { mapDataNote, reviewChipText, summaryText } from './accessMapText'

const node = (kind: MapNode['kind'], label: string): MapNode => ({ key: `${kind}:x`, kind, id: 'x', side: 'opa', label, sub: '', link: null, child_count: 1 })
const totals = (distinct: Partial<MapTotals['distinct']>, extra: Partial<MapTotals> = {}): MapTotals => ({ rows: 3, paths: 9, review_rows: 0, distinct: { user: 0, okta_group: 0, group: 0, policy: 0, resource: 0, ...distinct }, ...extra })

describe('the answer sentence', () => {
  it('names the person, what they reach and through what, counting each once', () => {
    expect(summaryText(totals({ okta_group: 2, group: 4, policy: 3, resource: 42 }), node('user', 'alex.rivera'), 'out'))
      .toBe('alex.rivera has configured paths to 42 resources, through 3 policies, 4 OPA groups and 2 Okta groups. Each counted once.')
  })
  it('names the server and who reaches it', () => {
    expect(summaryText(totals({ user: 35, group: 3, policy: 2 }), node('resource', 'prod-db-01'), 'in'))
      .toBe('35 people have a configured path to prod-db-01, through 2 policies and 3 OPA groups. Each counted once.')
    expect(summaryText(totals({ user: 1, policy: 1 }), node('resource', 'prod-db-01'), 'in')).toBe('1 person has a configured path to prod-db-01, through 1 policy. Each counted once.')
  })
  it('an inactive policy grants nothing, so the server\'s count of them is taken off', () => {
    const inactive = (n: number) => ({ not_counted: { people: 0, inactive_policies: n } })
    expect(summaryText(totals({ group: 4, policy: 3, resource: 42 }, inactive(1)), node('user', 'alex.rivera'), 'out')).toContain('through 2 policies and 4 OPA groups')
    expect(summaryText(totals({ group: 4, policy: 1, resource: 42 }, inactive(1)), node('user', 'alex.rivera'), 'out')).not.toContain('polic')
  })
  it('a resource group or project says what it holds; no path says so', () => {
    expect(summaryText(totals({}, { contained: { items: 8, projects: 0 } }), { ...node('resource', 'gateways'), container: 'project' }, 'out')).toBe('8 items in gateways.')
    expect(summaryText(totals({}), node('user', 'a'), 'out')).toMatch(/^No configured path from here/)
  })
})

describe('groups and policies on a path', () => {
  it('the sentence counts only the groups on a counted path, the server\'s on_path', () => {
    const t = totals({ okta_group: 2, group: 4, policy: 3, resource: 42 }, { on_path: { okta_group: 1, group: 2, policy: 2 }, not_counted: { people: 0, inactive_policies: 1 } })
    expect(summaryText(t, node('user', 'alex.rivera'), 'out')).toBe('alex.rivera has configured paths to 42 resources, through 2 policies, 2 OPA groups and 1 Okta group. Each counted once.')
  })
})

describe('the review chip and the stepper count the same items', () => {
  it('in the map the chip says what is drawn; the List count is said as the List\'s', () => {
    expect(reviewChipText('map', 5, 5)).toBe('5 to review')
    expect(reviewChipText('map', 2, 7)).toBe('2 to review on this map, 7 rows in the List')
    expect(reviewChipText('map', 5, 4)).toBe('5 to review on this map, 4 rows in the List')
    expect(reviewChipText('map', 0, 4)).toBe('4 to review in the List')
    expect(reviewChipText('list', 5, 7)).toBe('7 to review')
  })
})

import { grantReason, grantWords } from './accessMapText'
describe('words from the server, in the page\'s words', () => {
  it('a grant says "SSH, admin", and a time in a reason uses the page format', () => {
    expect(grantWords('ssh: admin')).toBe('SSH, admin')
    expect(grantWords('rdp: user; ssh: sudo')).toBe('RDP, user; SSH, sudo')
    expect(grantReason({ kind: 'grant', caption: 'rdp: user', reason: 'x', review: false })).toBe('The policy grants this on the resource: RDP, user.')
    const r = grantReason({ kind: 'pushed', caption: 'pushed, active', reason: 'The push is active, last push 2026-12-08 18:52 UTC.', review: false })
    expect(r).not.toContain('2026-12-08 18:52 UTC')
    expect(r).toMatch(/Dec 8, 2026/)
  })
})

describe('the note for a snapshot counted before the naming rules (5.68.0)', () => {
  const base = { format: 2, current_format: 3, older_snapshot: false, names_sealed: true, names_from_scan: false, scan_at: null, hierarchy_known: true, seal_on_next_scan: false, next_seal_at: null }
  it('says the figures show less access than OPA gave, with no guess in it', () => {
    const note = mapDataNote({ ...base, before_naming_rules: true, naming_rules_version: 0 }, iso => iso)!
    expect(note.headline).toBe('Counts for this date use the earlier counting rules.')
    expect(note.body).toContain('did not list the servers of a label rule that reached servers in more than one resource group')
    expect(note.body).toContain('every member of the granting group, not only its owner')
    expect(note.body).toContain('The first scan after the upgrade gives full counts.')
    expect(mapDataNote({ ...base, before_naming_rules: true, naming_rules_since: '2026-12-15T12:00:00.000Z' }, iso => iso)!.body).toContain('Before Dec 15, 2026 (OCW 5.68.0)')
    expect(note.body + note.headline).not.toMatch(/possibl|probabl|inferred/i)
  })
  it('says nothing for a snapshot counted by the new rules', () => {
    expect(mapDataNote({ ...base, format: 3, before_naming_rules: false, naming_rules_version: 2 }, iso => iso)).toBeNull()
  })
})
