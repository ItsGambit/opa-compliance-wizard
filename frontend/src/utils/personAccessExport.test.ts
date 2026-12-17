import { describe, expect, it } from 'vitest'
import { notNamed, policy, resolved, rule, MFA } from '../test/accessFixtures'
import type { ResolvedRow } from '../types'
import { aggregateResources } from './accessResources'
import { csvEscape, toCsv } from './export'
import { personAccessSections, personExportBase, WAY_IN_COLUMNS, wayInRows } from './personAccessExport'
import { rulesGrantedToGroupIds } from './policy'

const G = [{ id: 'g1', name: 'Group One' }, { id: 'g2', name: 'Group Two' }]
function resources() {
  const p1 = policy('p1', 'Policy One', [G[0]], [rule('Rule A', 'Servers', [resolved('s1', 'host-1', 'individual_server') as ResolvedRow, notNamed('Servers labelled env = prod')], { conditions: [MFA] })])
  const p2 = policy('p2', 'Policy Two', [G[1]], [rule('Rule B', 'Servers', [resolved('s1', 'host-1', 'individual_server') as ResolvedRow])], { active: false })
  return aggregateResources(rulesGrantedToGroupIds([p1, p2], new Set(['g1', 'g2'])))
}

describe('the per-way-in export', () => {
  it('has the 12 columns and one row per resource and way in', () => {
    expect(WAY_IN_COLUMNS).toHaveLength(12)
    const rows = wayInRows(resources())
    for (const r of rows) expect(Object.keys(r)).toEqual([...WAY_IN_COLUMNS])
    const host = rows.filter(r => r.Resource === 'host-1')
    expect(host).toHaveLength(2)   // two ways in
    expect(host.map(r => r.Status).sort()).toEqual(['In effect', 'Not in effect'])
    expect(host.find(r => r.Policy === 'Policy One')!.Conditions).toMatch(/^MFA required/)
    expect(host.find(r => r.Policy === 'Policy Two')!['Via Group']).toBe('Group Two')
    expect(host[0]['Policy Resource Group']).toBe('Example Group')
  })

  it('keeps a Not-named row with its reason, and names no guess', () => {
    const row = wayInRows(resources()).find(r => r.Status === 'Not named')!
    expect(row.Notes).toMatch(/^Not listed: /)
    expect(JSON.stringify(wayInRows(resources()))).not.toMatch(/possibl|probabl|inferred|candidate/i)
  })

  it('carries the header lines every access export has, plus the person, the environment and the scan time', () => {
    const [head, ways] = personAccessSections({
      person: { id: 'u1', name: 'user@example.com', details: { full_name: 'Example Person' } } as never,
      model: { naming_rules: { version: 2, facts: [], open: [] }, policies: [] } as never, resources: resources(), environmentName: 'Example Env', builtAt: '2026-12-16T10:00:00Z',
    })
    const notes = head.rows.map(r => r.Note)
    expect(notes).toEqual(expect.arrayContaining(['Person: Example Person', 'Environment: Example Env', 'Access from the OPA scan read 2026-12-16T10:00:00Z']))
    expect(notes.some(n => n.startsWith('Naming rules version'))).toBe(true)
    expect(notes.some(n => n.startsWith('Rules that match nothing'))).toBe(true)
    expect(ways.title).toBe('Ways in')
  })

  it('neutralises a formula in any new column', () => {
    const p = policy('p1', 'Policy One', [G[0]], [rule('=HYPERLINK("x")', 'Servers', [resolved('s1', '=cmd|calc', 'individual_server') as ResolvedRow])])
    const csv = toCsv([{ title: 'Ways in', rows: wayInRows(aggregateResources(rulesGrantedToGroupIds([p], new Set(['g1'])))) }])
    expect(csv).toContain("'=cmd|calc")
    expect(csv).toContain(csvEscape('=HYPERLINK("x")').replace(/^"?'?/, '').slice(0, 5))
    expect(csv.split('\n').some(l => /(^|,)=/.test(l))).toBe(false)
  })

  it('names the file by ids and the scan date, and marks a filtered export', () => {
    expect(personExportBase('u1', '2026-12-16T10:00:00Z', false)).toBe('opa-user-access-u1-2026-12-16')
    expect(personExportBase('u1', '2026-12-16T10:00:00Z', true)).toBe('opa-user-access-u1-2026-12-16-filtered')
    expect(personExportBase('u1', null, false, 'srv-s1')).toBe('opa-user-access-u1-srv-s1-undated')
    expect(personExportBase('../u 1/<x>', '2026-12-16', false)).toBe('opa-user-access-u1x-2026-12-16')
  })
})
