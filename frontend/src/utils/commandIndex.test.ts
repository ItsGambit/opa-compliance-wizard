import { describe, expect, it } from 'vitest'
import type { AccessModel, ComplianceReportDef, Environment } from '../types'
import { buildEntries, rankEntries, type IndexInput } from './commandIndex'

const BASE: IndexInput = { canAdmin: false, isAdmin: false, canViewOverview: false, activeEnvironment: 'prod-example', canRefresh: false, canBuildEvidence: false, unlocked: false }
const ids = (i: Partial<IndexInput>) => buildEntries({ ...BASE, ...i }).map(e => e.id)
const report = (key: string, label: string): ComplianceReportDef => ({ key, label, description: `${label} description`, event_types: [], control: 'CC6.1' as never, controls: [{ framework: 'SOC 2', id: 'CC6.3', status: 'proposed' }] })
const env = (id: string, name: string, o: Partial<Environment> = {}) => ({ id, name, is_own: true, shared: false, addressable: true, ...o }) as Environment

describe('who gets which entries', () => {
  it('a plain user sees no admin pages, no Access control, no actions', () => {
    const got = ids({})
    expect(got).toContain('d:reports')
    expect(got).toContain('d:settings:environments')
    for (const hidden of ['d:audit', 'd:updates', 'd:overview', 'd:settings:access_control', 'd:settings:banner', 'd:settings:shared_permissions', 'd:settings:orphaned_archives']) expect(got).not.toContain(hidden)
    expect(got.filter(i => i.startsWith('a:'))).toEqual([])
  })
  it('an archive viewer gets the Overview but not the admin pages', () => {
    const got = ids({ canViewOverview: true })
    expect(got).toContain('d:overview')
    expect(got).not.toContain('d:audit')
  })
  it('an administrator gets the admin pages; Access control needs the hosted administrator flag', () => {
    const admin = ids({ canAdmin: true, canViewOverview: true })
    expect(admin).toEqual(expect.arrayContaining(['d:audit', 'd:updates', 'd:settings:banner', 'd:settings:shared_permissions']))
    expect(admin).not.toContain('d:settings:access_control')
    expect(ids({ canAdmin: true, isAdmin: true })).toContain('d:settings:access_control')
  })
  it('actions follow the permissions: refresh and record, evidence, lock only when unlocked, update check for admins', () => {
    expect(ids({ canRefresh: true }).filter(i => i.startsWith('a:'))).toEqual(['a:refresh', 'a:record'])
    expect(ids({ canBuildEvidence: true })).toContain('a:evidence')
    expect(ids({ unlocked: true })).toContain('a:lock')
    expect(ids({ unlocked: true })).not.toContain('a:check')
    expect(ids({ unlocked: true, canAdmin: true })).toContain('a:check')
  })
  it('lists other usable environments only, never the active one or an unreachable one', () => {
    const got = ids({ environments: [env('1', 'prod-example'), env('2', 'dev-example'), env('3', 'hidden', { addressable: false })] })
    expect(got).toContain('e:2')
    expect(got).not.toContain('e:1')
    expect(got).not.toContain('e:3')
  })
  it('lists people and groups only when an access scan was passed in', () => {
    const model = { users: [{ id: 'u1', name: 'Sam Example', groups: [], details: { email: 'sam@example.com' } }], groups: [{ id: 'g1', name: 'Payments admins', roles: [] }, { id: 'g2', name: 'Old', roles: [], deleted_at: '2026-01-01' }] } as unknown as AccessModel
    expect(ids({}).some(i => i.startsWith('p:') || i.startsWith('g:'))).toBe(false)
    const got = ids({ model })
    expect(got).toEqual(expect.arrayContaining(['p:u1', 'g:g1']))
    expect(got).not.toContain('g:g2')
  })
  it('every result names its context', () => {
    const entries = buildEntries({ ...BASE, canAdmin: true, reports: [report('r1', 'MFA enforcement')] })
    expect(entries.every(e => e.context.length > 0)).toBe(true)
    expect(entries.find(e => e.id === 'r:r1')?.context).toBe('prod-example · Compliance Reports')
    expect(entries.find(e => e.id === 'd:reports')?.context).toBe('Evidence · Compliance Reports')
  })
})

describe('ranking', () => {
  const entries = buildEntries({ ...BASE, canAdmin: true, canViewOverview: true, canRefresh: true, reports: [report('r1', 'Admin privilege grants'), report('r2', 'MFA enforcement')] })
  it('groups in a fixed order and finds by label', () => {
    const g = rankEntries(entries, 'privilege')
    expect(g.map(x => x.kind)).toEqual(['destination', 'report'])   // the Overview's keywords say "privileged people"
    expect(g[1].items[0].entry.id).toBe('r:r1')
  })
  it('gives the character ranges of the match for highlighting', () => {
    const r = rankEntries(entries, 'audit')[0].items[0]
    expect(r.entry.label).toBe('Audit Log')
    expect(r.labelHits.length).toBeGreaterThan(0)
  })
  it('matches a control number held in the keywords', () => {
    expect(rankEntries(entries, 'CC6.3').flatMap(g => g.items).map(i => i.entry.id)).toContain('r:r1')
  })
  it('a blank query lists actions first and caps each group', () => {
    const g = rankEntries(entries, '')
    expect(g[0].kind).toBe('action')
    expect(g.find(x => x.kind === 'destination')!.items.length).toBe(6)
    expect(g.find(x => x.kind === 'destination')!.total).toBeGreaterThan(6)
  })
  it('does not match on the context line, so an environment name does not match every result', () => {
    expect(rankEntries(entries, 'prod-example')).toEqual([])
  })
  it('does not match three scattered letters (a tight match)', () => {
    expect(rankEntries(entries, 'uat').flatMap(g => g.items).map(i => i.entry.label)).not.toContain('Updates')
  })
  it('returns nothing for a query that matches nothing', () => { expect(rankEntries(entries, 'zzzzqqq')).toEqual([]) })
})
