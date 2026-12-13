import { act, renderHook } from '@testing-library/react'
import { beforeEach, describe, expect, it } from 'vitest'
import { useGrantsExplorer } from '../components/explorer/useGrantsExplorer'
import { notNamed, policy, resolved, rule } from '../test/accessFixtures'
import type { AccessServer, PolicyRule, ResolvedRow, ServerSetRef, StandingRow } from '../types'
import { aggregateResources, isUncounted, ownerTextOf, tally } from './accessResources'
import { accessHeaderSection, grantRows, visibleAccessSections } from './exportSections'
import { rulesGrantedToGroupIds } from './policy'
import { countWithOthers, othersText, ruleCounts, ruleRows, setRuleModel } from './ruleResources'
import { grantsText } from './userGrants'

const G = [{ id: 'g1', name: 'Group One' }]
const ref = (set_id: string): ServerSetRef => ({ kind: 'server_set', set_id, labels_matched: [['env', 'prod']], label_scope: 'team', matched_by: 'label', via_selector: 'Servers labeled env=prod' })

function servers(n: number): AccessServer[] {
  return Array.from({ length: n }, (_, i) => ({
    id: `srv-${String(i).padStart(4, '0')}`, hostname: `host-${String(i).padStart(4, '0')}`, os: 'Ubuntu', os_type: 'linux', project_id: i % 2 ? 'p2' : 'p1',
    project_name: i % 2 ? 'Second Project' : 'Example Project', resource_group_id: i % 2 ? 'rg2' : 'rg1',
  } as AccessServer))
}

const account = (id: string, name: string, owner: string | null, extra: Partial<ResolvedRow> = {}): ResolvedRow => ({
  ...(resolved(id, name, 'individual_active_directory_account') as ResolvedRow),
  account_type: 'INDIVIDUAL', owner, owner_name: owner ? `Person ${owner}` : null, owner_in_scan: owner ? true : null, owner_is_principal: owner ? true : null, ...extra,
})

describe('the shared rule expander', () => {
  beforeEach(() => setRuleModel({ servers: servers(1200), server_sets: { big: servers(1200).map(s => s.id) } }))

  it('expands a server set to one named row per server and counts it by its length', () => {
    const r: PolicyRule = rule('Labels', 'Servers', [ref('big'), notNamed('Servers labelled env = dev'), { kind: 'standing_name', name: 'later', heading: 'x', note: 'n', rule_text: 'r' } as StandingRow])
    expect(ruleRows(r)).toHaveLength(1200)
    expect(ruleRows(r)[0]).toMatchObject({ kind: 'resolved', resource_kind: 'individual_server', label_scope: 'team', name: 'host-0000' })
    expect(ruleCounts(r)).toEqual({ named: 1200, notNamed: 1, standing: 1 })
  })

  it('writes honest counts beside every number', () => {
    expect(othersText(2, 1)).toBe('(+2 not-named rows, 1 standing grant)')
    expect(othersText(0, 0)).toBe('')
    expect(countWithOthers(7, 'servers', 2, 0)).toBe('7 servers (+2 not-named rows)')
    const r = rule('Labels', 'Servers', [ref('big'), notNamed('Servers labelled env = dev')])
    expect(grantsText([r])).toBe('600 servers in Example Project; 600 servers in Second Project (+1 not-named row)')
  })
})

describe('named counts, the person filter and what is left out', () => {
  beforeEach(() => setRuleModel({ servers: [], server_sets: {} }))
  const rules = (rows: ResolvedRow[]) => rulesGrantedToGroupIds([policy('p', 'Policy', G, [rule('R', 'Active Directory accounts', rows, { resource_type: 'active_directory_based_resource' })])], new Set(['g1']))

  it('keeps an individual account only for its owner in a person view, and only when the owner is a principal', () => {
    const rows: ResolvedRow[] = [account('a1', 'mine', 'u1'), account('a2', 'theirs', 'u2'), account('a3', 'nobody', null), account('a4', 'out', 'u1', { owner_is_principal: false }), account('a5', 'unread', 'u1', { owner_is_principal: null }),
      { ...(resolved('a6', 'shared-ops', 'individual_active_directory_account') as ResolvedRow), account_type: 'SHARED' }]
    expect(aggregateResources(rules(rows), { personId: 'u1' }).map(r => r.name).sort()).toEqual(['mine', 'shared-ops'])
    expect(aggregateResources(rules(rows), { personId: 'u2' }).map(r => r.name).sort()).toEqual(['shared-ops', 'theirs'])
  })

  it('marks an account that gives access to nobody and leaves it out of the count', () => {
    const rows = [account('a1', 'mine', 'u1'), account('a3', 'nobody', null), account('a4', 'out', 'u1', { owner_is_principal: false }), account('a7', 'gone', 'ghost', { owner_in_scan: false })]
    const all = aggregateResources(rules(rows))
    expect(tally(all)).toEqual({ named: 1, notNamed: 0, standing: 0 })
    expect(all.find(r => r.name === 'nobody')!.ownerText).toBe('No matched person')
    expect(all.find(r => r.name === 'out')!.ownerText).toBe("Owner is not in this policy's groups: gives no access")
    expect(all.find(r => r.name === 'gone')!.ownerText).toBe('Matched person not in the latest scan')
    expect(all.find(r => r.name === 'out')!.noAccess).toBe("Gives no access: the owner is not in this policy's groups.")
    expect(all.find(r => r.name === 'nobody')!.noAccess).toBe('Gives no access: no matched person.')
    expect(all.find(r => r.name === 'gone')!.noAccess).toBe('Gives no access: the matched person is not in the latest scan.')
    expect(isUncounted(rows[0])).toBe(false)
    expect(ownerTextOf(account('a8', 'x', 'u1', { owner_is_principal: null }))).toBe("Owner's groups were not read")
  })

  it('the policy table counts the same accounts as the person view', () => {
    const rs = rules([account('a1', 'mine', 'u1'), account('a2', 'theirs', 'u2'), account('a3', 'nobody', null)])
    expect(grantsText(rs.map(g => g.rule), 'u1')).toBe('1 Active Directory account in Example Project')
    expect(grantsText(rs.map(g => g.rule))).toBe('3 Active Directory accounts in Example Project')
  })

  it('a group view keeps every account, counts the members\' own and says why the others give no access to the group', () => {
    const rows = [account('a1', 'mine', 'u1'), account('a2', 'theirs', 'u2')]
    const view = aggregateResources(rules(rows), { memberIds: new Set(['u1']) })
    expect(view.map(r => [r.name, r.uncounted])).toEqual([['mine', false], ['theirs', true]])
    expect(view[1].noAccess).toBe("Gives no access to this group's members: the owner is not in this group.")
    expect(tally(view).named).toBe(1)
  })

  it('shows the count chips and the section counts with the rows that are not named beside them', () => {
    const rs = aggregateResources(rules([account('a1', 'mine', 'u1')]).concat(rulesGrantedToGroupIds([policy('q', 'Q', G, [rule('N', 'Active Directory accounts', [notNamed('Accounts named svc*'), { kind: 'standing_name', name: 'later', heading: 'Shared accounts named later', note: 'n', rule_text: 'r' } as StandingRow], { resource_type: 'active_directory_based_resource' })])], new Set(['g1']))))
    const { result } = renderHook(() => useGrantsExplorer({ resources: rs, resetKey: 'x' }))
    expect(result.current.countItems.map(c => [c.label, c.count, c.extra])).toEqual([['Active Directory account', 1, '(+1 not-named row, 1 standing grant)']])
    expect(result.current.totals).toEqual({ named: 1, notNamed: 1, standing: 1 })
  })
})

describe('a label rule at scale', () => {
  beforeEach(() => setRuleModel({ servers: servers(1200), server_sets: { big: servers(1200).map(s => s.id) } }))
  const grants = rulesGrantedToGroupIds([policy('p', 'Policy', G, [rule('Labels', 'Servers', [ref('big')])])], new Set(['g1']))

  it('search finds a server that sits on the third page, and the export holds every row', () => {
    const resources = aggregateResources(grants)
    expect(resources).toHaveLength(1200)
    const { result } = renderHook(() => useGrantsExplorer({ resources, resetKey: 'x' }))
    expect(result.current.total).toBe(1200)
    act(() => result.current.setQuery('host-1100'))
    expect(result.current.visible.map(v => v.resource.name)).toContain('host-1100')      // row 1,101 of 1,200: on the third page of 500
    const sections = visibleAccessSections(resources.map(resource => ({ resource, lastUsed: { state: 'none' as const } })), 0)
    expect(sections.find(s => s.title === 'Access Granted')!.rows).toHaveLength(1200)
    expect(grantRows(grants)[0]['Label scope']).toBe('Across the team')
    expect(grantRows(grants)[0]['Applies To'].split('; ')).toHaveLength(1200)
  })

  it('the export opens with the four header lines', () => {
    const header = accessHeaderSection({ naming_rules: { version: 2, facts: [], open: [{ id: 'O1', question: 'a question', code: 'x' }] } }, [policy('p', 'P', G, [rule('Empty rule', 'Servers', [], { empty: { text: 'x' } })])])
    expect(header.rows.map(r => r.Note)).toEqual([
      'Naming rules version 2', 'Not yet settled: a question',
      'Assumed, not yet observed: custom-label rules reach servers in every resource group', 'Rules that match nothing in the latest scan: Empty rule (P)',
    ])
  })
})

describe('one account through two rules, and the formula guard on the new columns', () => {
  beforeEach(() => setRuleModel({ servers: [], server_sets: {} }))
  const G2 = [{ id: 'g1', name: 'Group One' }]
  it('an account counts when any rule gives access, and is left out only when none does', () => {
    const none = account('a1', 'svc', 'u1', { owner_is_principal: false })
    const some = account('a1', 'svc', 'u1')
    const mk = (rows: ResolvedRow[][]) => rulesGrantedToGroupIds([policy('p', 'P', G2, rows.map((r, i) => rule(`R${i}`, 'Active Directory accounts', r, { resource_type: 'active_directory_based_resource' })))], new Set(['g1']))
    expect(aggregateResources(mk([[none], [some]]))[0].uncounted).toBe(false)
    expect(aggregateResources(mk([[none], [none]]))[0].uncounted).toBe(true)
  })

  it('a hostile name in any new column is neutralised in the CSV', async () => {
    const { toCsv } = await import('./export')
    const hostile = account('a1', '=cmd|calc', '=owner')
    hostile.owner_name = '=HYPERLINK("x")'
    const g = rulesGrantedToGroupIds([policy('p', '=policy', G2, [rule('+rule', 'Active Directory accounts', [hostile, notNamed('@heading')], { resource_type: 'active_directory_based_resource' })])], new Set(['g1']))
    const csv = toCsv([accessHeaderSection(null, []), ...visibleAccessSections(aggregateResources(g).map(resource => ({ resource, lastUsed: { state: 'none' as const } })), 0)])
    expect(csv).toContain("'=HYPERLINK")
    expect(csv).toContain("'@heading")
  })
})

describe('the rail says "<visible> of <count>" only while a filter narrows a type', () => {
  beforeEach(() => setRuleModel({ servers: servers(30), server_sets: { s: servers(30).map(x => x.id) } }))
  it('shows the plain count with not-named rows beside it, then the narrowed count', () => {
    const grants = rulesGrantedToGroupIds([policy('p', 'Policy', G, [rule('Labels', 'Servers', [ref('s'), notNamed('Servers labelled env = dev')])])], new Set(['g1']))
    const resources = aggregateResources(grants)
    const { result } = renderHook(() => useGrantsExplorer({ resources, resetKey: 'x' }))
    const item = () => result.current.countItems[0]
    expect([item().count, item().visibleCount, item().extra]).toEqual([30, 30, '(+1 not-named row)'])      // never "31 of 30"
    act(() => result.current.setQuery('host-0007'))
    expect([item().count, item().visibleCount]).toEqual([30, 1])
  })
})
