import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import sharedCasesRaw from '../../../tests/fixtures/csv_formula_cases.json?raw'
import type { MapPathRow, MapTotals } from '../types/accessMap'
import { CSV_COLUMNS, LIGHT_TOKENS, PNG_MAX_AREA, PNG_MAX_SIDE, csvForPaths, drawnSentence, evidenceLines, pathRowsToCsv, pngPlan, reconcileCounts } from './accessMapExport'
import { CONFIG_SENTENCE } from './accessMapText'

const cases = (JSON.parse(sharedCasesRaw) as { cases: { input: string; neutralised: string }[] }).cases
const node = (kind: MapPathRow['chain'][number]['kind'], label: string, link: MapPathRow['chain'][number]['link'] = null, sub = ''): MapPathRow['chain'][number] => ({ key: `${kind}:${label}`, kind, id: label, label, sub, link })
const L = (kind: NonNullable<MapPathRow['chain'][number]['link']>['kind'], caption: string, extra: object = {}) => ({ kind, caption, reason: '', review: false, ...extra })

describe('CSV rows', () => {
  const outRow: MapPathRow = { paths: 1, review: false, leaf: null, chain: [
    node('user', 'Alex'), node('okta_group', 'Engineering', L('member_rule', 'member, rule group', { rules: ['Engineers by department'] })),
    node('group', 'Engineering-Admins', L('pushed', 'pushed, active (by name)', { matched_by_name: true })), node('policy', 'SSH access', L('named', 'named in policy')),
    node('resource', 'prod-db-01', L('grant', 'ssh: admin'), 'Server, data-platform')] }

  it('writes one path per row with the rule that assigns to the Okta group, never a claim about the person', () => {
    const [r] = pathRowsToCsv([outRow], 'Alex', 'out')
    expect(r).toMatchObject({ Start: 'Alex', 'Okta group': 'Engineering', 'Rule that assigns to the Okta group': 'Engineers by department', 'OPA group': 'Engineering-Admins', 'How the group is named': 'Named in policy',
      Policy: 'SSH access', Grant: 'ssh: admin', Resource: 'prod-db-01', 'Resource kind': 'Server', 'To review': '' })
    expect(r['Push to the OPA group']).toBe('pushed, active (by name)')
    expect(Object.keys(r)).toEqual([...CSV_COLUMNS])
    expect(JSON.stringify(r).toLowerCase()).not.toMatch(/by rule|added directly|no access/)
  })

  it('reads the same columns the other way round', () => {
    const inRow: MapPathRow = { paths: 1, review: false, leaf: { kind: 'user', count: 4774, by_kind: {}, sample: [], review: 0 }, chain: [
      node('resource', 'prod-db-01'), node('policy', 'SSH access', L('grant', 'ssh: admin')), node('group', 'Engineering-Admins', L('assignment', 'by assignment')),
      node('okta_group', 'Engineering', L('pushed', 'push error', { rules: [] }))] }
    const [r] = pathRowsToCsv([inRow], 'prod-db-01', 'in')
    expect(r).toMatchObject({ 'How the group is named': 'By assignment', Grant: 'ssh: admin', 'Rule that assigns to the Okta group': 'No rule', Person: '4,774 people', 'Push to the OPA group': 'push error' })
  })

  it('neutralises a name that starts with a formula character (the shared fixture, through the repo\'s toCsv)', () => {
    for (const c of cases) {
      const row: MapPathRow = { paths: 1, review: false, leaf: null, chain: [node('user', 'Alex'), node('group', c.input), node('policy', 'P'), node('resource', c.input, L('grant', 'x'))] }
      const csv = csvForPaths(pathRowsToCsv([row], 'Alex', 'out'), 'Access map')
      const cell = c.neutralised
      expect(csv.includes(cell === '' ? ',,' : cell.replace(/"/g, '""'))).toBe(true)
      if (/^[=+\-@\t\r]/.test(c.input)) expect(csv).not.toMatch(new RegExp(`(^|,|\\n)${c.input.replace(/[.*+?^${}()|[\]\\]/g, '\\$&')}`))
    }
  })

  it('marks a row to review', () => {
    expect(pathRowsToCsv([{ ...outRow, review: true }], 'Alex', 'out')[0]['To review']).toBe('Yes')
  })
})

describe('counts that reconcile', () => {
  const totals: MapTotals = { rows: 12, paths: 237, review_rows: 3, distinct: { user: 1, okta_group: 14, group: 5, policy: 6, resource: 229 } }
  it('drawn plus not drawn is the total for every kind', () => {
    const counts = reconcileCounts(totals, { user: 1, okta_group: 5, group: 5, policy: 6, resource: 8 })
    for (const c of counts) expect(c.drawn + c.notDrawn).toBe(c.total)
    expect(counts.find(c => c.kind === 'resource')).toMatchObject({ drawn: 8, notDrawn: 221, total: 229 })
  })
  it('never counts more drawn than exist and says what is not drawn in words', () => {
    const counts = reconcileCounts(totals, { user: 1, okta_group: 99, group: 5, policy: 6, resource: 8 })
    expect(counts.find(c => c.kind === 'okta_group')?.notDrawn).toBe(0)
    expect(drawnSentence(counts)).toContain('Drawn: 1 of 1 people')
    expect(drawnSentence(counts)).toContain('Not drawn: 221 resources')
  })
})

describe('evidence text and size caps', () => {
  it('carries both snapshot ids and times, who exported and when, and what is not drawn', () => {
    const lines = evidenceLines({ title: 'x', environment: 'prod-example', rootLabel: 'Alex', dir: 'out', asOf: null, exportedBy: 'admin@example.com', exportedAt: '2026-12-08T10:00:00.000Z',
      snapshots: { opa_access_state: { snapshot_id: 41, captured_at: '2026-12-08T09:12:00.000Z', status: 'ok' }, okta_group_push: { snapshot_id: 43, captured_at: '2026-12-08T09:13:00.000Z', status: 'ok' }, okta_group_rules: null },
      counts: reconcileCounts({ rows: 1, paths: 1, review_rows: 0, distinct: { user: 1, okta_group: 0, group: 1, policy: 1, resource: 3 } }, { user: 1, okta_group: 0, group: 1, policy: 1, resource: 1 }) })
    const text = lines.map(l => `${l.label}: ${l.value}`).join('\n')
    expect(text).toContain('snapshot 41')
    expect(text).toContain('snapshot 43')
    expect(text).toContain('by admin@example.com')
    expect(text).toContain('Okta group rules: not collected')
    expect(text).toContain('Not drawn: 2 resources')
    expect(CONFIG_SENTENCE).toContain('approvals, conditions and session rules are shown, not evaluated')
  })

  it('prefers twice the drawn size, steps down under the area and side caps and refuses past them', () => {
    expect(pngPlan(1200, 900)).toEqual({ scale: 2 })
    const big = pngPlan(3000, 2400)           // 2x = 6000 x 4800 = 28.8 M pixels: too many
    expect(big && 3000 * big.scale * 2400 * big.scale <= PNG_MAX_AREA).toBe(true)
    expect(pngPlan(8100, 100)).toBeNull()      // the long side alone is past 8,000 even at 1x
    expect(pngPlan(5000, 4000)).toBeNull()     // 20 M pixels at 1x
    expect(PNG_MAX_SIDE).toBe(8000)
  })

  it('keeps the light palette in step with the Light block of index.css', () => {
    const css = readFileSync(resolve(__dirname, '../index.css'), 'utf8')
    const block = css.slice(css.indexOf('@theme {'), css.indexOf('/* ── Dark'))
    for (const [name, value] of Object.entries(LIGHT_TOKENS)) {
      const m = block.match(new RegExp(`${name}:\\s*(#[0-9A-Fa-f]{6})`))
      expect(m?.[1]?.toUpperCase(), name).toBe(value.toUpperCase())
    }
  })
})

describe('the export header counts the same policies as the screen', () => {
  it('leaves out the inactive policies the server reports, and a policy that is only inactive is not listed', () => {
    const t = { rows: 3, paths: 9, review_rows: 1, distinct: { user: 1, okta_group: 0, group: 2, policy: 3, resource: 5 }, not_counted: { people: 0, inactive_policies: 1 } }
    const policy = reconcileCounts(t, { user: 1, okta_group: 0, group: 2, policy: 2, resource: 5 }).find(c => c.kind === 'policy')!
    expect(policy.total).toBe(2)
    expect(policy.notDrawn).toBe(0)
    const only = { ...t, distinct: { ...t.distinct, policy: 1 } }
    expect(reconcileCounts(only, { user: 1, okta_group: 0, group: 2, policy: 0, resource: 5 }).some(c => c.kind === 'policy')).toBe(false)
  })
})
