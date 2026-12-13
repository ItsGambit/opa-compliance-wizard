import { describe, expect, it } from 'vitest'
import type { PolicyRule } from '../types'
import { ruleCounts, ruleRows } from './ruleResources'

/** The browser's expander against the fixture the resolver generates (tests/fixtures/naming/expander_cases.json, checked against the Python expander by
 * tests/test_expander_fixture_5680.py): the same rules, the same ids, the same counts, the same owners. */
const files = import.meta.glob('../../../tests/fixtures/naming/expander_cases.json', { eager: true, import: 'default' }) as Record<string, {
  servers: never[]
  server_sets: Record<string, string[]>
  cases: Record<string, { rule: PolicyRule; expected_ids: string[]; expected_counts: { named: number; not_named: number; standing: number }; expected_owned: Record<string, number> }>
}>
const data = Object.values(files)[0]

describe('the expanders agree on the shared fixture', () => {
  it('loads the fixture', () => {
    expect(data).toBeTruthy()
    expect(Object.keys(data.cases).length).toBeGreaterThanOrEqual(7)
  })
  for (const [name, c] of Object.entries(data?.cases ?? {})) {
    it(`${name}: the same rows, counts and owners`, () => {
      const model = { servers: data.servers, server_sets: data.server_sets }
      const rows = ruleRows(c.rule, model)
      expect(rows.map(r => r.id).sort()).toEqual(c.expected_ids)
      const counts = ruleCounts(c.rule, model)
      expect({ named: counts.named, not_named: counts.notNamed, standing: counts.standing }).toEqual(c.expected_counts)
      const owned: Record<string, number> = {}
      for (const r of rows) if (r.account_type === 'INDIVIDUAL' && typeof r.owner === 'string') owned[r.owner] = (owned[r.owner] ?? 0) + 1
      expect(owned).toEqual(c.expected_owned)
    })
  }
})
