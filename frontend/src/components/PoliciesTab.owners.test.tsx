/** H1 (5.70.0 review): the Policies view opens a policy that holds individual Active Directory accounts in each owner state, and it still opens when the
 * history answer has no `rows` (a slow or partial answer must degrade, never crash the page). */
import { fireEvent, render, screen, within } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { policy, resolved, rule } from '../test/accessFixtures'
import type { AccessModel, ResolvedRow } from '../types'
import { PoliciesTab } from './PoliciesTab'
import { setRuleModel } from '../utils/ruleResources'

vi.mock('../api/hooks', () => ({ useEnvironments: () => ({ data: { active: 'example' } }), useResourceHistory: () => ({ data: {}, isLoading: false, isError: false }) }))
vi.mock('./ExportButtons', () => ({ ExportButtons: () => null }))

const ad = (id: string, name: string, owner: string | null, extra: Partial<ResolvedRow> = {}) => ({
  ...(resolved(id, name, 'individual_active_directory_account') as ResolvedRow),
  account_type: 'INDIVIDUAL' as const, owner, owner_name: owner ? 'Example Admin' : null, owner_in_scan: owner ? true : null, owner_is_principal: owner ? true : null, ...extra,
})

describe('PoliciesTab with individual accounts', () => {
  const model = () => {
    const p = policy('pol3', 'Directory accounts', [{ id: 'g1', name: 'Example-All-Users' }], [rule('Accounts', 'Active Directory accounts', [
      ad('ad1', 'example-admin', 'u1'),
      ad('ad2', 'orphan-account', null),
      ad('ad3', 'gone-owner', 'u9', { owner_in_scan: false }),
      ad('ad4', 'not-principal', 'u2', { owner_is_principal: false }),
    ], { resource_type: 'active_directory_based_resource' })])
    const m = { policies: [p], groups: [], users: [], resource_groups: [], projects: [], servers: [], assignments: [], relationships: [] } as unknown as AccessModel
    setRuleModel(m)
    return m
  }

  it('opens, shows each owner state in words, and does not crash on a history answer without rows', () => {
    render(<PoliciesTab model={model()} />)
    fireEvent.click(screen.getByRole('button', { name: /Directory accounts/ }))
    const detail = screen.getByRole('region', { name: 'Details for Directory accounts' })
    for (const text of ['No matched person', 'Matched person not in the latest scan', "Owner is not in this policy's groups: gives no access"]) {
      expect(within(detail).getAllByText(new RegExp(text.replace(/[.*+?^${}()|[\]\\]/g, '\\$&'))).length).toBeGreaterThan(0)
    }
  })
})
