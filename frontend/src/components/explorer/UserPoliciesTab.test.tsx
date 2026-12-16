import { fireEvent, render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { MFA, notNamed, policy, resolved, rule } from '../../test/accessFixtures'
import type { AccessModel, ResolvedRow } from '../../types'
import { rulesGrantedToGroupIds } from '../../utils/policy'
import { UserPoliciesTab } from './UserPoliciesTab'

const G = [{ id: 'g1', name: 'Group One' }]
const user = { id: 'u1', name: 'user@example.com', groups: G } as never

describe('the Policies tab of a person', () => {
  const policies = [
    policy('p1', 'Active Policy', G, [rule('R', 'Servers', [resolved('s1', 'host-1', 'individual_server') as ResolvedRow, notNamed('Servers labelled env = prod')], { conditions: [MFA] })]),
    policy('p2', 'Switched Off', G, [rule('R', 'Servers', [resolved('s2', 'host-2', 'individual_server') as ResolvedRow])], { active: false }),
  ]
  const grants = rulesGrantedToGroupIds(policies, new Set(['g1']))
  const view = () => render(<UserPoliciesTab user={user} model={{} as AccessModel} grants={grants} groupIds={new Set(['g1'])} />)

  it('counts policies and those in effect, hides inactive ones behind "Show <n> inactive", and says what each gives access to', () => {
    view()
    expect(screen.getByText('2 policies, 1 in effect')).toBeTruthy()
    expect(screen.queryByText('Switched Off')).toBeNull()
    const row = screen.getByRole('row', { name: /Active Policy/ })
    expect(within(row).getByText(/1 server \(\+1 not-named row\)/)).toBeTruthy()
    expect(within(row).getByText(/MFA required/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Show 1 inactive' }))
    expect(screen.getByText('Switched Off')).toBeTruthy()
    expect(screen.getByText('Not in effect')).toBeTruthy()
    expect(screen.getByText('Counts come from the stored OPA scan.')).toBeTruthy()
  })

  it('says so when nothing is granted', () => {
    render(<UserPoliciesTab user={user} model={{} as AccessModel} grants={[]} groupIds={new Set()} />)
    expect(screen.getByText(/No policy in the stored scan grants access/)).toBeTruthy()
  })
})
