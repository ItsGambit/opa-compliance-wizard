import { render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { layoutForWidth, WIDE_MIN_WIDTH } from './layout'
import { UserDetail } from './UserDetail'
import { grantsText } from '../../utils/userGrants'
import { exampleModel } from '../../test/accessFixtures'
import { rulesGrantedToGroupIds } from '../../utils/policy'

describe('the Users view layout (the approved design: a 300 px rail with the detail beside it)', () => {
  it('can be asked to sit side by side from 900 px, the other views keep 1100', () => {
    expect(layoutForWidth(960)).toBe('narrow')
    expect(layoutForWidth(960, 900)).toBe('wide')
    expect(layoutForWidth(899, 900)).toBe('narrow')
    expect(layoutForWidth(WIDE_MIN_WIDTH)).toBe('wide')
  })
})

describe('grantsText', () => {
  it('counts what a rule resolves to, by kind and project, and shows the rows that are not named beside the count', () => {
    const rule = { resource_type_label: 'Servers', resource_type: 'server', resolutions: [
      { kind: 'resolved', id: 'a', resource_kind: 'individual_server', project_name: 'payments-prod' },
      { kind: 'resolved', id: 'b', resource_kind: 'individual_server', project_name: 'payments-prod' },
      { kind: 'resolved', id: 'c', resource_kind: 'secret_folder', project_name: 'finance' },
      { kind: 'not_named', heading: 'label env=prod', rule_text: 'label env=prod', reason: { category: 'rule_open', code: 'label_case_open', text: 'x' } },
    ] } as never
    expect(grantsText([rule])).toBe('2 servers in payments-prod; 1 secret folder in finance (+1 not-named row)')
    expect(grantsText([{ resolutions: [] } as never])).toBe('nothing named')
  })
})

describe('UserDetail', () => {
  const user = exampleModel.users[0]
  const groupIds = new Set(user.groups.map(g => g.id))
  const grants = rulesGrantedToGroupIds(exampleModel.policies, groupIds)

  it('has the name, one counts line and a Groups disclosure, and no policy table', () => {
    render(<UserDetail user={user} model={exampleModel as never} grants={grants} groupIds={groupIds} namedResources={2}
      okta={{ state: 'ACTIVE', flag: null, capturedAt: '2026-10-21T02:31:00.000Z' }} />)
    const card = screen.getByRole('region', { name: 'Selected user' })
    expect(within(card).getByTestId('user-counts').textContent).toMatch(/^3 groups, \d+ polic(y|ies) \(\d+ in effect\), 2 named resources$/)
    expect(within(card).getByText(/^Groups \(3\)/)).toBeTruthy()
    expect(within(card).queryByRole('table')).toBeNull()
    expect(within(card).queryByRole('link', { name: 'Resource evidence' })).toBeNull()
    expect(within(card).getByText(/^Okta: active/)).toBeTruthy()
  })

  it('says what was not read in words, never as zero', () => {
    render(<UserDetail user={{ ...user, groups_error: 'x' } as never} model={exampleModel as never} grants={[]} groupIds={new Set()} namedResources={null} />)
    expect(screen.getByTestId('user-counts').textContent).toBe('Groups not read, Policies unknown, Resources unknown')
  })
})
