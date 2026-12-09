/** Users view: the reference Access Explorer layout (rail + sections + rows). */
import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { removeUserFromGroup } from '../addons/folder-builder/api'
import { useAddons, useUserResourceAccess } from '../api/hooks'
import { exampleModel, exampleUser } from '../test/accessFixtures'
import { renderWithClient } from '../test/renderWithClient'
import type { AccessModel } from '../types'
import { UsersTab } from './UsersTab'

vi.mock('../addons/folder-builder/api', () => ({ removeUserFromGroup: vi.fn() }))
vi.mock('../api/hooks', () => ({ useUserResourceAccess: vi.fn(), useAddons: vi.fn() }))
vi.mock('./ExportButtons', () => ({ ExportButtons: ({ filenameBase }: { filenameBase: string }) => <div>export {filenameBase}</div> }))

const lookupResult = (data: unknown) => ({ data, isError: false, error: null, refetch: vi.fn(), isFetching: false })

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(useUserResourceAccess).mockReturnValue(lookupResult(undefined) as never)
  // the Folder Builder add-on is on: it supplies the Remove controls (see GroupRemoveSlot)
  vi.mocked(useAddons).mockReturnValue({ data: { addons: { 'folder-builder': { active: true } } } } as never)
  vi.mocked(removeUserFromGroup).mockResolvedValue({ group_id: 'g1' } as never)
})

function open(model: AccessModel = exampleModel, onRemoved = vi.fn()) {
  renderWithClient(<UsersTab model={model} onUserGroupRemoved={onRemoved} />)
  const options = screen.getAllByRole('option')
  fireEvent.click(options.find(o => o.textContent?.includes('Example Admin') || o.textContent?.includes('admin@example.test')) ?? options[0])
  return onRemoved
}

describe('UsersTab', () => {
  it('asks for a user first', () => {
    renderWithClient(<UsersTab model={exampleModel} onUserGroupRemoved={vi.fn()} />)
    expect(screen.getByText(/Select a user to see everything/)).toBeTruthy()
  })

  it('shows the identity beside the rail, the policy table, per-type counts, groups and the sections', () => {
    open()
    const rail = screen.getByRole('complementary')
    const detail = screen.getByRole('region', { name: 'Selected user' })  // beside the rail, as in the approved design
    expect(within(detail).getAllByText('Example Admin').length).toBeGreaterThan(0)
    expect(within(detail).getByText(/admin@example\.test · human · \d+ groups? → \d+ polic/)).toBeTruthy()
    expect(within(detail).getByRole('link', { name: 'Resource evidence (live + archive)' })).toBeTruthy()
    expect(within(detail).getAllByRole('columnheader').map(h => h.textContent)).toEqual(['Policy', 'Via group', 'Grants', 'Conditions'])  // no "Last accessed" column: no per-policy source
    expect(within(detail).getByText(/→ 2 servers, 3 SaaS accounts/)).toBeTruthy()  // the counts are in the summary line
    expect(within(rail).getByRole('button', { name: /3\s*groups/ })).toBeTruthy()
    expect(screen.getByText('lab-linux-example-01')).toBeTruthy()
  })

  it('a row shows what they can do, how they get it and last used, and expands inline', () => {
    vi.mocked(useUserResourceAccess).mockReturnValue(lookupResult({
      s1: { resource_kind: 'x', supported: true, events: [] },
    }) as never)
    open()
    const row = screen.getByRole('button', { name: /lab-linux-example-01/ })
    expect(row.textContent).toContain('View the password')
    expect(row.textContent).toContain('Example-All-Users')
    expect(row.textContent).toContain('Never used') // tracked, no event in the lookup
    fireEvent.click(row)
    const detail = screen.getByRole('region', { name: 'Details for lab-linux-example-01' })
    expect(within(detail).getByText('How they get it')).toBeTruthy()
    expect(within(detail).getByText(/MFA required/)).toBeTruthy()
  })

  it('removes the user from a group only after the confirm step, with the blast-radius warning', async () => {
    const onRemoved = open()
    fireEvent.click(screen.getByRole('button', { name: /lab-linux-example-01/ }))
    const detail = screen.getByRole('region', { name: 'Details for lab-linux-example-01' })
    fireEvent.click(await within(detail).findByRole('button', { name: 'Remove from group admin@example.test from Example-All-Users' }))
    expect(removeUserFromGroup).not.toHaveBeenCalled()
    // Example-All-Users backs two policies in the fixture: one other
    expect(within(detail).getByText(/also backs 1 other policy/)).toBeTruthy()
    fireEvent.click(within(detail).getByRole('button', { name: 'Yes, remove' }))
    await waitFor(() => expect(removeUserFromGroup).toHaveBeenCalledWith('g1', 'admin@example.test'))
    await waitFor(() => expect(onRemoved).toHaveBeenCalledWith('u1', 'g1'))
  })

  it('the rail groups list offers Remove only for groups that grant something, same confirm step', async () => {
    const onRemoved = open()
    const rail = screen.getByRole('complementary')
    fireEvent.click(within(rail).getByRole('button', { name: /3\s*groups/ }))
    // g3 (Example-No-Policy) backs no policy: listed, but not removable here
    expect(within(rail).getByText('Example-No-Policy')).toBeTruthy()
    await within(rail).findAllByRole('button', { name: /^Remove admin@example.test from/ })
    expect(within(rail).getAllByRole('button', { name: /^Remove admin@example.test from/ }).length).toBe(2)
    fireEvent.click(within(rail).getByRole('button', { name: 'Remove admin@example.test from Example-Linux-Admins' }))
    fireEvent.click(within(rail).getByRole('button', { name: 'Yes, remove' }))
    await waitFor(() => expect(removeUserFromGroup).toHaveBeenCalledWith('g2', 'admin@example.test'))
    await waitFor(() => expect(onRemoved).toHaveBeenCalled())
  })

  it('offers no Remove control at all while the Folder Builder add-on is off', async () => {
    vi.mocked(useAddons).mockReturnValue({ data: { addons: { 'folder-builder': { active: false } } } } as never)
    open()
    fireEvent.click(screen.getByRole('button', { name: /lab-linux-example-01/ }))
    const detail = screen.getByRole('region', { name: 'Details for lab-linux-example-01' })
    await new Promise(r => setTimeout(r, 20))
    expect(within(detail).queryByRole('button', { name: /^Remove from group/ })).toBeNull()
  })

  it('a service account has no last-accessed lookup and says why', () => {
    const model = { ...exampleModel, users: [{ ...exampleUser, user_type: 'service' as const }] } as AccessModel
    open(model)
    expect(screen.getByText(/No Okta identity/)).toBeTruthy()
    expect(vi.mocked(useUserResourceAccess).mock.calls.at(-1)?.[2]).toBe(false)
    expect(screen.queryByRole('checkbox', { name: /Used in the period read/ })).toBeNull()
  })

  it('says so when no policy grants anything', () => {
    const model = { ...exampleModel, policies: [] } as unknown as AccessModel
    open(model)
    expect(screen.getByText("No policy grants access via this user's groups.")).toBeTruthy()
  })

  it('C4: a user whose groups could not be read is not shown as having no access', () => {
    const model = { ...exampleModel, users: [{ ...exampleUser, groups: [], groups_error: true }] } as unknown as AccessModel
    open(model)
    expect(screen.getByText(/Groups could not be read for this user, so it is not known what they can access/)).toBeTruthy()
    expect(screen.getByText(/so their access is unknown/)).toBeTruthy()
    expect(screen.queryByText("No policy grants access via this user's groups.")).toBeNull()
  })

  it('5.51.0: the rail has no count tiles, Filter menu or CSV/MD buttons, and the summary line carries the counts', () => {
    open()
    expect(screen.queryByRole('button', { name: /Filter/ })).toBeNull()
    expect(screen.queryByRole('button', { name: /^(CSV|MD)$/ })).toBeNull()
    const card = screen.getByRole('region', { name: 'Selected user' })
    expect(within(card).getByText(/\d+ groups? → \d+ polic(y|ies) → \d+ [a-z]/)).toBeTruthy()
    expect(screen.getAllByText(/Policy grants come from the stored OPA scan/)).toHaveLength(1)
  })

  it('shows the coverage note, the count chip and the evidence in the opened row', () => {
    vi.mocked(useUserResourceAccess).mockReturnValue(lookupResult({
      s1: {
        resource_kind: 'individual_server_account', supported: true, complete: true, source: 'archive+live', uses: 12, window_days: 120,
        coverage_from: '2026-06-20T00:00:00.000Z', last_synced_at: '2026-10-18T06:00:00.000Z', event_types: ['pam.gateway_creds.issue'],
        events: [{ published: '2026-10-17T00:00:00Z', request_id: 'req-1', outcome: 'SUCCESS', event_type: 'pam.gateway_creds.issue', matched_by: 'server' }],
      },
    }) as never)
    open()
    expect(screen.getByTestId('evidence-note').textContent).toContain('Last used reads archive + live')
    expect(screen.getByTestId('evidence-note').textContent).toContain('covers 2026-06-20 to now')
    const row = screen.getByRole('button', { name: /lab-linux-example-01/ })
    expect(row.textContent).toContain('12 uses · 120d')
    fireEvent.click(row)
    const detail = screen.getByRole('region', { name: 'Details for lab-linux-example-01' })
    expect(within(detail).getByRole('table', { name: 'Recent activity' })).toBeTruthy()
    expect(within(detail).getByText(/^Source: archive \+ live/)).toBeTruthy()
  })

  it('the Privileged chip counts people in a group that carries an OPA admin role, and narrows the rail (5.57.0)', () => {
    const model = { ...exampleModel, resource_groups: [], groups: [{ id: 'g1', name: 'Group A', roles: ['pam_admin'] }, { id: 'g2', name: 'Group B', roles: [] }, { id: 'g3', name: 'Group C', roles: ['resource_admin'], deleted_at: '2026-01-01T00:00:00Z' }],
      users: [
        { ...exampleUser, id: 'p1', name: 'one@example.test', details: { full_name: 'Person One' }, groups: [{ id: 'g1', name: 'Group A' }] },
        { ...exampleUser, id: 'p2', name: 'two@example.test', details: { full_name: 'Person Two' }, groups: [{ id: 'g2', name: 'Group B' }] },
        { ...exampleUser, id: 'p3', name: 'three@example.test', details: { full_name: 'Person Three' }, groups: [{ id: 'g3', name: 'Group C' }] },   // a deleted group grants nothing
      ] } as unknown as AccessModel
    renderWithClient(<UsersTab model={model} onUserGroupRemoved={vi.fn()} />)
    const chip = screen.getByRole('button', { name: /^Privileged/ })
    expect(chip.textContent).toBe('Privileged 1')
    fireEvent.click(chip)
    expect(screen.getAllByRole('option')).toHaveLength(1)
    expect(screen.getAllByRole('option')[0].textContent).toContain('Person One')
  })

  it('the Privileged chip matches the server rule: upper-case roles, and members of delegated resource admin groups (5.57.0)', () => {
    const model = { ...exampleModel,
      groups: [{ id: 'g1', name: 'Group A', roles: ['PAM_Admin'] }, { id: 'g2', name: 'Group B', roles: ['viewer'] }, { id: 'g3', name: 'Group C', roles: [] }],
      resource_groups: [{ id: 'r1', name: 'RG', delegated_resource_admin_groups: [{ id: 'g3', name: 'Group C' }] }],
      users: [
        { ...exampleUser, id: 'p1', name: 'one@example.test', groups: [{ id: 'g1', name: 'Group A' }] },
        { ...exampleUser, id: 'p2', name: 'two@example.test', groups: [{ id: 'g2', name: 'Group B' }] },
        { ...exampleUser, id: 'p3', name: 'three@example.test', groups: [{ id: 'g3', name: 'Group C' }] },
      ] } as unknown as AccessModel
    renderWithClient(<UsersTab model={model} onUserGroupRemoved={vi.fn()} />)
    expect(screen.getByRole('button', { name: /^Privileged/ }).textContent).toBe('Privileged 2')
  })
})
