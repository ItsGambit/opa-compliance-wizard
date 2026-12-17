/** The Folder Builder add-on supplies the Access Explorer's Remove-from-group controls: confirm step, blast-radius warning, the change itself. */
import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { removeUserFromGroup } from '../api'
import { useAddons, useUserResourceAccess } from '../../../api/hooks'
import { exampleModel } from '../../../test/accessFixtures'
import { renderWithClient } from '../../../test/renderWithClient'
import type { AccessModel } from '../../../types'
import { UsersTab } from '../../../components/UsersTab'

vi.mock('../api', () => ({ removeUserFromGroup: vi.fn() }))
vi.mock('../../../api/hooks', () => ({ useEnvironments: vi.fn(() => ({ data: undefined })), useUserResourceAccess: vi.fn(), useAddons: vi.fn(), useLiveAccessCheck: vi.fn(() => ({ mutate: vi.fn(), isPending: false })) }))
vi.mock('../../../components/ExportButtons', () => ({ ExportButtons: ({ filenameBase }: { filenameBase: string }) => <div>export {filenameBase}</div> }))

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(useUserResourceAccess).mockReturnValue({ data: undefined, isError: false, error: null, refetch: vi.fn(), isFetching: false, dataUpdatedAt: 0 } as never)
  vi.mocked(useAddons).mockReturnValue({ data: { addons: { 'folder-builder': { active: true } } } } as never)
  vi.mocked(removeUserFromGroup).mockResolvedValue({ group_id: 'g1' } as never)
})

function open(model: AccessModel = exampleModel, onRemoved = vi.fn()) {
  renderWithClient(<UsersTab model={model} onUserGroupRemoved={onRemoved} />)
  const options = screen.getAllByRole('option')
  fireEvent.click(options.find(o => o.textContent?.includes('Example Admin') || o.textContent?.includes('admin@example.test')) ?? options[0])
  return onRemoved
}

describe('Remove from group, supplied by the add-on', () => {
  it('removes the user from a group only after the confirm step, with the blast-radius warning', async () => {
    const onRemoved = open()
    fireEvent.click(screen.getByRole('button', { name: /^lab-linux-example-01/ }))
    const detail = screen.getByRole('complementary', { name: 'Details' })
    fireEvent.click(await within(detail).findByRole('button', { name: 'Remove from group admin@example.test from Example-All-Users' }))
    expect(removeUserFromGroup).not.toHaveBeenCalled()
    // Example-All-Users backs two policies in the fixture: one other
    expect(within(detail).getByText(/also backs 1 other policy/)).toBeTruthy()
    expect(within(detail).getByText(/Remove 'Example Admin' from 'Example-All-Users'\? Access that only this group gives them ends\./)).toBeTruthy()   // the confirm names the person as every screen does
    fireEvent.click(within(detail).getByRole('button', { name: 'Remove' }))
    await waitFor(() => expect(removeUserFromGroup).toHaveBeenCalledWith('g1', 'admin@example.test'))
    await waitFor(() => expect(onRemoved).toHaveBeenCalledWith('u1', 'g1'))
  })

  it('the rail groups list offers Remove only for groups that grant something, same confirm step', async () => {
    const onRemoved = open()
    const rail = screen.getByRole('region', { name: 'Selected user' })
    fireEvent.click(within(rail).getByText(/^Groups \(3\)/))
    // g3 (Example-No-Policy) backs no policy: listed, but not removable here
    expect(within(rail).getByText('Example-No-Policy')).toBeTruthy()
    await within(rail).findAllByRole('button', { name: /^Remove admin@example.test from/ })
    expect(within(rail).getAllByRole('button', { name: /^Remove admin@example.test from/ }).length).toBe(2)
    fireEvent.click(within(rail).getByRole('button', { name: 'Remove admin@example.test from Example-Linux-Admins' }))
    fireEvent.click(within(rail).getByRole('button', { name: 'Remove' }))
    await waitFor(() => expect(removeUserFromGroup).toHaveBeenCalledWith('g2', 'admin@example.test'))
    await waitFor(() => expect(onRemoved).toHaveBeenCalled())
  })
})
