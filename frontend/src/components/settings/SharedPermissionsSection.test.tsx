/** 5.42.0: the admin's global defaults for shared environments. */
import { fireEvent, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchSettingsStatus, fetchSharedPermissions, saveSharedPermissions } from '../../api/client'
import { renderWithClient } from '../../test/renderWithClient'
import type { SharedPermissionsResponse } from '../../types'
import { beginStepUp } from '../../utils/stepUp'
import { SharedPermissionsSection } from './SharedPermissionsSection'

vi.mock('../../api/client', async importOriginal => {
  const actual = await importOriginal<typeof import('../../api/client')>()
  return { ...actual, fetchSharedPermissions: vi.fn(), saveSharedPermissions: vi.fn(), fetchSettingsStatus: vi.fn() }
})
vi.mock('../../utils/stepUp', async importOriginal => {
  const actual = await importOriginal<typeof import('../../utils/stepUp')>()
  return { ...actual, beginStepUp: vi.fn() }
})

const DATA: SharedPermissionsResponse = {
  capabilities: [
    { key: 'live_read', label: 'Live read queries', description: 'Reads with the owner’s credentials.', builtin: 'allow' },
    { key: 'sync_now', label: 'Run Sync now', description: 'Starts a sync.', builtin: 'deny' },
  ] as SharedPermissionsResponse['capabilities'],
  defaults: {
    live_read: { value: 'allow', source: 'built_in', updated_at: null, updated_by: null },
    sync_now: { value: 'allow', source: 'default', updated_at: 'x', updated_by: 'admin@example.com' },
  } as SharedPermissionsResponse['defaults'],
  environments: {},
}

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(fetchSettingsStatus).mockResolvedValue({ mode: 'local', mfa: false, unlocked: true, unlocked_until: null, seconds_left: 0, local_notice: 'No MFA in local mode. (test)' })
  vi.mocked(fetchSharedPermissions).mockResolvedValue(DATA)
})

describe('SharedPermissionsSection', () => {
  it('shows each capability as a labelled choice with its value and source; saves only what changed, via MFA', async () => {
    renderWithClient(<SharedPermissionsSection onNotNow={() => {}} />)
    const live = (await screen.findByLabelText('Live read queries')) as HTMLSelectElement
    const sync = screen.getByLabelText('Run Sync now') as HTMLSelectElement
    expect(live.value).toBe('inherit')
    expect(sync.value).toBe('allow')
    expect(screen.getByText(/from the global default/)).toBeTruthy()
    expect(screen.getByText(/from the built-in default/)).toBeTruthy()
    const save = screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement
    expect(save.disabled).toBe(true)
    fireEvent.change(live, { target: { value: 'deny' } })
    expect(save.disabled).toBe(false)
    vi.mocked(saveSharedPermissions).mockResolvedValue({ step_up_required: true, action_id: 'a1', action: 'shared_permissions.update' })
    fireEvent.click(save)
    await waitFor(() => expect(saveSharedPermissions).toHaveBeenCalledWith({ live_read: 'deny' }))
    await waitFor(() => expect(beginStepUp).toHaveBeenCalledWith('a1', expect.objectContaining({ reopen: 'shared_permissions' })))
  })

  it('"Discard changes" puts the stored values back, with no confirmation', async () => {
    renderWithClient(<SharedPermissionsSection onNotNow={() => {}} />)
    const live = (await screen.findByLabelText('Live read queries')) as HTMLSelectElement
    fireEvent.change(live, { target: { value: 'deny' } })
    expect(live.value).toBe('deny')
    fireEvent.click(screen.getByRole('button', { name: 'Discard changes' }))
    expect(live.value).toBe('inherit')
  })

  it('hosted mode: the button says "Verify and save" and the MFA line is shown; local mode shows neither', async () => {
    vi.mocked(fetchSettingsStatus).mockResolvedValue({ mode: 'hosted', mfa: true, unlocked: true, unlocked_until: null, seconds_left: 500, local_notice: null })
    renderWithClient(<SharedPermissionsSection onNotNow={() => {}} />)
    await screen.findByLabelText('Live read queries')
    expect(screen.getByRole('button', { name: 'Verify and save' })).toBeTruthy()
    expect(screen.getByText('Saving asks for a fresh MFA approval and is written to the audit log.')).toBeTruthy()
  })

  it('the local-mode footer does not mention MFA', async () => {
    renderWithClient(<SharedPermissionsSection onNotNow={() => {}} />)
    await screen.findByLabelText('Live read queries')
    expect(screen.queryByText(/fresh MFA approval/)).toBeNull()
  })
})
