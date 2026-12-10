/** 5.62.0: Folder Builder asks for a fresh MFA before a change, shows how long it stays open, and says so plainly in local mode. */
import { fireEvent, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchAddons, startFolderBuilderUnlock } from '../../../api/client'
import { renderWithClient } from '../../../test/renderWithClient'
import { beginStepUp } from '../../../utils/stepUp'
import { UnlockBar } from './UnlockBar'

vi.mock('../../../api/client', () => ({
  fetchAddons: vi.fn(), startFolderBuilderUnlock: vi.fn(),
  isStepUpRequired: (v: unknown) => typeof v === 'object' && v !== null && (v as { step_up_required?: boolean }).step_up_required === true,
}))
vi.mock('../../../utils/stepUp', () => ({ beginStepUp: vi.fn() }))

function serve(unlock: { required: boolean; seconds_left: number }) {
  vi.mocked(fetchAddons).mockResolvedValue({ mode: unlock.required ? 'hosted' : 'local',
    addons: { 'folder-builder': { name: 'folder-builder', title: 'Folder Builder', active: true, enabled: true, unlock } } })
}

beforeEach(() => { vi.clearAllMocks() })

describe('UnlockBar', () => {
  it('locked: says what needs the second factor and what does not, and starts the approval', async () => {
    serve({ required: true, seconds_left: 0 })
    vi.mocked(startFolderBuilderUnlock).mockResolvedValue({ step_up_required: true, action_id: 'u1', action: 'folder_builder.unlock' } as never)
    renderWithClient(<UnlockBar />)
    expect(await screen.findByText(/Creating, changing or deleting anything in OPA or Okta needs a fresh MFA\. You can still load, edit and preview a tree without it\./)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Confirm with MFA' }))
    await vi.waitFor(() => expect(beginStepUp).toHaveBeenCalled())
    expect(vi.mocked(beginStepUp).mock.calls[0][0]).toBe('u1')
    expect(vi.mocked(beginStepUp).mock.calls[0][1]).toMatchObject({ kind: 'environment_change', action: 'folder_builder.unlock', reopen: 'builder' })
  })

  it('unlocked: shows the minutes left and no button', async () => {
    serve({ required: true, seconds_left: 540 })
    renderWithClient(<UnlockBar />)
    expect(await screen.findByText(/Unlocked for changes in OPA and Okta · 9 min left/)).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Confirm with MFA' })).toBeNull()
  })

  it('the last minute is counted in seconds', async () => {
    serve({ required: true, seconds_left: 40 })
    renderWithClient(<UnlockBar />)
    expect(await screen.findByText(/Expires in (40|39) s/)).toBeTruthy()
  })

  it('local mode: no second factor exists, and the page says so rather than pretending', async () => {
    serve({ required: false, seconds_left: 0 })
    renderWithClient(<UnlockBar />)
    expect(await screen.findByText(/No MFA in local mode/)).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Confirm with MFA' })).toBeNull()
  })
})
