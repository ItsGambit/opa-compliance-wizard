/** 5.62.0: Folder Builder asks for a fresh MFA before a change, shows how long it stays open, and says so plainly in local mode. */
import { fireEvent, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchAddons, startFolderBuilderUnlock } from '../../../api/client'
import { renderWithClient } from '../../../test/renderWithClient'
import { beginStepUp } from '../../../utils/stepUp'
import { UnlockBar } from './UnlockBar'
import { announcement } from '../utils/unlockTime'
import { takeDraft, saveDraft } from '../utils/draft'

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
    expect(screen.getByRole('status').textContent).toBe('Unlocked for changes in OPA and Okta, 9 minutes left')   // what a screen reader hears: by the minute
    expect(screen.queryByRole('button', { name: 'Confirm with MFA' })).toBeNull()
  })

  it('the last minute is counted in seconds', async () => {
    serve({ required: true, seconds_left: 40 })
    renderWithClient(<UnlockBar />)
    expect(await screen.findByText(/Expires in (40|39) s/)).toBeTruthy()
    expect(screen.getByRole('status').textContent).toBe('Unlocked for changes in OPA and Okta, 1 minute left')      // the seconds are for the eyes only
    expect(screen.getByRole('button', { name: 'Confirm again' })).toBeTruthy()
  })

  it('local mode: no second factor exists, and the page says so rather than pretending', async () => {
    serve({ required: false, seconds_left: 0 })
    renderWithClient(<UnlockBar />)
    expect(await screen.findByText(/No MFA in local mode/)).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Confirm with MFA' })).toBeNull()
  })

  it('from Settings it says typed credentials are not kept, and returns to Settings', async () => {
    serve({ required: true, seconds_left: 0 })
    vi.mocked(startFolderBuilderUnlock).mockResolvedValue({ step_up_required: true, action_id: 'u2', action: 'folder_builder.unlock' } as never)
    renderWithClient(<UnlockBar returnTo="addons" />)
    expect(await screen.findByText(/is not kept while you sign in: confirm first, then type it/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Confirm with MFA' }))
    await vi.waitFor(() => expect(beginStepUp).toHaveBeenCalled())
    expect(vi.mocked(beginStepUp).mock.calls[0][1]).toMatchObject({ reopen: 'addons' })
    expect(takeDraft()).toBeNull()                           // Settings keeps no tree
  })

  it('from the builder the tree is kept across the approval, once, and no credential is ever stored', async () => {
    serve({ required: true, seconds_left: 0 })
    vi.mocked(startFolderBuilderUnlock).mockResolvedValue({ step_up_required: true, action_id: 'u3', action: 'folder_builder.unlock' } as never)
    sessionStorage.clear()
    saveDraft({ nodes: [{ id: 'n1', name: 'Prod', description: 'd', children: [] }] as never, resourceGroupId: 'rg1', projectId: 'p1' })
    renderWithClient(<UnlockBar />)
    expect(await screen.findByText(/Your tree is kept while you sign in/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Confirm with MFA' }))
    await vi.waitFor(() => expect(beginStepUp).toHaveBeenCalled())
    expect(vi.mocked(beginStepUp).mock.calls[0][1]).toMatchObject({ reopen: 'builder' })
    expect(Object.values(sessionStorage).join('')).not.toMatch(/secret|token|password/i)
    const back = takeDraft()
    expect(back?.resourceGroupId).toBe('rg1')
    expect(takeDraft()).toBeNull()                           // one use
  })

  it('announces by the minute, then the last half minute', () => {
    expect(announcement(600)).toMatch(/10 minutes left/)
    expect(announcement(61)).toMatch(/2 minutes left/)
    expect(announcement(45)).toMatch(/1 minute left/)
    expect(announcement(20)).toMatch(/less than 30 seconds left/)
  })
})
