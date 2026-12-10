/** 5.62.0: Settings > Add-ons says what state the Folder Builder add-on is in and turns it on or off behind a fresh MFA. */
import { fireEvent, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchAddons, setAddonEnabled } from '../../api/client'
import { renderWithClient } from '../../test/renderWithClient'
import { beginStepUp } from '../../utils/stepUp'
import type { AddonStatus } from '../../types'
import { AddonsSection } from './AddonsSection'

vi.mock('../../api/client', () => ({
  fetchAddons: vi.fn(), setAddonEnabled: vi.fn(),
  isStepUpRequired: (v: unknown) => typeof v === 'object' && v !== null && (v as { step_up_required?: boolean }).step_up_required === true,
}))
vi.mock('../../utils/stepUp', () => ({ beginStepUp: vi.fn() }))
vi.mock('../SettingsGate', () => ({ SettingsGate: ({ children }: { children: React.ReactNode }) => <>{children}</> }))
vi.mock('../../addons/folder-builder/components/FolderBuilderSettings', () => ({ default: () => <div>credential form</div> }))

function serve(over: Partial<AddonStatus>, refused_writes = 0) {
  const base: AddonStatus = { name: 'folder-builder', title: 'Folder Builder', active: false, enabled: false, installed: false, version: null, state: 'not_installed',
    core_version: '5.62.0', other_versions: [], signed_by: null }
  vi.mocked(fetchAddons).mockResolvedValue({ addons: { 'folder-builder': { ...base, ...over } }, mode: 'hosted', refused_writes })
}

beforeEach(() => { vi.clearAllMocks() })

describe('Settings > Add-ons', () => {
  it('says plainly that nothing is installed, with how to install it, and offers no button', async () => {
    serve({})
    renderWithClient(<AddonsSection onNotNow={vi.fn()} />)
    expect(await screen.findByText(/Not installed\. This install can only read from OPA and Okta\./)).toBeTruthy()
    expect(screen.getByRole('link', { name: 'How to install it' }).getAttribute('href')).toMatch(/folder-builder-addon\.md$/)
    expect(screen.queryByRole('button', { name: 'Turn on' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Turn off' })).toBeNull()
  })

  it('names the version it found when it is not the tool\'s (an add-on works with the exact version only)', async () => {
    serve({ other_versions: ['5.61.0'] })
    renderWithClient(<AddonsSection onNotNow={vi.fn()} />)
    expect(await screen.findByText(/A copy for version 5\.61\.0 is on the server, but this tool is version 5\.62\.0/)).toBeTruthy()
  })

  it('turns it on through the fresh MFA: a 202 hands the approval to the gate and remembers what to reopen', async () => {
    serve({ installed: true, version: '5.62.0', state: 'off', signed_by: 'ABCDEF0123456789' })
    vi.mocked(setAddonEnabled).mockResolvedValue({ step_up_required: true, action_id: 'a1', action: 'addon.enable' } as never)
    renderWithClient(<AddonsSection onNotNow={vi.fn()} />)
    expect(await screen.findByText(/Installed \(version 5\.62\.0, signed with key ABCDEF0123456789\) and turned off/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Turn on' }))
    await vi.waitFor(() => expect(beginStepUp).toHaveBeenCalled())
    expect(setAddonEnabled).toHaveBeenCalledWith('folder-builder', true)
    expect(vi.mocked(beginStepUp).mock.calls[0][0]).toBe('a1')
    expect(vi.mocked(beginStepUp).mock.calls[0][1]).toMatchObject({ kind: 'environment_change', action: 'addon.enable', reopen: 'addons', label: 'Turn on Folder Builder' })
  })

  it('turns it off the same way, and shows the credential form only while it is on', async () => {
    serve({ installed: true, version: '5.62.0', state: 'on', active: true, enabled: true })
    vi.mocked(setAddonEnabled).mockResolvedValue({ step_up_required: true, action_id: 'a2', action: 'addon.disable' } as never)
    renderWithClient(<AddonsSection onNotNow={vi.fn()} />)
    expect(await screen.findByText('credential form')).toBeTruthy()
    expect(screen.getByText(/uses a credential of its own|credential of their own|a credential of its own/i)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Turn off' }))
    await vi.waitFor(() => expect(beginStepUp).toHaveBeenCalled())
    expect(vi.mocked(beginStepUp).mock.calls[0][1]).toMatchObject({ action: 'addon.disable', reopen: 'addons' })
  })

  it('a refused package says why, that nothing of it ran, and offers no way to turn it on', async () => {
    serve({ installed: true, state: 'refused', reason: 'file_mismatch', reason_text: 'routes.py was changed after it was installed.', enabled: true })
    renderWithClient(<AddonsSection onNotNow={vi.fn()} />)
    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toMatch(/was not loaded\. routes\.py was changed after it was installed\. Nothing it contains has run\./)
    expect(screen.queryByRole('button', { name: 'Turn on' })).toBeNull()
  })

  it('warns when the tool refused requests that were not reads (it never should)', async () => {
    serve({}, 3)
    renderWithClient(<AddonsSection onNotNow={vi.fn()} />)
    expect(await screen.findByText(/refused 3 request\(s\) that were not reads/)).toBeTruthy()
  })
})
