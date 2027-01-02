/** 5.72.1 (#236): while the updates settings file cannot be trusted, the Updates page offers one explicit repair; the form's own Save cannot recover. */
import { fireEvent, screen, waitFor } from '@testing-library/react'
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchUpgradeStatus, fetchVersion, fetchWhoami, saveUpgradeSettings } from '../api/client'
import { renderWithClient } from '../test/renderWithClient'
import { makeStatus } from '../test/upgradeFixtures'
import { beginStepUp } from '../utils/stepUp'
import { UpdatesPage } from './UpdatesPage'

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  fetchUpgradeStatus: vi.fn(), saveUpgradeSettings: vi.fn(), fetchWhoami: vi.fn(), fetchVersion: vi.fn(),
  isStepUpRequired: (v: unknown) => typeof v === 'object' && v !== null && (v as { step_up_required?: boolean }).step_up_required === true,
}))
vi.mock('../hooks/useToast', () => ({ toast: vi.fn() }))
vi.mock('../utils/stepUp', () => ({ beginStepUp: vi.fn() }))

beforeAll(() => {
  window.matchMedia = ((query: string) => ({ matches: true, media: query, onchange: null, addEventListener: () => {}, removeEventListener: () => {},
    addListener: () => {}, removeListener: () => {}, dispatchEvent: () => false })) as unknown as typeof window.matchMedia
})

const DAMAGED = makeStatus({ check: { ...makeStatus().check, second_approval: true, settings_damaged: { file: 'update_check.json', cause: 'the file is empty' } } })

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(fetchWhoami).mockResolvedValue({ email: 'admin@example.com', is_local: false, is_admin: true, can_admin: true })
  vi.mocked(fetchVersion).mockResolvedValue({ version: '5.72.1' })
})

describe('Updates page with a damaged settings file', () => {
  it('names the cause and offers the repair, which sends exactly repair_settings and starts the MFA round trip', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(DAMAGED)
    vi.mocked(saveUpgradeSettings).mockResolvedValue({ step_up_required: true, action_id: 'a1', action: 'upgrade_settings' } as never)
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText(/can't be trusted: the file is empty/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Repair the updates settings file' }))
    await waitFor(() => expect(saveUpgradeSettings).toHaveBeenCalledWith({ repair_settings: true }))
    await waitFor(() => expect(beginStepUp).toHaveBeenCalled())
    expect(vi.mocked(beginStepUp).mock.calls[0][1]).toMatchObject({ label: 'Repair the updates settings file' })
  })

  it('shows no repair when the file is fine', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus())
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    await screen.findByText('Update check')
    expect(screen.queryByRole('button', { name: 'Repair the updates settings file' })).toBeNull()
  })

  it('disables the form Save while damaged (it can never recover the file)', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(DAMAGED)
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    fireEvent.click(await screen.findByRole('button', { name: /Change/ }))
    const save = await screen.findByRole('button', { name: /Save with MFA/ })
    expect((save as HTMLButtonElement).disabled).toBe(true)
  })

  it('shows the notice and one repair button when the first-run prompt is showing (a damaged file loads as the defaults, so the prompt is needed)', async () => {
    // 5.72.1 review F7: the first-run card had no notice and no Repair button
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ check: { ...DAMAGED.check, prompt_needed: true } }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText(/can't be trusted: the file is empty/)).toBeTruthy()
    expect(screen.getAllByRole('button', { name: 'Repair the updates settings file' })).toHaveLength(1)
    expect(screen.getAllByText(/can't be trusted: the file is empty/)).toHaveLength(1)
  })
})
