/** UI-07: the sync settings load status only for the environment shown (the Environments table asks for none); FE-15: the
 * evidence-chain check is offered (deep only to admins). */
import { fireEvent, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchChangeHistoryStatus, fetchCsvFiles, fetchIntegrity, fetchSyncStatus, fetchWhoami, saveSyncSchedule } from '../../api/client'
import { renderWithClient } from '../../test/renderWithClient'
import type { SettingsEnvironment } from '../../types'
import { SyncSettingsSection } from './SyncSettingsSection'

vi.mock('../../api/client', () => ({
  fetchChangeHistoryStatus: vi.fn(), rebuildChangeHistory: vi.fn(), fetchSyncStatus: vi.fn(), fetchCsvFiles: vi.fn(), fetchWhoami: vi.fn(), fetchIntegrity: vi.fn(),
  startSync: vi.fn(), saveSyncSchedule: vi.fn(), importSyncCsv: vi.fn(), resetSyncWatermark: vi.fn(), isSessionExpiredError: () => false, onSessionRestored: () => () => {},
}))

const env = {
  id: 'e1', name: 'dev', base_domain: '', team_name: '', key_id: '', okta_url: '', has_okta_token: true, shared: false, is_own: true,
  sync_schedule: { enabled: false, run_time: '02:00', ingestion_scope: 'curated', retention_days: null, retention_max_size_mb: null },
} as SettingsEnvironment

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(fetchSyncStatus).mockResolvedValue({ status: 'idle', steps: [], error: null, sync_state: null, is_first_sync: false })
  vi.mocked(fetchCsvFiles).mockResolvedValue({ files: [] })
  vi.mocked(fetchChangeHistoryStatus).mockResolvedValue({ state: 'ready', kinds: {}, counts: { objects: 3, versions: 2, pruned: 0, items: 4 }, updated_at: null, settings: { versions_kept: 5, user_history: 1, user_floor_snapshot_id: 0, curated_since: null, prune_pending: 0 } })
})

describe('SyncSettingsSection', () => {
  it('asks for the sync status of the environment it shows, and shows the schedule fields', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: null, is_local: true, is_admin: false, can_admin: true })
    renderWithClient(<SyncSettingsSection env={env} onClose={() => {}} />)
    await waitFor(() => expect(fetchSyncStatus).toHaveBeenCalledWith('dev'))
    expect(screen.getByLabelText('Run time (UTC)')).toBeTruthy()
    expect(screen.getByLabelText('Retention (days)')).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'Compliance sync: dev' })).toBeTruthy()
  })

  it('Cancel goes back to the Environments table', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: null, is_local: true, is_admin: false, can_admin: true })
    const onClose = vi.fn()
    renderWithClient(<SyncSettingsSection env={env} onClose={onClose} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Cancel' }))
    expect(onClose).toHaveBeenCalled()
  })

  it('runs the evidence-chain check; the deep check is offered to admins only', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: 'u@x', is_local: false, is_admin: false, can_admin: false })
    vi.mocked(fetchIntegrity).mockResolvedValue({ valid: true, manifest_count: 4, broken_at: null, reason: null })
    renderWithClient(<SyncSettingsSection env={env} onClose={() => {}} />)
    await screen.findByText('Evidence chain')
    expect(screen.queryByRole('button', { name: 'Deep check' })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Verify' }))
    expect(await screen.findByText(/Intact: 4 ingestion record/)).toBeTruthy()
  })

  it('saves a refresh interval in hours, and null (once a day) when it is left empty; refuses a bad value', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: null, is_local: true, is_admin: true, can_admin: true })
    vi.mocked(saveSyncSchedule).mockResolvedValue({ name: 'dev', sync_schedule: {} } as never)
    renderWithClient(<SyncSettingsSection env={env} onClose={() => {}} />)
    const hours = await screen.findByLabelText('Refresh every (hours)')
    fireEvent.change(hours, { target: { value: '1' } })
    fireEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() => expect(saveSyncSchedule).toHaveBeenCalledWith('dev', expect.objectContaining({ interval_hours: 1 })))
    vi.mocked(saveSyncSchedule).mockClear()
    fireEvent.change(hours, { target: { value: '999' } })
    fireEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await new Promise(r => setTimeout(r, 20))
    expect(saveSyncSchedule).not.toHaveBeenCalled()
    fireEvent.change(hours, { target: { value: '' } })
    fireEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() => expect(saveSyncSchedule).toHaveBeenCalledWith('dev', expect.objectContaining({ interval_hours: null })))
  })

  it('5.61.0: the Okta apps, policies and groups capture is on by default, described, and saved when turned off', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: null, is_local: true, is_admin: true, can_admin: true })
    vi.mocked(saveSyncSchedule).mockResolvedValue({ name: 'dev', sync_schedule: {} } as never)
    renderWithClient(<SyncSettingsSection env={env} onClose={() => {}} />)
    const box = await screen.findByRole('checkbox', { name: 'Okta apps, policies and groups capture' }) as HTMLInputElement
    expect(box.checked).toBe(true)
    expect(document.getElementById(box.getAttribute('aria-describedby')!)!.textContent).toMatch(/at most once a day.*only when it changed.*what is already stored is kept/s)
    fireEvent.click(box)
    fireEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() => expect(saveSyncSchedule).toHaveBeenCalledWith('dev', expect.objectContaining({ okta_apps_policies_capture: false })))
  })

  it('5.55.1: Run time is disabled and described while an interval is typed, kept and re-enabled when cleared, and still saved', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: null, is_local: true, is_admin: true, can_admin: true })
    vi.mocked(saveSyncSchedule).mockResolvedValue({ name: 'dev', sync_schedule: {} } as never)
    renderWithClient(<SyncSettingsSection env={{ ...env, sync_schedule: { ...env.sync_schedule, run_time: '04:30' } }} onClose={() => {}} />)
    const hours = await screen.findByLabelText('Refresh every (hours)')
    const run = screen.getByLabelText('Run time (UTC)') as HTMLInputElement
    expect(run.disabled).toBe(false)
    fireEvent.change(hours, { target: { value: '6' } })
    expect(run.disabled).toBe(true)
    expect(run.value).toBe('04:30')
    expect(run.getAttribute('aria-describedby')).toBeTruthy()
    expect(document.getElementById(run.getAttribute('aria-describedby')!)!.textContent).toBe('Not used while an interval is set')
    fireEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() => expect(saveSyncSchedule).toHaveBeenCalledWith('dev', expect.objectContaining({ interval_hours: 6, run_time: '04:30' })))
    fireEvent.change(hours, { target: { value: '' } })
    expect(run.disabled).toBe(false)
    expect(run.value).toBe('04:30')
    expect(run.getAttribute('aria-describedby')).toBeNull()
  })

  it('5.55.1: with an interval set, an emptied Run time is left out of the saved payload (a valid one is still sent)', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: null, is_local: true, is_admin: true, can_admin: true })
    vi.mocked(saveSyncSchedule).mockResolvedValue({ name: 'dev', sync_schedule: {} } as never)
    renderWithClient(<SyncSettingsSection env={env} onClose={() => {}} />)
    const hours = await screen.findByLabelText('Refresh every (hours)')
    const run = screen.getByLabelText('Run time (UTC)')
    fireEvent.change(run, { target: { value: '' } })
    fireEvent.change(hours, { target: { value: '3' } })
    fireEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() => expect(saveSyncSchedule).toHaveBeenCalled())
    const sent = vi.mocked(saveSyncSchedule).mock.calls[0][1] as unknown as Record<string, unknown>
    expect(sent.interval_hours).toBe(3)
    expect('run_time' in sent).toBe(false)
  })

  it('5.65.0: Versions kept per object is shown with its limits, validated before a save, and saved with the schedule', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: null, is_local: true, is_admin: true, can_admin: true })
    vi.mocked(saveSyncSchedule).mockResolvedValue({ name: 'dev', sync_schedule: {} } as never)
    renderWithClient(<SyncSettingsSection env={{ ...env, sync_schedule: { ...env.sync_schedule, change_history_versions_kept: 5 } }} onClose={() => {}} />)
    const field = await screen.findByLabelText('Versions kept per object') as HTMLInputElement
    expect(field.value).toBe('5')
    expect(screen.getByText('From 2 to 100')).toBeTruthy()
    fireEvent.change(field, { target: { value: '1' } })
    fireEvent.click(screen.getByRole('button', { name: /^Save/ }))
    expect(saveSyncSchedule).not.toHaveBeenCalled()
    fireEvent.change(field, { target: { value: '8' } })
    fireEvent.click(screen.getByRole('button', { name: /^Save/ }))
    await waitFor(() => expect(saveSyncSchedule).toHaveBeenCalledWith('dev', expect.objectContaining({ change_history_versions_kept: 8 })))
  })

  it('5.65.0: says Change history depends on the capture, shows Paused when it is off, and the save bar names what is unsaved', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: null, is_local: true, is_admin: true, can_admin: true })
    renderWithClient(<SyncSettingsSection env={env} onClose={() => {}} />)
    const box = await screen.findByRole('checkbox', { name: 'Okta apps, policies and groups capture' }) as HTMLInputElement
    expect(document.getElementById(box.getAttribute('aria-describedby')!)!.textContent).toMatch(/Change history needs this capture: turn it off and Okta history pauses too/)
    const status = document.querySelector('p[role="status"].mr-auto')!
    expect(status.textContent).toBe('')                                              // mounted and empty while nothing changed, so the first change is announced
    fireEvent.click(box)
    await waitFor(() => expect(status.textContent).toMatch(/1 change not saved: Okta apps, policies and groups capture/))
    expect(document.querySelector('p[role="status"].mr-auto')).toBe(status)            // the same node
    expect(await screen.findByText('Pauses when you save')).toBeTruthy()             // the draft is not yet the saved setting
    const live = document.querySelector('section[aria-labelledby$="-status"] [role="status"]') as HTMLElement
    expect(live.textContent).toMatch(/History pauses when you save/)                 // announced from a region that was already mounted
    expect(screen.queryByText('Paused')).toBeNull()
    fireEvent.change(screen.getByLabelText('Versions kept per object'), { target: { value: '9' } })
    expect(screen.getByText(/2 changes not saved: Okta apps, policies and groups capture, Versions kept per object/)).toBeTruthy()
  })

  it('5.65.0: shows Paused only when the SAVED capture setting is off', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: null, is_local: true, is_admin: true, can_admin: true })
    renderWithClient(<SyncSettingsSection env={{ ...env, sync_schedule: { ...env.sync_schedule, okta_apps_policies_capture: false } }} onClose={() => {}} />)
    expect(await screen.findByText('Paused')).toBeTruthy()
  })

  it('5.65.0: the capture note region is mounted and empty before anything changes, and the note adds no second live region', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: null, is_local: true, is_admin: true, can_admin: true })
    renderWithClient(<SyncSettingsSection env={env} onClose={() => {}} />)
    await screen.findByText('Up to date')
    const region = document.querySelector('section[aria-labelledby$="-status"] [role="status"]') as HTMLElement
    expect(region.textContent).toBe('')
    fireEvent.click(await screen.findByRole('checkbox', { name: 'Okta apps, policies and groups capture' }))
    await waitFor(() => expect(region.textContent).toMatch(/pauses when you save/))
    expect(region.querySelector('[role="status"], [role="alert"]')).toBeNull()       // not nested
    expect(document.querySelector('section[aria-labelledby$="-status"] [role="status"]')).toBe(region)   // the same node
  })
})
