/** The Settings page (5.56.0): a section per URL, the sub-navigation, who sees what, and that nothing behind the Settings unlock is mounted
 * (so nothing is fetched) before it. */
import { cleanup, fireEvent, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import {
  fetchAccessControl, fetchBanner, fetchOrphanedArchives, fetchSettingsEnvironments, fetchSettingsStatus, fetchSharedPermissions, fetchSyncStatus, fetchCsvFiles, fetchWhoami,
} from '../../api/client'
import { renderWithClient } from '../../test/renderWithClient'
import type { SettingsEnvironment, SettingsStatus } from '../../types'
import { SettingsPage, visibleSections } from './SettingsPage'

vi.mock('../../api/client', async importOriginal => {
  const actual = await importOriginal<typeof import('../../api/client')>()
  return {
    ...actual, fetchSettingsStatus: vi.fn(), fetchSettingsEnvironments: vi.fn(), fetchAccessControl: vi.fn(), fetchSharedPermissions: vi.fn(),
    fetchOrphanedArchives: vi.fn(), fetchBanner: vi.fn(), fetchSyncStatus: vi.fn(), fetchCsvFiles: vi.fn(), fetchWhoami: vi.fn(),
  }
})
vi.mock('../../hooks/useToast', () => ({ toast: vi.fn() }))

const hosted = (unlocked: boolean): SettingsStatus => ({ mode: 'hosted', mfa: true, unlocked, unlocked_until: null, seconds_left: unlocked ? 300 : 0, local_notice: null })
const LOCAL: SettingsStatus = { mode: 'local', mfa: false, unlocked: true, unlocked_until: null, seconds_left: 0, local_notice: 'No MFA in local mode. (test)' }
const SCHEDULE = { enabled: false, run_time: '02:00', ingestion_scope: 'curated', retention_days: null, retention_max_size_mb: null } as SettingsEnvironment['sync_schedule']
const env = (id: string, name: string, o: Partial<SettingsEnvironment> = {}): SettingsEnvironment => ({
  id, name, base_domain: 'x.example', team_name: 't', key_id: 'k123456789', okta_url: '', has_okta_token: false, sync_schedule: SCHEDULE, shared: false, is_own: true, addressable: true, ...o,
})

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(fetchSettingsStatus).mockResolvedValue(LOCAL)
  vi.mocked(fetchSettingsEnvironments).mockResolvedValue({ environments: [env('e1', 'dev')], active: 'dev', active_id: 'e1' })
  vi.mocked(fetchAccessControl).mockResolvedValue({ admin_group_id: null, user_group_id: null, restrict_login: false })
  vi.mocked(fetchSharedPermissions).mockResolvedValue({ capabilities: [], defaults: {}, environments: {} } as never)
  vi.mocked(fetchOrphanedArchives).mockResolvedValue({ archives: [] })
  vi.mocked(fetchBanner).mockResolvedValue({ enabled: false, message: '', variant: 'warning', dismissible: true })
  vi.mocked(fetchSyncStatus).mockResolvedValue({ status: 'idle', steps: [], error: null, sync_state: null, is_first_sync: false })
  vi.mocked(fetchCsvFiles).mockResolvedValue({ files: [] })
  vi.mocked(fetchWhoami).mockResolvedValue({ email: null, is_local: true, is_admin: false, can_admin: true })
  window.matchMedia = vi.fn().mockImplementation((q: string) => ({ matches: false, media: q, addEventListener: () => {}, removeEventListener: () => {} })) as unknown as typeof window.matchMedia
})

function page(over: Partial<React.ComponentProps<typeof SettingsPage>> = {}) {
  const props: React.ComponentProps<typeof SettingsPage> = {
    section: 'environments', settingsEnv: null, isAdmin: true, canAdmin: true, restore: null, onRestoreDone: () => {}, onNotNow: () => {}, navigateTo: () => {}, ...over,
  }
  return renderWithClient(<SettingsPage {...props} />)
}

describe('who sees which section', () => {
  it('an ordinary user sees Environments and About only; canAdmin adds eight; isAdmin adds Access control', () => {
    expect(visibleSections({})).toEqual(['environments', 'about'])
    expect(visibleSections({ canAdmin: true })).toEqual(['environments', 'shared_permissions', 'banner', 'logging', 'alerting', 'storage', 'backups', 'addons', 'orphaned_archives', 'about'])
    expect(visibleSections({ isAdmin: true, canAdmin: true })).toEqual(['environments', 'access_control', 'shared_permissions', 'banner', 'logging', 'alerting', 'storage', 'backups', 'addons', 'orphaned_archives', 'about'])
  })

  it('the sub-navigation lists exactly the visible sections as links with one aria-current', async () => {
    page({ isAdmin: false, canAdmin: false })
    const nav = screen.getByRole('navigation', { name: 'Settings sections' })
    expect(Array.from(nav.querySelectorAll('a')).map(a => a.textContent)).toEqual(['Environments', 'About'])
    expect(nav.querySelector('[aria-current="page"]')!.textContent).toBe('Environments')
    expect(nav.querySelector('a[href="#/settings/about"]')).toBeTruthy()
    await screen.findByRole('button', { name: /Add environment/ })
  })

  it('a section the person may not see (a pasted link) shows the first visible one and mounts nothing of the hidden one', async () => {
    page({ section: 'access_control', isAdmin: false, canAdmin: false })
    expect(await screen.findByRole('heading', { level: 2, name: 'Environments' })).toBeTruthy()
    expect(fetchAccessControl).not.toHaveBeenCalled()
  })
})

describe('the page', () => {
  it('has one h1 "Settings" with the group label, and the section name as h2', async () => {
    page({ section: 'banner' })
    expect(screen.getByRole('heading', { level: 1, name: 'Settings' })).toBeTruthy()
    expect(screen.getByRole('heading', { level: 2, name: 'Announcement banner' })).toBeTruthy()
    await screen.findByLabelText('Message')
  })

  it('shows About for everyone (no gate, no request)', () => {
    page({ section: 'about', isAdmin: false, canAdmin: false })
    expect(screen.getByText('No warranty')).toBeTruthy()
    expect(fetchSettingsStatus).not.toHaveBeenCalled()
  })

  it('5.56.0 r2: the sections are links at every width (no select that navigates on change); the subtitle names only the visible ones', () => {
    window.matchMedia = vi.fn().mockImplementation((q: string) => ({ matches: q.includes('max-width'), media: q, addEventListener: () => {}, removeEventListener: () => {} })) as unknown as typeof window.matchMedia
    page({ isAdmin: false, canAdmin: false })
    expect(screen.queryByLabelText('Settings section')).toBeNull()
    const nav = screen.getByRole('navigation', { name: 'Settings sections' })
    expect(Array.from(nav.querySelectorAll('a')).map(a => a.getAttribute('href'))).toEqual(['#/settings/environments', '#/settings/about'])
    expect(screen.getByText(/^Sections: Environments and About\./)).toBeTruthy()
    expect(screen.queryByText(/orphaned archives/i)).toBeNull()
    cleanup()
    page({ isAdmin: true, canAdmin: true })
    expect(screen.getByText(/^Sections: Environments, Access control, Shared permissions, Announcement banner, Logging, Alerting, Storage, Backups, Add-ons, Orphaned archives and About\./)).toBeTruthy()   // proper names keep their capitals
  })
})

describe('nothing behind the Settings unlock is mounted or fetched before the unlock (hosted, locked)', () => {
  beforeEach(() => { vi.mocked(fetchSettingsStatus).mockResolvedValue(hosted(false)) })

  for (const [section, what] of [['environments', 'Environments'], ['access_control', 'Access control'], ['shared_permissions', 'Shared permissions'], ['orphaned_archives', 'Orphaned archives']] as const) {
    it(`${what}: the unlock card, no data request`, async () => {
      page({ section })
      expect(await screen.findByText(`Unlock ${what} with MFA`)).toBeTruthy()
      await new Promise(r => setTimeout(r, 20))
      for (const f of [fetchSettingsEnvironments, fetchAccessControl, fetchSharedPermissions, fetchOrphanedArchives]) expect(f).not.toHaveBeenCalled()
      expect(screen.queryByRole('button', { name: /Add environment/ })).toBeNull()
    })
  }

  it('the sync settings of one environment are behind the same gate; the id in the URL is not looked up before the unlock', async () => {
    page({ section: 'environments', settingsEnv: 'e1' })
    expect(await screen.findByText('Unlock Environments with MFA')).toBeTruthy()
    expect(fetchSettingsEnvironments).not.toHaveBeenCalled()
    expect(fetchSyncStatus).not.toHaveBeenCalled()
  })

  it('"Not now" calls onNotNow', async () => {
    const onNotNow = vi.fn()
    page({ section: 'environments', onNotNow })
    fireEvent.click(await screen.findByRole('button', { name: 'Not now' }))
    expect(onNotNow).toHaveBeenCalled()
  })

  it('the banner is not behind the unlock (as in 5.53.0); only its save asks for MFA', async () => {
    page({ section: 'banner' })
    expect(await screen.findByLabelText('Message')).toBeTruthy()
    expect(screen.queryByText(/Unlock .* with MFA/)).toBeNull()
  })
})

describe('local mode', () => {
  it('shows the "No MFA in local mode" notice and the section, with no MFA line at the foot of a form', async () => {
    page({ section: 'shared_permissions' })
    expect(await screen.findByText('No MFA in local mode. (test)')).toBeTruthy()
    expect(screen.queryByText(/fresh MFA approval/)).toBeNull()
  })
})

describe('the sync settings route', () => {
  it('opens the sync settings of a known environment, with its Cancel going back to the table', async () => {
    const navigateTo = vi.fn()
    page({ section: 'environments', settingsEnv: 'e1', navigateTo })
    expect(await screen.findByRole('heading', { name: 'Compliance sync: dev' })).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(navigateTo).toHaveBeenCalledWith('environments')
  })

  it('an unknown id (or another user\'s environment the person may not manage) falls back to the table without opening anything', async () => {
    vi.mocked(fetchSettingsEnvironments).mockResolvedValue({ environments: [env('theirs', 'prod', { is_own: false, shared: false, addressable: false })], active: null, active_id: null })
    const navigateTo = vi.fn()
    page({ section: 'environments', settingsEnv: 'theirs', navigateTo, isAdmin: false })
    await waitFor(() => expect(navigateTo).toHaveBeenCalledWith('environments'))
    expect(screen.queryByRole('heading', { name: /Compliance sync/ })).toBeNull()
    expect(fetchSyncStatus).not.toHaveBeenCalled()
  })

  it('an id that is not in the list at all does the same', async () => {
    const navigateTo = vi.fn()
    page({ section: 'environments', settingsEnv: 'nope', navigateTo })
    await waitFor(() => expect(navigateTo).toHaveBeenCalledWith('environments'))
  })

  it('5.56.0 r2: after an unknown id goes back to the table, focus lands on the section heading', async () => {
    const navigateTo = vi.fn()
    const base = { onRestoreDone: () => {}, onNotNow: () => {}, navigateTo, isAdmin: true, canAdmin: true, restore: null }
    const { rerender } = page({ section: 'environments', settingsEnv: 'nope', navigateTo })
    await waitFor(() => expect(navigateTo).toHaveBeenCalledWith('environments'))
    rerender(<SettingsPage section="environments" settingsEnv={null} {...base} />)
    await waitFor(() => expect(document.activeElement?.tagName).toBe('H2'))
    expect(document.activeElement?.textContent).toBe('Environments')
  })

  it('5.56.0 r2: a failed load of the environment list is an alert with Retry', async () => {
    vi.mocked(fetchSettingsEnvironments).mockRejectedValueOnce(new Error('boom')).mockResolvedValue({ environments: [env('e1', 'dev')], active: 'dev', active_id: 'e1' })
    page({ section: 'environments', settingsEnv: 'e1' })
    expect((await screen.findByRole('alert')).textContent).toMatch(/Could not load the environment/)
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
    expect(await screen.findByRole('heading', { name: 'Compliance sync: dev' })).toBeTruthy()
  })

  it('the Environments table links to the sync settings by a hash route', async () => {
    page({ section: 'environments' })
    const link = await screen.findByRole('link', { name: 'Compliance sync settings for dev' })
    expect(link.getAttribute('href')).toBe('#/settings/environments/sync/e1')
  })
})

describe('restored input after an approval that did not complete', () => {
  const restore = (over: object) => ({ kind: 'environment_change' as const, action: 'settings.unlock', label: 'Settings', startedAt: Date.now(), ...over })

  it('the banner section gets the typed banner back', async () => {
    page({ section: 'banner', restore: restore({ reopen: 'banner', bannerDraft: { enabled: true, message: 'typed before MFA', variant: 'danger', dismissible: false } }) })
    expect(await screen.findByDisplayValue('typed before MFA')).toBeTruthy()
  })

  it('the access control section gets the typed group id back', async () => {
    page({ section: 'access_control', restore: restore({ reopen: 'access_control', accessControlDraft: { admin_group_id: '00gTYPED', user_group_id: null, restrict_login: false } }) })
    expect(await screen.findByDisplayValue('00gTYPED')).toBeTruthy()
  })

  it('the sync settings get the typed schedule back, for the right environment only', async () => {
    const syncDraft = { environmentId: 'e1', schedule: { ...SCHEDULE, enabled: true, interval_hours: 6 } }
    page({ section: 'environments', settingsEnv: 'e1', restore: restore({ reopen: 'environments', syncDraft }) })
    expect(((await screen.findByLabelText('Refresh every (hours)')) as HTMLInputElement).value).toBe('6')
  })

  it('leaving the section the input belongs to drops it', async () => {
    const onRestoreDone = vi.fn()
    const r = restore({ reopen: 'banner', bannerDraft: { enabled: true, message: 'x', variant: 'info', dismissible: true } })
    const { rerender } = page({ section: 'banner', restore: r, onRestoreDone })
    await screen.findByDisplayValue('x')
    expect(onRestoreDone).not.toHaveBeenCalled()
    rerender(<SettingsPage section="about" settingsEnv={null} isAdmin canAdmin restore={r} onRestoreDone={onRestoreDone} onNotNow={() => {}} navigateTo={() => {}} />)
    expect(onRestoreDone).toHaveBeenCalled()
  })
})
