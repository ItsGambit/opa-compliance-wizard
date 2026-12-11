/** The top bar (5.56.0): environment picker, theme button, account menu. */
import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { activateEnvironment, fetchAuditLog, fetchEnvironments, fetchRefreshStatus, fetchSettingsEnvironments, fetchSyncStatus, fetchWhoami } from '../../api/client'
import { resetThemeForTests } from '../../hooks/useTheme'
import { renderWithClient, testQueryClient } from '../../test/renderWithClient'
import type { RefreshStatus } from '../../types'
import { TopBar } from './TopBar'

vi.mock('../../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../../api/client')>()),
  activateEnvironment: vi.fn(), fetchEnvironments: vi.fn(), fetchRefreshStatus: vi.fn(), fetchSyncStatus: vi.fn(), fetchWhoami: vi.fn(), fetchSettingsEnvironments: vi.fn(), fetchAuditLog: vi.fn(),
}))
vi.mock('../../hooks/useToast', () => ({ toast: vi.fn() }))

const E = (id: string, name: string, o = {}) => ({ id, name, is_own: true, shared: false, addressable: true, base_domain: '', team_name: '', key_id: '', okta_url: '', has_okta_token: true, sync_schedule: {}, ...o })
const done = (state: 'ok' | 'refused'): RefreshStatus => ({
  status: 'done', job_id: 'j', trigger: 'manual', started_at: '2026-12-01T10:00:00Z', finished_at: '2026-12-01T10:05:00Z', parts_requested: ['opa', 'okta', 'log'], cancel_requested: false, summary: null,
  parts: { opa: { state: 'ok' }, okta: { state }, log: { state: 'ok' } },
} as unknown as RefreshStatus)

beforeEach(() => {
  vi.clearAllMocks()
  localStorage.clear(); resetThemeForTests()
  window.matchMedia = vi.fn().mockImplementation((q: string) => ({ matches: false, media: q, addEventListener: () => {}, removeEventListener: () => {} })) as unknown as typeof window.matchMedia
  vi.mocked(fetchEnvironments).mockResolvedValue({ environments: [E('e1', 'prod-example'), E('e2', 'dev-example'), E('e3', 'hidden', { addressable: false, is_own: false })] as never, active: 'prod-example', active_id: 'e1' })
  vi.mocked(fetchRefreshStatus).mockResolvedValue(done('ok'))
  vi.mocked(fetchSyncStatus).mockResolvedValue({ status: 'idle', steps: [], error: null, sync_state: null, is_first_sync: false })
  vi.mocked(fetchWhoami).mockResolvedValue({ email: 'jo.doe@example.com', is_local: false, is_admin: true, can_admin: true })
  vi.mocked(fetchAuditLog).mockResolvedValue({ entries: [] })
})

describe('TopBar', () => {
  it('has the brand, the environment picker, the bell (administrators), the theme button and the account menu; search is not there yet', async () => {
    renderWithClient(<TopBar onMenu={() => {}} onManageEnvironments={() => {}} />)
    expect(screen.getByRole('button', { name: 'Toggle menu' })).toBeTruthy()
    expect(await screen.findByRole('button', { name: /Environment: prod-example/ })).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Switch to dark theme' })).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Account menu' })).toBeTruthy()
    expect(screen.queryByRole('searchbox')).toBeNull()
    expect(await screen.findByRole('button', { name: /Notifications, \d+ unread/ })).toBeTruthy()
  })

  it('shows no bell to a non-administrator', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: 'viewer@example.com', is_local: false, is_admin: false, can_admin: false })
    renderWithClient(<TopBar onMenu={() => {}} onManageEnvironments={() => {}} />)
    await screen.findByRole('button', { name: /Environment: prod-example/ })
    await waitFor(() => expect(fetchWhoami).toHaveBeenCalled())
    expect(screen.queryByRole('button', { name: /Notifications/ })).toBeNull()
  })

  it('the theme button switches Light and Dark in one click, names the next theme, and stores only the new key', () => {
    renderWithClient(<TopBar onMenu={() => {}} onManageEnvironments={() => {}} />)
    fireEvent.click(screen.getByRole('button', { name: 'Switch to dark theme' }))
    expect(document.documentElement.getAttribute('data-theme')).toBe('dark')
    expect(localStorage.getItem('ocw-theme')).toBe('dark')
    expect(localStorage.getItem('opa-compliance-wizard-theme')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Switch to light theme' }))
    expect(document.documentElement.getAttribute('data-theme')).toBe('light')
  })

  it('the menu button opens the drawer', () => {
    const onMenu = vi.fn()
    renderWithClient(<TopBar onMenu={onMenu} onManageEnvironments={() => {}} />)
    fireEvent.click(screen.getByRole('button', { name: 'Toggle menu' }))
    expect(onMenu).toHaveBeenCalled()
  })
})

describe('EnvironmentPicker', () => {
  it('lists the addressable environments with the active one checked, others as Activate, and a Manage item', async () => {
    const onManage = vi.fn()
    renderWithClient(<TopBar onMenu={() => {}} onManageEnvironments={onManage} />)
    fireEvent.click(await screen.findByRole('button', { name: /Environment: prod-example/ }))
    const menu = screen.getByRole('menu', { name: 'Environments' })
    expect(within(menu).getByRole('menuitemradio', { name: 'prod-example' }).getAttribute('aria-checked')).toBe('true')
    expect(within(menu).getByRole('menuitemradio', { name: 'Activate dev-example' })).toBeTruthy()
    expect(within(menu).queryByText(/hidden/)).toBeNull()                     // not addressable: not offered
    fireEvent.click(within(menu).getByRole('menuitem', { name: 'Manage environments…' }))
    expect(onManage).toHaveBeenCalled()
  })

  it('Activate sends the name and the row id', async () => {
    vi.mocked(activateEnvironment).mockResolvedValue({ activated: true, active: 'dev-example' })
    renderWithClient(<TopBar onMenu={() => {}} onManageEnvironments={() => {}} />)
    fireEvent.click(await screen.findByRole('button', { name: /Environment: prod-example/ }))
    fireEvent.click(screen.getByRole('menuitemradio', { name: 'Activate dev-example' }))
    await waitFor(() => expect(activateEnvironment).toHaveBeenCalledWith('dev-example', 'e2'))
  })

  it('the health dot says its word: healthy, needs attention, not refreshed yet', async () => {
    const { unmount } = renderWithClient(<TopBar onMenu={() => {}} onManageEnvironments={() => {}} />)
    expect(await screen.findByRole('button', { name: 'Environment: prod-example, healthy' })).toBeTruthy()
    unmount()
    vi.mocked(fetchRefreshStatus).mockResolvedValue(done('refused'))
    const second = renderWithClient(<TopBar onMenu={() => {}} onManageEnvironments={() => {}} />)
    expect(await screen.findByRole('button', { name: 'Environment: prod-example, needs attention' })).toBeTruthy()
    second.unmount()
    vi.mocked(fetchRefreshStatus).mockResolvedValue({ ...done('ok'), status: 'idle', finished_at: null } as RefreshStatus)
    renderWithClient(<TopBar onMenu={() => {}} onManageEnvironments={() => {}} />)
    expect(await screen.findByRole('button', { name: 'Environment: prod-example, not refreshed yet' })).toBeTruthy()
  })

  it('5.56.0 r2: a stale stored OPA scan (read from the cached Overview) also needs attention; a current one does not', async () => {
    const withScan = (builtAt: string) => {
      const client = testQueryClient()
      client.setQueryData(['overview', 'prod-example', null, null], { sources: { opa_model: { built_at: builtAt } } })
      return client
    }
    const old = renderWithClient(<TopBar onMenu={() => {}} onManageEnvironments={() => {}} />, withScan(new Date(Date.now() - 10 * 86_400_000).toISOString()))
    expect(await screen.findByRole('button', { name: 'Environment: prod-example, needs attention' })).toBeTruthy()
    old.unmount()
    renderWithClient(<TopBar onMenu={() => {}} onManageEnvironments={() => {}} />, withScan(new Date(Date.now() - 3_600_000).toISOString()))
    expect(await screen.findByRole('button', { name: 'Environment: prod-example, healthy' })).toBeTruthy()
  })

  it('a refused status route (403) leaves the name with no dot', async () => {
    vi.mocked(fetchRefreshStatus).mockRejectedValue(Object.assign(new Error('forbidden'), { status: 403 }))
    renderWithClient(<TopBar onMenu={() => {}} onManageEnvironments={() => {}} />)
    expect(await screen.findByRole('button', { name: 'Environment: prod-example' })).toBeTruthy()
  })

  it('never reads the gated environment details (hosts, team names, key ids)', async () => {
    renderWithClient(<TopBar onMenu={() => {}} onManageEnvironments={() => {}} />)
    fireEvent.click(await screen.findByRole('button', { name: /Environment: prod-example/ }))
    expect(fetchSettingsEnvironments).not.toHaveBeenCalled()
  })
})

describe('UserMenu', () => {
  it('names the account, offers Light / Dark / Match system as radios with the current one checked, and Log out', async () => {
    renderWithClient(<TopBar onMenu={() => {}} onManageEnvironments={() => {}} />)
    await waitFor(() => expect(fetchWhoami).toHaveBeenCalled())
    fireEvent.click(screen.getByRole('button', { name: 'Account menu' }))
    const menu = await screen.findByRole('menu', { name: 'Account' })
    expect(within(menu).getByText('jo.doe@example.com')).toBeTruthy()
    expect(within(menu).getByRole('menuitemradio', { name: 'Theme: Light' }).getAttribute('aria-checked')).toBe('true')
    fireEvent.click(within(menu).getByRole('menuitemradio', { name: 'Theme: Match system' }))
    expect(localStorage.getItem('ocw-theme')).toBe('system')
    fireEvent.click(screen.getByRole('button', { name: 'Account menu' }))
    expect(screen.getByRole('menuitem', { name: 'Log out' }).getAttribute('href')).toBe('/logout')
  })

  it('clicking Log out removes everything the Access map keeps in this browser, before the page navigates', async () => {
    const { writePane } = await import('../../utils/accessMapPrefs')
    writePane(560)
    expect(Object.keys(localStorage).some(k => k.startsWith('ocw.amap.'))).toBe(true)
    renderWithClient(<TopBar onMenu={() => {}} onManageEnvironments={() => {}} />)
    await waitFor(() => expect(fetchWhoami).toHaveBeenCalled())
    fireEvent.click(screen.getByRole('button', { name: 'Account menu' }))
    const stop = (e: Event) => e.preventDefault()          // jsdom cannot navigate; the point is what happened before it
    document.addEventListener('click', stop)
    fireEvent.click(await screen.findByRole('menuitem', { name: 'Log out' }))
    document.removeEventListener('click', stop)
    expect(Object.keys(localStorage).filter(k => k.startsWith('ocw.amap.'))).toEqual([])
  })

  it('offers Bold between Dark and Match system, and choosing it applies Bold', async () => {
    renderWithClient(<TopBar onMenu={() => {}} onManageEnvironments={() => {}} />)
    await waitFor(() => expect(fetchWhoami).toHaveBeenCalled())
    fireEvent.click(screen.getByRole('button', { name: 'Account menu' }))
    const menu = await screen.findByRole('menu', { name: 'Account' })
    const names = within(menu).getAllByRole('menuitemradio').map(r => r.textContent?.replace('✓', ''))
    expect(names).toEqual(['Theme: Light', 'Theme: Dark', 'Theme: Bold', 'Theme: Match system'])
    fireEvent.click(within(menu).getByRole('menuitemradio', { name: 'Theme: Bold' }))
    expect(localStorage.getItem('ocw-theme')).toBe('bold')
    expect(document.documentElement.getAttribute('data-theme')).toBe('bold')
  })

  it('local mode: only the theme choice, no sign-in or Log out', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: null, is_local: true, is_admin: false, can_admin: true })
    renderWithClient(<TopBar onMenu={() => {}} onManageEnvironments={() => {}} />)
    await waitFor(() => expect(fetchWhoami).toHaveBeenCalled())
    fireEvent.click(screen.getByRole('button', { name: 'Account menu' }))
    expect(screen.queryByRole('menuitem', { name: 'Log out' })).toBeNull()
    expect(screen.getByRole('menuitemradio', { name: 'Theme: Dark' })).toBeTruthy()
  })
})
