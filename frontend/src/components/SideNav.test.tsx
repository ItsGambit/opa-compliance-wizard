/** The grouped menu (5.56.0): Monitor, Evidence, Build, Admin. UI-06 (external review, 2026-10-05): a local-mode operator (can_admin true,
 * is_admin false) sees the Audit Log the server already serves them. The Settings sections (Access control, banner, ...) are on the Settings
 * page now, not in this menu. */
import { fireEvent, screen } from '@testing-library/react'
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchEnvironments, fetchRefreshStatus, fetchSyncStatus, fetchVersion } from '../api/client'
import { renderWithClient } from '../test/renderWithClient'
import { SideNav } from './SideNav'

vi.mock('../api/client', () => ({ fetchEnvironments: vi.fn(), fetchRefreshStatus: vi.fn(), fetchSyncStatus: vi.fn(), fetchVersion: vi.fn() }))

beforeAll(() => {
  // jsdom has no matchMedia; SideNav's desktop-breakpoint hook needs one.
  window.matchMedia = ((query: string) => ({
    matches: true, media: query, onchange: null,
    addEventListener: () => {}, removeEventListener: () => {},
    addListener: () => {}, removeListener: () => {}, dispatchEvent: () => false,
  })) as unknown as typeof window.matchMedia
})
beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(fetchVersion).mockResolvedValue({ version: '5.56.0' } as never)
  vi.mocked(fetchEnvironments).mockResolvedValue({ environments: [], active: 'prod-example', active_id: 'e1' })
  vi.mocked(fetchRefreshStatus).mockRejectedValue(Object.assign(new Error('forbidden'), { status: 403 }))
  vi.mocked(fetchSyncStatus).mockResolvedValue({ status: 'idle', steps: [], error: null, sync_state: null, is_first_sync: false })
})

const noop = () => {}
function renderNav(flags: { canAdmin?: boolean; canViewOverview?: boolean } = {}, over: Partial<React.ComponentProps<typeof SideNav>> = {}) {
  return renderWithClient(
    <SideNav activeTab="reports" onTabChange={noop} reportsSubTab="browse" onReportsSubTabChange={noop} drawerOpen={false} onDrawerClose={noop} {...flags} {...over} />,
  )
}
const labels = () => screen.getAllByRole('button').map(b => b.textContent)

describe('Framework groupings in the menu (5.71.0)', () => {
  it('has its own item under Compliance Reports, which opens the view and is the current page while it is open', () => {
    const onReportsSubTabChange = vi.fn()
    renderNav({ canAdmin: true }, { onReportsSubTabChange })
    const item = screen.getByRole('button', { name: 'Framework groupings' })
    expect(item.getAttribute('aria-current')).toBeNull()
    expect(screen.getByRole('button', { name: 'Compliance Reports' }).getAttribute('aria-current')).toBe('page')
    fireEvent.click(item)
    expect(onReportsSubTabChange).toHaveBeenCalledWith('groupings')
  })

  it('is the only item marked as the current page when the groupings are open', () => {
    renderNav({ canAdmin: true }, { reportsSubTab: 'groupings' })
    expect(screen.getByRole('button', { name: 'Framework groupings' }).getAttribute('aria-current')).toBe('page')
    expect(screen.getByRole('button', { name: 'Compliance Reports' }).getAttribute('aria-current')).toBeNull()
  })

  it('is there for an administrator and for a viewer without the Overview', () => {
    renderNav({})
    expect(screen.getByRole('button', { name: 'Framework groupings' })).toBeTruthy()
  })
})

describe('SideNav groups', () => {
  it('lists Monitor, Evidence, Build and Admin as headings, with the items under them in that order', () => {
    renderNav({ canAdmin: true }, { folderBuilder: true })
    expect(screen.getAllByRole('heading', { level: 2 }).map(h => h.textContent)).toEqual(['Monitor', 'Evidence', 'Build', 'Admin'])
    const l = labels()
    const order = ['Overview', 'Audit Log', 'Compliance Reports', 'Framework groupings', 'Access Explorer', 'Secrets Access', 'Service Accounts', 'Okta Admins', 'AD account changes', 'Cross-checks', 'Evidence package', 'Folder Builder', 'Updates', 'Settings']
    expect(order.map(o => l.indexOf(o))).toEqual([...order.map(o => l.indexOf(o))].sort((a, b) => a - b))
    for (const o of order) expect(l).toContain(o)
  })

  it('has no utility pills or theme pill any more, and no Access Explorer sub-tabs in the menu', () => {
    renderNav({ canAdmin: true })
    for (const gone of ['Environments', 'Access control', 'Announcement banner', 'Shared permissions', 'Orphaned archives', 'About', 'Light mode', 'Dark mode', 'Resource Groups', 'Users']) {
      expect(screen.queryAllByText(gone)).toHaveLength(0)
    }
  })

  it('marks the current page with aria-current and no other item', () => {
    renderNav({ canAdmin: true }, { activeTab: 'reports', reportsSubTab: 'okta_admins' })
    expect(screen.getByText('Okta Admins').closest('button')!.getAttribute('aria-current')).toBe('page')
    expect(screen.getByText('Compliance Reports').closest('button')!.getAttribute('aria-current')).toBeNull()
    expect(document.querySelectorAll('[aria-current="page"]')).toHaveLength(1)
  })

  it('Settings is for everyone and is the current item on its page', () => {
    renderNav({ canAdmin: false }, { activeTab: 'settings' })
    expect(screen.getByText('Settings').closest('button')!.getAttribute('aria-current')).toBe('page')
  })

  it('navigates: Evidence items go to their report sub-tab, Access Explorer to its tab', () => {
    const onReports = vi.fn()
    const onTab = vi.fn()
    renderNav({ canAdmin: true }, { onReportsSubTabChange: onReports, onTabChange: onTab })
    fireEvent.click(screen.getByText('Okta Admins'))
    expect(onReports).toHaveBeenCalledWith('okta_admins')
    fireEvent.click(screen.getByText('Access Explorer'))
    expect(onTab).toHaveBeenCalledWith('access')
  })

  it('collapsed (a saved preference on desktop): icons with tooltips, group names kept for assistive technology only', () => {
    localStorage.setItem('opa-compliance-wizard-nav-collapsed', 'true')
    renderNav({ canAdmin: true })
    expect(screen.getByRole('button', { name: 'Okta Admins' }).getAttribute('title')).toBe('Okta Admins')
    expect(screen.getByText('Evidence').className).toContain('sr-only')
    localStorage.removeItem('opa-compliance-wizard-nav-collapsed')
  })

  it('the drawer: the close button and the backdrop call onDrawerClose; choosing an item closes it', () => {
    const onClose = vi.fn()
    renderNav({ canAdmin: true }, { drawerOpen: true, onDrawerClose: onClose })
    fireEvent.click(screen.getByRole('button', { name: 'Close menu' }))
    expect(onClose).toHaveBeenCalledTimes(1)
    fireEvent.click(screen.getByText('Settings'))
    expect(onClose).toHaveBeenCalledTimes(2)
  })
})

describe('SideNav phone drawer (5.56.0 r2)', () => {
  const phone = () => { window.matchMedia = ((q: string) => ({ matches: false, media: q, onchange: null, addEventListener: () => {}, removeEventListener: () => {}, addListener: () => {}, removeListener: () => {}, dispatchEvent: () => false })) as unknown as typeof window.matchMedia }
  const desktop = () => { window.matchMedia = ((q: string) => ({ matches: true, media: q, onchange: null, addEventListener: () => {}, removeEventListener: () => {}, addListener: () => {}, removeListener: () => {}, dispatchEvent: () => false })) as unknown as typeof window.matchMedia }

  it('moves focus in, keeps Tab inside, closes on Escape and gives focus back to what opened it', () => {
    phone()
    try {
      const opener = document.createElement('button')
      document.body.appendChild(opener)
      opener.focus()
      const onClose = vi.fn()
      const { unmount } = renderNav({ canAdmin: true }, { drawerOpen: true, onDrawerClose: onClose })
      const nav = screen.getByRole('navigation', { name: 'Main' })
      expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Close menu' }))
      // Shift+Tab from the first control wraps to the last one inside the drawer; Tab from the last wraps to the first.
      fireEvent.keyDown(document, { key: 'Tab', shiftKey: true })
      expect(nav.contains(document.activeElement)).toBe(true)
      expect(document.activeElement).not.toBe(screen.getByRole('button', { name: 'Close menu' }))
      fireEvent.keyDown(document, { key: 'Tab' })
      expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Close menu' }))
      fireEvent.keyDown(document, { key: 'Escape' })
      expect(onClose).toHaveBeenCalledTimes(1)
      unmount()
      expect(document.activeElement).toBe(opener)
      opener.remove()
    } finally { desktop() }
  })

  it('on a desktop width the menu is not a modal layer: Escape does nothing', () => {
    const onClose = vi.fn()
    renderNav({ canAdmin: true }, { drawerOpen: true, onDrawerClose: onClose })
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(onClose).not.toHaveBeenCalled()
  })
})

describe('SideNav admin entries', () => {
  it('shows Audit Log and Updates to an administrator (or a local-mode operator), not to an ordinary user', () => {
    const { unmount } = renderNav({ canAdmin: true })
    expect(screen.queryAllByText('Audit Log')).toHaveLength(1)
    expect(screen.queryAllByText('Updates')).toHaveLength(1)
    unmount()
    renderNav({ canAdmin: false })
    expect(screen.queryAllByText('Audit Log')).toHaveLength(0)
    expect(screen.queryAllByText('Updates')).toHaveLength(0)
  })

  it('shows the update count badge on Updates', () => {
    renderNav({ canAdmin: true }, { updateCount: 1 })
    expect(screen.getByLabelText('1 available')).toBeTruthy()
  })
})

describe('SideNav Overview entry (5.51.0)', () => {
  it('shows the Overview to an administrator and to an archive viewer, not to anyone else', () => {
    const { unmount } = renderNav({ canAdmin: true })
    expect(screen.queryAllByText('Overview').length).toBeGreaterThan(0)
    unmount()
    const viewer = renderNav({ canAdmin: false, canViewOverview: true })
    expect(screen.queryAllByText('Overview').length).toBeGreaterThan(0)
    expect(screen.queryAllByText('Audit Log')).toHaveLength(0)  // a viewer gets the counts, not the admin entries
    viewer.unmount()
    renderNav({ canAdmin: false, canViewOverview: false })
    expect(screen.queryAllByText('Overview')).toHaveLength(0)
  })
})

describe('SideNav Folder Builder add-on (5.62.0)', () => {
  it('draws no Build group and no Folder Builder entry while the add-on is off or not installed (nothing greyed, no badge)', () => {
    renderNav({ canAdmin: true })
    expect(screen.queryAllByText('Folder Builder')).toHaveLength(0)
    expect(screen.queryAllByText('Build')).toHaveLength(0)
    expect(screen.getAllByRole('heading', { level: 2 }).map(h => h.textContent)).toEqual(['Monitor', 'Evidence', 'Admin'])
  })
})

describe('SideNav Okta Admins (P3)', () => {
  it('is its own item after the Access Explorer and before the Folder Builder', () => {
    renderNav({ canAdmin: true }, { folderBuilder: true })
    const l = labels()
    expect(l.indexOf('Okta Admins')).toBeGreaterThan(l.indexOf('Access Explorer'))
    expect(l.indexOf('Okta Admins')).toBeLessThan(l.indexOf('Folder Builder'))
    expect(screen.getAllByText('Okta Admins')).toHaveLength(1)
  })

  it('shows Okta Admins by the same rule as 5.50.1 (no gate of its own: whoever could open Compliance Reports)', () => {
    for (const flags of [{ canAdmin: false, canViewOverview: false }, { canAdmin: false, canViewOverview: true }, { canAdmin: true }]) {
      const { unmount } = renderNav(flags)
      expect(screen.queryAllByText('Okta Admins')).toHaveLength(1)
      unmount()
    }
  })
})

describe('SideNav footer', () => {
  it('shows the version', async () => {
    renderNav({ canAdmin: true })
    expect(await screen.findByText('Version 5.56.0')).toBeTruthy()
  })
})
