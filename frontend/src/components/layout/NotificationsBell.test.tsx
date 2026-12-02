import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { activateEnvironment, fetchAuditLog, fetchEnvironments, fetchWhoami } from '../../api/client'
import { READ_MARKER_KEY } from '../../utils/notifications'
import { renderWithClient } from '../../test/renderWithClient'
import { NotificationsBell } from './NotificationsBell'

vi.mock('../../api/client', async importOriginal => ({ ...(await importOriginal<typeof import('../../api/client')>()), fetchAuditLog: vi.fn(), fetchWhoami: vi.fn(), fetchEnvironments: vi.fn(), activateEnvironment: vi.fn() }))

const entries = [
  { action: 'refresh.completed', timestamp: '2026-12-01T10:00:00.000Z', actor_email: null, actor_sub: null, details: { name: 'prod-example', outcome: { opa: 'ok', okta: 'refused', log: 'ok' } } },
  { action: 'upgrade.check', timestamp: '2026-12-01T09:00:00.000Z', actor_email: null, actor_sub: null, details: { outcome: 'update_available', latest_version: '5.58.0' } },
  { action: 'settings.unlocked', timestamp: '2026-11-30T09:00:00.000Z', actor_email: 'other.admin@example.com', actor_sub: 's2', details: {} },
]

beforeEach(() => {
  vi.clearAllMocks(); localStorage.clear()
  vi.mocked(fetchWhoami).mockResolvedValue({ email: 'me@example.com', is_local: false, is_admin: true, can_admin: true })
  vi.mocked(fetchAuditLog).mockResolvedValue({ entries } as never)
  vi.mocked(fetchEnvironments).mockResolvedValue({ environments: [], active: 'prod-example', active_id: 'e1' } as never)
})

describe('NotificationsBell', () => {
  it('shows the unread count in the bell name, and the panel lists the three kinds by day', async () => {
    renderWithClient(<NotificationsBell />)
    const bell = await screen.findByRole('button', { name: 'Notifications, 3 unread' })
    fireEvent.click(bell)
    const dialog = await screen.findByRole('dialog', { name: 'Notifications' })
    expect(within(dialog).getByText('Refresh on prod-example finished with a failed part')).toBeTruthy()
    expect(within(dialog).getByText('Update available: 5.58.0')).toBeTruthy()
    expect(within(dialog).getByText('Settings opened with MFA by another administrator')).toBeTruthy()
    expect(within(dialog).queryByText(/other\.admin/)).toBeNull()
    expect(within(dialog).getAllByRole('link').map(a => a.getAttribute('href'))).toEqual(['#/overview', '#/updates', '#/audit_log'])
    expect(fetchAuditLog).toHaveBeenCalledWith(200, 0)
  })
  it('Mark all as read stores the newest timestamp only and clears the count', async () => {
    renderWithClient(<NotificationsBell />)
    fireEvent.click(await screen.findByRole('button', { name: 'Notifications, 3 unread' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Mark all as read' }))
    expect(localStorage.getItem(READ_MARKER_KEY)).toBe('2026-12-01T10:00:00.000Z')
    // the open panel hides the page behind it from the accessibility tree, so the bell is found by its label
    await waitFor(() => expect(document.querySelector('button[aria-label="Notifications, 0 unread"]')).toBeTruthy())
  })
  it('a stored marker survives a reload; only newer items stay unread', async () => {
    localStorage.setItem(READ_MARKER_KEY, '2026-12-01T09:30:00.000Z')
    renderWithClient(<NotificationsBell />)
    expect(await screen.findByRole('button', { name: 'Notifications, 1 unread' })).toBeTruthy()
  })
  it('Esc closes the panel and the focus returns to the bell', async () => {
    renderWithClient(<NotificationsBell />)
    const bell = await screen.findByRole('button', { name: /Notifications, 3 unread/ })
    fireEvent.click(bell)
    await screen.findByRole('dialog')
    fireEvent.keyDown(screen.getByRole('dialog'), { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    await waitFor(() => expect(document.activeElement).toBe(bell))
  })
  it('an action link goes to its route and closes the panel', async () => {
    renderWithClient(<NotificationsBell />)
    fireEvent.click(await screen.findByRole('button', { name: /Notifications, 3 unread/ }))
    fireEvent.click(await screen.findByRole('link', { name: 'Open Updates' }))
    expect(window.location.hash).toBe('#/updates')
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })
  it('Open the Overview switches to the environment the notification names (by id), not the active one', async () => {
    const env = (id: string, name: string) => ({ id, name, is_own: true, shared: false, addressable: true })
    vi.mocked(fetchEnvironments).mockResolvedValue({ environments: [env('e1', 'prod-example'), env('e2', 'dev-example'), env('e3', 'dev-example')], active: 'prod-example', active_id: 'e1' } as never)
    vi.mocked(activateEnvironment).mockResolvedValue({ activated: true, active: 'dev-example', active_id: 'e3' })
    vi.mocked(fetchAuditLog).mockResolvedValue({ entries: [{ ...entries[0], details: { ...entries[0].details, name: 'dev-example', environment_id: 'e3' } }] } as never)
    renderWithClient(<NotificationsBell />)
    fireEvent.click(await screen.findByRole('button', { name: /Notifications, 1 unread/ }))
    await waitFor(() => expect(vi.mocked(fetchEnvironments)).toHaveBeenCalled())
    fireEvent.click(await screen.findByRole('link', { name: 'Open the Overview' }))
    await waitFor(() => expect(activateEnvironment).toHaveBeenCalledWith('dev-example', 'e3'))
    await waitFor(() => expect(window.location.hash).toBe('#/overview'))
  })
  it('an older entry whose name is shared by two environments is not guessed at', async () => {
    const env = (id: string, name: string) => ({ id, name, is_own: true, shared: false, addressable: true })
    vi.mocked(fetchEnvironments).mockResolvedValue({ environments: [env('e1', 'prod-example'), env('e2', 'dev-example'), env('e3', 'dev-example')], active: 'prod-example', active_id: 'e1' } as never)
    vi.mocked(fetchAuditLog).mockResolvedValue({ entries: [{ ...entries[0], details: { ...entries[0].details, name: 'dev-example' } }] } as never)
    renderWithClient(<NotificationsBell />)
    fireEvent.click(await screen.findByRole('button', { name: /Notifications, 1 unread/ }))
    await waitFor(() => expect(vi.mocked(fetchEnvironments)).toHaveBeenCalled())
    fireEvent.click(await screen.findByRole('link', { name: 'Open the Overview' }))
    expect(activateEnvironment).not.toHaveBeenCalled()
  })
  it('an empty list says what appears here and where to look', async () => {
    vi.mocked(fetchAuditLog).mockResolvedValue({ entries: [] } as never)
    renderWithClient(<NotificationsBell />)
    fireEvent.click(await screen.findByRole('button', { name: 'Notifications, 0 unread' }))
    expect(await screen.findByText('Nothing needs your attention.')).toBeTruthy()
    expect(screen.getByRole('link', { name: 'Open the Audit Log' })).toBeTruthy()
  })
  it('a failed read says so and offers a retry', async () => {
    vi.mocked(fetchAuditLog).mockRejectedValue(new Error('boom'))
    renderWithClient(<NotificationsBell />)
    fireEvent.click(await screen.findByRole('button', { name: /Notifications/ }))
    expect(await screen.findByRole('alert')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Try again' })).toBeTruthy()
  })
  it('renders nothing and fetches nothing for a non-administrator', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: 'viewer@example.com', is_local: false, is_admin: false, can_admin: false })
    renderWithClient(<NotificationsBell />)
    await waitFor(() => expect(fetchWhoami).toHaveBeenCalled())
    await new Promise(r => setTimeout(r, 30))
    expect(screen.queryByRole('button', { name: /Notifications/ })).toBeNull()
    expect(fetchAuditLog).not.toHaveBeenCalled()
  })
})
