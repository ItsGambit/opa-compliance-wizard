import { act, fireEvent, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { downloadDiagnostics, fetchServerHealth, fetchAuditLog, fetchWhoami, fetchEnvironments } from '../api/client'
import { renderWithClient } from '../test/renderWithClient'
import type { ServerHealth } from '../types'
import { ServerHealthBanner } from './ServerHealthBanner'
import { ServerHealthPanel } from './ServerHealthPanel'
import { NotificationsBell } from './layout/NotificationsBell'

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  downloadDiagnostics: vi.fn(), fetchServerHealth: vi.fn(), fetchAuditLog: vi.fn(), fetchWhoami: vi.fn(), fetchEnvironments: vi.fn(),
}))

vi.mock('../api/observability', async importOriginal => ({ ...(await importOriginal<typeof import('../api/observability')>()), fetchAppStatus: vi.fn() }))

const base: ServerHealth = {
  process: { open_database_handles: 4, open_files: 812, file_limit: 1024 },
  errors: { last_hour: 1, last_24h: 1, request_errors_last_hour: 0, resource_conditions: ['open_files'], warning: false,
    entries: [{ kind: 'resource', route: '/api/audit_log', error_class: 'OSError', resource: 'open_files', count: 3, last_at: '2026-12-02T21:10:24Z' }] },
  messages: ['The server is running out of open files: 812 of 1024. Restart it or upgrade.'],
  severity: 'critical',
}

beforeEach(() => {
  vi.clearAllMocks(); localStorage.clear()
  vi.mocked(fetchWhoami).mockResolvedValue({ email: 'me@example.com', is_local: false, is_admin: true, can_admin: true })
  vi.mocked(fetchAuditLog).mockResolvedValue({ entries: [] } as never)
  vi.mocked(fetchEnvironments).mockResolvedValue({ environments: [], active: '', active_id: '' } as never)
})

describe('the critical server banner (5.58.2)', () => {
  it('shows across the page for administrators, cannot be dismissed, and links to the health page', async () => {
    vi.mocked(fetchServerHealth).mockResolvedValue(base)
    const open = vi.fn()
    renderWithClient(<ServerHealthBanner canAdmin onOpenHealth={open} />)
    const banner = await screen.findByTestId('server-health-banner')
    expect(banner.textContent).toMatch(/running out of open files: 812 of 1024\. Restart it or upgrade\./)
    expect(banner.querySelector('strong')?.textContent).toBe('The server is running out of open files: 812 of 1024.')  // the first sentence stands out
    expect(banner.className).toMatch(/critical-banner/)  // the solid critical-red fill in every theme (index.css)
    expect(screen.queryByRole('button', { name: /dismiss/i })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'See the server health' }))
    expect(open).toHaveBeenCalled()
  })
  it('is hidden from non-admins, and nothing is even asked of the server', async () => {
    vi.mocked(fetchServerHealth).mockResolvedValue(base)
    renderWithClient(<ServerHealthBanner canAdmin={false} onOpenHealth={() => {}} />)
    await new Promise(r => setTimeout(r, 50))
    expect(screen.queryByTestId('server-health-banner')).toBeNull()
    expect(fetchServerHealth).not.toHaveBeenCalled()
  })
  it('is hidden for a warning (only resource conditions are critical) and when all is well', async () => {
    vi.mocked(fetchServerHealth).mockResolvedValue({ ...base, severity: 'warning', messages: ['The server hit 6 unexpected errors in the last hour.'] })
    renderWithClient(<ServerHealthBanner canAdmin onOpenHealth={() => {}} />)
    await waitFor(() => expect(fetchServerHealth).toHaveBeenCalled())
    expect(screen.queryByTestId('server-health-banner')).toBeNull()
  })
  it('clears by itself when the condition ends', async () => {
    vi.mocked(fetchServerHealth).mockResolvedValue(base)
    const { client } = renderWithClient(<ServerHealthBanner canAdmin onOpenHealth={() => {}} />)
    await screen.findByTestId('server-health-banner')
    vi.mocked(fetchServerHealth).mockResolvedValue({ ...base, severity: 'ok', messages: [], errors: { ...base.errors, resource_conditions: [] } })
    await act(async () => { await client.invalidateQueries({ queryKey: ['server_health'] }) })
    await waitFor(() => expect(screen.queryByTestId('server-health-banner')).toBeNull())
  })
})

describe('the diagnostics download', () => {
  it('is one click in the banner and on the health panel, with the help line on the panel', async () => {
    vi.mocked(fetchServerHealth).mockResolvedValue(base)
    vi.mocked(downloadDiagnostics).mockResolvedValue()
    renderWithClient(<><ServerHealthBanner canAdmin onOpenHealth={() => {}} /><ServerHealthPanel /></>)
    await screen.findByTestId('server-health-banner')
    const buttons = await screen.findAllByRole('button', { name: /Download diagnostics/ })
    expect(buttons).toHaveLength(2)
    fireEvent.click(buttons[0])
    await waitFor(() => expect(downloadDiagnostics).toHaveBeenCalledTimes(1))
    expect(screen.getAllByText(/no passwords, tokens or personal data/).length).toBeGreaterThanOrEqual(1)
  })
})

describe('the health panel and the bell', () => {
  it('lists the latest errors with route templates and classes only', async () => {
    vi.mocked(fetchServerHealth).mockResolvedValue(base)
    renderWithClient(<ServerHealthPanel />)
    expect(await screen.findByText('/api/audit_log')).toBeTruthy()
    expect(screen.getByText(/Out of open files \(OSError\)/)).toBeTruthy()
    expect(screen.getByText(/Open files: 812 of 1024/)).toBeTruthy()
  })
  it('puts the server problem in the bell for administrators, with the plain message', async () => {
    vi.mocked(fetchServerHealth).mockResolvedValue(base)
    renderWithClient(<NotificationsBell />)
    fireEvent.click(await screen.findByRole('button', { name: /Notifications, 1 unread/ }))
    expect(await screen.findByText('The server needs attention now')).toBeTruthy()
    expect(screen.getByText(/running out of open files: 812 of 1024/)).toBeTruthy()
  })
  it('puts nothing in the bell for a non-admin (no bell at all)', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: 'u@example.com', is_local: false, is_admin: false, can_admin: false })
    vi.mocked(fetchServerHealth).mockResolvedValue(base)
    renderWithClient(<NotificationsBell />)
    await new Promise(r => setTimeout(r, 50))
    expect(screen.queryByRole('button', { name: /Notifications/ })).toBeNull()
    expect(fetchServerHealth).not.toHaveBeenCalled()
  })
})

describe('one bar, never two (5.59.0)', () => {
  it('shows the red critical bar in place of the amber notice bar for an administrator, and the amber one when nothing is critical', async () => {
    const { DegradedBar } = await import('./DegradedBar')
    const { fetchAppStatus: fetchStatus } = await import('../api/observability')
    vi.mocked(fetchStatus).mockResolvedValue({ state: 'degraded', parts: [{ key: 'database', state: 'degraded' }], notice: null, alerting_on: false } as never)
    vi.mocked(fetchServerHealth).mockResolvedValue(base)
    const { unmount } = renderWithClient(<DegradedBar />)
    await screen.findByTestId('server-health-banner')
    expect(screen.queryByTestId('degraded-bar')).toBeNull()
    unmount()
    vi.mocked(fetchServerHealth).mockResolvedValue({ ...base, severity: 'ok', messages: [] })
    renderWithClient(<DegradedBar />)
    await screen.findByTestId('degraded-bar')
    expect(screen.queryByTestId('server-health-banner')).toBeNull()
  })
})
