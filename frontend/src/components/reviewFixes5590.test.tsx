/** 5.59.0 review round: the screen-reader behaviour of the bar (V-21), the error-storm bar, the "what changed" card, System health's
 * needs-attention block, the Activity filters, the log download's failure message and Remove on an alert channel. */
import { act, cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { downloadLogFile, fetchWhoami } from '../api/client'
import { fetchActivity, fetchAlertSettings, fetchAppStatus, fetchSystemHealth, fetchWhatsNew, saveAlertSettings } from '../api/observability'
import { ACTIVITY, ALERT_SETTINGS, HEALTH, STATUS_DB_DOWN, STATUS_OK } from '../test/obsFixtures'
import { renderWithClient } from '../test/renderWithClient'
import type { StatusResponse, WhatsNew } from '../types/observability'
import { ActivityPage } from './activity/ActivityPage'
import { DegradedBar, degradedMessages } from './DegradedBar'
import { HealthPage } from './health/HealthPage'
import { DownloadDialog } from './logs/DownloadDialog'
import { AlertingSection } from './settings/AlertingSection'
import { WhatsNewCard } from './WhatsNewCard'

const toast = vi.fn()
vi.mock('../hooks/useToast', () => ({ toast: (...a: unknown[]) => toast(...a) }))
vi.mock('../api/client', async importOriginal => ({ ...(await importOriginal<typeof import('../api/client')>()), fetchWhoami: vi.fn(), downloadLogFile: vi.fn(), fetchSettingsStatus: vi.fn().mockResolvedValue({ mode: 'hosted', mfa: true, unlocked: true, unlocked_until: null, seconds_left: 300, local_notice: null }) }))
vi.mock('../api/observability', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/observability')>()),
  fetchAppStatus: vi.fn(), fetchSystemHealth: vi.fn(), fetchActivity: vi.fn(), fetchWhatsNew: vi.fn(), fetchAlertSettings: vi.fn(), saveAlertSettings: vi.fn(),
}))

const admin = { email: null, is_local: true, is_admin: false, can_admin: true }
const viewer = { email: 'v@example.com', is_local: false, is_admin: false, can_admin: false }
const STORM: StatusResponse = { state: 'degraded', parts: [{ key: 'errors', state: 'degraded' }], notice: null, alerting_on: false }

beforeEach(() => {
  vi.clearAllMocks()
  window.localStorage.clear()
  vi.mocked(fetchWhoami).mockResolvedValue(admin)
  vi.mocked(fetchAppStatus).mockResolvedValue(STATUS_OK)
  vi.mocked(fetchSystemHealth).mockResolvedValue(HEALTH)
  vi.mocked(fetchActivity).mockResolvedValue(ACTIVITY)
  vi.mocked(fetchAlertSettings).mockResolvedValue(ALERT_SETTINGS)
  window.matchMedia = vi.fn().mockImplementation((q: string) => ({ matches: false, media: q, addEventListener: () => {}, removeEventListener: () => {} })) as unknown as typeof window.matchMedia
})
afterEach(cleanup)

describe('V-21: the bar is announced reliably and never takes focus', () => {
  it('keeps its assertive and polite regions in the page from the start, and puts the text inside them', async () => {
    const { client } = renderWithClient(<DegradedBar />)
    const alertRegion = await screen.findByTestId('degraded-bar-alert')
    const statusRegion = screen.getByTestId('degraded-bar-status')
    expect(alertRegion.getAttribute('role')).toBe('alert')
    expect(statusRegion.getAttribute('role')).toBe('status')
    expect(statusRegion.getAttribute('aria-live')).toBe('polite')
    expect(alertRegion.textContent).toBe('')
    vi.mocked(fetchAppStatus).mockResolvedValue(STATUS_DB_DOWN)
    await act(async () => { await client.invalidateQueries({ queryKey: ['app_status'] }) })
    await screen.findByTestId('degraded-bar')
    expect(screen.getByTestId('degraded-bar-alert')).toBe(alertRegion)       // the same element: the region was not re-created
    expect(alertRegion.textContent).toMatch(/archive database can't be opened/)
    expect(document.activeElement).toBe(document.body)
    vi.mocked(fetchAppStatus).mockResolvedValue(STATUS_OK)
    await act(async () => { await client.invalidateQueries({ queryKey: ['app_status'] }) })
    await screen.findByTestId('degraded-bar-recovered')
    expect(screen.getByTestId('degraded-bar-status')).toBe(statusRegion)
    expect(statusRegion.textContent).toBe('Everything is working again.')
    expect(alertRegion.textContent).toBe('')
    expect(document.activeElement).toBe(document.body)
  })
})

describe('a storm of unexpected errors puts a bar on the site', () => {
  it('shows an administrator the bar with a link to the error lines, and a viewer nothing', async () => {
    expect(degradedMessages(STORM, true)[0]).toMatchObject({ key: 'errors', action: 'Open Logs', href: '#/logs?level=ERROR' })
    expect(degradedMessages(STORM, false)).toEqual([])
    vi.mocked(fetchAppStatus).mockResolvedValue(STORM)
    renderWithClient(<DegradedBar />)
    const bar = await screen.findByTestId('degraded-bar')
    expect(bar.textContent).toMatch(/many unexpected errors/)
    expect(within(bar).getByRole('link', { name: 'Open Logs' }).getAttribute('href')).toBe('#/logs?level=ERROR')
  })
})

const WN: WhatsNew = { from_version: '5.58.2', to_version: '5.59.0', installed_at: '2026-12-03T10:00:00.000Z', settle_passed: true,
  entries: [{ version: '5.59.0', headline: 'See it and be told.' }], highlights: ['Logs page.', 'System health page.', 'Alerts by webhook and e-mail.'] }

describe('the "what changed" card (spec 8.2)', () => {
  it('shows an administrator the headline, three lines, the check result and the two actions; Dismiss is remembered for the version', async () => {
    vi.mocked(fetchWhatsNew).mockResolvedValue(WN)
    renderWithClient(<WhatsNewCard />)
    const card = await screen.findByTestId('whats-new-card')
    expect(card.textContent).toMatch(/Updated to 5\.59\.0/)
    expect(card.textContent).toMatch(/What changed/)
    expect(within(card).getByText('See it and be told.')).toBeTruthy()
    expect(within(card).getAllByRole('listitem')).toHaveLength(3)
    expect(within(card).getByText('The new version passed its checks.')).toBeTruthy()
    expect(within(card).getByRole('link', { name: 'Read all changes' }).getAttribute('href')).toBe('#/updates')
    fireEvent.click(within(card).getByRole('button', { name: 'Dismiss' }))
    expect(screen.queryByTestId('whats-new-card')).toBeNull()
    expect(window.localStorage.getItem('ocw.whatsnew.dismissed')).toBe('5.59.0')
    cleanup()
    renderWithClient(<WhatsNewCard />)
    await waitFor(() => expect(fetchWhatsNew).toHaveBeenCalledTimes(2))
    expect(screen.queryByTestId('whats-new-card')).toBeNull()
  })
  it('is not shown to a viewer, on a first install, or without entries', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue(viewer)
    vi.mocked(fetchWhatsNew).mockResolvedValue(WN)
    renderWithClient(<WhatsNewCard />)
    await new Promise(r => setTimeout(r, 30))
    expect(fetchWhatsNew).not.toHaveBeenCalled()
    expect(screen.queryByTestId('whats-new-card')).toBeNull()
    cleanup()
    vi.mocked(fetchWhoami).mockResolvedValue(admin)
    vi.mocked(fetchWhatsNew).mockResolvedValue({ ...WN, from_version: null })
    renderWithClient(<WhatsNewCard />)
    await waitFor(() => expect(fetchWhatsNew).toHaveBeenCalled())
    expect(screen.queryByTestId('whats-new-card')).toBeNull()
  })
})

describe('System health', () => {
  it('lists what needs attention first, worst first, with a diagnostics button, and collapses sections that are all fine', async () => {
    renderWithClient(<HealthPage />)
    const block = await screen.findByTestId('health-needs-attention')
    const rows = within(block).getAllByRole('listitem')
    expect(rows[0].textContent).toMatch(/Open files/)     // Critical before Warning
    expect(rows[1].textContent).toMatch(/Memory/)
    expect(within(block).getAllByRole('link', { name: /View .* in Logs/ }).length).toBeGreaterThan(0)
    expect(screen.getAllByRole('button', { name: /Download diagnostics/ }).length).toBeGreaterThan(0)
    expect(screen.getByTestId('health-collapsed-time').hasAttribute('open')).toBe(false)
    expect(screen.queryByTestId('health-collapsed-process')).toBeNull()      // a section with a problem stays open
    expect(screen.queryByText(/open handles/i)).toBeNull()
  })
})

describe('Activity', () => {
  it('searches by reference and picks an environment from a list', async () => {
    const change = vi.fn()
    renderWithClient(<ActivityPage query={{}} onQueryChange={change} />)
    await screen.findByText(/Scheduled refresh of example-env/)
    expect(screen.getByRole('combobox', { name: 'Environment' })).toBeTruthy()
    fireEvent.change(screen.getByRole('textbox', { name: 'Reference' }), { target: { value: 'see 3f9a-1c2b-77d0' } })
    expect(change).toHaveBeenCalledWith({ ref: '3f9a1c2b77d0' })
    fireEvent.change(screen.getByRole('textbox', { name: 'Reference' }), { target: { value: 'zz' } })
    expect(screen.getByText(/A reference looks like/)).toBeTruthy()
  })
})

describe('the log download', () => {
  it('says how many lines it saved, and says why when the server refuses (not a saved error file)', async () => {
    vi.mocked(downloadLogFile).mockResolvedValueOnce({ lines: 1234, truncated: true })
    const { rerender } = renderWithClient(<DownloadDialog open onOpenChange={() => {}} filteredUrl={() => '/f'} allUrl={() => '/a'} />)
    fireEvent.click(screen.getByRole('button', { name: /Download/ }))
    await waitFor(() => expect(toast).toHaveBeenCalled())
    expect(toast.mock.calls[0][0].description).toMatch(/1,234 lines.*cut at 50 MB/)
    toast.mockClear()
    vi.mocked(downloadLogFile).mockRejectedValueOnce(new Error('A log download was just made. Wait 20 seconds and try again.'))
    rerender(<DownloadDialog open onOpenChange={() => {}} filteredUrl={() => '/f'} allUrl={() => '/a'} />)
    fireEvent.click(screen.getByRole('button', { name: /Download/ }))
    await waitFor(() => expect(toast).toHaveBeenCalled())
    expect(toast.mock.calls[0][0]).toMatchObject({ variant: 'error', description: 'A log download was just made. Wait 20 seconds and try again.' })
  })
})

describe('Alerting: Remove', () => {
  it('removes the webhook with an empty address, and the e-mail channel with its password', async () => {
    vi.mocked(saveAlertSettings).mockResolvedValue({ ...ALERT_SETTINGS, webhook: { configured: false }, email: { configured: false } })
    vi.mocked(fetchAlertSettings).mockResolvedValue({ ...ALERT_SETTINGS, email: { ...ALERT_SETTINGS.email, configured: true, host: 'smtp.example.com', username: 'alerts', password_set: true, from_address: 'a@example.com', recipients: ['b@example.com'] } })
    renderWithClient(<AlertingSection />)
    await screen.findByText('chat.example.com')
    fireEvent.click(screen.getByRole('button', { name: 'Remove' }))
    fireEvent.click(screen.getByRole('button', { name: 'Remove the e-mail channel' }))
    fireEvent.click(screen.getByRole('button', { name: 'Verify and save' }))
    await waitFor(() => expect(saveAlertSettings).toHaveBeenCalled())
    const body = vi.mocked(saveAlertSettings).mock.calls[0][0]
    expect(body.webhook_url).toBe('')
    expect(body.email_password).toBe('')
    expect(body.settings?.email).toMatchObject({ host: '', username: '', recipients: [] })
  })
  it('says so when the stored mail password was dropped because the mail server changed', async () => {
    vi.mocked(saveAlertSettings).mockResolvedValue({ ...ALERT_SETTINGS, email: { ...ALERT_SETTINGS.email, password_set: false } })
    vi.mocked(fetchAlertSettings).mockResolvedValue({ ...ALERT_SETTINGS, email: { ...ALERT_SETTINGS.email, password_set: true } })
    renderWithClient(<AlertingSection />)
    await screen.findByText('chat.example.com')
    fireEvent.click(screen.getByRole('button', { name: 'Verify and save' }))
    await waitFor(() => expect(toast).toHaveBeenCalled())
    expect(toast.mock.calls[0][0].description).toMatch(/mail password was removed/)
  })
})
