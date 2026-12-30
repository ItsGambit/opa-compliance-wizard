/** 5.59.0 pages: ErrorNotice, the degraded bar, System health, Logs and Activity. V-9 (page parts), V-13, V-21. */
import { act, cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchWhoami } from '../api/client'
import { checkHealthNow, fetchActivity, fetchAppStatus, fetchLogs, fetchSystemHealth } from '../api/observability'
import { ACTIVITY, HEALTH, LINES, LOGS_PAGE, REF, STATUS_DB_DOWN, STATUS_OK } from '../test/obsFixtures'
import { renderWithClient } from '../test/renderWithClient'
import { ApiError } from '../api/client'
import { setViewerIsAdmin } from '../utils/viewerRole'
import { ActivityPage } from './activity/ActivityPage'
import { DegradedBar, degradedMessages } from './DegradedBar'
import { ErrorNotice } from './ErrorNotice'
import { HealthPage } from './health/HealthPage'
import { LogsPage } from './logs/LogsPage'

vi.mock('../api/client', async importOriginal => ({ ...(await importOriginal<typeof import('../api/client')>()), fetchWhoami: vi.fn() }))
vi.mock('../api/observability', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/observability')>()),
  fetchAppStatus: vi.fn(), fetchSystemHealth: vi.fn(), checkHealthNow: vi.fn(), fetchLogs: vi.fn(), fetchActivity: vi.fn(),
}))
vi.mock('../hooks/useToast', () => ({ toast: vi.fn() }))

const admin = { email: null, is_local: true, is_admin: false, can_admin: true }
const viewer = { email: 'v@example.com', is_local: false, is_admin: false, can_admin: false }

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(fetchWhoami).mockResolvedValue(admin)
  vi.mocked(fetchAppStatus).mockResolvedValue(STATUS_OK)
  vi.mocked(fetchSystemHealth).mockResolvedValue(HEALTH)
  vi.mocked(fetchLogs).mockResolvedValue(LOGS_PAGE)
  vi.mocked(fetchActivity).mockResolvedValue(ACTIVITY)
  window.matchMedia = vi.fn().mockImplementation((q: string) => ({ matches: false, media: q, addEventListener: () => {}, removeEventListener: () => {} })) as unknown as typeof window.matchMedia
  Object.assign(navigator, { clipboard: { writeText: vi.fn().mockResolvedValue(undefined) } })
})
afterEach(() => { cleanup(); setViewerIsAdmin(false); vi.useRealTimers() })

describe('ErrorNotice with the one error shape', () => {
  const err = new ApiError('The server has run out of open files and can\'t finish this request.', 503, { error: 'x', code: 'open_files', temporary: true, what_to_do: 'Wait a minute and try again.', correlation_id: REF })
  it('says what to do and shows the reference as text with Copy for a viewer', async () => {
    render503(false)
    expect(screen.getByText('Wait a minute and try again.')).toBeTruthy()
    expect(screen.getByText('3f9a-1c2b-77d0')).toBeTruthy()
    expect(screen.queryByRole('link', { name: 'View in Logs' })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: /Copy/ }))
    await waitFor(() => expect(navigator.clipboard.writeText).toHaveBeenCalledWith('3f9a-1c2b-77d0'))
  })
  it('gives an administrator View in Logs by reference, and System health', () => {
    render503(true)
    expect(screen.getByRole('link', { name: 'View in Logs' }).getAttribute('href')).toBe('#/logs?ref=3f9a1c2b77d0')
    expect(screen.getByRole('link', { name: 'Open System health' }).getAttribute('href')).toBe('#/health')
  })
  it('an older server (no code, no reference) still shows its message and no reference line', () => {
    renderWithClient(<ErrorNotice title="Could not load" error={new Error('boom')} />)
    expect(screen.getByText('boom')).toBeTruthy()
    expect(screen.queryByText(/Reference/)).toBeNull()
  })
  it('an unavailable archive reads as the panel sentence, not a raw error', () => {
    const e = new ApiError('raw text', 503, { error: 'raw text', code: 'database_unavailable', correlation_id: REF })
    renderWithClient(<ErrorNotice title="Could not load the reports" error={e} />)
    expect(screen.getByText(/This report can't load because the archive is unavailable/)).toBeTruthy()
    expect(screen.queryByText('raw text')).toBeNull()
  })
  function render503(isAdmin: boolean) { setViewerIsAdmin(isAdmin); renderWithClient(<ErrorNotice title="Could not load" error={err} onRetry={() => {}} />) }
})

describe('the degraded bar (spec 11.2, V-20 and V-21 parts)', () => {
  it('words the archive being down per role, and says nothing to a viewer about a full disk', () => {
    expect(degradedMessages(STATUS_DB_DOWN, true)[0].text).toBe("The archive database can't be opened. Reports, history and Settings will not load until it can.")
    expect(degradedMessages(STATUS_DB_DOWN, true)[0].action).toBe('Open System health')
    const v = degradedMessages(STATUS_DB_DOWN, false)[0].text
    expect(v).toMatch(/Your stored evidence is not affected\. Your administrators have been alerted\.$/)
    expect(degradedMessages({ ...STATUS_DB_DOWN, alerting_on: false }, false)[0].text).toMatch(/tell your administrator\.$/)
    const disk = { state: 'degraded' as const, parts: [{ key: 'disk' as const, state: 'degraded' as const }] }
    expect(degradedMessages(disk, false)).toEqual([])
    expect(degradedMessages(disk, true)[0].text).toBe("The server's disk is nearly full. New evidence can't be stored when it runs out.")
    expect(degradedMessages({ state: 'degraded', parts: [{ key: 'scheduler', state: 'degraded' }] }, false)).toEqual([])
  })
  it('a vendor failure reads the same to everyone, and only an administrator gets the link', () => {
    const s = { state: 'degraded' as const, parts: [{ key: 'okta' as const, state: 'degraded' as const }] }
    expect(degradedMessages(s, false)[0].text).toBe("Live data from Okta can't be refreshed right now.")
    expect(degradedMessages(s, false)[0].action).toBeUndefined()
    expect(degradedMessages(s, true)[0].action).toBe('Open System health')
  })
  it('renders nothing when all is well, an alert when it degrades, and a polite status on recovery that clears itself', async () => {
    const { client } = renderWithClient(<DegradedBar />)
    await waitFor(() => expect(fetchAppStatus).toHaveBeenCalled())
    expect(screen.queryByTestId('degraded-bar')).toBeNull()
    vi.mocked(fetchAppStatus).mockResolvedValue(STATUS_DB_DOWN)
    await act(async () => { await client.invalidateQueries({ queryKey: ['app_status'] }) })
    const bar = await screen.findByTestId('degraded-bar')
    expect(within(bar).getByRole('link', { name: 'Open System health' })).toBeTruthy()
    expect(document.activeElement).toBe(document.body)   // never takes focus
    vi.mocked(fetchAppStatus).mockResolvedValue(STATUS_OK)
    await act(async () => { await client.invalidateQueries({ queryKey: ['app_status'] }) })
    const ok = await screen.findByTestId('degraded-bar-recovered')
    expect(ok.textContent).toBe('Everything is working again.')
    expect(screen.queryByTestId('degraded-bar')).toBeNull()
  })
  it('a viewer sees the viewer sentence', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue(viewer)
    vi.mocked(fetchAppStatus).mockResolvedValue(STATUS_DB_DOWN)
    renderWithClient(<DegradedBar />)
    const bar = await screen.findByTestId('degraded-bar')
    expect(bar.textContent).toMatch(/Parts of OPA Compliance Wizard aren't working right now/)
    expect(within(bar).queryByRole('link')).toBeNull()
  })
})

describe('System health (V-13)', () => {
  it('shows every item with a word, a reading, a checked time, and what to do unless OK', async () => {
    renderWithClient(<HealthPage />)
    await screen.findByRole('heading', { name: 'Process' })
    // five words, each as text
    for (const w of ['OK', 'Warning', 'Critical', 'Unknown', 'Off']) expect(screen.getAllByText(w).length).toBeGreaterThan(0)
    const table = screen.getByRole('table', { name: /Process: items/ })
    const rows = within(table).getAllByRole('row')
    expect(rows).toHaveLength(4)   // header + three items
    const open = rows.find(r => within(r).queryByText('Open files'))!
    expect(within(open).getByText('812 of 1,024, rising')).toBeTruthy()
    expect(within(open).getByText(/What to do:/).parentElement!.textContent).toMatch(/Restart the service/)
    expect(within(open).getByText(/At this rate the limit is reached in about 2 hours\./)).toBeTruthy()
    expect(within(open).getByRole('img', { name: /Open files, last 24 hours/ })).toBeTruthy()
    expect(within(open).getByRole('link', { name: /View .* in Logs/ }).getAttribute('href')).toBe('#/logs?component=selfcheck')
    const uptime = rows.find(r => within(r).queryByText('Uptime and version'))!
    expect(within(uptime).queryByText(/What to do/)).toBeNull()
  })
  it('gives the reason for Unknown, the never-checked sentence, the last restart and the overall word', async () => {
    renderWithClient(<HealthPage />)
    await screen.findByText(/The check stopped after 120 seconds/)
    expect(screen.getAllByText('Not checked yet. The first check runs within a minute of starting.').length).toBeGreaterThan(0)
    expect(screen.getByText(/Likely cause: out of open files\./)).toBeTruthy()
    expect(screen.getByText('1 critical and 1 warning below.')).toBeTruthy()
  })
  it('copies the summary and starts a check', async () => {
    vi.mocked(checkHealthNow).mockResolvedValue({ started: true, message: 'Running.' })
    renderWithClient(<HealthPage />)
    await screen.findByRole('heading', { name: 'Process' })
    fireEvent.click(screen.getByRole('button', { name: /Copy summary/ }))
    await waitFor(() => expect(navigator.clipboard.writeText).toHaveBeenCalledWith(HEALTH.summary_text))
    fireEvent.click(screen.getByRole('button', { name: /Check now/ }))
    await waitFor(() => expect(checkHealthNow).toHaveBeenCalled())
  })
  it('a failed read is an error notice with a retry, not an empty page', async () => {
    vi.mocked(fetchSystemHealth).mockRejectedValue(new ApiError('down', 503, { error: 'down', code: 'internal', correlation_id: REF }))
    renderWithClient(<HealthPage />)
    expect(await screen.findByText('Could not read System health')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Try again' })).toBeTruthy()
  })
})

describe('Logs', () => {
  const noop = () => {}
  it('lists the lines newest first with the level as a word and the time as a UTC title', async () => {
    renderWithClient(<LogsPage query={{}} onQueryChange={noop} />)
    const table = await screen.findByRole('table', { name: 'Log lines, newest first' })
    const rows = within(table).getAllByRole('row')
    expect(rows).toHaveLength(LINES.length + 1)
    expect(within(rows[1]).getByText('Error')).toBeTruthy()
    expect(within(rows[5]).getByText('Critical')).toBeTruthy()
    expect(within(rows[1]).getByText(/\d\d:\d\d:\d\d/).getAttribute('title')).toBe('2026-12-02T21:10:04.482Z (UTC)')
    expect(within(rows[4]).getByText(/repeated 12 times/)).toBeTruthy()
  })
  it('asks the server for the filter in the hash, with a time range', async () => {
    renderWithClient(<LogsPage query={{ level: 'WARN', component: 'http', range: '15m' }} onQueryChange={noop} />)
    await screen.findByRole('table')
    const q = vi.mocked(fetchLogs).mock.calls[0][0]
    expect(q).toMatchObject({ level: 'WARN', component: 'http', limit: 100 })
    expect(q.since).toBeTruthy()
  })
  it('a pasted reference becomes a reference search with no time range', async () => {
    const change = vi.fn()
    renderWithClient(<LogsPage query={{}} onQueryChange={change} />)
    await screen.findByRole('table')
    const box = screen.getByRole('searchbox')
    fireEvent.change(box, { target: { value: 'see 3f9a-1c2b-77d0' } })
    fireEvent.keyDown(box, { key: 'Enter' })
    expect(change).toHaveBeenCalledWith({ ref: '3f9a1c2b77d0' })
  })
  it('a reference with nothing found says so; one with audit entries links to the Audit Log', async () => {
    vi.mocked(fetchLogs).mockResolvedValue({ ...LOGS_PAGE, lines: [], reference_found: false })
    renderWithClient(<LogsPage query={{ ref: REF }} onQueryChange={noop} />)
    expect(await screen.findByText(/Nothing in the log has this reference/)).toBeTruthy()
    cleanup()
    vi.mocked(fetchLogs).mockResolvedValue({ ...LOGS_PAGE, reference_found: true, audit_log_has_entries: true })
    renderWithClient(<LogsPage query={{ ref: REF }} onQueryChange={noop} />)
    expect(await screen.findByRole('link', { name: 'Audit Log entries with this reference' })).toBeTruthy()
  })
  it('empty, unreadable and stopped-early states use the written copy', async () => {
    vi.mocked(fetchLogs).mockResolvedValue({ ...LOGS_PAGE, lines: [] })
    const change = vi.fn()
    renderWithClient(<LogsPage query={{ level: 'ERROR' }} onQueryChange={change} />)
    expect(await screen.findByText('No log lines match. Try a wider time range or fewer filters.')).toBeTruthy()
    fireEvent.click(screen.getAllByRole('button', { name: 'Clear filters' })[0])
    expect(change).toHaveBeenCalledWith({})
    cleanup()
    vi.mocked(fetchLogs).mockResolvedValue({ ...LOGS_PAGE, lines: [], file_ok: false })
    renderWithClient(<LogsPage query={{}} onQueryChange={noop} />)
    expect(await screen.findByText("The log file can't be read right now. The server is still writing to the system journal.")).toBeTruthy()
    cleanup()
    vi.mocked(fetchLogs).mockResolvedValue({ ...LOGS_PAGE, stopped_at: '2026-12-01T14:02:00.000Z' })
    renderWithClient(<LogsPage query={{}} onQueryChange={noop} />)
    expect(await screen.findByText(/Search stopped at .*Narrow the time range to go further\./)).toBeTruthy()
  })
  it('a row opens to every field, copies its JSON, and links to everything with its reference', async () => {
    renderWithClient(<LogsPage query={{}} onQueryChange={noop} />)
    const table = await screen.findByRole('table')
    const first = within(table).getAllByRole('row')[1]
    fireEvent.click(within(first).getByRole('button', { name: /Show details/ }))
    expect(within(table).getByText('err_msg')).toBeTruthy()
    expect(within(table).getByRole('link', { name: 'Show everything with this reference' }).getAttribute('href')).toBe('#/logs?ref=3f9a1c2b77d0')
    fireEvent.click(within(table).getByRole('button', { name: 'Copy line' }))
    await waitFor(() => expect(navigator.clipboard.writeText).toHaveBeenCalledWith(JSON.stringify(LINES[0])))
  })
  it('Live polls with the server interval, announces a count (not lines), and pauses itself after the limit', async () => {
    // Real timers while the page loads; fake ones only from the moment Live is switched on, so the clock is the test's own and
    // nothing waits on real time. The server says Live may run one minute here, so the limit is reached in 30 polls, not 450.
    vi.mocked(fetchLogs).mockResolvedValue({ ...LOGS_PAGE, live_max_minutes: 1 })
    renderWithClient(<LogsPage query={{}} onQueryChange={noop} />)
    await screen.findByRole('table')
    expect(fetchLogs).toHaveBeenCalledTimes(1)
    const next = [{ ...LINES[0], ts: '2026-12-02T21:10:09.000Z', msg: 'Another.' }, { ...LINES[0], ts: '2026-12-02T21:10:08.000Z', msg: 'One more.' }, ...LINES]
    vi.mocked(fetchLogs).mockResolvedValue({ ...LOGS_PAGE, live_max_minutes: 1, lines: next })
    vi.useFakeTimers()
    try {
      fireEvent.click(screen.getByRole('switch', { name: /Live/ }))
      await act(async () => { await vi.advanceTimersByTimeAsync(2100) })
      expect(document.body.textContent).toContain('2 new lines')
      expect(screen.queryByText('Another.')).toBeTruthy()
      await act(async () => { await vi.advanceTimersByTimeAsync(60_000) })
      expect(screen.getByText(/Live view paused\./)).toBeTruthy()
      expect(screen.getByRole('button', { name: 'Resume' })).toBeTruthy()
    } finally {
      vi.useRealTimers()
    }
  })
  it('the download dialog says what is removed and offers the tick box, off by default', async () => {
    renderWithClient(<LogsPage query={{}} onQueryChange={noop} />)
    await screen.findByRole('table')
    fireEvent.click(screen.getByRole('button', { name: /^Download$/ }))
    const dlg = await screen.findByRole('dialog', { name: 'Download log lines' })
    expect(within(dlg).getByText(/Passwords, tokens, e-mail addresses, Okta ids and server addresses are removed/)).toBeTruthy()
    expect((within(dlg).getByRole('checkbox', { name: 'Keep environment names' }) as HTMLInputElement).checked).toBe(false)
    expect(within(dlg).getByRole('button', { name: 'Cancel' })).toBeTruthy()
  })
})

describe('Activity', () => {
  it('lists lines by day with the reference, a Logs link, an Audit Log link only where there are entries, and the not-evidence line', async () => {
    renderWithClient(<ActivityPage query={{}} onQueryChange={() => {}} />)
    expect(await screen.findByText(/Upgrade 5\.58\.2 → 5\.59\.0 completed/)).toBeTruthy()
    expect(screen.getByText("This is the server's own activity. Who did what is in the Audit Log.")).toBeTruthy()
    const items = screen.getAllByRole('listitem')
    expect(items).toHaveLength(3)
    expect(within(items[0]).getByRole('link', { name: 'Logs' }).getAttribute('href')).toBe('#/logs?ref=3f9a1c2b77d0')
    expect(within(items[0]).getByRole('link', { name: 'Audit Log' })).toBeTruthy()
    expect(within(items[1]).queryByRole('link', { name: 'Audit Log' })).toBeNull()
    expect(within(items[1]).getByText('Failed')).toBeTruthy()
  })
  it('the filters go to the hash, and an empty timeline uses the written sentence', async () => {
    vi.mocked(fetchActivity).mockResolvedValue({ entries: [] })
    const change = vi.fn()
    renderWithClient(<ActivityPage query={{}} onQueryChange={change} />)
    expect(await screen.findByText('Nothing recorded yet. Activity appears here as the server starts jobs, refreshes and upgrades.')).toBeTruthy()
    fireEvent.click(screen.getByRole('checkbox', { name: 'Failed only' }))
    expect(change).toHaveBeenCalledWith({ outcome: 'failed' })
  })
})
