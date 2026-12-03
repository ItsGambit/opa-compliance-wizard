/** 5.59.1: the Logs page drawn from lines shaped like the ones a real server writes (start-up, self-check, vendor, legacy and request lines,
 * with and without optional fields), and a page that fails while it draws shows a message instead of a blank screen. */
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchLogs } from '../api/observability'
import { renderWithClient } from '../test/renderWithClient'
import type { LogRecord } from '../types/observability'
import { labelFor, plain } from '../utils/obsLabels'
import { formatMs } from '../utils/logsQuery'
import { ObsErrorBoundary } from './ObsErrorBoundary'
import { LogsPage } from './logs/LogsPage'

vi.mock('../api/observability', async importOriginal => ({ ...(await importOriginal<typeof import('../api/observability')>()), fetchLogs: vi.fn() }))
vi.mock('../hooks/useToast', () => ({ toast: vi.fn() }))

const T = '2026-12-03T20:45:00.000Z'
const REAL_SHAPED = [
  { v: 1, ts: T, level: 'INFO', component: 'lifecycle', event: 'lifecycle.started', msg: 'Server started.', ver: '5.59.0', pid: 1 },
  { v: 1, ts: T, level: 'WARN', component: 'selfcheck', event: 'selfcheck.settle', msg: 'Post-upgrade settle check.', outcome: 'failed' },
  { v: 1, ts: T, level: 'INFO', component: 'selfcheck', event: 'selfcheck.changed', msg: 'System health changed.', check: 'database.integrity', state: 'ok' },
  { v: 1, ts: T, level: 'INFO', component: 'selfcheck', event: 'selfcheck.heartbeat', msg: '[health] open files 27 of 1048576; threads 2; memory 59.0 MB' },
  { v: 1, ts: T, level: 'WARN', component: 'sync', event: 'vendor.failed', msg: 'OPA refused the request as malformed.', status: 400, vendor: 'opa', category: 'client_error', endpoint: 'service_token' },
  { v: 1, ts: T, level: 'WARN', component: 'config', event: 'op.warning', msg: 'A setting was refused.', status: 400, err: 'OpaApiError', kind: 'vendor_api' },
  { v: 1, ts: T, level: 'ERROR', component: 'http', event: 'request.failed', msg: 'A request failed.', route: '/api/logs', method: 'GET', status: 500, ms: 2, err: 'ValueError', err_msg: 'bad value', trace: ['serve.py:10:handle'], correlation_id: '3f9a1c2b77d0' },
  { v: 1, ts: T, level: 'INFO', component: 'http', event: 'legacy', msg: 'Press Ctrl+C to stop.' },
  { v: 1, ts: T, level: 'INFO', component: 'http', event: 'request.completed', msg: 'A request was served.', route: '/api/logs', method: 'GET', status: 200, ms: 0, repeat: 12, repeat_window_s: 60 },
] as unknown as LogRecord[]

beforeEach(() => {
  window.matchMedia = vi.fn().mockImplementation((q: string) => ({ matches: false, media: q, addEventListener: () => {}, removeEventListener: () => {} })) as unknown as typeof window.matchMedia
})
afterEach(() => { cleanup(); vi.restoreAllMocks() })

describe('Logs page with real-shaped lines', () => {
  it('draws every line, filtered by component or by level, with the first page carrying the live-tail cursor', async () => {
    vi.mocked(fetchLogs).mockResolvedValue({ lines: REAL_SHAPED, next_cursor: '20261203204500000:3008', stopped_at: null, file_ok: true, reference_found: null, live_poll_ms: 2000, keep_days: 30, live_max_minutes: 15, audit_log_has_entries: false })
    for (const query of [{}, { component: 'selfcheck' }, { level: 'ERROR' }] as Record<string, string>[]) {
      const { unmount } = renderWithClient(<LogsPage query={query} onQueryChange={() => {}} />)
      await waitFor(() => expect(screen.getByText('Server started.')).toBeTruthy())
      expect(screen.getByText('Post-upgrade settle check.')).toBeTruthy()
      expect(screen.getByText('OPA refused the request as malformed.')).toBeTruthy()
      expect(screen.getAllByText('Self-checks').length).toBeGreaterThan(0)
      expect(screen.getByText('repeated 12 times')).toBeTruthy()
      unmount()
    }
  })

  it('still draws when a line carries unexpected values (an object message, a name that is a built-in property, a text duration)', async () => {
    const odd = [
      { v: 1, ts: T, level: 'INFO', component: '__proto__', event: 'x', msg: { nested: true } },
      { v: 1, ts: T, level: 'constructor', component: 'constructor', event: 'x', msg: 'Odd level.', ms: '4', repeat: 'x' },
      { v: 1, ts: 'not a time', level: 'WARNING', event: 'x' },
    ] as unknown as LogRecord[]
    vi.mocked(fetchLogs).mockResolvedValue({ lines: odd, next_cursor: null, file_ok: true })
    renderWithClient(<LogsPage query={{}} onQueryChange={() => {}} />)
    await waitFor(() => expect(screen.getByText('Odd level.')).toBeTruthy())
    expect(screen.getByText('{"nested":true}')).toBeTruthy()
  })

  it('reads labels only from the table itself, and text from anything', () => {
    expect(labelFor({ http: 'Requests' }, 'http')).toBe('Requests')
    expect(labelFor({ http: 'Requests' }, '__proto__')).toBe('__proto__')
    expect(labelFor({ http: 'Requests' }, undefined)).toBe('')
    expect(plain({ a: 1 })).toBe('{"a":1}')
    expect(plain(5)).toBe('5')
    expect(formatMs('4' as unknown as number)).toBe('—')
    expect(formatMs(null)).toBe('—')
    expect(formatMs(2500)).toBe('2.5 s')
  })
})

function Boom(): never { throw new Error('boom') }

describe('ObsErrorBoundary', () => {
  it('shows a plain message, a reference and Download diagnostics instead of a blank page, and logs the error', () => {
    const spy = vi.spyOn(console, 'error').mockImplementation(() => {})
    render(<ObsErrorBoundary page="Logs" bareHref="#/logs" bareLabel="Open Logs without filters"><Boom /></ObsErrorBoundary>)
    expect(screen.getByRole('alert').textContent).toContain('The Logs page could not be shown')
    expect(screen.getByText(/^[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}$/)).toBeTruthy()
    expect(screen.getByRole('button', { name: /Download diagnostics/ })).toBeTruthy()
    expect(screen.getByRole('link', { name: 'Open Logs without filters' }).getAttribute('href')).toBe('#/logs')
    expect(screen.getByRole('button', { name: 'Reload the page' })).toBeTruthy()
    expect(spy.mock.calls.some(c => String(c[0]).includes('The Logs page failed to draw'))).toBe(true)
  })

  it('draws the page again when its key changes', () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    let fail = true
    const Maybe = () => (fail ? <Boom /> : <p>fine</p>)
    const { rerender } = render(<ObsErrorBoundary page="Logs" bareHref="#/logs" bareLabel="Open Logs without filters" resetKey="a"><Maybe /></ObsErrorBoundary>)
    expect(screen.getByRole('alert')).toBeTruthy()
    fail = false
    rerender(<ObsErrorBoundary page="Logs" bareHref="#/logs" bareLabel="Open Logs without filters" resetKey="b"><Maybe /></ObsErrorBoundary>)
    expect(screen.getByText('fine')).toBeTruthy()
  })
})

describe('ObsErrorBoundary: the way out', () => {
  it('"Open Logs without filters" clears the card and draws the page again', () => {
    vi.spyOn(console, 'error').mockImplementation(() => {})
    let fail = true
    const Maybe = () => (fail ? <Boom /> : <p>fine</p>)
    render(<ObsErrorBoundary page="Logs" bareHref="#/logs" bareLabel="Open Logs without filters"><Maybe /></ObsErrorBoundary>)
    fail = false
    fireEvent.click(screen.getByRole('link', { name: 'Open Logs without filters' }))
    expect(screen.getByText('fine')).toBeTruthy()
  })
})
