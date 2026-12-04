/** 5.53.0: the upgrade's steps stay on screen through the restart, and the page shows the result before it reloads. */
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, fetchAuditLog, fetchUpgradeNotice, fetchUpgradeReport, fetchUpgradeStatus, fetchVersion, fetchWhoami } from '../api/client'
import { FAILED_REPLAY } from '../test/upgradeReportFixture'
import type { MaintenanceProgress } from '../utils/upgradeOutage'
import { renderWithClient } from '../test/renderWithClient'
import { makePreview, makeRun, makeStatus, makeUpgrade, NEWER } from '../test/upgradeFixtures'
import type { UpgradeNotice, UpgradeNoticeRun } from '../types'
import { UpdatesPage } from './UpdatesPage'

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  fetchUpgradeStatus: vi.fn(), checkUpgradeNow: vi.fn(), fetchAuditLog: vi.fn(), backfillMfaLogEvents: vi.fn(),
  fetchWhoami: vi.fn(), fetchVersion: vi.fn(), reviewUpgrade: vi.fn(), fetchUpgradeNotice: vi.fn(), fetchUpgradeReport: vi.fn(),
}))
vi.mock('../hooks/useToast', () => ({ toast: vi.fn() }))

beforeAll(() => {
  window.matchMedia = ((query: string) => ({
    matches: true, media: query, onchange: null, addEventListener: () => {}, removeEventListener: () => {},
    addListener: () => {}, removeListener: () => {}, dispatchEvent: () => false,
  })) as unknown as typeof window.matchMedia
})

const IDS = ['validated', 'downloaded', 'staged', 'preflight', 'backup', 'switching', 'restarting', 'health_check', 'completed']
const stepsDone = (n: number) => IDS.slice(0, n).map((step, i) => ({ step, at: `2026-10-21T02:30:${String(2 + i * 5).padStart(2, '0')}Z`, seconds: 3 + i }))
const HEALTH_IDS = ['unit_active', 'version', 'healthz', 'gate_401', 'quick_check', 'schema_version', 'chain_heads', 'smoke_read']
const HEALTH = HEALTH_IDS.map(id => ({ id, ok: true, detail: '' }))

const RESTARTING = makeRun({ result: null, step: 'restarting', seconds: null, updated_at: '2026-10-21T02:30:40Z', steps_done: stepsDone(6), health: [] })
const COMPLETED = makeRun({ result: 'completed', step: 'completed', seconds: 52, updated_at: '2026-10-21T02:30:54Z', steps_done: stepsDone(9), health: HEALTH })
const statusWith = (run: ReturnType<typeof makeRun>, installed: string) =>
  makeStatus({ ...NEWER, installed_version: installed, update_available: false, upgrade: makeUpgrade({ run, preview: makePreview(), rollback: { available: true, until: '2099-01-01T00:00:00Z', to: '5.46.0' } }) })
const noticeRun = (over: Partial<UpgradeNoticeRun> = {}): UpgradeNoticeRun => ({
  correlation_id: 'upg-7f3a9c2e', action: 'apply', version_from: '5.46.0', version_to: '5.48.0', step: 'restarting', result: null, reason_code: null, failed_step: null,
  started_at: '2026-10-21T02:30:02Z', updated_at: '2026-10-21T02:30:40Z', seconds: null, rolled_back_to: null, step_started_at: '2026-10-21T02:30:35Z',
  steps_done: stepsDone(6), health: null, ...over,
})
const notice = (run: UpgradeNoticeRun | null): UpgradeNotice => ({ kind: 'running', version: '5.48.0', started_at: '2026-10-21T02:30:02Z', run } as UpgradeNotice)

beforeEach(() => {
  sessionStorage.clear()
  localStorage.clear()
  vi.clearAllMocks()
  vi.mocked(fetchWhoami).mockResolvedValue({ email: 'admin@example.com', is_local: false, is_admin: true, can_admin: true })
  vi.mocked(fetchVersion).mockResolvedValue({ version: '5.46.0' })           // this browser loaded the OLD interface
  vi.mocked(fetchUpgradeNotice).mockResolvedValue({ kind: 'none' } as UpgradeNotice)
  vi.mocked(fetchAuditLog).mockResolvedValue({ entries: [] })
  vi.mocked(fetchUpgradeReport).mockRejectedValue(new ApiError('Not found', 404))
})

/** Advance fake time in whole seconds, one act() each, so React commits between the ticks (the countdown re-arms itself after every render). */
async function seconds(n: number) {
  for (let i = 0; i < n; i++) await act(async () => { await vi.advanceTimersByTimeAsync(1000) })
}

const states = () => screen.getAllByRole('listitem').filter(li => li.getAttribute('data-state')).map(li => li.getAttribute('data-state'))

describe('through the restart', () => {
  it('keeps the steps while the status fails, then shows the result with from → to, every step and the health checks, and reloads only on request', async () => {
    const reload = vi.fn()
    Object.defineProperty(window, 'location', { configurable: true, value: { ...window.location, reload } })
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      let polls = 0
      vi.mocked(fetchUpgradeStatus).mockImplementation(async () => {
        polls += 1
        if (polls === 1) return statusWith(RESTARTING, '5.46.0')                                // first answer: still the old process
        if (polls <= 4) throw new ApiError('Service Unavailable', 503)                           // the restart: nothing answers for a while
        if (polls === 5) throw new TypeError('Failed to fetch')
        return statusWith(COMPLETED, '5.48.0')                                                   // the new version answers
      })
      renderWithClient(<UpdatesPage onOpenKeys={() => {}} reloadAfterSeconds={Infinity} />)
      await screen.findByText('Upgrading to 5.48.0')
      expect(states()).toEqual(['done', 'done', 'done', 'done', 'done', 'done', 'current', 'todo', 'todo'])

      await seconds(2)                                                                           // the poll fails
      expect((await screen.findAllByText(/The server is not answering: step 7 of 9, restarting\./)).length).toBeGreaterThan(0)
      expect(screen.getByText('Upgrading to 5.48.0')).toBeTruthy()                               // the steps are still there, not a bare spinner
      expect(states()).toEqual(['done', 'done', 'done', 'done', 'done', 'done', 'current', 'todo', 'todo'])
      expect(screen.queryByText(/Upgraded to/)).toBeNull()

      await seconds(16)                                                                          // more failures (asked again more slowly), then the new version answers
      expect(await screen.findByRole('heading', { name: /Upgraded to 5\.48\.0 in 52 seconds/ })).toBeTruthy()
      expect(screen.getByText('5.46.0 → 5.48.0')).toBeTruthy()
      expect(screen.getAllByText('8 of 8 passed').length).toBeGreaterThan(0)
      expect(states()).toEqual(Array(9).fill('done'))
      const steps = screen.getAllByRole('listitem').filter(li => li.getAttribute('data-state'))
      expect(within(steps[6]).getByText(/Restarting/)).toBeTruthy()
      expect(steps[6].textContent).toMatch(/\d\d:\d\d:\d\d · 9 s/)                              // each step carries its time and duration
      expect(reload).not.toHaveBeenCalled()                                                      // the result is on screen first

      fireEvent.click(screen.getByRole('button', { name: 'Reload on 5.48.0 now' }))
      expect(reload).toHaveBeenCalledTimes(1)
    } finally { vi.useRealTimers() }
  })

  it('reloads by itself after the visible countdown, once', async () => {
    const reload = vi.fn()
    Object.defineProperty(window, 'location', { configurable: true, value: { ...window.location, reload } })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(statusWith(COMPLETED, '5.48.0'))
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      renderWithClient(<UpdatesPage onOpenKeys={() => {}} reloadAfterSeconds={3} />)
      await screen.findByRole('heading', { name: /Upgraded to 5\.48\.0/ })
      expect(screen.getByText(/Reloading by itself in \d s/)).toBeTruthy()
      expect(reload).not.toHaveBeenCalled()
      await seconds(4)
      expect(reload).toHaveBeenCalledTimes(1)
      await seconds(5)
      expect(reload).toHaveBeenCalledTimes(1)
    } finally { vi.useRealTimers() }
  })

  it('"Keep this summary open" stops the automatic reload', async () => {
    const reload = vi.fn()
    Object.defineProperty(window, 'location', { configurable: true, value: { ...window.location, reload } })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(statusWith(COMPLETED, '5.48.0'))
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      renderWithClient(<UpdatesPage onOpenKeys={() => {}} reloadAfterSeconds={3} />)
      await screen.findByRole('heading', { name: /Upgraded to 5\.48\.0/ })
      fireEvent.click(screen.getByRole('button', { name: 'Keep this summary open' }))
      await seconds(6)
      expect(reload).not.toHaveBeenCalled()
      expect(screen.getByText(/still runs the old version until you reload/)).toBeTruthy()
    } finally { vi.useRealTimers() }
  })

  it('no summary and no reload once this browser already runs the new version: the ordinary success page shows, with every step', async () => {
    vi.mocked(fetchVersion).mockResolvedValue({ version: '5.48.0' })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(statusWith(COMPLETED, '5.48.0'))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} reloadAfterSeconds={0} />)
    expect((await screen.findAllByText(/Upgraded to 5\.48\.0/)).length).toBeGreaterThan(0)
    expect(screen.queryByRole('button', { name: /Reload on/ })).toBeNull()
    expect(screen.getByText('Every step, with its time')).toBeTruthy()
  })
})

describe('Updates locked while the upgrade runs (403 settings_locked)', () => {
  const locked = () => new ApiError('Unlock Settings with MFA to view this.', 403, { reason: 'settings_locked', step_up_required: true } as never)

  it('shows the steps from the progress-only notice, says the page is locked, and does not call it a failure', async () => {
    vi.mocked(fetchUpgradeStatus).mockRejectedValue(locked())
    vi.mocked(fetchUpgradeNotice).mockResolvedValue(notice(noticeRun()))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('Upgrading to 5.48.0')).toBeTruthy()
    expect(states()).toEqual(['done', 'done', 'done', 'done', 'done', 'done', 'current', 'todo', 'todo'])
    expect(screen.getByText(/Updates locked again/)).toBeTruthy()
    expect(screen.queryByText(/Could not load the update status/)).toBeNull()
    expect(screen.queryByText(/failed|rolled back/i)).toBeNull()
  })

  it('moves on with the notice (health checks included) and ends in the result, still without the status', async () => {
    const reload = vi.fn()
    Object.defineProperty(window, 'location', { configurable: true, value: { ...window.location, reload } })
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      vi.mocked(fetchUpgradeStatus).mockRejectedValue(locked())
      let n = 0
      vi.mocked(fetchUpgradeNotice).mockImplementation(async () => {
        n += 1
        if (n === 1) return notice(noticeRun())
        if (n === 2) return notice(noticeRun({ step: 'health_check', updated_at: '2026-10-21T02:30:46Z', steps_done: stepsDone(7), health: HEALTH.slice(0, 3) }))
        return notice(noticeRun({ step: 'completed', result: 'completed', seconds: 52, updated_at: '2026-10-21T02:30:54Z', steps_done: stepsDone(9), health: HEALTH }))
      })
      renderWithClient(<UpdatesPage onOpenKeys={() => {}} reloadAfterSeconds={Infinity} />)
      await screen.findByText('Upgrading to 5.48.0')
      await seconds(2)
      await waitFor(() => expect(states()).toEqual(['done', 'done', 'done', 'done', 'done', 'done', 'done', 'current', 'todo']))
      expect(screen.getAllByText(/Eight checks|Service unit active/).length).toBeGreaterThan(0)
      await seconds(2)
      expect(await screen.findByRole('heading', { name: /Upgraded to 5\.48\.0 in 52 seconds/ })).toBeTruthy()
      expect(screen.getAllByText('8 of 8 passed').length).toBeGreaterThan(0)
      expect(states()).toEqual(Array(9).fill('done'))
    } finally { vi.useRealTimers() }
  })

  it('after the status was seen once, a lock keeps the detailed steps and the notice only moves them on', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      let polls = 0
      vi.mocked(fetchUpgradeStatus).mockImplementation(async () => {
        polls += 1
        if (polls === 1) return statusWith(makeRun({ ...RESTARTING, steps_done: stepsDone(6).map(s => ({ ...s, detail: { current: '5.48.0' } })) }), '5.46.0')
        throw locked()
      })
      vi.mocked(fetchUpgradeNotice).mockResolvedValue(notice(noticeRun({ step: 'health_check', updated_at: '2026-10-21T02:30:46Z', steps_done: stepsDone(7) })))
      renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
      await screen.findByText('Upgrading to 5.48.0')
      await seconds(2)
      await waitFor(() => expect(states()).toEqual(['done', 'done', 'done', 'done', 'done', 'done', 'done', 'current', 'todo']))
      expect(screen.getByText(/Updates locked again/)).toBeTruthy()
      expect(screen.getByText(/Maintenance page in place; current → releases\/5\.48\.0/)).toBeTruthy()   // the detail from the earlier status survives
    } finally { vi.useRealTimers() }
  })
})

/** 5.60.0: from the backup onwards nginx answers every request with the maintenance page (503). The page used to sit on "Backup"
 * until the new version answered; now it reads the steps out of that page and shows each one as it happens. */
describe('every step through the outage', () => {
  const maintenance = (n: number, over: Partial<MaintenanceProgress> = {}) => {
    const err = new ApiError('Request failed with status 503', 503)
    err.maintenance = { mode: 'upgrading', step: IDS[n - 1], step_no: n, step_total: 9, expected_seconds: 60, started_at: '2026-10-21T02:30:02Z',
      step_started_at: '2026-10-21T02:30:30Z', reference: 'upg-7f3a9c2e', steps_done: stepsDone(n - 1), ...over }
    return err
  }
  /** The page has switched to its 2-second poll, where a failed ask is not retried by itself. */
  const polling = (client: { getQueryCache: () => { find: (f: { queryKey: string[] }) => { options: { retry?: unknown } } | undefined } }) =>
    waitFor(() => expect(client.getQueryCache().find({ queryKey: ['upgrade_status'] })!.options.retry).toBe(false))
  const expectStates = (doneCount: number) => expect(states()).toEqual([...Array(doneCount).fill('done'), 'current', ...Array(8 - doneCount).fill('todo')])
  const announced = () => screen.getAllByRole('status').map(el => el.textContent).join(' | ')

  it('shows the backup, the switch, the restart and the health checks one after another, then the result with the report', async () => {
    const BACKUP = makeRun({ result: null, step: 'backup', seconds: null, updated_at: '2026-10-21T02:30:20Z', step_started_at: '2026-10-21T02:30:18Z', steps_done: stepsDone(4), health: [] })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(statusWith(BACKUP, '5.46.0'))
    vi.mocked(fetchUpgradeReport).mockResolvedValue(FAILED_REPLAY)
    const { client } = renderWithClient(<UpdatesPage onOpenKeys={() => {}} reloadAfterSeconds={Infinity} />)
    const next = async (answer: unknown) => {
      if (answer instanceof Error) vi.mocked(fetchUpgradeStatus).mockRejectedValueOnce(answer)
      else vi.mocked(fetchUpgradeStatus).mockResolvedValueOnce(answer as never)
      await act(async () => { await client.refetchQueries({ queryKey: ['upgrade_status'] }) })
      if (answer instanceof Error) await waitFor(() => expect(client.getQueryState(['upgrade_status'])!.error).toBe(answer))
    }
    await screen.findByText('Upgrading to 5.48.0')
    await polling(client)
    expectStates(4)
    expect(announced()).toContain('Upgrading: step 5 of 9, Backup.')

    await next(maintenance(5, { mode: 'backing_up', expected_seconds: 240 }))
    expectStates(4)
    expect(announced()).toContain('The server is paused while the updater makes a safety copy of the stored data: step 5 of 9, backup.')
    expect(screen.getByText(/Estimated from the archive's size: about 4 minutes\. It has run for /)).toBeTruthy()

    await next(maintenance(6))
    expectStates(5)
    expect(announced()).toContain('The server is restarting: step 6 of 9, switching.')

    await next(new ApiError('Bad Gateway', 502))                                // one ask with nothing usable: nothing moves back
    expectStates(5)
    await next(new TypeError('Failed to fetch'))
    expectStates(5)

    await next(maintenance(7))
    expectStates(6)
    expect(announced()).toContain('step 7 of 9, restarting.')
    await next(maintenance(8))
    expectStates(7)
    expect(announced()).toContain('step 8 of 9, health checks.')
    expect(screen.queryByText(/Upgraded to/)).toBeNull()

    // the announcement is one short sentence; the clock that changes every second is not inside any live region
    for (const el of screen.getAllByRole('status')) expect(el.textContent).not.toMatch(/elapsed|It has run for/)

    await next(statusWith(COMPLETED, '5.48.0'))
    expect(await screen.findByRole('heading', { name: /Upgraded to 5\.48\.0 in 52 seconds/ })).toBeTruthy()
    expect(states()).toEqual(Array(9).fill('done'))
    const steps = screen.getAllByRole('listitem').filter(li => li.getAttribute('data-state'))
    expect(steps[4].textContent).toMatch(/Backup.*\d\d:\d\d:\d\d · 7 s/)
    // the run's report is open under the result, and the keyboard focus was left alone
    expect(await screen.findByRole('heading', { name: 'Upgrade report' })).toBeTruthy()
    expect(await screen.findByRole('heading', { name: /step by step/ })).toBeTruthy()
    expect(vi.mocked(fetchUpgradeReport)).toHaveBeenCalledWith('upg-7f3a9c2e')
    expect(document.activeElement).toBe(document.body)
  })

  it('after the reload the history entry of the run opens with its report', async () => {
    const reload = vi.fn()
    Object.defineProperty(window, 'location', { configurable: true, value: { ...window.location, reload } })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(statusWith(COMPLETED, '5.48.0'))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} reloadAfterSeconds={Infinity} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Reload on 5.48.0 now' }))
    expect(reload).toHaveBeenCalledTimes(1)
    expect(sessionStorage.getItem('opa.upgradeRunDetails')).toBe('upg-7f3a9c2e')
  })

  it('a run that ends rolled back shows the failure and its report, not a bare result', async () => {
    const ROLLED = makeRun({ result: 'rolled_back', step: 'rolled_back', failed_step: 'health_check', reason_code: 'health_healthz', rolled_back_to: '5.46.0', steps_done: stepsDone(7), updated_at: new Date().toISOString() })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(statusWith(makeRun({ result: null, step: 'health_check', seconds: null, steps_done: stepsDone(7), health: [] }), '5.46.0'))
    vi.mocked(fetchUpgradeReport).mockResolvedValue(FAILED_REPLAY)
    const { client } = renderWithClient(<UpdatesPage onOpenKeys={() => {}} reloadAfterSeconds={Infinity} />)
    await screen.findByText('Upgrading to 5.48.0')
    await polling(client)
    vi.mocked(fetchUpgradeStatus).mockRejectedValueOnce(maintenance(7, { mode: 'rolling_back' }))
    await act(async () => { await client.refetchQueries({ queryKey: ['upgrade_status'] }) })
    await waitFor(() => expect(screen.getAllByRole('status').map(el => el.textContent).join(' ')).toMatch(/did not pass its checks\. The server is restarting on the previous version/))
    const failed = statusWith(ROLLED, '5.46.0')
    failed.upgrade!.failures = { '5.48.0': { count: 1, last_code: 'health_healthz' } }
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(failed)
    await act(async () => { await client.refetchQueries({ queryKey: ['upgrade_status'] }) })
    expect(await screen.findByRole('heading', { name: 'Upgrade report' })).toBeTruthy()
    expect(screen.queryByText('Upgrading to 5.48.0')).toBeNull()
  })
})
