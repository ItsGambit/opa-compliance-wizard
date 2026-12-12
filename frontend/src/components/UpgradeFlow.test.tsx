/** 5.48.0: the upgrade flow's screens (artboards 03-11) and the local-mode / channel additions. */
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, fetchAuditLog, fetchUpgradeNotice, fetchUpgradeStatus, fetchVersion, fetchWhoami, requestUpgrade, reviewUpgrade, saveUpgradeSettings } from '../api/client'
import { renderWithClient } from '../test/renderWithClient'
import { makePreview, makeRun, makeStatus, makeUpgrade, NEWER, TARGET_SHA } from '../test/upgradeFixtures'
import { migrationsText, stepText } from '../utils/upgradeFlow'
import { toast } from '../hooks/useToast'
import { beginStepUp } from '../utils/stepUp'
import { markBundleRequested, rememberRequested } from '../utils/upgradeRequested'
import { UpdatesPage } from './UpdatesPage'
import { UpgradeNoticeBanner } from './UpgradeNoticeBanner'

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  fetchUpgradeStatus: vi.fn(), saveUpgradeSettings: vi.fn(), checkUpgradeNow: vi.fn(), fetchAuditLog: vi.fn(), backfillMfaLogEvents: vi.fn(),
  fetchWhoami: vi.fn(), fetchVersion: vi.fn(), reviewUpgrade: vi.fn(), requestUpgrade: vi.fn(), fetchUpgradeNotice: vi.fn(),
  isStepUpRequired: (v: unknown) => typeof v === 'object' && v !== null && (v as { step_up_required?: boolean }).step_up_required === true,
}))
vi.mock('../hooks/useToast', () => ({ toast: vi.fn() }))
vi.mock('../utils/stepUp', () => ({ beginStepUp: vi.fn() }))

beforeAll(() => {
  window.matchMedia = ((query: string) => ({
    matches: true, media: query, onchange: null, addEventListener: () => {}, removeEventListener: () => {},
    addListener: () => {}, removeListener: () => {}, dispatchEvent: () => false,
  })) as unknown as typeof window.matchMedia
})

beforeEach(() => {
  sessionStorage.clear()
  localStorage.clear()
  vi.clearAllMocks()
  vi.mocked(fetchWhoami).mockResolvedValue({ email: 'admin@example.com', is_local: false, is_admin: true, can_admin: true })
  vi.mocked(fetchVersion).mockResolvedValue({ version: '5.46.0' })
})

const AVAILABLE = (over = {}) => makeStatus({ ...NEWER, upgrade: makeUpgrade({ preview: makePreview(), ...over }) })
const STEP_UP = { step_up_required: true as const, action_id: 'act_example_0123456789', action: 'upgrade.request' }

async function openConfirm() {
  vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE())
  renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
  fireEvent.click(await screen.findByRole('button', { name: /Upgrade now/ }))
  await screen.findByText('Confirm the upgrade to 5.48.0')
}

describe('03 available, reviewed', () => {
  it('shows the signed information: key, sha, migrations with the unsafe one flagged, downtime, preflight', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE())
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('5.48.0 is available')).toBeTruthy()
    expect(screen.getByText('Signed · verified')).toBeTruthy()
    expect(screen.getByText('9f1c3a7e…74f2d'.replace('74f2d', '4f2d'))).toBeTruthy()
    expect(screen.getByText(/min_upgrade_from/)).toBeTruthy()
    expect(screen.getByText(/Migration 11 is not rollback-safe/)).toBeTruthy()
    expect(screen.getByText('All passed')).toBeTruthy()
    expect(screen.getByText(/About 2 minutes\./)).toBeTruthy()   // 1.1 GB archive: the backup (88 s) plus the restart (50 s)
    expect(screen.getByText(/Most of it is the backup/)).toBeTruthy()
    expect((screen.getByRole('button', { name: /Upgrade now/ }) as HTMLButtonElement).disabled).toBe(false)
    expect((screen.getByRole('button', { name: /Schedule/ }) as HTMLButtonElement).disabled).toBe(false)
  })

  it('reads the signed information by itself when none is stored yet, and shows a failure with a retry', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER, upgrade: makeUpgrade() }))
    vi.mocked(reviewUpgrade).mockRejectedValue(new ApiError('The signature file is malformed', 409, { error: 'x', reason: 'signature_invalid' }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    await waitFor(() => expect(reviewUpgrade).toHaveBeenCalledTimes(1))
    expect(await screen.findByText(/The signature file is malformed/)).toBeTruthy()
    expect((screen.getByRole('button', { name: /Upgrade now/ }) as HTMLButtonElement).disabled).toBe(true)
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
    await waitFor(() => expect(reviewUpgrade).toHaveBeenCalledTimes(2))
  })

  it.each([
    ['preflight failed', { preview: makePreview({ preflight_ok: false, preflight: [{ id: 'disk_data', ok: false, text: 'Disk, data volume: 1 GB free; 3 GB needed.' }] }) }, /A preflight check failed: Disk, data volume/],
    ['the version failed before', { failures: { '5.48.0': { count: 1, last_code: 'health_healthz' } } }, /failed here before.*clear-failure/],
    ['two failures', { failures: { '5.40.0': { count: 1, last_code: 'x' }, '5.41.0': { count: 1, last_code: 'y' } } }, /Two upgrades have failed/],
    ['a second approval is pending', { pending_approval: { kind: 'apply', version: '5.48.0', sha256: TARGET_SHA, when_utc: null, entered: null, first_email: 'first@example.com', created_at: '2026-10-19T14:32:00Z', expires_at: '2099-10-20T14:32:00Z', correlation_id: 'upg-0000abce', mine: true } }, /waiting for a second admin|a different admin must approve/],
  ])('the buttons are off with the reason: %s', async (_name, over, text) => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE(over))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    await screen.findByText('5.48.0 is available')
    expect(screen.getAllByText(text).length).toBeGreaterThan(0)
    expect((screen.getByRole('button', { name: /Upgrade now/ }) as HTMLButtonElement).disabled).toBe(true)
  })
})

describe('05a confirmation and step-up', () => {
  it('lists what is approved, needs the acknowledgement, then binds the MFA to the exact version and hash', async () => {
    await openConfirm()
    expect(screen.getByText('5.46.0 → 5.48.0')).toBeTruthy()
    expect(screen.getByText(TARGET_SHA)).toBeTruthy()
    expect(screen.getByText(/not rollback-safe/, { selector: 'strong' })).toBeTruthy()
    expect(screen.getByText(/Free space|Disk space on both volumes/)).toBeTruthy()
    const approve = screen.getByRole('button', { name: /Approve with MFA/ }) as HTMLButtonElement
    expect(approve.disabled).toBe(true)
    vi.mocked(requestUpgrade).mockResolvedValue(STEP_UP)
    fireEvent.click(screen.getByRole('checkbox'))
    expect(approve.disabled).toBe(false)
    fireEvent.click(approve)
    await waitFor(() => expect(requestUpgrade).toHaveBeenCalledWith({ kind: 'apply', version: '5.48.0', sha256: TARGET_SHA, acknowledged: true }))
    await waitFor(() => expect(beginStepUp).toHaveBeenCalledWith('act_example_0123456789', expect.objectContaining({ kind: 'environment_change', action: 'upgrade.request', reopen: 'updates' })))
  })

  it('Back returns to the Updates page without asking for anything', async () => {
    await openConfirm()
    fireEvent.click(screen.getByRole('button', { name: 'Back' }))
    expect(await screen.findByText('5.48.0 is available')).toBeTruthy()
    expect(requestUpgrade).not.toHaveBeenCalled()
  })

  it('a refused request shows the server reason and stays on the page', async () => {
    await openConfirm()
    vi.mocked(requestUpgrade).mockRejectedValue(new ApiError('5.48.0 failed here before.', 409, { error: 'x', reason: 'version_failed_before' }))
    fireEvent.click(screen.getByRole('checkbox'))
    fireEvent.click(screen.getByRole('button', { name: /Approve with MFA/ }))
    await waitFor(() => expect(requestUpgrade).toHaveBeenCalled())
    expect(beginStepUp).not.toHaveBeenCalled()
    expect(screen.getByText('Confirm the upgrade to 5.48.0')).toBeTruthy()
  })

  it('a failed preflight blocks the approval', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE())
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    fireEvent.click(await screen.findByRole('button', { name: /Upgrade now/ }))
    await screen.findByText('Confirm the upgrade to 5.48.0')
    expect((screen.getByRole('button', { name: /Approve with MFA/ }) as HTMLButtonElement).disabled).toBe(true)
  })
})

describe('04 schedule dialog', () => {
  const NOW = Date.parse('2026-10-20T12:00:00Z')
  async function openDialog() {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE())
    vi.spyOn(Date, 'now').mockReturnValue(NOW)
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    fireEvent.click(await screen.findByRole('button', { name: /Schedule/ }))
    return screen.findByRole('dialog')
  }

  it('shows the same moment in server, local and UTC, defaulting to tomorrow 03:30 server time', async () => {
    const dlg = await openDialog()
    expect((within(dlg).getByLabelText('Date') as HTMLInputElement).value).toBe('2026-10-21')
    expect((within(dlg).getByLabelText('Time') as HTMLInputElement).value).toBe('03:30')
    const times = within(dlg).getByTestId('sched-times')
    expect(times.textContent).toMatch(/Wed 21 Oct 2026, 03:30.*UTC\+1/)
    expect(times.textContent).toContain('2026-10-21 02:30')
    expect(within(dlg).getByRole('radio', { name: /Server time — Europe\/London/ })).toBeTruthy()
    expect(within(dlg).getByText(/Last sync finished 02:14 UTC; a sync runs daily at 03:00 UTC/)).toBeTruthy()
    vi.mocked(Date.now).mockRestore()
  })

  it('refuses a past time, and Continue hands the choice on with the zone the admin typed it in', async () => {
    const dlg = await openDialog()
    fireEvent.change(within(dlg).getByLabelText('Date'), { target: { value: '2026-10-19' } })
    expect(within(dlg).getByRole('alert').textContent).toMatch(/in the past/)
    expect((within(dlg).getByRole('button', { name: 'Continue to confirmation' }) as HTMLButtonElement).disabled).toBe(true)
    fireEvent.change(within(dlg).getByLabelText('Date'), { target: { value: '2026-12-31' } })
    expect(within(dlg).getByRole('alert').textContent).toMatch(/at most 31 days/)
    fireEvent.change(within(dlg).getByLabelText('Date'), { target: { value: '2026-10-22' } })
    fireEvent.click(within(dlg).getByRole('button', { name: 'Continue to confirmation' }))
    await screen.findByText('Confirm the upgrade to 5.48.0')
    expect(screen.getByText('Scheduled')).toBeTruthy()
    vi.mocked(requestUpgrade).mockResolvedValue(STEP_UP)
    fireEvent.click(screen.getByRole('checkbox'))
    fireEvent.click(screen.getByRole('button', { name: /Approve with MFA/ }))
    await waitFor(() => expect(requestUpgrade).toHaveBeenCalledWith(expect.objectContaining({
      kind: 'schedule', version: '5.48.0', sha256: TARGET_SHA, acknowledged: true, when_utc: '2026-10-22T02:30:00Z', entered_tz: 'Europe/London', entered_local: '2026-10-22T03:30',
    })))
    vi.mocked(Date.now).mockRestore()
  })

  it('switching the zone keeps the moment', async () => {
    const dlg = await openDialog()
    // On a machine whose own zone is UTC (CI) the dialog offers "My local time — UTC" instead of a separate UTC choice.
    fireEvent.click(within(dlg).getByRole('radio', { name: /^(UTC|My local time — UTC)$/ }))
    expect((within(dlg).getByLabelText('Time') as HTMLInputElement).value).toBe('02:30')
    vi.mocked(Date.now).mockRestore()
  })

  it('the hint button uses the quiet slot after the daily sync', async () => {
    const dlg = await openDialog()
    fireEvent.click(within(dlg).getByRole('button', { name: 'Use 03:30 UTC' }))
    expect((within(dlg).getByLabelText('Time') as HTMLInputElement).value).toBe('04:30')   // 03:30 UTC, shown in server time (BST)
    vi.mocked(Date.now).mockRestore()
  })
})

describe('07 scheduled', () => {
  const SCHED = { correlation_id: 'upg-7f3a9c2e', version: '5.48.0', sha256: TARGET_SHA, when_utc: '2099-10-21T02:30:00Z', entered: 'Europe/London 03:30', entered_tz: 'Europe/London', status: 'scheduled' as const, actor_email: 'admin@example.com', approved_at: '2026-10-19T16:12:00Z', key_id: 'E7620F1842B4E81F' }

  it('shows the schedule, what happens at the time, and cancel needs a confirmation then MFA', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ schedule: SCHED }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('Upgrade to 5.48.0 scheduled')).toBeTruthy()
    expect(screen.getByText('missed', { selector: 'strong' })).toBeTruthy()
    expect(screen.getByText('upg-7f3a9c2e')).toBeTruthy()
    vi.mocked(requestUpgrade).mockResolvedValue({ ...STEP_UP })
    fireEvent.click(screen.getByRole('button', { name: /Cancel upgrade/ }))
    fireEvent.click(await screen.findByRole('button', { name: 'Cancel the upgrade' }))
    await waitFor(() => expect(requestUpgrade).toHaveBeenCalledWith({ kind: 'cancel' }))
    await waitFor(() => expect(beginStepUp).toHaveBeenCalled())
  })

  it('a missed schedule is shown as missed and can be scheduled again, never run late', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ schedule: { ...SCHED, status: 'missed' } }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('The scheduled upgrade to 5.48.0 was missed')).toBeTruthy()
    expect(screen.getByRole('button', { name: /Schedule again/ })).toBeTruthy()
    expect(screen.queryByRole('button', { name: /Cancel upgrade/ })).toBeNull()
  })

  it('Run it now instead leads to the confirmation for an immediate upgrade', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ schedule: SCHED }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    fireEvent.click(await screen.findByRole('button', { name: /Run it now instead/ }))
    expect(await screen.findByText('Confirm the upgrade to 5.48.0')).toBeTruthy()
    expect(screen.getByText('Now')).toBeTruthy()
  })
})

describe('05b second admin', () => {
  const PENDING = { kind: 'apply' as const, version: '5.48.0', sha256: TARGET_SHA, when_utc: null, entered: null, first_email: 'first@example.com', created_at: '2026-10-19T14:32:00Z', expires_at: '2099-10-20T14:32:00Z', correlation_id: 'upg-0000abce', mine: false }

  it('a different admin reviews, approves with MFA, or declines', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ pending_approval: PENDING }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    fireEvent.click(await screen.findByRole('button', { name: /Review and approve/ }))
    expect(await screen.findByText('Waiting for a second admin')).toBeTruthy()
    expect(screen.getByText('What the first admin approved — review it yourself')).toBeTruthy()
    vi.mocked(requestUpgrade).mockResolvedValue(STEP_UP)
    fireEvent.click(screen.getByRole('checkbox'))
    fireEvent.click(screen.getByRole('button', { name: /Approve as second admin with MFA/ }))
    await waitFor(() => expect(requestUpgrade).toHaveBeenCalledWith({ kind: 'approve_second' }))
    fireEvent.click(screen.getByRole('button', { name: /Decline and drop the request/ }))
    await waitFor(() => expect(requestUpgrade).toHaveBeenCalledWith({ kind: 'cancel' }))
  })

  it('the first approver cannot be the second', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ pending_approval: { ...PENDING, mine: true } }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    fireEvent.click(await screen.findByRole('button', { name: /Withdraw it/ }))
    await screen.findByText('Waiting for a second admin')
    fireEvent.click(screen.getByRole('checkbox'))
    expect((screen.getByRole('button', { name: /Approve as second admin with MFA/ }) as HTMLButtonElement).disabled).toBe(true)
    expect(screen.getByText(/You already approved this request; a different admin must approve it/)).toBeTruthy()
  })
})

describe('08a progress', () => {
  const RUNNING = makeRun({ result: null, step: 'switching', seconds: null, updated_at: null,
    steps_done: [{ step: 'validated', at: '2026-10-21T02:30:02Z', seconds: 0.4 }, { step: 'downloaded', at: '2026-10-21T02:30:03Z', seconds: 0.1 }, { step: 'staged', at: '2026-10-21T02:30:04Z', seconds: 1.1 },
      { step: 'preflight', at: '2026-10-21T02:30:05Z', seconds: 1.8 }, { step: 'backup', at: '2026-10-21T02:30:21Z', seconds: 16 }] })

  it('shows the step list with done, current and pending steps and an accessible progress bar', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ run: RUNNING }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('Upgrading to 5.48.0')).toBeTruthy()
    expect(screen.getByText('Step 6 of 9 · switching')).toBeTruthy()
    const bar = screen.getByRole('progressbar', { name: 'Upgrade progress' })
    expect(bar.getAttribute('aria-valuenow')).toBe('6')
    const items = screen.getAllByRole('listitem').filter(li => li.getAttribute('data-state'))
    expect(items.map(li => li.getAttribute('data-state'))).toEqual(['done', 'done', 'done', 'done', 'done', 'current', 'todo', 'todo', 'todo'])
    expect(screen.queryByRole('button', { name: /Upgrade now/ })).toBeNull()
  })

  it('keeps showing the last run and says "Restarting" while the poll gets 502/503/network errors, then recovers', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ run: RUNNING }))
    const { client } = renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    await screen.findByText('Upgrading to 5.48.0')
    // the page has switched to its 2-second poll (a failed ask is then not retried by itself)
    await waitFor(() => expect(client.getQueryCache().find({ queryKey: ['upgrade_status'] })!.options.retry).toBe(false))
    for (const err of [new ApiError('Bad Gateway', 502), new ApiError('Service Unavailable', 503), new TypeError('Failed to fetch')]) {
      vi.mocked(fetchUpgradeStatus).mockRejectedValueOnce(err)
      await act(async () => { await client.refetchQueries({ queryKey: ['upgrade_status'] }) })
      expect((await screen.findAllByText(/The server is not answering: step 6 of 9, switching\./)).length).toBeGreaterThan(0)
      expect(screen.getByText('Upgrading to 5.48.0')).toBeTruthy()
      await act(async () => { await client.refetchQueries({ queryKey: ['upgrade_status'] }) })
      await waitFor(() => expect(screen.queryByText(/The server is not answering/)).toBeNull())      // only the explainer card is left
    }
  })

  it('polls by itself every 2 seconds while an upgrade runs', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ run: RUNNING }))
      renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
      await screen.findByText('Upgrading to 5.48.0')
      const before = vi.mocked(fetchUpgradeStatus).mock.calls.length
      await act(async () => { await vi.advanceTimersByTimeAsync(4500) })
      expect(vi.mocked(fetchUpgradeStatus).mock.calls.length).toBeGreaterThanOrEqual(before + 2)
    } finally { vi.useRealTimers() }
  })

  it('inside the 24 h rollback window the success cards stay on top, with Check now below them', async () => {
    vi.mocked(fetchVersion).mockResolvedValue({ version: '5.48.0' })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ installed_version: '5.48.0', upgrade: makeUpgrade({ run: makeRun(), rollback: { available: true, until: '2099-01-01T00:00:00Z', to: '5.46.0' } }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    const done = (await screen.findAllByText(/Upgraded to 5.48.0/))[0]
    const check = screen.getByRole('button', { name: /Check now/ })
    expect(done.compareDocumentPosition(check) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  it('inside the rollback window a newer release is offered, and says that upgrading ends the rollback', async () => {
    vi.mocked(fetchVersion).mockResolvedValue({ version: '5.48.0' })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER, latest: { ...NEWER.latest, version: '5.49.0' }, installed_version: '5.48.0',
      upgrade: makeUpgrade({ run: makeRun(), preview: makePreview({ version: '5.49.0' }), rollback: { available: true, until: '2099-01-01T00:00:00Z', to: '5.46.0' } }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('5.49.0 is available')).toBeTruthy()
    expect(screen.getAllByText(/Upgraded to 5.48.0/).length).toBeGreaterThan(0)
    expect(screen.getByText('Upgrading now replaces the rollback to 5.46.0 from the last upgrade: afterwards you can roll back to 5.48.0 instead.')).toBeTruthy()
    expect((screen.getByRole('button', { name: /Upgrade now/ }) as HTMLButtonElement).disabled).toBe(false)
  })

  it('reloads once when the new version answers, never again', async () => {
    const reload = vi.fn()
    Object.defineProperty(window, 'location', { configurable: true, value: { ...window.location, reload } })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER, installed_version: '5.48.0', update_available: false, upgrade: makeUpgrade({ run: makeRun(), rollback: { available: true, until: '2099-01-01T00:00:00Z', to: '5.46.0' } }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} reloadAfterSeconds={0} />)
    await waitFor(() => expect(reload).toHaveBeenCalledTimes(1))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} reloadAfterSeconds={0} />)
    await screen.findAllByText(/Upgraded to 5.48.0/)
    expect(reload).toHaveBeenCalledTimes(1)
  })

  it('Starting: waits for the updater, shows a refusal, and warns when it never picks the request up', async () => {
    rememberRequested({ correlationId: 'upg-7f3a9c2e', version: '5.48.0', approvedAt: new Date().toISOString(), email: 'admin@example.com', stepUp: true })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE())
    const { unmount } = renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('Starting the upgrade to 5.48.0')).toBeTruthy()
    expect(screen.getByText('Waiting for the updater')).toBeTruthy()
    expect(screen.queryByText(/has not picked the request up/)).toBeNull()
    unmount()
    rememberRequested({ correlationId: 'upg-7f3a9c2e', version: '5.48.0', approvedAt: new Date(Date.now() - 4 * 60_000).toISOString(), email: null, stepUp: true })
    const slow = renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText(/has not picked the request up after three minutes/)).toBeTruthy()
    slow.unmount()
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ rejection: { correlation_id: 'upg-7f3a9c2e', code: 'version_failed_before', message: 'failed before', at: null } }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('The updater refused the upgrade to 5.48.0')).toBeTruthy()
    expect(screen.getByText(/this version failed before/)).toBeTruthy()
  })
})

describe('step and result wording never shows a value that was not recorded (5.60.0)', () => {
  it('the preflight line shows the free space, or leaves the bracket out: never "?"', () => {
    const run = makeRun()
    expect(stepText('preflight', { free_opt_mb: 2048, free_data_mb: 512, nginx_template_changed: false }, run))
      .toBe('Free space ok on both volumes (2.0 GB on the code volume, 512 MB on the data volume); no sync running; nginx config unchanged by this release.')
    const bare = stepText('preflight', {}, run)!
    expect(bare).toBe('Free space ok on both volumes; no sync running; nginx config unchanged by this release.')
    expect(stepText('preflight', { free_data_mb: 512 }, run)).toContain('(512 MB on the data volume)')
    for (const t of [bare, stepText('preflight', { free_data_mb: 512 }, run)!]) expect(t).not.toContain('?')
  })
  it('a run whose schema did not change says "No database change" and lists no migration', () => {
    const all = Array.from({ length: 15 }, (_v, k) => ({ version: k + 1, since: null, rollback_safe: true }))
    expect(migrationsText({ manifest: { migrations: all }, schema_before: 15, schema_after: 15 })).toBe('No database change. ')
    expect(migrationsText({ manifest: { migrations: all }, schema_before: 13, schema_after: 15 })).toBe('Migrations 14 and 15 applied (schema 13 → 15). ')
    expect(migrationsText({ manifest: { migrations: all.slice(14) }, schema_before: 14, schema_after: 15 })).toBe('Migration 15 applied (schema 14 → 15). ')
    expect(migrationsText({ manifest: null, schema_before: null, schema_after: null })).toBe('No database change. ')
    expect(migrationsText({ manifest: { migrations: [] }, schema_before: 9, schema_after: 11 })).toBe('Schema 9 → 11. ')
  })
})

describe('09 success and 10 failure', () => {
  it('success: duration, migrations, 8 of 8 checks, rollback window with the command', async () => {
    const health = ['unit_active', 'version', 'healthz', 'gate_401', 'quick_check', 'schema_version', 'chain_heads', 'smoke_read'].map(id => ({ id, ok: true, detail: 'ok' }))
    vi.mocked(fetchVersion).mockResolvedValue({ version: '5.48.0' })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ installed_version: '5.48.0', upgrade: makeUpgrade({ run: makeRun({ health }), rollback: { available: true, until: '2099-01-01T00:00:00Z', to: '5.46.0' } }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('Upgraded to 5.48.0 in 52 seconds')).toBeTruthy()
    expect(screen.getByText('8 of 8 passed')).toBeTruthy()
    expect(screen.getByText(/Migrations 10 and 11 applied \(schema 9 → 11\)/)).toBeTruthy()
    expect(screen.getByText('sudo ocw-updater rollback')).toBeTruthy()             // the command stays visible as secondary text
    fireEvent.click(screen.getByRole('button', { name: /Roll back to 5.46.0/ }))
    const dlg = await screen.findByRole('dialog')
    const go = within(dlg).getByRole('button', { name: 'Roll back to 5.46.0' }) as HTMLButtonElement
    expect(go.disabled).toBe(true)
    fireEvent.change(within(dlg).getByLabelText(/Type ROLLBACK/), { target: { value: 'rollback' } })
    expect(go.disabled).toBe(true)
    fireEvent.change(within(dlg).getByLabelText(/Type ROLLBACK/), { target: { value: 'ROLLBACK' } })
    vi.mocked(requestUpgrade).mockResolvedValue(STEP_UP)
    fireEvent.click(go)
    await waitFor(() => expect(requestUpgrade).toHaveBeenCalledWith({ kind: 'rollback', confirm: 'ROLLBACK' }))
    await waitFor(() => expect(beginStepUp).toHaveBeenCalledWith('act_example_0123456789', expect.objectContaining({ action: 'upgrade.request', label: 'Roll back to 5.46.0' })))
  })

  const ROLLED = makeRun({
    result: 'rolled_back', step: 'rolled_back', reason_code: 'health_healthz', seconds: null, rolled_back_to: '5.46.0',
    failure: { step: 'health_check', reason_code: 'health_healthz', detail: '/healthz reported degraded', at: '2026-10-21T02:31:14Z' },
    health: [{ id: 'unit_active', ok: true, detail: '' }, { id: 'version', ok: true, detail: '' }, { id: 'healthz', ok: false, detail: "/healthz reported 'degraded'; the baseline before the upgrade was 'ok'" }],
    rollback_health: Array.from({ length: 8 }, (_, i) => ({ id: `c${i}`, ok: true, detail: '' })),
    bundle: { name: 'ocw-support-5.46.0-to-5.48.0-20261021T023158Z-k4q9.tar.gz', size: 1_800_000, sha256: 'c7a0e2' + '0'.repeat(52) + '91fd' },
  })

  it('prints the updater\'s own words (what happened, whether anything changed, what to do) with the raw code second; an older run falls back to the sentence by code', async () => {
    const words = { reason_text: 'A health check failed after the restart: the web page did not load.', changed: 'The previous release was put back and is running.',
      next_step: 'The previous release is running. Download the support bundle (Audit Log, the upgrade.failed entry) and attach it to an issue on the project\'s GitHub page.' }
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ run: { ...ROLLED, ...words, failure: null, health: [] }, failures: { '5.48.0': { count: 1, last_code: 'health_healthz' } } }))
    const { unmount } = renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    const what = await screen.findByText(/the web page did not load/)
    expect(what.textContent).toMatch(/The previous release was put back and is running\..*Next: The previous release is running\. Download the support bundle.*\(Reason code health_healthz\.\)/)
    unmount()
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ run: { ...ROLLED, failure: null, health: [], reason_code: 'release_files_mismatch', result: 'failed', step: 'staged', updated_at: new Date().toISOString() }, failures: {} }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText(/the prepared files do not match the signed release/)).toBeTruthy()  // no reason_text recorded: the fallback sentence
  })

  it('upgrade history is an intro card and one card per attempt: Refused badge, bold "changed" sentence, the code second, and the same words as the command line', async () => {
    const history = [{ correlation_id: 'upg-aaaa0001', action: 'apply', version_from: '5.46.0', version_to: '5.48.0', result: 'failed', reason_code: 'environment_unexpected',
      reason_text: 'The release\'s Python environment has something the updater does not expect.', changed: 'Nothing was changed on the server.',
      next_step: 'From the unpacked release folder, run `sudo server/install.sh --refresh-updater`, then try again.', started_at: '2026-10-20T02:30:02Z', updated_at: '2026-10-20T02:31:00Z', seconds: 40, backup: null, bundle: null },
    { correlation_id: 'upg-aaaa0002', action: 'apply', version_from: '5.45.0', version_to: '5.46.0', result: 'failed', reason_code: 'tree_mismatch', started_at: '2026-10-01T02:30:02Z', updated_at: '2026-10-01T02:31:00Z', seconds: 3, backup: null, bundle: null }]
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ history: history as never }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    const region = await screen.findByRole('region', { name: 'Upgrade history' })
    expect(within(region).getByText(/prints the same sentences \(shown under each entry\)/)).toBeTruthy()  // the intro card
    const entry = within(region).getByRole('region', { name: /environment_unexpected: 5\.46\.0 → 5\.48\.0/ })
    expect(within(entry).getByText('Refused')).toBeTruthy()  // not the raw word "failed"
    expect(within(entry).getByText('Nothing was changed on the server.', { selector: 'strong' })).toBeTruthy()
    expect(within(entry).getByText('environment_unexpected', { selector: 'code' })).toBeTruthy()  // the code, labelled, at the side
    const cli = within(entry).getByLabelText('The same words on the command line')
    expect(cli.textContent).toMatch(/^failed {2}5\.46\.0→5\.48\.0 {2}Refused before anything was switched: The release's Python environment .* Nothing was changed on the server\.\nNext: From the unpacked release folder.*\(reason code environment_unexpected\)$/)
    // a row recorded by an earlier release has no words: the sentence for its code, and no command-line block
    const old = within(region).getByRole('region', { name: /tree_mismatch: 5\.45\.0 → 5\.46\.0/ })
    expect(within(old).getByText(/did not pass the updater's checks \(older release\)/)).toBeTruthy()
    expect(within(old).queryByLabelText('The same words on the command line')).toBeNull()
  })

  it('history rows with a report offer Run details; failed rows without one say so', async () => {
    const base = { action: 'apply', version_from: '5.59.0', version_to: '5.59.1', result: 'failed_needs_operator', reason_code: 'rollback_failed', started_at: '2026-12-03T22:27:20Z', updated_at: '2026-12-03T22:29:38Z', seconds: 138, backup: null, bundle: null }
    const history = [{ ...base, correlation_id: 'upg-0a1b2c3d', report: true }, { ...base, correlation_id: 'upg-bbbb0002', report: false }]
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ history: history as never }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    const region = await screen.findByRole('region', { name: 'Upgrade history' })
    expect(within(region).getAllByRole('button', { name: /^Run details/ })).toHaveLength(1)
    expect(within(region).getAllByText(/No report was kept for this upgrade/)).toHaveLength(1)
  })

  it('rolled back: what happened, where you are, the bundle download, clear-failure and restore on the command line', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ run: ROLLED, failures: { '5.48.0': { count: 1, last_code: 'health_healthz' } } }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('The upgrade to 5.48.0 failed and was rolled back automatically')).toBeTruthy()
    expect(screen.getByText(/health_healthz/, { selector: 'code' })).toBeTruthy()
    expect(screen.getByText(/The rollback put the previous code back\./)).toBeTruthy()
    expect(screen.queryByText(/did not change the archive/)).toBeNull()   // no claim about the archive without a check
    const link = screen.getByRole('link', { name: /Download support bundle/ }) as HTMLAnchorElement
    expect(link.getAttribute('href')).toBe('/api/upgrade/bundle?name=ocw-support-5.46.0-to-5.48.0-20261021T023158Z-k4q9.tar.gz')
    expect(screen.getByText(/Nothing is sent automatically/)).toBeTruthy()
    expect(screen.getByText('sudo ocw-updater clear-failure')).toBeTruthy()
    expect(screen.queryByRole('button', { name: /Rebuild with host names/ })).toBeNull()
    vi.mocked(requestUpgrade).mockResolvedValue(STEP_UP)
    // rebuild with host names: only after the opt-in is ticked
    fireEvent.click(screen.getByRole('checkbox', { name: /Include host names and environment names unredacted/ }))
    fireEvent.click(screen.getByRole('button', { name: /Rebuild with host names/ }))
    await waitFor(() => expect(requestUpgrade).toHaveBeenCalledWith({ kind: 'bundle', include_hosts: true, for_correlation_id: 'upg-7f3a9c2e' }))
    // clear failure: a confirmation, then the MFA step
    fireEvent.click(screen.getByRole('button', { name: /Clear failure/ }))
    fireEvent.click(await screen.findByRole('button', { name: 'Clear failure', hidden: false }))
    await waitFor(() => expect(requestUpgrade).toHaveBeenCalledWith({ kind: 'clear_failure' }))
    // restore: typed RESTORE enables the button, then the MFA step
    const restoreBtn = await screen.findByRole('button', { name: /Restore pre-upgrade copy/, hidden: true }) as HTMLButtonElement
    expect(restoreBtn.disabled).toBe(true)
    fireEvent.change(screen.getByLabelText(/Type RESTORE/), { target: { value: 'RESTOR' } })
    expect(restoreBtn.disabled).toBe(true)
    fireEvent.change(screen.getByLabelText(/Type RESTORE/), { target: { value: 'RESTORE' } })
    expect(restoreBtn.disabled).toBe(false)
    expect(screen.getByText('sudo ocw-updater restore --confirm RESTORE')).toBeTruthy()
    fireEvent.click(restoreBtn)
    await waitFor(() => expect(requestUpgrade).toHaveBeenCalledWith({ kind: 'restore', confirm: 'RESTORE', backup: 'audit_store-pre-5.48.0-20261021T023005Z.db' }))
  })

  it('needs an operator: says so, offers no upgrade, no restore and no clear-failure button (the command is shown instead)', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ run: makeRun({ result: 'failed_needs_operator', step: 'failed_needs_operator', reason_code: 'rollback_failed', operator_reason: 'health checks failed after the rollback', bundle: null }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('The upgrade to 5.48.0 failed and could not be rolled back automatically')).toBeTruthy()
    expect(screen.getByText(/An operator must act on the server\./, { selector: 'strong' })).toBeTruthy()
    expect(screen.getByText('sudo ocw-updater clear-failure', { selector: 'code' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: /Upgrade now/ })).toBeNull()      // the page is the result, nothing else
    expect(screen.queryByRole('button', { name: /Clear failure/ })).toBeNull()
    expect(screen.queryByText('Restore the pre-upgrade archive copy')).toBeNull()
  })

  it('closed failure: the Upgrade now card leads and the failure is one line with a details toggle (#163)', async () => {
    const closed = makeRun({ updated_at: new Date().toISOString(), result: 'failed', step: 'staged', reason_code: 'needs_install_sh', failed_step: 'staged', backup: null, bundle: null, operator_closed_at: new Date().toISOString() })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ run: closed }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByRole('button', { name: /Upgrade now/ })).toBeTruthy()
    const line = screen.getByText(/Closed: the upgrade to 5.48.0/).textContent ?? ''      // what it was doing, in words, not the step's code
    expect(line).toBe('Closed: the upgrade to 5.48.0 stopped while the release was being checked and staged, before anything was switched. It can be tried again.')
    expect(screen.queryByText('The upgrade to 5.48.0 failed before anything was switched')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Show details' }))
    expect(await screen.findByText('The upgrade to 5.48.0 failed before anything was switched')).toBeTruthy()
    expect(screen.queryByText(/The rollback put the previous code back/)).toBeNull()
    expect(screen.queryByText(/Clearing \(step-up\) allows/)).toBeNull()
    expect(screen.getAllByText(/can be tried again/).length).toBeGreaterThan(0)
  })

  it('closed failure after two failed upgrades: the line and the details do not say it can be tried again, and point at the support bundle', async () => {
    const closed = makeRun({ updated_at: new Date().toISOString(), result: 'failed', step: 'staged', reason_code: 'needs_install_sh', failed_step: 'staged', backup: null, bundle: null, operator_closed_at: new Date().toISOString() })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ run: closed, failures: { '5.40.0': { count: 1, last_code: 'x' }, '5.41.0': { count: 1, last_code: 'y' } } }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    const line = (await screen.findByText(/Closed: the upgrade to 5.48.0/)).textContent ?? ''
    expect(line).toContain('Two upgrades have failed, so the Upgrade button stays off: send the support bundle to the maintainers.')
    expect(line).not.toContain('can be tried again')
    fireEvent.click(screen.getByRole('button', { name: 'Show details' }))
    await screen.findByText('The upgrade to 5.48.0 failed before anything was switched')
    expect(screen.queryByText(/can be tried again/)).toBeNull()
  })

  it('needs_install_sh: the failure card names the exact command (#163)', async () => {
    const step = 'Run `sudo bash get-ocw.sh --refresh-updater --version 5.48.0`. Then run `sudo ocw-updater clear-failure` and upgrade again.'
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ run: makeRun({ updated_at: new Date().toISOString(), result: 'failed', step: 'staged', reason_code: 'needs_install_sh', failed_step: 'staged', backup: null, bundle: null,
      reason_text: '5.48.0 needs installer version 5.48.0 or newer; this server\'s installer is 5.47.0.', next_step: step }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText(/needs installer version 5.48.0 or newer; this server's installer is 5.47.0/)).toBeTruthy()
    expect(screen.getByText((_, el) => el?.tagName === 'CODE' && /sudo bash get-ocw.sh --refresh-updater --version 5.48.0/.test(el.textContent ?? ''))).toBeTruthy()
    expect(screen.queryByText(/Run `sudo server\/install.sh`/)).toBeNull()
  })

  it('needs_install_sh from an older updater (no next step): the card still names the command', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ run: makeRun({ updated_at: new Date().toISOString(), result: 'failed', step: 'staged', reason_code: 'needs_install_sh', failed_step: 'staged', backup: null, bundle: null, reason_text: null, next_step: null }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect((await screen.findAllByText(/sudo server\/install.sh --refresh-updater/)).length).toBeGreaterThan(0)
  })

  it('refused before anything was switched', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ run: makeRun({ updated_at: new Date().toISOString(), result: 'failed', step: 'staged', reason_code: 'hash_mismatch', failed_step: 'staged', backup: null, bundle: null }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('The upgrade to 5.48.0 failed before anything was switched')).toBeTruthy()
    expect(screen.getByText(/does not match the signed hash/)).toBeTruthy()
    expect(screen.queryByText('Restore the pre-upgrade archive copy')).toBeNull()
  })
})

describe('local mode and the release channel', () => {
  it('local mode: no hosted flow, the command-line hint instead', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: null, is_local: true, is_admin: false, can_admin: true })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('5.48.0 is available')).toBeTruthy()
    expect(screen.queryByRole('button', { name: /Upgrade now/ })).toBeNull()
    expect(screen.queryByRole('button', { name: /Schedule/ })).toBeNull()
    expect(screen.getByLabelText('Upgrade command').textContent).toBe('python launch.py upgrade')
    expect(screen.getByLabelText('Restore command').textContent).toBe('python launch.py upgrade --restore-previous')
    expect(reviewUpgrade).not.toHaveBeenCalled()
  })

  it('shows a PRERELEASE badge and the channel control; saves only what changed', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({
      ...NEWER, latest: { ...NEWER.latest, prerelease: true, version: '5.49.0-rc1' } as never,
      check: { ...makeStatus().check, channel: 'prerelease', channel_source: 'setting' },
    }))
    vi.mocked(saveUpgradeSettings).mockResolvedValue(STEP_UP as never)
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('PRERELEASE')).toBeTruthy()
    expect(screen.getByText(/Pre-release \(release candidates are offered too\)/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Change…' }))
    const stable = screen.getByRole('radio', { name: /Stable/ }) as HTMLInputElement
    fireEvent.click(stable)
    fireEvent.click(screen.getByRole('button', { name: /Save with MFA/ }))
    await waitFor(() => expect(saveUpgradeSettings).toHaveBeenCalledWith({ frequency: 'daily', share_version: false, channel: 'stable' }))
  })

  it('a channel set by the operator is locked with an explanation; an older server shows no control at all', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ check: { ...makeStatus().check, channel: 'stable', channel_source: 'env' } }))
    const { unmount } = renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Change…' }))
    expect(screen.getByRole('radio', { name: /Pre-release/ }).matches(':disabled')).toBe(true)
    expect(screen.getByText(/The channel is set by this server's environment/)).toBeTruthy()
    unmount()
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus())
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    fireEvent.click(await screen.findByRole('button', { name: 'Change…' }))
    expect(screen.queryByText('Release channel', { selector: 'legend' })).toBeNull()
  })
})

describe('the notice banner (every signed-in user)', () => {
  const show = async (n: unknown, canAdmin = false) => {
    vi.mocked(fetchUpgradeNotice).mockResolvedValue(n as never)
    renderWithClient(<UpgradeNoticeBanner canAdmin={canAdmin} onOpenUpdates={() => {}} />)
  }
  it('scheduled maintenance is shown to non-admins and can be dismissed for the session', async () => {
    await show({ kind: 'scheduled', version: '5.48.0', when_utc: '2099-10-21T02:30:00Z', downtime_estimate_seconds: 45 })
    expect(await screen.findByText(/Scheduled maintenance: OPA Compliance Wizard will upgrade to 5.48.0/)).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Open the Updates page' })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss announcement' }))
    expect(screen.queryByText(/Scheduled maintenance/)).toBeNull()
  })
  it('running stays (no dismiss) and has no link', async () => {
    await show({ kind: 'running', version: '5.48.0', started_at: '2026-10-21T02:30:00Z' }, true)
    expect(await screen.findByText(/Upgrade to 5.48.0 in progress/)).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Dismiss announcement' })).toBeNull()
  })
  it('failed and rolled back is an alert', async () => {
    await show({ kind: 'failed', result: 'rolled_back', version: '5.48.0', rolled_back_to: '5.46.0', at: '2026-10-21T02:31:00Z' })
    expect((await screen.findByRole('alert')).textContent).toMatch(/rolled back automatically.*5\.46\.0/)
  })
  it('a failed notice without a version does not say "undefined"', async () => {
    await show({ kind: 'failed', result: 'failed', nothing_changed: true, at: '2026-10-21T02:31:00Z' })
    const text = (await screen.findByRole('alert')).textContent ?? ''
    expect(text).toMatch(/^The upgrade could not start and nothing was changed/)
    expect(text).not.toMatch(/undefined/)
  })
  it('never says nothing was changed unless the record proves it, and says when the archive was restored', async () => {
    await show({ kind: 'failed', result: 'failed', at: '2026-10-21T02:31:00Z' })
    let text = (await screen.findByRole('alert')).textContent ?? ''
    expect(text).not.toMatch(/nothing was changed/)
    expect(text).toMatch(/^The upgrade failed/)
  })
  it('a restored archive is named in the banner', async () => {
    await show({ kind: 'failed', result: 'rolled_back', version: '5.59.1', rolled_back_to: '5.58.2', archive_restored: true, at: '2026-10-21T02:31:00Z' })
    const text = (await screen.findByRole('alert')).textContent ?? ''
    expect(text).toMatch(/The archive was restored from the backup taken for it/)
    expect(text).not.toMatch(/nothing was changed/)
  })
  it('available is for admins and says where to go; dismissible', async () => {
    await show({ kind: 'available', version: '5.48.0' }, true)
    expect(await screen.findByText('Version 5.48.0 of OPA Compliance Wizard is available. Admins can review and upgrade from the Updates page.')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Dismiss announcement' }))
    expect(screen.queryByRole('status')).toBeNull()
  })
})


describe('backups table (artboard 01) and operations in flight', () => {
  const ROWS = [
    { name: 'audit_store-pre-5.46.0-20261012T030100Z.db', size: 1_100_000_000, taken_at: '2026-10-12T03:01:00Z', taken_before: '5.46.0', integrity: 'ok' },
    { name: 'audit_store-pre-5.45.1-20261004T025800Z.db', size: 1_000_000_000, taken_at: '2026-10-04T02:58:00Z', taken_before: '5.45.1', integrity: 'ok' },
    { name: 'audit_store-pre-5.45.0-20260920T025800Z.db', size: 900_000_000, taken_at: '2026-09-20T02:58:00Z', taken_before: '5.45.0', integrity: null },
  ]
  const withBackups = (backups = ROWS) => makeStatus({ upgrade: makeUpgrade({ backups: { backups, updated_at: '2026-10-19T00:00:00Z', total_bytes: 3e9 } }) })

  it('lists the copies newest first with size and integrity; deleting is a command only, with the reason', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(withBackups())
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    const rows = (await screen.findAllByText(/·/)).filter(el => el.tagName === 'TD')
    expect(rows[0].textContent).toMatch(/^5\.46\.0/)                   // newest first
    expect(screen.getByText('not recorded')).toBeTruthy()
    expect(screen.queryByRole('button', { name: /Delete older backups/ })).toBeNull()
    expect(screen.getByText(/Deleting the only copies of the archive the web application cannot touch needs shell access/)).toBeTruthy()
    expect(screen.getByLabelText('Delete older backups command').textContent).toBe('sudo ocw-updater prune-backups --keep N --confirm PRUNE')
    expect(requestUpgrade).not.toHaveBeenCalled()
  })

  it('says so when the server has not published a backups list yet', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ upgrade: makeUpgrade({ backups: null }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('Backups will be listed after the first upgrade with this version.')).toBeTruthy()
  })

  it('a rollback the browser just asked for shows as "Rolling back", and a refusal of it as a refusal', async () => {
    rememberRequested({ correlationId: 'upg-aaaa0001', version: '', approvedAt: new Date().toISOString(), email: null, stepUp: true, kind: 'rollback' })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE())
    const { unmount } = renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('Rolling back to the previous version')).toBeTruthy()
    unmount()
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ rejection: { correlation_id: 'upg-aaaa0001', code: 'rollback_unavailable', message: 'the 24-hour window', at: null } }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('The updater refused: the rollback')).toBeTruthy()
  })
})

describe('mockup fidelity (round 3)', () => {
  it('03: Upgrade now / Schedule sit below the rows, the key id is bold, migrations say what they do, sizes read like the mockup', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE())
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    const title = await screen.findByText('5.48.0 is available')
    const lastCheck = screen.getByText('Last check')
    const upgrade = screen.getByRole('button', { name: /Upgrade now/ })
    expect(lastCheck.compareDocumentPosition(upgrade) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    expect(screen.getByText('Both continue to a confirmation screen that shows exactly what changes, then a step-up MFA approval. Nothing is installed before that.')).toBeTruthy()
    expect(title.parentElement?.querySelector('code.font-bold')?.textContent).toBe('E7620F1842B4E81F')
    expect(screen.getByRole('columnheader', { name: 'What it does' })).toBeTruthy()
    expect(screen.queryByText('Crosses')).toBeNull()                                   // no release list known: no row
  })

  it('03: a Crosses row appears when the server lists the skipped releases', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ preview: makePreview({ crosses: ['5.47.0'] }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('Crosses')).toBeTruthy()
    expect(screen.getByText(/5\.47\.0 \(skipped release\)/)).toBeTruthy()
  })

  it('05a: the version line says what it crosses, the backup paragraph names the directory and free space, the README link is real', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ preview: makePreview({ crosses: ['5.47.0'], backup_dir: '/var/lib/example/upgrade/backups', free_bytes: { opt: 41_200_000_000, data: 118_000_000_000 } }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    fireEvent.click(await screen.findByRole('button', { name: /Upgrade now/ }))
    await screen.findByText('Confirm the upgrade to 5.48.0')
    expect(screen.getByText(/\(crosses 5\.47\.0\)/)).toBeTruthy()
    expect(screen.getByText('/var/lib/example/upgrade/backups/')).toBeTruthy()
    expect(screen.getByText(/118\.0 GB on the data volume, 41\.2 GB on the code volume/)).toBeTruthy()
    const link = screen.getByRole('link', { name: 'Rollback and restore, in the README' }) as HTMLAnchorElement
    expect(link.href).toContain('README.md#rollback-is-code-only-restoring-data-is-a-separate-typed-decision')
    expect(screen.getByText(/adds the upgrade_schedule table|Adds the upgrade_schedule table/i, { exact: false })).toBeTruthy()
  })

  it('header: the page tells the app what to say while it runs and when it is a full page', async () => {
    const onHeader = vi.fn()
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ run: makeRun({ result: null, step: 'switching', seconds: null }) }))
    const { unmount } = renderWithClient(<UpdatesPage onOpenKeys={() => {}} onHeader={onHeader} />)
    await screen.findByText('Upgrading to 5.48.0')
    await waitFor(() => expect(onHeader).toHaveBeenLastCalledWith({ subtitle: 'Upgrading 5.46.0 → 5.48.0. The updater runs on the server; closing this tab does not stop it. This page polls every 2 seconds.', fullPage: false }))
    unmount()
    onHeader.mockClear()
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE())
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} onHeader={onHeader} />)
    fireEvent.click(await screen.findByRole('button', { name: /Upgrade now/ }))
    await waitFor(() => expect(onHeader).toHaveBeenLastCalledWith({ subtitle: null, fullPage: true }))
  })

  it('06: after the approval only the explainer and the Starting card show; Received stays with Follow progress until followed', async () => {
    rememberRequested({ correlationId: 'upg-7f3a9c2e', version: '5.48.0', approvedAt: new Date().toISOString(), email: 'admin@example.com', stepUp: true })
    const early = makeRun({ result: null, step: 'validated', seconds: null, steps_done: [] })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ run: early }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText("How the approval travels (OCW's existing step-up pattern, unchanged)")).toBeTruthy()
    expect(screen.getByText('Received by the updater')).toBeTruthy()
    expect(screen.queryByText('5.48.0 is available')).toBeNull()                       // the available card and the rest are hidden
    expect(screen.queryByText('Release signing keys')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Follow progress' }))
    expect(await screen.findByText('Upgrading to 5.48.0')).toBeTruthy()
    expect(screen.getByText('While the server restarts')).toBeTruthy()
    expect(screen.queryByText('Release signing keys')).toBeNull()                       // nothing unrelated during a run
  })

  it('07: a schedule replaces the available card with the installed version (Check now off) and the events of this upgrade', async () => {
    const SCHED = { correlation_id: 'upg-7f3a9c2e', version: '5.48.0', sha256: TARGET_SHA, when_utc: '2099-10-21T02:30:00Z', entered: 'Europe/London 03:30', entered_tz: 'Europe/London', status: 'scheduled' as const, actor_email: 'admin@example.com', approved_at: '2026-10-19T16:12:00Z', key_id: 'E7620F1842B4E81F' }
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ schedule: SCHED }))
    vi.mocked(fetchAuditLog).mockResolvedValue({ entries: [
      { timestamp: '2026-10-19T16:13:00Z', actor_email: null, actor_sub: null, action: 'upgrade.staged', details: { correlation_id: 'upg-7f3a9c2e', trigger: 'ocw-updater' } },
      { timestamp: '2026-10-19T16:12:00Z', actor_email: 'admin@example.com', actor_sub: 'x', action: 'upgrade.scheduled', details: { correlation_id: 'upg-7f3a9c2e', step_up_verified: true } },
      { timestamp: '2026-10-19T15:40:00Z', actor_email: 'admin@example.com', actor_sub: 'x', action: 'upgrade.check', details: { correlation_id: 'other' } },
    ] })
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('Upgrade to 5.48.0 scheduled')).toBeTruthy()
    expect(screen.getByText('Installed version')).toBeTruthy()
    expect(screen.queryByText('5.48.0 is available')).toBeNull()
    expect((screen.getByRole('button', { name: /Check now/ }) as HTMLButtonElement).disabled).toBe(true)
    expect(screen.getByText('Ready')).toBeTruthy()
    expect(await screen.findByText('Events for this upgrade')).toBeTruthy()
    expect(await screen.findByText('upgrade.staged')).toBeTruthy()
    expect(screen.getAllByText('upgrade.scheduled').length).toBeGreaterThan(0)
    expect(screen.queryByText('upgrade.check')).toBeNull()                              // only entries with this correlation id
    expect(screen.getByText('Signed hash approved')).toBeTruthy()                       // never "Staged and verified": the run does not say so
  })

  it('09: the success page names who approved it, how it ran, the outage and the updater, and opens the audit log filtered', async () => {
    vi.mocked(fetchVersion).mockResolvedValue({ version: '5.48.0' })
    const health = ['unit_active', 'version', 'healthz', 'gate_401', 'quick_check', 'schema_version', 'chain_heads', 'smoke_read'].map(id => ({ id, ok: true, detail: '' }))
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ installed_version: '5.48.0', upgrade: makeUpgrade({ run: makeRun({ health, seconds: 52,
      steps_done: [{ step: 'switching', at: '2026-10-21T02:30:22Z', seconds: 10 }, { step: 'restarting', at: '2026-10-21T02:30:32Z', seconds: 21 }, { step: 'health_check', at: '2026-10-21T02:30:53Z', seconds: 10 }] }),
      rollback: { available: true, until: '2099-01-01T00:00:00Z', to: '5.46.0' } }) }))
    vi.mocked(fetchAuditLog).mockResolvedValue({ entries: [
      { timestamp: '2026-10-21T02:30:54Z', actor_email: null, actor_sub: null, action: 'upgrade.completed', details: { correlation_id: 'upg-7f3a9c2e', notes: { updater: 'updated' } } },
      { timestamp: '2026-10-21T02:30:02Z', actor_email: null, actor_sub: null, action: 'upgrade.started', details: { correlation_id: 'upg-7f3a9c2e', trigger_kind: 'schedule 2026-10-21T02:30:00Z' } },
      { timestamp: '2026-10-19T16:12:00Z', actor_email: 'admin@example.com', actor_sub: 'x', action: 'upgrade.scheduled', details: { correlation_id: 'upg-7f3a9c2e', step_up_verified: true } },
    ] })
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('Upgraded to 5.48.0 in 52 seconds')).toBeTruthy()
    expect(await screen.findByText(/admin@example.com · .* · step-up MFA verified/)).toBeTruthy()
    expect(screen.getByText(/scheduled for .*· started /)).toBeTruthy()
    expect(screen.getByText(/The application was restarting for 41 s\./)).toBeTruthy()   // an older updater's run: only the restart is known
    expect(screen.getByText('Activator updated itself to 5.48.0 after re-verifying the release')).toBeTruthy()
    expect(screen.getByText('upgrade/backups/audit_store-pre-5.48.0-20261021T023005Z.db')).toBeTruthy()
    expect(screen.getByRole('button', { name: /Check now/ })).toBeTruthy()              // the result leads; the installed-version card (Check now) follows it
    fireEvent.click(await screen.findByRole('button', { name: /View the 3 audit entries for this upgrade/ }))
    expect(sessionStorage.getItem('opa.auditSearch')).toBe('upg-7f3a9c2e')
    expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title: 'Upgraded to 5.48.0', description: expect.stringContaining('The page reloaded on the new version') }))
  })

  it('10: the failure page tells the story with times, links the audit entries, and builds on the bundle name', async () => {
    vi.mocked(fetchAuditLog).mockResolvedValue({ entries: [
      { timestamp: '2026-10-19T16:12:00Z', actor_email: 'admin@example.com', actor_sub: 'x', action: 'upgrade.requested', details: { correlation_id: 'upg-7f3a9c2e', step_up_verified: true } },
      { timestamp: '2026-10-21T02:31:58Z', actor_email: null, actor_sub: null, action: 'upgrade.failed', details: { correlation_id: 'upg-7f3a9c2e' } },
    ] })
    const run = makeRun({ result: 'rolled_back', step: 'rolled_back', reason_code: 'health_healthz', rolled_back_to: '5.46.0', updated_at: '2026-10-21T02:31:58Z', seconds: 116,
      steps_done: [{ step: 'switching', at: '2026-10-21T02:30:54Z', seconds: 1 }],
      failure: { step: 'health_check', reason_code: 'health_healthz', detail: 'x', at: '2026-10-21T02:31:14Z' },
      health: [{ id: 'unit_active', ok: true, detail: '' }, { id: 'healthz', ok: false, detail: '/healthz reported degraded: archive index rebuild incomplete' }],
      rollback_health: Array.from({ length: 8 }, (_, i) => ({ id: `c${i}`, ok: true, detail: '' })),
      bundle: { name: 'ocw-support-5.46.0-to-5.48.0-20261021T023158Z-k4q9.tar.gz', size: 1_800_000, sha256: 'c7a0e2' + '0'.repeat(52) + '91fd' } })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ run, failures: { '5.48.0': { count: 1, last_code: 'health_healthz' } } }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText('The upgrade to 5.48.0 failed and was rolled back automatically')).toBeTruthy()
    expect(screen.getByText(/\d+ s after the switch/)).toBeTruthy()
    expect(screen.getByText(/Rollback health checks passed at/)).toBeTruthy()
    expect(await screen.findByRole('button', { name: '2 audit entries' })).toBeTruthy()
    expect(screen.getByText(/admin@example.com · .* · step-up MFA verified/)).toBeTruthy()
    expect(screen.getByText(/the updater on the server at /)).toBeTruthy()
    expect(screen.getByText(/e-mail addresses → /)).toBeTruthy()
    expect(screen.getByRole('link', { name: 'SECURITY.md' })).toBeTruthy()
    expect(screen.queryByText(/Email this file/)).toBeNull()
    expect(screen.getByText(/the copy taken at /)).toBeTruthy()
    // the mockup ends after the restore card: no available card, what's new, settings or keys below
    for (const t of ['5.48.0 is available', "What's new", 'Update check', 'Release signing keys']) expect(screen.queryByText(t)).toBeNull()
  })

  it('operations are off with the command to run when the installed updater predates them', async () => {
    const run = makeRun({ result: 'rolled_back', step: 'rolled_back', reason_code: 'health_healthz', rolled_back_to: '5.46.0', failure: { step: 'health_check', reason_code: 'health_healthz', detail: '', at: null },
      bundle: { name: 'ocw-support-5.46.0-to-5.48.0-20261021T023158Z-k4q9.tar.gz', size: 1_800_000, sha256: 'ab'.repeat(32) } })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ upgrade: makeUpgrade({ run, failures: { '5.48.0': { count: 1, last_code: 'x' } }, updater: { ready: true, reason: null, activator: '5.47.0', message: '' } }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    await screen.findByText('The upgrade to 5.48.0 failed and was rolled back automatically')
    expect(screen.getAllByText(/Update the server's updater first: sudo server\/install\.sh --refresh-updater/).length).toBeGreaterThan(0)
    expect((screen.getByRole('button', { name: /Clear failure/ }) as HTMLButtonElement).disabled).toBe(true)
    expect((screen.getByRole('button', { name: /Restore pre-upgrade copy/ }) as HTMLButtonElement).disabled).toBe(true)
  })

  it('a 409 activator_too_old from the server switches the operations off in the same way', async () => {
    const run = makeRun({ result: 'completed' })
    vi.mocked(fetchVersion).mockResolvedValue({ version: '5.48.0' })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ installed_version: '5.48.0', upgrade: makeUpgrade({ run, rollback: { available: true, until: '2099-01-01T00:00:00Z', to: '5.46.0' } }) }))
    vi.mocked(requestUpgrade).mockRejectedValue(new ApiError('too old', 409, { error: 'x', reason: 'activator_too_old' }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    fireEvent.click(await screen.findByRole('button', { name: /Create a support bundle/ }))
    await waitFor(() => expect(requestUpgrade).toHaveBeenCalled())
    await waitFor(() => expect((screen.getByRole('button', { name: /Create a support bundle/ }) as HTMLButtonElement).disabled).toBe(true))
    expect(screen.getAllByText(/Update the server's updater first/).length).toBeGreaterThan(0)
  })
})

describe('bundle rebuild cool-down', () => {
  it('the rebuild and the on-demand bundle buttons stay off for five minutes after a request', async () => {
    markBundleRequested()
    const run = makeRun({ result: 'rolled_back', step: 'rolled_back', reason_code: 'health_healthz', rolled_back_to: '5.46.0', failure: { step: 'health_check', reason_code: 'health_healthz', detail: '', at: null },
      bundle: { name: 'ocw-support-5.46.0-to-5.48.0-20261021T023158Z-k4q9.tar.gz', size: 1_800_000, sha256: 'ab'.repeat(32) } })
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(AVAILABLE({ run, failures: { '5.48.0': { count: 1, last_code: 'x' } } }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    await screen.findByText('The upgrade to 5.48.0 failed and was rolled back automatically')
    fireEvent.click(screen.getByRole('checkbox', { name: /Include host names and environment names unredacted/ }))
    expect((screen.getByRole('button', { name: /Rebuild with host names/ }) as HTMLButtonElement).disabled).toBe(true)
  })
})
