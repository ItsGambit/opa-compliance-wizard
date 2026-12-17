import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { cancelRefresh, checkEvidencePackage, fetchEnvironments, fetchOverview, fetchPeopleList, fetchRefreshStatus, fetchWhoami, startOktaCapture, startRefresh, startSync } from '../api/client'
import type { RefreshStatus } from '../types'
import { overview } from '../test/oktaFixtures'
import { renderWithClient } from '../test/renderWithClient'
import { OverviewPage } from './Overview'

vi.mock('../api/client', () => ({
  fetchEnvironments: vi.fn(), fetchOverview: vi.fn(), fetchPeopleList: vi.fn(), startOktaCapture: vi.fn(), startSync: vi.fn(), fetchReportDefs: vi.fn(), fetchIntegrity: vi.fn(),
  fetchRefreshStatus: vi.fn(), startRefresh: vi.fn(), cancelRefresh: vi.fn(), fetchWhoami: vi.fn(), checkEvidencePackage: vi.fn(),
}))
vi.mock('./Select', async () => ({ Select: (await import('../test/MockSelect')).MockSelect }))
vi.mock('./ExportButtons', () => ({ ExportButtons: ({ filenameBase }: { filenameBase: string }) => <div>export {filenameBase}</div> }))

const IDLE: RefreshStatus = {
  status: 'idle', job_id: null, trigger: null, started_at: null, finished_at: null, parts_requested: [], cancel_requested: false, summary: null,
  parts: { opa: { state: 'not_requested' }, okta: { state: 'not_requested' }, log: { state: 'not_requested' } },
}

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(fetchEnvironments).mockResolvedValue({ environments: [], active: 'prod-example' } as never)
  vi.mocked(fetchOverview).mockResolvedValue(overview())
  vi.mocked(fetchRefreshStatus).mockResolvedValue(IDLE)
  vi.mocked(fetchWhoami).mockResolvedValue({ email: 'admin@example.com', is_local: false, is_admin: true, can_admin: true })
  vi.mocked(startRefresh).mockResolvedValue({ started: true, already_running: false, job_id: 'j1' })
  vi.mocked(checkEvidencePackage).mockResolvedValue({ period: { start: '2026-09-01', end: '2026-11-29' }, days: 90, counts: { covered_with_events: 84, covered_zero_events: 3 } } as never)
})

describe('OverviewPage', () => {
  it('shows what is passed as afterHeader right under the page header, before the figures (the setup card)', async () => {
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} afterHeader={<div data-testid="after-header">card</div>} />)
    const card = await screen.findByTestId('after-header')
    const h1 = screen.getByRole('heading', { level: 1 })
    expect(h1.compareDocumentPosition(card) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
    const strip = (await screen.findAllByText('Privileged people'))[0]
    expect(card.compareDocumentPosition(strip) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })
  it('shows the sources table, the paragraph, the privileged-people strip and every section', async () => {
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    expect(await screen.findByText(/14 people hold an Okta admin role/)).toBeTruthy()
    const strip = screen.getByRole('region', { name: 'Where the figures come from' })
    expect(within(strip).getByText(/412 days held/)).toBeTruthy()
    expect(within(strip).getByText('Intact')).toBeTruthy()
    expect(screen.getByRole('region', { name: 'Privileged people' })).toBeTruthy()   // the six tiles are one strip since 5.56.0
    expect(within(strip).getByRole('table')).toBeTruthy()
    expect(screen.getByRole('region', { name: /Cross-checks/ })).toBeTruthy()
    expect(screen.getByRole('region', { name: /Okta sign-ins and MFA/ })).toBeTruthy()
    expect(screen.getByRole('region', { name: 'Inventory over time' })).toBeTruthy()
    expect(screen.getByRole('region', { name: 'Evidence readiness' })).toBeTruthy()
  })

  it('the evidence card links to the Evidence package page (5.53.0) in place of Export all reports', async () => {
    const open = vi.fn()
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} onOpenEvidencePackage={open} />)
    const card = await screen.findByRole('region', { name: 'Evidence readiness' })
    fireEvent.click(within(card).getByRole('button', { name: 'Build evidence package' }))
    expect(open).toHaveBeenCalledTimes(1)
    expect(within(card).queryByRole('button', { name: 'Export all reports' })).toBeNull()
    expect(within(card).getByText(/not encrypted and is not signed/)).toBeTruthy()
  })

  it('a count opens the named list in a drawer (fetched only then) and says it is audited', async () => {
    vi.mocked(fetchOverview).mockResolvedValue(overview({ tiles: { ...overview().tiles, left_okta: { people: 3, accounts: 1, state: 'ok', effective_known: true } } }))
    vi.mocked(fetchPeopleList).mockResolvedValue({ list: 'c1', state: 'ok', message: null, snapshot: null, people: [
      { source: 'opa_user', opa_id: 'u1', name: 'person1@example.com', email: 'person1@example.com', okta_state: 'DEPROVISIONED', okta_id: null, okta_login: null, flag: 'inactive', opa_roles: [], opa_powerful_roles: [], footprint: { groups: 1, policies: 1, resources: 4 } },
    ] } as never)
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    expect(fetchPeopleList).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: /Open the list: Left Okta, still in OPA/ }))
    expect((await screen.findAllByText('person1@example.com')).length).toBeGreaterThan(0)
    expect(screen.getByText(/Opening it is recorded in the Audit Log/)).toBeTruthy()
    expect(fetchPeopleList).toHaveBeenCalledWith('prod-example', 'c1', undefined)
  })

  it('shows an Okta read the token cannot make as not readable, not as zero', async () => {
    vi.mocked(fetchOverview).mockResolvedValue(overview({
      okta_admins: { state: 'refused', message: 'Your Okta token cannot read admin role assignments.', count: null, by_role: {}, time_bound: null, snapshot: null },
      tiles: { ...overview().tiles, okta_people: 0, both: null },
      cross_checks: [{ ...overview().cross_checks[1], state: 'refused', message: 'Your Okta token cannot read admin role assignments.', result: { state: 'refused', people: null } }],
    }))
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    expect((await screen.findAllByText('Not readable')).length).toBeGreaterThan(0)
    expect(screen.getAllByText(/cannot read admin role assignments/).length).toBeGreaterThan(0)
  })

  it('lists what is stale or failing before the figures', async () => {
    vi.mocked(fetchOverview).mockResolvedValue(overview({ attention: [{ kind: 'sync', text: 'Archive sync has not succeeded for 3 day(s).' }] }))
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    expect(await screen.findByText(/Archive sync has not succeeded for 3 day/)).toBeTruthy()
  })

  it('has one split Refresh control; the three old buttons are gone', async () => {
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    expect(screen.getByRole('button', { name: /^Refresh$/ })).toBeTruthy()
    expect(screen.getByRole('button', { name: 'More refresh options' })).toBeTruthy()
    for (const gone of [/Sync now/, /Take a snapshot now/, /Reload the Overview/]) expect(screen.queryByRole('button', { name: gone })).toBeNull()
    expect(startSync).not.toHaveBeenCalled()
  })

  it('Refresh runs every part by default; the menu runs a single part; Verify the chain is in the menu', async () => {
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    fireEvent.click(screen.getByRole('button', { name: /^Refresh$/ }))
    await waitFor(() => expect(startRefresh).toHaveBeenCalledWith('prod-example', undefined))
    fireEvent.click(screen.getByRole('button', { name: 'More refresh options' }))
    fireEvent.click(await screen.findByRole('menuitem', { name: /OPA scan only/ }))
    await waitFor(() => expect(startRefresh).toHaveBeenLastCalledWith('prod-example', ['opa']))
    fireEvent.click(screen.getByRole('button', { name: 'More refresh options' }))
    expect(await screen.findByRole('menuitem', { name: /Verify the chain/ })).toBeTruthy()
    expect(screen.queryByRole('menuitem', { name: /Build sign-in figures/ })).toBeNull()  // only while not built
  })

  it('a viewer without Sync now gets an aria-disabled control that explains why (focusable, reason read out), and clicking does nothing', async () => {
    vi.mocked(fetchEnvironments).mockResolvedValue({
      environments: [{ id: 'e1', name: 'prod-example', is_own: false, shared: true, addressable: true, base_domain: '', team_name: '', key_id: '', okta_url: '', has_okta_token: true,
        sync_schedule: {}, permissions: { live_read: { value: 'allow', source: 'default' }, sync_now: { value: 'deny', source: 'default' } } }],
      active: 'prod-example', active_id: 'e1',
    } as never)
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    const btn = await screen.findByRole('button', { name: /^Refresh$/ })
    await waitFor(() => expect(btn.getAttribute('aria-disabled')).toBe('true'))
    expect((btn as HTMLButtonElement).disabled).toBe(false)  // still focusable
    const reasonId = btn.getAttribute('aria-describedby')!
    expect(document.getElementById(reasonId)!.textContent).toMatch(/Refreshing needs the Sync now permission on this environment/)
    fireEvent.click(btn)
    expect(startRefresh).not.toHaveBeenCalled()
  })

  it('shows the progress rows from the status, keeps a refused row\'s message with Retry this part, and Retry runs only that part', async () => {
    vi.mocked(fetchRefreshStatus).mockResolvedValue({
      status: 'done', job_id: 'j9', trigger: 'manual', started_at: new Date(Date.now() - 60_000).toISOString(), finished_at: new Date().toISOString(),
      parts_requested: ['opa', 'okta', 'log'], cancel_requested: false, summary: '2 of 3 parts completed; Okta scan refused.',
      parts: {
        opa: { state: 'ok', message: 'Scanned 3 users.', counts: { users: 3 }, step_defs: [['users', 'Fetching users']], steps: [{ key: 'users', status: 'done', detail: '3' }] },
        log: { state: 'ok', message: '12 new events stored.', events_new: 12 },
        okta: { state: 'refused', message: 'Okta refused the admin-role read.', sub: { admins: { state: 'refused', message: 'refused' }, inventory: { state: 'ok' } } },
      },
    } as RefreshStatus)
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    const card = await screen.findByRole('region', { name: 'Refresh progress' })
    expect(within(card).getByText('Refused')).toBeTruthy()
    expect(within(card).getAllByText('Completed').length).toBe(2)
    expect(within(card).getByText('Okta refused the admin-role read.')).toBeTruthy()
    fireEvent.click(within(card).getByRole('button', { name: /Retry this part/ }))
    await waitFor(() => expect(startRefresh).toHaveBeenCalledWith('prod-example', ['okta']))
  })

  it('a running refresh disables the control and offers Stop, which calls the server', async () => {
    vi.mocked(fetchRefreshStatus).mockResolvedValue({
      status: 'running', job_id: 'j2', trigger: 'manual', started_at: new Date().toISOString(), finished_at: null, parts_requested: ['opa', 'okta', 'log'],
      cancel_requested: false, summary: null,
      parts: { opa: { state: 'running', started_at: new Date().toISOString(), step_defs: [['users', 'Fetching users']], steps: [{ key: 'users', status: 'start', detail: null }] }, log: { state: 'ok', events_new: 1 }, okta: { state: 'pending' } },
    } as RefreshStatus)
    vi.mocked(cancelRefresh).mockResolvedValue({ cancelling: true, job_id: 'j2' })
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    const main = await screen.findByRole('button', { name: /Refreshing…/ })
    expect(main.getAttribute('aria-disabled')).toBe('true')
    fireEvent.click(main)
    expect(startRefresh).not.toHaveBeenCalled()
    fireEvent.click(await screen.findByRole('button', { name: 'Stop' }))
    await waitFor(() => expect(cancelRefresh).toHaveBeenCalledWith('prod-example'))
  })

  it('says plainly when no OPA scan is stored yet, and with a schedule says when the daily refresh runs', async () => {
    const base = overview()
    vi.mocked(fetchOverview).mockResolvedValue({ ...base, sources: { ...base.sources, opa_model: { loaded: false, refreshed_at: null, principals_effective: null, built_at: null, source: 'none' },
      refresh: { schedule: { enabled: true, run_time: '02:00' }, last_scheduled: null, last_manual: null } } })
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    expect(screen.getByText(/No OPA scan stored yet\. Select/)).toBeTruthy()
    expect(screen.getByText(/or wait for the daily refresh at 02:00 UTC/)).toBeTruthy()
  })

  it('5.55.1: the schedule row and the wait line say "every N hours" when an interval is set, daily otherwise', async () => {
    const base = overview()
    const withSchedule = (schedule: { enabled: boolean; run_time: string; interval_hours?: number | null }, scanned: boolean) => ({
      ...base, sources: { ...base.sources,
        opa_model: scanned ? base.sources.opa_model : { loaded: false, refreshed_at: null, principals_effective: null, built_at: null, source: 'none' as const },
        refresh: { schedule, last_scheduled: null, last_manual: null } } })
    vi.mocked(fetchOverview).mockResolvedValue(withSchedule({ enabled: true, run_time: '02:00', interval_hours: 6 }, false))
    const first = renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    expect(screen.getByText(/or wait for the next scheduled refresh \(every 6 hours\)/)).toBeTruthy()
    expect(screen.getByText(/^Every 6 hours/)).toBeTruthy()
    expect(screen.queryByText(/Daily at 02:00 UTC/)).toBeNull()
    first.unmount()
    vi.mocked(fetchOverview).mockResolvedValue(withSchedule({ enabled: true, run_time: '02:00', interval_hours: 1 }, true))
    const second = renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    expect(screen.getByText(/^Every hour/)).toBeTruthy()
    second.unmount()
    vi.mocked(fetchOverview).mockResolvedValue(withSchedule({ enabled: true, run_time: '02:00', interval_hours: null }, true))
    const third = renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    expect(screen.getByText(/^Daily at 02:00 UTC/)).toBeTruthy()
    third.unmount()
    vi.mocked(fetchOverview).mockResolvedValue(withSchedule({ enabled: false, run_time: '02:00', interval_hours: 6 }, true))
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    expect(screen.getByText(/The scheduled refresh is off/)).toBeTruthy()
  })

  it('shows the stored scan with its time and an amber stale badge from 24 hours', async () => {
    const base = overview()
    const builtAt = new Date(Date.now() - 50 * 3_600_000).toISOString()
    vi.mocked(fetchOverview).mockResolvedValue({ ...base, sources: { ...base.sources, opa_model: { loaded: true, refreshed_at: builtAt, principals_effective: 212, built_at: builtAt, source: 'cache', stale: true, counts: { users: 3 }, warnings_count: 0, modified_at: null } } })
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    const strip = screen.getByRole('region', { name: 'Where the figures come from' })
    expect(within(strip).getByText(/Stale · 2 days/)).toBeTruthy()
    expect(within(strip).getByText(/212 principals with effective access/)).toBeTruthy()
  })

  it('offers to build the sign-in figures when they have not been built', async () => {
    vi.mocked(fetchOverview).mockResolvedValue(overview({ signins_mfa: { state: 'not_built', message: 'The sign-in and MFA figures have not been built from the archive yet.', weeks: [] } }))
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    fireEvent.click(await screen.findByRole('button', { name: /Build from the archive/ }))
    await waitFor(() => expect(startOktaCapture).toHaveBeenCalledWith('prod-example', 'mfa_aggregates'))
    fireEvent.click(screen.getByRole('button', { name: 'More refresh options' }))
    fireEvent.click(await screen.findByRole('menuitem', { name: /Build sign-in figures from the archive/ }))
    await waitFor(() => expect(startOktaCapture).toHaveBeenCalledTimes(2))
  })

  it('changing the as-of date reloads from that snapshot', async () => {
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    fireEvent.change(screen.getByLabelText('As of'), { target: { value: '2026-10-02T00:00:00.000Z' } })
    await waitFor(() => expect(fetchOverview).toHaveBeenLastCalledWith('prod-example', '2026-10-02T00:00:00.000Z', undefined))
  })

  it('labels a capped Okta count as a lower bound', async () => {
    const base = overview()
    vi.mocked(fetchOverview).mockResolvedValue({ ...base, inventory: { ...base.inventory, problems: [{ series: 'okta.users', state: 'capped' }] } })
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    const inv = screen.getByRole('region', { name: 'Inventory over time' })
    expect(within(inv).getByText(/lower bound, stopped at 50,000/, { selector: 'span.sr-only' })).toBeTruthy()
    expect(within(inv).getByText(/a lower bound, counting stopped at 50,000/)).toBeTruthy()
    expect(within(inv).getByText(/≥/)).toBeTruthy()
  })

  it('names the date the new naming rules began when a grants series reaches back before it (5.68.0)', async () => {
    const base = overview()
    const grants = { key: 'opa.policy_resource_grants', label: 'Policy-to-resource grants', side: 'opa' as const, first_seen: '2026-10-09T02:05:00.000Z', latest: 40, latest_at: '2026-12-13T02:05:00.000Z', delta_7d: 9, delta_30d: null, points: [] }
    vi.mocked(fetchOverview).mockResolvedValue({ ...base, inventory: { ...base.inventory, series: [...base.inventory.series, grants], naming_rules_since: '2026-12-13T12:00:00.000Z' } })
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    const inv = screen.getByRole('region', { name: 'Inventory over time' })
    expect(within(inv).getByText(/Policy-to-resource grants before Dec 13, 2026 were counted by the earlier naming rules/)).toBeTruthy()
  })

  it('selects the inventory series from a row', async () => {
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    const inv = screen.getByRole('region', { name: 'Inventory over time' })
    fireEvent.click(within(inv).getByRole('button', { name: 'Users' }))
    expect(within(inv).getByText(/Users \(Okta\), per daily snapshot/)).toBeTruthy()
  })

  it('Okta users: the churn from the archive sits under the count and links to the user lifecycle report for today (5.64.0)', async () => {
    const base = overview()
    const days = Array.from({ length: 30 }, (_, i) => ({ day: `2026-11-${String(i + 1).padStart(2, '0')}`, created: 0, deleted: 0 }))
    days[29] = { day: '2026-11-30', created: 30, deleted: 28 }
    vi.mocked(fetchOverview).mockResolvedValue({ ...base, user_churn: { state: 'ok', today: '2026-11-30', created: 30, deleted: 28, days } })
    const open = vi.fn()
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} onOpenUserLifecycle={open} />)
    await screen.findByText(/14 people hold/)
    const inv = screen.getByRole('region', { name: 'Inventory over time' })
    const churn = within(inv).getByTestId('user-churn')                           // shown whichever chart is picked
    expect(within(churn).getByText(/Today \(Nov 30 UTC, so far\): \+30 created, \u221228 deleted\./)).toBeTruthy()
    expect(within(churn).getByRole('img', { name: /created and deleted per day/ })).toBeTruthy()
    fireEvent.click(within(churn).getByRole('button', { name: /Open Provisioning & De-provisioning for Nov 30 \(UTC\)/ }))
    expect(open).toHaveBeenCalledWith('2026-11-30')
  })

  it('Okta users: nothing about churn when the archive is not synced or the server is older (5.64.0)', async () => {
    for (const user_churn of [{ state: 'not_synced' as const }, undefined]) {
      vi.mocked(fetchOverview).mockResolvedValue({ ...overview(), user_churn })
      const { unmount } = renderWithClient(<OverviewPage onOpenReports={vi.fn()} onOpenUserLifecycle={vi.fn()} />)
      await screen.findByText(/14 people hold/)
      const inv = screen.getByRole('region', { name: 'Inventory over time' })
      expect(within(inv).queryByTestId('user-churn')).toBeNull()
      unmount()
    }
  })

  it('an archive viewer (not an administrator) sees the counts as plain numbers with "list: administrators only", and no list can be opened', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: 'viewer@example.com', is_local: false, is_admin: false, can_admin: false })
    vi.mocked(fetchOverview).mockResolvedValue(overview({ tiles: { ...overview().tiles, both: 2, left_okta: { people: 3, accounts: 1, state: 'ok', effective_known: true } } }))
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    expect(screen.queryByRole('button', { name: /Open the list/ })).toBeNull()
    expect(screen.getAllByText(/list: administrators only/).length).toBe(2)
    expect(screen.getAllByText('4').length).toBeGreaterThan(0)  // the count itself is still shown (people + service accounts)
    expect(fetchPeopleList).not.toHaveBeenCalled()
  })

  it('a 403 says what is needed instead of "administrators only"', async () => {
    vi.mocked(fetchOverview).mockRejectedValue(Object.assign(new Error('forbidden'), { status: 403 }))
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    expect(await screen.findByText(/administrator access, or the View archive and Live read permissions on this environment/)).toBeTruthy()
  })

  it('a refused newest Okta capture is said in the sources strip, with the last readable snapshot (U8)', async () => {
    const base = overview()
    vi.mocked(fetchOverview).mockResolvedValue({ ...base, sources: { ...base.sources, okta_snapshot: { ...base.sources.okta_snapshot, newest_attempt_status: 'refused' } } })
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    const strip = screen.getByRole('region', { name: 'Where the figures come from' })
    expect(within(strip).getByText(/Last readable snapshot/)).toBeTruthy()
    expect(within(strip).getByText('the newest capture was refused by Okta')).toBeTruthy()
    expect(within(strip).getByText('Refused')).toBeTruthy()
    expect(within(strip).queryByText('Chained')).toBeNull()
  })

  it('the sources strip uses the approved wording: ordinal daily snapshot, years on the archive range, Verified, the Okta host (U13)', async () => {
    const base = overview()
    vi.mocked(fetchOverview).mockResolvedValue({ ...base, sources: { ...base.sources, okta_org: { users: 1240, host: 'example.okta.com' } } })
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    const strip = screen.getByRole('region', { name: 'Where the figures come from' })
    expect(within(strip).getByText(/\(13th daily snapshot, daily since .*2026\)/)).toBeTruthy()
    expect(within(strip).getByText(/412 days held, .*2025 to .*2026/)).toBeTruthy()
    expect(within(strip).getByText(/Verified .*2026.* · 418 manifests/)).toBeTruthy()
    expect(within(strip).getByText(/1,240 users in example\.okta\.com \(informational\)/)).toBeTruthy()
  })

  it('while a refresh runs the note beside the control says who started it and that a second click attaches', async () => {
    vi.mocked(fetchRefreshStatus).mockResolvedValue({
      status: 'running', job_id: 'j2', trigger: 'manual', started_at: '2026-10-21T08:41:00.000Z', finished_at: null, parts_requested: ['opa'], cancel_requested: false, summary: null, started_by: 'you',
      parts: { opa: { state: 'running' }, log: { state: 'not_requested' }, okta: { state: 'not_requested' } },
    } as RefreshStatus)
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    expect(await screen.findByText(/Started by you at .*\. A second click attaches to this run; nothing is started twice\./)).toBeTruthy()
  })

  it('the page header holds As of, Export…, PDF for leadership and the primary Refresh; the environment is in the top bar, not on this page (5.56.0)', async () => {
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    expect(screen.getByRole('heading', { level: 1, name: 'Overview' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: /Environment: prod-example/ })).toBeNull()
    expect(screen.getByLabelText('As of')).toBeTruthy()
    expect(screen.getByRole('button', { name: /Export…/ }).getAttribute('aria-haspopup')).toBe('menu')
    expect(screen.getByRole('button', { name: /PDF for leadership/ })).toBeTruthy()
    expect(screen.queryByLabelText('Paper size')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: /Export…/ }))
    expect(screen.getByRole('menuitemradio', { name: 'Paper size: A4' }).getAttribute('aria-checked')).toBe('true')
    expect(screen.getByRole('menuitem', { name: 'Counts as CSV' })).toBeTruthy()
  })

  it('strip cells use the mockup wording, a unit beside the figure, and count links with the list icon that go to the pages that hold the people (P2)', async () => {
    const goto = { onOpenOktaAdmins: vi.fn(), onOpenAccessUsers: vi.fn(), onOpenServiceAccounts: vi.fn() }
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} {...goto} />)
    await screen.findByText(/14 people hold/)
    const tiles = screen.getByRole('region', { name: 'Privileged people' })
    expect(within(tiles).getByText(/3 Super · 2 Organization · 5 Application · 4 Group · 3 Read-only \(a person can hold several\) · as of .*2026/)).toBeTruthy()
    expect(within(tiles).getByText(/3 pam_admin · 4 resource_admin · 5 delegated_resource_admin · via group roles/)).toBeTruthy()
    expect(within(tiles).getByText(/Okta Super, Org or App admin who is also an OPA admin · from the Okta Admins report/)).toBeTruthy()
    expect(within(tiles).getByText('days held')).toBeTruthy()
    expect(within(tiles).getByText(/19 SaaS · 8 Okta Universal Directory · 4 OPA service users with API keys/)).toBeTruthy()
    expect(within(tiles).getByText('+ 4 service users')).toBeTruthy()
    fireEvent.click(within(tiles).getByRole('button', { name: /^\d+: Open the Okta Admins report$/ }))
    fireEvent.click(within(tiles).getByRole('button', { name: /^\d+: Open Access Explorer, Users$/ }))
    fireEvent.click(within(tiles).getByRole('button', { name: /^\d+: Open the Service Accounts dashboard$/ }))
    expect(goto.onOpenOktaAdmins).toHaveBeenCalled(); expect(goto.onOpenAccessUsers).toHaveBeenCalled(); expect(goto.onOpenServiceAccounts).toHaveBeenCalled()
  })

  it('when Okta refused the admin roles the cells say so in plain text with the error code, not "Not readable" in large type (P2)', async () => {
    const base = overview()
    vi.mocked(fetchOverview).mockResolvedValue(overview({
      okta_admins: { state: 'refused', message: 'refused', count: null, by_role: {}, time_bound: null, snapshot: null },
      tiles: { ...base.tiles, okta_people: 0, both: null },
      sources: { ...base.sources, okta_snapshot: { ...base.sources.okta_snapshot, newest_attempt_status: 'refused', newest_attempt_error_code: 'E0000006' } },
    }))
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    const tiles = screen.getByRole('region', { name: 'Privileged people' })
    expect(within(tiles).getByText('Not readable with this token').className).not.toMatch(/text-\[1\.875rem\]/)
    expect(within(tiles).getByText(/Okta error E0000006 on today's refresh\. Needs okta\.iam\.read\. The last readable snapshot \(.*\) is used by the As-of picker\./)).toBeTruthy()
    expect(within(tiles).getByText('Needs admin roles')).toBeTruthy()
    expect(within(tiles).getByText('Not computed while role assignments cannot be read.')).toBeTruthy()
    expect(within(tiles).queryByText('n/a')).toBeNull()
  })

  it('the state paragraph has its key figures in bold and its note on the right (P2)', async () => {
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    const bold = await screen.findByText('14 people hold an Okta admin role')
    expect(bold.tagName).toBe('STRONG')
    expect(screen.getByText('9 hold a privileged OPA role').tagName).toBe('STRONG')
    expect(screen.getByText('1 person holds both').tagName).toBe('STRONG')
  })

  it('the stored-scan line counts unreadable sections and hidden values apart', async () => {
    const base = overview()
    vi.mocked(fetchOverview).mockResolvedValue({ ...base, sources: { ...base.sources, opa_model: { loaded: true, refreshed_at: new Date().toISOString(), principals_effective: 3, built_at: new Date().toISOString(), source: 'cache', warnings_count: 1, hidden_values: 2 } } })
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    const strip = screen.getByRole('region', { name: 'Where the figures come from' })
    expect(within(strip).getByText(/1 section the key cannot read · 2 values hidden before storing/)).toBeTruthy()
  })
})

describe('Overview admin-holders line (5.58.1)', () => {
  it('draws the whole range when the Okta and OPA snapshots were taken moments apart', async () => {
    const base = overview()
    const days = Array.from({ length: 20 }, (_, i) => `2026-10-${String(i + 1).padStart(2, '0')}`)
    vi.mocked(fetchOverview).mockResolvedValue({ ...base, trends: { ...base.trends, admin_holders: {
      okta: days.map((d, i) => ({ t: `${d}T09:05:03.000Z`, count: 10 + (i % 3) })), opa: days.map((d, i) => ({ t: `${d}T09:05:41.000Z`, count: 5 + (i % 2) })) } } })
    const { container } = renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    const chart = await screen.findByRole('img', { name: /People holding admin roles, per daily snapshot/ })
    expect(screen.getByText(/20 daily snapshots/)).toBeTruthy()
    const paths = [...chart.querySelectorAll('path')].filter(p => p.getAttribute('stroke')?.startsWith('var(--color-s'))
    expect(paths).toHaveLength(2)
    for (const p of paths) expect((p.getAttribute('d')!.match(/L/g) ?? []).length).toBe(19)
    expect(container).toBeTruthy()
  })
})

describe('OverviewPage strip and sources table (5.56.0)', () => {
  it('only the two admin-count cells carry a trend line, and the intro says so', async () => {
    const base = overview()
    vi.mocked(fetchOverview).mockResolvedValue({ ...base, trends: { ...base.trends, admin_holders: {
      okta: [{ t: '2026-09-01T00:00:00Z', count: 10 }, { t: '2026-09-02T00:00:00Z', count: 12 }], opa: [{ t: '2026-09-01T00:00:00Z', count: 5 }, { t: '2026-09-02T00:00:00Z', count: 6 }] } } })
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    const strip = screen.getByRole('region', { name: 'Privileged people' })
    expect(within(strip).getAllByRole('img')).toHaveLength(2)
    expect(within(strip).getByText(/lines: last 30 daily snapshots/)).toBeTruthy()
  })

  it('without two points there is no line and the intro does not mention one', async () => {
    const base = overview()
    vi.mocked(fetchOverview).mockResolvedValue({ ...base, trends: { ...base.trends, admin_holders: { okta: [], opa: [] } } })
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    const strip = screen.getByRole('region', { name: 'Privileged people' })
    expect(within(strip).queryAllByRole('img')).toHaveLength(0)
    expect(within(strip).queryByText(/lines: last 30/)).toBeNull()
  })

  it('"Where the figures come from" is a table of the six sources in board order, each with a status badge', async () => {
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    const table = screen.getByRole('table', { name: /Where the figures come from/ })
    const rows = within(table).getAllByRole('row').slice(1)
    expect(rows.map(r => within(r).getAllByRole('rowheader')[0].textContent!.split(/(?=[a-z]+ )/)[0])).toHaveLength(6)
    const names = rows.map(r => r.querySelector('th')!.firstElementChild!.textContent)
    expect(names).toEqual(['OPA access model', 'Evidence chain', 'Okta configuration', 'Okta org', 'System Log archive', 'Scheduled refresh'])
    expect(within(table).getAllByRole('columnheader').map(h => h.textContent)).toEqual(['Show details', 'Source', 'Last completed', 'Detail', 'Status'])   // 5.56.0 r2: the first is the narrow-screen toggle column
    expect(screen.getByRole('link', { name: 'Open the Audit Log' }).getAttribute('href')).toBe('#/audit_log')
  })

  it('5.56.0 r2: on a narrow table each source row has a toggle that opens its Detail, and the toggle names the row', async () => {
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    const table = screen.getByRole('table', { name: /Where the figures come from/ })
    const toggle = within(table).getByRole('button', { name: 'Show details: System Log archive' })
    expect(toggle.getAttribute('aria-expanded')).toBe('false')
    expect(toggle.getAttribute('aria-controls')).toBeNull()
    fireEvent.click(toggle)
    expect(toggle.getAttribute('aria-expanded')).toBe('true')
    expect(document.getElementById(toggle.getAttribute('aria-controls')!)!.textContent).toMatch(/412 days held/)
  })

  it('5.56.0 r2: "Open the Audit Log" is offered to administrators only', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: 'viewer@example.com', is_local: false, is_admin: false, can_admin: false })
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    expect(screen.queryByRole('link', { name: 'Open the Audit Log' })).toBeNull()
  })

  it('5.56.0 r2: the "Refresh reads…" sentence introduces the sources table; the scheduled row shows the time once (in its column)', async () => {
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    const sources = screen.getByRole('region', { name: 'Where the figures come from' })
    expect(within(sources).getByText(/Refresh reads OPA and Okta again/)).toBeTruthy()
    expect(screen.getAllByText(/Refresh reads OPA and Okta again/)).toHaveLength(1)
    expect(within(sources).queryByText(/· last run \d/)).toBeNull()
  })

  it('5.56.0 r3: the opened detail of a source row repeats its "Last completed" time (that column is hidden on a narrow table)', async () => {
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    await screen.findByText(/14 people hold/)
    const table = screen.getByRole('table', { name: /Where the figures come from/ })
    const toggle = within(table).getByRole('button', { name: 'Show details: System Log archive' })
    fireEvent.click(toggle)
    const detail = document.getElementById(toggle.getAttribute('aria-controls')!)!
    expect(detail.textContent).toMatch(/Last completed: .*20\d\d/)
  })
})

describe('Overview trends: ring and refresh history (5.57.0)', () => {
  const run = (outcome: 'ok' | 'failed_part' | 'stopped', seconds: number | null, at: string) => ({ started_at: at, seconds, outcome, trigger: 'scheduled' as const })
  const history = [run('ok', 40, '2026-11-28T02:00:00.000Z'), run('failed_part', 95, '2026-11-29T02:00:00.000Z'), run('ok', 41, '2026-11-30T02:00:00.000Z')]

  it('shows the ring with its fractions and the refresh history sentence below the charts', async () => {
    vi.mocked(fetchOverview).mockResolvedValue(overview({ trends: { ...overview().trends, refresh_history: history } }))
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    const region = await screen.findByRole('region', { name: 'Evidence over time' })
    expect(await within(region).findByRole('img', { name: /Audit coverage of the last 90 days: 84 of 90 days with events, 3 days with zero events, 3 gap days/ })).toBeTruthy()
    expect(within(region).getByText('84 of 90')).toBeTruthy()
    expect(within(region).getByText('Last 3 refreshes: 2 completed, 1 with a failed part')).toBeTruthy()
    expect(checkEvidencePackage).toHaveBeenCalledWith('prod-example', expect.objectContaining({ start: expect.any(String), end: expect.any(String) }), undefined)
  })

  it('5.58.1: the coverage card and the refresh history share one row, the coverage card compact and neither stretched to the other', async () => {
    vi.mocked(fetchOverview).mockResolvedValue(overview({ trends: { ...overview().trends, refresh_history: history } }))
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    const region = await screen.findByRole('region', { name: 'Evidence over time' })
    await within(region).findByRole('img', { name: /Audit coverage/ })
    const row = within(region).getByTestId('trends-row')
    expect(row.className).toContain('items-start')
    expect(row.className).toContain('lg:grid-cols-[minmax(0,24rem)_minmax(0,1fr)]')
  })

  it('leaves the ring out, and never runs the check, for a shared viewer who may not build evidence packages', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: 'viewer@example.com', is_local: false, is_admin: false, can_admin: false })
    const row = { id: 'e1', name: 'prod-example', is_own: false, shared: true, addressable: true, permissions: { view_archive: { value: 'allow', source: 'default' }, live_read: { value: 'allow', source: 'default' }, build_evidence_package: { value: 'deny', source: 'default' } } }
    vi.mocked(fetchEnvironments).mockResolvedValue({ environments: [row], active: 'prod-example', active_id: 'e1' } as never)
    vi.mocked(fetchOverview).mockResolvedValue(overview({ trends: { ...overview().trends, refresh_history: history } }))
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    const region = await screen.findByRole('region', { name: 'Evidence over time' })
    expect(within(region).queryByRole('img', { name: /Audit coverage/ })).toBeNull()
    expect(within(region).getByText(/Last 3 refreshes/)).toBeTruthy()
    expect(checkEvidencePackage).not.toHaveBeenCalled()
  })

  it('an older server with no history field draws no hole: the section is just the ring', async () => {
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    const region = await screen.findByRole('region', { name: 'Evidence over time' })
    expect(within(region).queryByText(/Refresh history/)).toBeNull()
  })
})

describe('Overview trends: events heat map (5.58.0)', () => {
  const cells = Array.from({ length: 7 }, () => Array(24).fill(0)); cells[1][10] = 7
  const heat = (over: object = {}) => ({ state: 'ready' as const, progress: 1, timezone: 'UTC', weeks: 13, from: '', to: '', days: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'], cells, total: 7, max: 7, busiest: { day: 1, hour: 10, events: 7 }, ...over })

  it('draws the heat map under the ring and refresh history, and asks the server for the browser time zone', async () => {
    vi.mocked(fetchOverview).mockResolvedValue(overview({ trends: { ...overview().trends, heat_map: heat() } }))
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    const region = await screen.findByRole('region', { name: 'Evidence over time' })
    expect(await within(region).findByRole('img', { name: /7 archived events in the last 13 weeks/ })).toBeTruthy()
    expect(within(region).getByText('Archived events by weekday and hour')).toBeTruthy()
  })

  it('shows the building state, then nothing extra for an older server without the field', async () => {
    vi.mocked(fetchOverview).mockResolvedValue(overview({ trends: { ...overview().trends, heat_map: heat({ state: 'building', progress: 0.5, cells: null }) } }))
    const { unmount } = renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    expect(await screen.findByText(/Building history… 50%/)).toBeTruthy()
    unmount()
    vi.mocked(fetchOverview).mockResolvedValue(overview())
    renderWithClient(<OverviewPage onOpenReports={vi.fn()} />)
    const region = await screen.findByRole('region', { name: 'Evidence over time' })
    expect(within(region).queryByText('Archived events by weekday and hour')).toBeNull()
  })
})

describe('revocations note and scope badge (5.71.0)', () => {
  it('says since when revocations are kept only while a charted week is older', async () => {
    const { revokesNote } = await import('./Overview')
    const note = revokesNote('2026-12-16T09:00:00.000Z', ['2026-12-07', '2026-12-14'])
    expect(note).toBe('Revocations have been kept since this server was upgraded to 5.71.0 on Dec 16, 2026. Earlier weeks read zero for revocations unless this archive kept every event type.')
    expect(revokesNote('2026-12-01T00:00:00.000Z', ['2026-12-07', '2026-12-14'])).toBeNull()
    expect(revokesNote(null, ['2026-12-07'])).toBeNull()
    expect(revokesNote(undefined, ['2026-12-07'])).toBeNull()
  })
})
