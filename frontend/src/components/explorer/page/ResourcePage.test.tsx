/** The full page of one resource (5.70.0): the order of checks, every state, and the promise that it never starts a scan and shows nothing before the checks pass. */
import { screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, fetchAccessModel, fetchEnvironments, fetchRefreshStatus, fetchSyncStatus, fetchUserResourceAccess, startRefresh } from '../../../api/client'
import { exampleModel } from '../../../test/accessFixtures'
import { renderWithClient } from '../../../test/renderWithClient'
import type { AccessModel, AccessModelResponse } from '../../../types'
import { AccessExplorer } from '../../AccessExplorer'
import { AccessModelProvider } from '../../AccessModelProvider'
import { fnvHex } from '../../../utils/accessResources'
import { expectNoAxeViolations } from '../../../test/axe'
import { policy, resolved, rule } from '../../../test/accessFixtures'
import type { ResolvedRow } from '../../../types'

vi.mock('../../../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../../../api/client')>()),
  fetchAccessModel: vi.fn(), startRefresh: vi.fn(), fetchRefreshStatus: vi.fn(), fetchEnvironments: vi.fn(), fetchSyncStatus: vi.fn(), fetchUserResourceAccess: vi.fn(), cancelRefresh: vi.fn(),
}))
vi.mock('../../ExportButtons', () => ({ ExportButtons: ({ filenameBase }: { filenameBase: string }) => <div>export {filenameBase}</div> }))

const ENV_A = '7c1b2e90-33aa-4f5d-8a61-0d2f9b7c4e11'
const ENV_B = '2d9f60aa-1b34-4c5e-9e77-8a0c3b5d6f22'
const envs = (activeId: string | null = ENV_A) => ({ environments: [{ id: ENV_A, name: 'Example A' }, { id: ENV_B, name: 'Example B' }], active: activeId ? 'Example A' : null, active_id: activeId })
const modelResponse = (over: Partial<AccessModel> = {}): AccessModelResponse => ({
  model: { ...exampleModel, environment_id: ENV_A, ...over } as unknown as AccessModel, built_at: new Date().toISOString(), age_seconds: 5, source: 'cache', stale: false, very_stale: false,
  counts: {}, warnings: 0, modified_at: null,
})
const SERVER_REF = 'sva-s1'
const route = (over: Partial<{ userId: string; resourceRef: string; env: string }> = {}) => ({ userId: 'u1', resourceRef: SERVER_REF, env: ENV_A, ...over })

function renderPage(r = route()) {
  return renderWithClient(
    <AccessModelProvider>
      <AccessExplorer subTab="users" onSubTabChange={() => {}} onOpenEnvironments={() => {}} usersRoute={r} onUsersRouteChange={() => {}} onHome={() => {}} />
    </AccessModelProvider>
  )
}

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(fetchEnvironments).mockResolvedValue(envs() as never)
  vi.mocked(fetchRefreshStatus).mockResolvedValue({ status: 'idle', job_id: null, trigger: null, started_at: null, finished_at: null, parts_requested: [], cancel_requested: false, summary: null, parts: { opa: { state: 'not_requested' }, okta: { state: 'not_requested' }, log: { state: 'not_requested' } } } as never)
  vi.mocked(fetchSyncStatus).mockResolvedValue({ status: 'idle', steps: [], error: null, sync_state: null, is_first_sync: false })
  vi.mocked(fetchUserResourceAccess).mockResolvedValue({ results: {}, live: false } as never)
  vi.mocked(startRefresh).mockResolvedValue({ started: true, already_running: false, job_id: 'j1' })
})

const noScanStarted = () => { expect(startRefresh).not.toHaveBeenCalled() }

describe('the resource page never starts a scan and shows nothing before the checks pass', () => {
  it('another environment: no model request, no scan, nothing about the person or resource', async () => {
    renderPage(route({ env: ENV_B }))
    expect(await screen.findByRole('heading', { name: 'This link was made in another environment' })).toBeTruthy()
    expect(fetchAccessModel).not.toHaveBeenCalled()
    expect(fetchUserResourceAccess).not.toHaveBeenCalled()
    noScanStarted()
    expect(document.body.textContent).not.toMatch(/Example Admin|lab-linux-example/)
    expect(document.body.textContent).toContain('The link\'s environment: Example B.')   // named only because it is in the caller's own list
  })

  it('an environment the caller does not have is not named', async () => {
    renderPage(route({ env: '11111111-2222-4333-8444-555555555555' }))
    expect(await screen.findByRole('heading', { name: 'This link was made in another environment' })).toBeTruthy()
    expect(document.body.textContent).not.toContain("The link's environment")
    expect(fetchAccessModel).not.toHaveBeenCalled()
    noScanStarted()
  })

  it('no active environment: its own state, no model request, no scan', async () => {
    vi.mocked(fetchEnvironments).mockResolvedValue(envs(null) as never)
    renderPage()
    expect(await screen.findByRole('heading', { name: 'No environment is active' })).toBeTruthy()
    expect(fetchAccessModel).not.toHaveBeenCalled()
    noScanStarted()
  })

  it('a 409 with its reason is the no-environment state', async () => {
    vi.mocked(fetchAccessModel).mockRejectedValue(new ApiError('No active environment.', 409, { error: 'x', reason: 'no_active_environment' }))
    renderPage()
    expect(await screen.findByRole('heading', { name: 'No environment is active' })).toBeTruthy()
    noScanStarted()
  })

  it('denied: an alert, no ids in the page, no last-used request, no scan', async () => {
    vi.mocked(fetchAccessModel).mockRejectedValue(new ApiError('no', 403, { error: 'x', reason: 'shared_permission_denied' }))
    renderPage()
    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('You do not have access to this page')
    expect(alert.textContent).toContain('Nothing about the person or resource in the link is shown here.')
    expect(document.body.textContent).not.toContain(SERVER_REF)
    expect(document.body.textContent).not.toContain('u1')
    expect(fetchUserResourceAccess).not.toHaveBeenCalled()
    noScanStarted()
  })

  it('no stored scan: says so and starts no scan', async () => {
    vi.mocked(fetchAccessModel).mockRejectedValue(new ApiError('none', 404, { error: 'x', reason: 'no_scan' }))
    renderPage()
    expect(await screen.findByRole('heading', { name: 'There is no stored OPA scan yet' })).toBeTruthy()
    expect(screen.getByRole('link', { name: 'Open Access Explorer' }).getAttribute('href')).toBe('#/access/users')
    noScanStarted()
    await new Promise(r => setTimeout(r, 30))
    noScanStarted()
  })

  it('an answer from another environment (a race) shows the other-environment state and nothing from it', async () => {
    vi.mocked(fetchAccessModel).mockResolvedValue(modelResponse({ environment_id: ENV_B }))
    renderPage()
    expect(await screen.findByRole('heading', { name: 'This link was made in another environment' })).toBeTruthy()
    expect(document.body.textContent).not.toMatch(/Example Admin|lab-linux-example/)
    noScanStarted()
  })

  it('keeps the title neutral until the checks pass, then names the resource, and puts it back on leaving', async () => {
    vi.mocked(fetchAccessModel).mockRejectedValue(new ApiError('no', 403, { error: 'x', reason: 'shared_permission_denied' }))
    const denied = renderPage()
    await screen.findByRole('alert')
    expect(document.title).toBe('Access Explorer')
    denied.unmount()
    vi.mocked(fetchAccessModel).mockResolvedValue(modelResponse())
    const ok = renderPage()
    await screen.findByRole('heading', { level: 1, name: 'lab-linux-example-01' })
    expect(document.title).toBe('lab-linux-example-01 · Access Explorer')
    ok.unmount()
    expect(document.title).toBe('Access Explorer')
  })
})

describe('the resource page once the checks pass', () => {
  it('shows the resource, the strip with the environment, the ways in, the footer with three ids, and the short-code sentence for a server account', async () => {
    vi.mocked(fetchAccessModel).mockResolvedValue(modelResponse())
    renderPage()
    expect(await screen.findByRole('heading', { level: 1, name: 'lab-linux-example-01' })).toBeTruthy()
    expect(screen.getByTestId('freshness-strip').textContent).toContain('Example A')
    expect(screen.getByRole('navigation', { name: 'Breadcrumb' }).textContent).toContain('lab-linux-example-01')
    expect(screen.getByRole('heading', { name: /^Ways in/ })).toBeTruthy()
    const footer = screen.getByLabelText('About this link')
    expect(footer.textContent).toContain(`environment ${ENV_A}, person u1, resource ${SERVER_REF}`)
    expect(footer.textContent).not.toContain('lab-linux-example')
    expect(footer.textContent).not.toContain('short code')
    expect(screen.getByRole('button', { name: /^Next resource:/ })).toBeTruthy()
    expect(screen.getByText(/Not affiliated with or endorsed by Okta/)).toBeTruthy()
    noScanStarted()
  })

  it('says the short-code sentence only for a ref built from a name', async () => {
    const model = JSON.parse(JSON.stringify(exampleModel))
    model.policies[0].rules[0].resolutions[0] = { ...model.policies[0].rules[0].resolutions[0], account_name: 'root', server_id: 's1' }
    vi.mocked(fetchAccessModel).mockResolvedValue(modelResponse(model))
    renderPage(route({ resourceRef: `sva-s1-${fnvHex('root')}` }))
    await screen.findByRole('heading', { level: 1, name: 'lab-linux-example-01' })
    expect(screen.getByLabelText('About this link').textContent).toContain('An account on a server is identified by a short code computed from its name.')
  })

  it('person gone, resource gone and no access are three different pages, and the gone page shows no name', async () => {
    vi.mocked(fetchAccessModel).mockResolvedValue(modelResponse())
    const a = renderPage(route({ userId: 'nobody' }))
    expect(await screen.findByRole('heading', { name: 'This person is not in the latest scan' })).toBeTruthy()
    a.unmount()
    const b = renderPage(route({ resourceRef: 'srv-not-here' }))
    expect(await screen.findByRole('heading', { name: 'This resource is not in the latest scan' })).toBeTruthy()
    expect(document.body.textContent).toContain('The link holds only its id, so its name cannot be shown.')
    b.unmount()
    vi.mocked(fetchAccessModel).mockResolvedValue(modelResponse({ users: [{ ...exampleModel.users[0], id: 'u9', groups: [] }] } as never))
    renderPage(route({ userId: 'u9' }))
    await waitFor(() => expect(screen.getByRole('heading', { level: 1 }).textContent).toMatch(/has no access to lab-linux-example-01 in the latest scan/))
    expect(document.body.textContent).toContain('but no policy gives')
    expect(document.body.textContent).not.toMatch(/may have been removed/)
  })
})

describe('the page layout (H6) and its export (M1)', () => {
  it('puts the verdict under the title, links the breadcrumb, lays About beside the ways in, and drops the sentence about a button the page does not have', async () => {
    vi.mocked(fetchAccessModel).mockResolvedValue(modelResponse())
    vi.mocked(fetchUserResourceAccess).mockResolvedValue({ live: false, results: { s1: { resource_kind: 'individual_server_account', supported: true, complete: true, source: 'archive', live_checked: false, uses: 0, events: [], last_synced_at: '2026-12-15T10:00:00Z', coverage_from: '2026-06-20T00:00:00.000Z', event_types: ['pam.gateway_creds.issue'], window_days: 120 } } } as never)
    renderPage()
    const h1 = await screen.findByRole('heading', { level: 1, name: 'lab-linux-example-01' })
    const header = h1.closest('header')!
    expect(within(header).getByText(/^On this way in:|^No condition is listed/)).toBeTruthy()
    const crumbs = screen.getByRole('navigation', { name: 'Breadcrumb' })
    expect(within(crumbs).getByRole('link', { name: 'Users' }).getAttribute('href')).toBe('#/access/users')
    expect(within(crumbs).getByRole('link', { name: 'Example Admin' }).getAttribute('href')).toBe('#/access/users/u1')
    expect(document.querySelector('.xp-page-cols')?.children).toHaveLength(2)
    expect(await screen.findByText(/^Activity read to .*From the archive; newer activity is not included\./)).toBeTruthy()
    expect(document.body.textContent).not.toMatch(/Use the button above/)
  })

  it('names the export file with the scan date, not "undated"', async () => {
    vi.mocked(fetchAccessModel).mockResolvedValue(modelResponse())
    renderPage()
    await screen.findByRole('heading', { level: 1, name: 'lab-linux-example-01' })
    const day = new Date().toISOString().slice(0, 10)
    expect(screen.getByText(`export opa-user-access-u1-${SERVER_REF}-${day}`)).toBeTruthy()
  })
})

describe('a label rule on the page (found by the two-ways board)', () => {
  it('lists the way in through a label rule, because the page registers the model whose server sets it expands', async () => {
    const labelPolicy = policy('pl', 'Label policy', [{ id: 'g1', name: 'Example-All-Users' }], [rule('By label', 'Servers', [
      { kind: 'server_set', set_id: 'one', labels_matched: [['env', 'prod']], label_scope: 'team', matched_by: 'label', via_selector: 'Servers labeled env=prod' } as never,
    ])])
    const servers = [{ id: 's7', hostname: 'host-seven', os: 'x', os_type: 'linux', project_id: 'p1', project_name: 'Example Project', resource_group_id: 'rg2' }]
    vi.mocked(fetchAccessModel).mockResolvedValue(modelResponse({ policies: [labelPolicy], servers, server_sets: { one: ['s7'] } } as never))
    renderPage(route({ resourceRef: 'srv-s7' }))
    expect(await screen.findByRole('heading', { level: 1, name: 'host-seven' })).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'Ways in (1)' })).toBeTruthy()
    expect(screen.getByText(/matches by label across every enrolled server in the team/)).toBeTruthy()
  })
})

describe('the ambiguous reference, through the page', () => {
  it('says the link matches more than one resource, names neither, and offers the person\'s list', async () => {
    // two rules of different types reach resources with the same id: the ref (a code and an id) is the same for both
    const twice = [
      policy('pa', 'Policy A', [{ id: 'g1', name: 'Example-All-Users' }], [rule('R1', 'Servers', [resolved('dup1', 'first-host', 'individual_server') as ResolvedRow])]),
      policy('pb', 'Policy B', [{ id: 'g1', name: 'Example-All-Users' }], [rule('R2', 'Other servers', [resolved('dup1', 'second-host', 'individual_server') as ResolvedRow])]),
    ]
    vi.mocked(fetchAccessModel).mockResolvedValue(modelResponse({ policies: twice } as never))
    renderPage(route({ resourceRef: 'srv-dup1' }))
    expect(await screen.findByRole('heading', { name: 'This link matches more than one resource' })).toBeTruthy()
    expect(document.body.textContent).toContain("Open the person's list and choose it there.")
    expect(document.body.textContent).not.toMatch(/first-host|second-host/)
    expect(screen.getByRole('button', { name: 'Back to Example Admin' })).toBeTruthy()
    noScanStarted()
  })
})

describe('sign-in return', () => {
  // What the platform does when a session ends (the gate answers 401 or an opaque redirect to the identity provider, and the browser keeps the
  // address fragment across that redirect) cannot be run in jsdom: there is no gate and no redirect. So this file does not claim to test the
  // round trip through the identity provider. What the page itself controls is tested: it leaves the address alone, starts nothing, says why, and
  // shows nothing about the person or resource. The round trip is a manual check in the release gate (open a link, let the session end, sign in).
  it('on an ended session shows the sign-in message, leaves the hash as it was and starts no scan', async () => {
    window.location.hash = `#/access/users/u1/resource/${SERVER_REF}?env=${ENV_A}`
    vi.mocked(fetchAccessModel).mockRejectedValue(new (await import('../../../api/client')).SessionExpiredError())
    renderPage()
    expect((await screen.findByRole('alert')).textContent).toContain('Your session has expired. Sign in again to continue.')
    expect(window.location.hash).toBe(`#/access/users/u1/resource/${SERVER_REF}?env=${ENV_A}`)
    expect(document.body.textContent).not.toMatch(/Example Admin|lab-linux-example/)
    noScanStarted()
  })
})

describe('accessibility (axe) of every state of the page', () => {
  const states: [string, () => void | Promise<void>, string | RegExp][] = [
    ['another environment', () => undefined, /made in another environment/],
    ['no environment', () => { vi.mocked(fetchEnvironments).mockResolvedValue(envs(null) as never) }, /No environment is active/],
    ['denied', () => { vi.mocked(fetchAccessModel).mockRejectedValue(new ApiError('no', 403, { error: 'x', reason: 'shared_permission_denied' })) }, /do not have access to this page/],
    ['no scan', () => { vi.mocked(fetchAccessModel).mockRejectedValue(new ApiError('none', 404, { error: 'x', reason: 'no_scan' })) }, /no stored OPA scan/],
    ['person gone', () => { vi.mocked(fetchAccessModel).mockResolvedValue(modelResponse()) }, /person is not in the latest scan/],
    ['resource gone', () => { vi.mocked(fetchAccessModel).mockResolvedValue(modelResponse()) }, /resource is not in the latest scan/],
    ['the page', () => { vi.mocked(fetchAccessModel).mockResolvedValue(modelResponse()) }, /lab-linux-example-01/],
  ]
  it.each(states)('%s has no violations', async (name, setup, text) => {
    await setup()
    const r = name === 'another environment' ? route({ env: ENV_B }) : name === 'person gone' ? route({ userId: 'nobody' }) : name === 'resource gone' ? route({ resourceRef: 'srv-not-here' }) : route()
    renderPage(r)
    await screen.findAllByText(text)
    await expectNoAxeViolations()
  })
})
