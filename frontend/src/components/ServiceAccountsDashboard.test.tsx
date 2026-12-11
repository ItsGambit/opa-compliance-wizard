/** 5.66.0: the Service Accounts report reads the stored OPA scan; Refresh starts the OPA part of the refresh job. */
import { fireEvent, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError } from '../api/client'
import { useEnvironments, useServiceAccountsReport } from '../api/hooks'
import { useRefreshActions, useRefreshStatus } from '../hooks/useRefresh'
import { renderWithClient } from '../test/renderWithClient'
import type { ServiceAccountsReport } from '../types'
import { ServiceAccountsDashboard } from './ServiceAccountsDashboard'

vi.mock('../api/hooks', () => ({ useEnvironments: vi.fn(), useServiceAccountsReport: vi.fn() }))
vi.mock('../hooks/useRefresh', () => ({ useRefreshActions: vi.fn(), useRefreshStatus: vi.fn() }))
vi.mock('./ExportButtons', () => ({ ExportButtons: ({ sections }: { sections: { title: string }[] }) => <div data-testid="export-title">{sections[0]?.title}</div> }))
vi.mock('./ResourceHistoryPanel', () => ({ ResourceHistoryPanel: () => <div>history</div> }))

const NO_ROTATIONS = { total: 0, by_outcome: {}, first_at: null, last_at: null, recent: [] }
const report: ServiceAccountsReport = {
  accounts: [{
    id: 'sa-1', kind: 'saas', name: 'Example saas account', username: 'svc@example.com', app_name: 'Example App', okta_user_id: null, privileged_resource_id: 'opr-1',
    resource_group_id: 'rg-1', resource_group_name: 'Example RG', project_id: 'p-1', project_name: 'Example Project', status: 'active', sync_status: 'SYNCED',
    last_password_change_at: null, created: null, updated: [], assigned: [], deleted: null, reveals: [], checkouts: [], rotations: NO_ROTATIONS,
  }],
  summary: { total: 1, saas: 1, okta: 0, active: 1, deleted: 0, unknown: 0 },
  walked: { resource_groups: 1, projects: 1 },
  roster: { source: 'opa_scan', built_at: new Date(Date.now() - 2 * 3_600_000).toISOString(), modified_at: null },   // two hours old: current, whenever the test runs
  excluded: { other_account_types: 0, unclassified: 0 }, warnings: { conflicting_family_markers: 0 },
  event_total: 0, truncated: false, since_days: null, local_retention_enabled: true, oldest_captured_at: '2026-10-01T00:00:00.000Z',
}
const start = vi.fn()

function mockReport(over: Record<string, unknown>) {
  vi.mocked(useServiceAccountsReport).mockReturnValue({ data: undefined, isLoading: false, isError: false, error: null, ...over } as never)
}

beforeEach(() => {
  vi.clearAllMocks()
  start.mockResolvedValue({ started: true, already_running: false, job_id: 'j1' })
  vi.mocked(useEnvironments).mockReturnValue({ data: { active: 'dev', environments: [] } } as never)
  vi.mocked(useRefreshActions).mockReturnValue({ start, stop: vi.fn() } as never)
  vi.mocked(useRefreshStatus).mockReturnValue({ data: { status: 'idle', parts: {} } } as never)
})

describe('ServiceAccountsDashboard (stored reads)', () => {
  it('says which OPA scan the list is from and no longer talks about walking every project', () => {
    mockReport({ data: report })
    renderWithClient(<ServiceAccountsDashboard />)
    expect(screen.getByText('OPA scan as of')).toBeTruthy()
    expect(screen.getByText(/Accounts from the stored OPA scan \(1 project across 1 resource group\)/)).toBeTruthy()
    expect(screen.queryByText(/live roster/i)).toBeNull()
    expect(screen.queryByText(/Walking every resource group/)).toBeNull()
  })

  it('while loading it says the report reads the stored scan and the archive', () => {
    mockReport({ isLoading: true })
    renderWithClient(<ServiceAccountsDashboard />)
    expect(screen.getByText(/Loading the service accounts from the stored OPA scan and the archive/)).toBeTruthy()
  })

  it('Refresh starts only the OPA part of the refresh job, with a tooltip that says what it reads', () => {
    mockReport({ data: report })
    renderWithClient(<ServiceAccountsDashboard />)
    const button = screen.getByRole('button', { name: 'Refresh OPA scan' })
    expect(button.getAttribute('title')).toMatch(/full OPA scan .*can take a while on a large tenant.*does not read Okta or sync the System Log/)
    fireEvent.click(button)
    expect(start).toHaveBeenCalledWith(['opa'], 'Refresh')
  })

  it('while the OPA part runs the button is busy, its progress shows here, and a second click starts nothing', () => {
    mockReport({ data: report })
    vi.mocked(useRefreshStatus).mockReturnValue({ data: { status: 'running', parts: { opa: { state: 'running', steps: [{ key: 'users', status: 'start', detail: 'Fetching users' }] } } } } as never)
    renderWithClient(<ServiceAccountsDashboard />)
    const button = screen.getByRole('button', { name: 'Refreshing…' })
    expect(button.getAttribute('aria-disabled')).toBe('true')
    fireEvent.click(button)
    expect(start).not.toHaveBeenCalled()
    expect(screen.getByText(/Reading OPA for the account list: Fetching users/)).toBeTruthy()
  })

  it('shows a stale badge for an old scan', () => {
    mockReport({ data: { ...report, roster: { ...report.roster, built_at: '2020-01-01T00:00:00.000Z' } } })
    renderWithClient(<ServiceAccountsDashboard />)
    expect(screen.getByText(/Very stale/)).toBeTruthy()
  })

  it('with no stored scan it shows the empty state and a button to start one, never a live walk', () => {
    mockReport({ isError: true, error: new ApiError('No stored OPA scan', 404, { error: 'No stored OPA scan', reason: 'no_scan' } as never) })
    renderWithClient(<ServiceAccountsDashboard />)
    expect(screen.getByText(/^No OPA scan yet\. This report lists the service accounts an OPA scan finds, with their history from the archive\. Start a scan to fill it in\./)).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Refresh OPA scan' })).toBeNull()   // one button, not two, while the card shows
    expect(screen.queryByText(/Could not load the service accounts report/)).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: /Start OPA scan/ }))
    expect(start).toHaveBeenCalledWith(['opa'], 'Refresh')
  })

  it('without a completed sync it still says to run Sync now', () => {
    mockReport({ isError: true, error: new ApiError('x', 409, { error: 'x', reason: 'not_synced' } as never) })
    renderWithClient(<ServiceAccountsDashboard />)
    expect(screen.getByText(/has not completed a compliance sync yet/)).toBeTruthy()
  })

  it('the export says which scan the list is from, and that it was edited since', () => {
    mockReport({ data: report })
    const { unmount } = renderWithClient(<ServiceAccountsDashboard />)
    expect(screen.getByTestId('export-title').textContent).toMatch(/^Service Accounts \(from the OPA scan of .+\)$/)
    unmount()
    mockReport({ data: { ...report, roster: { ...report.roster, modified_at: '2026-12-10T09:00:00.000Z' } } })
    renderWithClient(<ServiceAccountsDashboard />)
    expect(screen.getByTestId('export-title').textContent).toContain(', edited since the scan)')
  })

  it('a partial scan is said so: the roster is incomplete and the accounts may be missing', () => {
    mockReport({ data: { ...report, roster: { ...report.roster, incomplete_projects: 2, incomplete_project_names: ['Payments', 'Internal tools'] } } })
    renderWithClient(<ServiceAccountsDashboard />)
    expect(screen.getByText('Incomplete roster')).toBeTruthy()
    expect(screen.getByText(/could not read the account lists of 2 projects/)).toBeTruthy()
  })

  it('the end of the scan is announced once (the toast already announces the start), and the busy card is hidden from screen readers', () => {
    mockReport({ data: report })
    vi.mocked(useRefreshStatus).mockReturnValue({ data: { status: 'running', parts: { opa: { state: 'running', steps: [{ key: 'users', status: 'start', detail: 'Fetching users' }] } } } } as never)
    const { rerender } = renderWithClient(<ServiceAccountsDashboard />)
    expect(screen.getByTestId('scan-announce').textContent).toBe('')
    expect(screen.getByText(/Reading OPA for the account list: Fetching users\./).closest('[aria-hidden="true"]')).toBeTruthy()
    vi.mocked(useRefreshStatus).mockReturnValue({ data: { status: 'done', parts: { opa: { state: 'ok' } } } } as never)
    rerender(<ServiceAccountsDashboard />)
    expect(screen.getByTestId('scan-announce').textContent).toBe('The OPA scan finished. The report is reloading.')
  })

  it('an old scan gets the same stale banner as the Access Explorer, with an inline Refresh OPA scan link that starts the scan', () => {
    mockReport({ data: { ...report, roster: { ...report.roster, built_at: '2020-01-01T00:00:00.000Z' } } })
    renderWithClient(<ServiceAccountsDashboard />)
    expect(screen.getByText(/This OPA scan is .* days? old\./)).toBeTruthy()
    expect(screen.getByText(/The account list may have changed since/)).toBeTruthy()
    const links = screen.getAllByRole('button', { name: 'Refresh OPA scan' })
    fireEvent.click(links.find(b => b.className.includes('underline'))!)
    expect(start).toHaveBeenCalledWith(['opa'], 'Refresh')
  })

  it('the incomplete notice lists the projects that were not read, as visible text', () => {
    mockReport({ data: { ...report, roster: { ...report.roster, incomplete_projects: 7, incomplete_project_names: ['Payments', 'Internal tools'] } } })
    renderWithClient(<ServiceAccountsDashboard />)
    expect(screen.getByText(/could not read the account lists of 7 projects/)).toBeTruthy()
    expect(screen.getByText(/Not read: Payments, Internal tools and 5 more\./)).toBeTruthy()
  })
})
