/** UI-04 / UI-14 on the reports home. */
import { fireEvent, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchEnvironments, fetchReportCsv, fetchReportDefs, fetchSyncStatus, runReport } from '../api/client'
import { utcDaysAgo, utcToday } from '../hooks/useReportDateRange'
import { renderWithClient } from '../test/renderWithClient'
import { downloadBlob, exportSections } from '../utils/export'
import { ComplianceReports } from './ComplianceReports'

vi.mock('../api/client', () => ({
  fetchEnvironments: vi.fn(), fetchReportDefs: vi.fn(), fetchSyncStatus: vi.fn(), runReport: vi.fn(), fetchReportCsv: vi.fn(),
}))
vi.mock('../utils/export', () => ({ exportSections: vi.fn(), downloadBlob: vi.fn() }))
const toastSpy = vi.fn()
vi.mock('../hooks/useToast', () => ({ toast: (m: unknown) => toastSpy(m) }))

const DEFS = [
  { key: 'mfa_enforcement', label: 'MFA', description: 'd', control: 'CC6', count: 3 },
  { key: 'provisioning', label: 'Provisioning', description: 'd', control: 'CC6', count: 1 },
]

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(fetchEnvironments).mockResolvedValue({ environments: [], active: 'dev', active_id: 'e1' })
  vi.mocked(fetchSyncStatus).mockResolvedValue({ status: 'idle', steps: [], error: null, sync_state: null, is_first_sync: false })
})

describe('ComplianceReports', () => {
  it('a failed report list is an error with Retry, not "Loading reports…" forever', async () => {
    vi.mocked(fetchReportDefs).mockRejectedValue(new Error('No environment named dev'))
    renderWithClient(<ComplianceReports selectedReport={null} onSelectReport={() => {}} />)
    expect(await screen.findByText('No environment named dev')).toBeTruthy()
    expect(screen.queryByText('Loading reports…')).toBeNull()
  })

  it('labels the count column as all-time', async () => {
    vi.mocked(fetchReportDefs).mockResolvedValue({ reports: DEFS as never })
    renderWithClient(<ComplianceReports selectedReport={null} onSelectReport={() => {}} />)
    expect(await screen.findByText('Events, all time')).toBeTruthy()   // one column header (5.56.0), not a line on every card
    expect(screen.getAllByRole('row')).toHaveLength(1 + 1 + 2)           // header, the CC6 group row, two reports
  })

  it('"Export all (CSV)" is gone: the entry point is a link to the Evidence package page (5.53.0)', async () => {
    vi.mocked(fetchReportDefs).mockResolvedValue({ reports: DEFS as never })
    const open = vi.fn()
    renderWithClient(<ComplianceReports selectedReport={null} onSelectReport={() => {}} onOpenEvidencePackage={open} />)
    await screen.findByText('Events, all time')
    expect(screen.queryByRole('button', { name: /Export all/ })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: /Build an evidence package/ }))
    expect(open).toHaveBeenCalledTimes(1)
    expect(runReport).not.toHaveBeenCalled()
  })

  it('a card export failure is a toast, and the button is busy while it runs', async () => {
    vi.mocked(fetchReportDefs).mockResolvedValue({ reports: [DEFS[0]] as never })
    let reject!: (e: Error) => void
    vi.mocked(fetchReportCsv).mockImplementation(() => new Promise((_, r) => { reject = r }))
    renderWithClient(<ComplianceReports selectedReport={null} onSelectReport={() => {}} />)
    const btn = await screen.findByRole('button', { name: 'Export MFA as CSV' })
    fireEvent.click(btn)
    await waitFor(() => expect((btn as HTMLButtonElement).disabled).toBe(true))
    reject(new Error('timeout'))
    await waitFor(() => expect(toastSpy).toHaveBeenCalledWith(expect.objectContaining({ title: 'Could not export "MFA"', description: 'timeout', variant: 'error' })))
    expect(downloadBlob).not.toHaveBeenCalled()
  })

  it('a card export downloads the server file for the last 90 UTC days and says so on the button', async () => {
    vi.mocked(fetchReportDefs).mockResolvedValue({ reports: [DEFS[0]] as never })
    const blob = new Blob(['x'])
    vi.mocked(fetchReportCsv).mockResolvedValue({ blob, rows: 4812 })
    renderWithClient(<ComplianceReports selectedReport={null} onSelectReport={() => {}} />)
    const btn = await screen.findByRole('button', { name: 'Export MFA as CSV' })
    const from = utcDaysAgo(90)
    const to = utcToday()
    expect(btn.getAttribute('title')).toContain(`every event from ${from} to ${to} (UTC, the last 90 days)`)
    fireEvent.click(btn)
    await waitFor(() => expect(downloadBlob).toHaveBeenCalledTimes(1))
    expect(fetchReportCsv).toHaveBeenCalledWith('dev', 'mfa_enforcement', from, to)
    expect(downloadBlob).toHaveBeenCalledWith(`opa-report-mfa_enforcement-${from}-to-${to}.csv`, blob)
    // The count in the toast is the server's: complete, with no "incomplete" path left.
    expect(toastSpy).toHaveBeenCalledWith(expect.objectContaining({ title: 'Exported "MFA"', description: expect.stringContaining('4,812 events') }))
    expect(toastSpy).not.toHaveBeenCalledWith(expect.objectContaining({ title: expect.stringContaining('incomplete') }))
    expect(runReport).not.toHaveBeenCalled()      // nothing is written from a capped list
    expect(exportSections).not.toHaveBeenCalled()
  })

  it('groups by the server-derived control: the two moved reports sit under Access Controls', async () => {
    const defs = [
      { key: 'api_token_lifecycle', label: 'API Token Lifecycle', description: 'd', control: 'CC6', controls: [{ framework: 'soc2', id: 'CC6.1', status: 'proposed' }], mapping_status: 'proposed', count: 1 },
      { key: 'credential_rotation', label: 'Credential Rotation', description: 'd', control: 'CC6', controls: [{ framework: 'soc2', id: 'CC6.1', status: 'proposed' }], mapping_status: 'proposed', count: 1 },
      { key: 'policy_modifications', label: 'Policy Modifications', description: 'd', control: 'CC8', count: 1 },
    ]
    vi.mocked(fetchReportDefs).mockResolvedValue({ reports: defs as never })
    renderWithClient(<ComplianceReports selectedReport={null} onSelectReport={() => {}} />)
    const access = (await screen.findByText('Access controls, CC6')).closest('tbody') as HTMLElement
    expect(access.textContent).toContain('API Token Lifecycle')
    expect(access.textContent).toContain('Credential Rotation')
    expect(access.textContent).not.toContain('Policy Modifications')
    const change = screen.getByText('Change management, CC8').closest('tbody') as HTMLElement
    expect(change.textContent).toContain('Policy Modifications')
    expect(change.textContent).not.toContain('Credential Rotation')
  })
})


describe('ComplianceReports list (5.56.0)', () => {
  it('is one table: report, criteria, covers, events and actions; the CSV button is always there (no hover reveal)', async () => {
    const defs = [{ key: 'mfa_enforcement', label: 'MFA', description: 'Covers sign-ins', control: 'CC6', controls: [{ framework: 'soc2', id: 'CC6.1', status: 'proposed' }, { framework: 'soc2', id: 'CC6.6', status: 'proposed' }], count: 3 }]
    vi.mocked(fetchReportDefs).mockResolvedValue({ reports: defs as never })
    const onSelect = vi.fn()
    renderWithClient(<ComplianceReports selectedReport={null} onSelectReport={onSelect} />)
    const table = await screen.findByRole('table', { name: 'Compliance reports' })
    expect(Array.from(table.querySelectorAll('th[scope="col"]')).map(h => h.textContent)).toEqual(['Report', 'Criteria', 'Covers', 'Events, all time', 'Actions'])
    expect(screen.getByText('CC6.1')).toBeTruthy()
    expect(screen.getByText('CC6.6')).toBeTruthy()
    const csv = screen.getByRole('button', { name: 'Export MFA as CSV' })
    expect(csv.className).not.toContain('opacity-0')
    fireEvent.click(screen.getByRole('button', { name: 'Open MFA' }))
    expect(onSelect).toHaveBeenCalledWith('mfa_enforcement')
    expect(screen.getByText('1 report')).toBeTruthy()
    expect(screen.getByText(/Mappings are suggested by this project and not reviewed by an auditor/)).toBeTruthy()
  })
})
