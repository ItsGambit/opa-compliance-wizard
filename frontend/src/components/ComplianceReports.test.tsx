/** UI-04 / UI-14 on the reports home. */
import { useState } from 'react'
import { fireEvent, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchEnvironments, fetchFrameworks, fetchReportCsv, fetchReportDefs, fetchSyncStatus, runReport } from '../api/client'
import { FRAMEWORKS } from '../test/frameworksFixtures'
import { utcDaysAgo, utcToday } from '../hooks/useReportDateRange'
import { renderWithClient } from '../test/renderWithClient'
import { downloadBlob, exportSections } from '../utils/export'
import { ComplianceReports } from './ComplianceReports'

vi.mock('../api/client', () => ({
  fetchEnvironments: vi.fn(), fetchReportDefs: vi.fn(), fetchSyncStatus: vi.fn(), runReport: vi.fn(), fetchReportCsv: vi.fn(), fetchFrameworks: vi.fn(),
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
  vi.mocked(fetchFrameworks).mockResolvedValue(FRAMEWORKS)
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
    expect(screen.getAllByRole('row')).toHaveLength(1 + 2)               // header and two reports (the group heading rows went with the criterion tabs, 5.57.0)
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
    const from = utcDaysAgo(89)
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

  it('the criterion tabs count and filter by control family; a report mapped to two families is in both', async () => {
    const defs = [
      { key: 'api_token_lifecycle', label: 'API Token Lifecycle', description: 'd', control: 'CC6', controls: [{ framework: 'soc2', id: 'CC6.1', status: 'proposed' }], mapping_status: 'proposed', count: 1 },
      { key: 'credential_rotation', label: 'Credential Rotation', description: 'd', control: 'CC6', controls: [{ framework: 'soc2', id: 'CC6.1', status: 'proposed' }, { framework: 'soc2', id: 'CC7.2', status: 'proposed' }], mapping_status: 'proposed', count: 1 },
      { key: 'policy_modifications', label: 'Policy Modifications', description: 'd', control: 'CC8', count: 1 },
    ]
    vi.mocked(fetchReportDefs).mockResolvedValue({ reports: defs as never })
    const onCriterion = vi.fn()
    const { rerender } = renderWithClient(<ComplianceReports selectedReport={null} onSelectReport={() => {}} criterion={null} onCriterionChange={onCriterion} />)
    const tabs = await screen.findAllByRole('tab')
    expect(tabs.map(t => t.textContent)).toEqual(['All3', 'Access controls, CC62', 'System operations, CC71', 'Change management, CC81'])
    expect(screen.queryByText('Access controls, CC6', { selector: 'td,th' })).toBeNull()  // the group heading rows are gone
    fireEvent.click(tabs[1])
    expect(onCriterion).toHaveBeenCalledWith('CC6')
    rerender(<ComplianceReports selectedReport={null} onSelectReport={() => {}} criterion="CC7" onCriterionChange={onCriterion} />)
    const table = screen.getByRole('table', { name: 'Compliance reports' })
    expect(table.textContent).toContain('Credential Rotation')
    expect(table.textContent).not.toContain('API Token Lifecycle')
    expect(screen.getByRole('status').textContent).toBe('1 of 3 reports map to System operations, CC7.')
    expect(screen.getByRole('tabpanel').getAttribute('aria-labelledby')).toBe(tabs[2].id)
  })

  it('tabs follow the ARIA pattern: one tab stop, arrows move and select, Home and End jump', async () => {
    const defs = [
      { key: 'a', label: 'A', description: 'd', control: 'CC6', count: 1 },
      { key: 'b', label: 'B', description: 'd', control: 'CC8', count: 1 },
    ]
    vi.mocked(fetchReportDefs).mockResolvedValue({ reports: defs as never })
    renderWithClient(<ComplianceReports selectedReport={null} onSelectReport={() => {}} />)
    const tabs = await screen.findAllByRole('tab')
    expect(tabs.map(t => t.getAttribute('tabindex'))).toEqual(['0', '-1', '-1'])
    tabs[0].focus()
    fireEvent.keyDown(tabs[0], { key: 'ArrowRight' })
    expect(document.activeElement).toBe(tabs[1])
    expect(tabs[1].getAttribute('aria-selected')).toBe('true')
    expect(screen.getByRole('table').textContent).not.toContain('B Open')  // only the CC6 report
    fireEvent.keyDown(tabs[1], { key: 'End' })
    expect(document.activeElement).toBe(tabs[2])
    fireEvent.keyDown(tabs[2], { key: 'Home' })
    expect(document.activeElement).toBe(tabs[0])
    expect(tabs[0].getAttribute('aria-selected')).toBe('true')
  })

  it('an unknown criterion that no report has still opens as an empty tab that says so', async () => {
    vi.mocked(fetchReportDefs).mockResolvedValue({ reports: [DEFS[0]] as never })
    renderWithClient(<ComplianceReports selectedReport={null} onSelectReport={() => {}} criterion="CC8" />)
    expect(await screen.findByText('No report maps to this criterion.')).toBeTruthy()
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

describe('Saved views on the reports list (5.57.0)', () => {
  const defs = [
    { key: 'a', label: 'Alpha', description: 'd', control: 'CC6', count: 1 },
    { key: 'b', label: 'Bravo', description: 'd', control: 'CC8', count: 1 },
  ]
  beforeEach(() => localStorage.clear())

  function Harness() {
    const [c, setC] = useState<string | null>(null)
    return <ComplianceReports selectedReport={null} onSelectReport={() => {}} criterion={c} onCriterionChange={setC} />
  }

  it('saves the current criterion under a name, applies it again, survives a remount, and removes it', async () => {
    vi.mocked(fetchReportDefs).mockResolvedValue({ reports: defs as never })
    const first = renderWithClient(<Harness />)
    const save = await screen.findByRole('button', { name: /Save view/ })
    expect((save as HTMLButtonElement).disabled).toBe(true)         // nothing to save while on All
    fireEvent.click(screen.getAllByRole('tab')[2])                   // CC8
    fireEvent.click(screen.getByRole('button', { name: /Save view/ }))
    fireEvent.change(screen.getByLabelText(/^Name/), { target: { value: 'Changes' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save view' }))
    await waitFor(() => expect(screen.getByRole('button', { name: 'Changes', pressed: true })).toBeTruthy())
    expect(JSON.parse(localStorage.getItem('ocw-views') as string).views).toEqual([{ page: 'reports', name: 'Changes', query: 'criterion=CC8' }])
    first.unmount()

    renderWithClient(<Harness />)                                    // a reload: the view is still there
    fireEvent.click(await screen.findByRole('button', { name: 'Changes' }))
    expect(screen.getAllByRole('tab')[2].getAttribute('aria-selected')).toBe('true')
    expect(screen.getByRole('table').textContent).toContain('Bravo')
    fireEvent.click(screen.getByRole('button', { name: 'All' }))
    expect(screen.getByRole('table').textContent).toContain('Alpha')
    fireEvent.click(screen.getByRole('button', { name: 'Changes' }))
    fireEvent.click(screen.getByRole('button', { name: 'Remove view Changes' }))
    expect(screen.queryByRole('button', { name: 'Changes' })).toBeNull()
    expect(JSON.parse(localStorage.getItem('ocw-views') as string).views).toEqual([])
  })

  it('shows a refused name in the dialog and keeps nothing; hostile stored data is ignored and a name is shown as text', async () => {
    vi.mocked(fetchReportDefs).mockResolvedValue({ reports: defs as never })
    localStorage.setItem('ocw-views', JSON.stringify({ v: 1, views: [{ page: 'reports', name: '<b id="x">bold</b>', query: 'criterion=CC6' }, { page: 'reports', name: 'Evil', query: 'javascript:1' }] }))
    renderWithClient(<Harness />)
    const chip = await screen.findByRole('button', { name: '<b id="x">bold</b>' })
    expect(chip.querySelector('b')).toBeNull()                       // text, not markup
    expect(screen.queryByRole('button', { name: 'Evil' })).toBeNull()
    fireEvent.click(chip)
    fireEvent.click(screen.getByRole('button', { name: /Save view/ }))
    // the active view is already saved, so the button is off: no duplicate
    expect((screen.getByRole('button', { name: /Save view/ }) as HTMLButtonElement).disabled).toBe(true)
    fireEvent.click(screen.getAllByRole('tab')[2])
    fireEvent.click(screen.getByRole('button', { name: /Save view/ }))
    fireEvent.change(screen.getByLabelText(/^Name/), { target: { value: '   ' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save view' }))
    expect(screen.getByRole('alert').textContent).toBe('Give the view a name.')
    fireEvent.change(screen.getByLabelText(/^Name/), { target: { value: '<B ID="X">BOLD</B>' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save view' }))
    expect(JSON.parse(localStorage.getItem('ocw-views') as string).views).toHaveLength(2)
  })
})

describe('Framework picker on the reports list (5.71.0)', () => {
  const MAPPED = [
    { key: 'provisioning', label: 'Provisioning', description: 'd1', control: 'CC6', count: 1, mapping_status: 'proposed',
      controls: [{ framework: 'soc2', id: 'CC6.2', status: 'proposed', confidence: 'medium' }, { framework: 'iso27001_2022', id: '5.16', status: 'proposed', confidence: 'high' },
                 { framework: 'sox_itgc', id: 'APD-2', status: 'proposed', confidence: 'medium' }] },
    { key: 'policy_modifications', label: 'Policy Modifications', description: 'd2', control: 'CC8', count: 2, mapping_status: 'proposed',
      controls: [{ framework: 'soc2', id: 'CC8.1', status: 'proposed', confidence: 'low' }, { framework: 'iso27001_2022', id: '8.32', status: 'proposed', confidence: 'low' },
                 { framework: 'sox_itgc', id: 'PC-1', status: 'proposed', confidence: 'low' }] },
    { key: 'device_management', label: 'Device Management', description: 'd3', control: 'CC6', count: 3, mapping_status: 'proposed',
      controls: [{ framework: 'soc2', id: 'CC6.1', status: 'proposed', confidence: 'low' }],
      not_mapped: [{ framework: 'iso27001_2022', reason: 'No ISO control proposed in this release.' }, { framework: 'sox_itgc', reason: 'Device enrollment relates only weakly.' }] },
  ]

  it('SOC 2 is the default; ISO shows the disclaimer and its note, the Annex A column and the section tabs; a report with no proposal says why', async () => {
    vi.mocked(fetchReportDefs).mockResolvedValue({ reports: MAPPED as never })
    renderWithClient(<ComplianceReports selectedReport={null} onSelectReport={() => {}} />)
    await screen.findByText('Events, all time')
    expect((screen.getByRole('radio', { name: 'SOC 2' }) as HTMLInputElement).checked).toBe(true)
    expect(screen.queryByTestId('grouping-notes')).toBeNull()
    fireEvent.click(screen.getByRole('radio', { name: 'ISO/IEC 27001:2022' }))
    const notes = await screen.findByTestId('grouping-notes')
    expect(notes.textContent).toContain(FRAMEWORKS.texts.disclaimer)
    expect(notes.textContent).toContain('This project checked these ten numbers against public listings of Annex A')
    expect(screen.getByRole('columnheader', { name: 'Annex A' })).toBeTruthy()
    expect(screen.getByRole('tab', { name: /Annex A, section 5/ })).toBeTruthy()
    expect(screen.getByRole('tab', { name: /Annex A, section 8/ })).toBeTruthy()
    const chip = screen.getByText('5.16').parentElement!
    expect(chip.textContent).toBe('5.16, Closely related')                  // the word is text a screen reader reads, in the list as on the page
    expect(screen.getAllByText('Not mapped').length).toBe(1)
    expect(screen.getByText('No ISO control proposed in this release.')).toBeTruthy()
    fireEvent.click(screen.getByRole('tab', { name: /Annex A, section 8/ }))
    expect(screen.queryByText('Provisioning')).toBeNull()
    expect(screen.getByText('Policy Modifications')).toBeTruthy()
  })

  it('SOX shows the scoping, grouping and identifier notes and one tab per area', async () => {
    vi.mocked(fetchReportDefs).mockResolvedValue({ reports: MAPPED as never })
    renderWithClient(<ComplianceReports selectedReport={null} onSelectReport={() => {}} framework="sox_itgc" />)
    await screen.findByText('Events, all time')
    const notes = await screen.findByTestId('grouping-notes')
    for (const p of FRAMEWORKS.frameworks[2].note) expect(notes.textContent).toContain(p)
    expect(screen.getByRole('columnheader', { name: 'Objectives' })).toBeTruthy()
    expect(screen.getByRole('tab', { name: /Access to programs and data/ })).toBeTruthy()
    expect(screen.getByRole('tab', { name: /Program changes/ })).toBeTruthy()
    expect(screen.queryByRole('tab', { name: /Computer operations/ })).toBeNull()                      // no report under it, so no tab
  })

  it('the choice goes to the address through onFrameworkChange', async () => {
    vi.mocked(fetchReportDefs).mockResolvedValue({ reports: MAPPED as never })
    const change = vi.fn()
    renderWithClient(<ComplianceReports selectedReport={null} onSelectReport={() => {}} framework={null} onFrameworkChange={change} />)
    await screen.findByText('Events, all time')
    fireEvent.click(screen.getByRole('radio', { name: 'SOX ITGC' }))
    expect(change).toHaveBeenCalledWith('sox_itgc')
  })
})
