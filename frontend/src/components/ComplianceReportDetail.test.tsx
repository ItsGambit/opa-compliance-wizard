/** Review finding 9: an invalid range says so; it does not show the old
 * rows as "loading" forever. */
import { fireEvent, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchFrameworks, fetchReportCsv, fetchReportSheet, fetchReportZip, runReport } from '../api/client'
import { FRAMEWORKS, SHEET } from '../test/frameworksFixtures'
import { renderWithClient } from '../test/renderWithClient'
import type { ComplianceReportDef } from '../types'
import { downloadBlob, exportSections } from '../utils/export'
import { ComplianceReportDetail } from './ComplianceReportDetail'

vi.mock('../api/client', () => ({ runReport: vi.fn(), fetchReportCsv: vi.fn(), fetchFrameworks: vi.fn(), fetchReportSheet: vi.fn(), fetchReportZip: vi.fn() }))
vi.mock('../utils/export', () => ({ exportSections: vi.fn(), downloadBlob: vi.fn() }))
const toastSpy = vi.fn()
vi.mock('../hooks/useToast', () => ({ toast: (m: unknown) => toastSpy(m) }))

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(fetchFrameworks).mockResolvedValue(FRAMEWORKS)
  vi.mocked(fetchReportSheet).mockResolvedValue(SHEET)
})

const row = { uuid: 'u1', user: 'alice', actor_alternate_id: null, action: 'did', event_type: 'e', timestamp: '2026-10-01T00:00:00Z', resource: '', resource_type: '', resource_type_detail: '', resource_id: '', resource_alternate_id: '', outcome: 'SUCCESS', outcome_reason: '', client_ip: '', client_geo: '', request_id: '' }
const def = { key: 'mfa', label: 'MFA', description: 'd', control: 'CC6' } as ComplianceReportDef

describe('ComplianceReportDetail', () => {
  it('From after To: no query, no stale rows, a clear message', async () => {
    vi.mocked(runReport).mockResolvedValue({ rows: [row], total: 1, truncated: false } as never)
    renderWithClient(<ComplianceReportDetail def={def} environment="dev" onBack={() => {}} />)
    expect(await screen.findByText('alice')).toBeTruthy()
    fireEvent.change(screen.getByLabelText('From (UTC day)'), { target: { value: '2999-01-01' } })
    expect(await screen.findByText('Fix the date range to see events.')).toBeTruthy()
    expect(screen.queryByText('alice')).toBeNull()
    expect(screen.queryByText(/rows below are from the previous range/)).toBeNull()
    expect(runReport).toHaveBeenCalledTimes(1)
  })

  it('shows the proposed mappings, in words', async () => {
    vi.mocked(runReport).mockResolvedValue({ rows: [], total: 0, truncated: false } as never)
    const mapped = {
      ...def, controls: [{ framework: 'soc2', id: 'CC6.2', status: 'proposed' }, { framework: 'soc2', id: 'CC6.3', status: 'proposed' }],
      mapping_status: 'proposed',
    } as ComplianceReportDef
    renderWithClient(<ComplianceReportDetail def={mapped} environment="dev" onBack={() => {}} />)
    expect(await screen.findByText('Proposed mapping, not reviewed by an auditor')).toBeTruthy()
    const line = screen.getByTestId('mapping-soc2')
    expect(line.textContent).toContain('SOC 2:')
    expect(screen.getByText('CC6.2')).toBeTruthy()
    expect(screen.getByText('CC6.3')).toBeTruthy()
    expect(await screen.findByTestId('report-disclaimer')).toBeTruthy()
  })

  it('shows each framework with its Relation in the accessible name, the reason a framework is not mapped, and the disclaimer and notes', async () => {
    vi.mocked(runReport).mockResolvedValue({ rows: [], total: 0, truncated: false } as never)
    const mapped = {
      ...def, key: 'device_management',
      controls: [{ framework: 'soc2', id: 'CC6.1', status: 'proposed', confidence: 'low', rationale: 'Device events.', limits: ['Not a roster.'] },
                 { framework: 'iso27001_2022', id: '5.16', status: 'proposed', confidence: 'medium', rationale: 'Account events.', limits: [] }],
      not_mapped: [{ framework: 'sox_itgc', reason: 'Device enrollment relates only weakly to access to in-scope systems.' }], mapping_status: 'proposed',
    } as ComplianceReportDef
    renderWithClient(<ComplianceReportDetail def={mapped} environment="dev" onBack={() => {}} />)
    expect(await screen.findByLabelText('5.16, Partly related')).toBeTruthy()
    expect(screen.getByLabelText('CC6.1, Loosely related')).toBeTruthy()
    expect(screen.getByTestId('mapping-sox_itgc').textContent).toContain('Not mapped. Device enrollment relates only weakly')
    expect((await screen.findByTestId('report-disclaimer')).textContent).toBe(FRAMEWORKS.texts.disclaimer)
    fireEvent.click(screen.getByText('About these groupings'))
    expect(screen.getByText(FRAMEWORKS.frameworks[2].note[2])).toBeTruthy()          // the identifier sentence, in the disclosure
  })

  it('has a "How this report was produced" section with the counts and the Selection details disclosure, and the scope badge', async () => {
    vi.mocked(runReport).mockResolvedValue({ rows: [row], total: 1, truncated: false } as never)
    renderWithClient(<ComplianceReportDetail def={def} environment="dev" onBack={() => {}} />)
    const section = await screen.findByTestId('report-sheet')
    await waitFor(() => expect(section.textContent).toContain('Published between 2026-09-17 00:00:00.000'))
    expect(section.textContent).toContain('Days the archive read: 90 of 91 days.')
    expect(section.textContent).toContain('2 read through the API, 1 imported from a System Log CSV')
    expect(screen.getByText('Selection details')).toBeTruthy()
    expect(screen.getAllByTestId('scope-badge').map(b => b.textContent).every(t => t?.includes('Archive keeps: curated events'))).toBe(true)
    expect(screen.getAllByTestId('scope-badge').length).toBe(2)             // the page header and the sheet
    expect(fetchReportSheet).toHaveBeenCalledWith('dev', 'mfa', expect.any(String), expect.any(String), 1000)
  })

  it('the zip button downloads the report with its sheet', async () => {
    vi.mocked(runReport).mockResolvedValue({ rows: [row], total: 1, truncated: false } as never)
    const blob = new Blob(['z'])
    vi.mocked(fetchReportZip).mockResolvedValue({ blob, rows: 1 })
    renderWithClient(<ComplianceReportDetail def={def} environment="dev" onBack={() => {}} />)
    await screen.findByText('alice')
    const btn = await screen.findByRole('button', { name: 'Export CSV and sheet (zip)' })
    await waitFor(() => expect((btn as HTMLButtonElement).disabled).toBe(false))
    expect(btn.getAttribute('title')).toMatch(/^Every event from \d{4}-\d\d-\d\d to \d{4}-\d\d-\d\d \(UTC\), with how the listing was produced\. The table filters are not applied\.$/)
    fireEvent.click(btn)
    await waitFor(() => expect(downloadBlob).toHaveBeenCalledWith(expect.stringMatching(/^opa-report-mfa-.*\.zip$/), blob))
  })

  it('the Markdown export carries the sheet as a section', async () => {
    vi.mocked(runReport).mockResolvedValue({ rows: [row], total: 1, truncated: false } as never)
    renderWithClient(<ComplianceReportDetail def={def} environment="dev" onBack={() => {}} />)
    await screen.findByText('alice')
    await screen.findByTestId('report-sheet')
    await waitFor(() => expect(screen.getByTestId('report-sheet').textContent).toContain('Published between'))
    fireEvent.click(screen.getByRole('button', { name: /Markdown/ }))
    const [sections] = vi.mocked(exportSections).mock.calls[0]
    expect(sections.map(x => x.title)).toEqual(['MFA', 'How this report was produced'])
    expect(sections[1].rows.some(r => r.Item === 'Statement' && r.Detail.includes('does not state that the listing is complete'))).toBe(true)
  })

  it('shows the methodology under "How this is calculated" and the known limits in view', () => {
    vi.mocked(runReport).mockResolvedValue({ rows: [], total: 0, truncated: false } as never)
    const mapped = {
      ...def, controls: [{ framework: 'soc2', id: 'CC6.1', status: 'proposed' }], mapping_status: 'proposed',
      methodology: 'What it shows: MFA events.', known_limits: ['Revocations are not part of this report.', 'Second limit.'],
    } as ComplianceReportDef
    renderWithClient(<ComplianceReportDetail def={mapped} environment="dev" onBack={() => {}} />)
    expect(screen.getByText('How this is calculated')).toBeTruthy()
    expect(screen.getByText('What it shows: MFA events.')).toBeTruthy()
    expect(screen.getByText('Known limits')).toBeTruthy()
    expect(screen.getByText('Revocations are not part of this report.')).toBeTruthy()
    expect(screen.getByText('Second limit.')).toBeTruthy()
  })

  it('shows no mapping block when an older server sends no controls', () => {
    vi.mocked(runReport).mockResolvedValue({ rows: [], total: 0, truncated: false } as never)
    renderWithClient(<ComplianceReportDetail def={def} environment="dev" onBack={() => {}} />)
    expect(screen.queryByTestId('mapped-controls')).toBeNull()
  })

  describe('exports (5.53.0)', () => {
    it('CSV downloads the server file for the date range on screen, not the rows on screen', async () => {
      vi.mocked(runReport).mockResolvedValue({ rows: [row], total: 1, truncated: false } as never)
      const blob = new Blob(['x'])
      vi.mocked(fetchReportCsv).mockResolvedValue({ blob, rows: 1 })
      renderWithClient(<ComplianceReportDetail def={def} environment="dev" onBack={() => {}} />)
      await screen.findByText('alice')
      fireEvent.change(screen.getByLabelText('From (UTC day)'), { target: { value: '2026-01-05' } })
      fireEvent.change(screen.getByLabelText('To (UTC day, inclusive)'), { target: { value: '2026-02-06' } })
      const btn = await screen.findByRole('button', { name: 'Export CSV (whole range)' })
      await waitFor(() => expect((btn as HTMLButtonElement).disabled).toBe(false))
      expect(btn.getAttribute('title')).toContain('every event from 2026-01-05 to 2026-02-06 (UTC)')
      fireEvent.click(btn)
      await waitFor(() => expect(downloadBlob).toHaveBeenCalledWith('opa-report-mfa-2026-01-05-to-2026-02-06.csv', blob))
      expect(fetchReportCsv).toHaveBeenCalledWith('dev', 'mfa', '2026-01-05', '2026-02-06')
    })

    it('a failed CSV export is an error, and nothing is saved', async () => {
      vi.mocked(runReport).mockResolvedValue({ rows: [row], total: 1, truncated: false } as never)
      vi.mocked(fetchReportCsv).mockRejectedValue(new Error('The end date is in the future (dates are UTC)'))
      renderWithClient(<ComplianceReportDetail def={def} environment="dev" onBack={() => {}} />)
      await screen.findByText('alice')
      fireEvent.click(await screen.findByRole('button', { name: 'Export CSV (whole range)' }))
      await waitFor(() => expect(toastSpy).toHaveBeenCalledWith(expect.objectContaining({
        title: 'Could not export "MFA"', description: 'The end date is in the future (dates are UTC)', variant: 'error',
      })))
      expect(downloadBlob).not.toHaveBeenCalled()
    })

    it('CSV is blocked, with the reason, while the date range is invalid', async () => {
      vi.mocked(runReport).mockResolvedValue({ rows: [row], total: 1, truncated: false } as never)
      renderWithClient(<ComplianceReportDetail def={def} environment="dev" onBack={() => {}} />)
      await screen.findByText('alice')
      fireEvent.change(screen.getByLabelText('From (UTC day)'), { target: { value: '2999-01-01' } })
      const btn = (await screen.findByRole('button', { name: 'Export CSV (whole range)' })) as HTMLButtonElement
      expect(btn.disabled).toBe(true)
      expect(btn.getAttribute('title')).toBe('Fix the date range first')
    })

    it('a capped list says so: the CSV has every event, the Markdown only the rows on screen, in the file too', async () => {
      vi.mocked(runReport).mockResolvedValue({ rows: [row], total: 4812, truncated: true } as never)
      renderWithClient(<ComplianceReportDetail def={def} environment="dev" onBack={() => {}} />)
      await screen.findByText('alice')
      expect(screen.getAllByText(/The CSV export above has every event in the range/).length).toBe(1)
      expect(screen.getByRole('note').textContent).toContain('Markdown has only the newest 1 of 4,812 events on screen. The CSV has every event in the range.')
      fireEvent.click(screen.getByRole('button', { name: /Markdown/ }))
      expect(exportSections).toHaveBeenCalledTimes(1)
      const [sections, format] = vi.mocked(exportSections).mock.calls[0]
      expect(format).toBe('md')
      expect(sections[0].title).toBe('MFA (newest 1 of 4,812 events in the range)')
    })

    it('no capped-list CSV path is left: the page never writes a CSV from its own rows', async () => {
      vi.mocked(runReport).mockResolvedValue({ rows: [row], total: 4812, truncated: true } as never)
      renderWithClient(<ComplianceReportDetail def={def} environment="dev" onBack={() => {}} />)
      await screen.findByText('alice')
      for (const call of vi.mocked(exportSections).mock.calls) expect(call[1]).not.toBe('csv')
      expect(toastSpy).not.toHaveBeenCalledWith(expect.objectContaining({ title: expect.stringContaining('incomplete') }))
    })
  })
})
