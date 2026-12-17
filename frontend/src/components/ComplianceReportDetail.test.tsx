/** Review finding 9: an invalid range says so; it does not show the old
 * rows as "loading" forever. */
import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, fetchFrameworks, fetchReportCsv, fetchReportSheet, fetchReportZip, runReport } from '../api/client'
import { FRAMEWORKS, SHEET } from '../test/frameworksFixtures'
import { renderWithClient } from '../test/renderWithClient'
import type { ComplianceReportDef } from '../types'
import { downloadBlob, exportSections } from '../utils/export'
import { ComplianceReportDetail } from './ComplianceReportDetail'

vi.mock('../api/client', async importOriginal => ({ ...(await importOriginal<typeof import('../api/client')>()), runReport: vi.fn(), fetchReportCsv: vi.fn(), fetchFrameworks: vi.fn(), fetchReportSheet: vi.fn(), fetchReportZip: vi.fn() }))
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

  it('shows each id beside its own Relation word, in the framework\'s own item order, the reason a framework is not mapped, and the disclaimer and notes', async () => {
    vi.mocked(runReport).mockResolvedValue({ rows: [], total: 0, truncated: false } as never)
    const mapped = {
      ...def, key: 'device_management',
      controls: [{ framework: 'soc2', id: 'CC6.1', status: 'proposed', confidence: 'low', rationale: 'Device events.', limits: ['Not a roster.'] },
                 { framework: 'iso27001_2022', id: '8.16', status: 'proposed', confidence: 'low', rationale: 'Monitoring.', limits: [] },
                 { framework: 'iso27001_2022', id: '5.16', status: 'proposed', confidence: 'medium', rationale: 'Account events.', limits: [] }],
      not_mapped: [{ framework: 'sox_itgc', reason: 'Device enrollment relates only weakly to access to in-scope systems.' }], mapping_status: 'proposed',
    } as ComplianceReportDef
    renderWithClient(<ComplianceReportDetail def={mapped} environment="dev" onBack={() => {}} />)
    await screen.findByTestId('mapping-iso27001_2022')
    await screen.findByTestId('report-disclaimer')                                                   // the framework data has arrived
    const chips = (id: string) => within(screen.getByTestId(`mapping-${id}`)).getAllByTestId('mapping-chip').map(c => c.textContent)
    expect(chips('iso27001_2022')).toEqual(['5.16·Partly related', '8.16·Loosely related'])      // each id with its own word; the catalogue's order, not the server's
    expect(chips('soc2')).toEqual(['CC6.1·Loosely related'])
    expect(screen.queryByLabelText(/5\.16, /)).toBeNull()                                          // no name that only some readers get
    expect(screen.getByTestId('mapping-sox_itgc').textContent).toContain('Not mapped. Device enrollment relates only weakly')
    expect((await screen.findByTestId('report-disclaimer')).textContent).toBe(FRAMEWORKS.texts.disclaimer)
    fireEvent.click(screen.getByText('About these groupings'))
    expect(screen.getByText(FRAMEWORKS.frameworks[2].note[2])).toBeTruthy()          // the identifier sentence, in the disclosure
  })

  it('a busy answer on the sheet is tried again with "Busy, trying again" and then shows the sheet (review R2, N2)', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      vi.mocked(runReport).mockResolvedValue({ rows: [row], total: 1, truncated: false } as never)
      vi.mocked(fetchReportSheet).mockRejectedValueOnce(new ApiError('busy', 429)).mockResolvedValue(SHEET)
      renderWithClient(<ComplianceReportDetail def={def} environment="dev" onBack={() => {}} />)
      const section = await screen.findByTestId('report-sheet')
      await waitFor(() => expect(section.textContent).toContain('Busy, trying again…'))
      expect(section.textContent).not.toContain('Could not load')
      await vi.advanceTimersByTimeAsync(1000)
      await waitFor(() => expect(section.textContent).toContain('Days the archive read: 89 of 91 days.'))
      expect(fetchReportSheet).toHaveBeenCalledTimes(2)
    } finally { vi.useRealTimers() }
  })

  it('has a "How this report was produced" section with the counts and the Selection details disclosure, and the scope badge', async () => {
    vi.mocked(runReport).mockResolvedValue({ rows: [row], total: 1, truncated: false } as never)
    renderWithClient(<ComplianceReportDetail def={def} environment="dev" onBack={() => {}} />)
    const section = await screen.findByTestId('report-sheet')
    await waitFor(() => expect(section.textContent).toContain('Published between 2026-09-17 00:00:00.000'))
    expect(section.textContent).toContain('Days the archive read: 89 of 91 days. Gap days: 0. Before the archive began: 1. After the newest data: 1. Data as of 2026-12-16 02:00:00 UTC.')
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

  it('has no CC6 badge on the title, puts the date range above the mappings, and "How this report was produced" before the table', async () => {
    vi.mocked(runReport).mockResolvedValue({ rows: [row], total: 1, truncated: false } as never)
    const mapped = { ...def, controls: [{ framework: 'soc2', id: 'CC6.2', status: 'proposed', confidence: 'medium' }], mapping_status: 'proposed' } as ComplianceReportDef
    const { container } = renderWithClient(<ComplianceReportDetail def={mapped} environment="dev" onBack={() => {}} />)
    const sheet = await screen.findByTestId('report-sheet')
    await screen.findByText('alice')
    expect(screen.getByRole('heading', { level: 1 }).textContent).toBe('MFA')
    const after = (a: Element, b: Element) => !!(a.compareDocumentPosition(b) & Node.DOCUMENT_POSITION_FOLLOWING)
    expect(after(screen.getByLabelText('From (UTC day)'), screen.getByTestId('mapped-controls'))).toBe(true)     // review R2 (design N4): the range is set before anything reports on it
    expect(after(screen.getByTestId('mapped-controls'), sheet)).toBe(true)
    expect(after(sheet, container.querySelector('table')!)).toBe(true)
  })

  it('the sheet shows times as UTC text and its sub-headings are third level', async () => {
    vi.mocked(runReport).mockResolvedValue({ rows: [], total: 0, truncated: false } as never)
    renderWithClient(<ComplianceReportDetail def={def} environment="dev" onBack={() => {}} />)
    const section = await screen.findByTestId('report-sheet')
    await waitFor(() => expect(section.textContent).toContain('2026-10-01 00:00:00 UTC to 2026-12-01 00:00:00 UTC'))
    expect(section.textContent).toContain('Data as of 2026-12-16 02:00:00 UTC.')
    expect(section.textContent).not.toContain('2026-10-01T00:00:00.000Z')
    expect(within(section).getAllByRole('heading', { level: 3 }).map(h => h.textContent)).toEqual(['Seals', 'What each column comes from', 'Repeat the count at the source'])
    expect(within(section).queryAllByRole('heading', { level: 4 })).toHaveLength(0)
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

    it('a Markdown file that holds the whole selection says it holds all the rows and that no other filter applies', async () => {
      vi.mocked(runReport).mockResolvedValue({ rows: [row, { ...row, uuid: 'u2', user: 'bob' }, { ...row, uuid: 'u3', user: 'carol' }], total: 3, truncated: false } as never)
      renderWithClient(<ComplianceReportDetail def={def} environment="dev" onBack={() => {}} />)
      await screen.findByText('alice')
      await waitFor(() => expect(screen.getByTestId('report-sheet').textContent).toContain('Published between'))
      fireEvent.click(screen.getByRole('button', { name: /Markdown/ }))
      const [sections] = vi.mocked(exportSections).mock.calls[0]
      const rows = Object.fromEntries(sections[1].rows.map(r => [r.Item, r.Detail]))
      expect(rows.Rows).toBe('3 rows for the period. This file holds all 3 rows.')
      expect(rows.Selection).toContain('No other filter: every outcome, every actor, every target.')
    })

    it('a filtered Markdown file states the filter and the rows it holds, and never says "no other filter", "all N rows" or "the table on screen"', async () => {
      const second = { ...row, uuid: 'u2', user: 'bob' }
      vi.mocked(runReport).mockResolvedValue({ rows: [row, second, { ...row, uuid: 'u3', user: 'carol' }], total: 3, truncated: false } as never)
      renderWithClient(<ComplianceReportDetail def={def} environment="dev" onBack={() => {}} />)
      await screen.findByText('alice')
      await waitFor(() => expect(screen.getByTestId('report-sheet').textContent).toContain('Published between'))
      fireEvent.change(screen.getByLabelText(/^Filter by user/i), { target: { value: 'alice' } })
      await waitFor(() => expect(screen.queryByText('bob')).toBeNull())
      fireEvent.click(screen.getByRole('button', { name: /Markdown/ }))
      const [sections] = vi.mocked(exportSections).mock.calls[0]
      const rows = Object.fromEntries(sections[1].rows.map(r => [r.Item, r.Detail]))
      expect(rows.Rows).toBe('This file holds 1 row: the rows on screen after the table filters. The selection above describes all 3 rows of the period. Use Export CSV and sheet (zip) for every row.')
      expect(rows.Selection).toContain('Table filters on screen, applied to the rows in this file: User: "alice".')
      expect(rows['About the counts']).toBe('The counts below are for all 3 rows of the period, not for this file.')
      const all = JSON.stringify(sections[1].rows)
      expect(all).not.toMatch(/No other filter|holds all|the table on screen|The table on screen/i)
    })

    it('a capped Markdown file says it holds the newest rows on screen, not every row', async () => {
      vi.mocked(fetchReportSheet).mockResolvedValue({ ...SHEET, counts: { ...SHEET.counts, total: 4812 } })
      vi.mocked(runReport).mockResolvedValue({ rows: [row], total: 4812, truncated: true } as never)
      renderWithClient(<ComplianceReportDetail def={def} environment="dev" onBack={() => {}} />)
      await screen.findByText('alice')
      await waitFor(() => expect(screen.getByTestId('report-sheet').textContent).toContain('Published between'))
      fireEvent.click(screen.getByRole('button', { name: /Markdown/ }))
      const [sections] = vi.mocked(exportSections).mock.calls[0]
      const rows = Object.fromEntries(sections[1].rows.map(r => [r.Item, r.Detail]))
      expect(rows.Rows).toContain('This file holds 1 row: the newest rows on screen.')
      expect(rows.Rows).toContain('describes all 4,812 rows of the period')
      expect(rows.Selection).not.toContain('No other filter')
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
