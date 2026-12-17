/** 5.71.0: the Framework groupings view. Synthetic data only. */
import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, fetchEnvironments, fetchFrameworks, fetchGroupings, fetchGroupingsFile } from '../api/client'
import { expectNoAxeViolations } from '../test/axe'
import { FRAMEWORKS } from '../test/frameworksFixtures'
import { renderWithClient } from '../test/renderWithClient'
import type { FrameworkGroupings as Groupings } from '../types'
import { downloadBlob } from '../utils/export'
import { FrameworkGroupings } from './FrameworkGroupings'

vi.mock('../api/client', async importOriginal => ({ ...(await importOriginal<typeof import('../api/client')>()), fetchEnvironments: vi.fn(), fetchFrameworks: vi.fn(), fetchGroupings: vi.fn(), fetchGroupingsFile: vi.fn() }))
vi.mock('../utils/export', () => ({ downloadBlob: vi.fn() }))
const toastSpy = vi.fn()
vi.mock('../hooks/useToast', () => ({ toast: (m: unknown) => toastSpy(m) }))

const T = FRAMEWORKS.texts
const SCOPE = { kind: 'curated' as const, text: 'Archive keeps: curated events', description: "The event types OCW's reports and Change history use, sealed and never pruned. Other Okta events, such as sign-on to individual apps and account lockouts, are not kept." }

function groupings(framework: 'soc2' | 'iso27001_2022' | 'sox_itgc', over: Partial<Groupings> = {}): Groupings {
  const sox = framework === 'sox_itgc'
  return {
    framework: { id: framework, name: 'N', short: 'S', item_word: sox ? 'objective' : 'control', cite: '{id}' },
    period: { start: '2026-09-17', end: '2026-12-16' }, has_coverage: true, scope: SCOPE, data_as_of: '2026-12-16T02:00:00.000Z', coverage: { sentence: 'Days the archive read: 88 of 91 days.', gap_days: 3, before_the_archive_began_days: 0, after_data_as_of_days: 0, data_as_of: '2026-12-16T02:00:00.000Z', text: 'Days the archive read: 88 of 91 days. Gap days: 3. Data as of 2026-12-16 02:00:00 UTC.' }, label: T.label, disclaimer: T.disclaimer,
    notes: FRAMEWORKS.frameworks.find(f => f.id === framework)!.note, repeat_note: T.repeat_note, zero_rows: T.zero_rows, no_report: T.no_report, objective_prefix: T.sox_objective_prefix,
    archive: { events: 1200, sealed_when_read: 1100, sealed_later: 50, not_sealed: 50 },
    areas: sox ? [
      { id: 'APD', name: 'Access to programs and data', items: [
        { id: 'APD-2', cite: 'SOX ITGC APD-2', label: 'Access is removed or reduced promptly', display_label: `${T.sox_objective_prefix} Access is removed or reduced promptly`, area: 'APD', area_name: 'Access to programs and data',
          reports: [{ key: 'provisioning', label: 'Provisioning', relation: 'Partly related', confidence: 'medium', rows: 12, rationale: 'Deactivation events.', limits: ['Okta accounts only.'], known_limits: [] },
                    { key: 'role_group_changes', label: 'Role/Group Changes', relation: 'Partly related', confidence: 'medium', rows: 0, rationale: 'Adds and removes.', limits: [], known_limits: [] }], evidence: [], no_report: null },
        { id: 'APD-4', cite: 'SOX ITGC APD-4', label: 'Access is reviewed at set intervals', display_label: `${T.sox_objective_prefix} Access is reviewed at set intervals`, area: 'APD', area_name: 'Access to programs and data', reports: [], evidence: [], no_report: 'OCW does not record access reviews or their sign-off.' },
      ] },
    ] : [
      { id: '8', name: 'Annex A, section 8', items: [
        { id: '8.15', cite: 'ISO/IEC 27001:2022, Annex A, 8.15', label: 'The archive itself', display_label: 'The archive itself', area: '8', area_name: 'Annex A, section 8', reports: [], no_report: null,
          evidence: [{ source: 'archive', title: 'The archive as a whole', rows: 1200, text: 'unused', relation: 'Partly related', confidence: 'medium', rationale: 'The archive keeps a copy.', limits: ['The chain is unkeyed.'] }] },
        { id: '8.9', cite: 'ISO/IEC 27001:2022, Annex A, 8.9', label: 'Logged changes', display_label: 'Logged changes', area: '8', area_name: 'Annex A, section 8', reports: [],
          evidence: [{ source: 'change_history', title: 'Change history', rows: 7, text: 'Changes seen in period: 7', relation: 'Loosely to partly related', confidence: 'low_medium', rationale: 'Sealed snapshots.', limits: ['Okta policies only.'] }], no_report: null },
      ] },
    ],
    not_mapped: [{ key: 'device_management', label: 'Device Management', reason: 'A reason.', rows: 3 }], not_mapped_heading: sox ? 'Reports with no proposed SOX objective' : 'Reports with no proposed ISO control',
    catalogue_version: '5.71.0-1', ...over,
  }
}

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(fetchEnvironments).mockResolvedValue({ environments: [], active: 'dev', active_id: 'e1' })
  vi.mocked(fetchFrameworks).mockResolvedValue(FRAMEWORKS)
})

const show = (framework: 'soc2' | 'iso27001_2022' | 'sox_itgc' = 'sox_itgc', props: Record<string, unknown> = {}) =>
  renderWithClient(<FrameworkGroupings framework={framework} initialRange={{ from: '2026-09-17', to: '2026-12-16' }} onChange={() => {}} {...props} />)

describe('FrameworkGroupings', () => {
  it('shows the label, the disclaimer and the framework note first, then the areas, items and tables in order', async () => {
    vi.mocked(fetchGroupings).mockResolvedValue(groupings('sox_itgc'))
    show('sox_itgc')
    const notes = await screen.findByTestId('grouping-notes')
    expect(notes.textContent).toContain(T.label)
    expect(notes.textContent).toContain(T.disclaimer)
    for (const p of FRAMEWORKS.frameworks[2].note) expect(notes.textContent).toContain(p)
    expect(fetchGroupings).toHaveBeenCalledWith('dev', 'sox_itgc', '2026-09-17', '2026-12-16')
    const h2 = await screen.findByRole('heading', { level: 2, name: 'Access to programs and data' })
    expect(h2).toBeTruthy()
    const h3 = screen.getAllByRole('heading', { level: 3 }).map(h => h.textContent)
    expect(h3[0]).toBe('SOX ITGC APD-2: Objective (this project\'s wording): Access is removed or reduced promptly')
    const table = screen.getByRole('table', { name: 'Reports under SOX ITGC APD-2' })
    expect(within(table).getAllByRole('columnheader').map(c => c.textContent)).toEqual(['Report', 'Relation', 'Rows in period', 'Why it relates'])
    expect(within(table).getByText('Provisioning')).toBeTruthy()
    expect(screen.getByRole('heading', { level: 4, name: 'What OCW cannot show' }) ).toBeTruthy()
    expect(screen.getByText(/Provisioning: Okta accounts only\./)).toBeTruthy()
    expect(screen.getByText(T.repeat_note)).toBeTruthy()
  })

  it('an item with no report says so and why; a report with zero rows says to check the coverage statement; reports with no proposal are listed with their reasons', async () => {
    vi.mocked(fetchGroupings).mockResolvedValue(groupings('sox_itgc'))
    show('sox_itgc')
    await screen.findByRole('heading', { level: 2, name: 'Access to programs and data' })
    expect(screen.getByText(`${T.no_report} OCW does not record access reviews or their sign-off.`)).toBeTruthy()      // the short sentence, then the item's own reason
    expect(screen.getAllByText(T.zero_rows).length).toBe(1)
    expect(screen.getByRole('heading', { level: 2, name: 'Reports with no proposed SOX objective' })).toBeTruthy()
    expect(screen.getByText(/A reason\./)).toBeTruthy()
  })

  it('the archive and Change history items show their numbers in words, and never a total across items, a percentage, a tick or a status colour', async () => {
    vi.mocked(fetchGroupings).mockResolvedValue(groupings('iso27001_2022'))
    const { container } = show('iso27001_2022')
    await screen.findByText('The archive as a whole')
    expect(screen.getByText('Events stored in the period: 1,200. Sealed when read: 1,100. Sealed later: 50. Not sealed: 50.')).toBeTruthy()
    expect(screen.getByText('Changes seen in period: 7')).toBeTruthy()
    const text = container.textContent ?? ''
    expect(text).not.toMatch(/%|[✓✔✗✘✕]|\bcovered\b|not covered/i)
    expect(container.innerHTML).not.toMatch(/text-win|text-loss|bg-win|bg-loss|text-warn|bg-warn/)
    expect(text).not.toMatch(/\btotal\b/i)
  })

  it('the framework picker is a radio group named Framework, and a choice goes to the address', async () => {
    vi.mocked(fetchGroupings).mockResolvedValue(groupings('sox_itgc'))
    const onChange = vi.fn()
    show('sox_itgc', { onChange })
    const group = await screen.findByRole('group', { name: 'Framework' })
    expect(within(group).getAllByRole('radio').map(r => (r as HTMLInputElement).labels?.[0]?.textContent?.trim())).toEqual(['SOC 2', 'ISO/IEC 27001:2022', 'SOX ITGC'])
    fireEvent.click(within(group).getByRole('radio', { name: 'ISO/IEC 27001:2022' }))
    expect(onChange).toHaveBeenCalledWith('iso27001_2022', { from: '2026-09-17', to: '2026-12-16' })
  })

  it('the scope badge says what the archive keeps', async () => {
    vi.mocked(fetchGroupings).mockResolvedValue(groupings('sox_itgc'))
    show('sox_itgc')
    expect((await screen.findByTestId('scope-badge')).textContent).toContain('Archive keeps: curated events')
  })

  it('no coverage, a failed read and a missing environment each say so', async () => {
    vi.mocked(fetchGroupings).mockResolvedValue(groupings('sox_itgc', { has_coverage: false, areas: [] }))
    show('sox_itgc')
    expect(await screen.findByText('The archive holds no events for this period. Groupings appear after a sync covers it.')).toBeTruthy()
  })

  it('under the scope badge it shows the coverage statement the disclaimer points at', async () => {
    vi.mocked(fetchGroupings).mockResolvedValue(groupings('sox_itgc'))
    show('sox_itgc')
    const line = await screen.findByTestId('grouping-coverage')
    expect(line.textContent).toBe('Coverage statement. Days the archive read: 88 of 91 days. Gap days: 3. Data as of 2026-12-16 02:00:00 UTC.')
  })

  it('a busy answer (429) is tried again after 1, 2 and 4 seconds with "Busy, trying again" on screen, then the groupings show', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      vi.mocked(fetchGroupings).mockRejectedValueOnce(new ApiError('busy', 429)).mockRejectedValueOnce(new ApiError('busy', 429)).mockRejectedValueOnce(new ApiError('busy', 429))
        .mockResolvedValue(groupings('sox_itgc'))
      show('sox_itgc')
      expect(await screen.findByText('Busy, trying again…')).toBeTruthy()
      expect(fetchGroupings).toHaveBeenCalledTimes(1)
      await vi.advanceTimersByTimeAsync(1000)
      expect(fetchGroupings).toHaveBeenCalledTimes(2)
      await vi.advanceTimersByTimeAsync(2000)
      expect(fetchGroupings).toHaveBeenCalledTimes(3)
      expect(screen.queryByText('Could not load the groupings')).toBeNull()
      await vi.advanceTimersByTimeAsync(4000)
      expect(fetchGroupings).toHaveBeenCalledTimes(4)
      expect(await screen.findByTestId('grouping-coverage')).toBeTruthy()
    } finally { vi.useRealTimers() }
  })

  it('after three busy retries the error shows, with Try again', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      vi.mocked(fetchGroupings).mockRejectedValue(new ApiError('The server is busy.', 429))
      show('sox_itgc')
      await vi.advanceTimersByTimeAsync(8000)
      expect(fetchGroupings).toHaveBeenCalledTimes(4)
      expect(await screen.findByText('Could not load the groupings')).toBeTruthy()
    } finally { vi.useRealTimers() }
  })

  it('the coverage statement adds up: the days before the archive began and after the newest data show only when there are some', async () => {
    vi.mocked(fetchGroupings).mockResolvedValue(groupings('sox_itgc', { coverage: { sentence: 'Days the archive read: 89 of 91 days.', gap_days: 0, before_the_archive_began_days: 1, after_data_as_of_days: 1, data_as_of: '2026-12-17T12:00:00.000Z',
      text: 'Days the archive read: 89 of 91 days. Gap days: 0. Before the archive began: 1. After the newest data: 1. Data as of 2026-12-17 12:00:00 UTC.' } }))
    show('sox_itgc')
    const line = await screen.findByTestId('grouping-coverage')
    expect(line.textContent).toBe('Coverage statement. Days the archive read: 89 of 91 days. Gap days: 0. Before the archive began: 1. After the newest data: 1. Data as of 2026-12-17 12:00:00 UTC.')
  })

  it('Change in Settings is offered only when the page is given a way to open Settings (administrators)', async () => {
    vi.mocked(fetchGroupings).mockResolvedValue(groupings('sox_itgc'))
    const { unmount } = show('sox_itgc')
    await screen.findByTestId('scope-badge')
    expect(screen.queryByRole('button', { name: 'Change in Settings' })).toBeNull()
    unmount()
    const open = vi.fn()
    show('sox_itgc', { onOpenSettings: open })
    fireEvent.click(await screen.findByRole('button', { name: 'Change in Settings' }))
    expect(open).toHaveBeenCalled()
  })

  it('with no coverage the exports are off with the reason, and the icon is information, not a warning', async () => {
    vi.mocked(fetchGroupings).mockResolvedValue(groupings('sox_itgc', { has_coverage: false, areas: [] }))
    const { container } = show('sox_itgc')
    await screen.findByText('The archive holds no events for this period. Groupings appear after a sync covers it.')
    for (const name of ['Export Markdown', 'Export CSV']) {
      const b = screen.getByRole('button', { name }) as HTMLButtonElement
      expect(b.disabled).toBe(true)
      expect(b.title).toBe('No events in this period to export')
    }
    expect(container.querySelector('.lucide-info')).toBeTruthy()
    expect(container.querySelector('.lucide-triangle-alert, .lucide-alert-triangle')).toBeNull()
  })

  it('a narrow screen stacks each report as a short list with its count and reason, instead of a table that scrolls sideways', async () => {
    vi.mocked(fetchGroupings).mockResolvedValue(groupings('sox_itgc'))
    const spy = vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(360)
    try {
      show('sox_itgc')
      const list = await screen.findByRole('list', { name: 'Reports under SOX ITGC APD-2' })
      expect(screen.queryByRole('table', { name: 'Reports under SOX ITGC APD-2' })).toBeNull()
      const first = within(list).getAllByRole('listitem')[0]
      expect(within(first).getByText('Rows in period')).toBeTruthy()
      expect(within(first).getByText('Why it relates')).toBeTruthy()
      expect(first.textContent).toContain('12')
      expect(first.textContent).toContain('Deactivation events.')
    } finally { spy.mockRestore() }
  })

  it('a failed read is an error with Retry', async () => {
    vi.mocked(fetchGroupings).mockRejectedValue(new Error('boom'))
    show('sox_itgc')
    expect(await screen.findByText('boom')).toBeTruthy()
    expect(screen.getByRole('button', { name: /Try again|Retry/ })).toBeTruthy()
  })

  it('without an environment it says to choose one and asks for nothing', async () => {
    vi.mocked(fetchEnvironments).mockResolvedValue({ environments: [], active: null, active_id: null } as never)
    show('sox_itgc')
    expect(await screen.findByText('Choose an environment to see its groupings.')).toBeTruthy()
    expect(fetchGroupings).not.toHaveBeenCalled()
  })

  it('exports go through the server so the file carries the disclaimer, and a failure is an error toast', async () => {
    vi.mocked(fetchGroupings).mockResolvedValue(groupings('sox_itgc'))
    const blob = new Blob(['x'])
    vi.mocked(fetchGroupingsFile).mockResolvedValueOnce(blob).mockRejectedValueOnce(new Error('nope'))
    show('sox_itgc')
    await screen.findByRole('heading', { level: 2, name: 'Access to programs and data' })
    fireEvent.click(await screen.findByRole('button', { name: 'Export Markdown' }))
    await waitFor(() => expect(downloadBlob).toHaveBeenCalledWith('opa-groupings-sox_itgc-2026-09-17-to-2026-12-16.md', blob))
    expect(fetchGroupingsFile).toHaveBeenCalledWith('dev', 'sox_itgc', '2026-09-17', '2026-12-16', 'md')
    fireEvent.click(screen.getByRole('button', { name: 'Export CSV' }))
    await waitFor(() => expect(toastSpy).toHaveBeenCalledWith(expect.objectContaining({ title: 'Could not export the groupings', variant: 'error' })))
  })

  it('has no accessibility violations (ordered headings, tables with scope, a labelled radio group)', async () => {
    vi.mocked(fetchGroupings).mockResolvedValue(groupings('sox_itgc'))
    const { container } = show('sox_itgc')
    await screen.findByRole('heading', { level: 2, name: 'Access to programs and data' })
    await expectNoAxeViolations(container)
    expect(container.querySelectorAll('th[scope="col"]').length).toBeGreaterThan(0)
  })
})
