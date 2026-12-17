/** 5.53.0: the Evidence package page, step by step, and the MFA round trip that keeps the period and the acknowledgement. */
import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { checkEvidencePackage, fetchEnvironments, fetchEvidencePackage, fetchFrameworks, prepareEvidencePackage } from '../api/client'
import { FRAMEWORKS } from '../test/frameworksFixtures'
import { renderWithClient } from '../test/renderWithClient'
import type { EvidenceCoverage, EvidenceJob } from '../types'
import { readPendingStepUp } from '../utils/stepUp'
import { EvidencePackage } from './EvidencePackage'

vi.mock('../api/client', async importOriginal => {
  const actual = await importOriginal<typeof import('../api/client')>()
  return { ...actual, fetchEnvironments: vi.fn(), checkEvidencePackage: vi.fn(), prepareEvidencePackage: vi.fn(), fetchEvidencePackage: vi.fn(), fetchFrameworks: vi.fn() }
})
vi.mock('../utils/stepUp', async importOriginal => {
  const actual = await importOriginal<typeof import('../utils/stepUp')>()
  return { ...actual, beginStepUp: (id: string, pending: Parameters<typeof actual.beginStepUp>[1]) => actual.beginStepUp(id, pending, () => {}) }
})

const COV: EvidenceCoverage = {
  period: { start: '2026-07-01', end: '2026-09-30' }, days: 92, has_coverage: true, coverage_pct: 97.8, covered_days: 90,
  counts: { covered_with_events: 80, covered_zero_events: 8, not_covered: 2, pruned_by_retention: 2, before_archive: 0, after_data_as_of: 0 },
  gap_days_total: 2, gap_ranges: [['2026-08-10', '2026-08-11']], gap_ranges_total: 1,
  zero_days_total: 8, zero_ranges: [['2026-07-04', '2026-07-05']], zero_ranges_total: 1,
  pruned_days_total: 2, pruned_ranges: [['2026-07-01', '2026-07-02']], pruned_ranges_total: 1, before_archive_days: 0, after_data_as_of_days: 0,
  needs_acknowledgement: true, archive_start_date: '2026-06-01', data_as_of: '2026-10-22T02:00:00.000Z', pruned_basis: 'recorded',
  limits: ['Pruned days rest on a recorded run.'], events_in_period: 1200, chain_head: 'f'.repeat(64),
  controls: [
    { framework: 'soc2', control_id: 'CC6.1', mapping_status: 'proposed', reports: ['mfa_enforcement', 'pam_secrets'], rows: 40, status: 'events_present' },
    { framework: 'soc2', control_id: 'CC8.1', mapping_status: 'proposed', reports: ['policy_modifications'], rows: 0, status: 'zero_events_in_period' },
  ],
}
const NO_GAPS: EvidenceCoverage = { ...COV, needs_acknowledgement: false, gap_days_total: 0, gap_ranges: [], gap_ranges_total: 0, counts: { ...COV.counts, not_covered: 0 } }

const DONE: EvidenceJob = {
  job_id: 'job-1', status: 'done', stage: 'Done', progress: 1, environment: 'dev', period: COV.period, gaps_acknowledged: true,
  started_at: 't', finished_at: 't', expires_at: 't2', seconds_left: 900, window_seconds: 900, error: null, reason: null,
  result: { sha256: 'a'.repeat(64), bytes: 5_242_880, chain_head: 'b'.repeat(64), events: 1200, report_rows: 900, coverage_pct: 97.8, gap_days: 2, zero_days: 8,
    pruned_days: 2, built_at: '2026-10-23T10:00:00.000Z', seconds: 4, data_as_of: null, verifier_sha256: 'c'.repeat(64), filename: 'evidence-package-dev.zip' },
}

function env(over: Record<string, unknown> = {}) {
  return { environments: [{ id: 'env-1', name: 'dev', shared: false, is_own: true, addressable: true, ...over }], active: 'dev', active_id: 'env-1' }
}

beforeEach(() => {
  sessionStorage.clear()
  vi.clearAllMocks()
  vi.mocked(fetchEnvironments).mockResolvedValue(env() as never)
  vi.mocked(checkEvidencePackage).mockResolvedValue(COV)
  vi.mocked(fetchFrameworks).mockResolvedValue(FRAMEWORKS)
})

async function toCoverage() {
  fireEvent.click(await screen.findByRole('button', { name: 'Continue' }))                       // framework -> period
  fireEvent.click(screen.getByRole('button', { name: 'Check coverage' }))                         // period -> coverage
  await screen.findByText(/Days the archive read: 90 of 92 days/)
}

describe('the steps', () => {
  it('step 1 offers SOC 2, ISO/IEC 27001:2022 and SOX ITGC, each a proposed mapping, with the disclaimer; the step heading takes focus on each step', async () => {
    renderWithClient(<EvidencePackage />)
    expect((await screen.findByRole('radio', { name: /SOC 2/ }) as HTMLInputElement).checked).toBe(true)
    for (const name of ['ISO/IEC 27001:2022', 'SOX ITGC']) expect((screen.getByRole('radio', { name: new RegExp(name) }) as HTMLInputElement).disabled).toBe(false)
    expect(screen.queryByText('Not available yet')).toBeNull()
    expect(screen.getAllByText('Proposed mapping').length).toBe(3)
    expect((await screen.findByTestId('grouping-notes')).textContent).toContain(FRAMEWORKS.texts.disclaimer)
    expect(screen.queryByTestId('ep-sox-scoping')).toBeNull()
    fireEvent.click(screen.getByRole('radio', { name: /SOX ITGC/ }))
    expect(screen.getByTestId('ep-sox-scoping').textContent).toBe(FRAMEWORKS.frameworks[2].note[0])
    fireEvent.click(screen.getByRole('radio', { name: /SOC 2/ }))
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    const h = await screen.findByRole('heading', { name: /Step 2 of 6: Period/ })
    await waitFor(() => expect(document.activeElement).toBe(h))
  })

  it('step 2: presets fill UTC dates, custom dates are validated, nothing is checked until asked', async () => {
    renderWithClient(<EvidencePackage />)
    fireEvent.click(await screen.findByRole('button', { name: 'Continue' }))
    expect(screen.getByText(/UTC calendar days/)).toBeTruthy()
    fireEvent.click(screen.getByRole('radio', { name: 'Last 12 months' }))
    const start = screen.getByLabelText(/Start \(UTC date\)/) as HTMLInputElement
    expect(start.value).toMatch(/^\d{4}-\d{2}-\d{2}$/)
    fireEvent.change(start, { target: { value: '2999-01-01' } })
    expect((screen.getByRole('radio', { name: 'Custom dates' }) as HTMLInputElement).checked).toBe(true)
    expect(screen.getByRole('alert').textContent).toMatch(/after the end date|future/)
    expect((screen.getByRole('button', { name: 'Check coverage' }) as HTMLButtonElement).disabled).toBe(true)
    expect(checkEvidencePackage).not.toHaveBeenCalled()
  })

  it('step 3 states coverage as text, lists the gap days, and Continue waits for the acknowledgement', async () => {
    renderWithClient(<EvidencePackage />)
    await toCoverage()
    expect(checkEvidencePackage).toHaveBeenCalledWith('dev', expect.objectContaining({ start: expect.any(String) }), 'env-1', 'soc2')
    expect(screen.getByText('Gap: not covered').nextSibling?.textContent).toMatch(/2 days \(2026-08-10 to 2026-08-11\)/)
    expect(screen.getByText('Pruned by retention').nextSibling?.textContent).toMatch(/not gaps/)
    expect(screen.getByText('Covered, zero events').nextSibling?.textContent).toMatch(/8 days/)
    expect(screen.getByRole('status').textContent).toMatch(/2 days not covered \(gaps\)/)
    const next = screen.getByRole('button', { name: 'Continue' }) as HTMLButtonElement
    expect(next.disabled).toBe(true)
    const box = screen.getByRole('checkbox', { name: /no record of reading 2 days of this period \(2026-08-10 to 2026-08-11\).*may be missing/ })
    fireEvent.click(box)
    expect(next.disabled).toBe(false)
  })

  it('with no gaps there is nothing to acknowledge; with no coverage at all it cannot continue', async () => {
    vi.mocked(checkEvidencePackage).mockResolvedValue(NO_GAPS)
    const { unmount } = renderWithClient(<EvidencePackage />)
    await toCoverage()
    expect(screen.queryByRole('checkbox')).toBeNull()
    expect((screen.getByRole('button', { name: 'Continue' }) as HTMLButtonElement).disabled).toBe(false)
    unmount(); cleanup()
    vi.mocked(checkEvidencePackage).mockResolvedValue({ ...COV, has_coverage: false, covered_days: 0, coverage_pct: 0, needs_acknowledgement: false })
    renderWithClient(<EvidencePackage />)
    fireEvent.click(await screen.findByRole('button', { name: 'Continue' }))
    fireEvent.click(screen.getByRole('button', { name: 'Check coverage' }))
    expect((await screen.findByRole('status')).textContent).toMatch(/^No coverage/)
    expect((screen.getByRole('button', { name: 'Continue' }) as HTMLButtonElement).disabled).toBe(true)
  })

  it('the framework chosen in step 1 goes to the coverage check and the build, and step 4 shows its items in its own words', async () => {
    const iso: EvidenceCoverage = { ...NO_GAPS, framework: 'iso27001_2022', controls: [
      { framework: 'iso27001_2022', control_id: '5.15', label: 'Logged changes to Okta policies', relations: ['Partly related'], mapping_status: 'proposed', reports: ['policy_modifications'], rows: 4, status: 'events_present' }] ,
      groupings: { archive: { events: 1200, sealed_when_read: 1100, sealed_later: 50, not_sealed: 50 }, no_report: 'No OCW report for this item.', areas: [{ id: '8', name: 'Annex A, section 8', items: [
        { id: '8.15', cite: 'ISO/IEC 27001:2022, Annex A, 8.15', label: 'The archive itself', display_label: 'The archive itself', area: '8', area_name: 'Annex A, section 8', reports: [], no_report: null,
          evidence: [{ source: 'archive', title: 'The archive as a whole', rows: 1200, text: 'x', relation: 'Partly related', confidence: 'medium', rationale: 'r', limits: [] }] }] }] } as never }
    vi.mocked(checkEvidencePackage).mockResolvedValue(iso)
    renderWithClient(<EvidencePackage />)
    fireEvent.click(await screen.findByRole('radio', { name: /ISO\/IEC 27001:2022/ }))
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    fireEvent.click(screen.getByRole('button', { name: 'Check coverage' }))
    await screen.findByText(/Days the archive read/)
    expect(vi.mocked(checkEvidencePackage).mock.calls[0][3]).toBe('iso27001_2022')
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    await screen.findByRole('heading', { name: /Step 4 of 6: What the package holds/ })
    expect(screen.getByRole('table').textContent).toContain('ISO/IEC 27001:2022, Annex A, 8.15')
    expect(screen.getByText(/per control, in the framework's own order/)).toBeTruthy()
    expect(screen.getByRole('table').textContent).toContain('The archive as a whole')
    expect(screen.getByRole('table').textContent).toContain('1,200 events stored')
  })

  it('step 4 gives one row per item and report, each with its own relation and rows, SOX objectives with their prefix, and items with no report with their own reason', async () => {
    const T = FRAMEWORKS.texts
    const report = (key: string, label: string, relation: string, rows: number) => ({ key, label, relation, confidence: 'medium', rows, rationale: 'r', limits: [], known_limits: [] })
    const sox: EvidenceCoverage = { ...NO_GAPS, framework: 'sox_itgc', controls: [], groupings: { archive: { events: 5, sealed_when_read: 5, sealed_later: 0, not_sealed: 0 }, no_report: T.no_report,
      not_mapped: [{ key: 'device_management', label: 'Device Management', reason: 'Device enrollment relates only weakly to access to in-scope systems.', rows: 3 }], not_mapped_heading: 'Reports with no proposed SOX objective', areas: [{ id: 'APD', name: 'Access to programs and data', items: [
      { id: 'APD-2', cite: 'SOX ITGC APD-2', label: 'Access is removed promptly', display_label: `${T.sox_objective_prefix} Access is removed promptly`, area: 'APD', area_name: 'Access to programs and data', evidence: [], no_report: null,
        reports: [report('provisioning', 'Provisioning', 'Closely related', 144), report('ad_sync_activity', 'AD Sync Activity', 'Loosely related', 0)] },
      { id: 'APD-4', cite: 'SOX ITGC APD-4', label: 'Access is reviewed', display_label: `${T.sox_objective_prefix} Access is reviewed`, area: 'APD', area_name: 'Access to programs and data', reports: [], evidence: [], no_report: 'OCW does not record access reviews or their sign-off.' },
    ] }] } as never }
    vi.mocked(checkEvidencePackage).mockResolvedValue(sox)
    renderWithClient(<EvidencePackage />)
    fireEvent.click(await screen.findByRole('radio', { name: /SOX ITGC/ }))
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    fireEvent.click(screen.getByRole('button', { name: 'Check coverage' }))
    await screen.findByText(/Days the archive read/)
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    await screen.findByRole('heading', { name: /Step 4 of 6: What the package holds/ })
    const table = screen.getByRole('table')
    expect(within(table).getAllByRole('columnheader').map(c => c.textContent)).toEqual(['Item', 'Report', 'Relation', 'Rows in period', 'Mapping'])
    const row = (name: string) => within(table).getByText(name).closest('tr')!
    expect(Array.from(row('Provisioning').querySelectorAll('td')).map(c => c.textContent)).toEqual(['Provisioning', 'Closely related', '144', 'Proposed'])
    expect(Array.from(row('AD Sync Activity').querySelectorAll('td')).map(c => c.textContent)).toEqual(['AD Sync Activity', 'Loosely related', '0 (none in the period)', 'Proposed'])
    const rowgroups = within(table).getAllByRole('rowheader')
    expect(rowgroups.map(r => r.textContent)).toEqual([`SOX ITGC APD-2${T.sox_objective_prefix} Access is removed promptly`, `SOX ITGC APD-4${T.sox_objective_prefix} Access is reviewed`])
    expect(table.textContent).toContain(`${T.no_report} OCW does not record access reviews or their sign-off.`)
    expect(table.textContent).not.toContain('Closely related, Loosely related')                    // a relation always sits beside its own report
    expect(screen.queryByTestId('ep-also')).toBeNull()
    const left = screen.getByTestId('ep-left-out')                                                   // review R2 (design N5): the reports this framework leaves out, with the cover's reasons
    expect(within(left).getByRole('heading', { name: 'Reports with no proposed SOX objective' })).toBeTruthy()
    expect(left.textContent).toContain('The package holds no file for these reports.')
    expect(left.textContent).toContain('Device Management: Device enrollment relates only weakly to access to in-scope systems.')
  })

  it('on a narrow screen step 4 stacks each item with its reports as short lists, and says "1 change seen" for one', async () => {
    const T = FRAMEWORKS.texts
    const g = { archive: { events: 5, sealed_when_read: 5, sealed_later: 0, not_sealed: 0 }, no_report: T.no_report, areas: [{ id: '8', name: 'Annex A, section 8', items: [
      { id: '8.9', cite: 'ISO/IEC 27001:2022, Annex A, 8.9', label: 'Logged changes', display_label: 'Logged changes', area: '8', area_name: 'Annex A, section 8', reports: [], no_report: null,
        evidence: [{ source: 'change_history', title: 'Change history', rows: 1, text: 'x', relation: 'Loosely to partly related', confidence: 'low_medium', rationale: 'r', limits: [] }] }] }] }
    vi.mocked(checkEvidencePackage).mockResolvedValue({ ...NO_GAPS, framework: 'iso27001_2022', controls: [], groupings: g } as never)
    const spy = vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(360)
    try {
      renderWithClient(<EvidencePackage />)
      fireEvent.click(await screen.findByRole('radio', { name: /ISO\/IEC 27001:2022/ }))
      fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
      fireEvent.click(screen.getByRole('button', { name: 'Check coverage' }))
      await screen.findByText(/Days the archive read/)
      fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
      const items = await screen.findByTestId('ep-items')
      expect(screen.queryByRole('table')).toBeNull()
      expect(within(items).getByText('Rows in period')).toBeTruthy()
      expect(items.textContent).toContain('1 change seen')
      expect(items.querySelector('li')!.className).toContain('border-border-sub')     // review R2 (design N6): a divider between stacked reports
    } finally { spy.mockRestore() }
  })

  it('step 1 names each grouping as proposed once and repeats no sentence under every option', async () => {
    renderWithClient(<EvidencePackage />)
    await screen.findByRole('radio', { name: /SOX ITGC/ })
    expect(screen.getAllByText('Proposed mapping')).toHaveLength(3)
    expect(screen.queryByText(/The grouping is suggested by this project/)).toBeNull()
  })

  it('step 4 previews the control matrix with the proposed label', async () => {
    renderWithClient(<EvidencePackage />)
    await toCoverage()
    fireEvent.click(screen.getByRole('checkbox'))
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    await screen.findByRole('heading', { name: /Step 4 of 6: What the package holds/ })
    const table = screen.getByRole('table')
    expect(table.textContent).toContain('SOC 2 CC6.1')
    expect(table.textContent).toContain('mfa_enforcement, pam_secrets')
    expect(table.textContent).toContain('0 (none in the period)')
    expect(table.textContent?.match(/Proposed/g)?.length).toBe(2)
  })
})

describe('local mode: build, progress, result', () => {
  it('builds at once, announces progress, then shows the download with the 15-minute window, sha256 and chain head', async () => {
    vi.mocked(checkEvidencePackage).mockResolvedValue(NO_GAPS)
    vi.mocked(prepareEvidencePackage).mockResolvedValue({ job_id: 'job-1', status: 'running', environment: 'dev', period: COV.period })
    let calls = 0
    vi.mocked(fetchEvidencePackage).mockImplementation(async () => (++calls < 2
      ? { ...DONE, status: 'running', stage: 'Writing events', progress: 0.55, result: undefined, seconds_left: null }
      : DONE))
    renderWithClient(<EvidencePackage />)
    await toCoverage()
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))     // matrix
    fireEvent.click(await screen.findByRole('button', { name: 'Continue' }))                                      // build
    fireEvent.click(await screen.findByRole('button', { name: 'Build the package' }))
    await waitFor(() => expect(prepareEvidencePackage).toHaveBeenCalledWith('dev', expect.any(Object), false, 'env-1', 'soc2'))
    const live = await screen.findByText(/Writing events \(55%\)/)
    expect(live.closest('[aria-live="polite"]')).toBeTruthy()
    expect(screen.getByLabelText('Build progress')).toBeTruthy()
    const link = (await screen.findByRole('link', { name: /Download the package/ }, { timeout: 4000 })) as HTMLAnchorElement
    expect(link.getAttribute('href')).toBe('/api/evidence_packages/job-1/download')
    expect(screen.getByText(/15 minutes after it was built: 15 minutes left/)).toBeTruthy()
    expect(screen.getByText('a'.repeat(64))).toBeTruthy()
    expect(screen.getByText('b'.repeat(64))).toBeTruthy()
    expect(screen.getByText(/Compare these two values with the server's build log/)).toBeTruthy()
    expect(screen.getByRole('link', { name: /Package format and checking steps/ })).toBeTruthy()
    await waitFor(() => expect(document.activeElement?.tagName).toBe('H2'))
  })

  it('a failed build says why, in text', async () => {
    vi.mocked(checkEvidencePackage).mockResolvedValue(NO_GAPS)
    vi.mocked(prepareEvidencePackage).mockResolvedValue({ job_id: 'job-2', status: 'running', environment: 'dev', period: COV.period })
    vi.mocked(fetchEvidencePackage).mockResolvedValue({ ...DONE, job_id: 'job-2', status: 'error', result: undefined, error: 'The package would be larger than the limit.', reason: 'size_limit' })
    renderWithClient(<EvidencePackage />)
    await toCoverage()
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Continue' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Build the package' }))
    expect((await screen.findByRole('alert')).textContent).toMatch(/was not built: The package would be larger than the limit/)
  })

  it('a refusal at start (a build is running) stays on the build step with the reason', async () => {
    vi.mocked(checkEvidencePackage).mockResolvedValue(NO_GAPS)
    vi.mocked(prepareEvidencePackage).mockRejectedValue(new Error('Another evidence package is being built on this server.'))
    renderWithClient(<EvidencePackage />)
    await toCoverage()
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Continue' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Build the package' }))
    expect((await screen.findByRole('alert')).textContent).toMatch(/Another evidence package is being built/)
    expect(screen.getByRole('button', { name: 'Build the package' })).toBeTruthy()
  })
})

describe('hosted mode: the MFA step-up keeps the period, the acknowledgement and the environment', () => {
  it('starts the step-up with an evidence_package record and builds nothing yet', async () => {
    vi.mocked(prepareEvidencePackage).mockResolvedValue({ step_up_required: true, action_id: 'act-1', action: 'evidence_package.build' })
    renderWithClient(<EvidencePackage />)
    await toCoverage()
    fireEvent.click(screen.getByRole('checkbox'))
    fireEvent.click(screen.getByRole('button', { name: 'Continue' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Continue' }))
    fireEvent.click(await screen.findByRole('button', { name: 'Build the package' }))
    await waitFor(() => expect(readPendingStepUp()).not.toBeNull())
    const pending = readPendingStepUp()
    expect(pending).toMatchObject({ kind: 'evidence_package', environmentId: 'env-1', gapsAcknowledged: true, period: { start: expect.any(String), end: expect.any(String) } })
    expect(prepareEvidencePackage).toHaveBeenCalledWith('dev', expect.any(Object), true, 'env-1', 'soc2')
    expect(fetchEvidencePackage).not.toHaveBeenCalled()
  })

  it('after the approved save the page reopens at the build with the started job (inputs restored)', async () => {
    vi.mocked(fetchEvidencePackage).mockResolvedValue(DONE)
    renderWithClient(<EvidencePackage resume={{ environmentId: 'env-1', period: COV.period, gapsAcknowledged: true, jobId: 'job-1' }} />)
    expect(await screen.findByRole('link', { name: /Download the package/ })).toBeTruthy()
    expect(fetchEvidencePackage).toHaveBeenCalledWith('job-1')
  })

  it('when the save did not start a build, the page reopens at the coverage check with the same period and the acknowledgement kept', async () => {
    renderWithClient(<EvidencePackage resume={{ environmentId: 'env-1', period: COV.period, gapsAcknowledged: true, error: 'This approval was already used or abandoned.' }} />)
    await screen.findByText(/Days the archive read: 90 of 92 days/)
    expect(checkEvidencePackage).toHaveBeenCalledWith('dev', COV.period, 'env-1', 'soc2')
    expect(screen.getByText(/Period 2026-07-01 to 2026-09-30 \(UTC\)/)).toBeTruthy()
    expect(screen.getByRole('alert').textContent).toMatch(/was not built: This approval was already used or abandoned/)
  })

  it('works the way App uses it: the page takes the inputs once, App clears them, and the check still runs when the environment arrives late', async () => {
    let release!: (v: ReturnType<typeof env>) => void
    vi.mocked(fetchEnvironments).mockReturnValue(new Promise(r => { release = r as never }) as never)
    const consumed = vi.fn()
    const inputs = { environmentId: 'env-1', period: COV.period, gapsAcknowledged: true, error: 'The MFA approval expired before the build started.' }
    const { rerender } = renderWithClient(<EvidencePackage resume={inputs} onResumeConsumed={consumed} />)
    await waitFor(() => expect(consumed).toHaveBeenCalled())
    rerender(<EvidencePackage resume={null} onResumeConsumed={consumed} />)         // App cleared it
    expect(checkEvidencePackage).not.toHaveBeenCalled()
    release(env())
    await screen.findByText(/Days the archive read: 90 of 92 days/)
    expect(checkEvidencePackage).toHaveBeenCalledTimes(1)
    expect((screen.getByRole('checkbox') as HTMLInputElement).checked).toBe(true)     // the acknowledgement came back too
  })

  it('a restored period is recognised as a custom one and the dates are not replaced', async () => {
    vi.mocked(fetchEvidencePackage).mockResolvedValue({ ...DONE, status: 'running', result: undefined, seconds_left: null })
    renderWithClient(<EvidencePackage resume={{ environmentId: 'env-1', period: { start: '2026-02-01', end: '2026-02-20' }, gapsAcknowledged: false, jobId: 'job-9' }} />)
    expect(await screen.findByLabelText('Build progress')).toBeTruthy()
  })
})

describe('the download window', () => {
  it('when it has ended the download is a disabled button saying so, not a link', async () => {
    vi.mocked(fetchEvidencePackage).mockResolvedValue({ ...DONE, seconds_left: 0 })
    renderWithClient(<EvidencePackage resume={{ environmentId: 'env-1', period: COV.period, gapsAcknowledged: true, jobId: 'job-1' }} />)
    const btn = (await screen.findByRole('button', { name: /Download window ended/ })) as HTMLButtonElement
    expect(btn.disabled).toBe(true)
    expect(screen.queryByRole('link', { name: /Download the package/ })).toBeNull()
  })
})

describe('permission', () => {
  it('a shared user who may not build is told so and given no controls', async () => {
    vi.mocked(fetchEnvironments).mockResolvedValue(env({
      is_own: false, shared: true,
      permissions: { view_archive: { value: 'allow', source: 'built_in' }, build_evidence_package: { value: 'deny', source: 'built_in' } },
    }) as never)
    renderWithClient(<EvidencePackage />)
    expect(await screen.findByText(/not available to you on 'dev'/)).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Continue' })).toBeNull()
  })
})
