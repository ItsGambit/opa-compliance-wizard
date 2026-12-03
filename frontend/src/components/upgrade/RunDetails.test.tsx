import { render, screen, within, waitFor, fireEvent } from '@testing-library/react'
import { QueryClientProvider } from '@tanstack/react-query'
import { testQueryClient } from '../../test/renderWithClient'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { FAILED_REPLAY } from '../../test/upgradeReportFixture'
import { ApiError } from '../../api/client'
import { RunDetails, RunDetailsBody, RUN_DETAILS_COPY, clockUtc, stepRows } from './RunDetails'
import { openRunDetailsFor, takeRunDetails } from '../../utils/upgradeRequested'

const calls: string[] = []
let answer: (run: string) => Promise<unknown> = () => Promise.resolve(null)
vi.mock('../../api/client', async orig => ({ ...(await orig<typeof import('../../api/client')>()), fetchUpgradeReport: (run: string) => { calls.push(run); return answer(run) } }))

const RUN = FAILED_REPLAY.run
function wrap(ui: React.ReactElement) {
  return render(<QueryClientProvider client={testQueryClient()}>{ui}</QueryClientProvider>)
}

describe('run details: the replayed failed run', () => {
  it('shows the result lines, the quoted start-up error, the steps with times and durations, the checks and what was not checked', () => {
    render(<RunDetailsBody report={FAILED_REPLAY} run={RUN} />)
    const head = screen.getByRole('heading', { name: /^Result/ })
    expect(head.textContent).toContain('Failed, operator needed')
    const dl = within(head.closest('section')!)
    expect(dl.getByText(/is selected. It is not running/)).toBeTruthy()
    expect(dl.getByText(/Stopped since 22:29:26/)).toBeTruthy()
    expect(dl.getByText(/Damaged, not restored/)).toBeTruthy()
    expect(dl.getByText('Read the report.')).toBeTruthy()
    expect(screen.getByRole('heading', { name: 'Why it failed' })).toBeTruthy()
    expect(screen.getByText('The archive database file is damaged.', { selector: 'blockquote' })).toBeTruthy()
    const steps = within(screen.getByRole('heading', { name: /step by step/ }).closest('section')!)
    expect(steps.getByText(/Backed up the archive/).closest('li')!.textContent).toMatch(/22:29:21 UTC.*ok, 2 min 4 s/)
    expect(steps.getAllByText(/failed/).length).toBeGreaterThan(0)
    expect(screen.getByRole('heading', { name: 'Checks' })).toBeTruthy()
    expect(within(screen.getByRole('heading', { name: 'Not checked' }).closest('section')!).getByText(/stopped at the first failure/)).toBeTruthy()
  })

  it('shows the full text in a focusable region and offers both downloads and a copy button', () => {
    render(<RunDetailsBody report={FAILED_REPLAY} run={RUN} />)
    const pre = screen.getByRole('heading', { name: 'Full report' }).closest('section')!.querySelector('pre')!
    expect(pre.getAttribute('tabindex')).toBe('0')
    expect(pre.textContent).toBe(FAILED_REPLAY.text)
    expect(screen.getByRole('link', { name: RUN_DETAILS_COPY.downloadText }).getAttribute('href')).toBe(`/api/upgrade/report?run=${RUN}&format=text`)
    expect(screen.getByRole('link', { name: RUN_DETAILS_COPY.downloadJson }).getAttribute('href')).toBe(`/api/upgrade/report?run=${RUN}&format=json`)
    expect(screen.getByRole('button', { name: RUN_DETAILS_COPY.copy })).toBeTruthy()
  })

  it('renders record text as text, never as markup', () => {
    const evil = { ...FAILED_REPLAY, text: '<img src=x onerror=alert(1)>', events: FAILED_REPLAY.events.map(e => (e.event === 'app_error' ? { ...e, facts: { ...e.facts, quote: '<script>boom()</script>' } } : e)) }
    const { container } = render(<RunDetailsBody report={evil} run={RUN} />)
    expect(container.querySelector('script, img')).toBeNull()
    expect(container.textContent).toContain('<script>boom()</script>')
  })

  it('a step that started and never finished is listed as not finished', () => {
    const rows = stepRows([{ t: '2026-12-03T22:29:20.000Z', event: 'step.started', step: 'switch', ok: null, seconds: null, facts: {}, text: 'Switching.' }])
    expect(rows).toHaveLength(1)
    expect(rows[0].ok).toBeNull()
    expect(clockUtc('2026-12-03T22:29:26.082Z')).toBe('22:29:26 UTC')
  })
})

describe('run details: loading', () => {
  beforeEach(() => { calls.length = 0 })

  it('loads only when opened and says so when an older run has no report', async () => {
    answer = () => Promise.reject(new ApiError('none', 404))
    const { rerender } = wrap(<RunDetails run={RUN} open={false} onToggle={() => {}} id="x" />)
    expect(calls).toEqual([])
    rerender(<QueryClientProvider client={testQueryClient()}><RunDetails run={RUN} open onToggle={() => {}} id="x" /></QueryClientProvider>)
    await waitFor(() => expect(screen.getByText(RUN_DETAILS_COPY.none)).toBeTruthy())
  })

  it('the toggle button is a disclosure and shows the report when opened', async () => {
    answer = () => Promise.resolve(FAILED_REPLAY)
    const onToggle = vi.fn()
    wrap(<RunDetails run={RUN} open onToggle={onToggle} id="run-x" />)
    const btn = screen.getByRole('button', { name: new RegExp(RUN_DETAILS_COPY.hide) })
    expect(btn.getAttribute('aria-expanded')).toBe('true')
    expect(btn.getAttribute('aria-controls')).toBe('run-x')
    await screen.findByRole('heading', { name: 'Full report' })
    fireEvent.click(btn)
    expect(onToggle).toHaveBeenCalled()
  })

  it('a failed load says so in an alert', async () => {
    answer = () => Promise.reject(new ApiError('boom', 500))
    wrap(<RunDetails run={RUN} open onToggle={() => {}} id="x" />)
    expect((await screen.findByRole('alert')).textContent).toBe(RUN_DETAILS_COPY.failed)
  })
})

describe('Activity hand-off', () => {
  it('leaves the run once for the Updates page', () => {
    const go = vi.fn()
    openRunDetailsFor(RUN, go)
    expect(go).toHaveBeenCalled()
    expect(takeRunDetails()).toBe(RUN)
    expect(takeRunDetails()).toBe('')
  })
})
