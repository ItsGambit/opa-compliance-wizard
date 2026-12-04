import { useEffect, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { CheckCircle2, Copy, Download, XCircle, MinusCircle } from 'lucide-react'
import { ApiError, fetchUpgradeReport, upgradeReportUrl } from '../../api/client'
import { toast } from '../../hooks/useToast'
import type { ReportEvent, ReportSummary, UpgradeReportView } from '../../types/upgradeReport'
import { Badge, SEC_LABEL } from './parts'

/** Words for the page; every sentence about the run itself comes from the report. */
export const RUN_DETAILS_COPY = {
  button: 'Run details',
  hide: 'Hide run details',
  loading: 'Loading the report…',
  none: 'No report was kept for this upgrade. It ran on an updater that did not write one. The Audit Log still lists its steps.',
  failed: 'The report could not be loaded. Try again in a moment.',
  resultHead: 'Result',
  whyHead: 'Why it failed',
  stepsHead: 'What happened, step by step',
  checksHead: 'Checks',
  notCheckedHead: 'Not checked',
  fullHead: 'Full report',
  nextLabel: 'Next',
  downloadText: 'Download report',
  downloadJson: 'Download data (JSON)',
  copy: 'Copy report',
  copied: 'Report copied.',
  times: 'Times are UTC.',
} as const

const RESULT_TONE: Record<string, 'ok' | 'warn' | 'err'> = {
  completed: 'ok', rolled_back: 'warn', restored_stayed_on_old: 'warn', failed: 'err', failed_needs_operator: 'err', interrupted: 'err',
}
const RESULT_WORD: Record<string, string> = {
  completed: 'Completed', rolled_back: 'Rolled back', restored_stayed_on_old: 'Restored, previous version running', failed: 'Failed, nothing switched',
  failed_needs_operator: 'Failed, operator needed', interrupted: 'Interrupted',
}

/** "2026-12-03T22:29:26.082Z" -> "22:29:26 UTC". */
export function clockUtc(t: string | null | undefined): string {
  return t && t.length >= 19 ? `${t.slice(11, 19)} UTC` : ''
}

/** "1 s", "45 s", "2 min 4 s": short, with the unit written once. */
export function formatDuration(seconds: number | null | undefined): string {
  if (seconds == null) return ''
  const n = Math.round(seconds)
  return n < 90 ? `${n} s` : `${Math.floor(n / 60)} min ${n % 60} s`
}

const str = (v: unknown): string => (typeof v === 'string' ? v : '')

export interface StepRow { key: string; step: string; at: string | null; text: string; ok: boolean | null; seconds: number | null; detail: string }

/** The step.finished events (plus any step that started and never finished) in the order they happened. */
export function stepRows(events: ReportEvent[]): StepRow[] {
  const rows: StepRow[] = []
  const open = new Map<string, ReportEvent>()
  events.forEach((e, i) => {
    if (e.event === 'step.started' && e.step) open.set(e.step, e)
    if ((e.event === 'step.finished' || e.event === 'check') && e.step) {   // a check closes the step it ran in, as in the text report
      const start = open.get(e.step)
      open.delete(e.step)
      rows.push({ key: `${i}-${e.step}`, step: e.step, at: start?.t ?? e.t, text: e.text || e.step, ok: e.ok, seconds: e.seconds, detail: str(e.facts?.detail) })
    }
  })
  events.forEach((e, i) => {
    if (e.event === 'step.started' && e.step && open.get(e.step) === e) rows.push({ key: `${i}-${e.step}-open`, step: e.step, at: e.t, text: e.text || e.step, ok: null, seconds: null, detail: 'The report ends here: this step did not finish.' })
  })
  return rows
}

function Dot({ ok }: { ok: boolean | null }) {
  if (ok === true) return <CheckCircle2 size={16} className="text-win shrink-0" aria-hidden="true" />
  if (ok === false) return <XCircle size={16} className="text-loss shrink-0" aria-hidden="true" />
  return <MinusCircle size={16} className="text-muted shrink-0" aria-hidden="true" />
}
const okWord = (ok: boolean | null) => (ok === true ? 'ok' : ok === false ? 'failed' : 'did not finish')

function finalFacts(events: ReportEvent[]): Record<string, any> {
  return (events.slice().reverse().find(e => e.event === 'final_state')?.facts ?? {}) as Record<string, any>
}

/** The four RESULT lines, each with the check that supports it (named in the report's own final state). */
function ResultBlock({ summary }: { summary: ReportSummary }) {
  const lines: Array<[string, string]> = [
    ['Code', summary.code],
    ['Service', summary.service],
    ['Archive', summary.archive],
  ]
  const result = summary.result ?? ''
  return (
    <section aria-labelledby="rd-result">
      <h3 id="rd-result" className={`${SEC_LABEL} m-0 mb-1.5 flex items-center gap-2`}>{RUN_DETAILS_COPY.resultHead}
        {result && <Badge tone={RESULT_TONE[result] ?? 'neu'}>{RESULT_WORD[result] ?? result}</Badge>}</h3>
      <dl className="m-0 grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-xs">
        {lines.filter(l => l[1]).map(([k, v]) => (
          <div key={k} className="contents">
            <dt className="font-semibold text-muted">{k}</dt>
            <dd className="m-0 text-text [overflow-wrap:anywhere]">{v}</dd>
          </div>
        ))}
        {summary.next && (
          <div className="contents"><dt className="font-semibold text-muted">{RUN_DETAILS_COPY.nextLabel}</dt><dd className="m-0 text-text [overflow-wrap:anywhere]">{summary.next}</dd></div>
        )}
      </dl>
    </section>
  )
}

export function RunDetailsBody({ report, run }: { report: UpgradeReportView; run: string }) {
  const events = report.events
  const facts = finalFacts(events)
  const steps = stepRows(events)
  const quotes = events.filter(e => e.event === 'app_error')
  const checks = events.filter(e => e.event === 'check')
  const notChecked: Array<{ check?: string; why?: string }> = Array.isArray(facts.not_checked) ? facts.not_checked : []
  return (
    <div className="flex flex-col gap-4 mt-3">
      {report.summary && <ResultBlock summary={report.summary} />}

      {quotes.length > 0 && (
        <section aria-labelledby="rd-why">
          <h3 id="rd-why" className={`${SEC_LABEL} m-0 mb-1.5`}>{RUN_DETAILS_COPY.whyHead}</h3>
          {quotes.map((q, i) => (
            <figure key={i} className="m-0 mb-2">
              <blockquote className="m-0 p-2.5 rounded border border-border bg-bg-elevated text-xs text-text whitespace-pre-wrap [overflow-wrap:anywhere]">{str(q.facts?.quote)}</blockquote>
              <figcaption className="text-xs text-muted mt-1">{[str(q.facts?.unit_version) && `Version ${str(q.facts?.unit_version)}`, str(q.facts?.source) && `from the ${str(q.facts?.source).replace('_', ' ')}`, clockUtc(str(q.facts?.at) || q.t)].filter(Boolean).join(', ')}</figcaption>
            </figure>
          ))}
        </section>
      )}

      {steps.length > 0 && (
        <section aria-labelledby="rd-steps">
          <h3 id="rd-steps" className={`${SEC_LABEL} m-0 mb-1.5`}>{RUN_DETAILS_COPY.stepsHead} <span className="font-normal">({RUN_DETAILS_COPY.times})</span></h3>
          <ol className="m-0 p-0 list-none text-xs">
            {steps.map(s => (
              <li key={s.key} className="grid grid-cols-[16px_1fr] gap-x-2.5 py-1.5 border-t border-border-sub first:border-t-0">
                <Dot ok={s.ok} />
                <div className="min-w-0">
                  <div className="flex flex-wrap gap-x-2 text-text">
                    <span className="tabular-nums text-text-dim">{clockUtc(s.at)}</span>
                    <span className="[overflow-wrap:anywhere]">{s.text}</span>
                    <span className={s.ok === false ? 'font-semibold text-loss' : 'text-muted'}>{okWord(s.ok)}{s.seconds != null ? `, ${formatDuration(s.seconds)}` : ''}</span>
                  </div>
                  {s.detail && <div className="text-text-dim [overflow-wrap:anywhere]">{s.detail}</div>}
                </div>
              </li>
            ))}
          </ol>
        </section>
      )}

      {checks.length > 0 && (
        <section aria-labelledby="rd-checks">
          <h3 id="rd-checks" className={`${SEC_LABEL} m-0 mb-1.5`}>{RUN_DETAILS_COPY.checksHead}</h3>
          <ul className="m-0 p-0 list-none text-xs">
            {checks.map((c, i) => (
              <li key={i} className="grid grid-cols-[16px_1fr] gap-x-2.5 py-1 border-t border-border-sub first:border-t-0">
                <Dot ok={c.ok} />
                <span className="text-text [overflow-wrap:anywhere]"><span className="tabular-nums text-text-dim">{clockUtc(c.t)}</span> {c.text || str(c.facts?.check)} <span className="text-muted">({str(c.facts?.verdict) || okWord(c.ok)}{c.seconds != null ? `, ${formatDuration(c.seconds)}` : ''})</span></span>
              </li>
            ))}
          </ul>
        </section>
      )}

      {notChecked.length > 0 && (
        <section aria-labelledby="rd-notchecked">
          <h3 id="rd-notchecked" className={`${SEC_LABEL} m-0 mb-1.5`}>{RUN_DETAILS_COPY.notCheckedHead}</h3>
          <ul className="m-0 pl-4 text-xs text-text-dim">{notChecked.map((n, i) => <li key={i}><code className="font-mono">{str(n.check)}</code>{n.why ? `: ${str(n.why)}` : ''}</li>)}</ul>
        </section>
      )}

      {report.text && (
        <section aria-labelledby="rd-full">
          <h3 id="rd-full" className={`${SEC_LABEL} m-0 mb-1.5`}>{RUN_DETAILS_COPY.fullHead}</h3>
          {/* tabIndex so a keyboard user can scroll the long text; the name says what it is */}
          <pre tabIndex={0} aria-labelledby="rd-full" className="m-0 p-3 rounded-lg border border-border bg-bg-elevated text-text-dim font-mono text-xs leading-relaxed whitespace-pre-wrap break-words max-h-[28rem] overflow-auto">{report.text}</pre>
        </section>
      )}

      <div className="flex flex-wrap gap-2">
        <a className="btn-primary no-underline" href={upgradeReportUrl(run, 'text')} download={`upgrade-report-${run}.txt`}><Download size={14} aria-hidden="true" />{RUN_DETAILS_COPY.downloadText}</a>
        <a className="btn-secondary no-underline" href={upgradeReportUrl(run, 'json')} download={`upgrade-report-${run}.jsonl`}><Download size={14} aria-hidden="true" />{RUN_DETAILS_COPY.downloadJson}</a>
        {report.text && (
          <button type="button" className="btn-secondary" onClick={() => { void navigator.clipboard?.writeText(report.text ?? '').then(() => toast({ title: RUN_DETAILS_COPY.copied, variant: 'success' })).catch(() => undefined) }}>
            <Copy size={14} aria-hidden="true" />{RUN_DETAILS_COPY.copy}
          </button>
        )}
      </div>
    </div>
  )
}

/** The run-details region of one history entry. Loads the report only when opened. */
export function RunDetails({ run, open, onToggle, id }: { run: string; open: boolean; onToggle: () => void; id: string }) {
  const q = useQuery({ queryKey: ['upgrade_report', run], queryFn: () => fetchUpgradeReport(run), enabled: open, retry: false, staleTime: 60_000 })
  const panel = useRef<HTMLDivElement>(null)
  const [wasOpen, setWasOpen] = useState(false)
  useEffect(() => { if (open && !wasOpen) panel.current?.focus(); setWasOpen(open) }, [open, wasOpen])
  const missing = q.error instanceof ApiError && q.error.status === 404
  return (
    <div className="mt-2.5">
      <button type="button" className="btn-secondary" aria-expanded={open} aria-controls={id} onClick={onToggle}>{open ? RUN_DETAILS_COPY.hide : RUN_DETAILS_COPY.button}<span className="sr-only"> for upgrade {run}</span></button>
      <div id={id} ref={panel} tabIndex={-1} className="outline-none" role="region" aria-label={`Run details for ${run}`} hidden={!open}>
        {open && q.isPending && <p className="text-xs text-text-dim mt-3 mb-0" role="status">{RUN_DETAILS_COPY.loading}</p>}
        {open && missing && <p className="text-xs text-text-dim mt-3 mb-0">{RUN_DETAILS_COPY.none}</p>}
        {open && q.isError && !missing && <p className="text-xs text-loss mt-3 mb-0" role="alert">{RUN_DETAILS_COPY.failed}</p>}
        {open && q.data && <RunDetailsBody report={q.data} run={run} />}
      </div>
    </div>
  )
}
