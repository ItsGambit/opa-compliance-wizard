import { useReportSheet } from '../api/hooks'
import type { ReportSheet as Sheet } from '../types'
import { ErrorNotice } from './ErrorNotice'
import { ScopeBadge } from './ScopeBadge'

function Row({ label, children }: { label: string; children: React.ReactNode }) {
  return <div className="contents"><dt className="text-text-faint">{label}</dt><dd className="m-0 min-w-0 text-text">{children}</dd></div>
}

const num = (n: number) => n.toLocaleString()

/** "2026-10-03T11:12:00.000Z" as "2026-10-03 11:12:00 UTC" (the server's times are always UTC). */
export const utcText = (iso: string) => iso.replace('T', ' ').replace(/(\.\d+)?Z$/, ' UTC')

/** 5.71.0: "How this report was produced" for the range on screen: the exact selection, the counts, the coverage and (in a disclosure) the seals, the
 * column rules and the System Log query that repeats the count at the source. It states how the listing was selected and what the archive read. It
 * does not state that the listing is complete. The server builds it from the same snapshot code as the zip and the evidence package. */
export function SheetBody({ sheet }: { sheet: Sheet }) {
  const c = sheet.counts, cov = sheet.coverage
  return (
    <div className="flex flex-col gap-3 text-[0.8125rem]">
      <dl className="m-0 grid grid-cols-[minmax(0,11rem)_1fr] gap-x-3 gap-y-1.5">
        <Row label="Report">{sheet.identity.report} ({sheet.identity.report_key})</Row>
        <Row label="Source">{sheet.identity.source}</Row>
        <Row label="Versions">OCW {sheet.identity.ocw_version}, catalogue {sheet.identity.catalogue_version}</Row>
        <Row label="Selection">
          <span className="block">{sheet.selection.period_sentence}</span>
          <span className="block">{sheet.selection.no_other_filter}</span>
          <span className="block text-text-dim">Event types: <span className="font-mono text-xs">{sheet.selection.event_types.join(', ')}</span></span>
        </Row>
        <Row label="Rows">
          <span className="block tabular-nums">{num(c.total)} rows for the period.</span>
          <span className="block text-text-dim">{sheet.truncation}</span>
        </Row>
        <Row label="Rows per event type">
          <ul className="m-0 list-none p-0">{c.kept_since_lines.length ? c.kept_since_lines.map(l => <li key={l} className="tabular-nums">{l}</li>) : <li>None.</li>}</ul>
        </Row>
        <Row label="Rows per outcome">
          <ul className="m-0 list-none p-0 tabular-nums">{Object.entries(c.by_outcome).map(([k, v]) => <li key={k || 'none'}>{k || '(no outcome recorded)'}: {num(v)}</li>)}
            {Object.keys(c.by_outcome).length === 0 && <li>None.</li>}</ul>
        </Row>
        <Row label="First and last event">{c.first_event ? `${utcText(c.first_event)} to ${utcText(c.last_event ?? c.first_event)}` : 'No events in the period.'}</Row>
        <Row label="How rows arrived">
          {num(c.by_source.read_through_the_api)} read through the API, {num(c.by_source.imported_from_a_system_log_csv)} imported from a System Log CSV.
        </Row>
        <Row label="Coverage">
          <span className="block tabular-nums">{cov.sentence} Gap days: {num(cov.gap_days)}. Zero-event days: {num(cov.zero_event_days)}. Pruned days: {num(cov.pruned_days)}.</span>
          <span className="block text-text-dim">Archive starts {cov.archive_start ?? 'unknown'}. Data as of {cov.data_as_of ? utcText(cov.data_as_of) : 'no successful sync recorded'}.</span>
          <span className="mt-1 block"><ScopeBadge id="sheet-scope" scope={cov.scope.kind} /></span>
        </Row>
      </dl>
      <details className="text-text-dim">
        <summary className="cursor-pointer font-medium text-text">Selection details</summary>
        <div className="mt-2 flex flex-col gap-3">
          <section aria-label="Integrity">
            <h3 className="m-0 text-xs font-semibold text-text">Seals</h3>
            <p className="m-0 tabular-nums">Rows of this report: {num(sheet.integrity.rows)}. Sealed when read: {num(sheet.integrity.sealed_when_read)}. Sealed later: {num(sheet.integrity.sealed_later)}. Not sealed: {num(sheet.integrity.not_sealed)}.</p>
            <p className="m-0">Chain head: <span className="break-all font-mono text-xs">{sheet.integrity.chain_head ?? 'none'}</span></p>
            <p className="m-0">{sheet.integrity.sentence}</p>
          </section>
          <section aria-label="Columns">
            <h3 className="m-0 text-xs font-semibold text-text">What each column comes from</h3>
            <dl className="m-0 grid grid-cols-[minmax(0,10rem)_1fr] gap-x-3 gap-y-1 text-xs">
              {Object.entries(sheet.columns).map(([k, v]) => <div key={k} className="contents"><dt className="font-medium text-text">{k}</dt><dd className="m-0">{v}</dd></div>)}
            </dl>
          </section>
          <section aria-label="Independent count">
            <h3 className="m-0 text-xs font-semibold text-text">Repeat the count at the source</h3>
            <p className="m-0 break-all font-mono text-xs">{sheet.independent_count.api}</p>
            <p className="m-0">{sheet.independent_count.console}</p>
            <p className="m-0">{sheet.independent_count.note}</p>
          </section>
        </div>
      </details>
      <p className="m-0 text-xs text-text-dim">{sheet.statement}</p>
    </div>
  )
}

/** The section on the report detail screen. The query is made by the page (its header shows the archive's scope from the same sheet). */
export function ReportSheetSection({ q }: { q: ReturnType<typeof useReportSheet> }) {
  return (
    <section className="card flex flex-col gap-2 p-3" aria-labelledby="report-sheet-h" data-testid="report-sheet">
      <h2 id="report-sheet-h" className="m-0 text-sm font-semibold text-text">How this report was produced</h2>
      <div role="status" aria-live="polite">{q.isLoading && <p className="m-0 text-sm text-text-dim">Loading how this report was produced…</p>}</div>
      {q.isError && <ErrorNotice title="Could not load how this report was produced" error={q.error} onRetry={() => q.refetch()} retrying={q.isFetching} />}
      {q.data && <SheetBody sheet={q.data} />}
    </section>
  )
}
