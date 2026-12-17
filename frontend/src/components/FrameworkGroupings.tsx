import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { Download, Info } from 'lucide-react'
import { fetchGroupingsFile } from '../api/client'
import { isBusy } from '../api/queryClient'
import { useEnvironments, useFrameworks, useGroupings } from '../api/hooks'
import { useContainerNarrow } from '../hooks/useContainerNarrow'
import { useReportDateRange } from '../hooks/useReportDateRange'
import { toast } from '../hooks/useToast'
import type { FrameworkGroupings as Groupings, FrameworkId, GroupingItem } from '../types'
import { downloadBlob } from '../utils/export'
import { FRAMEWORK_OPTIONS } from '../utils/frameworks'
import { DateRangeFields } from './DateRangeFields'
import { ErrorNotice } from './ErrorNotice'
import { ScopeBadge } from './ScopeBadge'
import { Badge } from './ui/Badge'

interface Props {
  framework: FrameworkId
  /** The days in the address (null: the last 90 UTC days). */
  initialRange: { from: string; to: string } | null
  /** The person picked another framework or range: the address changes, so Back and a shared link land on the same view. */
  onChange: (framework: FrameworkId, range: { from: string; to: string } | null) => void
  onOpenReport?: (key: string) => void
  onOpenSettings?: () => void
}

/** The notes block: the disclaimer, then the framework's own note. Always visible, never dismissible (spec 8.1). */
export function GroupingNotes({ label, disclaimer, notes }: { label: string; disclaimer: string; notes: string[] }) {
  return (
    <section aria-label="About these groupings" className="card flex flex-col gap-2 p-3 text-xs text-text-dim" data-testid="grouping-notes">
      <div><Badge tone="outline">{label}</Badge></div>
      <p className="m-0">{disclaimer}</p>
      {notes.map(n => <p key={n} className="m-0">{n}</p>)}
    </section>
  )
}

/** Below this width the reports under an item stack as small lists: the count and the reason would otherwise sit off-screen to the right. */
const STACK_BELOW = 680
const LINK = 'btn-link text-left text-[0.8125rem] font-semibold max-[759px]:inline-flex max-[759px]:min-h-11 max-[759px]:items-center'

function ReportsTable({ item, g, onOpenReport }: { item: GroupingItem; g: Groupings; onOpenReport?: (key: string) => void }) {
  const { ref, narrow } = useContainerNarrow<HTMLDivElement>(STACK_BELOW)
  const open = (r: GroupingItem['reports'][number]) => (onOpenReport ? <button type="button" className={LINK} onClick={() => onOpenReport(r.key)}>{r.label}</button> : r.label)
  return (
    <div ref={ref}>
      {narrow ? (
        <ul aria-label={`Reports under ${item.cite}`} className="m-0 flex list-none flex-col gap-2 p-0">
          {item.reports.map(r => (
            <li key={r.key} className="rounded-[var(--radius)] border border-border-sub p-2.5">
              <dl className="m-0 grid grid-cols-[6.5rem_minmax(0,1fr)] gap-x-3 gap-y-1 text-[0.8125rem]">
                <dt className="text-text-faint">Report</dt><dd className="m-0 min-w-0">{open(r)}</dd>
                <dt className="text-text-faint">Relation</dt><dd className="m-0">{r.relation}</dd>
                <dt className="text-text-faint">Rows in period</dt><dd className="m-0 tabular-nums">{r.rows.toLocaleString()}</dd>
                <dt className="text-text-faint">Why it relates</dt>
                <dd className="m-0">{r.rationale}{r.rows === 0 && <span className="mt-1 block text-xs text-text-faint">{g.zero_rows}</span>}</dd>
              </dl>
            </li>
          ))}
        </ul>
      ) : (
        <div role="region" tabIndex={0} aria-label={`Reports under ${item.cite}, scrolls sideways if needed`} className="overflow-x-auto rounded-[var(--radius)] border border-border bg-bg-card">
          <table aria-label={`Reports under ${item.cite}`} className="w-full table-fixed border-collapse text-left text-sm text-text-dim" style={{ minWidth: 560 }}>
            <colgroup><col style={{ width: '26%' }} /><col style={{ width: '18%' }} /><col style={{ width: '8.5rem' }} /><col /></colgroup>
            <thead>
              <tr className="bg-bg-subtle text-[0.8125rem] font-semibold text-text-faint">
                <th scope="col" className="px-3.5 py-2.5 text-left">Report</th><th scope="col" className="min-w-[11rem] px-3.5 py-2.5 text-left">Relation</th>
                <th scope="col" className="whitespace-nowrap px-3.5 py-2.5 text-right">Rows in period</th><th scope="col" className="px-3.5 py-2.5 text-left">Why it relates</th>
              </tr>
            </thead>
            <tbody>
              {item.reports.map(r => (
                <tr key={r.key} className="border-t border-border-sub align-top">
                  <td className="px-3.5 py-3">{open(r)}</td>
                  <td className="px-3.5 py-3">{r.relation}</td>
                  <td className="px-3.5 py-3 text-right tabular-nums">{r.rows.toLocaleString()}</td>
                  <td className="px-3.5 py-3">
                    <span className="text-[0.8125rem]">{r.rationale}</span>
                    {r.rows === 0 && <span className="mt-1 block text-xs text-text-faint">{g.zero_rows}</span>}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      )}
    </div>
  )
}

function ItemBlock({ item, g, onOpenReport }: { item: GroupingItem; g: Groupings; onOpenReport?: (key: string) => void }) {
  const limits = [...item.reports.flatMap(r => r.limits.map(l => ({ who: r.label, text: l }))), ...item.evidence.flatMap(e => e.limits.map(l => ({ who: e.title, text: l })))]
  return (
    <section className="card flex flex-col gap-2 p-3" aria-labelledby={`item-${item.id}`}>
      <h3 id={`item-${item.id}`} className="m-0 text-sm font-semibold text-text">
        {item.cite}{': '}<span className="font-normal">{item.display_label}</span>
      </h3>
      {/* The item's own reason; the generic wording is only the fallback for an item that gives none. */}
      {item.no_report !== null && <p className="m-0 text-[0.8125rem] text-text-dim">{item.no_report ? `${g.no_report} ${item.no_report}` : g.no_report}</p>}
      {item.reports.length > 0 && <ReportsTable item={item} g={g} onOpenReport={onOpenReport} />}
      {item.evidence.map(e => (
        <div key={e.source} className="flex flex-col gap-0.5 text-[0.8125rem]" data-testid={`evidence-${e.source}`}>
          <p className="m-0 font-semibold text-text">{e.title} <span className="font-normal text-text-dim">({e.relation})</span></p>
          <p className="m-0 text-text-dim">{e.rationale}</p>
          <p className="m-0 tabular-nums text-text">{e.source === 'archive' ? archiveLine(g) : e.text}</p>
        </div>
      ))}
      {limits.length > 0 && (
        <div className="text-xs text-text-dim">
          <h4 className="m-0 mb-0.5 text-xs font-semibold text-text">What OCW cannot show</h4>
          <ul className="m-0 list-disc pl-5">{limits.map((l, i) => <li key={`${l.who}-${i}`}>{l.who}: {l.text}</li>)}</ul>
        </div>
      )}
    </section>
  )
}

function archiveLine(g: Groupings): string {
  const a = g.archive
  return `Events stored in the period: ${a.events.toLocaleString()}. Sealed when read: ${a.sealed_when_read.toLocaleString()}. Sealed later: ${a.sealed_later.toLocaleString()}. Not sealed: ${a.not_sealed.toLocaleString()}.`
}

const NO_EXPORT = 'No events in this period to export'

/** 5.71.0: the Framework groupings view. Reports grouped under one framework's items, with the rows each holds for the period and what OCW cannot
 * show. It reads the stored archive only (no Okta or OPA call). It never adds rows across items, never shows a percentage, a tick, a cross or a status
 * colour, and says on its face that the grouping is proposed and not reviewed by an auditor. */
export function FrameworkGroupings({ framework, initialRange, onChange, onOpenReport, onOpenSettings }: Props) {
  const { data: environments } = useEnvironments()
  const environment = environments?.active ?? undefined
  const dateRange = useReportDateRange(90, initialRange)
  const { data: fwData } = useFrameworks()
  const q = useGroupings(environment, framework, dateRange.range?.from, dateRange.range?.to, !!dateRange.range)
  const [exportBusy, setExportBusy] = useState<string | null>(null)
  const exportFile = useMutation({
    mutationFn: async (format: 'csv' | 'md') => {
      setExportBusy(format)
      const blob = await fetchGroupingsFile(environment!, framework, dateRange.range!.from, dateRange.range!.to, format)
      downloadBlob(`opa-groupings-${framework}-${dateRange.range!.from}-to-${dateRange.range!.to}.${format}`, blob)
    },
    onError: (err: Error) => toast({ title: 'Could not export the groupings', description: err.message, variant: 'error' }),
    onSettled: () => setExportBusy(null),
  })

  const pickFramework = (id: FrameworkId) => onChange(id, dateRange.range ?? null)
  const g = q.data
  const noCoverage = !!g && !g.has_coverage
  const noArchive = q.isError && (q.error as { status?: number } | null)?.status === 409

  return (
    <div className="flex flex-col gap-4">
      <div className="card flex flex-col gap-3 p-3">
        <fieldset className="m-0 flex flex-wrap items-center gap-x-5 gap-y-2 border-0 p-0">
          <legend className="section-label mb-1 p-0">Framework</legend>
          {FRAMEWORK_OPTIONS.map(o => (
            <label key={o.id} className="flex items-center gap-1.5 text-sm text-text max-[759px]:min-h-11">
              <input type="radio" name="grouping-framework" checked={framework === o.id} onChange={() => pickFramework(o.id)} /> {o.label}
            </label>
          ))}
        </fieldset>
        <DateRangeFields range={dateRange} idPrefix="groupings" bare />
        <div className="flex flex-wrap items-center justify-between gap-2">
          <div className="flex min-w-0 flex-col gap-1">
            <ScopeBadge id="groupings-scope" scope={g?.scope.kind} onChange={onOpenSettings} />
            {g && g.has_coverage && <p className="m-0 text-xs tabular-nums text-text-dim" data-testid="grouping-coverage"><span className="font-medium text-text">Coverage statement.</span> {g.coverage.text}</p>}
          </div>
          <span className="flex flex-wrap gap-1.5">
            <button type="button" className="btn-secondary !px-2 text-xs max-[759px]:min-h-11" disabled={!g || noCoverage || !!exportBusy} title={noCoverage ? NO_EXPORT : undefined} onClick={() => exportFile.mutate('md')}>
              <Download size={12} aria-hidden="true" /> {exportBusy === 'md' ? 'Exporting…' : 'Export Markdown'}
            </button>
            <button type="button" className="btn-secondary !px-2 text-xs max-[759px]:min-h-11" disabled={!g || noCoverage || !!exportBusy} title={noCoverage ? NO_EXPORT : undefined} onClick={() => exportFile.mutate('csv')}>
              <Download size={12} aria-hidden="true" /> {exportBusy === 'csv' ? 'Exporting…' : 'Export CSV'}
            </button>
          </span>
        </div>
      </div>

      {fwData && <GroupingNotes label={fwData.texts.label} disclaimer={fwData.texts.disclaimer} notes={fwData.frameworks.find(f => f.id === framework)?.note ?? []} />}

      <div role="status" aria-live="polite">
        {!environment && <p className="text-sm text-text-dim">Choose an environment to see its groupings.</p>}
        {environment && q.isLoading && <p className="text-sm text-text-dim">{isBusy(q.failureReason) ? 'Busy, trying again…' : 'Loading the groupings…'}</p>}
      </div>
      {noArchive && <p className="text-sm text-text-dim">The archive holds no events for this period. Groupings appear after a sync covers it.</p>}
      {q.isError && !noArchive && <ErrorNotice title="Could not load the groupings" error={q.error} onRetry={() => q.refetch()} retrying={q.isFetching} />}
      {noCoverage && (
        <p className="flex items-start gap-2 text-sm text-text-dim"><Info size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
          The archive holds no events for this period. Groupings appear after a sync covers it.</p>
      )}

      {g && g.has_coverage && (
        <>
          <p className="m-0 text-xs text-text-dim">{g.repeat_note}</p>
          {g.areas.map(area => (
            <section key={area.id} className="flex flex-col gap-3" aria-labelledby={`area-${area.id}`}>
              <h2 id={`area-${area.id}`} className="m-0 text-base font-semibold text-text">{area.name}</h2>
              {area.items.map(item => <ItemBlock key={item.id} item={item} g={g} onOpenReport={onOpenReport} />)}
            </section>
          ))}
          {g.not_mapped.length > 0 && (
            <section className="card flex flex-col gap-1.5 p-3" aria-labelledby="not-mapped">
              <h2 id="not-mapped" className="m-0 text-sm font-semibold text-text">{g.not_mapped_heading}</h2>
              <ul className="m-0 flex list-disc flex-col gap-1 pl-5 text-[0.8125rem] text-text-dim">
                {g.not_mapped.map(n => <li key={n.key}><span className="font-medium text-text">{n.label}</span>: {n.reason}</li>)}
              </ul>
            </section>
          )}
        </>
      )}
    </div>
  )
}
