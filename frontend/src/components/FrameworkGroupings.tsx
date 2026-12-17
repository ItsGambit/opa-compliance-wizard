import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { AlertTriangle, Download } from 'lucide-react'
import { fetchGroupingsFile } from '../api/client'
import { useEnvironments, useFrameworks, useGroupings } from '../api/hooks'
import { useReportDateRange } from '../hooks/useReportDateRange'
import { toast } from '../hooks/useToast'
import type { FrameworkGroupings as Groupings, FrameworkId, GroupingItem } from '../types'
import { downloadBlob } from '../utils/export'
import { FRAMEWORK_OPTIONS } from '../utils/frameworks'
import { DateRangeFields } from './DateRangeFields'
import { ErrorNotice } from './ErrorNotice'
import { ScopeBadge } from './ScopeBadge'
import { Badge } from './ui/Badge'
import { Table, TD, TH, TR } from './ui/DataTable'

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

function ItemBlock({ item, g, onOpenReport }: { item: GroupingItem; g: Groupings; onOpenReport?: (key: string) => void }) {
  const sox = g.framework.id === 'sox_itgc'
  const limits = [...item.reports.flatMap(r => r.limits.map(l => ({ who: r.label, text: l }))), ...item.evidence.flatMap(e => e.limits.map(l => ({ who: e.title, text: l })))]
  return (
    <section className="card flex flex-col gap-2 p-3" aria-labelledby={`item-${item.id}`}>
      <h3 id={`item-${item.id}`} className="m-0 text-sm font-semibold text-text">
        {item.cite}{': '}
        {sox && <span className="font-normal text-text-dim">{g.objective_prefix} </span>}
        <span className="font-normal">{item.label}</span>
      </h3>
      {item.no_report && (
        <div className="text-[0.8125rem] text-text-dim">
          <p className="m-0 font-medium text-text">{g.no_report}</p>
          <p className="m-0">{item.no_report}</p>
        </div>
      )}
      {item.reports.length > 0 && (
        <Table aria-label={`Reports under ${item.cite}`} compact="scroll" minWidth={640}>
          <thead><tr><TH keep scope="col">Report</TH><TH scope="col">Relation</TH><TH scope="col" align="right">Rows in period</TH><TH scope="col">Why it relates</TH></tr></thead>
          <tbody>
            {item.reports.map(r => (
              <TR key={r.key}>
                <TD keep>
                  {onOpenReport ? <button type="button" className="btn-link text-left text-[0.8125rem] font-semibold" onClick={() => onOpenReport(r.key)}>{r.label}</button> : r.label}
                </TD>
                <TD><span className="inline-block min-w-[9rem]">{r.relation}</span></TD>
                <TD align="right" num>{r.rows.toLocaleString()}</TD>
                <TD>
                  <span className="text-[0.8125rem]">{r.rationale}</span>
                  {r.rows === 0 && <span className="mt-1 block text-xs text-text-faint">{g.zero_rows}</span>}
                </TD>
              </TR>
            ))}
          </tbody>
        </Table>
      )}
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
            <label key={o.id} className="flex items-center gap-1.5 text-sm text-text">
              <input type="radio" name="grouping-framework" checked={framework === o.id} onChange={() => pickFramework(o.id)} /> {o.label}
            </label>
          ))}
        </fieldset>
        <DateRangeFields range={dateRange} idPrefix="groupings" />
        <div className="flex flex-wrap items-center justify-between gap-2">
          <ScopeBadge id="groupings-scope" scope={g?.scope.kind} onChange={onOpenSettings} />
          <span className="flex flex-wrap gap-1.5">
            <button type="button" className="btn-secondary !px-2 text-xs" disabled={!g || !!exportBusy} onClick={() => exportFile.mutate('md')}>
              <Download size={12} aria-hidden="true" /> {exportBusy === 'md' ? 'Exporting…' : 'Export Markdown'}
            </button>
            <button type="button" className="btn-secondary !px-2 text-xs" disabled={!g || !!exportBusy} onClick={() => exportFile.mutate('csv')}>
              <Download size={12} aria-hidden="true" /> {exportBusy === 'csv' ? 'Exporting…' : 'Export CSV'}
            </button>
          </span>
        </div>
      </div>

      {fwData && <GroupingNotes label={fwData.texts.label} disclaimer={fwData.texts.disclaimer} notes={fwData.frameworks.find(f => f.id === framework)?.note ?? []} />}

      <div role="status" aria-live="polite">
        {!environment && <p className="text-sm text-text-dim">Choose an environment to see its groupings.</p>}
        {environment && q.isLoading && <p className="text-sm text-text-dim">Loading the groupings…</p>}
      </div>
      {noArchive && <p className="text-sm text-text-dim">The archive holds no events for this period. Groupings appear after a sync covers it.</p>}
      {q.isError && !noArchive && <ErrorNotice title="Could not load the groupings" error={q.error} onRetry={() => q.refetch()} retrying={q.isFetching} />}
      {noCoverage && (
        <p className="flex items-start gap-2 text-sm text-text-dim"><AlertTriangle size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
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
