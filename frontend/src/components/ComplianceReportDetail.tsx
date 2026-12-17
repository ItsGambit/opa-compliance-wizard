import { useMemo, useState } from 'react'
import { ArrowLeft } from 'lucide-react'
import { useFrameworks, useReport, useReportSheet } from '../api/hooks'
import { useReportDateRange } from '../hooks/useReportDateRange'
import type { ComplianceReportDef, ComplianceReportRow, FrameworkId } from '../types'
import { DateRangeFields } from './DateRangeFields'
import { PageHeader } from './ui/PageHeader'
import { frameworkOf, mappingsOf, RELATION_WORD } from '../utils/frameworks'
import { ReportExportButtons } from './ReportExportButtons'
import { ReportSheetSection } from './ReportSheet'
import { ScopeBadge } from './ScopeBadge'
import { ReportRowsTable } from './ReportRowsTable'

interface Props {
  def: ComplianceReportDef
  environment: string | undefined
  onBack: () => void
  /** 5.64.0: the days the report opens on, from a link (the Overview's user churn); otherwise the usual last 90 days. */
  initialRange?: { from: string; to: string } | null
}

const FRAMEWORK_LABEL: Record<string, string> = { soc2: 'SOC 2', iso27001_2022: 'ISO/IEC 27001:2022', sox_itgc: 'SOX ITGC' }
const PROPOSED_LABEL = 'Proposed mapping, not reviewed by an auditor'

/** The mappings of this report under each framework, in text. Each id sits beside its own Relation word, in the framework's item order; a framework with no proposal says why. */
function MappedControls({ def }: { def: ComplianceReportDef }) {
  const { data: frameworks } = useFrameworks()
  const controls = def.controls ?? []
  if (controls.length === 0) return null
  const reviewed = def.mapping_status === 'auditor-reviewed'
  const ids = Object.keys(FRAMEWORK_LABEL)
  const label = frameworks?.texts.label ?? PROPOSED_LABEL
  return (
    <div className="mt-2 flex flex-col gap-2 text-xs text-text-faint" data-testid="mapped-controls">
      <div className="flex flex-col gap-1">
        <span className="font-medium text-text">{reviewed ? 'Auditor-reviewed mapping' : label}</span>
        {ids.map(fid => {
          const mapped = mappingsOf(def, fid, frameworkOf(frameworks, fid as FrameworkId))
          const nm = (def.not_mapped ?? []).find(n => n.framework === fid)
          if (!mapped.length && !nm) return null
          return (
            <div key={fid} className="flex flex-wrap items-center gap-1.5" data-testid={`mapping-${fid}`}>
              <span className="font-medium text-text-dim">{FRAMEWORK_LABEL[fid]}:</span>
              {mapped.map(c => (
                <span key={c.id} data-testid="mapping-chip" className="inline-flex items-baseline gap-1 rounded border border-border px-1.5 py-0.5 text-xs">
                  <span className="font-mono">{c.id}</span>
                  {c.confidence && <><span aria-hidden="true">·</span><span>{RELATION_WORD[c.confidence]}</span></>}
                </span>
              ))}
              {!mapped.length && nm && <span>Not mapped. {nm.reason}</span>}
            </div>
          )
        })}
      </div>
      {frameworks && <p className="m-0" data-testid="report-disclaimer">{frameworks.texts.disclaimer}</p>}
      <details>
        <summary className="cursor-pointer">About these groupings</summary>
        <div className="mt-1.5 flex flex-col gap-1.5">
          {frameworks?.frameworks.filter(f => f.id !== 'soc2').map(f => <div key={f.id}><div className="font-medium text-text-dim">{f.short}</div>{f.note.map(n => <p key={n} className="m-0">{n}</p>)}</div>)}
          {frameworks && <p className="m-0">{frameworks.frameworks.find(f => f.id === 'soc2')?.note.join(' ')}</p>}
        </div>
      </details>
      <details>
        <summary className="cursor-pointer">Why these items, and what each cannot show</summary>
        <ul className="mt-1.5 m-0 list-disc pl-5">
          {ids.flatMap(fid => mappingsOf(def, fid, frameworkOf(frameworks, fid as FrameworkId))).map(c => (
            <li key={`${c.framework}:${c.id}`}>
              <span className="font-medium text-text-dim">{FRAMEWORK_LABEL[c.framework] ?? c.framework} {c.id}</span>
              {c.confidence ? ` (${RELATION_WORD[c.confidence]})` : ''}: {c.rationale}
              {c.limits?.length ? ` ${c.limits.map(l => `Cannot show: ${l}`).join(' ')}` : ''}
            </li>
          ))}
        </ul>
      </details>
      {def.methodology && (
        <details>
          <summary className="cursor-pointer">How this is calculated</summary>
          <p className="mt-1.5 m-0">{def.methodology}</p>
        </details>
      )}
      {def.known_limits && def.known_limits.length > 0 && (
        <div>
          <div className="font-medium text-text">Known limits</div>
          <ul className="list-disc pl-5 mt-0.5 m-0">
            {def.known_limits.map(l => <li key={l}>{l}</li>)}
          </ul>
        </div>
      )}
    </div>
  )
}

export function ComplianceReportDetail({ def, environment, onBack, initialRange }: Props) {
  const dateRange = useReportDateRange(90, initialRange)

  // No per-view Refresh here -- every report reads the SAME shared
  // audit_store.db archive, so pulling fresh Okta data is one global
  // action (the Footer's "Sync now"), not something duplicated per
  // screen. This query auto-refetches when that global sync completes,
  // via queryClient.invalidateQueries on the ['report'] key prefix (see
  // Footer.tsx).
  const { data, isLoading, isError, error, refetch, isFetching, isPlaceholderData } = useReport(
    def.key, environment, dateRange.range?.from, dateRange.range?.to, !!dateRange.range,
  )
  // FIX (external review, 2026-09-30): see the identical note in
  // ResourcesTab.tsx -- `data?.rows ?? []` without useMemo creates a new
  // array reference on every render while loading, defeating
  // ReportRowsTable's internal useFuzzyFilter memoization (which keys off
  // array identity, not contents).
  const rows = useMemo(() => data?.rows ?? [], [data])
  // 5.71.0: how this report was produced, for the range on screen; its header carries the archive's scope.
  const sheetQuery = useReportSheet(environment, def.key, dateRange.range?.from, dateRange.range?.to, 1000, !!dateRange.range)

  // ExportButtons exports whatever ReportRowsTable's own filters have
  // currently narrowed the rows down to -- same "export what's on screen"
  // convention this table always had, now just reported back up via this
  // callback since the filter state itself moved into ReportRowsTable.
  const [filteredRows, setFilteredRows] = useState<ComplianceReportRow[]>(rows)
  const [tableFilters, setTableFilters] = useState<string[]>([])

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-x-3 gap-y-2">
        <button type="button" className="btn-secondary text-xs" onClick={onBack}>
          <ArrowLeft size={12} /> Back to reports
        </button>
        <ReportExportButtons
          environment={environment} reportKey={def.key} reportLabel={def.label} range={dateRange.range}
          rows={rows} filteredRows={filteredRows} tableFilters={tableFilters} total={data?.total} truncated={data?.truncated} sheet={sheetQuery.data}
          disabledReason={isPlaceholderData ? 'Loading the new date range…' : isError ? 'The report did not load' : undefined}
        />
      </div>

      <PageHeader
        group="Evidence › Compliance Reports"
        title={def.label}
        subtitle={def.description}
      />
      {sheetQuery.data && <div><ScopeBadge id="detail-scope" scope={sheetQuery.data.coverage.scope.kind} /></div>}
      <MappedControls def={def} />

      <ReportSheetSection q={sheetQuery} />

      <DateRangeFields range={dateRange} idPrefix={`report-${def.key}`} />

      <ReportRowsTable
        rows={rows}
        isLoading={isLoading}
        error={isError ? error : null}
        onRetry={() => refetch()}
        retrying={isFetching}
        stale={isPlaceholderData}
        emptyMessage={dateRange.error ? 'Fix the date range to see events.' : 'No events found in this date range.'}
        onFilteredRowsChange={(r, f) => { setFilteredRows(r); setTableFilters(f) }}
        total={data?.total}
        truncated={data?.truncated}
        completeCsvAbove
      />
    </div>
  )
}
