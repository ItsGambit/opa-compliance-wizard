import { useMemo, useState } from 'react'
import { ArrowLeft } from 'lucide-react'
import { useReport } from '../api/hooks'
import { useReportDateRange } from '../hooks/useReportDateRange'
import type { ComplianceReportDef, ComplianceReportRow } from '../types'
import { DateRangeFields } from './DateRangeFields'
import { Badge } from './ui/Badge'
import { PageHeader } from './ui/PageHeader'
import { ReportExportButtons } from './ReportExportButtons'
import { ReportRowsTable } from './ReportRowsTable'

interface Props {
  def: ComplianceReportDef
  environment: string | undefined
  onBack: () => void
  /** 5.64.0: the days the report opens on, from a link (the Overview's user churn); otherwise the usual last 90 days. */
  initialRange?: { from: string; to: string } | null
}

const CONTROL_LABEL: Record<string, string> = { CC6: 'CC6', CC7: 'CC7', CC8: 'CC8' }

const FRAMEWORK_LABEL: Record<string, string> = { soc2: 'SOC 2' }

/** The controls this report is mapped to. The label and sentence say what the mapping is, in text, not only colour. */
function MappedControls({ def }: { def: ComplianceReportDef }) {
  const controls = def.controls ?? []
  if (controls.length === 0) return null
  const reviewed = def.mapping_status === 'auditor-reviewed'
  return (
    <div className="mt-2 text-xs text-text-faint" data-testid="mapped-controls">
      <div className="flex flex-wrap items-center gap-1.5">
        <span className="font-medium text-text">{reviewed ? 'Auditor-reviewed mapping' : 'Proposed mapping'}</span>
        {controls.map(c => (
          <span key={`${c.framework}:${c.id}`} className="font-mono text-xs border border-border rounded px-1.5 py-0.5">
            {FRAMEWORK_LABEL[c.framework] ?? c.framework} {c.id}
          </span>
        ))}
      </div>
      {!reviewed && <p className="mt-1">Suggested by this project; not reviewed by an auditor.</p>}
      {def.methodology && (
        <details className="mt-2">
          <summary className="cursor-pointer">How this is calculated</summary>
          <p className="mt-1.5">{def.methodology}</p>
        </details>
      )}
      {def.known_limits && def.known_limits.length > 0 && (
        <div className="mt-2">
          <div className="font-medium text-text">Known limits</div>
          <ul className="list-disc pl-5 mt-0.5">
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

  // ExportButtons exports whatever ReportRowsTable's own filters have
  // currently narrowed the rows down to -- same "export what's on screen"
  // convention this table always had, now just reported back up via this
  // callback since the filter state itself moved into ReportRowsTable.
  const [filteredRows, setFilteredRows] = useState<ComplianceReportRow[]>(rows)

  return (
    <div className="flex flex-col gap-4">
      <div className="flex flex-wrap items-start justify-between gap-x-3 gap-y-2">
        <button type="button" className="btn-secondary text-xs" onClick={onBack}>
          <ArrowLeft size={12} /> Back to reports
        </button>
        <ReportExportButtons
          environment={environment} reportKey={def.key} reportLabel={def.label} range={dateRange.range}
          rows={rows} filteredRows={filteredRows} total={data?.total} truncated={data?.truncated}
          disabledReason={isPlaceholderData ? 'Loading the new date range…' : isError ? 'The report did not load' : undefined}
        />
      </div>

      <PageHeader
        group="Evidence › Compliance Reports"
        title={<>{def.label} <Badge tone="info">{CONTROL_LABEL[def.control] ?? def.control}</Badge></>}
        subtitle={def.description}
      />
      <MappedControls def={def} />

      <DateRangeFields range={dateRange} idPrefix={`report-${def.key}`} />

      <ReportRowsTable
        rows={rows}
        isLoading={isLoading}
        error={isError ? error : null}
        onRetry={() => refetch()}
        retrying={isFetching}
        stale={isPlaceholderData}
        emptyMessage={dateRange.error ? 'Fix the date range to see events.' : 'No events found in this date range.'}
        onFilteredRowsChange={setFilteredRows}
        total={data?.total}
        truncated={data?.truncated}
        completeCsvAbove
      />
    </div>
  )
}
