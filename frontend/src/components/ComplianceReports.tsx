import { useMutation } from '@tanstack/react-query'
import { AlertTriangle, Download, PackageCheck } from 'lucide-react'
import { useEnvironments, useReportDefs, useSyncStatus } from '../api/hooks'
import type { ComplianceControl, ComplianceReportDef } from '../types'
import { ComplianceReportDetail } from './ComplianceReportDetail'
import { toast } from '../hooks/useToast'
import { ErrorNotice } from './ErrorNotice'
import { Badge } from './ui/Badge'
import { GroupRow, Table, TH, TR, TD } from './ui/DataTable'
import { PageHeader } from './ui/PageHeader'
import { pageMeta } from '../utils/pageMeta'
import { CARD_EXPORT_DAYS, cardExportRange, downloadReportCsv, eventCount } from '../utils/reportExports'

const CONTROL_LABELS: Record<ComplianceControl, string> = {
  CC6: 'Access controls, CC6',
  CC7: 'System operations, CC7',
  CC8: 'Change management, CC8',
}

const CONTROL_ORDER: ComplianceControl[] = ['CC6', 'CC7', 'CC8']

/** One report as a table row. The CSV button is always visible (it used to appear on hover only, which a keyboard or a touch screen never saw). */
function ReportRow({ def, environment, onClick }: { def: ComplianceReportDef; environment: string | undefined; onClick: () => void }) {
  // UI-14 (external review, 2026-10-05): a pending state (no duplicate downloads from impatient clicks) and an error toast (a failed
  // export used to be a silent unhandled rejection).
  // 5.53.0: the file comes from the server (every event of the range, no 1,000-row cut) for the report's default range, the last 90 UTC
  // days. The range is stated on the button so the file is never taken for "all time".
  const range = cardExportRange()
  const exportMutation = useMutation({
    mutationFn: () => downloadReportCsv(environment as string, def.key, range.from, range.to),
    onSuccess: ({ rows }) => {
      if (rows !== null) toast({ title: `Exported "${def.label}"`, description: `${eventCount(rows)}, ${range.from} to ${range.to} (UTC).`, variant: 'success' })
    },
    onError: (err: Error) => toast({ title: `Could not export "${def.label}"`, description: err.message, variant: 'error' }),
  })
  const criteria = def.controls?.length ? def.controls.map(c => c.id) : [def.control]

  return (
    <TR>
      <TD keep>
        <button type="button" onClick={onClick} className="btn-link text-left text-sm font-semibold no-underline hover:underline">{def.label}</button>
      </TD>
      <TD>
        <span className="flex flex-wrap gap-1">{criteria.map(id => <Badge key={id} tone="outline">{id}</Badge>)}</span>
      </TD>
      <TD><span className="text-[0.8125rem] leading-snug">{def.description}</span></TD>
      <TD align="right" num>{def.count ?? '—'}</TD>
      <TD keep>
        <span className="flex items-center justify-end gap-1.5">
          <button type="button" className="btn-secondary btn-sm" onClick={onClick} aria-label={`Open ${def.label}`}>Open</button>
          <button
            type="button"
            title={`Export "${def.label}" as CSV: every event from ${range.from} to ${range.to} (UTC, the last ${CARD_EXPORT_DAYS} days). Open the report to choose another range.`}
            aria-label={`Export ${def.label} as CSV`}
            disabled={exportMutation.isPending || !environment}
            className="btn-secondary btn-sm"
            onClick={() => exportMutation.mutate()}
          >
            {exportMutation.isPending
              ? <span className="inline-block h-3 w-3 animate-spin rounded-full border-2 border-accent border-t-transparent" aria-hidden="true" />
              : <Download size={13} aria-hidden="true" />}
            CSV
          </button>
        </span>
      </TD>
    </TR>
  )
}

interface Props {
  /** The open report's key, or null for the home grid. Controlled by
   * App.tsx's hash route (5.40.1) so opening a report is a browser
   * history entry and the back button returns here instead of leaving
   * the app. An unknown key (e.g. a stale link) just shows the grid. */
  selectedReport: string | null
  onSelectReport: (key: string | null) => void
  /** 5.53.0: opens the Evidence package page (it replaced "Export all (CSV)" here; one export path for everything is 5.54.0). */
  onOpenEvidencePackage?: () => void
}

export function ComplianceReports({ selectedReport, onSelectReport, onOpenEvidencePackage }: Props) {
  const { data: environments } = useEnvironments()
  const activeEnv = environments?.active ?? undefined  // null (no active env) -> undefined, which the hooks treat as "disabled"
  const { data: reports, isError: reportsError, error: reportsErrorValue, refetch: refetchReports, isFetching: reportsFetching } = useReportDefs(activeEnv)
  // Phase 10: point-in-time, non-polling read (see useSyncStatus's own
  // doc comment) -- this page just needs to know "is the data behind
  // these reports currently degraded," not live sync progress.
  const { data: syncStatus } = useSyncStatus(activeEnv)

  if (selectedReport && reports) {
    const def = reports.find(r => r.key === selectedReport)
    if (def) {
      return <ComplianceReportDetail def={def} environment={activeEnv} onBack={() => onSelectReport(null)} />
    }
  }

  const grouped = CONTROL_ORDER.map(control => ({
    control,
    reports: (reports ?? []).filter(r => r.control === control),
  })).filter(g => g.reports.length > 0)

  const syncState = syncStatus?.sync_state

  const meta = pageMeta({ tab: 'reports', reportsSubTab: 'browse' })
  return (
    <div className="flex flex-col gap-4">
      <PageHeader
        group={meta.group}
        title={meta.title}
        count={reports ? `${reports.length} report${reports.length === 1 ? '' : 's'}` : undefined}
        subtitle={<>{meta.subtitle} Each CSV covers the last {CARD_EXPORT_DAYS} days; open a report to choose another range.</>}
        primary={
          <button type="button" className="btn-secondary" onClick={() => onOpenEvidencePackage?.()} disabled={!onOpenEvidencePackage}>
            <PackageCheck size={14} aria-hidden="true" /> Build an evidence package…
          </button>
        }
      />

      {/* Phase 10: shown by default, not dismissible -- a compliance report viewer must never silently see partial/stale data presented as
          complete. Scoped to the MOST RECENT sync's status (not "any day in this report's window"), which is what sync_state actually tracks today. */}
      {syncState?.last_sync_status === 'error' && (
        <div className="card flex items-start gap-2 p-2.5 text-xs text-loss">
          <AlertTriangle size={14} className="mt-0.5 shrink-0" aria-hidden="true" />
          <div>
            This report's source data has a known gap — the last sync for{' '}
            <span className="font-medium">{activeEnv}</span> failed: {syncState.last_sync_error}.{' '}
            {syncState.last_sync_completed_at
              ? `Last successful sync: ${new Date(syncState.last_sync_completed_at).toLocaleString()}.`
              : 'No successful sync has completed yet.'}
          </div>
        </div>
      )}

      {/* UI-04: a failed list used to read "Loading reports…" forever. */}
      {reportsError && (
        <ErrorNotice title="Could not load the reports" error={reportsErrorValue} onRetry={() => refetchReports()} retrying={reportsFetching} />
      )}
      {!reports && !reportsError && <div className="text-sm text-text-faint">Loading reports…</div>}

      {grouped.length > 0 && (
        <Table aria-label="Compliance reports" compact="scroll" minWidth={760}>
          <thead>
            <tr><TH keep>Report</TH><TH>Criteria</TH><TH>Covers</TH><TH align="right">{/* UI-14: this count covers the whole archive; the report itself opens on the last 90 days. */}Events, all time</TH><TH keep align="right">Actions</TH></tr>
          </thead>
          {/* The CC6 / CC7 / CC8 groups stay as heading rows until the criterion tabs of a later release. */}
          {grouped.map(({ control, reports: controlReports }) => (
            <tbody key={control}>
              <GroupRow colSpan={5}>{CONTROL_LABELS[control]}</GroupRow>
              {controlReports.map(def => (
                <ReportRow key={def.key} def={def} environment={activeEnv} onClick={() => onSelectReport(def.key)} />
              ))}
            </tbody>
          ))}
        </Table>
      )}
      {reports && reports.length === 0 && (
        <div className="text-sm text-text-faint">No reports available.</div>
      )}
      <p className="m-0 text-xs text-text-faint">Mappings are suggested by this project and not reviewed by an auditor.</p>
    </div>
  )
}
