import { useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { AlertTriangle, Download, PackageCheck } from 'lucide-react'
import { useEnvironments, useFrameworks, useReportDefs, useSyncStatus } from '../api/hooks'
import type { ComplianceControl, ComplianceReportDef, FrameworkId, FrameworkInfo } from '../types'
import { ComplianceReportDetail } from './ComplianceReportDetail'
import { toast } from '../hooks/useToast'
import { ErrorNotice } from './ErrorNotice'
import { Badge } from './ui/Badge'
import { Table, TH, TR, TD } from './ui/DataTable'
import { PageHeader } from './ui/PageHeader'
import { Tabs } from './ui/Tabs'
import { ViewBar } from './ui/ViewBar'
import { CRITERIA } from '../utils/route'
import { FRAMEWORK_OPTIONS, FRAMEWORK_WORDS, RELATION_WORD, areasOf, asFramework, frameworkOf, mappingsOf } from '../utils/frameworks'
import { GroupingNotes } from './FrameworkGroupings'
import { pageMeta } from '../utils/pageMeta'
import { CARD_EXPORT_DAYS, cardExportRange, downloadReportCsv, eventCount } from '../utils/reportExports'

const CONTROL_LABELS: Record<ComplianceControl, string> = {
  CC6: 'Access controls, CC6',
  CC7: 'System operations, CC7',
  CC8: 'Change management, CC8',
}

const CONTROL_ORDER: ComplianceControl[] = [...CRITERIA]

/** The ids a report is mapped to under one framework (SOC 2 reads the single `control` of an older server when it sends no mappings). */
function criteriaOf(def: ComplianceReportDef, framework: FrameworkId): string[] {
  if (def.controls?.length) return mappingsOf(def, framework).map(c => c.id)
  return framework === 'soc2' ? [def.control] : []
}

/** The tabs a report belongs to under one framework: the family of "CC6.1", an Annex A section, a SOX area. A report mapped to two groups is in both. */
function familiesOf(def: ComplianceReportDef, framework: FrameworkId, info: FrameworkInfo | undefined): string[] {
  if (framework === 'soc2' && (!info || !def.controls?.length)) return [...new Set(criteriaOf(def, framework).map(id => id.split('.')[0]))]
  return areasOf(def, info, framework)
}

/** One report as a table row. The CSV button is always visible (it used to appear on hover only, which a keyboard or a touch screen never saw). */
function ReportRow({ def, environment, onClick, framework, info }: { def: ComplianceReportDef; environment: string | undefined; onClick: () => void; framework: FrameworkId; info: FrameworkInfo | undefined }) {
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
  const mapped = mappingsOf(def, framework, info)
  const notMapped = (def.not_mapped ?? []).find(n => n.framework === framework)

  return (
    <TR>
      <TD keep>
        <button type="button" onClick={onClick} className="btn-link text-left text-sm font-semibold no-underline hover:underline">{def.label}</button>
      </TD>
      <TD>
        {mapped.length > 0 || !def.controls?.length ? (
          <span className="flex flex-wrap gap-1">
            {(mapped.length ? mapped.map(m => ({ id: m.id, word: m.confidence ? RELATION_WORD[m.confidence] : '' })) : criteriaOf(def, framework).map(id => ({ id, word: '' }))).map(m => (
              <span key={m.id}><Badge tone="outline">{m.id}</Badge>{m.word && <span className="sr-only">, {m.word}</span>}</span>
            ))}
          </span>
        ) : <span className="text-xs text-text-faint">Not mapped</span>}
      </TD>
      <TD>
        <span className="text-[0.8125rem] leading-snug">{def.description}</span>
        {notMapped && mapped.length === 0 && def.controls?.length ? <span className="mt-1 block text-xs text-text-faint">{notMapped.reason}</span> : null}
      </TD>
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
  /** 5.71.0: the framework the list is grouped under (SOC 2 when absent) and the call that changes it. */
  framework?: string | null
  onFrameworkChange?: (framework: FrameworkId) => void
  /** The open report's key, or null for the home grid. Controlled by
   * App.tsx's hash route (5.40.1) so opening a report is a browser
   * history entry and the back button returns here instead of leaving
   * the app. An unknown key (e.g. a stale link) just shows the grid. */
  selectedReport: string | null
  /** 5.64.0: the days an opened report starts on (from the route). */
  initialRange?: { from: string; to: string } | null
  onSelectReport: (key: string | null) => void
  /** 5.53.0: opens the Evidence package page (it replaced "Export all (CSV)" here; one export path for everything is 5.54.0). */
  onOpenEvidencePackage?: () => void
  /** 5.57.0: the criterion tab, from the hash query (`?criterion=CC6`); null is "All". Optional so the list also works on its own. */
  criterion?: string | null
  onCriterionChange?: (criterion: string | null) => void
}

export function ComplianceReports({ selectedReport, initialRange, onSelectReport, onOpenEvidencePackage, criterion: criterionProp, onCriterionChange, framework: frameworkProp, onFrameworkChange }: Props) {
  const [localCriterion, setLocalCriterion] = useState<string | null>(null)
  const criterion = criterionProp !== undefined ? criterionProp : localCriterion
  const setCriterion = (c: string | null) => { if (onCriterionChange) onCriterionChange(c); else setLocalCriterion(c) }
  const [localFramework, setLocalFramework] = useState<FrameworkId>('soc2')
  const framework = frameworkProp !== undefined ? asFramework(frameworkProp) : localFramework
  const setFramework = (f: FrameworkId) => { if (onFrameworkChange) onFrameworkChange(f); else { setLocalFramework(f); setLocalCriterion(null) } }
  const { data: frameworks } = useFrameworks()
  const info = frameworkOf(frameworks, framework)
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
      return <ComplianceReportDetail def={def} environment={activeEnv} onBack={() => onSelectReport(null)} initialRange={initialRange} />
    }
  }

  const all = reports ?? []
  const shown = criterion ? all.filter(r => familiesOf(r, framework, info).includes(criterion)) : all
  // One tab per group that has a report, in the framework's order; a group in the URL that has none still opens (an empty tab), so a stale link says so.
  const groups: { id: string; name: string }[] = info ? info.areas : CONTROL_ORDER.map(c => ({ id: c, name: CONTROL_LABELS[c] }))
  const tabs = [
    { value: 'all', label: 'All', count: all.length },
    ...groups.filter(g => all.some(r => familiesOf(r, framework, info).includes(g.id)) || g.id === criterion)
      .map(g => ({ value: g.id, label: g.name, count: all.filter(r => familiesOf(r, framework, info).includes(g.id)).length })),
  ]
  const words = FRAMEWORK_WORDS[framework]
  const groupName = (id: string) => groups.find(g => g.id === id)?.name ?? id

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

      <fieldset className="m-0 flex flex-wrap items-center gap-x-5 gap-y-1 border-0 p-0" data-testid="list-framework">
        <legend className="section-label mb-1 p-0">Framework</legend>
        {FRAMEWORK_OPTIONS.map(o => (
          <label key={o.id} className="flex items-center gap-1.5 text-sm text-text max-[759px]:min-h-11">
            <input type="radio" name="list-framework" checked={framework === o.id} onChange={() => setFramework(o.id)} /> {o.label}
          </label>
        ))}
      </fieldset>
      {framework !== 'soc2' && frameworks && (
        <GroupingNotes label={frameworks.texts.label} disclaimer={frameworks.texts.disclaimer} notes={info?.note ?? []} />
      )}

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

      {reports && reports.length > 0 && (
        <>
          <div className="flex flex-col gap-3">
            <ViewBar page="reports" selection={criterion ? [criterion] : []} onApply={sel => setCriterion(sel[0] ?? null)} what="reports list" />
            <Tabs label={words.tab} idBase="criterion" panelId="criterion-panel" value={criterion ?? 'all'} options={tabs}
              onChange={v => setCriterion(v === 'all' ? null : v)} />
          </div>
          <p className="m-0 text-xs text-text-dim" role="status">
            {criterion ? `${shown.length} of ${all.length} report${all.length === 1 ? '' : 's'} map to ${groupName(criterion)}.` : `${all.length} report${all.length === 1 ? '' : 's'}.`}
          </p>
          <div role="tabpanel" id="criterion-panel" aria-labelledby={`criterion-tab-${criterion ?? 'all'}`}>
            {shown.length > 0 ? (
              <Table aria-label="Compliance reports" compact="scroll" minWidth={760}>
                <thead>
                  <tr><TH keep>Report</TH><TH>{words.column}</TH><TH>Covers</TH><TH align="right">{/* UI-14: this count covers the whole archive; the report itself opens on the last 90 days. */}Events, all time</TH><TH keep align="right">Actions</TH></tr>
                </thead>
                <tbody>
                  {shown.map(def => (
                    <ReportRow key={def.key} def={def} environment={activeEnv} framework={framework} info={info} onClick={() => onSelectReport(def.key)} />
                  ))}
                </tbody>
              </Table>
            ) : (
              <div className="text-sm text-text-dim">{framework === 'soc2' ? 'No report maps to this criterion.' : 'No report maps to this group.'}</div>
            )}
          </div>
        </>
      )}
      {reports && reports.length === 0 && (
        <div className="text-sm text-text-faint">No reports available.</div>
      )}
      <p className="m-0 text-xs text-text-faint">Mappings are suggested by this project and not reviewed by an auditor.</p>
    </div>
  )
}
