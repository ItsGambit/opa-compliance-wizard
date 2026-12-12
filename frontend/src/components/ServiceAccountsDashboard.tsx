import { useEffect, useMemo, useRef, useState } from 'react'
import { Loader2, RefreshCw, Search } from 'lucide-react'
import { useEnvironments, useServiceAccountsReport } from '../api/hooks'
import type { ApiErrorBody, SecretsAccessStatus, ServiceAccountCheckoutEntry, ServiceAccountKind, ServiceAccountReportRow, ServiceAccountRotationEntry } from '../types'
import { useRefreshActions, useRefreshStatus } from '../hooks/useRefresh'
import { ageText, scanFreshness, staleBadgeText } from '../utils/refresh'
import { formatDateTime, formatDateTimeZone } from '../utils/format'
import { serviceAccountsReportExportSections } from '../utils/exportSections'
import { HighlightedText, useFuzzyFilter } from '../utils/fuzzySearch'
import {
  ALL,
  DEFAULT_SERVICE_ACCOUNT_FILTERS,
  SERVICE_ACCOUNT_KIND_LABEL,
  countHiddenByScope,
  filterServiceAccountRows,
  rotationSummaryLine,
  serviceAccountFilterOptions,
  serviceAccountIdentityLine,
  serviceAccountScopeLine,
  summarizeServiceAccounts,
  type ServiceAccountFilters,
} from '../utils/serviceAccounts'
import { statusLabel, statusVariant } from '../utils/accessStatus'
import { AuditCell, AuditHistoryCell } from './AuditCells'
import { ExportButtons } from './ExportButtons'
import { ResourceHistoryPanel } from './ResourceHistoryPanel'
import { Select } from './Select'
import { ScanStaleBanner } from './ScanStaleBanner'
import { StatusBadge } from './StatusBadge'

// The SaaS / Okta service-account counterpart of SecretsAccessDashboard
// (5.40.0): one combined view with a type filter rather than two pages --
// both families share the same event family, the same id space and the
// same columns (see create_secret_folders.py's
// build_service_accounts_report_from_archive); only the identity sub-line
// differs. Tenant-wide rather than per-project, because a since-deleted
// account's project is not knowable (events carry no project co-target),
// so "deleted" is only honest against the whole tenant's roster.

const KIND_OPTIONS = [
  { value: ALL, label: 'All types' },
  { value: 'saas', label: 'SaaS app accounts' },
  { value: 'okta', label: 'Okta service accounts' },
]

const STATUS_OPTIONS = [
  { value: ALL, label: 'All statuses' },
  { value: 'active', label: 'Active' },
  { value: 'deleted', label: 'Deleted' },
  { value: 'unknown', label: 'Unknown' },
]

// Module-level so useFuzzyFilter's memoized Fuse index keys off a stable
// array identity (see that hook's own comment).
const FUZZY_KEYS = ['name', 'username', 'app_name', 'okta_user_id', 'project_name', 'resource_group_name']

const UNKNOWN_HINT = 'not in the scan, no delete event'

function SummaryTile({ label, value }: { label: string; value: number }) {
  return (
    <div className="card px-3 py-2 min-w-24">
      <div className="text-lg font-bold text-text leading-tight">{value}</div>
      <div className="text-xs text-text-faint">{label}</div>
    </div>
  )
}

function CheckoutEntry({ entry }: { entry: ServiceAccountCheckoutEntry }) {
  return (
    <span>
      <AuditCell entry={entry} />
      {entry.expires_at && <span className="text-text-faint"> · until {formatDateTime(entry.expires_at)}</span>}
    </span>
  )
}

function RotationEntry({ entry }: { entry: ServiceAccountRotationEntry }) {
  return (
    <span>
      <AuditCell entry={entry} />
      {entry.system_initiated != null && (
        <span className="text-text-faint"> · {entry.system_initiated ? 'scheduled' : 'manual'}</span>
      )}
    </span>
  )
}

function RotationsCell({ row }: { row: ServiceAccountReportRow }) {
  const rot = row.rotations
  if (rot.total === 0) return <span className="text-text-faint">—</span>
  return (
    <span className="inline-flex flex-col gap-0.5">
      <span className="text-text-dim" title="Total rotations recorded in the archive, by outcome">{rotationSummaryLine(rot)}</span>
      <span className="text-xs text-text-faint">last {formatDateTime(rot.last_at)}</span>
      <AuditHistoryCell entries={rot.recent} renderEntry={entry => <RotationEntry entry={entry} />} />
    </span>
  )
}

function AccountsTable({
  results,
  selectedId,
  onSelect,
}: {
  results: { item: ServiceAccountReportRow; matches: { key: string; indices: [number, number][] }[] }[]
  selectedId: string | null
  onSelect: (row: ServiceAccountReportRow) => void
}) {
  return (
    <div className="card p-0 overflow-x-auto">
      <table className="w-full text-sm">
        <thead>
          <tr className="text-left text-xs text-text-faint border-b border-border">
            <th className="px-3 py-1.5 font-medium">Account</th>
            <th className="px-3 py-1.5 font-medium">Type</th>
            <th className="px-3 py-1.5 font-medium">Status</th>
            <th className="px-3 py-1.5 font-medium">Created</th>
            <th className="px-3 py-1.5 font-medium">Assigned / Updated</th>
            <th className="px-3 py-1.5 font-medium">Retrieved</th>
            <th className="px-3 py-1.5 font-medium">Checked out</th>
            <th className="px-3 py-1.5 font-medium">Rotations</th>
            <th className="px-3 py-1.5 font-medium">Deleted</th>
          </tr>
        </thead>
        <tbody>
          {results.map(({ item: row, matches }) => {
            const nameMatch = matches.find(m => m.key === 'name')
            return (
              <tr
                key={row.id}
                onClick={() => onSelect(row)}
                title="Show this account's archived events (date range and filters apply)"
                className={`border-b border-border/50 align-top cursor-pointer hover:bg-bg-hover ${row.id === selectedId ? 'bg-accent-dim/40' : ''}`}
              >
                <td className="px-3 py-1.5">
                  <div className="text-text-dim"><HighlightedText text={row.name || row.id} indices={nameMatch?.indices} /></div>
                  {serviceAccountIdentityLine(row) && <div className="text-xs text-text-faint">{serviceAccountIdentityLine(row)}</div>}
                  <div className="text-xs text-text-faint">
                    {serviceAccountScopeLine(row) || <span title="Not in the stored OPA scan -- its project is not knowable from the archive">— (not in the scan)</span>}
                  </div>
                  {/* Informational only: a freshly registered SaaS account can
                      legitimately sit NOT_SYNCED (see docs/api-notes.md), so
                      sync state is shown as context, never as a finding. */}
                  {(row.sync_status || row.last_password_change_at) && (
                    <div className="text-xs text-text-faint" title="Informational: OPA's sync state for this account as of the stored scan, not a compliance finding">
                      {row.sync_status && <>sync {row.sync_status.toLowerCase()}</>}
                      {row.sync_status && row.last_password_change_at && ' · '}
                      {row.last_password_change_at && <>password changed {formatDateTime(row.last_password_change_at)}</>}
                    </div>
                  )}
                </td>
                <td className="px-3 py-1.5 text-text-dim whitespace-nowrap">{SERVICE_ACCOUNT_KIND_LABEL[row.kind]}</td>
                <td className="px-3 py-1.5">
                  <StatusBadge label={statusLabel(row.status, UNKNOWN_HINT)} variant={statusVariant(row.status)} />
                </td>
                <td className="px-3 py-1.5"><AuditCell entry={row.created} /></td>
                <td className="px-3 py-1.5">
                  <AuditHistoryCell entries={[...row.assigned, ...row.updated].sort((a, b) => (b.at ?? '').localeCompare(a.at ?? ''))} />
                </td>
                <td className="px-3 py-1.5"><AuditHistoryCell entries={row.reveals} /></td>
                <td className="px-3 py-1.5">
                  <AuditHistoryCell entries={row.checkouts} renderEntry={entry => <CheckoutEntry entry={entry} />} />
                </td>
                <td className="px-3 py-1.5"><RotationsCell row={row} /></td>
                <td className="px-3 py-1.5"><AuditCell entry={row.deleted} /></td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

export function ServiceAccountsDashboard() {
  const { data: environments } = useEnvironments()
  const activeEnv = environments?.active ?? undefined
  const { data: report, isLoading, isError, error } = useServiceAccountsReport(activeEnv)
  const [filters, setFilters] = useState<ServiceAccountFilters>(DEFAULT_SERVICE_ACCOUNT_FILTERS)
  const [query, setQuery] = useState('')
  const [selected, setSelected] = useState<{ id: string; label: string } | null>(null)

  const allRows = useMemo(() => report?.accounts ?? [], [report])
  const structuredRows = useMemo(() => filterServiceAccountRows(allRows, filters), [allRows, filters])
  // The fuzzy search is the LAST filter, applied here (not inside the
  // table) so the summary tiles and the export agree with exactly what
  // the table shows.
  const results = useFuzzyFilter(structuredRows, query, FUZZY_KEYS)
  const visibleRows = useMemo(() => results.map(r => r.item), [results])
  const summary = useMemo(() => summarizeServiceAccounts(visibleRows), [visibleRows])
  const exportSections = useMemo(
    () => serviceAccountsReportExportSections(visibleRows, report?.roster ? { builtAt: report.roster.built_at, edited: !!report.roster.modified_at } : undefined),
    [visibleRows, report?.roster],
  )
  const options = useMemo(() => serviceAccountFilterOptions(allRows, filters.resourceGroupId), [allRows, filters.resourceGroupId])
  const resourceGroupOptions = useMemo(() => [{ value: ALL, label: 'All resource groups' }, ...options.resourceGroups], [options.resourceGroups])
  const projectOptions = useMemo(() => [{ value: ALL, label: 'All projects' }, ...options.projects], [options.projects])
  const hiddenByScope = useMemo(() => countHiddenByScope(allRows, filters), [allRows, filters])

  const errorBody = (error as (Error & { body?: ApiErrorBody & { reason?: string } }) | undefined)?.body
  const notSynced = isError && errorBody?.reason === 'not_synced'
  const noScan = isError && errorBody?.reason === 'no_scan'

  // 5.66.0: the roster is the stored OPA scan, so Refresh starts the OPA part of the refresh job (the same job as "Refresh OPA scan") and
  // shows its progress here; the report reloads when the job ends (the footer's watcher reloads every archive-backed view).
  const { start: startRefresh } = useRefreshActions(activeEnv)
  const { data: refreshStatus } = useRefreshStatus(activeEnv)
  const opaPart = refreshStatus?.parts?.opa
  const scanRunning = refreshStatus?.status === 'running' && !!opaPart && (opaPart.state === 'running' || opaPart.state === 'pending')
  const [starting, setStarting] = useState(false)
  useEffect(() => { if (scanRunning) setStarting(false) }, [scanRunning])
  const refreshing = starting || scanRunning
  const startScan = () => {
    setStarting(true)
    void startRefresh(['opa'], 'Refresh').then(out => { if (!out) setStarting(false) })
  }
  // The end of the scan is announced once (the visible card below is aria-hidden: its steps change every few seconds).
  const [announce, setAnnounce] = useState('')
  const wasRefreshing = useRef(false)
  useEffect(() => {
    // Only the end is announced here: the start already is (the "Refresh started" toast is a live region).
    if (!refreshing && wasRefreshing.current) setAnnounce('The OPA scan finished. The report is reloading.')
    wasRefreshing.current = refreshing
  }, [refreshing])
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => { const id = setInterval(() => setNow(Date.now()), 60_000); return () => clearInterval(id) }, [])
  const builtAt = report?.roster?.built_at ?? null
  const staleText = builtAt ? staleBadgeText(builtAt, now) : null
  const freshness = builtAt ? scanFreshness(builtAt, now) : 'unknown'
  const scanStep = [...(opaPart?.steps ?? [])].reverse().find(s => s.detail)?.detail
  const noEnvironment = isError && !!errorBody?.error?.includes('No active environment')

  const setFilter = <K extends keyof ServiceAccountFilters>(key: K, value: ServiceAccountFilters[K]) => {
    setSelected(null)
    setFilters(prev => {
      const next = { ...prev, [key]: value }
      // A project belongs to one resource group -- changing the group
      // resets the project so a stale (out-of-scope) project can't hide
      // every row.
      if (key === 'resourceGroupId') next.projectId = ALL
      return next
    })
  }

  const setSearch = (value: string) => {
    setSelected(null) // the selected row may no longer be on screen
    setQuery(value)
  }

  return (
    <div className="flex flex-col gap-4">
      <div className="card p-3 flex flex-wrap items-end justify-between gap-4">
        <div className="flex flex-wrap items-end gap-4">
          <div className="flex flex-col gap-1">
            <span className="section-label">Type</span>
            <Select ariaLabel="Type" value={filters.kind} onValueChange={v => setFilter('kind', v as typeof ALL | ServiceAccountKind)} placeholder="Type" options={KIND_OPTIONS} />
          </div>
          <div className="flex flex-col gap-1">
            <span className="section-label">Status</span>
            <Select ariaLabel="Status" value={filters.status} onValueChange={v => setFilter('status', v as typeof ALL | SecretsAccessStatus)} placeholder="Status" options={STATUS_OPTIONS} />
          </div>
          <div className="flex flex-col gap-1">
            <span className="section-label">Resource group</span>
            <Select ariaLabel="Resource group"
              value={filters.resourceGroupId}
              onValueChange={v => setFilter('resourceGroupId', v)}
              placeholder="Resource group"
              disabled={!report}
              options={resourceGroupOptions}
            />
          </div>
          <div className="flex flex-col gap-1">
            <span className="section-label">Project</span>
            <Select ariaLabel="Project"
              value={filters.projectId}
              onValueChange={v => setFilter('projectId', v)}
              placeholder="Project"
              disabled={!report}
              options={projectOptions}
            />
          </div>
          <div className="flex flex-col gap-1">
            <span className="section-label">Search</span>
            <div className="relative">
              <Search size={13} aria-hidden="true" className="absolute left-2 top-1/2 -translate-y-1/2 text-text-faint" />
              <input
                type="text"
                aria-label="Search service accounts"
                value={query}
                onChange={e => setSearch(e.target.value)}
                placeholder="Name, username, app, project…"
                className="text-input pl-7 min-w-56"
              />
            </div>
          </div>
        </div>
        <div className="flex items-center gap-2">
          {!noScan && (
            <button
              type="button"
              className="btn-secondary max-[560px]:min-h-9"
              aria-disabled={refreshing}
              aria-describedby="sa-refresh-help"
              onClick={() => { if (!refreshing) startScan() }}
              title="Runs a full OPA scan (the same as Refresh OPA scan in the Access Explorer; it can take a while on a large tenant) and reloads this report. It does not read Okta or sync the System Log."
            >
              {refreshing ? <Loader2 size={13} aria-hidden="true" className="animate-spin" /> : <RefreshCw size={13} aria-hidden="true" />} {refreshing ? 'Refreshing…' : 'Refresh OPA scan'}
            </button>
          )}
          <span id="sa-refresh-help" className="sr-only">Runs a full OPA scan for the account list. It does not read Okta or sync the System Log.</span>
          <ExportButtons sections={exportSections} filenameBase="opa-service-accounts" />
        </div>
      </div>

      {isLoading && <span className="text-sm text-text-faint" role="status">Loading the service accounts from the stored OPA scan and the archive…</span>}

      <span role="status" className="sr-only" data-testid="scan-announce">{announce}</span>
      {refreshing && (
        <div className="card p-2.5 text-xs text-text-dim flex items-center gap-2" aria-hidden="true">
          <Loader2 size={13} className="animate-spin text-accent-text" />
          <span>Reading OPA for the account list{scanStep ? `: ${scanStep}.` : '…'} This report reloads when it finishes.</span>
        </div>
      )}

      {noScan && (
        <div className="card p-3 text-sm text-text-dim flex flex-col gap-2 items-start">
          <span>No OPA scan yet. This report lists the service accounts an OPA scan finds, with their history from the archive. Start a scan to fill it in.</span>
          <button type="button" className="btn-secondary max-[560px]:min-h-9" aria-disabled={refreshing} onClick={() => { if (!refreshing) startScan() }}>
            {refreshing ? <Loader2 size={13} aria-hidden="true" className="animate-spin" /> : <RefreshCw size={13} aria-hidden="true" />} {refreshing ? 'Refreshing…' : 'Start OPA scan'}
          </button>
        </div>
      )}

      {notSynced && (
        <div className="card p-3 text-sm text-loss">
          This environment has not completed a compliance sync yet. Run <span className="font-medium">Sync now</span> in the
          footer first — the Service Accounts report is sourced from the compliance archive, so there is nothing to show
          until one has run.
        </div>
      )}

      {noEnvironment && (
        <div className="card p-3 text-sm text-loss">No active environment configured. Use the Environments control in the sidebar to set one up.</div>
      )}

      {isError && !notSynced && !noScan && !noEnvironment && (
        <div className="card p-3 text-sm text-loss">Could not load the service accounts report: {(error as Error).message}</div>
      )}

      {report && (
        <>
          {report.truncated && (
            <div className="card p-2.5 text-xs text-loss">
              The archive holds {report.event_total.toLocaleString()} lifecycle / reveal / checkout events for service accounts, but
              only the newest portion fit the server-side load cap — the oldest creates and deletes may be missing, so an
              "unknown" status below may really be older history that was cut off.
            </div>
          )}

          {builtAt && staleText && !refreshing && (
            <ScanStaleBanner builtAt={builtAt} now={now} subject="The account list" onRefresh={startScan} />
          )}

          {builtAt && (
            <span className="inline-flex flex-wrap items-center gap-2 self-start rounded-[var(--radius)] border border-border bg-bg-card px-2.5 py-1.5 text-xs text-text-dim">
              <span className="text-text-faint">OPA scan as of</span> {formatDateTimeZone(builtAt)}
              <span className="text-text-faint">·</span> {ageText(builtAt, now)}
              {refreshing ? <StatusBadge label="Refreshing…" variant="exists" />
                : staleText ? <StatusBadge label={staleText} variant={freshness === 'very_stale' ? 'error' : 'warn'} />
                : <StatusBadge label="Current" variant="active" />}
              {report.roster.modified_at && <StatusBadge label="Edited since the scan" variant="neutral" />}
            </span>
          )}
          {(report.roster.incomplete_projects ?? 0) > 0 && (
            <div className="card p-2.5 text-xs text-warn">
              <StatusBadge label="Incomplete roster" variant="warn" /> The scan could not read the account lists of {report.roster.incomplete_projects} project{report.roster.incomplete_projects === 1 ? '' : 's'} (the service key may not be allowed to), so accounts in {report.roster.incomplete_projects === 1 ? 'it' : 'them'} are missing below and may show as deleted or unknown.
              {(report.roster.incomplete_project_names ?? []).length > 0 && (
                <> Not read: {(report.roster.incomplete_project_names ?? []).join(', ')}{(report.roster.incomplete_projects ?? 0) > (report.roster.incomplete_project_names ?? []).length ? ` and ${(report.roster.incomplete_projects ?? 0) - (report.roster.incomplete_project_names ?? []).length} more` : ''}.</>
              )}
            </div>
          )}

          <div className="flex flex-wrap gap-2">
            <SummaryTile label="Accounts" value={summary.total} />
            <SummaryTile label="SaaS app" value={summary.saas} />
            <SummaryTile label="Okta" value={summary.okta} />
            <SummaryTile label="Active" value={summary.active} />
            <SummaryTile label="Deleted" value={summary.deleted} />
            <SummaryTile label="Unknown" value={summary.unknown} />
          </div>

          <p className="text-xs text-text-faint">
            Accounts from the stored OPA scan ({report.walked.projects} project{report.walked.projects === 1 ? '' : 's'} across{' '}
            {report.walked.resource_groups} resource group{report.walked.resource_groups === 1 ? '' : 's'}), merged with locally-preserved
            history back to {formatDateTime(report.oldest_captured_at)} — beyond that (or for anything not yet captured before
            compliance sync was turned on), an account with no history shown may simply predate local capture, not necessarily be
            untouched. An account created or deleted since the scan shows up after the next refresh. "Unknown" means the account is not in
            the scan and the archive holds no successful delete event for it — never inferred. Tiles and export reflect the filters and search above.
            {report.excluded.other_account_types > 0 && (
              <> Database, Active Directory and server accounts ({report.excluded.other_account_types}) share the same event types and
              are deliberately left out of this report — see the Resources tab for their live inventory.</>
            )}
            {report.excluded.unclassified > 0 && (
              <> {report.excluded.unclassified} account id{report.excluded.unclassified === 1 ? '' : 's'} in the archive carried no
              recognisable account-family marker and {report.excluded.unclassified === 1 ? 'was' : 'were'} not guessed into either type.</>
            )}
            {report.warnings.conflicting_family_markers > 0 && (
              <> {report.warnings.conflicting_family_markers} account{report.warnings.conflicting_family_markers === 1 ? '' : 's'} had
              conflicting account-family markers across {report.warnings.conflicting_family_markers === 1 ? 'its' : 'their'} events (the
              live roster's type was used where available; see the server log).</>
            )}
            {hiddenByScope > 0 && (
              <> {hiddenByScope} account{hiddenByScope === 1 ? '' : 's'} not in the scan {hiddenByScope === 1 ? 'is' : 'are'} hidden
              by the resource group / project filter — a deleted account's project is not knowable from the archive.</>
            )}
          </p>

          {allRows.length === 0 ? (
            <span className="text-xs text-text-faint">No SaaS app or Okta service accounts found in the stored OPA scan or the archive.</span>
          ) : structuredRows.length === 0 ? (
            <span className="text-xs text-text-faint">No service accounts match the current filters.</span>
          ) : results.length === 0 ? (
            <span className="text-xs text-text-faint">No service accounts match "{query}".</span>
          ) : (
            <AccountsTable
              results={results}
              selectedId={selected?.id ?? null}
              onSelect={row => setSelected(prev => (prev?.id === row.id ? null : { id: row.id, label: row.name || row.id }))}
            />
          )}

          {selected && (
            <ResourceHistoryPanel
              resourceId={selected.id}
              resourceLabel={selected.label}
              matchByName={false}
              onClose={() => setSelected(null)}
            />
          )}
        </>
      )}
    </div>
  )
}
