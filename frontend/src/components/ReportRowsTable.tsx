import { useEffect, useMemo, useState } from 'react'
import { X } from 'lucide-react'
import type { ComplianceReportRow } from '../types'
import { formatDateTime } from '../utils/format'
import { HighlightedText, useFuzzyFilter } from '../utils/fuzzySearch'

// The resource_type_detail -> label map lives in utils/resourceTypeLabels.ts
// (5.40.0) so the CSV export shows the same labels as this table.
import { resourceTypeLabel } from '../utils/resourceTypeLabels'
import { ErrorNotice } from './ErrorNotice'
import { Badge } from './ui/Badge'

/** The viewer's zone, for the Timestamp header (UI-18: the date pickers are
 * UTC days; the times in the table are local). */
function localZoneLabel(): string {
  try {
    return Intl.DateTimeFormat().resolvedOptions().timeZone || 'local time'
  } catch {
    return 'local time'
  }
}

// Email + Okta resource ID, shown together under the resource's display
// name -- a display name alone isn't a unique identifier (two real users/
// resources in the same tenant can share one), which matters most for
// exactly the reports where "prove who was specifically affected" is the
// point (Provisioning & De-provisioning, Role/Group Changes, Admin
// Privilege Grants). "unknown" is a real Okta-emitted placeholder value
// (e.g. on a UserGroup target), not a real identifier -- excluded.
function resourceIdentifierLine(row: { resource: string; resource_id: string; resource_alternate_id: string }): string {
  const parts: string[] = []
  if (row.resource_alternate_id && row.resource_alternate_id !== 'unknown' && row.resource_alternate_id !== row.resource) {
    parts.push(row.resource_alternate_id)
  }
  // Many resource types have no separate "alternate id"/email at all -- the
  // API just repeats the same id in both fields (confirmed live 2026-09-30,
  // e.g. a Service Account target) -- showing it twice is noise, not a real
  // second identifier, so it's only added here when actually distinct.
  if (row.resource_id && row.resource_id !== row.resource_alternate_id) parts.push(row.resource_id)
  return parts.join(' · ')
}

/** Login (email) and Okta id of a row's second target, shown under its name. "unknown" is a placeholder, not an id. */
function relatedIdentifierLine(row: { related_resource?: string; related_alternate_id?: string; related_id?: string }): string {
  const parts: string[] = []
  const alt = row.related_alternate_id
  if (alt && alt !== 'unknown' && alt !== row.related_resource) parts.push(alt)
  if (row.related_id && row.related_id !== 'unknown' && row.related_id !== alt) parts.push(row.related_id)
  return parts.join(' · ')
}

// "Who did this and from where" together -- client IP/location from
// Okta's own client.ipAddress/geographicalContext (see audit_store.py's
// _four_field_row). Empty for most non-auth event types (e.g. a
// system-triggered PAM credential rotation has no originating client at
// all) -- omitted entirely rather than shown as an empty "from: " line.
function clientLocationLine(row: { client_ip: string; client_geo: string }): string {
  const parts: string[] = []
  if (row.client_ip) parts.push(row.client_ip)
  if (row.client_geo) parts.push(row.client_geo)
  return parts.join(' · ')
}

/** SUCCESS (and ALLOW) is ok, FAILURE (and DENY) is bad, anything else neutral. The word itself is the server's and stays as it is. */
function outcomeTone(outcome: string): 'ok' | 'bad' | 'neutral' {
  const o = outcome.toUpperCase()
  if (o === 'SUCCESS' || o === 'ALLOW') return 'ok'
  if (o === 'DENY' || o === 'FAILURE') return 'bad'
  return 'neutral'
}

interface Props {
  rows: ComplianceReportRow[]
  isLoading: boolean
  emptyMessage: string
  /** Lets a caller (e.g. ComplianceReportDetail) read the currently
   * filtered set back out, e.g. for ExportButtons -- "export what's on
   * screen", same convention this table already established. */
  onFilteredRowsChange?: (rows: ComplianceReportRow[], filters: string[]) => void
  /** UI-03/DATA-07 (external review, 2026-10-05): the real, uncapped
   * count for the current filters (ComplianceReportResponse/
   * ResourceHistoryResponse's own `total`) and whether `rows` is a
   * partial result (`truncated`). Both callers of this table pass these
   * straight through from the API response -- a report/history view used
   * to present a server-side-capped `rows` as if it were the complete
   * evidence window, with nothing on screen saying otherwise. Omit both
   * (or pass truncated=false) when the caller has no such concept. */
  total?: number
  truncated?: boolean
  /** 5.53.0: the page has a CSV export that comes from the server and covers the whole range (the report page); the
   * resource history's export still writes only the rows listed, and its banner says so. */
  completeCsvAbove?: boolean
  /** UI-04: a failed load. Rendered as an error with Retry -- never as the
   * empty message, which would read as "nothing happened". */
  error?: unknown
  onRetry?: () => void
  retrying?: boolean
  /** The rows shown are the previous date range's while the new one loads. */
  stale?: boolean
}

/** The filterable report-rows table -- extracted out of
 * ComplianceReportDetail (2026-09-30) so the Resources tab's per-resource
 * history drill-down can render the exact same table/filter/highlight
 * behavior against a DIFFERENT data source (resource_history instead of
 * run_report) without duplicating this whole block. Owns its own filter
 * state internally (User/Action/Affected-Resource fuzzy text filters +
 * Outcome dropdown, same as before this extraction) -- callers only see
 * the rendered table plus, optionally, the filtered rows via
 * onFilteredRowsChange. */
export function ReportRowsTable({ rows, isLoading, emptyMessage, onFilteredRowsChange, total, truncated, completeCsvAbove, error, onRetry, retrying, stale }: Props) {
  const [userFilter, setUserFilter] = useState('')
  const [actionFilter, setActionFilter] = useState('')
  const [resourceFilter, setResourceFilter] = useState('')
  const [outcomeFilter, setOutcomeFilter] = useState('')

  const outcomeOptions = useMemo(
    () => [...new Set(rows.map(r => r.outcome).filter(Boolean))].sort(),
    [rows]
  )

  // UI-18: an outcome that the new rows no longer contain used to stay
  // selected and keep filtering, under a dropdown that showed "All".
  useEffect(() => {
    if (outcomeFilter && !outcomeOptions.includes(outcomeFilter)) setOutcomeFilter('')
  }, [outcomeFilter, outcomeOptions])

  // Three independent fuzzy passes over the FULL row set (not progressively
  // narrowed) -- each column's filter is its own question ("does this row's
  // user match?"), so the three results are intersected by uuid below
  // rather than one filter narrowing what the next one can even see. A
  // blank query short-circuits to "every row, no matches" (see
  // useFuzzyFilter), so an unused filter box is a true no-op here.
  const userResults = useFuzzyFilter(rows, userFilter, ['user', 'actor_alternate_id'])
  const actionResults = useFuzzyFilter(rows, actionFilter, ['action'])
  const resourceResults = useFuzzyFilter(rows, resourceFilter, ['resource', 'resource_alternate_id', 'resource_id', 'related_resource', 'related_alternate_id'])

  const userMatchByUuid = useMemo(() => new Map(userResults.map(r => [r.item.uuid, r.matches])), [userResults])
  const actionMatchByUuid = useMemo(() => new Map(actionResults.map(r => [r.item.uuid, r.matches])), [actionResults])
  const resourceMatchByUuid = useMemo(() => new Map(resourceResults.map(r => [r.item.uuid, r.matches])), [resourceResults])

  const filteredRows = useMemo(() => {
    const userUuids = new Set(userResults.map(r => r.item.uuid))
    const actionUuids = new Set(actionResults.map(r => r.item.uuid))
    const resourceUuids = new Set(resourceResults.map(r => r.item.uuid))
    return rows.filter((row: ComplianceReportRow) => {
      if (!userUuids.has(row.uuid)) return false
      if (!actionUuids.has(row.uuid)) return false
      if (!resourceUuids.has(row.uuid)) return false
      if (outcomeFilter && row.outcome !== outcomeFilter) return false
      return true
    })
  }, [rows, userResults, actionResults, resourceResults, outcomeFilter])

  // Reported back up to the caller (e.g. ComplianceReportDetail's
  // ExportButtons) in an effect, not inline during the render above --
  // calling a parent's setState mid-render is a React anti-pattern (it
  // works today but isn't a supported pattern going forward).
  // 5.71.0: the filters are named too, so a Markdown export can say what it was filtered by.
  const activeFilters = [userFilter && `User: "${userFilter}"`, actionFilter && `Action: "${actionFilter}"`, resourceFilter && `Affected resource: "${resourceFilter}"`,
    outcomeFilter && `Outcome: ${outcomeFilter}`].filter(Boolean) as string[]
  const filtersKey = activeFilters.join('\n')
  useEffect(() => {
    onFilteredRowsChange?.(filteredRows, activeFilters)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [filteredRows, filtersKey])

  const hasActiveFilter = !!(userFilter || actionFilter || resourceFilter || outcomeFilter)
  const clearFilters = () => {
    setUserFilter('')
    setActionFilter('')
    setResourceFilter('')
    setOutcomeFilter('')
  }

  if (error) {
    return <ErrorNotice title="Could not load these events" error={error} onRetry={onRetry} retrying={retrying} />
  }

  return (
    <div className="card p-0 overflow-x-auto" role="region" aria-label="Report events, scrolls sideways" tabIndex={0} aria-busy={stale || isLoading ? true : undefined}>
      {stale && (
        <div className="px-3 py-2 text-xs text-text-dim border-b border-border" role="status">
          Loading the new date range — the rows below are from the previous range.
        </div>
      )}
      {truncated && !isLoading && (
        <div className="px-3 py-2 text-xs text-warn bg-warn/10 border-b border-border">
          Showing the newest {rows.length.toLocaleString()} of {(total ?? rows.length).toLocaleString()} events in
          this date range.{' '}
          {completeCsvAbove
            ? 'The CSV export above has every event in the range; the table and the Markdown export show only these.'
            : 'Narrow the date range to see the rest; an export from this list has only these events.'}
        </div>
      )}
      {isLoading ? (
        <div className="p-4 text-sm text-text-faint">Loading…</div>
      ) : rows.length === 0 ? (
        <div className="p-4 text-sm text-text-faint">{emptyMessage}</div>
      ) : (
        <table className="w-full text-xs">
          <thead>
            <tr className="border-b border-border">
              <th className="text-left font-semibold text-text-faint text-xs px-3 py-2">User</th>
              <th className="text-left font-semibold text-text-faint text-xs px-3 py-2">Action</th>
              <th className="text-left font-semibold text-text-faint text-xs px-3 py-2">
                Timestamp ({localZoneLabel()})
              </th>
              <th className="text-left font-semibold text-text-faint text-xs px-3 py-2">Affected resource</th>
              <th className="text-left font-semibold text-text-faint text-xs px-3 py-2">
                <div className="flex items-center justify-between gap-2">
                  Outcome
                  {hasActiveFilter && (
                    <button
                      type="button"
                      onClick={clearFilters}
                      title="Clear all filters"
                      aria-label="Clear all filters"
                      className="text-text-faint hover:text-text-dim font-normal"
                    >
                      <X size={11} aria-hidden="true" />
                    </button>
                  )}
                </div>
              </th>
            </tr>
            <tr className="border-b border-border bg-bg-hover/50">
              <th className="px-3 py-1.5">
                <input
                  type="text" placeholder="Filter…" aria-label="Filter by user" value={userFilter} onChange={e => setUserFilter(e.target.value)}
                  className="text-input w-full !py-1 text-xs font-normal"
                />
              </th>
              <th className="px-3 py-1.5">
                <input
                  type="text" placeholder="Filter…" aria-label="Filter by action" value={actionFilter} onChange={e => setActionFilter(e.target.value)}
                  className="text-input w-full !py-1 text-xs font-normal"
                />
              </th>
              <th className="px-3 py-1.5" />
              <th className="px-3 py-1.5">
                <input
                  type="text" placeholder="Filter…" aria-label="Filter by affected resource" value={resourceFilter} onChange={e => setResourceFilter(e.target.value)}
                  className="text-input w-full !py-1 text-xs font-normal"
                />
              </th>
              <th className="px-3 py-1.5">
                <select
                  aria-label="Filter by outcome"
                  value={outcomeFilter} onChange={e => setOutcomeFilter(e.target.value)}
                  className="text-input w-full !py-1 text-xs font-normal"
                >
                  <option value="">All</option>
                  {outcomeOptions.map(o => (
                    <option key={o} value={o}>{o}</option>
                  ))}
                </select>
              </th>
            </tr>
          </thead>
          <tbody>
            {filteredRows.length === 0 && (
              <tr>
                <td colSpan={5} className="px-3 py-4 text-center text-text-faint">
                  No rows match the current filters.
                </td>
              </tr>
            )}
            {filteredRows.map(row => {
              const userMatches = userMatchByUuid.get(row.uuid) ?? []
              const actionMatches = actionMatchByUuid.get(row.uuid) ?? []
              const resourceMatches = resourceMatchByUuid.get(row.uuid) ?? []
              const userMatch = userMatches.find(m => m.key === 'user')
              const altIdMatch = userMatches.find(m => m.key === 'actor_alternate_id')
              const actionMatch = actionMatches.find(m => m.key === 'action')
              const resourceMatch = resourceMatches.find(m => m.key === 'resource')
              return (
                <tr key={row.uuid} className="border-b border-border-sub hover:bg-bg-hover">
                  <td className="px-3 py-2 text-text-dim">
                    <HighlightedText text={row.user} indices={userMatch?.indices} />
                    {row.actor_alternate_id && row.actor_alternate_id !== row.user && (
                      <div className="text-text-faint text-xs">
                        <HighlightedText text={row.actor_alternate_id} indices={altIdMatch?.indices} />
                      </div>
                    )}
                    {clientLocationLine(row) && (
                      <div className="text-text-faint text-xs" title="IP address / location">
                        {clientLocationLine(row)}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2 text-text-dim">
                    <HighlightedText text={row.action} indices={actionMatch?.indices} />
                  </td>
                  <td className="px-3 py-2 text-text-faint whitespace-nowrap">
                    {formatDateTime(row.timestamp)}
                    {row.request_id && (
                      <div className="text-xs" title="Okta request/transaction ID">
                        <code className="text-xs">{row.request_id}</code>
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2 text-text-dim">
                    {row.resource ? <HighlightedText text={row.resource} indices={resourceMatch?.indices} /> : <span className="text-text-faint">—</span>}
                    {resourceTypeLabel(row) && <span className="text-text-faint text-xs"> ({resourceTypeLabel(row)})</span>}
                    {/* Display name alone isn't a unique identifier -- two people/resources can share
                        one. Email + Okta ID disambiguate; "unknown" is a real Okta-emitted placeholder
                        value (e.g. on a UserGroup target), not a real identifier, so it's excluded
                        rather than shown as if it were. */}
                    {(resourceIdentifierLine(row)) && (
                      <div className="text-text-faint text-xs" title="Email / Okta resource ID">
                        {resourceIdentifierLine(row)}
                      </div>
                    )}
                    {/* 5.58.1: the second target some events carry -- who received an admin role, which group a
                        person joined, which server hosts the account. Name plus login, as the User column does. */}
                    {row.related_label && row.related_resource && (
                      <div className="mt-1 text-text-dim text-xs" data-testid="related-target">
                        <span className="text-text-faint">{row.related_label}: </span>
                        {row.related_resource}
                        {relatedIdentifierLine(row) && (
                          <div className="text-text-faint text-xs" title="Email / Okta ID">{relatedIdentifierLine(row)}</div>
                        )}
                      </div>
                    )}
                  </td>
                  <td className="px-3 py-2">
                    {row.outcome ? (
                      <Badge tone={outcomeTone(row.outcome)}>{row.outcome}</Badge>
                    ) : (
                      <span className="text-text-faint">—</span>
                    )}
                    {row.outcome_reason && (
                      <div className="text-text-faint text-xs" title="Why">
                        {row.outcome_reason}
                      </div>
                    )}
                  </td>
                </tr>
              )
            })}
          </tbody>
        </table>
      )}
    </div>
  )
}
