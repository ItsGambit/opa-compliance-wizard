import { useContext } from 'react'
import { useAdConnectionDiscoveryConfig } from '../api/hooks'
import { ApiError } from '../api/client'
import { AccessModelContext } from '../hooks/useAccessModel'
import type { ExportSection } from '../utils/export'
import { formatDateTimeZone } from '../utils/format'
import { ExportButtons } from './ExportButtons'

const MATCHING_CRITERIA_LABEL: Record<string, string> = {
  username: 'username',
  display_name: 'display name',
  email: 'email',
  first_and_last_name: 'first and last name',
}

/** Plain-English summary of rule_settings.matching_criteria +
 * partial_matching_criteria -- e.g. "Matches by username, partial match:
 * starts with 'a1', 'adm2'". Real values confirmed live 2026-09-30. */
function describeRuleSettings(settings: { matching_criteria: Record<string, boolean>; partial_matching_criteria: { operator: string; match_value: string }[]; allow_partial_matches: boolean }): string {
  const activeFields = Object.entries(settings.matching_criteria)
    .filter(([, on]) => on)
    .map(([key]) => MATCHING_CRITERIA_LABEL[key] ?? key)
  const base = activeFields.length > 0 ? `Matches by ${activeFields.join(', ')}` : 'No matching criteria configured'
  if (settings.partial_matching_criteria.length === 0) return base
  const partials = settings.partial_matching_criteria
    .map(p => `${p.operator.toLowerCase()} '${p.match_value}'`)
    .join(', ')
  return `${base}, partial match: ${partials}`
}

/** Discovery configuration for one Active Directory connection -- explains
 * WHY an individual AD account got discovered/matched to an Okta user at
 * all (confirmed live 2026-09-30 this is exactly how real accounts like
 * user1.lastname@example.com were matched). A genuinely different
 * UX shape from ResourceHistoryPanel (that's "show me compliance events,"
 * this is "show me discovery configuration") -- not a variant of it.
 *
 * 5.66.0: read from the stored OPA scan (no OPA call when this opens), and says which scan. A scan made before 5.66.0 kept no rules:
 * that is "not captured yet", never "no rules". */
export function AdConnectionRulesPanel({ connectionId, connectionLabel, onClose }: { connectionId: string; connectionLabel: string; onClose: () => void }) {
  const { data, isLoading, error } = useAdConnectionDiscoveryConfig(connectionId)
  const scan = useContext(AccessModelContext)   // present inside the Access Explorer: lets the panel offer the scan that captures the rules
  const captured = data && data.state === 'captured' ? data : null
  const rules = captured?.rules ?? []
  const scanning = scan ? scan.job.phase === 'starting' || scan.job.phase === 'running' : false
  const noScan = error instanceof ApiError && error.body?.reason === 'no_scan'

  const exportSections: ExportSection[] = captured
    ? [
        {
          title: `Discovery config: ${connectionLabel}`,
          rows: rules.map(r => ({
            Name: r.name,
            Type: r.rule_type,
            'Organizational Unit(s)': r.organizational_units.join('; '),
            Priority: String(r.priority),
            'Resource Group': r.resource_group?.name ?? '',
            Project: r.project?.name ?? '',
          })),
        },
      ]
    : []

  const refreshButton = scan ? (
    <button type="button" className="btn-secondary text-xs mt-2" disabled={scanning} onClick={scan.refresh}>
      {scanning ? 'Refreshing…' : 'Refresh OPA scan'}
    </button>
  ) : null

  return (
    <div className="flex flex-col gap-4">
      <div className="flex items-center justify-between">
        <h3 className="text-sm font-semibold text-text">Discovery config — {connectionLabel}</h3>
        <div className="flex items-center gap-2">
          <ExportButtons sections={exportSections} filenameBase={`opa-ad-discovery-${connectionLabel}`} />
          <button type="button" className="btn-secondary text-xs" onClick={onClose}>
            Close
          </button>
        </div>
      </div>

      {isLoading ? (
        <div className="card p-4 text-sm text-text-faint">Loading…</div>
      ) : !data ? (
        <div className="card p-4 text-sm text-text-faint" role="status">
          {noScan ? 'There is no stored OPA scan yet, so the discovery rules are not available. Run an OPA scan to capture them.' : 'Could not load discovery configuration.'}
        </div>
      ) : (
        <>
          <p className="text-xs text-text-faint m-0">From the OPA scan of {formatDateTimeZone(data.scan_built_at)}</p>
          {data.state === 'not_captured' && (
            <div className="card p-4 text-sm text-text-dim" role="status">
              Not captured yet. This scan was made before the rules were part of it. Refresh the OPA scan to capture them.
              {refreshButton && <div>{refreshButton}</div>}
            </div>
          )}
          {data.state === 'unavailable' && (
            <div className="card p-4 text-sm text-warn" role="status">
              Not available. The service key used by the scan could not read this connection's rules{data.status ? ` (HTTP ${data.status})` : ''}. This is not the same as having no rules.
            </div>
          )}
          {captured && (
            <>
              <div className="card p-3 text-xs text-text-dim">{describeRuleSettings(captured.rule_settings)}</div>

              <div className="card p-0 overflow-x-auto">
                {rules.length === 0 ? (
                  <div className="p-4 text-sm text-text-faint">No discovery rules configured for this connection.</div>
                ) : (
                  <table className="w-full text-xs">
                    <thead>
                      <tr className="border-b border-border">
                        {['Name', 'Type', 'Organizational Unit(s)', 'Priority', 'Resource Group', 'Project'].map(h => (
                          <th key={h} className="text-left font-semibold text-text-faint text-xs px-3 py-2 whitespace-nowrap">
                            {h}
                          </th>
                        ))}
                      </tr>
                    </thead>
                    <tbody>
                      {rules.map(rule => (
                        <tr key={rule.id} className="border-b border-border-sub hover:bg-bg-hover">
                          <td className="px-3 py-2 text-text-dim whitespace-nowrap">{rule.name}</td>
                          <td className="px-3 py-2 text-text-dim whitespace-nowrap">{rule.rule_type}</td>
                          <td className="px-3 py-2 text-text-dim">{rule.organizational_units.join('; ')}</td>
                          <td className="px-3 py-2 text-text-dim whitespace-nowrap">{rule.priority}</td>
                          <td className="px-3 py-2 text-text-dim whitespace-nowrap">{rule.resource_group?.name ?? <span className="text-text-faint">—</span>}</td>
                          <td className="px-3 py-2 text-text-dim whitespace-nowrap">{rule.project?.name ?? <span className="text-text-faint">—</span>}</td>
                        </tr>
                      ))}
                    </tbody>
                  </table>
                )}
              </div>
            </>
          )}
        </>
      )}
    </div>
  )
}
