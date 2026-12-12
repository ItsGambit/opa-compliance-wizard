import type {
  AccessModel,
  AccessPolicy,
  AccessProject,
  AuditEntry,
  ComplianceReportRow,
  FolderAccessRow,
  PolicyRule,
  RevealEntry,
  SecretAccessRow,
  ServiceAccountReportRow,
} from '../types'
import { lastUsedText } from '../components/explorer/lastUsedText'
import { resourceDisplayName, rowQualifier, type AccessResource, type LastUsed } from './accessResources'
import type { ExportSection } from './export'
import { cellValue, formatDateTime, formatDateTimeZone, labelize } from './format'
import type { GrantedRule } from './policy'
import { describeCondition } from './policy'
import { resourceTypeLabel } from './resourceTypeLabels'
import { SERVICE_ACCOUNT_KIND_LABEL } from './serviceAccounts'

function grantRow(policy: AccessPolicy, rule: PolicyRule): Record<string, string> {
  return {
    Policy: policy.name,
    'Policy Active': policy.active ? 'Yes' : 'No',
    'Resource Group': policy.resource_group?.name ?? 'Team-wide',
    Rule: rule.name,
    'Resource Type': rule.resource_type_label,
    'Applies To': rule.resolutions
      .map(r =>
        r.kind === 'resolved'
          ? `${resourceDisplayName(r)}${rowQualifier(r) ? ` · ${rowQualifier(r)}` : ''}${r.project_name ? ` — ${r.project_name}` : ' (project unknown)'}`
          : r.description
      )
      .join('; '),
    // The rule's own selector text where a selector was resolved to the named
    // accounts above, so the export keeps both.
    'Rule Selector': [...new Set(rule.resolutions.flatMap(r => (r.kind === 'resolved' && r.via_selector ? [r.via_selector] : [])))].join('; '),
    'Why Not Listed By Name': [...new Set(rule.resolutions.flatMap(r => (r.kind === 'condition' && r.unresolved_reason ? [r.unresolved_reason.text] : [])))].join(' '),
    'Candidate Names': [...new Set(rule.resolutions.flatMap(r => (r.kind === 'condition' ? r.candidates ?? [] : [])))].join('; '),
    'Server Scope': [...new Set(rule.resolutions.flatMap(r => {
      if (r.scope_text === undefined) return []
      const servers = r.scope_servers?.length ? ` (${r.scope_servers.join(', ')})` : ''
      return [`${r.scope_text}${servers}`]
    }))].join('; '),
    'Match Note': [...new Set(rule.resolutions.flatMap(r => (r.kind === 'resolved' && r.inferred ? ['Matched by OS name (inferred)'] : [])))].join('; '),
    'Connection or Domain': [...new Set(rule.resolutions.flatMap(r => (r.kind === 'resolved' && r.sub_label ? [r.sub_label] : [])))].join('; '),
    Privileges: rule.privileges
      .map(p => (p.flags.length ? `${p.privilege_type}: ${p.flags.join(',')}` : p.privilege_type))
      .join('; '),
    Conditions: rule.conditions.map(c => describeCondition(c)).join('; '),
  }
}

export function grantRows(grants: GrantedRule[]): Record<string, string>[] {
  return grants.map(({ policy, rule }) => grantRow(policy, rule))
}

/** What the screen shows, as an export (5.45.0): one row per resource that is
 * VISIBLE (after search and filters), with the same columns the screen has --
 * who gets it and how ("Via"), the policies, whether they are active, and,
 * where the view looks usage up, the last-used text, the use count and the
 * conditions. Then the rules behind exactly those resources. */
export function visibleAccessSections(
  visible: { resource: AccessResource; lastUsed: LastUsed }[],
  now: number,
  rulesTitle = 'Rules Behind This Access'
): ExportSection[] {
  const hasUsage = visible.some(v => v.lastUsed.state !== 'none')
  const resourceRows = visible.map(({ resource, lastUsed }) => {
    const used = lastUsedText(lastUsed, now)
    const row: Record<string, string> = {
      Resource: resource.name,
      Type: resource.typeLabel,
      Detail: resource.hint ?? '',
      'What They Can Do': resource.inactiveOnly ? 'Not in effect (inactive policy)' : resource.actions.join(', '),
      Conditions: resource.conditions.join('; '),
      Via: resource.viaNames.join(', '),
      Policies: resource.policyNames.join(', '),
      'Policy Active': resource.inactiveOnly ? 'No' : resource.lines.some(l => l.inactive) ? 'Partly' : 'Yes',
      'No Approval Or MFA': resource.risky ? 'Yes' : 'No',
    }
    if (hasUsage) {
      row['Last Used'] = used.text
      row['Uses'] = lastUsed.state === 'used' && lastUsed.uses !== undefined ? String(lastUsed.uses) : ''
      row['Last Used At'] = lastUsed.state === 'used' ? lastUsed.at : ''
    }
    return row
  })
  const seen = new Set<string>()
  const grants: GrantedRule[] = []
  for (const { resource } of visible) {
    for (const line of resource.lines) {
      const k = `${line.policy.id}|${line.rule.name}`
      if (seen.has(k)) continue
      seen.add(k)
      grants.push({ policy: line.policy, rule: line.rule })
    }
  }
  return [
    { title: 'Access Granted', rows: resourceRows },
    { title: rulesTitle, rows: grantRows(grants) },
  ]
}

/** One row per field — for exporting a single project's detail (matches
 * the Projects tab's KeyValueGrid). */
export function projectFieldRows(project: AccessProject): Record<string, string>[] {
  return Object.entries(project).map(([key, value]) => ({ Field: labelize(key), Value: cellValue(value) }))
}

/** One row per project, columns = union of fields across all of them —
 * for the global export, where a wide table reads better than melting
 * every field into its own row per project. */
export function projectSummaryRows(projects: AccessProject[]): Record<string, string>[] {
  const columns: string[] = []
  for (const p of projects) {
    for (const key of Object.keys(p)) if (!columns.includes(key)) columns.push(key)
  }
  return projects.map(p => {
    const row: Record<string, string> = {}
    for (const key of columns) row[labelize(key)] = cellValue(p[key])
    return row
  })
}

export function policySummaryRows(policies: AccessPolicy[]): Record<string, string>[] {
  return policies.map(p => ({
    Policy: p.name,
    Active: p.active ? 'Yes' : 'No',
    'Resource Group': p.resource_group?.name ?? 'Team-wide',
    'Rule Count': String(p.rules.length),
    'Principal Groups': p.principals.user_groups.map(g => g.name).join(', '),
  }))
}

/** One row per (relationship, assignment) pair -- flattens the relationship
 * -> assignment -> policy chain the Relationships tab browses interactively. */
export function relationshipAssignmentRows(model: AccessModel): Record<string, string>[] {
  const rows: Record<string, string>[] = []
  for (const relationship of model.relationships) {
    const assignments = model.assignments.filter(a =>
      a.relationship_assignments.some(ra => ra.relationship.id === relationship.id)
    )
    if (assignments.length === 0) {
      rows.push({ Relationship: relationship.name, Assignment: '', Principals: '', 'Resolved Resources': '', 'Policies Using This': '' })
      continue
    }
    for (const assignment of assignments) {
      const principals = assignment.relationship_assignments
        .filter(ra => ra.relationship.id === relationship.id)
        .map(ra => ra.principal?.name)
        .filter((v): v is string => !!v)
      const relIds = new Set(assignment.relationship_assignments.map(ra => ra.relationship.id))
      const policiesUsing = model.policies.filter(p => p.relationship_ids.some(id => relIds.has(id)))
      rows.push({
        Relationship: relationship.name,
        Assignment: assignment.name,
        Principals: [...new Set(principals)].join(', '),
        'Resolved Resources': assignment.resolved_resources.map(r => (r.kind === 'resolved' ? resourceDisplayName(r) : r.description)).join(', '),
        'Policies Using This': policiesUsing.map(p => p.name).join(', '),
      })
    }
  }
  return rows
}

/** The "export everything" report — one section per category, covering
 * the whole access model regardless of what's currently selected on
 * screen. */
export function accessModelExportSections(model: AccessModel): ExportSection[] {
  return [
    {
      title: 'Resource Groups',
      rows: model.resource_groups.map(rg => ({
        'Resource Group': rg.name,
        Description: rg.description ?? '',
        'Delegated Admin Groups': (rg.delegated_resource_admin_groups ?? []).map(g => g.name).join(', '),
      })),
    },
    { title: 'Projects', rows: projectSummaryRows(model.projects) },
    { title: 'Policies', rows: policySummaryRows(model.policies) },
    { title: 'Policy Rules', rows: model.policies.flatMap(p => p.rules.map(r => grantRow(p, r))) },
    {
      title: 'Users',
      rows: model.users.map(u => ({
        User: u.details?.full_name || u.name,
        Email: u.details?.email ?? '',
        Status: u.status ?? '',
        Groups: u.groups.map(g => g.name).join(', '),
      })),
    },
    {
      title: 'Groups',
      rows: model.groups.map(g => ({ Group: g.name, Roles: g.roles.join(', ') })),
    },
    { title: 'Relationships & Assignments', rows: relationshipAssignmentRows(model) },
    {
      title: 'Enrolled Clients',
      rows: model.clients.map(c => ({
        Hostname: c.hostname, User: c.user_name, OS: c.os,
        Encrypted: c.encrypted ? 'Yes' : 'No', State: c.state,
      })),
    },
    {
      title: 'Okta-Managed Devices',
      rows: model.devices.map(d => ({
        Name: d.profile.displayName ?? '', Platform: d.profile.platform ?? '',
        'OS Version': d.profile.osVersion ?? '', Status: d.status,
        'Disk Encryption': d.profile.diskEncryptionType ?? '',
        Authenticators: d.authenticator_enrollments.map(a => a.name).join(', '),
      })),
    },
  ]
}

// ── Secrets Access Dashboard ──────────────────────────────────────────────

function auditCell(entry: AuditEntry | null | undefined): string {
  if (!entry) return ''
  const base = `${entry.by ?? 'unknown'} — ${formatDateTime(entry.at)}`
  // Fixes a real, independently-confirmed existing gap: reveals already
  // carried request_id before created/updated/deleted did, but this
  // function silently dropped it for every entry type, reveals included.
  return entry.request_id ? `${base} (request ${entry.request_id})` : base
}

function auditHistoryCell(entries: AuditEntry[]): string {
  return entries.map(e => auditCell(e)).join('; ')
}

function revealsCell(reveals: RevealEntry[]): string {
  return reveals.map(r => auditCell(r)).join('; ')
}

function secretAccessRow(row: SecretAccessRow): Record<string, string> {
  return {
    Secret: row.name,
    Path: row.path,
    Status: labelize(row.status),
    Created: auditCell(row.created),
    'Updated (most recent first)': auditHistoryCell(row.updated),
    Deleted: auditCell(row.deleted),
    'Retrieved (most recent first)': revealsCell(row.reveals),
  }
}

function folderAccessRow(row: FolderAccessRow): Record<string, string> {
  return {
    Folder: row.name,
    Path: row.path,
    Status: labelize(row.status),
    Created: auditCell(row.created),
    'Updated (most recent first)': auditHistoryCell(row.updated),
    Deleted: auditCell(row.deleted),
  }
}

export function secretsAccessReportExportSections(secrets: SecretAccessRow[], folders: FolderAccessRow[]): ExportSection[] {
  return [
    { title: 'Secrets', rows: secrets.map(secretAccessRow) },
    { title: 'Folders', rows: folders.map(folderAccessRow) },
  ]
}

// ── Service Accounts Dashboard (5.40.0) ──────────────────────────────────

function auditCellWithOutcome(entry: AuditEntry | null | undefined): string {
  if (!entry) return ''
  const base = auditCell(entry)
  // Secrets entries carry no outcome; service-account ones do, and a
  // DEFERRED/FAILURE create or rotation must not export as if it succeeded.
  return entry.outcome && entry.outcome !== 'SUCCESS' ? `${base} [${entry.outcome}]` : base
}

function serviceAccountRow(row: ServiceAccountReportRow): Record<string, string> {
  const rot = row.rotations
  return {
    Account: row.name || row.id,
    Type: SERVICE_ACCOUNT_KIND_LABEL[row.kind],
    Username: row.username ?? '',
    'App / Okta User ID': row.kind === 'saas' ? (row.app_name ?? '') : (row.okta_user_id ?? ''),
    'Resource Group': row.resource_group_name ?? '',
    Project: row.project_name ?? '',
    Status: labelize(row.status),
    'Sync Status (informational)': row.sync_status ?? '',
    'Last Password Change': row.last_password_change_at ? formatDateTime(row.last_password_change_at) : '',
    Created: auditCellWithOutcome(row.created),
    'Assigned (most recent first)': row.assigned.map(auditCellWithOutcome).join('; '),
    'Updated (most recent first)': row.updated.map(auditCellWithOutcome).join('; '),
    'Retrieved (most recent first)': row.reveals.map(auditCellWithOutcome).join('; '),
    'Checked Out (most recent first)': row.checkouts
      .map(c => (c.expires_at ? `${auditCellWithOutcome(c)} until ${formatDateTime(c.expires_at)}` : auditCellWithOutcome(c)))
      .join('; '),
    'Rotations (total)': String(rot.total),
    'Rotation Outcomes': Object.entries(rot.by_outcome).map(([k, v]) => `${k}: ${v}`).join(', '),
    'Last Rotation': rot.last_at ? formatDateTime(rot.last_at) : '',
    'Recent Rotations (most recent first)': rot.recent
      .map(r => `${auditCellWithOutcome(r)}${r.system_initiated == null ? '' : r.system_initiated ? ' (scheduled)' : ' (manual)'}`)
      .join('; '),
    Deleted: auditCellWithOutcome(row.deleted),
    'Account ID': row.id,
    'Privileged Resource ID': row.privileged_resource_id ?? '',
  }
}

/** `scan` (5.66.0): the roster is the stored OPA scan's, so the file says which scan (and that it was edited since). */
export function serviceAccountsReportExportSections(rows: ServiceAccountReportRow[], scan?: { builtAt: string; edited?: boolean }): ExportSection[] {
  const from = scan ? ` (from the OPA scan of ${formatDateTimeZone(scan.builtAt)}${scan.edited ? ', edited since the scan' : ''})` : ''
  return [{ title: `Service Accounts${from}`, rows: rows.map(serviceAccountRow) }]
}

// ── Compliance Reports ─────────────────────────────────────────────────────

/** The "four-field standard" the audit-requirements guide calls for on
 * every exported row: User, Action, Timestamp, Affected Resource. */
export function complianceReportRow(row: ComplianceReportRow): Record<string, string> {
  return {
    User: row.user,
    'User Email/ID': row.actor_alternate_id || '',
    'Client IP': row.client_ip || '',
    'Client Location': row.client_geo || '',
    Action: row.action,
    Timestamp: formatDateTime(row.timestamp),
    'Request ID': row.request_id || '',
    'Affected Resource': row.resource || '—',
    'Resource Email/ID': [row.resource_alternate_id, row.resource_id].filter(v => v && v !== 'unknown').join(' / '),
    'Resource Type': resourceTypeLabel(row),
    Relation: row.related_label || '',
    'Related Resource': row.related_resource || '',
    'Related Email/ID': [row.related_alternate_id, row.related_id].filter(v => v && v !== 'unknown').join(' / '),
    Outcome: row.outcome || '',
    'Outcome Reason': row.outcome_reason || '',
    'Event Type': row.event_type,
  }
}

export function complianceReportExportSections(reportLabel: string, rows: ComplianceReportRow[]): ExportSection[] {
  return [{ title: reportLabel, rows: rows.map(complianceReportRow) }]
}
