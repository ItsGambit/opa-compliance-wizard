import type { AccessModel, AccessUser } from '../types'
import type { ExportSection } from './export'
import { accessHeaderSection } from './exportSections'
import type { AccessResource } from './accessResources'
import { describeCondition } from './policy'
import { resourceRefOf } from './resourceRef'

/** The per-way-in export of one person (5.70.0): one row per resource and way in, the same 12 columns whether it holds the whole list, the rows
 * the filters leave, or one resource. The header lines are the ones every access export carries, plus the person, the environment and the
 * scan time. Cells are formula-guarded by exportSections (utils/export.ts). */
export const WAY_IN_COLUMNS = [
  'Resource', 'Type', 'Project', 'Status', 'What They Can Do', 'Via Group', 'Policy', 'Policy Resource Group', 'Rule', 'Conditions', 'Label Scope', 'Notes',
] as const

function statusOf(r: AccessResource): string {
  if (r.resolution.kind === 'standing_name') return 'Standing grant'
  if (r.resolution.kind === 'not_named') return 'Not named'
  if (r.status === 'not_found') return 'Not found in any project'
  return r.status === 'not_in_effect' ? 'Not in effect' : 'In effect'
}

function notesOf(r: AccessResource): string {
  if (r.resolution.kind === 'not_named') return `Not listed: ${r.unresolvedReasons.join(' ')}`
  if (r.resolution.kind === 'standing_name') return r.unresolvedReasons.join(' ')
  return [r.ownerText ? `Individual account of ${r.ownerText}` : '', r.noAccess ?? ''].filter(Boolean).join('. ')
}

export function wayInRows(resources: AccessResource[]): Record<string, string>[] {
  const rows: Record<string, string>[] = []
  for (const r of resources) {
    const project = r.resolution.kind === 'resolved' ? r.resolution.project_name ?? '' : ''
    const ways = r.ways.length ? r.ways : [null]
    for (const w of ways) {
      const inactive = w ? !w.active : r.inactiveOnly
      rows.push({
        Resource: r.name,
        Type: r.resolution.kind === 'standing_name' ? 'Shared Active Directory account (standing grant)' : r.typeLabel,
        Project: project,
        Status: inactive && r.resolution.kind === 'resolved' ? 'Not in effect' : statusOf(r),
        'What They Can Do': r.actions.join(', '),
        'Via Group': w ? w.groups.map(g => g.name).join(', ') : '',
        Policy: w?.policy.name ?? '',
        'Policy Resource Group': w ? w.policyResourceGroup ?? 'No resource group' : '',
        Rule: w?.rule.name ?? '',
        Conditions: w ? (w.rule.conditions.length ? w.rule.conditions.map(c => describeCondition(c)).join('; ') : 'None listed') : '',
        'Label Scope': w?.labelScope ? 'Across the team' : '',
        Notes: notesOf(r),
      })
    }
  }
  return rows
}

export interface PersonExportInput {
  person: Pick<AccessUser, 'id' | 'name' | 'details'>
  model: Pick<AccessModel, 'naming_rules' | 'policies'>
  resources: AccessResource[]
  environmentName: string | null
  builtAt: string | null
  /** The activity line, when activity was read ("Activity read to <time>..."), else nothing. */
  activityLine?: string
  /** What the filters left, in words, when filters narrowed the rows. */
  filterLine?: string
}

export function personAccessSections(input: PersonExportInput): ExportSection[] {
  const header = accessHeaderSection(input.model, input.model.policies)
  const lines = [
    { Note: `Person: ${input.person.details?.full_name || input.person.name}` },
    { Note: `Environment: ${input.environmentName ?? 'not named'}` },
    { Note: `Access from the OPA scan read ${input.builtAt ?? 'at an unknown time'}` },
    { Note: input.activityLine ?? 'Activity: not part of this export' },
    ...(input.filterLine ? [{ Note: input.filterLine }] : []),
  ]
  return [{ title: header.title, rows: [...lines, ...header.rows] }, { title: 'Ways in', rows: wayInRows(input.resources) }]
}

/** `opa-user-access-<userId>-<scan date>[-filtered]`; ids only, never a name. A one-resource export adds the resource ref. */
export function personExportBase(userId: string, builtAt: string | null, filtered: boolean, resourceRef?: string): string {
  const day = builtAt && /^\d{4}-\d{2}-\d{2}/.test(builtAt) ? builtAt.slice(0, 10) : 'undated'
  const clean = (s: string) => s.replace(/[^A-Za-z0-9_-]/g, '')
  return `opa-user-access-${clean(userId)}${resourceRef ? `-${clean(resourceRef)}` : ''}-${day}${filtered ? '-filtered' : ''}`
}

export function exportableResource(r: AccessResource): boolean { return resourceRefOf(r) !== null }
