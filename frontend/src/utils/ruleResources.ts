import type { AccessAssignment, AccessModel, AccessServer, NotNamedRow, PolicyRule, PolicyRuleResolution, ResolvedRow, ServerSetRef, StandingRow } from '../types'

/** The one place in the browser that reads what a policy rule resolved to (5.68.0). A label rule's servers are not rows of the rule: they
 * are a ServerSetRef pointing into model.server_sets, shared between rules. Every reader goes through `ruleRows` / `ruleCounts` here, so a set is
 * never missed. src/utils/ruleResources.guard.test.ts fails on a direct read of `resolutions` or `resolved_resources` anywhere else. */

export type ModelParts = Pick<AccessModel, 'servers' | 'server_sets'>

let active: ModelParts | null = null
const cache = new WeakMap<PolicyRule, { parts: ModelParts; rows: ResolvedRow[] }>()
let serverIndex: { servers: AccessServer[]; byId: Map<string, AccessServer> } | null = null

/** The model every reader expands against (set when the model loads; a reader can also pass its own). */
export function setRuleModel(model: ModelParts | null | undefined): void {
  active = model ?? null
}

function servers(parts: ModelParts): Map<string, AccessServer> {
  const list = parts.servers ?? []
  if (!serverIndex || serverIndex.servers !== list) serverIndex = { servers: list, byId: new Map(list.map(s => [s.id, s])) }
  return serverIndex.byId
}

/** The resolved resource of one server reached by a label rule. */
export function serverRow(server: AccessServer, ref: ServerSetRef): ResolvedRow {
  return {
    kind: 'resolved', id: server.id, name: server.hostname || server.id, resource_kind: 'individual_server',
    project_id: server.project_id ?? null, project_name: server.project_name ?? null, resource_group_id: server.resource_group_id ?? null,
    via_selector: ref.via_selector, sub_label: null, server_os: server.os ?? null, server_os_type: server.os_type ?? null,
    label_scope: ref.label_scope, matched_by: ref.matched_by, labels_matched: ref.labels_matched,
  }
}

export function setIds(set_id: string, parts: ModelParts | null = active): string[] {
  return parts?.server_sets?.[set_id] ?? []
}

/** Whether a named resource belongs in one person's view: everything except an individual Active Directory account, which is kept only when it
 * belongs to that person, the person is in the scan and is a member of a group the rule's policy names. */
export function visibleToPerson(row: ResolvedRow, personId: string): boolean {
  if (row.account_type !== 'INDIVIDUAL') return true
  return row.owner === personId && row.owner_in_scan === true && row.owner_is_principal === true
}

/** The hostnames of one server set, in name order. */
export function setServerNames(set_id: string, model?: ModelParts | null): string[] {
  const parts = model ?? active
  if (!parts) return []
  const byId = servers(parts)
  return setIds(set_id, parts).map(id => byId.get(id)?.hostname ?? id).sort((a, b) => a.localeCompare(b))
}

/** Every named resource of a rule, each server of a set as one row. */
export function ruleRows(rule: PolicyRule, model?: ModelParts | null): ResolvedRow[] {
  const parts = model ?? active ?? { servers: [], server_sets: {} }
  const hit = cache.get(rule)
  if (hit && hit.parts === parts) return hit.rows
  const rows: ResolvedRow[] = []
  let byId: Map<string, AccessServer> | null = null
  for (const r of rule.resolutions) {
    if (r.kind === 'resolved') rows.push(r)
    else if (r.kind === 'server_set') {
      byId = byId ?? servers(parts)
      for (const id of parts.server_sets?.[r.set_id] ?? []) {
        const s = byId.get(id)
        if (s) rows.push(serverRow(s, r))
      }
    }
  }
  cache.set(rule, { parts, rows })
  return rows
}

/** The named resources of a relationship assignment (they never hold a server set; read here for uniformity). */
export function assignmentRows(assignment: AccessAssignment): ResolvedRow[] {
  return assignment.resolved_resources.filter(r => r.kind === 'resolved')
}

/** The part of a rule that is not a named resource: one row each, with its reason. */
export function ruleNotNamed(rule: PolicyRule): NotNamedRow[] {
  return rule.resolutions.filter((r): r is NotNamedRow => r.kind === 'not_named')
}

export function ruleStanding(rule: PolicyRule): StandingRow[] {
  return rule.resolutions.filter((r): r is StandingRow => r.kind === 'standing_name')
}

/** The rule's rows in order, a label rule's servers still as one set reference (for a card that shows the set as one chip). */
export function ruleDisplayRows(rule: PolicyRule): PolicyRuleResolution[] {
  return rule.resolutions
}

/** The label-rule server sets of a rule (not expanded). */
export function ruleServerSets(rule: PolicyRule): ServerSetRef[] {
  return rule.resolutions.filter((r): r is ServerSetRef => r.kind === 'server_set')
}

export interface RuleCounts {
  named: number
  notNamed: number
  standing: number
}

/** Counts without expanding a set: a server set counts by its length. */
export function ruleCounts(rule: PolicyRule, model?: ModelParts | null): RuleCounts {
  const parts = model ?? active
  let named = 0, notNamed = 0, standing = 0
  for (const r of rule.resolutions) {
    if (r.kind === 'resolved') named += 1
    else if (r.kind === 'server_set') named += setIds(r.set_id, parts).length
    else if (r.kind === 'not_named') notNamed += 1
    else standing += 1
  }
  return { named, notNamed, standing }
}

/** True when a rule reaches nothing the scan could read (it says so, `rule.empty`). */
export function ruleIsEmpty(rule: PolicyRule): boolean {
  return !!rule.empty
}

/** "(+2 not-named rows, 1 standing grant)": what stands beside a count of named resources; empty when there is nothing to add. */
export function othersText(notNamed: number, standing: number): string {
  const parts = [notNamed > 0 ? `${notNamed} not-named row${notNamed === 1 ? '' : 's'}` : '', standing > 0 ? `${standing} standing grant${standing === 1 ? '' : 's'}` : ''].filter(Boolean)
  return parts.length ? `(+${parts.join(', ')})` : ''
}

/** "7 servers (+2 not-named rows, 1 standing grant)". */
export function countWithOthers(count: number, noun: string, notNamed: number, standing: number): string {
  const extra = othersText(notNamed, standing)
  return `${count} ${noun}${extra ? ` ${extra}` : ''}`
}

export type { PolicyRuleResolution }
