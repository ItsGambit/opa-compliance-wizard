import type { AccessPolicy, NamedRef, NotNamedRow, PolicyRule, ResolvedRow, ResourceAccessInfo, StandingRow } from '../types'
import { archiveNote } from './accessEvidence'
import { labelize } from './format'
import { describeCondition, isPolicyActive, type GrantedRule } from './policy'
import { conditionVerdict, type ConditionVerdict } from './conditionVerdict'
import type { ModelParts } from './ruleResources'
import { ruleNotNamed, ruleRows, ruleStanding, setServerNames, visibleToPerson } from './ruleResources'

/** The Access Explorer shows access RESOURCE-first: one row per resource
 * (a server, an account, a secret ...) instead of one card per policy rule.
 * This module turns the (policy, rule) grants every view already computes
 * (rulesGrantedToGroupIds, rulesGrantedForProject ...) into those rows. No
 * data is dropped: every contributing (policy, rule) stays on the resource
 * as a `GrantLine`. */

/** One (policy, rule) that gives access to a resource. */
export interface GrantLine {
  policy: AccessPolicy
  rule: PolicyRule
  /** The groups through which this view's subject gets this grant. */
  groups: NamedRef[]
  /** This line reaches the resource by label across the whole team (a label rule), not by naming it. */
  labelScope?: boolean
  /** Resources the rule also covers that this view does not list
   * (non-zero only when the view filters resolutions, e.g. one project). */
  othersCount: number
  /** The policy is switched off: this line gives no access right now. */
  inactive: boolean
}

/** The muted qualifier shown beside a resolved account's name. An Active
 * Directory account shows only its own name in the row (the domain is in the
 * opened row, see ResourceAccessView), so it gets none here. */
export function rowQualifier(res: { resource_kind: string; sub_label?: string | null }): string | null | undefined {
  return res.resource_kind === 'individual_active_directory_account' ? null : res.sub_label
}

export interface AccessResource {
  key: string
  /** Section id and title: the rule's resource type ("Servers" ...). */
  typeId: string
  typeLabel: string
  name: string
  /** Short muted qualifier next to the name (project, "selector" ...). */
  hint?: string
  resolution: ResolvedRow | NotNamedRow | StandingRow
  lines: GrantLine[]
  /** Plain-words actions, de-duplicated across every line. */
  actions: string[]
  /** Conditions, de-duplicated across every line. */
  conditions: string[]
  /** True when at least one way to get this resource, through an ACTIVE
   * policy, needs neither MFA nor an access request (approval). An inactive
   * policy gives no access, so it never makes a resource risky. */
  risky: boolean
  /** Every policy behind this resource is inactive: shown, but not in effect. */
  inactiveOnly: boolean
  viaNames: string[]
  policyNames: string[]
  /** The rule selector text(s) that matched this named account (empty for
   * everything else). Searchable and shown in the opened row. */
  selectors: string[]
  /** For a Not-named row: why it is not listed by name (the reason's words, one per distinct reason). */
  unresolvedReasons: string[]
  /** Server scopes of a named Active Directory account, the servers they name (from the scope's server set), and why they could not be named. */
  scopes: string[]
  scopeServers: string[]
  scopeNotes: string[]
  /** Who an individual Active Directory account belongs to, in words: "<name>", "No matched person", "Matched person not in the latest scan",
   * "Owner is not in this policy's groups: gives no access", "Owner's groups were not read". */
  ownerText?: string
  /** An individual account that gives access to nobody through this rule (no owner, owner not in the policy's groups): shown and marked, never counted. */
  uncounted: boolean
  /** Why, in words ("Gives no access: ..."): the muted second line of the row. */
  noAccess?: string
  /** The rule reaches this by label across the whole team, not only the policy's resource group. */
  labelScope: boolean
  /** The policy's resource group (for the "How they get it" line). */
  policyResourceGroups: string[]
  /** 5.70.0: a Not-named or standing row (no page of its own). */
  notNamed: boolean
  /** 5.70.0: each way in (one per policy rule), with its policy's resource group, whether the rule reaches it by label across the team, and whether the policy is active. */
  ways: Way[]
  /** 5.70.0: what the conditions of the active ways in add up to. */
  verdict: ConditionVerdict
  /** 5.70.0: in effect, not in effect (every policy behind it is inactive), not named, or not found in any project. */
  status: 'in_effect' | 'not_in_effect' | 'not_named' | 'not_found'
}

export interface Way {
  policy: AccessPolicy
  rule: PolicyRule
  groups: NamedRef[]
  policyResourceGroup: string | null
  labelScope: boolean
  active: boolean
}

/** Database and Active Directory access rules are selectors (connections or
 * domains plus account-name conditions), so there is no single account to
 * look up. Each server kind (`database_account`, `active_directory_account`)
 * means "any account of that family this user accessed" and answers under one
 * virtual id. See create_secret_folders.py's *_ANY_ID constants. */
export const DATABASE_ACCOUNT_KIND = 'database_account'
export const DATABASE_ACCOUNT_ANY_ID = 'database_accounts'
export const ACTIVE_DIRECTORY_ACCOUNT_KIND = 'active_directory_account'
export const ACTIVE_DIRECTORY_ACCOUNT_ANY_ID = 'active_directory_accounts'
export const DATABASE_ACCESS_LABEL =
  "Any database account this user accessed (the rule is a selector, so this is not limited to the rule's connection or name pattern)"
export const ACTIVE_DIRECTORY_ACCESS_LABEL =
  "Any Active Directory account this user revealed (the rule is a selector, so not limited to the rule's domain or name pattern)"

const SELECTOR_FAMILIES = [
  { ruleType: 'database_based_resource', kind: DATABASE_ACCOUNT_KIND, anyId: DATABASE_ACCOUNT_ANY_ID, label: DATABASE_ACCESS_LABEL },
  { ruleType: 'active_directory_based_resource', kind: ACTIVE_DIRECTORY_ACCOUNT_KIND, anyId: ACTIVE_DIRECTORY_ACCOUNT_ANY_ID, label: ACTIVE_DIRECTORY_ACCESS_LABEL },
]

/** The account family a selector row (a condition, not one account) tracks
 * as a whole, or undefined for any other row. */
export function selectorFamily(resource: AccessResource) {
  if (resource.resolution.kind !== 'not_named' && resource.resolution.kind !== 'standing_name') return undefined
  return SELECTOR_FAMILIES.find(f => resource.lines.some(l => l.rule.resource_type === f.ruleType))
}

export function isDatabaseSelector(resource: AccessResource): boolean {
  return selectorFamily(resource)?.kind === DATABASE_ACCOUNT_KIND
}

/** UI-12 (external review, 2026-10-05): the state of the per-user "last
 * accessed" lookup, not just its results -- a failed or disabled lookup
 * used to leave every row reading "loading…" forever. */
export type AccessLookup =
  | { status: 'loading' }
  | { status: 'error'; message: string; onRetry: () => void; retrying?: boolean }
  | { status: 'ready'; byId: Map<string, ResourceAccessInfo> }

const PRIVILEGE_PHRASE: Record<string, string> = {
  reveal_password: 'View the password',
  rotate_password: 'Rotate the password',
  password_checkout_ssh: 'Check out the password for SSH',
  password_checkout_rdp: 'Check out the password for RDP',
  principal_account_ssh: 'SSH as a named user',
  principal_account_rdp: 'RDP as a named user',
  checkout_account: 'Check out the account',
}

const SECRET_FLAG_PHRASE: Record<string, string> = {
  list: 'List',
  secret_reveal: 'View secrets',
  secret_create: 'Create secrets',
  secret_update: 'Edit secrets',
  secret_delete: 'Delete secrets',
  folder_create: 'Create folders',
  folder_update: 'Edit folders',
  folder_delete: 'Delete folders',
}

/** Plain-words actions for one rule's privileges. Unknown privilege types
 * fall back to a readable form of their own name, never to nothing; the raw
 * type and flags are still shown in the expanded view. */
export function describeActions(rule: PolicyRule): string[] {
  const out: string[] = []
  for (const p of rule.privileges) {
    if (p.privilege_type === 'secret') {
      for (const f of p.flags) out.push(SECRET_FLAG_PHRASE[f] ?? labelize(f))
      continue
    }
    const base = PRIVILEGE_PHRASE[p.privilege_type] ?? labelize(p.privilege_type)
    if (p.flags.includes('admin_level_permissions') && /^(principal_account_)(ssh|rdp)$/.test(p.privilege_type)) {
      out.push(p.privilege_type.endsWith('ssh') ? 'SSH as admin' : 'RDP as admin')
    } else {
      out.push(base)
    }
  }
  return out
}

/** "Technical" privilege text, exactly what the old rule card showed. */
export function describePrivilegeRaw(p: { privilege_type: string; flags: string[] }): string {
  const flags = p.flags.filter(f => f !== p.privilege_type)   // a flag that only repeats the type is said once
  return `${p.privilege_type}${flags.length > 0 ? `: ${flags.join(', ')}` : ''}`
}

export function ruleHasApprovalOrMfa(rule: PolicyRule): boolean {
  return rule.conditions.some(c => c.condition_type === 'mfa' || c.condition_type === 'access_request')
}

function slug(text: string): string {
  return text.toLowerCase().replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'other'
}

function unique<T>(items: T[]): T[] {
  return [...new Set(items)]
}

export interface AggregateOptions {
  /** Which of the policy's groups to credit as "how they get it". */
  groupsFor?: (policy: AccessPolicy) => NamedRef[]
  /** Keep only some of a rule's named resources (e.g. one project's). A Not-named or standing row is always kept. */
  includeResolution?: (res: ResolvedRow) => boolean
  /** A person's view: an individual Active Directory account is kept only when it belongs to this person, the owner is in the scan and is a member
   * of a group the rule's policy names. Everything else (shared accounts, servers ...) is unchanged. */
  personId?: string
  /** A group's view: an individual account whose owner is not one of these people is shown marked ("Gives no access to this group's members") and not counted. */
  memberIds?: Set<string>
  /** The model whose server sets a label rule's rows are expanded against (a page that fetched its own model passes it; the views get it from the model provider). */
  model?: ModelParts
}

/** A resource's display name: the stored name, else its id. */
export function resourceDisplayName(res: { name?: string | null; id: string }): string {
  return res.name || res.id || 'Unnamed'
}

function shortId(id: string): string {
  return id.length > 8 ? id.slice(0, 8) : id
}

export const NOT_FOUND_HINT = 'not found in any project'

/** "Mara Example", "No matched person" ...: the words for who an individual account belongs to. */
export function ownerTextOf(res: ResolvedRow): string | undefined {
  if (res.account_type !== 'INDIVIDUAL') return undefined
  if (res.owner === null || res.owner === undefined) return 'No matched person'
  if (res.owner_in_scan === false) return 'Matched person not in the latest scan'
  if (res.owner_is_principal === false) return "Owner is not in this policy's groups: gives no access"
  if (res.owner_is_principal === null || res.owner_is_principal === undefined) return "Owner's groups were not read"
  return res.owner_name ?? 'Matched person'
}

/** Why an individual account gives access to nobody: the second line of its row and the first line of its details. `inGroup` is a group's view: the owner must be one of its members. */
export function noAccessNote(res: ResolvedRow, inGroup?: boolean): string | undefined {
  if (res.account_type !== 'INDIVIDUAL') return undefined
  if (!res.owner) return 'Gives no access: no matched person.'
  if (res.owner_in_scan === false) return 'Gives no access: the matched person is not in the latest scan.'
  if (res.owner_is_principal === false) return "Gives no access: the owner is not in this policy's groups."
  if (inGroup === false) return "Gives no access to this group's members: the owner is not in this group."
  return undefined
}

/** True when an individual account gives access to nobody through its rule, so no count includes it. */
export function isUncounted(res: ResolvedRow): boolean {
  return res.account_type === 'INDIVIDUAL' && (!res.owner || res.owner_is_principal === false || res.owner_in_scan === false)
}

export function aggregateResources(grants: GrantedRule[], options: AggregateOptions = {}): AccessResource[] {
  const groupsFor = options.groupsFor ?? ((policy: AccessPolicy) => policy.principals.user_groups)
  const byKey = new Map<string, AccessResource>()
  const addAll = (list: string[], values: (string | undefined)[]) => {
    for (const v of values) if (v && !list.includes(v)) list.push(v)
  }
  for (const { policy, rule } of grants) {
    const typeLabel = rule.resource_type_label || rule.resource_type || 'Other'
    const typeId = slug(typeLabel)
    const rows = ruleRows(rule, options.model)
    const kept = rows.filter(r => !options.includeResolution || options.includeResolution(r))
    const othersCount = rows.length - kept.length
    const others: (NotNamedRow | StandingRow)[] = [...ruleNotNamed(rule), ...ruleStanding(rule)]
    for (const res of [...kept, ...others]) {
      if (res.kind === 'resolved' && options.personId !== undefined && !visibleToPerson(res, options.personId)) continue
      const notInGroup = res.kind === 'resolved' && !!options.memberIds && res.account_type === 'INDIVIDUAL' && !(res.owner && options.memberIds.has(res.owner))
      const key = res.kind === 'resolved' ? `${typeId}|${res.resource_kind}|${res.id}`
        : res.kind === 'not_named' ? `${typeId}|nn|${res.heading}|${res.reason.code}|${res.count ?? ''}` : `${typeId}|st|${res.name}`
      let item = byKey.get(key)
      if (!item) {
        const name = res.kind === 'resolved' ? resourceDisplayName(res) : res.heading
        const hint =
          res.kind === 'not_named' || res.kind === 'standing_name' ? undefined       // the row carries its own "Not named" / "Standing" label
              : [rowQualifier(res), res.resource_kind === 'secret_folder' ? 'folder' : null, res.project_name, res.missing ? NOT_FOUND_HINT : null].filter(Boolean).join(' · ') || undefined
        item = {
          key, typeId, typeLabel, name, hint, resolution: res, lines: [], actions: [], conditions: [], risky: false, inactiveOnly: false, viaNames: [], policyNames: [], selectors: [],
          unresolvedReasons: [], scopes: [], scopeServers: [], scopeNotes: [], uncounted: res.kind === 'resolved' ? isUncounted(res) || notInGroup : true, labelScope: false, policyResourceGroups: [],
          notNamed: res.kind !== 'resolved', ways: [], verdict: conditionVerdict([]), status: 'in_effect',
          ownerText: res.kind === 'resolved' ? ownerTextOf(res) : undefined,
          noAccess: res.kind === 'resolved' ? noAccessNote(res, options.memberIds ? !notInGroup : undefined) : undefined,
        }
        byKey.set(key, item)
      }
      // The same account through two rules counts when any rule gives access: it is left out of the counts only when none does.
      if (res.kind === 'resolved' && item.uncounted && !isUncounted(res) && !notInGroup) { item.uncounted = false; item.ownerText = ownerTextOf(res); item.noAccess = undefined }
      if (res.kind === 'resolved' && res.via_selector && !item.selectors.includes(res.via_selector)) item.selectors.push(res.via_selector)
      if (res.kind === 'resolved' && res.label_scope === 'team') item.labelScope = true
      addAll(item.scopes, [res.scope_text])
      if (res.scope_set) addAll(item.scopeServers, setServerNames(res.scope_set, options.model))
      if (res.kind === 'not_named') addAll(item.unresolvedReasons, [res.reason.text])
      if (res.kind === 'standing_name') addAll(item.unresolvedReasons, [res.note])
      if (res.kind === 'resolved') addAll(item.scopeNotes, [res.scope_reason?.text])
      const viaLabel = res.kind === 'resolved' && res.label_scope === 'team'
      const existing = item.lines.find(l => l.policy === policy && l.rule === rule)
      if (!existing) item.lines.push({ policy, rule, groups: groupsFor(policy), labelScope: viaLabel, othersCount, inactive: !isPolicyActive(policy) })
      else if (viaLabel) existing.labelScope = true
      addAll(item.policyResourceGroups, [policy.resource_group?.name ?? undefined])
    }
  }
  const out = [...byKey.values()]
  for (const item of out) {
    item.actions = unique(item.lines.flatMap(l => describeActions(l.rule)))
    item.conditions = unique(item.lines.flatMap(l => l.rule.conditions.map(describeCondition)))
    item.inactiveOnly = item.lines.length > 0 && item.lines.every(l => l.inactive)
    item.ways = item.lines.map(l => ({ policy: l.policy, rule: l.rule, groups: l.groups, policyResourceGroup: l.policy.resource_group?.name ?? null, labelScope: !!l.labelScope, active: !l.inactive }))
    item.verdict = conditionVerdict(item.lines.map(l => ({ policy: l.policy, rule: l.rule, inactive: l.inactive })))
    item.status = item.resolution.kind !== 'resolved' ? 'not_named' : item.resolution.missing ? 'not_found' : item.inactiveOnly ? 'not_in_effect' : 'in_effect'
    item.risky = item.lines.some(l => !l.inactive && !ruleHasApprovalOrMfa(l.rule))
    item.viaNames = unique(item.lines.flatMap(l => l.groups.map(g => g.name)))
    item.policyNames = unique(item.lines.map(l => l.policy.name))
    if (item.inactiveOnly) item.hint = [item.hint, 'inactive policy'].filter(Boolean).join(' · ')
  }
  // Two rows with the same name in one section (two secrets, two accounts
  // ...): the short id tells them apart.
  const sameName = new Map<string, AccessResource[]>()
  for (const item of out) {
    const k = `${item.typeId}|${item.name.toLowerCase()}`
    sameName.set(k, [...(sameName.get(k) ?? []), item])
  }
  for (const group of sameName.values()) {
    if (group.length < 2) continue
    for (const item of group) {
      if (item.resolution.kind === 'resolved') item.hint = [item.hint, `#${shortId(item.resolution.id)}`].filter(Boolean).join(' · ')
    }
  }
  // Types keep the order in which the grants first mention them; resources
  // sort by name inside their type.
  const typeOrder = new Map<string, number>()
  for (const item of out) if (!typeOrder.has(item.typeId)) typeOrder.set(item.typeId, typeOrder.size)
  // Inside a type the named resources come first, then standing rows, then the Not-named rows, each by name.
  const rank = (r: AccessResource) => (r.resolution.kind === 'resolved' ? 0 : r.resolution.kind === 'standing_name' ? 1 : 2)
  out.sort((a, b) => (typeOrder.get(a.typeId)! - typeOrder.get(b.typeId)!) || (rank(a) - rank(b)) || a.name.localeCompare(b.name) || a.unresolvedReasons.join(' ').localeCompare(b.unresolvedReasons.join(' ')))
  return out
}

export interface ResourceSection {
  id: string
  title: string
  resources: AccessResource[]
}

/** Group by resource type, in first-seen order. */
export function sectionsByType(resources: AccessResource[]): ResourceSection[] {
  const sections = new Map<string, ResourceSection>()
  for (const r of resources) {
    let s = sections.get(r.typeId)
    if (!s) {
      s = { id: r.typeId, title: r.typeLabel, resources: [] }
      sections.set(r.typeId, s)
    }
    s.resources.push(r)
  }
  return [...sections.values()]
}

/** What a list of resources counts as: named resources (an individual account that gives access to nobody is left out), Not-named rows and standing rows. */
export function tally(resources: AccessResource[]): { named: number; notNamed: number; standing: number } {
  let named = 0, notNamed = 0, standing = 0
  for (const r of resources) {
    if (r.resolution.kind === 'not_named') notNamed += 1
    else if (r.resolution.kind === 'standing_name') standing += 1
    else if (!r.uncounted) named += 1
  }
  return { named, notNamed, standing }
}

/** "4 servers", "1 secret": lower-cased section title, singular at one. */
export function countLabel(title: string, count: number): string {
  const lower = title.toLowerCase()
  const one = count === 1 && lower.endsWith('s') && !lower.endsWith('ss') ? lower.slice(0, -1) : lower
  return one.replace(/active directory/g, 'Active Directory').replace(/\bokta\b/g, 'Okta').replace(/\bsaas\b/g, 'SaaS')
}

// ── Last accessed ───────────────────────────────────────────────────────────

export interface TrackTarget {
  id: string
  label: string
  /** 'account_selector': the answer lists events per account name, not one resource. */
  kind?: 'account_selector'
}

/** The de-duplicated request list the server lookup wants. */
export interface TrackedRequest {
  resource_kind: string
  resource_id: string
  /** Database / Active Directory / server accounts: lets the server also match
   * the System Log by the exact account name, but only when `name_unique`
   * says no other account of that kind has that name. */
  account_name?: string
  name_unique?: boolean
  /** Server accounts: the server the account is on. */
  server_id?: string
}

/** Why a resource has nothing to look up. 'unknown' = it should be trackable
 * but could not be matched; 'untracked' = the System Log has nothing for it. */
export interface TrackGap {
  state: 'unknown' | 'untracked'
  reason: string
}

export interface Tracking {
  targets: TrackTarget[]
  requests: TrackedRequest[]
  gap?: TrackGap
}

const PLAIN_ID = /^[A-Za-z0-9_-]{1,128}$/

/** A short stable hash (FNV-1a, 32 bit, hex) used to build lookup keys for
 * things that have no id of their own (a server account is "server + user
 * name"; a shared Active Directory account is only a name). Keys must stay
 * plain identifiers, so the server accepts them. */
export function fnvHex(text: string): string {
  let h = 0x811c9dc5
  for (let i = 0; i < text.length; i++) {
    h ^= text.charCodeAt(i)
    h = Math.imul(h, 0x01000193) >>> 0
  }
  return h.toString(16).padStart(8, '0')
}

/** relationship_assignment:secret behaves exactly like a secret granted by a rule. */
function baseKind(kind: string): string {
  return kind.startsWith('relationship_assignment:') ? kind.slice('relationship_assignment:'.length) : kind
}

const SAAS_OKTA_KINDS = new Set(['individual_managed_saas_app_account', 'individual_unmanaged_saas_app_account', 'individual_okta_account'])
const NAMED_ACCOUNT_KINDS = new Set(['individual_database_account', 'individual_active_directory_account'])

export const NOT_TRACKED_REASON = 'The System Log does not record access per resource of this kind.'
export const NO_TRACKING_ID_REASON = 'Could not match this account to the System Log: its tracking id was not found.'
export const UNRESOLVED_FOLDER_REASON = 'This folder was not found in the loaded projects, so the secrets inside it are not known.'
export const EMPTY_FOLDER_REASON = 'This folder is empty, so there is nothing to track.'

/** Everything the lookup needs for one resource, and why when there is nothing. */
export function trackingFor(resource: AccessResource): Tracking {
  const res = resource.resolution
  const family = selectorFamily(resource)
  if (family) {
    return { targets: [{ id: family.anyId, label: family.label, kind: 'account_selector' }], requests: [{ resource_kind: family.kind, resource_id: family.anyId }] }
  }
  if (res.kind !== 'resolved') return { targets: [], requests: [], gap: { state: 'untracked', reason: NOT_TRACKED_REASON } }
  const kind = baseKind(res.resource_kind)
  const label = resourceDisplayName(res)
  const single = (request: TrackedRequest): Tracking => ({ targets: [{ id: request.resource_id, label }], requests: [request] })

  if (kind === 'secret') return single({ resource_kind: 'secret', resource_id: res.id })
  if (kind === 'secret_folder') {
    // No child_secrets key at all = the folder could not be resolved; an empty
    // list = it was found and has no secrets. They are different answers.
    if (res.child_secrets === undefined) return { targets: [], requests: [], gap: { state: 'unknown', reason: UNRESOLVED_FOLDER_REASON } }
    if (res.child_secrets.length === 0) return { targets: [], requests: [], gap: { state: 'untracked', reason: EMPTY_FOLDER_REASON } }
    return {
      targets: res.child_secrets.map(c => ({ id: c.id, label: c.name })),
      requests: res.child_secrets.map(c => ({ resource_kind: 'secret', resource_id: c.id })),
    }
  }
  if (SAAS_OKTA_KINDS.has(kind)) {
    // The Okta-side id (res.id) is never a System Log target, so it is NOT a
    // fallback: without the account's own tracking id there is nothing to match.
    if (!res.access_tracking_id) return { targets: [], requests: [], gap: { state: 'unknown', reason: NO_TRACKING_ID_REASON } }
    return single({ resource_kind: kind, resource_id: res.access_tracking_id })
  }
  if (NAMED_ACCOUNT_KINDS.has(kind)) {
    const id = res.access_tracking_id ?? (PLAIN_ID.test(res.id) ? res.id : `shared-${fnvHex(res.account_name ?? res.id)}`)
    const request: TrackedRequest = { resource_kind: kind, resource_id: id }
    if (res.account_name) {
      request.account_name = res.account_name
      request.name_unique = res.name_unique === true
    }
    return single(request)
  }
  if (kind === 'individual_server_account') {
    const serverId = res.server_id ?? res.id
    if (!PLAIN_ID.test(serverId)) return { targets: [], requests: [], gap: { state: 'untracked', reason: NOT_TRACKED_REASON } }
    if (!res.account_name) return single({ resource_kind: kind, resource_id: serverId })
    return single({
      resource_kind: kind, resource_id: `${serverId}-${fnvHex(res.account_name)}`, server_id: serverId,
      account_name: res.account_name, name_unique: res.name_unique === true,
    })
  }
  return { targets: [], requests: [], gap: { state: 'untracked', reason: NOT_TRACKED_REASON } }
}

/** The System Log lookups behind one resource: the account/secret itself,
 * or -- for a folder -- every secret inside it (folder browsing is never
 * logged, reveals reference the secret). */
export function trackTargets(resource: AccessResource): TrackTarget[] {
  return trackingFor(resource).targets
}

export function trackedRequests(resources: AccessResource[]): TrackedRequest[] {
  const seen = new Map<string, TrackedRequest>()
  for (const r of resources) for (const request of trackingFor(r).requests) seen.set(request.resource_id, request)
  return [...seen.values()]
}

export type LastUsed =
  | {
      state: 'used'
      at: string
      /** Matched events in the window (more than the few the row can list). */
      uses?: number
      windowDays?: number
      eventTypes?: string[]
      /** Selector row: the time is the newest of ANY account of that family. */
      anyAccount?: boolean
      /** A live event newer than the archive's last synced event is included. */
      newerThanSync?: boolean
    }
  /** `upToSync`: an archive-only answer (5.66.0): nothing found up to the last sync, not "never" -- activity since then is not in it. */
  | { state: 'never'; windowDays?: number; eventTypes?: string[]; anyAccount?: boolean; upToSync?: { from?: string; at?: string } }
  | { state: 'unknown'; reason?: string }
  /** No event matched by id, but another account shares this account's name and has events: cannot tell which was used. */
  | { state: 'ambiguous' }
  | { state: 'untracked'; reason?: string }
  | { state: 'loading' }
  | { state: 'error' }
  /** The view has no lookup at all (service account, or a view that never queries). */
  | { state: 'none' }

/** Only the defined entries, so a plain answer stays a plain object. */
function defined<T extends object>(o: T): Partial<T> {
  return Object.fromEntries(Object.entries(o).filter(([, v]) => v !== undefined)) as Partial<T>
}

export function lastUsedFor(resource: AccessResource, lookup: AccessLookup | undefined): LastUsed {
  const tracking = trackingFor(resource)
  const targets = tracking.targets
  if (targets.length === 0) {
    if (!lookup) return { state: 'none' }
    // Only the cases with something specific to say carry a reason.
    if (tracking.gap?.state === 'unknown') return { state: 'unknown', reason: tracking.gap.reason }
    return tracking.gap && tracking.gap.reason !== NOT_TRACKED_REASON ? { state: 'untracked', reason: tracking.gap.reason } : { state: 'untracked' }
  }
  if (!lookup) return { state: 'none' }
  if (lookup.status === 'loading') return { state: 'loading' }
  if (lookup.status === 'error') return { state: 'error' }
  const infos = targets.map(t => lookup.byId.get(t.id)).filter((i): i is ResourceAccessInfo => !!i)
  if (infos.length === 0) return { state: 'unknown' }
  if (infos.every(i => !i.supported)) return { state: 'untracked' }
  const supported = infos.filter(i => i.supported)
  const anyAccount = targets.some(t => t.kind === 'account_selector') || undefined
  const eventTypes = [...new Set(supported.flatMap(i => i.event_types ?? []))]
  const windows = supported.map(i => i.window_days).filter((d): d is number => typeof d === 'number')
  const windowDays = windows.length > 0 ? Math.min(...windows) : undefined
  let latest: string | null = null
  for (const i of infos) {
    for (const e of i.events) {
      if (!latest || new Date(e.published).getTime() > new Date(latest).getTime()) latest = e.published
    }
  }
  if (latest) {
    const counts = supported.map(i => i.uses)
    const uses = counts.every((c): c is number => typeof c === 'number') ? counts.reduce((a, b) => a + b, 0) : undefined
    return {
      state: 'used', at: latest,
      ...defined({
        uses, windowDays, anyAccount,
        eventTypes: eventTypes.length > 0 ? eventTypes : undefined,
        newerThanSync: supported.some(i => i.newer_than_sync) || undefined,
      }),
    }
  }
  if (infos.some(i => i.supported && i.complete === false)) {
    // 5.66.0: when nothing could be read, say what is missing instead of the generic "not a complete answer".
    const unread = infos.find(i => i.supported && i.source === 'none')
    return unread ? { state: 'unknown', reason: archiveNote(unread) } : { state: 'unknown' }
  }
  if (infos.some(i => i.ambiguous)) return { state: 'ambiguous' }
  const archiveOnly = supported.length > 0 && supported.every(i => i.live_checked === false)
  const upToSync = archiveOnly
    ? defined({ from: supported.map(i => i.coverage_from).filter((f): f is string => !!f).sort().at(-1), at: supported.find(i => i.last_synced_at)?.last_synced_at ?? undefined })
    : undefined
  return { state: 'never', ...defined({ windowDays, anyAccount, eventTypes: eventTypes.length > 0 ? eventTypes : undefined, upToSync }) }
}
