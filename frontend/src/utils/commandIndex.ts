// The command menu's index (5.57.0): what can be jumped to, and how a typed query ranks it. Pure functions, no requests: the menu feeds
// them data this page already holds (the environment list, the report list, the access scan when one is loaded) and the signed-in
// person's own permissions. A role that cannot open something never gets an entry for it. This is a usability rule, not the boundary:
// the server still checks every request.
import Fuse from 'fuse.js'
import type { AccessModel, ComplianceReportDef, Environment } from '../types'
import { SETTINGS_SECTIONS } from './route'

export type EntryKind = 'action' | 'destination' | 'report' | 'environment' | 'person' | 'group'

export type CommandTarget =
  | { type: 'route'; route: { tab: string; reportsSubTab?: string; accessSubTab?: string; reportKey?: string | null } }
  | { type: 'settings'; section: (typeof SETTINGS_SECTIONS)[number] }
  | { type: 'action'; action: 'refresh' | 'record' | 'lock' | 'check_updates' }
  | { type: 'environment'; name: string; id: string }

export interface CommandEntry {
  id: string
  kind: EntryKind
  label: string
  /** Where the result lives, e.g. "Evidence · Compliance Reports" or "prod-example · Access Explorer". */
  context: string
  /** Extra words that also match (never shown), e.g. an e-mail address or a control number. */
  keywords: string
  target: CommandTarget
}

export const KIND_ORDER: EntryKind[] = ['action', 'destination', 'report', 'environment', 'person', 'group']
export const KIND_TITLE: Record<EntryKind, string> = {
  action: 'Actions', destination: 'Go to', report: 'Reports', environment: 'Environments', person: 'People', group: 'Groups',
}

export interface IndexInput {
  /** The signed-in person may use the administrator pages (the server's can_admin). */
  canAdmin: boolean
  /** The hosted-login administrator flag (is_admin): Access control is for these only. */
  isAdmin: boolean
  /** The Overview is open to administrators and to archive viewers. */
  canViewOverview: boolean
  activeEnvironment: string | null
  /** The active row's rule for the combined Refresh (Sync now and Live read). */
  canRefresh: boolean
  canBuildEvidence: boolean
  /** 5.62.0: the Folder Builder add-on is installed and turned on (the menu shows nothing for it otherwise). */
  folderBuilder?: boolean
  /** Settings or Updates is unlocked right now (a hosted login with the MFA unlock still running). */
  unlocked: boolean
  reports?: ComplianceReportDef[]
  environments?: Environment[]
  /** Only an access scan this page already loaded. Nothing is fetched for the menu. */
  model?: AccessModel | null
}

const SETTINGS_TITLE: Record<(typeof SETTINGS_SECTIONS)[number], string> = {
  environments: 'Environments', access_control: 'Access control', shared_permissions: 'Shared permissions',
  banner: 'Announcement banner', logging: 'Logging', alerting: 'Alerting', storage: 'Storage', backups: 'Backups', addons: 'Add-ons', orphaned_archives: 'Orphaned archives', about: 'About',
}

function settingsVisible(section: (typeof SETTINGS_SECTIONS)[number], flags: { isAdmin: boolean; canAdmin: boolean }): boolean {
  if (section === 'access_control') return flags.isAdmin
  if (section === 'shared_permissions' || section === 'banner' || section === 'orphaned_archives' || section === 'logging' || section === 'alerting' || section === 'storage' || section === 'backups' || section === 'addons') return flags.canAdmin
  return true
}

export function buildEntries(input: IndexInput): CommandEntry[] {
  const env = input.activeEnvironment ?? 'This environment'
  const out: CommandEntry[] = []
  const add = (e: Omit<CommandEntry, 'keywords'> & { keywords?: string }) => out.push({ keywords: '', ...e })

  // Actions (in this order).
  if (input.canRefresh) add({ id: 'a:refresh', kind: 'action', label: 'Refresh everything', context: `${env} · OPA, Okta and System Log`, keywords: 'sync scan update reload', target: { type: 'action', action: 'refresh' } })
  if (input.canRefresh) add({ id: 'a:record', kind: 'action', label: 'Record now', context: `${env} · Active Directory accounts`, keywords: 'snapshot capture ad', target: { type: 'action', action: 'record' } })
  if (input.canBuildEvidence) add({ id: 'a:evidence', kind: 'action', label: 'Build an evidence package…', context: `${env} · Evidence package`, keywords: 'audit zip export', target: { type: 'route', route: { tab: 'reports', reportsSubTab: 'evidence_package' } } })
  if (input.unlocked) add({ id: 'a:lock', kind: 'action', label: 'Lock now', context: 'Settings and Updates', keywords: 'mfa unlock', target: { type: 'action', action: 'lock' } })
  if (input.canAdmin && input.unlocked) add({ id: 'a:check', kind: 'action', label: 'Check for updates now', context: 'Admin · Updates', keywords: 'release version upgrade', target: { type: 'action', action: 'check_updates' } })

  // Destinations: every menu item and Settings section the person can see (the same rules as the side menu and the Settings page).
  const dest = (id: string, label: string, group: string, route: { tab: string; reportsSubTab?: string }, keywords = '') =>
    add({ id: `d:${id}`, kind: 'destination', label, context: `${group} · ${label}`, keywords, target: { type: 'route', route } })
  if (input.canViewOverview || input.canAdmin) dest('overview', 'Overview', 'Monitor', { tab: 'overview' }, 'home privileged people')
  if (input.canAdmin) dest('audit', 'Audit Log', 'Monitor', { tab: 'audit_log' }, 'events history')
  if (input.canAdmin) dest('activity', 'Activity', 'Monitor', { tab: 'activity' }, 'timeline restarts upgrades what happened')
  if (input.canAdmin) dest('logs', 'Logs', 'Monitor', { tab: 'logs' }, 'errors reference requests journal')
  dest('reports', 'Compliance Reports', 'Evidence', { tab: 'reports', reportsSubTab: 'browse' }, 'soc 2 iso 27001 sox controls')
  dest('groupings', 'Framework groupings', 'Evidence', { tab: 'reports', reportsSubTab: 'groupings' }, 'soc 2 iso 27001 sox annex a objectives itgc')
  dest('access', 'Access Explorer', 'Evidence', { tab: 'access' }, 'who can reach')
  dest('secrets', 'Secrets Access', 'Evidence', { tab: 'reports', reportsSubTab: 'secrets_access' })
  dest('service', 'Service Accounts', 'Evidence', { tab: 'reports', reportsSubTab: 'service_accounts' })
  dest('okta_admins', 'Okta Admins', 'Evidence', { tab: 'reports', reportsSubTab: 'okta_admins' }, 'administrator roles')
  dest('change_history', 'Change history', 'Evidence', { tab: 'reports', reportsSubTab: 'change_history' }, 'versions diff what changed policies apps before after')
  dest('ad', 'AD account changes', 'Evidence', { tab: 'reports', reportsSubTab: 'ad_changes' }, 'active directory')
  dest('okta_apps', 'Okta apps & policies', 'Evidence', { tab: 'reports', reportsSubTab: 'okta_apps' }, 'policies apps groups devices sign-on mfa account management links')
  dest('cross', 'Cross-checks', 'Evidence', { tab: 'reports', reportsSubTab: 'cross_checks' })
  dest('evidence', 'Evidence package', 'Evidence', { tab: 'reports', reportsSubTab: 'evidence_package' }, 'audit zip')
  if (input.folderBuilder) dest('builder', 'Folder Builder', 'Build', { tab: 'builder' }, 'folders')
  if (input.canAdmin) dest('updates', 'Updates', 'Admin', { tab: 'updates' }, 'release version upgrade')
  if (input.canAdmin) dest('health', 'System health', 'Admin', { tab: 'health' }, 'status disk memory open files checks warning critical')
  for (const section of SETTINGS_SECTIONS) {
    if (!settingsVisible(section, input)) continue
    add({ id: `d:settings:${section}`, kind: 'destination', label: SETTINGS_TITLE[section], context: 'Admin · Settings', keywords: 'settings', target: { type: 'settings', section } })
  }

  for (const r of input.reports ?? []) {
    add({
      id: `r:${r.key}`, kind: 'report', label: r.label, context: `${env} · Compliance Reports`,
      keywords: [r.description, ...(r.controls ?? []).map(c => c.id)].join(' '),
      target: { type: 'route', route: { tab: 'reports', reportsSubTab: 'browse', reportKey: r.key } },
    })
  }

  for (const e of input.environments ?? []) {
    if (e.name === input.activeEnvironment || !(e.addressable ?? (e.is_own || e.shared))) continue
    add({ id: `e:${e.id}`, kind: 'environment', label: `Switch to ${e.name}`, context: `Environments · ${e.is_own ? 'yours' : 'shared with you'}`, keywords: e.name, target: { type: 'environment', name: e.name, id: e.id } })
  }

  if (input.model) {
    for (const u of input.model.users) {
      add({ id: `p:${u.id}`, kind: 'person', label: u.name, context: `${env} · Access Explorer`, keywords: [u.details?.email, u.details?.full_name].filter(Boolean).join(' '), target: { type: 'route', route: { tab: 'access', accessSubTab: 'users' } } })
    }
    for (const g of input.model.groups) {
      if (g.deleted_at) continue
      add({ id: `g:${g.id}`, kind: 'group', label: g.name, context: `${env} · Access Explorer`, keywords: '', target: { type: 'route', route: { tab: 'access', accessSubTab: 'groups' } } })
    }
  }
  return out
}

export interface RankedEntry {
  entry: CommandEntry
  /** Character ranges to highlight in the label (Fuse's inclusive [start, end] pairs). */
  labelHits: [number, number][]
}

export interface RankedGroup { kind: EntryKind; title: string; items: RankedEntry[]; total: number }

const PER_GROUP_QUERY = 5
const PER_GROUP_EMPTY = 6

/** Entries grouped in a fixed order. A blank query lists the first few of each group; a query ranks by Fuse score, best first. */
export function rankEntries(entries: CommandEntry[], query: string): RankedGroup[] {
  const q = query.trim()
  let ranked: RankedEntry[]
  if (!q) {
    ranked = entries.map(entry => ({ entry, labelHits: [] }))
  } else {
    const fuse = new Fuse(entries, {
      // The label and the hidden keywords are searched; the context line only says where a result lives (it would make every result of
      // an environment match that environment's name). A tight threshold keeps three-letter queries from matching scattered letters.
      keys: [{ name: 'label', weight: 0.8 }, { name: 'keywords', weight: 0.2 }],
      includeMatches: true, threshold: 0.22, ignoreLocation: true, minMatchCharLength: 2,
    })
    ranked = fuse.search(q).map(r => ({
      entry: r.item,
      labelHits: (r.matches ?? []).filter(m => m.key === 'label').flatMap(m => m.indices as [number, number][]),
    }))
  }
  const cap = q ? PER_GROUP_QUERY : PER_GROUP_EMPTY
  const groups: RankedGroup[] = []
  for (const kind of KIND_ORDER) {
    const all = ranked.filter(r => r.entry.kind === kind)
    if (all.length) groups.push({ kind, title: KIND_TITLE[kind], items: all.slice(0, cap), total: all.length })
  }
  return groups
}
