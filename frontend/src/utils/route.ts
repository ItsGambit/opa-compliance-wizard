import type { MapKind } from '../types/accessMap'
import { directionsFor } from './accessMapText'
// In-app navigation as URL hash routes (5.40.1). Every tab, sub-tab and
// opened compliance report maps to a hash like:
//   #/reports/browse                 Compliance Reports home
//   #/reports/browse/<report_key>    one report's detail view
//   #/reports/browse?criterion=CC6   the list narrowed to one criterion (5.57.0)
//   #/reports/browse?framework=iso27001_2022&criterion=8   the list under another framework (5.71.0; soc2 is the default and is not written)
//   #/reports/groupings?framework=sox_itgc&from=2026-10-01&to=2026-12-15   the Framework groupings view (5.71.0)
//   #/reports/secrets_access         Secrets Access Dashboard
//   #/reports/service_accounts       Service Accounts Dashboard
//   #/reports/okta_admins            Okta Admins report (5.50.0)
//   #/reports/okta_apps              Okta apps and policies, and their links (5.61.0)
//   #/reports/change_history         Change history (5.65.0); ?type=policy&change=changed&q=vpn&range=30d, or ?object=okta_policy:<id> for one object's history
//   #/reports/cross_checks           Cross-checks (5.50.0)
//   #/access/<sub_tab>               Access Explorer sub-tab
//   #/access/users?status=privileged,okta_inactive   the Users rail narrowed by status chips (5.57.0)
//   #/access/users/<userId>                           one person (5.70.0; ids only, never a name)
//   #/access/users/<userId>/resource/<ref>?env=<environmentId>   one resource of that person, as a full page (5.70.0); without a valid env it is the person's list
//   #/builder                        Folder Builder
//   #/audit_log                      Audit Log (admin)
//   #/logs?ref=3f9a1c2b77d0&level=ERROR&range=1h   Logs (admin, 5.59.0; the query is validated by utils/obsRoute.ts)
//   #/health                         System health (admin, 5.59.0)
//   #/activity?kind=job&outcome=failed             Activity (admin, 5.59.0)
//   #/settings                       Settings, first section (5.56.0; it was five dialogs)
//   #/settings/<section>             one Settings section (SETTINGS_SECTIONS)
//   #/settings/environments/sync/<id>  one environment's sync settings
// Why: navigation used to live only in React state, so the browser had
// no history entry for anything inside the app -- the mouse "back"
// button on a compliance report left the site entirely instead of
// returning to the reports home. Setting the hash creates a real history
// entry per navigation, and parsing it back (see useHashRoute) makes the
// hash the single source of truth, so Back/Forward, reload and a shared
// link all land on the same view.
//
// Every segment is validated against the known values passed in (never
// trusted raw): an unknown or malformed hash falls back to the default
// view rather than rendering anything derived from the URL. A report
// key is additionally limited to [A-Za-z0-9_.-] and only ever used as a
// lookup key against the server's own report list.

import { obsQueryString, pickObsQuery, type ObsQuery } from './obsRoute'

export interface AppRoute {
  tab: string
  reportsSubTab: string
  accessSubTab: string
  /** Only meaningful when tab === 'reports' and reportsSubTab === 'browse'. */
  reportKey: string | null
  /** 5.56.0, only when tab === 'settings': one of SETTINGS_SECTIONS. */
  settingsSection: string
  /** 5.56.0, only when tab === 'settings' and settingsSection === 'environments': the environment whose sync settings are open.
   * Matches SETTINGS_ENV_PATTERN; the page then looks it up in the environments list, and an unknown id falls back to the list. */
  settingsEnv: string | null
  /** 5.57.0, only on the reports list: one of AREAS (a SOC 2 family, an ISO Annex A section or a SOX area), or null for all. */
  criterion: string | null
  /** 5.71.0, only on the reports list and the Framework groupings view: one of FRAMEWORK_IDS, or null for the default (SOC 2). */
  framework?: string | null
  /** 5.64.0, only on an opened report: the UTC days it opens on (`?from=2026-12-10&to=2026-12-10`), from a link such as the Overview's user churn. Both valid days or none. */
  reportRange?: { from: string; to: string } | null
  /** 5.57.0, only on the Access Explorer Users view: the chosen USER_STATUSES, in the fixed order. */
  statuses: string[]
  /** 5.59.0, only on the Logs and Activity pages: the validated filters from the hash (see obsRoute.ts). */
  obsQuery: ObsQuery
  /** 5.62.0, only on the Access map: the item it starts from, the direction and the date (`?start=<kind>:<id>&dir=out&as_of=`). Open branches are not kept. */
  map: MapRoute
  /** 5.65.0, only on the Change history page. */
  history?: HistoryRoute
  /** 5.70.0, only on the Access Explorer Users view: one person, and optionally one of their resources as a full page. Ids only; every value is read against a pattern. */
  usersRoute?: UsersRoute
}

/** 5.70.0: `#/access/users/<userId>[/resource/<ref>?env=<environmentId>]`. A resource link always carries the environment it was made in; without a valid one it is only the person. */
export interface UsersRoute { userId: string; resourceRef: string | null; env: string | null }
export const PERSON_ID_PATTERN = /^[A-Za-z0-9_-]{1,128}$/
export const RESOURCE_REF_PATTERN = /^[A-Za-z0-9_-]{1,160}$/
export const ENVIRONMENT_ID_PATTERN = /^[A-Za-z0-9_-]{1,64}$/

/** The people/resource part of a Users hash, read against the patterns; null when it names no person. */
export function pickUsersRoute(parts: (string | undefined)[], q: URLSearchParams): UsersRoute | null {
  const [userId, marker, ref] = parts
  if (!userId || !PERSON_ID_PATTERN.test(userId)) return null
  const env = q.get('env')
  const goodEnv = env && ENVIRONMENT_ID_PATTERN.test(env) ? env : null
  if (marker === 'resource' && ref && RESOURCE_REF_PATTERN.test(ref) && goodEnv) return { userId, resourceRef: ref, env: goodEnv }
  return { userId, resourceRef: null, env: null }
}

/** 5.65.0, Change history: the feed's filters or one object (`object=<type>:<id>`). Every value is read against an enumeration or a pattern. */
export interface HistoryRoute {
  object: { type: string; id: string } | null
  /** The version the object page opens with as After (the one before it is Before); a number the server must still find in this object's own history. */
  version: number | null
  type: 'policy' | 'app' | null
  change: 'added' | 'changed' | 'removed' | null
  q: string
  range: '24h' | '7d' | '30d' | '90d' | 'custom'
  from: string | null
  to: string | null
}
export const EMPTY_HISTORY_ROUTE: HistoryRoute = { object: null, version: null, type: null, change: null, q: '', range: '30d', from: null, to: null }
const HISTORY_OBJECT_TYPES = ['okta_policy', 'okta_device_assurance', 'okta_app']
const HISTORY_ID_PATTERN = /^[A-Za-z0-9_.-]{1,128}$/

export function pickHistoryRoute(q: URLSearchParams): HistoryRoute {
  const obj = (q.get('object') ?? '').split(':')
  const object = obj.length === 2 && HISTORY_OBJECT_TYPES.includes(obj[0]) && HISTORY_ID_PATTERN.test(obj[1]) ? { type: obj[0], id: obj[1] } : null
  const type = q.get('type'); const change = q.get('change'); const range = q.get('range')
  const from = q.get('from'); const to = q.get('to')
  const custom = range === 'custom' && !!from && !!to && isRealDay(from) && isRealDay(to) && from <= to
  const v = q.get('v')
  return {
    object,
    version: object && v && /^[1-9]\d{0,9}$/.test(v) && Number(v) <= 2147483647 ? Number(v) : null,
    type: type === 'policy' || type === 'app' ? type : null,
    change: change === 'added' || change === 'changed' || change === 'removed' ? change : null,
    q: Array.from(q.get('q') ?? '').filter(c => c.charCodeAt(0) >= 32).join('').slice(0, 100),
    range: custom ? 'custom' : (['24h', '7d', '30d', '90d'] as const).find(r => r === range) ?? '30d',
    from: custom ? from : null,
    to: custom ? to : null,
  }
}

export function historyQueryString(h: HistoryRoute): string {
  if (h.object) return `?object=${h.object.type}:${encodeURIComponent(h.object.id)}${h.version ? `&v=${h.version}` : ''}`
  const p = new URLSearchParams()
  if (h.type) p.set('type', h.type)
  if (h.change) p.set('change', h.change)
  if (h.q) p.set('q', h.q.slice(0, 100))
  if (h.range !== '30d') p.set('range', h.range)
  if (h.range === 'custom' && h.from && h.to) { p.set('from', h.from); p.set('to', h.to) }
  const s = p.toString()
  return s ? `?${s}` : ''
}

export interface MapRoute { start: string | null; dir: 'out' | 'in'; asOf: string | null }
export const EMPTY_MAP_ROUTE: MapRoute = { start: null, dir: 'out', asOf: null }
const MAP_START_PATTERN = /^(user|okta_group|group|policy|resource):[A-Za-z0-9_.:-]{1,120}$/
const MAP_DATE_PATTERN = /^\d{4}-\d{2}-\d{2}$/

/** The map's hash query, read against what it may hold; anything else is dropped. */
export function pickMapRoute(q: URLSearchParams): MapRoute {
  const start = q.get('start')
  const asOf = q.get('as_of')
  const ok = start && MAP_START_PATTERN.test(start) ? start : null
  const asked = q.get('dir') === 'in' ? 'in' : 'out'
  // 5.62.2: a direction the start cannot be followed in (a person "Who can reach it") is replaced by the one it can, never kept
  // a resource start may be a resource group or project (both ways) or an item (in only); the page asks the server and corrects it
  const startKind = ok ? (ok.split(':')[0] as MapKind) : null
  const dirs = startKind && startKind !== 'resource' ? directionsFor(startKind) : (['out', 'in'] as const)
  return { start: ok, dir: dirs.includes(asked) ? asked : dirs[0], asOf: asOf && MAP_DATE_PATTERN.test(asOf) ? asOf : null }
}

/** The reports-list criteria and the Users status chips: the only values the `?` part of a hash may carry. Anything else is dropped. */
export const CRITERIA = ['CC6', 'CC7', 'CC8'] as const
/** 5.71.0: every group a reports-list tab can stand for: SOC 2 families, ISO Annex A sections 5 and 8, SOX areas. */
export const AREAS = ['CC6', 'CC7', 'CC8', '5', '8', 'APD', 'PC', 'CO', 'PD'] as const
export const FRAMEWORK_IDS = ['soc2', 'iso27001_2022', 'sox_itgc'] as const
export const DEFAULT_FRAMEWORK = 'soc2'

/** A framework id read from a hash query: one of FRAMEWORK_IDS, or null (no choice made, which means SOC 2). */
export function pickFramework(raw: string | null): string | null {
  return raw && (FRAMEWORK_IDS as readonly string[]).includes(raw) && raw !== DEFAULT_FRAMEWORK ? raw : null
}
export const USER_STATUSES = ['privileged', 'okta_inactive', 'service'] as const

/** The Settings sections, in menu order. Who sees which is decided by the page (the same flags as the old sidebar buttons); the
 * route only knows the vocabulary. */
export const SETTINGS_SECTIONS = ['environments', 'access_control', 'shared_permissions', 'banner', 'logging', 'alerting', 'storage', 'backups', 'addons', 'orphaned_archives', 'about'] as const
const SETTINGS_ENV_PATTERN = /^[A-Za-z0-9_.-]{1,64}$/

export interface RouteVocabulary {
  tabs: readonly string[]
  reportsSubTabs: readonly string[]
  accessSubTabs: readonly string[]
}

const DAY_PATTERN = /^\d{4}-\d{2}-\d{2}$/
/** A real calendar day: 2026-02-31 has the right shape but is no date (L7, 5.64.0). */
const isRealDay = (s: string): boolean => DAY_PATTERN.test(s) && !Number.isNaN(Date.parse(`${s}T00:00:00Z`)) && new Date(`${s}T00:00:00Z`).toISOString().slice(0, 10) === s
const REPORT_KEY_PATTERN = /^[A-Za-z0-9_.-]{1,64}$/

export function defaultRoute(vocab: RouteVocabulary): AppRoute {
  return { tab: vocab.tabs[0], reportsSubTab: vocab.reportsSubTabs[0], accessSubTab: vocab.accessSubTabs[0], reportKey: null, settingsSection: SETTINGS_SECTIONS[0], settingsEnv: null, criterion: null, statuses: [], obsQuery: {}, map: EMPTY_MAP_ROUTE }
}

function segments(hash: string): string[] {
  const path = hash.replace(/^#/, '').split('?')[0]
  if (!path.startsWith('/')) return []
  return path
    .slice(1)
    .split('/')
    .filter(Boolean)
    .map(s => {
      try {
        return decodeURIComponent(s)
      } catch {
        return ''
      }
    })
}

/** The `?key=value` part of a hash, as a map of the first value per key. Nothing here is trusted: callers read it against enumerations. */
function queryOf(hash: string): URLSearchParams {
  const at = hash.indexOf('?')
  return new URLSearchParams(at < 0 ? '' : hash.slice(at + 1).slice(0, 300))
}

/** Reads a comma list against an enumeration: unknown and repeated values are dropped, the rest come back in the enumeration's order. */
export function pickEnumerated(raw: string | null, allowed: readonly string[]): string[] {
  const got = new Set((raw ?? '').split(',').map(s => s.trim()))
  return allowed.filter(a => got.has(a))
}

/** Parses a location hash into a route, falling back to the default
 * view for anything unknown. Partial hashes fill in defaults for the
 * missing levels (e.g. "#/reports" is the reports home). */
export function parseRoute(hash: string, vocab: RouteVocabulary): AppRoute {
  const route = defaultRoute(vocab)
  const [tab, second, third, fourth] = segments(hash)
  if (!tab || !vocab.tabs.includes(tab)) return route
  route.tab = tab
  if (tab === 'reports') {
    if (second && vocab.reportsSubTabs.includes(second)) route.reportsSubTab = second
    // A report key is only read behind an EXPLICIT browse segment -- an
    // unknown sub-tab must not let its trailing segment through as a key.
    if (second === vocab.reportsSubTabs[0] && third && REPORT_KEY_PATTERN.test(third)) route.reportKey = third
    if (route.reportKey) { const q = queryOf(hash); const from = q.get('from'); const to = q.get('to'); if (from && to && isRealDay(from) && isRealDay(to) && from <= to) route.reportRange = { from, to } }
    if (route.reportsSubTab === 'change_history') route.history = pickHistoryRoute(queryOf(hash))
    if (route.reportsSubTab === vocab.reportsSubTabs[0]) {
      route.criterion = pickEnumerated(queryOf(hash).get('criterion'), AREAS)[0] ?? null
      const fw = pickFramework(queryOf(hash).get('framework'))
      if (fw) route.framework = fw
    }
    if (route.reportsSubTab === 'groupings') {
      const q = queryOf(hash); const from = q.get('from'); const to = q.get('to')
      const fw = pickFramework(q.get('framework'))
      if (fw) route.framework = fw
      if (from && to && isRealDay(from) && isRealDay(to) && from <= to) route.reportRange = { from, to }
    }
  } else if (tab === 'access') {
    if (second && vocab.accessSubTabs.includes(second)) route.accessSubTab = second
    if (route.accessSubTab === 'users') {
      route.statuses = pickEnumerated(queryOf(hash).get('status'), USER_STATUSES)
      const person = pickUsersRoute([third, fourth, segments(hash)[4]], queryOf(hash))
      if (person) route.usersRoute = person
    }
    if (route.accessSubTab === 'map') route.map = pickMapRoute(queryOf(hash))
  } else if (tab === 'logs' || tab === 'activity') {
    route.obsQuery = pickObsQuery(tab, queryOf(hash))
  } else if (tab === 'settings') {
    if (second && (SETTINGS_SECTIONS as readonly string[]).includes(second)) route.settingsSection = second
    // Only "environments/sync/<id>" carries an id; it is read as a lookup key, never rendered, and never trusted as an existing id.
    if (second === 'environments' && third === 'sync' && fourth && SETTINGS_ENV_PATTERN.test(fourth) && !/^\.+$/.test(fourth)) route.settingsEnv = fourth
  }
  return route
}

/** The canonical hash for a route -- what parseRoute would read back as
 * the same route. Sub-tabs are always written (never implied), so two
 * equal routes always produce an identical hash. */
export function routeToHash(route: AppRoute, vocab: RouteVocabulary): string {
  if (route.tab === 'reports') {
    const base = `#/reports/${encodeURIComponent(route.reportsSubTab)}`
    if (route.reportsSubTab === vocab.reportsSubTabs[0]) {
      const path = route.reportKey ? `${base}/${encodeURIComponent(route.reportKey)}` : base
      const rr = route.reportKey ? route.reportRange : null
      if (rr && isRealDay(rr.from) && isRealDay(rr.to)) return `${path}?from=${rr.from}&to=${rr.to}`
      const fw = pickFramework(route.framework ?? null)
      const area = route.criterion && (AREAS as readonly string[]).includes(route.criterion) ? route.criterion : null
      const parts = [...(fw ? [`framework=${fw}`] : []), ...(area ? [`criterion=${area}`] : [])]
      return parts.length ? `${path}?${parts.join('&')}` : path
    }
    if (route.reportsSubTab === 'groupings') {
      const fw = pickFramework(route.framework ?? null)
      const rr = route.reportRange && isRealDay(route.reportRange.from) && isRealDay(route.reportRange.to) ? route.reportRange : null
      const parts = [...(fw ? [`framework=${fw}`] : []), ...(rr ? [`from=${rr.from}`, `to=${rr.to}`] : [])]
      return parts.length ? `${base}?${parts.join('&')}` : base
    }
    if (route.reportsSubTab === 'change_history') return `${base}${historyQueryString(route.history ?? EMPTY_HISTORY_ROUTE)}`
    return base
  }
  if (route.tab === 'access') {
    const base = `#/access/${encodeURIComponent(route.accessSubTab)}`
    const statuses = route.accessSubTab === 'users' ? pickEnumerated(route.statuses.join(','), USER_STATUSES) : []
    const person = route.accessSubTab === 'users' && route.usersRoute ? pickUsersRoute([route.usersRoute.userId, route.usersRoute.resourceRef ? 'resource' : undefined, route.usersRoute.resourceRef ?? undefined], new URLSearchParams(route.usersRoute.env ? { env: route.usersRoute.env } : {})) : null
    // a person keeps the Users status chips in the address (`?status=`); a resource page has no list, so no chips
    if (person) return person.resourceRef ? `${base}/${person.userId}/resource/${person.resourceRef}?env=${person.env}` : `${base}/${person.userId}${statuses.length ? `?status=${statuses.join(',')}` : ''}`
    if (route.accessSubTab === 'map') {
      const m = pickMapRoute(new URLSearchParams({ ...(route.map.start ? { start: route.map.start } : {}), dir: route.map.dir, ...(route.map.asOf ? { as_of: route.map.asOf } : {}) }))
      if (!m.start) return base
      return `${base}?start=${encodeURIComponent(m.start).replace(/%3A/g, ':')}&dir=${m.dir}${m.asOf ? `&as_of=${m.asOf}` : ''}`
    }
    return statuses.length ? `${base}?status=${statuses.join(',')}` : base
  }
  if (route.tab === 'settings') {
    const base = `#/settings/${encodeURIComponent(route.settingsSection)}`
    return route.settingsSection === 'environments' && route.settingsEnv ? `${base}/sync/${encodeURIComponent(route.settingsEnv)}` : base
  }
  if (route.tab === 'logs' || route.tab === 'activity') return `#/${route.tab}${obsQueryString(route.tab, route.obsQuery)}`
  return `#/${encodeURIComponent(route.tab)}`
}

export function sameRoute(a: AppRoute, b: AppRoute): boolean {
  return a.tab === b.tab && a.reportsSubTab === b.reportsSubTab && a.accessSubTab === b.accessSubTab && a.reportKey === b.reportKey
    && a.reportRange?.from === b.reportRange?.from && a.reportRange?.to === b.reportRange?.to
    && a.settingsSection === b.settingsSection && a.settingsEnv === b.settingsEnv
    && a.criterion === b.criterion && (a.framework ?? null) === (b.framework ?? null) && a.statuses.join(',') === b.statuses.join(',')
    && JSON.stringify(a.history ?? null) === JSON.stringify(b.history ?? null)
    && JSON.stringify(a.usersRoute ?? null) === JSON.stringify(b.usersRoute ?? null)
    && a.map.start === b.map.start && a.map.dir === b.map.dir && a.map.asOf === b.map.asOf
    && JSON.stringify(a.obsQuery) === JSON.stringify(b.obsQuery)
}
