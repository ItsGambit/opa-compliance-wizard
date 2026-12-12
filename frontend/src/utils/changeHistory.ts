import type { HistoryChange, HistoryEvent, HistoryGap, HistoryObjectType, HistoryOp, HistoryRow, HistoryTypeFilter } from '../types/changeHistory'

// Change history (5.65.0): words and small helpers. Everything shown is text; nothing from Okta is ever rendered as HTML.

export const TYPE_LABELS: Record<HistoryObjectType, string> = {
  okta_policy: 'Okta policy',
  okta_device_assurance: 'Okta device assurance policy',
  okta_app: 'Okta app',
}
export const TYPE_FILTER_LABELS: Record<HistoryTypeFilter, string> = { policy: 'Policies', app: 'Apps' }
export const CHANGE_LABELS: Record<HistoryChange, string> = { added: 'Added', changed: 'Changed', removed: 'Removed', became_unreadable: 'Not fully read' }
export const CHANGE_FILTER_LABELS = { added: 'Added', changed: 'Changed', removed: 'Removed' } as const
export const RANGES = [{ value: '24h', label: '24 hours', days: 1 }, { value: '7d', label: '7 days', days: 7 }, { value: '30d', label: '30 days', days: 30 }, { value: '90d', label: '90 days', days: 90 }] as const
export type HistoryRange = typeof RANGES[number]['value'] | 'custom'

const SHORT: Intl.DateTimeFormatOptions = { day: 'numeric', month: 'short', hour: '2-digit', minute: '2-digit', hour12: false }   // 24-hour: one line per window in a table cell

/** "9 Dec, 06:01" in the viewer's zone. */
export function shortTime(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleString(undefined, SHORT)
}

/** The exact value with its offset, for a hover and for assistive technology: "2026-12-09T09:14:00-08:00". */
export function exactTime(iso: string | null | undefined): string {
  if (!iso) return ''
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const off = -d.getTimezoneOffset()
  const sign = off >= 0 ? '+' : '-'
  const pad = (n: number) => String(Math.floor(Math.abs(n))).padStart(2, '0')
  const local = new Date(d.getTime() - d.getTimezoneOffset() * 60000).toISOString().slice(0, 19)
  return `${local}${sign}${pad(off / 60)}:${pad(off % 60)}`
}

/** "2026-12-12 03:47 UTC": a stored time in UTC, for a hover (the page itself shows the viewer's own time). */
export function utcText(iso: string | null | undefined): string {
  return iso ? `${iso.slice(0, 16).replace('T', ' ')} UTC` : ''
}

/** "PT (UTC-8)": the viewer's zone, named once on a page. */
export function zoneLabel(at: Date = new Date()): string {
  let short = ''
  try { short = new Intl.DateTimeFormat(undefined, { timeZoneName: 'short' }).formatToParts(at).find(p => p.type === 'timeZoneName')?.value ?? '' } catch { /* keep empty */ }
  const off = -at.getTimezoneOffset()
  const h = Math.trunc(off / 60)
  const m = Math.abs(off % 60)
  const utc = `UTC${off === 0 ? '' : `${off > 0 ? '+' : '-'}${Math.abs(h)}${m ? `:${String(m).padStart(2, '0')}` : ''}`}`
  return short && short !== utc ? `${short} (${utc})` : utc
}

export function windowText(from: string, to: string): string {
  return `${shortTime(from)} to ${shortTime(to)}`
}

/** One day heading: "Thursday 10 December". */
export function dayHeading(iso: string): string {
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso : d.toLocaleDateString(undefined, { weekday: 'long', day: 'numeric', month: 'long' })
}

export function dayKey(iso: string): string {
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? iso.slice(0, 10) : `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
}

export function plural(n: number, one: string, many: string = `${one}s`): string {
  return `${n.toLocaleString()} ${n === 1 ? one : many}`
}

/** The System Log events cell: "morgan.lee@example.com · 2 events", "a@example.com and 2 others · 15 events". */
export function marginText(row: Pick<HistoryRow, 'events_margin_total' | 'events_elsewhere_total'>): string | null {
  const m = row.events_margin_total ?? 0, e = row.events_elsewhere_total ?? 0
  const parts = [m ? `${plural(m, 'event')} just outside this window` : '', e ? `${plural(e, 'event')} that probably belong${e === 1 ? 's' : ''} to a neighbouring change` : ''].filter(Boolean)
  return parts.length ? parts.join('; ') : null
}

/** The System Log was not fully read for this window (partly read, not read yet, or no record of a read): a count of events in it is a floor, not a total. */
export function soFar(row: Pick<HistoryRow, 'coverage'>): boolean {
  const state = row.coverage?.state
  return !!state && state !== 'read'
}

export function eventsText(row: Pick<HistoryRow, 'events' | 'events_total' | 'coverage'>): string | null {
  if (!row.events_total) return null
  const people = Array.from(new Set(row.events.filter(e => (e.position ?? 'in_window') === 'in_window').map(e => e.actor_login || e.actor).filter((x): x is string => !!x)))
  const count = plural(row.events_total, 'event') + (soFar(row) ? ' so far' : '')
  if (people.length === 0) return count
  return people.length === 1 ? `${people[0]} · ${count}` : `${people[0]} and ${people.length - 1} ${people.length === 2 ? 'other' : 'others'} · ${count}`
}

/** The short line for a window with no event inside it: honest about a System Log that was not read for that window. */
export function noEventHead(row: Pick<HistoryRow, 'coverage' | 'events_margin_total' | 'events_elsewhere_total'>): string {
  const state = row.coverage?.state
  if (state === 'not_read') return 'Not read yet'
  if (state === 'partial') return 'Partly read'
  if (state === 'unknown') return 'No record of reading the System Log'
  return (row.events_margin_total ?? 0) + (row.events_elsewhere_total ?? 0) > 0 ? 'No event inside this window' : 'No event found in OCW’s archive'
}

/** The two lines for a window with no event inside it (a head, and the reason under it). A System Log not read for the window comes first; the time is the
 * viewer's own. When events sit just outside the window, the head says none is inside it and the "before Change history" reasons are left out (they are not why). */
export function noEventLines(row: Pick<HistoryRow, 'coverage' | 'events_margin_total' | 'events_elsewhere_total' | 'events_reason'>): { head: string; reason: string } {
  const state = row.coverage?.state
  if (state === 'not_read' || state === 'partial') return { head: noEventHead(row), reason: `System Log read up to ${shortTime(row.coverage?.read_until)}` }
  if (state === 'unknown') return { head: 'OCW has no record of reading the System Log for this window', reason: '' }
  const parts = noEventParts(row.events_reason?.text)
  const nearby = (row.events_margin_total ?? 0) + (row.events_elsewhere_total ?? 0) > 0
  if (!nearby) return parts
  const code = row.events_reason?.code
  return { head: 'No event inside this window', reason: code === 'before_curation' || code === 'before_archive' ? '' : parts.reason }
}

/** A note for a page that lists rows whose window the System Log was not read for (null when every window was read or the state is unknown). */
export function unreadLogNote(rows: Pick<HistoryRow, 'coverage' | 'events_total'>[]): { readUntil: string | null; none: boolean } | null {
  const bad = rows.filter(r => r.coverage?.state === 'not_read' || r.coverage?.state === 'partial')
  if (!bad.length) return null
  return { readUntil: bad[0].coverage?.read_until ?? null, none: bad.every(r => r.coverage?.state === 'not_read' && !r.events_total) }
}

/** "No event found in OCW's archive" and, on its own line, the reason the server gave. */
export function noEventParts(text: string | null | undefined): { head: string; reason: string } {
  const t = text ?? "No event found in OCW's archive."
  const at = t.indexOf('. ')
  return at < 0 ? { head: t.replace(/\.$/, ''), reason: '' } : { head: t.slice(0, at), reason: t.slice(at + 2) }
}

const EVENT_WORDS: Record<string, string> = {
  'policy.lifecycle.create': 'Policy created', 'policy.lifecycle.update': 'Policy updated', 'policy.lifecycle.delete': 'Policy deleted',
  'policy.lifecycle.activate': 'Policy activated', 'policy.lifecycle.deactivate': 'Policy deactivated', 'policy.lifecycle.overwrite': 'Policy overwritten',
  'policy.rule.add': 'Rule added', 'policy.rule.update': 'Rule updated', 'policy.rule.delete': 'Rule deleted', 'policy.rule.activate': 'Rule activated',
  'policy.rule.deactivate': 'Rule deactivated', 'policy.mapping.create': 'App mapped to the policy',
  'application.lifecycle.create': 'App created', 'application.lifecycle.update': 'App updated', 'application.lifecycle.delete': 'App deleted',
  'application.lifecycle.activate': 'App activated', 'application.lifecycle.deactivate': 'App deactivated',
  'group.application_assignment.add': 'Group assigned to the app', 'group.application_assignment.update': 'Group assignment updated',
  'group.application_assignment.remove': 'Group removed from the app',
}
export function eventWords(e: Pick<HistoryEvent, 'event_type'>): string {
  return EVENT_WORDS[e.event_type] ?? e.event_type
}

/** Sentences for a pair of states from the diff's operations (counts and field names, zero counts left out): "Status changed. Rules: 1 added, 1 changed. Mapped apps: 1 added." */
export function describeOps(ops: HistoryOp[], unknown: string[] = []): string {
  const bits: string[] = []
  const fields = Array.from(new Set(ops.filter(o => o.section === 'core' && o.field).map(o => fieldLabel(o.field!))))
  if (fields.length) bits.push(`${fields.length === 1 ? fields[0] : `${fields.slice(0, -1).join(', ')} and ${fields[fields.length - 1]}`} changed`)
  for (const [section, label] of [['rules', 'Rules'], ['app_ids', 'Mapped apps'], ['groups', 'Assigned groups'], ['direct_users', 'Direct users']] as const) {
    const mine = ops.filter(o => o.section === section)
    const counted = (['added', 'changed', 'removed'] as const).map(op => [op, mine.filter(o => o.op === op).length] as const).filter(([, n]) => n > 0).map(([op, n]) => `${n} ${op}`)
    const moved = mine.filter(o => o.op === 'moved').length
    if (section === 'rules' && moved) bits.push(counted.length ? `${label}: ${counted.join(', ')}. ${moved} other ${moved === 1 ? 'rule' : 'rules'} moved; moves are not counted as changes` : `${moved} ${moved === 1 ? 'rule' : 'rules'} moved; moves are not counted as changes`)
    else if (counted.length) bits.push(`${label}: ${counted.join(', ')}`)
  }
  if (unknown.length) bits.push(`${unknown.map(u => sectionLabel(u)).join(', ')} could not be compared`)
  return bits.length ? bits.join('. ') + '.' : 'No tracked setting differs between these two versions.'
}

/** Okta read error codes in words (the same wording on the feed's gap note and the Settings card). */
export function errorWords(code: string | null | undefined, status?: string): string {
  if (status === 'refused') return 'Okta refused it'
  if (code === 'timed_out') return 'it ran out of time'
  if (code === 'rate_limited') return 'Okta rate-limited it'
  if (code === 'capture_failed' || code === 'store_failed') return 'the read failed'
  return 'it did not complete'
}

const FIELD_LABELS: Record<string, string> = {
  name: 'Name', description: 'Description', status: 'Status', priority: 'Priority', type: 'Type', category: 'Category', conditions: 'Conditions', settings: 'Settings',
  label: 'Label', sign_on_mode: 'Sign-on mode', features: 'Features', self_service: 'Self service', universal_logout: 'Universal logout', access_policy_id: 'Sign-in policy',
}
export function fieldLabel(field: string): string {
  return FIELD_LABELS[field] ?? field.replace(/_/g, ' ').replace(/^./, c => c.toUpperCase())
}
const SECTIONS: Record<string, string> = { rules: 'Rules', app_ids: 'Mapped apps', groups: 'Assigned groups', direct_users: 'Directly assigned users', core: 'Settings' }
export function sectionLabel(section: string): string {
  return SECTIONS[section] ?? section
}

/** A value for a cell: text for a scalar, indented JSON for a structure. Never HTML. */
export function valueText(v: unknown): string {
  if (v === null || v === undefined) return '—'
  if (typeof v === 'string') return v === '' ? '(empty)' : v
  if (typeof v === 'boolean') return v ? 'Yes' : 'No'
  if (typeof v === 'number') return String(v)
  try { return JSON.stringify(v, null, 2) } catch { return String(v) }
}

/** How the page asks for an object: type:id, both validated before they reach a request. */
export const OBJECT_ID_PATTERN = /^[A-Za-z0-9_.:-]{1,128}$/
export const OBJECT_TYPES = Object.keys(TYPE_LABELS) as HistoryObjectType[]

export type FeedItem = { kind: 'rows'; key: string; day: string; rows: HistoryRow[] } | { kind: 'gap'; key: string; day: string; gaps: HistoryGap[] }

/** The rows grouped by the day they were seen, newest first, with a gap note on any day a read failed. */
export function groupFeed(rows: HistoryRow[], gaps: HistoryGap[]): FeedItem[] {
  const byDay = new Map<string, HistoryRow[]>()
  for (const r of rows) { const k = dayKey(r.seen_at); byDay.set(k, [...(byDay.get(k) ?? []), r]) }
  const gapDays = new Map<string, HistoryGap[]>()
  for (const g of gaps) { const k = dayKey(g.at); gapDays.set(k, [...(gapDays.get(k) ?? []), g]) }
  const days = Array.from(new Set([...byDay.keys(), ...gapDays.keys()])).sort().reverse()
  const out: FeedItem[] = []
  for (const d of days) {
    if (byDay.has(d)) out.push({ kind: 'rows', key: `r-${d}`, day: d, rows: byDay.get(d)! })
    if (gapDays.has(d)) out.push({ kind: 'gap', key: `g-${d}`, day: d, gaps: gapDays.get(d)! })
  }
  return out
}


export const VERSIONS_MIN = 2
export const VERSIONS_MAX = 100
const ROW_BYTES = { object: 150, item: 150, version: 400 } // the same figures the server uses for its estimate (change_history.ROW_BYTES)

export function estimateBytes(objects: number, items: number, versionsKept: number): number {
  return objects * ROW_BYTES.object + items * ROW_BYTES.item + objects * Math.max(versionsKept - 1, 0) * ROW_BYTES.version
}
export function formatBytes(n: number): string {
  if (n < 1024 * 1024) return `${Math.max(1, Math.round(n / 1024)).toLocaleString()} KB`
  if (n < 1024 ** 3) return `${(n / 1024 ** 2).toFixed(n < 10 * 1024 ** 2 ? 1 : 0)} MB`
  return `${(n / 1024 ** 3).toFixed(1)} GB`
}

