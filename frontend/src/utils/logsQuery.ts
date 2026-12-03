// 5.59.0: turns the Logs page's filters (the hash query plus a custom range) into the API query, and reads a log line for display.
import type { LogLevel, LogRecord, LogsQuery } from '../types/observability'
import type { ObsQuery } from './obsRoute'
import { plain } from './obsLabels'

const RANGE_MS: Record<string, number> = { '15m': 15 * 60_000, '1h': 3_600_000, '24h': 24 * 3_600_000 }

export interface CustomRange { since: string; until: string }

/** The API query for these filters. A reference searches the whole retained log, so it carries no time range (spec 6.3). */
export function buildLogsQuery(filters: ObsQuery, custom: CustomRange | null, now: number = Date.now(), limit = 100): LogsQuery {
  const q: LogsQuery = { limit }
  if (filters.ref) {
    q.ref = filters.ref
  } else if (custom && (custom.since || custom.until)) {
    if (custom.since) q.since = new Date(custom.since).toISOString()
    if (custom.until) q.until = new Date(custom.until).toISOString()
  } else {
    q.since = new Date(now - (RANGE_MS[filters.range ?? '1h'] ?? RANGE_MS['1h'])).toISOString()
  }
  if (filters.level) q.level = filters.level as LogLevel
  if (filters.component) q.component = filters.component
  if (filters.route) q.route = filters.route
  if (filters.event) q.event = filters.event
  if (filters.env) q.env = filters.env
  if (filters.kind) q.kind = filters.kind
  if (filters.q) q.q = filters.q
  return q
}

/** A stable identity for a line, to count which lines are new between two polls. */
export function lineKey(l: LogRecord): string {
  return [l.ts, l.component, l.event, l.correlation_id ?? '', plain(l.msg)].join('|')
}

/** How many lines at the top of the new page were not in the old one (both newest first). */
export function countNewLines(previous: readonly LogRecord[], next: readonly LogRecord[]): number {
  if (previous.length === 0) return 0
  const top = lineKey(previous[0])
  const at = next.findIndex(l => lineKey(l) === top)
  return at < 0 ? next.length : at
}

/** Local time for a row, with the date only when it is not today. */
export function formatLineTime(iso: string, now: Date = new Date()): string {
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  const time = d.toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', second: '2-digit', hour12: false })
  return d.toDateString() === now.toDateString() ? time : `${d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' })} ${time}`
}

export function formatMs(ms: number | undefined | null): string {
  if (typeof ms !== 'number' || !Number.isFinite(ms)) return '—'
  return ms >= 1000 ? `${(ms / 1000).toFixed(ms >= 10_000 ? 0 : 1)} s` : `${ms} ms`
}
