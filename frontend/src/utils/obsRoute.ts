// 5.59.0: the `?key=value` part of the Logs and Activity hashes (#/logs?ref=3f9a1c2b77d0&level=ERROR&range=1h). Nothing in a hash is trusted:
// each value is read against an enumeration or a strict pattern, and anything else is dropped.
import { ACTIVITY_KINDS } from './obsLabels'
import { LOG_COMPONENTS, LOG_ERROR_KINDS, LOG_EVENTS, LOG_LEVELS, LOG_OUTCOMES, ROUTE_TEMPLATES } from '../types/observability'
import { parseReference } from './reference'

export type ObsQuery = Record<string, string>

export const LOG_RANGES = ['15m', '1h', '24h'] as const
const ENV_PATTERN = /^[A-Za-z0-9 _.-]{1,64}$/

function oneOf(allowed: readonly string[]) { return (v: string) => (allowed.includes(v) ? v : null) }
function listOf(allowed: readonly string[]) {
  return (v: string) => { const got = v.split(',').filter(x => allowed.includes(x)); return got.length ? allowed.filter(a => got.includes(a)).join(',') : null }
}

const LOG_KEYS: Record<string, (v: string) => string | null> = {
  ref: v => parseReference(v),
  level: oneOf(LOG_LEVELS),
  component: listOf(LOG_COMPONENTS),
  range: oneOf(LOG_RANGES),
  kind: oneOf(LOG_ERROR_KINDS),
  event: oneOf(LOG_EVENTS),
  route: oneOf(ROUTE_TEMPLATES),
  env: v => (ENV_PATTERN.test(v) ? v : null),
  q: v => (v.trim() && v.length <= 100 ? v.trim() : null),
}
const ACTIVITY_KEYS: Record<string, (v: string) => string | null> = {
  kind: oneOf(ACTIVITY_KINDS),
  outcome: oneOf(LOG_OUTCOMES.filter(o => o === 'failed')),
  env: v => (ENV_PATTERN.test(v) ? v : null),
  range: oneOf(['1h', '24h', '7d', '30d']),
  ref: v => parseReference(v),
}

function keysFor(tab: string) { return tab === 'logs' ? LOG_KEYS : tab === 'activity' ? ACTIVITY_KEYS : null }

/** The accepted part of a hash query for a tab, in a fixed key order. */
export function pickObsQuery(tab: string, params: URLSearchParams): ObsQuery {
  const keys = keysFor(tab)
  const out: ObsQuery = {}
  if (!keys) return out
  for (const [k, check] of Object.entries(keys)) {
    const raw = params.get(k)
    if (raw === null) continue
    const v = check(raw.slice(0, 120))
    if (v) out[k] = v
  }
  return out
}

/** `?a=b&c=d` (or an empty string) for a tab's query, validated again on the way out. */
export function obsQueryString(tab: string, query: ObsQuery): string {
  const picked = pickObsQuery(tab, new URLSearchParams(query))
  const s = new URLSearchParams(picked).toString()
  return s ? `?${s}` : ''
}
