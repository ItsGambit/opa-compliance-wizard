// 5.59.0: the words the observability pages use for kinds, outcomes and components. One place, so the filters, the rows and the tests agree.
import type { ActivityEntry, HealthState, LogLevel } from '../types/observability'

export const ACTIVITY_KINDS: readonly ActivityEntry['kind'][] = ['lifecycle', 'upgrade', 'job', 'import', 'rollup', 'prune', 'evidence', 'check', 'alert', 'config', 'degraded', 'update']

export const ACTIVITY_KIND_LABEL: Record<ActivityEntry['kind'], string> = {
  lifecycle: 'Start and stop', upgrade: 'Upgrade', job: 'Refresh, sync and scan', import: 'Import', rollup: 'Heat-map roll-up', prune: 'Pruning',
  evidence: 'Evidence package', check: 'Checks', alert: 'Alerts', config: 'Configuration', degraded: 'Degraded mode', update: 'Update check',
}

export const COMPONENT_LABEL: Record<string, string> = {
  http: 'Requests', auth: 'Sign-in', scheduler: 'Scheduler', sync: 'System Log sync', refresh: 'Refresh', scan: 'Scans', evidence: 'Evidence',
  heatmap: 'Heat map', archive: 'Archive', updater: 'Updater', alerts: 'Alerts', selfcheck: 'Self-checks', config: 'Configuration',
  lifecycle: 'Start and stop', gate: 'Sign-in gate', cli: 'Command line',
}

export const LEVEL_LABEL: Record<LogLevel, string> = { DEBUG: 'Debug', INFO: 'Info', WARN: 'Warning', ERROR: 'Error', CRITICAL: 'Critical' }

export const STATE_TONE: Record<HealthState, 'ok' | 'warn' | 'bad' | 'neutral' | 'info'> = { ok: 'ok', warning: 'warn', critical: 'bad', unknown: 'neutral', off: 'neutral' }

const WORST_ORDER: HealthState[] = ['critical', 'warning', 'unknown', 'ok', 'off']
/** The worst of several states, ignoring Off (spec 7.1). Off when nothing else is there. */
export function worstState(states: readonly HealthState[]): HealthState {
  for (const s of WORST_ORDER) if (s !== 'off' && states.includes(s)) return s
  return 'off'
}

/** "about 2 hours", "about 40 minutes": durations are words, never "~2h" (spec 11.4, localisation notes). */
export function approxDuration(hours: number): string {
  if (hours < 1) { const m = Math.max(1, Math.round(hours * 60)); return `about ${m} ${m === 1 ? 'minute' : 'minutes'}` }
  if (hours < 48) { const h = Math.round(hours); return `about ${h} ${h === 1 ? 'hour' : 'hours'}` }
  const d = Math.round(hours / 24)
  return `about ${d} days`
}

export function formatUptime(seconds: number): string {
  if (seconds < 90) return `${Math.max(0, Math.round(seconds))} seconds`
  if (seconds < 5400) return `${Math.round(seconds / 60)} minutes`
  if (seconds < 172800) { const h = Math.round(seconds / 3600); return `${h} ${h === 1 ? 'hour' : 'hours'}` }
  return `${Math.floor(seconds / 86400)} days`
}

/** 5.59.1: a label looked up by a value that came off the wire. Only the table's own keys count (never `constructor` or `__proto__`),
 * and the answer is always text, so an unexpected value is shown as itself and can never stop the page from drawing. */
export function labelFor(labels: Readonly<Record<string, string>>, key: unknown): string {
  const k = plain(key)
  return Object.prototype.hasOwnProperty.call(labels, k) ? labels[k] : k
}

/** Any value off the wire as text for display: text stays as it is, a number or flag is spelled out, anything else (an object, a list)
 * is shown as compact JSON, and nothing at all is an empty string. */
export function plain(value: unknown): string {
  if (typeof value === 'string') return value
  if (value === null || value === undefined) return ''
  if (typeof value === 'object') { try { return JSON.stringify(value) } catch { return '' } }
  return String(value)
}
