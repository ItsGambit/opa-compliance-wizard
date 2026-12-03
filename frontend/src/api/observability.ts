// 5.59.0: the observability endpoints (spec 6.3, 7.1, 8.1, 9.1, 11.2). Shapes come from types/observability.ts, which is generated from the
// server's contract files: never hand-write a response type here.
import type {
  ActivityPage, AlertSettings, AlertSettingsUpdate, AlertTestRequest, AlertTestResult, CheckNowResult, LogSettings, LogsPage, LogsQuery,
  StatusResponse, SystemHealth, WhatsNew,
} from '../types/observability'
import type { StepUpRequired } from '../types'
import { apiFetch } from './client'

/** `?a=b&c=d` for the defined, non-empty values only. */
function qs(params: Record<string, string | number | boolean | null | undefined>): string {
  const s = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v !== null && v !== undefined && v !== '' && v !== false) s.set(k, String(v))
  const out = s.toString()
  return out ? `?${out}` : ''
}

/** Any signed-in person: no numbers, no detail (spec 7.2 API). */
export function fetchAppStatus(): Promise<StatusResponse> { return apiFetch('/api/status') }

export function fetchLogs(query: LogsQuery & { stub?: string }): Promise<LogsPage> {
  return apiFetch(`/api/logs${qs({ ...query })}`)
}

/** Where the browser downloads the filtered lines, redacted at export (a plain GET with the session cookie; the server rate-limits it). */
export function logsDownloadUrl(query: LogsQuery, keepEnvNames: boolean, all: boolean): string {
  const filter = all ? {} : { ...query, cursor: null, limit: undefined }
  return `/api/logs/download${qs({ ...filter, all, keep_env_names: keepEnvNames })}`
}

/** Administrators only: the changelog entries between the version that ran before and the one running now. */
export function fetchWhatsNew(): Promise<WhatsNew> { return apiFetch('/api/upgrade/whats_new') }

export function fetchSystemHealth(): Promise<SystemHealth> { return apiFetch('/api/health/system') }
export function checkHealthNow(): Promise<CheckNowResult> { return apiFetch('/api/health/check_now', { method: 'POST', body: JSON.stringify({}) }) }

export interface ActivityQuery { kind?: string | null; env?: string | null; ref?: string | null; outcome?: string | null; since?: string | null; until?: string | null; cursor?: string | null; limit?: number }
export function fetchActivity(query: ActivityQuery): Promise<ActivityPage> { return apiFetch(`/api/activity${qs({ ...query })}`) }

export function fetchLogSettings(): Promise<LogSettings> { return apiFetch('/api/logs/settings') }
/** Changing these needs the Settings unlock; in hosted mode the answer may be a step-up request (spec 6.2). */
export function saveLogSettings(settings: LogSettings): Promise<LogSettings | StepUpRequired> {
  return apiFetch('/api/logs/settings', { method: 'POST', body: JSON.stringify(settings) })
}

export function fetchAlertSettings(): Promise<AlertSettings> { return apiFetch('/api/alerts/settings') }
export function saveAlertSettings(update: AlertSettingsUpdate): Promise<AlertSettings | StepUpRequired> {
  return apiFetch('/api/alerts/settings', { method: 'POST', body: JSON.stringify(update) })
}
export function testAlertChannel(req: AlertTestRequest): Promise<AlertTestResult> {
  return apiFetch('/api/alerts/test', { method: 'POST', body: JSON.stringify(req) })
}
