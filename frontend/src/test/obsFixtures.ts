// 5.59.0: fictional data for the observability pages' tests (and for the screenshot script). Nothing here is real: names are examples.
import type { ActivityPage, AlertSettings, HealthItem, LogRecord, LogSettings, LogsPage, StatusResponse, SystemHealth } from '../types/observability'

export const REF = '3f9a1c2b77d0'

export const LINES: LogRecord[] = [
  { v: 1, ts: '2026-12-02T21:10:04.482Z', level: 'ERROR', component: 'http', event: 'request.failed', msg: 'A request failed.', correlation_id: REF, route: '/api/environments/:name/okta_admins', method: 'GET', status: 503, ms: 12, kind: 'database_unavailable', err: 'OperationalError', err_msg: 'unable to open database file' },
  { v: 1, ts: '2026-12-02T21:10:03.901Z', level: 'WARN', component: 'selfcheck', event: 'selfcheck.changed', msg: 'Open files is now Warning.', correlation_id: 'aaaaaaaaaaaa' },
  { v: 1, ts: '2026-12-02T21:09:58.100Z', level: 'INFO', component: 'scheduler', event: 'job.finished', msg: 'A scheduled refresh finished.', job: 'scheduled_refresh', outcome: 'ok', ms: 130000, env: 'example-env' },
  { v: 1, ts: '2026-12-02T21:09:12.000Z', level: 'INFO', component: 'http', event: 'request.completed', msg: 'A request was served.', route: '/api/overview', method: 'GET', status: 200, ms: 48, repeat: 12 },
  { v: 1, ts: '2026-12-02T21:00:00.000Z', level: 'CRITICAL', component: 'lifecycle', event: 'lifecycle.crash', msg: 'The server stopped unexpectedly.', trace: ['serve.py:120:handle', 'engine.py:44:run'] },
]

export const LOGS_PAGE: LogsPage = { lines: LINES, next_cursor: null, file_ok: true, live_poll_ms: 2000, live_max_minutes: 15 }

const item = (o: Partial<HealthItem> & Pick<HealthItem, 'key' | 'label' | 'state' | 'reading'>): HealthItem => ({ checked_at: '2026-12-02T21:10:00.000Z', what_to_do: null, ...o })

export const HEALTH: SystemHealth = {
  overall: 'critical', generated_at: '2026-12-02T21:10:30.000Z', version: '5.59.0', uptime_seconds: 3 * 86400 + 600, warning_count: 1, critical_count: 1,
  summary_text: 'OPA Compliance Wizard 5.59.0: Critical (1 critical, 1 warning).',
  last_restart: { classification: 'unclean', text: 'The last stop was abrupt (killed or crashed), between 03:11 and 03:12. Last reading: 1,019 of 1,024 open files, 2.1 GB memory. Likely cause: out of open files.', at: '2026-12-02T11:12:00.000Z' },
  sections: [
    { key: 'process', label: 'Process', state: 'critical', items: [
      item({ key: 'uptime', label: 'Uptime and version', state: 'ok', reading: 'Up 3 days. 5.59.0. Last start: upgrade.' }),
      item({ key: 'open_files', label: 'Open files', state: 'critical', reading: '812 of 1,024, rising', trend: 'rising', sparkline: [40, 90, 150, 260, 420, 600, 812], projection_hours: 1.5,
        what_to_do: 'Restart the service, then check for an update and send diagnostics.', logs_filter: 'component=selfcheck' }),
      item({ key: 'memory', label: 'Memory', state: 'warning', reading: '1.2 GB, up 25% an hour', trend: 'rising', sparkline: [800, 850, 950, 1050, 1200], what_to_do: 'Restart at a quiet time; send diagnostics.' }),
    ] },
    { key: 'database', label: 'Database', state: 'unknown', items: [
      item({ key: 'integrity', label: 'Integrity check', state: 'unknown', reading: 'Stopped at its time limit', reason: 'The check stopped after 120 seconds. Run it by hand at a quiet time.', what_to_do: 'Run it by hand at a quiet time.' }),
      item({ key: 'writes', label: 'Opens and writes', state: 'ok', reading: 'OK, 3 ms' }),
    ] },
    { key: 'certificate', label: 'Certificate', state: 'off', items: [item({ key: 'cert', label: "The site's certificate", state: 'off', reading: 'Not used on this install.' })] },
    { key: 'time', label: 'Time', state: 'ok', items: [item({ key: 'clock', label: 'Clock', state: 'ok', reading: 'Within 1 second of Okta', checked_at: null })] },
  ],
}

export const STATUS_OK: StatusResponse = { state: 'ok', parts: [], notice: null, alerting_on: false }
export const STATUS_DB_DOWN: StatusResponse = { state: 'degraded', parts: [{ key: 'database', state: 'degraded' }], notice: null, alerting_on: true }

export const ACTIVITY: ActivityPage = {
  entries: [
    { ts: '2026-12-02T21:05:00.000Z', kind: 'upgrade', text: 'Upgrade 5.58.2 → 5.59.0 completed in 48 s. Settle check passed after 30 min.', outcome: 'ok', correlation_id: REF, has_audit_entries: true, event: 'updater.upgrade_completed' },
    { ts: '2026-12-02T20:00:00.000Z', kind: 'job', text: 'Scheduled refresh of example-env finished in 2 min 10 s.', outcome: 'failed', env: 'example-env', correlation_id: 'bbbbbbbbbbbb' },
    { ts: '2026-12-01T03:12:00.000Z', kind: 'lifecycle', text: 'Started after an abrupt stop at 03:12 (killed or crashed).' },
  ],
  next_cursor: null,
}

export const LOG_SETTINGS: LogSettings = { rotate_mb: 10, keep_total_mb: 100, keep_days: 30, level: 'INFO', request_lines: 'all', debug_until: null, activity_keep_days: 400, activity_keep_mb: 20 }

export const ALERT_SETTINGS: AlertSettings = {
  webhook: { configured: true, host: 'chat.example.com', format: 'slack', last_result: 'Delivered 01 Dec.' },
  email: { configured: false, host: null, port: 587, security: 'starttls', username: null, password_set: false, from_address: null, recipients: [] },
  conditions: [
    { key: 'health_critical', enabled: true, severity: 'Critical', label: 'A System health item is Critical' },
    { key: 'health_warning', enabled: true, severity: 'Warning', label: 'A System health item is Warning' },
    { key: 'refresh_failed', enabled: true, severity: 'Warning', label: 'A scheduled refresh failed', threshold: 2 },
    { key: 'update_available', enabled: false, severity: 'Info', label: 'An update is available' },
  ],
  quiet_hours: { enabled: false, start: '22:00', end: '07:00', zone: '', days: [0, 1, 2, 3, 4, 5, 6], critical_ignores: true },
  instance_label: '', include_link: true, site_address_set: true, site_address: 'https://ocw.example.com', reminder_critical_hours: 1, reminder_warning_hours: 6, max_per_hour: 20, max_per_day: 100,
}
