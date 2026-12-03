/** 5.59.0 WP0: the generated observability contract is usable and consistent.
 * The file under test is generated from server/obs_*.py (tools/gen_obs_types.py);
 * a Python test fails when it is stale. */
import { describe, expect, it } from 'vitest'
import {
  COPY,
  DEGRADED_BAR,
  ERROR_CODES,
  ERROR_TABLE,
  HEALTH_STATES,
  LOG_COMPONENTS,
  LOG_EVENTS,
  LOG_FIELD_NAMES,
  LOG_SCHEMA_VERSION,
  STATUS_ICONS,
  STATUS_WORDS,
  type HealthItem,
  type LogRecord,
  type StatusResponse,
  type SystemHealth,
} from './observability'

describe('observability contract', () => {
  it('has the five status words, each with a word and an icon', () => {
    expect([...HEALTH_STATES]).toEqual(['ok', 'warning', 'critical', 'unknown', 'off'])
    for (const s of HEALTH_STATES) {
      expect(STATUS_WORDS[s]).toBeTruthy()
      expect(STATUS_ICONS[s]).toBeTruthy()
    }
  })

  it('knows the log schema', () => {
    expect(LOG_SCHEMA_VERSION).toBe(1)
    expect(LOG_COMPONENTS).toHaveLength(16)
    expect(LOG_EVENTS).toContain('request.completed')
    expect(LOG_FIELD_NAMES).toContain('correlation_id')
    expect(LOG_FIELD_NAMES).not.toContain('email')
  })

  it('has copy for every error code and the closed list is what the table holds', () => {
    expect(Object.keys(ERROR_TABLE).sort()).toEqual([...ERROR_CODES].sort())
    expect(ERROR_TABLE.database_unavailable.error).toBe("The server can't reach its archive right now.")
    expect(ERROR_TABLE.database_unavailable.status).toBe(503)
    expect(COPY.logs_empty).toBe('No log lines match. Try a wider time range or fewer filters.')
    expect(DEGRADED_BAR.recovered.seconds).toBe(10)
  })

  it('types the response shapes (compile-time) so pages can build against them', () => {
    const line: LogRecord = { v: 1, ts: '2026-12-03T05:09:31.482Z', level: 'INFO', component: 'http', event: 'legacy', msg: 'x' }
    const item: HealthItem = { key: 'process.open_files', label: 'Open files', state: 'ok', reading: '1 of 8', checked_at: null }
    const health: SystemHealth = { overall: 'ok', generated_at: line.ts, version: '5.59.0', uptime_seconds: 1 }
    const status: StatusResponse = { state: 'ok' }
    expect([line.v, item.state, health.overall, status.state]).toEqual([1, 'ok', 'ok', 'ok'])
  })
})
