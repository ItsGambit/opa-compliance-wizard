import { describe, expect, it, vi } from 'vitest'
import { renderWithClient } from '../../test/renderWithClient'
import { HealthPage } from './HealthPage'

vi.mock('../../api/hooks', () => ({ useSystemHealth: () => ({ data: {
  overall: 'critical', version: '5.72.0', uptime_seconds: 10, read_at: '2026-12-29T10:00:00Z', summary_text: '',
  sections: [{ key: 'updater', label: 'Updater', state: 'critical', items: [
    { key: 'updater.watcher', label: 'Updater watcher', section: 'updater', state: 'critical', reading: "The updater's watcher is not running (the unit that starts upgrades is stopped).",
      checked_at: '2026-12-29T10:00:00Z', what_to_do: 'On the server, run:\nsudo ocw-updater status', logs_filter: 'component=updater', trend: null, sparkline: null, projection_hours: null, reason: null },
  ] }],
}, isLoading: false, isError: false, refetch: vi.fn(), isFetching: false }) }))
vi.mock('../../api/observability', () => ({ checkHealthNow: vi.fn() }))

describe('System health: commands and links on rows outside Storage (5.72.0 P4)', () => {
  it('a command in a row is a copyable block, never prose that wraps at its own hyphens', () => {
    renderWithClient(<HealthPage />)
    const block = document.querySelector('[aria-label="Command for Updater watcher 1"]')
    expect(block?.textContent).toBe('sudo ocw-updater status')
  })
  it('the View in Logs link names its row', () => {
    renderWithClient(<HealthPage />)
    expect(document.querySelector('a[aria-label="View Updater watcher in Logs"]')).toBeTruthy()
  })
})
