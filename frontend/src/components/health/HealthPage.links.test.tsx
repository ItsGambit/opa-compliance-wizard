import { describe, expect, it, vi } from 'vitest'
import { renderWithClient } from '../../test/renderWithClient'
import { HealthPage } from './HealthPage'

const row = (key: string, reading: string, what_to_do: string, logs_filter: string | null) => ({ key, label: key, section: 'storage', state: 'warning', reading, checked_at: '2026-12-29T10:00:00Z', what_to_do, logs_filter, trend: null, sparkline: null, projection_hours: null, reason: null })
vi.mock('../../api/hooks', () => ({ useSystemHealth: () => ({ data: {
  overall: 'warning', version: '5.72.0', uptime_seconds: 10, read_at: '2026-12-29T10:00:00Z', summary_text: '',
  sections: [{ key: 'storage', label: 'Storage', state: 'warning', items: [
    row('storage.backups.failed', 'The last backup failed.', 'Open View in Logs below.', 'component=scheduler'),
    row('storage.backups.restored_no_channel', 'Restored from a backup: alert channels are not set up on this server.', 'Add a channel in Settings > Alerting.', null),
  ] }],
}, isLoading: false, isError: false, refetch: vi.fn(), isFetching: false }) }))
vi.mock('../../api/observability', () => ({ checkHealthNow: vi.fn() }))
vi.mock('./StorageDetail', () => ({ StorageDetail: () => null }))

describe('System health: links on backup rows (5.72.0 P4b)', () => {
  it('D-N1: Open Settings > Backups and View in Logs are separate links in a wrapper with a gap', () => {
    renderWithClient(<HealthPage />)
    const a = document.querySelector('a[aria-label="Open Settings > Backups for storage.backups.failed"]')
    const b = Array.from(document.querySelectorAll('a[aria-label="View storage.backups.failed in Logs"]')).pop()      // the first one is in the Needs attention box above the table
    expect(a).toBeTruthy(); expect(b).toBeTruthy()
    expect(a?.parentElement).toBe(b?.parentElement)
    expect(a?.parentElement?.className).toMatch(/gap-x-4/)
  })
  it('L-g: a restored row with no channel links to Settings > Alerting, not Backups', () => {
    renderWithClient(<HealthPage />)
    const a = document.querySelector('a[aria-label="Open Settings > Alerting for storage.backups.restored_no_channel"]')
    expect(a?.getAttribute('href')).toBe('#/settings/alerting')
    expect(document.querySelector('a[aria-label="Open Settings > Backups for storage.backups.restored_no_channel"]')).toBeNull()
  })
})
