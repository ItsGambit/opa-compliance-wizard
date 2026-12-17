import { screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { renderWithClient } from '../../test/renderWithClient'
import { HealthPage } from './HealthPage'

const item = (key: string, state: string, reading: string, what_to_do: string | null) => ({ key, label: 'Backups', section: 'storage', state, reading, checked_at: '2026-12-17T10:00:00Z', what_to_do, logs_filter: null, trend: null, sparkline: null, projection_hours: null, reason: null })
vi.mock('../../api/hooks', () => ({ useSystemHealth: () => ({ data: {
  overall: 'warning', version: '5.72.0', uptime_seconds: 10, read_at: '2026-12-17T10:00:00Z', summary_text: '',
  sections: [{ key: 'storage', label: 'Storage', state: 'warning', items: [
    item('backups.last', 'ok', 'Last encrypted backup 2026-12-17 02:00 UTC (1.2 GB), encrypted to 2 of 2 keys.', null),
    item('backups.one_key', 'warning', 'Only one checked backup key. If it is lost, no one can open the backups.', 'Add a second key on the server and keep it somewhere else.'),
    item('backups.no_channel', 'warning', "No alert channel is set up, so no record of each backup's sha256 leaves this server.", 'Add a channel in Settings > Alerting.'),
    item('storage.backups.setup', 'off', 'Not set up. Backup keys are added on the server.', 'Open Settings > Backups: it shows the command to run on the server.'),
    item('backups.file', 'critical', 'The backup key file went back to an older version. Backups are paused, and nothing is pruned.', 'Check the key history.')] }],
}, isLoading: false, isError: false, refetch: vi.fn(), isFetching: false }) }))
vi.mock('../../api/observability', () => ({ checkHealthNow: vi.fn() }))
vi.mock('./StorageDetail', () => ({ StorageDetail: () => null }))

describe('System health: the Backups rows (5.72.0)', () => {
  it('shows each backup row with its reading, and the warnings and the critical one with what to do', () => {
    renderWithClient(<HealthPage />)
    const text = document.body.textContent ?? ''
    expect(text).toContain('encrypted to 2 of 2 keys')
    expect(text).toContain('Only one checked backup key')
    expect(text).toContain('Add a second key on the server')
    expect(text).toContain("No alert channel is set up")
    expect(text).toContain('Backups are paused, and nothing is pruned')
    expect(text).not.toMatch(/restorable|can be restored/)
  })
  it('an off backup row still shows what to do and a link to Settings > Backups (design M6)', () => {
    renderWithClient(<HealthPage />)
    expect(document.body.textContent).toContain('Open Settings > Backups: it shows the command to run on the server.')
    expect(document.querySelector('a[href="#/settings/backups"]')).toBeTruthy()
  })
})
