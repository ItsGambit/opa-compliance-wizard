import { screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { renderWithClient } from '../../test/renderWithClient'
import { HealthPage } from './HealthPage'

const base = { section: 'x', reading: '', checked_at: '2026-12-15T10:00:00Z', logs_filter: null, trend: null, sparkline: null, projection_hours: null, reason: null }

// 5.72.1 (tracker 560 item 1): an Off item that asks for a set-up step is listed under Worth checking, and a group that is all Off is not called OK.
vi.mock('../../api/hooks', () => ({ useSystemHealth: () => ({ data: {
  overall: 'ok', version: '5.72.1', uptime_seconds: 10, read_at: '2026-12-15T10:00:00Z', summary_text: '',
  sections: [
    { key: 'alerting', label: 'Alerting', state: 'off', items: [
      { ...base, key: 'alerting.channels', label: 'Alert channels', section: 'alerting', state: 'off', reading: 'Not set up. Alerts are off until a destination is set.', what_to_do: 'Set a destination in Settings, then send a test.' }] },
    { key: 'storage', label: 'Storage', state: 'ok', items: [
      { ...base, key: 'storage.free', label: 'Free space', section: 'storage', state: 'ok', reading: 'Plenty.', what_to_do: null },
      { ...base, key: 'storage.backups.setup', label: 'Backups', section: 'storage', state: 'off', reading: 'Not set up.', what_to_do: 'Open Settings > Backups: it shows the command to run on the server.' },
      { ...base, key: 'updater.update_check', label: 'Update check', section: 'storage', state: 'off', reading: 'Off.', what_to_do: null }] },
  ],
}, isLoading: false, isError: false, refetch: vi.fn(), isFetching: false }) }))
vi.mock('../../api/observability', () => ({ checkHealthNow: vi.fn() }))
vi.mock('./StorageDetail', () => ({ StorageDetail: () => null }))

describe('System health: Off items in Worth checking (5.72.1)', () => {
  it('lists an Off item that has a next step, also when its group has an OK item, and not an Off item with nothing to do', () => {
    renderWithClient(<HealthPage />)
    const list = screen.getByTestId('health-worth-checking')
    expect(list.textContent).toContain('Alerting: Alert channels')
    expect(list.textContent).toContain('Set a destination in Settings, then send a test.')
    expect(list.textContent).toContain('Storage: Backups')
    expect(list.textContent).not.toContain('Update check')
    expect(screen.queryByTestId('health-needs-attention')).toBeNull()
  })

  it('says how many items are not set up next to the overall word, and shows the all-Off group as Off, not OK', () => {
    renderWithClient(<HealthPage />)
    expect(screen.getByRole('group', { name: 'Overall state' }).textContent).toContain('2 items are not set up. They are listed under Worth checking.')
    const alerting = screen.getByTestId('health-collapsed-alerting')
    expect(alerting.querySelector('summary')?.textContent).toContain('Off')
    expect(alerting.querySelector('summary')?.textContent).not.toContain('OK')
  })
})
