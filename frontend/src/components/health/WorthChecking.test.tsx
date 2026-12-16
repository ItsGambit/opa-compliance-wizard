import { screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { renderWithClient } from '../../test/renderWithClient'
import { HealthPage } from './HealthPage'

vi.mock('../../api/hooks', () => ({ useSystemHealth: () => ({ data: {
  overall: 'ok', version: '5.69.0', uptime_seconds: 10, read_at: '2026-12-15T10:00:00Z', summary_text: '',
  sections: [{ key: 'storage', label: 'Storage', state: 'unknown', items: [
    { key: 'storage.encryption', label: 'Encryption', section: 'storage', state: 'unknown', reading: "Can't tell. This is a virtual machine.", checked_at: '2026-12-15T10:00:00Z', what_to_do: 'Check the host or provider.', logs_filter: null, trend: null, sparkline: null, projection_hours: null, reason: null },
    { key: 'cpu', label: 'CPU', section: 'storage', state: 'unknown', reading: 'Not checked yet.', checked_at: null, what_to_do: null, logs_filter: null, trend: null, sparkline: null, projection_hours: null, reason: 'Needs two readings.' }] }],
}, isLoading: false, isError: false, refetch: vi.fn(), isFetching: false }) }))
vi.mock('../../api/observability', () => ({ checkHealthNow: vi.fn() }))
vi.mock('./StorageDetail', () => ({ StorageDetail: () => null }))

describe('System health: Worth checking', () => {
  it('lists an Unknown item that has something to do, neutrally, and not one that has nothing to do', () => {
    renderWithClient(<HealthPage />)
    const list = screen.getByTestId('health-worth-checking')
    expect(list.textContent).toContain('Worth checking')
    expect(list.textContent).toContain('Storage: Encryption')
    expect(list.textContent).toContain('Check the host or provider.')
    expect(list.textContent).not.toContain('CPU')
    expect(screen.queryByTestId('health-needs-attention')).toBeNull()                    // not amber, not in the warning list
  })
})
