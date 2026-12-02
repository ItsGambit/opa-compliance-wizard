import { fireEvent, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchEnvironments, fetchOverview, fetchRefreshStatus, fetchWhoami, startRefresh } from '../api/client'
import { overview } from '../test/oktaFixtures'
import { renderWithClient } from '../test/renderWithClient'
import type { Overview } from '../types'
import { FirstRunSetup, SetupCard } from './SetupChecklist'

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  fetchEnvironments: vi.fn(), fetchOverview: vi.fn(), fetchRefreshStatus: vi.fn(), fetchWhoami: vi.fn(), startRefresh: vi.fn(),
}))
vi.mock('../hooks/useToast', () => ({ toast: vi.fn() }))

const row = (o = {}) => ({ id: 'e1', name: 'prod-example', is_own: true, shared: false, addressable: true, ...o })
const refreshBlock = (o: { enabled?: boolean; manual?: boolean } = {}) => ({ schedule: { enabled: !!o.enabled, run_time: '02:00', interval_hours: null }, last_scheduled: null, last_manual: o.manual ? { finished_at: '2026-12-01T10:00:00Z' } : null })
const withRefresh = (r: unknown) => { const o = overview(); return { ...o, sources: { ...o.sources, refresh: r } } as unknown as Overview }
const open = vi.fn(), updates = vi.fn()
const card = () => renderWithClient(<SetupCard openSettings={open} openUpdates={updates} />)

beforeEach(() => {
  vi.clearAllMocks(); localStorage.clear()
  vi.mocked(fetchEnvironments).mockResolvedValue({ environments: [row()] as never, active: 'prod-example', active_id: 'e1' })
  vi.mocked(fetchWhoami).mockResolvedValue({ email: 'jo@example.com', is_local: false, is_admin: true, can_admin: true })
  vi.mocked(fetchRefreshStatus).mockResolvedValue({ status: 'idle' } as never)
  vi.mocked(fetchOverview).mockResolvedValue(withRefresh(refreshBlock()))
  vi.mocked(startRefresh).mockResolvedValue({ job_id: 'j', already_running: false } as never)
})

describe('first run', () => {
  it('shows the checklist with the environment form as step 1 and the other steps waiting', async () => {
    renderWithClient(<FirstRunSetup />)
    expect(screen.getByRole('heading', { name: /Set up OPA Compliance Wizard/ })).toBeTruthy()
    expect(screen.getByText('0 of 3 done')).toBeTruthy()
    expect(screen.getAllByRole('listitem').length).toBeGreaterThanOrEqual(3)
    expect(screen.getByRole('button', { name: /Save & Connect/ })).toBeTruthy()
    expect(screen.getAllByText('After step 1').length).toBe(2)
    expect(screen.getByRole('progressbar').getAttribute('aria-valuenow')).toBe('0')
  })
})

describe('the Overview card', () => {
  it('reads "1 of 3 done", marks the first open step as current, and Refresh now starts a refresh', async () => {
    card()
    expect(await screen.findByText('1 of 3 done')).toBeTruthy()
    expect(document.querySelector('[aria-current="step"]')?.textContent).toContain('Run the first refresh')
    fireEvent.click(screen.getByRole('button', { name: /Refresh now/ }))
    await waitFor(() => expect(startRefresh).toHaveBeenCalled())
  })
  it('counts a finished refresh and an enabled schedule', async () => {
    vi.mocked(fetchOverview).mockResolvedValue(withRefresh(refreshBlock({ manual: true })))
    card()
    expect(await screen.findByText('2 of 3 done')).toBeTruthy()
    expect(screen.queryByRole('button', { name: /Refresh now/ })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: /Open sync settings/ }))
    expect(open).toHaveBeenCalledWith('environments', 'e1')
  })
  it('is gone when every step is done', async () => {
    vi.mocked(fetchOverview).mockResolvedValue(withRefresh(refreshBlock({ manual: true, enabled: true })))
    const { container } = card()
    await waitFor(() => expect(fetchOverview).toHaveBeenCalled())
    await new Promise(r => setTimeout(r, 50))
    expect(container.textContent).toBe('')
  })
  it('closing it is remembered for this environment only', async () => {
    const first = card()
    fireEvent.click(await screen.findByRole('button', { name: /Close the setup checklist/ }))
    expect(first.container.textContent).toBe('')
    expect(localStorage.getItem('opa-setup-dismissed:e1')).toBe('1')
    first.unmount()
    const again = card()
    await new Promise(r => setTimeout(r, 50))
    expect(again.container.textContent).toBe('')
  })
  it('a person who can act on no open step does not see it', async () => {
    vi.mocked(fetchWhoami).mockResolvedValue({ email: 'jo@example.com', is_local: false, is_admin: false, can_admin: false })
    vi.mocked(fetchEnvironments).mockResolvedValue({ environments: [row({ is_own: false, shared: true, permissions: { sync_now: { value: 'deny', source: 'default' }, live_read: { value: 'allow', source: 'default' }, sync_settings: { value: 'deny', source: 'default' } } })] as never, active: 'prod-example', active_id: 'e1' })
    const { container } = card()
    await waitFor(() => expect(fetchOverview).toHaveBeenCalled())
    await new Promise(r => setTimeout(r, 50))
    expect(container.textContent).toBe('')
  })
  it('the up-next list names only what this role can open', async () => {
    const admin = card()
    expect(await screen.findByText(/Access control/)).toBeTruthy()
    expect(screen.getByText(/Turn on the signed update check/)).toBeTruthy()
    admin.unmount()
    vi.mocked(fetchWhoami).mockResolvedValue({ email: 'jo@example.com', is_local: false, is_admin: false, can_admin: false })
    card()
    await screen.findByText('1 of 3 done')
    expect(screen.queryByText(/Access control/)).toBeNull()
    expect(screen.queryByText(/signed update check/)).toBeNull()
  })
})
