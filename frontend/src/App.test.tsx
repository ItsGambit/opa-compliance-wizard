/** App level (5.56.0 r2): the Overview and the other pages never touch the Settings routes. Opening the Overview must not call the
 * Settings status or the Settings environment list (those carry hosts, team names and key ids and sit behind the MFA unlock). */
import { render, screen } from '@testing-library/react'
import { QueryClientProvider } from '@tanstack/react-query'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import * as client from './api/client'
import { overview } from './test/oktaFixtures'
import { testQueryClient } from './test/renderWithClient'
import App from './App'

vi.mock('./api/client', async importOriginal => {
  const actual = await importOriginal<typeof import('./api/client')>()
  // Every network function refuses by default; the few the Overview needs are given data below.
  const stubs: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(actual)) stubs[k] = typeof v === 'function' && /^(fetch|start|cancel|save|activate|run|set|delete|import|reset|verify)/.test(k) ? vi.fn(() => Promise.reject(new Error('not mocked'))) : v
  return { ...actual, ...stubs }
})
vi.mock('./hooks/useToast', () => ({ toast: vi.fn() }))

const IDLE = { status: 'idle', job_id: null, trigger: null, started_at: null, finished_at: null, parts_requested: [], cancel_requested: false, summary: null,
  parts: { opa: { state: 'not_requested' }, okta: { state: 'not_requested' }, log: { state: 'not_requested' } } }

beforeEach(() => {
  vi.clearAllMocks()
  window.location.hash = '#/overview'
  window.matchMedia = vi.fn().mockImplementation((q: string) => ({ matches: q.includes('min-width'), media: q, addEventListener: () => {}, removeEventListener: () => {} })) as unknown as typeof window.matchMedia
  vi.mocked(client.fetchWhoami).mockResolvedValue({ email: 'admin@example.com', is_local: false, is_admin: true, can_admin: true })
  vi.mocked(client.fetchEnvironments).mockResolvedValue({ environments: [], active: 'prod-example', active_id: 'e1' } as never)
  vi.mocked(client.fetchOverview).mockResolvedValue(overview())
  vi.mocked(client.fetchRefreshStatus).mockResolvedValue(IDLE as never)
  vi.mocked(client.fetchSyncStatus).mockResolvedValue({ status: 'idle', steps: [], error: null, sync_state: null, is_first_sync: false })
  vi.mocked(client.fetchVersion).mockResolvedValue({ version: '5.56.0' } as never)
})

describe('App', () => {
  it('the Overview never calls the Settings status or the Settings environment list', async () => {
    render(<QueryClientProvider client={testQueryClient()}><App /></QueryClientProvider>)
    expect(await screen.findByText(/14 people hold/)).toBeTruthy()
    await new Promise(r => setTimeout(r, 50))
    expect(client.fetchSettingsStatus).not.toHaveBeenCalled()
    expect(client.fetchSettingsEnvironments).not.toHaveBeenCalled()
  })
})
