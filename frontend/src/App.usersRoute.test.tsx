/** The address and the screen agree (5.70.0): choosing a person writes `#/access/users/<id>`, and opening that address (a reload, a pasted link, Back)
 * brings the same person back; a resource link opens its page. Only ids are ever in the address. */
import { cleanup, fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClientProvider } from '@tanstack/react-query'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import * as client from './api/client'
import { exampleModel } from './test/accessFixtures'
import { testQueryClient } from './test/renderWithClient'
import type { AccessModelResponse } from './types'
import App from './App'

vi.mock('./api/client', async importOriginal => {
  const actual = await importOriginal<typeof import('./api/client')>()
  const stubs: Record<string, unknown> = {}
  for (const [k, v] of Object.entries(actual)) stubs[k] = typeof v === 'function' && /^(fetch|start|cancel|save|activate|run|set|delete|import|reset|verify)/.test(k) ? vi.fn(() => Promise.reject(new Error('not mocked'))) : v
  return { ...actual, ...stubs }
})
vi.mock('./hooks/useToast', () => ({ toast: vi.fn() }))
vi.mock('./components/ExportButtons', () => ({ ExportButtons: () => null }))

const IDLE = { status: 'idle', job_id: null, trigger: null, started_at: null, finished_at: null, parts_requested: [], cancel_requested: false, summary: null,
  parts: { opa: { state: 'not_requested' }, okta: { state: 'not_requested' }, log: { state: 'not_requested' } } }
const ENV = '7c1b2e90-33aa-4f5d-8a61-0d2f9b7c4e11'
const stored = (): AccessModelResponse => ({
  model: { ...exampleModel, environment_id: ENV } as never, built_at: new Date().toISOString(), age_seconds: 5, source: 'cache', stale: false, very_stale: false, counts: {}, warnings: 0, modified_at: null,
})
const mount = () => render(<QueryClientProvider client={testQueryClient()}><App /></QueryClientProvider>)

beforeEach(() => {
  vi.clearAllMocks()
  window.matchMedia = vi.fn().mockImplementation((q: string) => ({ matches: q.includes('min-width'), media: q, addEventListener: () => {}, removeEventListener: () => {} })) as unknown as typeof window.matchMedia
  vi.mocked(client.fetchWhoami).mockResolvedValue({ email: 'admin@example.com', is_local: false, is_admin: true, can_admin: true })
  vi.mocked(client.fetchEnvironments).mockResolvedValue({ environments: [{ id: ENV, name: 'Example Env' }], active: 'Example Env', active_id: ENV } as never)
  vi.mocked(client.fetchRefreshStatus).mockResolvedValue(IDLE as never)
  vi.mocked(client.fetchSyncStatus).mockResolvedValue({ status: 'idle', steps: [], error: null, sync_state: null, is_first_sync: false })
  vi.mocked(client.fetchVersion).mockResolvedValue({ version: '5.70.0' } as never)
  vi.mocked(client.fetchAccessModel).mockResolvedValue(stored())
  vi.mocked(client.fetchUserResourceAccess).mockResolvedValue({ results: {}, live: false } as never)
})

describe('the Users address round trip', () => {
  it('choosing a person writes their id, and a reload of that address brings the same person back', async () => {
    window.location.hash = '#/access/users'
    const first = mount()
    const option = await screen.findByRole('option', { name: /Example Admin|admin@example\.test/ })
    fireEvent.click(option)
    await waitFor(() => expect(window.location.hash).toBe('#/access/users/u1'))
    expect(window.location.hash).not.toMatch(/Example|admin@/)
    expect(await screen.findByRole('region', { name: 'Selected user' })).toBeTruthy()
    first.unmount()
    cleanup()
    // a reload: the same address, a fresh page
    mount()
    const header = await screen.findByRole('region', { name: 'Selected user' })
    expect(header.textContent).toContain('Example Admin')
    expect(window.location.hash).toBe('#/access/users/u1')
  })

  it('H2: with a person chosen, a status chip still works and the person stays; choosing a person keeps the chip', async () => {
    window.location.hash = '#/access/users'
    mount()
    fireEvent.click(await screen.findByRole('option', { name: /Example Admin|admin@example\.test/ }))
    await waitFor(() => expect(window.location.hash).toBe('#/access/users/u1'))
    fireEvent.click(await screen.findByRole('button', { name: /^Privileged/ }))
    await waitFor(() => expect(window.location.hash).toBe('#/access/users/u1?status=privileged'))
    expect(screen.getByRole('region', { name: 'Selected user' }).textContent).toContain('Example Admin')
    // a chip first, then a person
    cleanup()
    window.location.hash = '#/access/users?status=privileged'
    mount()
    fireEvent.click(await screen.findByRole('option', { name: /Example Admin|admin@example\.test/ }))
    await waitFor(() => expect(window.location.hash).toBe('#/access/users/u1?status=privileged'))
    expect(screen.getByRole('button', { name: /^Privileged/ }).getAttribute('aria-pressed')).toBe('true')
  })

  it('a malformed person id falls back to the plain list', async () => {
    window.location.hash = '#/access/users/%3Cscript%3E'
    mount()
    expect(await screen.findByText(/Select a user to see everything/)).toBeTruthy()
  })

  it('a resource link opens the page, makes no scan, and keeps its address on reload', async () => {
    const link = `#/access/users/u1/resource/sva-s1?env=${ENV}`
    window.location.hash = link
    const first = mount()
    expect(await screen.findByRole('heading', { level: 1, name: 'lab-linux-example-01' })).toBeTruthy()
    expect(client.startRefresh).not.toHaveBeenCalled()
    first.unmount()
    cleanup()
    mount()
    expect(await screen.findByRole('heading', { level: 1, name: 'lab-linux-example-01' })).toBeTruthy()
    expect(window.location.hash).toBe(link)
  })

  it('the same link without its environment opens the person, not the page', async () => {
    window.location.hash = '#/access/users/u1/resource/sva-s1'
    mount()
    expect(await screen.findByRole('region', { name: 'Selected user' })).toBeTruthy()
    expect(screen.queryByRole('heading', { level: 1, name: 'lab-linux-example-01' })).toBeNull()
    await waitFor(() => expect(window.location.hash).toBe('#/access/users/u1'))
  })
})
