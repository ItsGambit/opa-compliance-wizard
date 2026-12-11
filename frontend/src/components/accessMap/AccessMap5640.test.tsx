import { fireEvent, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchMapExpand, fetchMapFind, fetchMapPaths, fetchMapSearch, fetchWhoami } from '../../api/client'
import { renderWithClient } from '../../test/renderWithClient'
import type { MapExpandResponse, MapLink, MapNode } from '../../types/accessMap'
import { AccessMap } from './AccessMap'

vi.mock('../../api/client', async orig => ({
  ...(await orig<typeof import('../../api/client')>()),
  fetchMapExpand: vi.fn(), fetchMapSearch: vi.fn(), fetchMapPaths: vi.fn(), fetchMapFind: vi.fn(), logMapExport: vi.fn(), fetchWhoami: vi.fn(),
}))

// 5.64.0: R1 (the opening walk opens the folded Okta groups of the OPA cards it opens, or shows those cards closed) and the request time limit.
const base = { snapshots: { opa_access_state: { snapshot_id: 7, captured_at: '2026-12-08T09:12:00.000Z', status: 'ok' }, okta_group_push: null }, as_of: null, index: { built_seconds: 0, bytes_estimate: 0 } }
const okta = { push: { state: 'ok' as const }, rules: { state: 'never_captured' as const }, has_push: true, mappings: 1, unmatched_targets: 0, partial_groups: [] }
const link = (kind: MapLink['kind'], caption: string): MapLink => ({ kind, caption, reason: `${caption}.`, review: false })
const n = (kind: MapNode['kind'], id: string, label: string, child_count: number, l: MapLink | null, extra: Partial<MapNode> = {}): MapNode => ({ key: `${kind}:${id}`, kind, id, side: kind === 'okta_group' ? 'okta' : kind === 'user' ? 'person' : 'opa', label, sub: kind, link: l, child_count, ...extra })
const rg = n('resource', 'rg1', 'Production Infrastructure', 1, null, { container: 'resource_group' })
const kids: Record<string, MapNode[]> = {
  'resource:rg1': [n('policy', 'p1', 'Linux fleet: sudo', 1, link('named', 'named in policy'))],
  'policy:p1': [n('group', 'g2', 'PAM_Small_Group', 3, link('named', 'named in policy'))],          // 3 members: the walk opens it by itself
  'group:g2': [n('okta_group', 'o2', 'PAM_Small_Group', 1, link('pushed', 'pushed, active (by name)'))],
  'okta_group:o2': [n('user', 'u2', 'sam.ortiz', 0, link('member', 'member'))],
}
const node = (key: string): MapNode => (key === 'resource:rg1' ? rg : Object.values(kids).flat().find(x => x.key === key)!)
const answer = (p: { node: string }) => ({ state: 'ok', node: node(p.node), children: kids[p.node] ?? [], total: (kids[p.node] ?? []).length, next: null, ...base, okta }) as unknown as MapExpandResponse
const card = (key: string) => document.querySelector(`li[role="treeitem"][data-path$=">${key}"]`)
const open = () => renderWithClient(<AccessMap environment="prod-example" route={{ start: 'resource:rg1', dir: 'in', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)

beforeEach(() => {
  vi.mocked(fetchWhoami).mockResolvedValue({ email: 'admin@example.com', is_local: true, is_admin: true })
  vi.mocked(fetchMapExpand).mockImplementation(async (_e, p) => answer(p))
  vi.mocked(fetchMapSearch).mockResolvedValue({ state: 'ok', results: [], ...base, okta })
  vi.mocked(fetchMapFind).mockResolvedValue({ state: 'ok', results: [], ...base, okta })
  vi.mocked(fetchMapPaths).mockResolvedValue({ state: 'ok', rows: [], next: null, totals: { rows: 1, paths: 1, review_rows: 0, distinct: { user: 1, okta_group: 1, group: 1, policy: 1, resource: 1 } }, ...base, okta })
  Object.defineProperty(HTMLElement.prototype, 'clientWidth', { configurable: true, get: () => 1400 })
})

describe('R1: an OPA card the opening walk opens holds its folded Okta groups', () => {
  it('shows the people under an open OPA card as soon as the map is drawn', async () => {
    open()
    await screen.findByTestId('map-canvas')
    await waitFor(() => expect(screen.getByTestId('node-user:u2')).toBeTruthy())
    expect(card('group:g2')?.getAttribute('aria-expanded')).toBe('true')
  })

  it('shows the card closed when its Okta group could not be opened, never open with nothing under it', async () => {
    vi.mocked(fetchMapExpand).mockImplementation(async (_e, p) => { if (p.node === 'okta_group:o2') throw new Error('slow'); return answer(p) })
    open()
    await screen.findByTestId('map-canvas')
    await waitFor(() => expect(screen.getByTestId('node-group:g2')).toBeTruthy())
    expect(screen.queryByTestId('node-user:u2')).toBeNull()
    expect(card('group:g2')?.getAttribute('aria-expanded')).toBe('false')
  })
})

describe('a map request that does not answer', () => {
  it('ends in a plain message with a way to ask again, not "Opening the map…" for ever', async () => {
    vi.mocked(fetchMapExpand).mockRejectedValueOnce(new Error('The map took too long to answer (30 seconds). The server may be busy. Try again; if it keeps failing, open System health.'))
    open()
    expect(await screen.findByRole('alert')).toBeTruthy()
    expect(screen.getByText(/took too long to answer/)).toBeTruthy()
    expect(screen.queryByText('Opening the map…')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Try again' }))
    await screen.findByTestId('map-canvas')
    expect(vi.mocked(fetchMapExpand).mock.calls.length).toBeGreaterThan(1)
  })
})
