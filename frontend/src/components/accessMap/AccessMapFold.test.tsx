import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchMapExpand, fetchMapFind, fetchMapPaths, fetchMapSearch, fetchWhoami } from '../../api/client'
import { renderWithClient } from '../../test/renderWithClient'
import type { MapExpandResponse, MapLink, MapNode } from '../../types/accessMap'
import { AccessMap } from './AccessMap'

vi.mock('../../api/client', async orig => ({
  ...(await orig<typeof import('../../api/client')>()),
  fetchMapExpand: vi.fn(), fetchMapSearch: vi.fn(), fetchMapPaths: vi.fn(), fetchMapFind: vi.fn(), logMapExport: vi.fn(), fetchWhoami: vi.fn(),
}))

// N1 (fix-check 5.63.0): for a resource group read "Who can reach it" the Okta lane is folded into the OPA card, so opening an OPA card by hand has to open
// the Okta group under it too, or its people could not be reached on the map.
const base = { snapshots: { opa_access_state: { snapshot_id: 7, captured_at: '2026-12-08T09:12:00.000Z', status: 'ok' }, okta_group_push: null }, as_of: null, index: { built_seconds: 0, bytes_estimate: 0 } }
const okta = { push: { state: 'ok' as const }, rules: { state: 'never_captured' as const }, has_push: true, mappings: 1, unmatched_targets: 0, partial_groups: [] }
const link = (kind: MapLink['kind'], caption: string): MapLink => ({ kind, caption, reason: `${caption}.`, review: false })
const n = (kind: MapNode['kind'], id: string, label: string, child_count: number, l: MapLink | null, extra: Partial<MapNode> = {}): MapNode => ({ key: `${kind}:${id}`, kind, id, side: kind === 'okta_group' ? 'okta' : kind === 'user' ? 'person' : 'opa', label, sub: kind, link: l, child_count, ...extra })
const rg = n('resource', 'rg1', 'Production Infrastructure', 1, null, { container: 'resource_group' })
const kids: Record<string, MapNode[]> = {
  'resource:rg1': [n('policy', 'p1', 'Linux fleet: sudo', 1, link('named', 'named in policy'))],
  'policy:p1': [n('group', 'g1', 'PAM_Linux_Fleet_Sudo', 30, link('named', 'named in policy'))],      // 30 members: more than the opening walk opens by itself
  'group:g1': [n('okta_group', 'o1', 'PAM_Linux_Fleet_Sudo', 1, link('pushed', 'pushed, active (by name)'))],
  'okta_group:o1': [n('user', 'u1', 'avery.nair', 0, link('member', 'member'))],
}
const node = (key: string): MapNode => (key === 'resource:rg1' ? rg : Object.values(kids).flat().find(x => x.key === key)!)

beforeEach(() => {
  vi.mocked(fetchWhoami).mockResolvedValue({ email: 'admin@example.com', is_local: true, is_admin: true })
  vi.mocked(fetchMapExpand).mockImplementation(async (_e, p) => ({ state: 'ok', node: node(p.node), children: kids[p.node] ?? [], total: (kids[p.node] ?? []).length, next: null, ...base, okta } as unknown as MapExpandResponse))
  vi.mocked(fetchMapSearch).mockResolvedValue({ state: 'ok', results: [], ...base, okta })
  vi.mocked(fetchMapFind).mockResolvedValue({ state: 'ok', results: [], ...base, okta })
  vi.mocked(fetchMapPaths).mockResolvedValue({ state: 'ok', rows: [], next: null, totals: { rows: 1, paths: 1, review_rows: 0, distinct: { user: 1, okta_group: 1, group: 1, policy: 1, resource: 1 } }, ...base, okta })
  Object.defineProperty(HTMLElement.prototype, 'clientWidth', { configurable: true, get: () => 1400 })
})

describe('Okta groups folded into the OPA card (resource group, Who can reach it)', () => {
  it('opening a closed OPA card opens the Okta group under it, so its people appear, with the right level and no Okta item to land on', async () => {
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'resource:rg1', dir: 'in', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    await screen.findByTestId('map-canvas')
    await waitFor(() => expect(screen.getByTestId('node-group:g1')).toBeTruthy())
    expect(screen.queryByTestId('node-user:u1')).toBeNull()                       // the OPA group has 30 members: it opens closed
    fireEvent.click(screen.getByTestId('junction-group:g1'))
    await waitFor(() => expect(screen.getByTestId('node-user:u1')).toBeTruthy())
    const tree = screen.getByRole('tree')
    const levels = Object.fromEntries(within(tree).getAllByRole('treeitem').map(i => [i.getAttribute('data-path')!.split('>').pop(), i.getAttribute('aria-level')]))
    expect(levels['group:g1']).toBe('3')
    expect(levels['user:u1']).toBe('4')                                           // one level under the OPA card: the folded Okta group is not counted
    expect(within(tree).queryByRole('treeitem', { name: /^PAM_Linux_Fleet_Sudo, okta_group/ })).toBeNull()
  })
})

describe('what the map keeps in the browser', () => {
  it('ties it to the sign-in\'s opaque subject, and keeps neither the subject nor the e-mail address', async () => {
    localStorage.clear()
    vi.mocked(fetchWhoami).mockResolvedValue({ email: 'admin@example.com', sub: 'opaque-subject-1', is_local: false, is_admin: true })
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'resource:rg1', dir: 'in', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    await screen.findByTestId('map-canvas')
    await waitFor(() => expect(localStorage.getItem('ocw.amap.person')).toMatch(/^[0-9a-f]{64}$/))
    const all = Object.entries(localStorage).map(([k, v]) => `${k}=${v}`).join(' ')
    expect(all).not.toContain('admin@example.com')
    expect(all).not.toContain('opaque-subject-1')
  })
})

describe('opening a map', () => {
  it('never scrolls the page (the title and tabs stay put) and, folded, is not drawn in two steps', async () => {
    const scroll = vi.fn()
    ;(Element.prototype as unknown as { scrollIntoView: () => void }).scrollIntoView = scroll
    let release: () => void = () => undefined
    const gate = new Promise<void>(res => { release = res })
    vi.mocked(fetchMapExpand).mockImplementation(async (_e, p) => {
      if (p.node === 'policy:p1') await gate          // the second step of the opening walk is still on its way
      return ({ state: 'ok', node: node(p.node), children: kids[p.node] ?? [], total: (kids[p.node] ?? []).length, next: null, ...base, okta } as unknown as MapExpandResponse)
    })
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'resource:rg1', dir: 'in', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    await waitFor(() => expect(vi.mocked(fetchMapExpand).mock.calls.some(c => c[1].node === 'policy:p1')).toBe(true))
    expect(screen.queryByTestId('map-canvas')).toBeNull()                          // not shown half-built
    release()
    await screen.findByTestId('map-canvas')
    await waitFor(() => expect(screen.getByTestId('node-group:g1')).toBeTruthy())
    expect(scroll).not.toHaveBeenCalled()
  })
})


describe('the review chip', () => {
  it('says on screen, not only aloud, when nothing to review is drawn', async () => {
    vi.mocked(fetchMapPaths).mockResolvedValue({ state: 'ok', rows: [], next: null, totals: { rows: 3, paths: 3, review_rows: 3, distinct: { user: 1, okta_group: 1, group: 1, policy: 1, resource: 1 } }, ...base, okta })
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'resource:rg1', dir: 'in', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    const chip = await screen.findByRole('button', { name: '3 to review in the List' })
    fireEvent.click(chip)
    expect((await screen.findByTestId('review-line')).textContent).toContain('No item to review is drawn on this map')
  })
})
