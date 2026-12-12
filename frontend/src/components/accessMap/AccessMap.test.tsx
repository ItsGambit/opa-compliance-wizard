import { act, fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchMapExpand, fetchMapFind, fetchMapPaths, fetchMapSearch, fetchWhoami, logMapExport } from '../../api/client'
import { renderWithClient } from '../../test/renderWithClient'
import type { MapBuilding, MapExpandResponse, MapNode } from '../../types/accessMap'
import { downloadTextFile } from '../../utils/export'
import { AccessMap } from './AccessMap'

vi.mock('../../api/client', async orig => ({
  ...(await orig<typeof import('../../api/client')>()),
  fetchMapExpand: vi.fn(), fetchMapSearch: vi.fn(), fetchMapPaths: vi.fn(), fetchMapFind: vi.fn(), logMapExport: vi.fn(), fetchWhoami: vi.fn(),
}))
vi.mock('../../utils/export', async orig => ({ ...(await orig<typeof import('../../utils/export')>()), downloadTextFile: vi.fn(), downloadBlob: vi.fn() }))

// A tiny fictional organisation behind the fake routes: a person in two OPA groups; one group reaches a policy with 40 resources.
const base = { snapshots: { opa_access_state: { snapshot_id: 7, captured_at: '2026-12-08T09:12:00.000Z', status: 'ok' }, okta_group_push: null }, as_of: null, index: { built_seconds: 0, bytes_estimate: 0 } }
const okta = (has_push: boolean) => ({ push: { state: (has_push ? 'ok' : 'never_captured') as 'ok' | 'never_captured' }, rules: { state: 'never_captured' as const }, has_push, mappings: has_push ? 1 : 0, unmatched_targets: 0, partial_groups: [] })
const mk = (kind: MapNode['kind'], id: string, label: string, child_count = 0, extra: Partial<MapNode> = {}): MapNode => ({ key: `${kind}:${id}`, kind, id, side: kind === 'user' ? 'person' : 'opa', label, sub: kind === 'group' ? 'OPA group, 2 members' : kind === 'policy' ? 'Policy' : kind === 'user' ? 'Person' : 'Server, data-platform', link: null, child_count, ...extra })
const link = (kind: NonNullable<MapNode['link']>['kind'], caption: string, review = false) => ({ kind, caption, reason: `${caption}: because.`, review })

const servers = Array.from({ length: 40 }, (_, i) => mk('resource', `s${i}`, `host-${String(i).padStart(2, '0')}`, 0, { link: link('grant', 'ssh: admin'), resource_kind: 'individual_server' }))
const tree: Record<string, MapNode[]> = {
  'user:u1': [mk('group', 'g1', 'Engineering-Admins', 1, { link: link('opa_member', 'OPA member') }), mk('group', 'g2', 'Ops', 0, { link: link('opa_member', 'OPA member') })],
  'group:g1': [mk('policy', 'p1', 'SSH access', 40, { link: link('named', 'named in policy'), ctx: 'group:g1' })],
}
let hasPush = false
function expand(p: { node: string; after?: number; limit?: number }): MapExpandResponse {
  const all = p.node === 'policy:p1' ? servers : tree[p.node] ?? []
  const after = p.after ?? 0
  const size = p.limit ?? (after === 0 ? 10 : 25)
  const root = p.node === 'user:u1' ? mk('user', 'u1', 'Alex Example', 2) : p.node.startsWith('group:') ? mk('group', p.node.slice(6), 'Engineering-Admins', all.length) : mk('policy', 'p1', 'SSH access', 40)
  return { state: 'ok', node: { ...root, facts: { id: root.id, kind: root.kind, email: 'alex@example.com', opa_groups: 2 } }, children: all.slice(after, after + size), total: all.length, next: after + size < all.length ? after + size : null, ...base, okta: okta(hasPush) }
}

beforeEach(() => {
  hasPush = false
  vi.mocked(fetchWhoami).mockResolvedValue({ email: 'admin@example.com', is_local: true, is_admin: true })
  vi.mocked(fetchMapExpand).mockImplementation(async (_e, p) => expand(p))
  vi.mocked(fetchMapSearch).mockResolvedValue({ state: 'ok', results: [mk('user', 'u1', 'Alex Example')], ...base, okta: okta(false) })
  vi.mocked(fetchMapFind).mockResolvedValue({ state: 'ok', results: [], ...base, okta: okta(false) })
  vi.mocked(fetchMapPaths).mockResolvedValue({ state: 'ok', rows: [], next: null, totals: { rows: 3, paths: 41, review_rows: 0, distinct: { user: 1, okta_group: 0, group: 2, policy: 1, resource: 40 } }, ...base, okta: okta(false) })
  vi.mocked(logMapExport).mockResolvedValue({ logged: true })
  Object.defineProperty(HTMLElement.prototype, 'clientWidth', { configurable: true, get: () => 1100 })
})

const open = async (route = { start: 'user:u1', dir: 'out' as const, asOf: null }, canvas = true) => {
  const onRoute = vi.fn()
  renderWithClient(<AccessMap environment="prod-example" route={route} onRoute={onRoute} onOpenTab={vi.fn()} />)
  if (canvas) { await screen.findByTestId('map-canvas'); await waitFor(() => expect(screen.getByTestId('node-user:u1')).toBeTruthy()) } else await screen.findByTestId('map-list')
  return onRoute
}
const tree_ = () => screen.getByRole('tree')
const items = () => within(tree_()).getAllByRole('treeitem')
const focusedName = () => (document.activeElement as HTMLElement | null)?.getAttribute('aria-label') ?? ''

describe('Access map: drawing and tree', () => {
  it('draws the root and its first page, with closed junctions that show their counts, and never calls the whole-model route', async () => {
    await open()
    expect(screen.getByTestId('node-group:g1')).toBeTruthy()
    expect(screen.getByTestId('node-group:g2')).toBeTruthy()
    expect(vi.mocked(fetchMapExpand).mock.calls[0][1]).toMatchObject({ node: 'user:u1', dir: 'out' })
    expect(vi.mocked(fetchMapExpand).mock.calls[0][1]).not.toHaveProperty('via')       // the opening names no `via`: the server audits it, whatever the client says
    expect(screen.queryByText(/access\/model/)).toBeNull()
  })

  it('is a tree with the sentence names, levels and positions on every item (one tab stop)', async () => {
    await open()
    const its = items()
    expect(its[0].getAttribute('aria-level')).toBe('1')
    const eng = its.find(i => i.textContent === 'Engineering-Admins')!
    expect(eng.getAttribute('aria-level')).toBe('2')
    expect(eng.getAttribute('aria-posinset')).toBe('1')
    expect(eng.getAttribute('aria-setsize')).toBe('2')
    expect(eng.getAttribute('aria-label')).toMatch(/Engineering-Admins, OPA group, 2 members\. OPA member\. .*1 policy|1 policies/)
    expect(eng.getAttribute('aria-label')).toMatch(/Level 2, 1 of 2\./)
    expect(its.filter(i => i.getAttribute('tabindex') === '0')).toHaveLength(1)
    expect(tree_().getAttribute('aria-label')).toMatch(/List view has the same paths/)
  })

  it('arrow keys: Down and Up move in order, Right goes to the first child of an open node and opens a closed one, Left closes then goes to the parent', async () => {
    await open()
    await waitFor(() => expect(screen.getByTestId('node-resource:s9')).toBeTruthy())      // the whole opening state is drawn before the keys
    const rootItem = items()[0]
    await act(async () => rootItem.focus())
    fireEvent.keyDown(tree_(), { key: 'ArrowDown' })
    await waitFor(() => expect(focusedName()).toContain('Engineering-Admins'))
    // a small branch is open when the map opens, so Right goes to its first child
    expect(items().find(i => i.textContent === 'Engineering-Admins')!.getAttribute('aria-expanded')).toBe('true')
    fireEvent.keyDown(tree_(), { key: 'ArrowRight' })
    await waitFor(() => expect(focusedName()).toContain('SSH access'))
    expect(focusedName()).toMatch(/Level 3, 1 of 1\./)
    fireEvent.keyDown(tree_(), { key: 'ArrowLeft' })                        // the policy ends the chain and is open with the map: Left closes it
    await waitFor(() => expect(items().find(i => i.textContent === 'SSH access')!.getAttribute('aria-expanded')).toBe('false'))
    fireEvent.keyDown(tree_(), { key: 'ArrowLeft' })                        // a closed item: the parent
    await waitFor(() => expect(focusedName()).toContain('Engineering-Admins'))
    fireEvent.keyDown(tree_(), { key: 'ArrowLeft' })                        // an open group: closes
    await waitFor(() => expect(items().find(i => i.textContent === 'Engineering-Admins')!.getAttribute('aria-expanded')).toBe('false'))
    fireEvent.keyDown(tree_(), { key: 'ArrowRight' })                       // a closed group: opens
    await waitFor(() => expect(items().find(i => i.textContent === 'Engineering-Admins')!.getAttribute('aria-expanded')).toBe('true'))
    fireEvent.keyDown(tree_(), { key: 'End' })
    await waitFor(() => expect(focusedName()).toContain('Ops'))
    fireEvent.keyDown(tree_(), { key: 'Home' })
    await waitFor(() => expect(focusedName()).toContain('Alex Example'))
  })

  it('typing a letter jumps to the next item by name', async () => {
    await open()
    await act(async () => items()[0].focus())
    fireEvent.keyDown(tree_(), { key: 'o' })
    await waitFor(() => expect(focusedName()).toContain('Ops'))
  })

  it('Enter opens the details, Escape closes them and returns focus to the node', async () => {
    await open()
    await act(async () => items()[0].focus())
    fireEvent.keyDown(tree_(), { key: 'ArrowDown' })
    await waitFor(() => expect(focusedName()).toContain('Engineering-Admins'))
    fireEvent.keyDown(tree_(), { key: 'Enter' })
    const details = await screen.findByTestId('map-details')
    expect(within(details).getByRole('heading', { name: 'Engineering-Admins' })).toBeTruthy()
    expect(within(details).getByText(/Why Alex Example is linked to this OPA group/)).toBeTruthy()
    expect(document.activeElement).toBe(within(details).getByRole('button', { name: 'Close details' }))
    fireEvent.keyDown(document, { key: 'Escape' })
    await waitFor(() => expect(screen.queryByTestId('map-details')).toBeNull())
    await waitFor(() => expect((document.activeElement as HTMLElement).getAttribute('role')).toBe('treeitem'))
  })

  it('a node with children has a junction with a 44 px hit area behind the visible dot', async () => {
    await open()
    const j = screen.getByTestId('junction-group:g1')
    const hit = j.querySelector('circle.hit')!
    expect(Number(hit.getAttribute('r')) * 2).toBeGreaterThanOrEqual(44)
    expect(Number(j.querySelector('circle.dot')!.getAttribute('r')) * 2).toBeLessThan(44)
  })

  it('pages a long list: the first page is 10, "Show 25 more" adds 25, Enter on the more item loads it, and the response is never the whole list', async () => {
    await open()
    await waitFor(() => expect(screen.getByTestId('node-resource:s9')).toBeTruthy())     // the policy ends the chain: it opens with the map, its first page drawn as one stack
    expect(screen.queryByTestId('node-resource:s10')).toBeNull()
    expect(vi.mocked(fetchMapExpand).mock.calls.at(-1)![1]).toMatchObject({ node: 'policy:p1', ctx: 'group:g1' })
    const more = within(tree_()).getByRole('treeitem', { name: /Show more\. 30 more/ })
    await act(async () => more.focus())
    fireEvent.keyDown(tree_(), { key: 'Enter' })
    await waitFor(() => expect(screen.getByTestId('node-resource:s34')).toBeTruthy())
    expect(screen.queryByTestId('node-resource:s35')).toBeNull()
    await waitFor(() => expect(screen.getByTestId('map-live').textContent).toMatch(/Showing 35 of 40/))
  })

  it('says the configuration sentence, in full, on screen, and never an audit claim', async () => {
    await open()
    expect(screen.getByTestId('config-sentence').textContent).toContain('approvals, conditions and session rules are shown, not evaluated')
    expect(document.body.textContent!.toLowerCase()).not.toMatch(/audit-ready|\bcompliant\b|\bcertified\b|\bmeets\b|\bsatisf(y|ies|ied)\b|\bensur(es?|ing)\b|\bachiev(es?|ed|ing)\b|\bguarantee(s|d|ing)?\b|\bprov(es?|en)\b|\b(is|as|the|a|of)\s+proof\b|compliance score|\bpass(es|ed)?\s+(an?\s+|the\s+|your\s+)?(audit|soc|control|review)/)
  })

  it('without an Okta push it says plainly that Okta groups, rules and push are not collected yet, and draws no Okta column', async () => {
    await open()
    expect(screen.getByTestId('stage-a-note').textContent).toContain('not collected yet')
    expect(screen.queryByText('Okta groups', { selector: 'text' })).toBeNull()
  })

  it('with a push read, the note is gone and the Okta column and the seam are drawn', async () => {
    hasPush = true
    await open()
    expect(screen.queryByTestId('stage-a-note')).toBeNull()
    expect(screen.getByText('Okta groups', { selector: 'text' })).toBeTruthy()
  })
})

describe('Access map: views and export', () => {
  it('a phone-width content area opens on the List, with Map one tap away', async () => {
    Object.defineProperty(HTMLElement.prototype, 'clientWidth', { configurable: true, get: () => 390 })
    await open(undefined, false)
    await waitFor(() => expect(screen.getByRole('button', { name: /List/ }).getAttribute('aria-pressed')).toBe('true'))
    expect(screen.getByTestId('map-list')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: /Map/ }))
    expect(await screen.findByTestId('map-canvas')).toBeTruthy()
  })

  it('the CSV export writes every path through the shared safe CSV code (a formula name is neutralised) and logs the export', async () => {
    vi.mocked(fetchMapPaths).mockImplementation(async (_e, p) => ({
      state: 'ok', next: null, ...(p.detail ? {} : { totals: { rows: 1, paths: 1, review_rows: 0, distinct: { user: 1, okta_group: 0, group: 1, policy: 1, resource: 1 } } }), ...base, okta: okta(false),
      rows: [{ paths: 1, review: false, leaf: null, chain: [{ key: 'user:u1', kind: 'user', id: 'u1', label: 'Alex Example', sub: '', link: null }, { key: 'group:g1', kind: 'group', id: 'g1', label: '=HYPERLINK("x")', sub: '', link: null },
        { key: 'resource:s1', kind: 'resource', id: 's1', label: '@evil', sub: 'Server', link: { kind: 'grant', caption: '+1', reason: '', review: false } }] }],
    }))
    await open()
    await waitFor(() => expect(screen.getByTestId('map-summary').textContent).toMatch(/policy/))
    fireEvent.click(screen.getByRole('button', { name: /Export/ }))
    fireEvent.click(await screen.findByRole('menuitem', { name: /CSV of every path/ }))
    await waitFor(() => expect(vi.mocked(downloadTextFile)).toHaveBeenCalled())
    const csv = vi.mocked(downloadTextFile).mock.calls[0][1]
    expect(csv).toContain("'=HYPERLINK(")
    expect(csv).toContain("'@evil")
    expect(csv).toContain("'+1")
    expect(csv).toContain('snapshot 7')
    expect(csv).toContain('not evaluated')
    await waitFor(() => expect(vi.mocked(logMapExport)).toHaveBeenCalledWith('prod-example', expect.objectContaining({ format: 'csv', root: 'user:u1', drawn: expect.any(Object), omitted: expect.any(Object) })))
  })

  it('"Find in this map" draws every path to the answer and states it in a sentence, and Clear restores the map', async () => {
    vi.mocked(fetchMapFind).mockImplementation(async (_e, p) => (p.target
      ? { state: 'ok', ...base, okta: okta(false), total_paths: 1, shown_paths: 1, policy_count: 1, grants: ['ssh: admin'], target: servers[3],
          paths: [[mk('user', 'u1', 'Alex Example', 2), tree['user:u1'][0], tree['group:g1'][0], servers[3]]] }
      : { state: 'ok', ...base, okta: okta(false), results: [servers[3]] }))
    await open()
    fireEvent.change(screen.getByPlaceholderText('Find in this map'), { target: { value: 'host-03' } })
    const result = await screen.findByRole('option', { name: /host-03/ }, { timeout: 2000 })
    fireEvent.click(result)
    const answer = await screen.findByTestId('find-answer')
    expect(answer.textContent).toBe('host-03 is reached by 1 path through 1 policy: SSH, admin.')
    await waitFor(() => expect(screen.getByTestId('node-resource:s3')).toBeTruthy())
    expect(items().find(i => i.textContent === 'Ops')!.getAttribute('aria-label')).toContain('Not on a path to host-03')
    fireEvent.click(screen.getByRole('button', { name: /Clear/ }))
    await waitFor(() => expect(screen.queryByTestId('find-answer')).toBeNull())
    expect(items().find(i => i.textContent === 'Ops')!.getAttribute('aria-label')).not.toContain('Not on a path')
  })

  it('no snapshot for the date is said plainly and nothing is drawn', async () => {
    vi.mocked(fetchMapExpand).mockResolvedValue({ state: 'no_snapshot', node: null, children: [], total: 0, next: null, ...base, okta: okta(false) })
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'user:u1', dir: 'out', asOf: '2020-01-01' }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    expect(await screen.findByText(/No OPA access state is stored for this date/)).toBeTruthy()
    expect(screen.queryByTestId('map-canvas')).toBeNull()
  })

  it('without a start item it asks for one and makes no map call', async () => {
    renderWithClient(<AccessMap environment="prod-example" route={{ start: null, dir: 'out', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    expect(await screen.findByText('Pick where to start')).toBeTruthy()
    expect(screen.getAllByRole('button', { name: /^(Person|OPA group|Okta group|Policy|Resource group|Project|Server or other resource)$/ }).length).toBeGreaterThanOrEqual(7)
    expect(vi.mocked(fetchMapExpand)).not.toHaveBeenCalled()
  })
})



describe('Access map: review fixes', () => {
  const big = (n: number) => Array.from({ length: n }, (_, i) => mk('user', `p${String(i).padStart(4, '0')}`, `person ${String(i).padStart(4, '0')}`, 0, { link: link('opa_member', 'OPA member') }))
  const many = big(260)

  it('M7: "Find in this group" is a tree item a keyboard reaches, and Enter opens the search with the group above it', async () => {
    vi.mocked(fetchMapExpand).mockImplementation(async (_e, p) => {
      if (p.node === 'group:g1') { const after = p.after ?? 0; const size = p.limit ?? (after === 0 ? 10 : 25); return { ...expand({ node: 'group:g1' }), children: many.slice(after, after + size), total: 260, next: after + size < 260 ? after + size : null } }
      return expand(p)
    })
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'group:g1', dir: 'in', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    await screen.findByTestId('map-canvas')
    const find = await within(tree_()).findByRole('treeitem', { name: /Find in this group/ })
    expect(find.getAttribute('aria-posinset')).toBe(find.getAttribute('aria-setsize'))
    await act(async () => find.focus())
    fireEvent.keyDown(tree_(), { key: 'Enter' })
    expect(await screen.findByTestId('group-find')).toBeTruthy()
    vi.mocked(fetchMapSearch).mockClear()
    fireEvent.change(screen.getByLabelText(/Find a person in/), { target: { value: 'person 02' } })
    await waitFor(() => expect(vi.mocked(fetchMapSearch)).toHaveBeenCalled(), { timeout: 2000 })
    expect(vi.mocked(fetchMapSearch).mock.calls.at(-1)![1]).toMatchObject({ within: 'group:g1', kind: 'user' })
  })

  it('M7: the link reason shows for the focused item, not only under the pointer', async () => {
    await open()
    await act(async () => items()[0].focus())
    fireEvent.keyDown(tree_(), { key: 'ArrowDown' })
    await waitFor(() => expect(focusedName()).toContain('Engineering-Admins'))
    await waitFor(() => expect(document.querySelector('.amap-tip')?.textContent).toContain('OPA member'))
  })

  it('a map that is being built says so with the start time, asks again by itself and then draws', async () => {
    let calls = 0
    vi.mocked(fetchMapExpand).mockImplementation(async (_e, p) => {
      calls += 1
      if (calls === 1) return { state: 'building', started_at: '2026-12-09T10:00:00.000Z', failed: false, message: '' } as MapBuilding
      return expand(p)
    })
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      renderWithClient(<AccessMap environment="prod-example" route={{ start: 'user:u1', dir: 'out', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
      const msg = await screen.findByTestId('map-building')
      expect(msg.textContent).toMatch(/Building the access map from the latest snapshots/)
      expect(msg.textContent).toMatch(/started/)
      await act(async () => { await vi.advanceTimersByTimeAsync(3500) })
      await waitFor(() => expect(screen.getByTestId('node-user:u1')).toBeTruthy())
    } finally { vi.useRealTimers() }
  })

  it('a build that failed says so plainly and keeps trying later', async () => {
    vi.mocked(fetchMapExpand).mockResolvedValue({ state: 'building', started_at: null, failed: true, message: '' } as MapBuilding)
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'user:u1', dir: 'out', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    expect((await screen.findByTestId('map-building')).textContent).toMatch(/could not be built/)
  })

  it('while a newer map is built the older one is shown with a note that says when it started', async () => {
    vi.mocked(fetchMapExpand).mockImplementation(async (_e, p) => ({ ...expand(p), building: { started_at: '2026-12-09T11:00:00.000Z' }, stale: { reason: 'building', since: '2026-12-09T11:00:00.000Z', newer_snapshot_at: '2026-12-09T10:59:00.000Z' } }))
    await open()
    const note = await screen.findByTestId('map-stale-note')
    expect(note.textContent).toMatch(/Showing the map from .*; a newer one is being built/)
    expect(screen.queryByText('Current')).toBeNull()
  })

  it('N2: after a failed rebuild the older map says why, from when it is, and is never labelled Current', async () => {
    vi.mocked(fetchMapExpand).mockImplementation(async (_e, p) => ({ ...expand(p), building: null, stale: { reason: 'failed', error: 'RuntimeError', since: '2026-12-09T11:05:00.000Z', newer_snapshot_at: '2026-12-09T11:00:00.000Z' } }))
    await open()
    const note = await screen.findByTestId('map-stale-note')
    expect(note.textContent).toMatch(/A newer map could not be built \(tried .*\); showing the map from /)
    expect(note.textContent).not.toContain('RuntimeError')       // the exception class stays in System health
    expect(screen.queryByText('Current')).toBeNull()
    expect(screen.getByText('Older map')).toBeTruthy()
  })

  it('M3: a member the Okta groups cannot place is not flagged for review and the legend says why', async () => {
    vi.mocked(fetchMapExpand).mockImplementation(async (_e, p) => {
      const r = expand(p)
      if (p.node === 'user:u1') return { ...r, children: [mk('group', 'g1', 'Engineering-Admins', 0, { link: { kind: 'opa_unknown', caption: 'not known (members not read)', reason: 'x', review: false } })] }
      return r
    })
    await open()
    expect(screen.getByTestId('map-legend').textContent).toContain('Okta members not fully read')
    expect(screen.queryByText(/to review/)).toBeNull()
  })

  it('L2: the next page starts where the server said, not at the number of nodes drawn', async () => {
    vi.mocked(fetchMapExpand).mockImplementation(async (_e, p) => {
      if (p.node === 'policy:p1') return { ...expand(p), next: 12 }       // a found item was added above, so 11 are drawn but the next page starts at 12
      return expand(p)
    })
    await open()
    await waitFor(() => expect(screen.getByTestId('more-user:u1>group:g1>policy:p1')).toBeTruthy())      // opened with the map: it ends the chain
    fireEvent.click(screen.getByTestId('more-user:u1>group:g1>policy:p1'))
    await waitFor(() => expect(vi.mocked(fetchMapExpand).mock.calls.some(c => c[1].node === 'policy:p1' && c[1].after === 12)).toBe(true))
  })

  it('L1: the evidence lines of the CSV go through the same formula-safe writer', async () => {
    await open()
    await waitFor(() => expect(screen.getByTestId('map-summary').textContent).toMatch(/policy/))
    fireEvent.click(screen.getByRole('button', { name: /Export/ }))
    fireEvent.click(await screen.findByRole('menuitem', { name: /CSV of every path/ }))
    await waitFor(() => expect(vi.mocked(downloadTextFile)).toHaveBeenCalled())
    const csv = vi.mocked(downloadTextFile).mock.calls.at(-1)![1]
    expect(csv).toMatch(/Evidence\nItem,Value\n/)
    expect(csv).toContain('Okta group rules,not collected')
    expect(csv).toContain('Drawn: ')
    expect(csv).toContain('Configuration')
  })

  it('L3: the stage A note says the map matches the person to an OPA user by login', async () => {
    await open()
    expect(screen.getByTestId('stage-a-note').textContent).toContain('matches this person to an OPA user by their Okta login and starts from there')
  })
})
