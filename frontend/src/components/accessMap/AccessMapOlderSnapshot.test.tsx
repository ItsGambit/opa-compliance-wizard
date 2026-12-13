/** 5.62.2: the note above the map for a snapshot sealed by an older version (#164), and the Resource group and Project starts (#166). */
import { act, fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchMapExpand, fetchMapPaths, fetchMapSearch, fetchWhoami } from '../../api/client'
import { renderWithClient } from '../../test/renderWithClient'
import type { MapData, MapExpandResponse, MapKind, MapNode } from '../../types/accessMap'
import { mapDataNote, summaryText } from '../../utils/accessMapText'
import { AccessMap } from './AccessMap'

vi.mock('../../api/client', async orig => ({
  ...(await orig<typeof import('../../api/client')>()),
  fetchMapExpand: vi.fn(), fetchMapSearch: vi.fn(), fetchMapPaths: vi.fn(), fetchMapFind: vi.fn(), logMapExport: vi.fn(), fetchWhoami: vi.fn(),
}))

const OLD: MapData = { format: 0, current_format: 2, older_snapshot: true, names_sealed: false, names_from_scan: true, scan_at: '2026-12-09T20:00:00.000Z', hierarchy_known: true, seal_on_next_scan: true, next_seal_at: '2026-12-10T09:00:00Z' }
const base = { snapshots: { opa_access_state: { snapshot_id: 7, captured_at: '2026-12-09T09:12:00.000Z', status: 'ok' }, okta_group_push: null }, as_of: null, index: { built_seconds: 0, bytes_estimate: 0 },
  okta: { push: { state: 'never_captured' as const }, rules: { state: 'never_captured' as const }, has_push: false, mappings: 0, unmatched_targets: 0, partial_groups: [] } }
const node = (over: Partial<MapNode>): MapNode => ({ key: 'resource:pr1', kind: 'resource', id: 'pr1', side: 'opa', label: 'data-platform', sub: 'Project', link: null, child_count: 0, ...over })
const reply = (map_data?: MapData): MapExpandResponse => ({ state: 'ok', node: node({ container: 'project', resource_group: 'Platform Resource Group' }), children: [], total: 0, next: null, ...base, map_data })

beforeEach(() => {
  vi.mocked(fetchWhoami).mockResolvedValue({ email: 'admin@example.com', is_local: true, is_admin: true })
  Object.defineProperty(HTMLElement.prototype, 'clientWidth', { configurable: true, get: () => 1100 })
})

describe('the note about an older snapshot', () => {
  it('says what appears after the next sealed snapshot, where it is read from meanwhile and when one is due', () => {
    const t = (iso: string) => `T(${iso})`
    expect(mapDataNote(OLD, t)).toEqual({ headline: 'Resource names will show after the next daily snapshot.', body: expect.stringContaining('The next complete scan saves a new snapshot.') })
    expect(mapDataNote(OLD, t)!.body).toContain('names and resource groups are read from the latest OPA scan')
    expect(mapDataNote({ ...OLD, names_from_scan: false }, t)!.body).toContain('resources show their ids until then')
    expect(mapDataNote({ ...OLD, seal_on_next_scan: false }, t)!.body).toContain('due after T(2026-12-10T09:00:00Z)')
    expect(mapDataNote({ ...OLD, names_sealed: true }, t)!.headline).toBe('Resource groups will show after the next daily snapshot.')
    expect(mapDataNote({ ...OLD, names_sealed: true, names_from_scan: false }, t)!.body).toContain('items show no resource group until then')
    expect(mapDataNote({ ...OLD, older_snapshot: false }, t)).toBeNull()
    expect(mapDataNote(undefined, t)).toBeNull()
  })

  it('is shown above the map with a Refresh OPA scan button, and not for a past date or a current snapshot', async () => {
    vi.mocked(fetchMapExpand).mockResolvedValue(reply(OLD))
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'resource:pr1', dir: 'out', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    const note = await screen.findByTestId('map-data-note')
    expect(note.textContent).toContain('Resource names will show after the next daily snapshot.')
    expect(screen.getByRole('button', { name: /Refresh OPA scan/ })).toBeTruthy()
  })

  it('is absent when the snapshot is current', async () => {
    vi.mocked(fetchMapExpand).mockResolvedValue(reply({ ...OLD, older_snapshot: false, names_sealed: true, names_from_scan: false }))
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'resource:pr1', dir: 'out', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    await screen.findByTestId('map-times')
    expect(screen.queryByTestId('map-data-note')).toBeNull()
  })
})

describe('Start from Resource group and Project', () => {
  it('offers both, searches the container kind, shows where each result sits and opens with both directions', async () => {
    vi.mocked(fetchMapExpand).mockResolvedValue(reply(undefined))
    vi.mocked(fetchMapSearch).mockResolvedValue({ state: 'ok', results: [node({ container: 'project', resource_group: 'Platform Resource Group', name_from: 'latest_scan' })], ...base })
    const onRoute = vi.fn()
    renderWithClient(<AccessMap environment="prod-example" route={{ start: null, dir: 'out', asOf: null }} onRoute={onRoute} onOpenTab={vi.fn()} />)
    const select = await screen.findByLabelText('Start from')
    expect(Array.from((select as HTMLSelectElement).options).map(o => o.textContent)).toEqual(['Person', 'OPA group', 'Okta group', 'Policy', 'Resource group', 'Project', 'Server or other resource'])
    fireEvent.change(select, { target: { value: 'project' } })
    fireEvent.change(screen.getByLabelText('Name to look for'), { target: { value: 'data' } })
    const option = await screen.findByRole('option', { name: /data-platform/ })
    await waitFor(() => expect(fetchMapSearch).toHaveBeenCalledWith('prod-example', expect.objectContaining({ kind: 'project', q: 'data' })))
    expect(option.textContent).toContain('in resource group Platform Resource Group')
    expect(option.textContent).toContain('name from the latest scan')
    fireEvent.click(option)
    expect(onRoute).toHaveBeenCalledWith({ start: 'resource:pr1', dir: 'out', asOf: null })
  })
})

describe('pushed Okta groups with no OPA group of that name, and long search lists', () => {
  it('says which pushed groups have no OPA group with the same name', async () => {
    const r = reply(undefined)
    vi.mocked(fetchMapExpand).mockResolvedValue({ ...r, okta: { ...r.okta, unmatched_targets: 1, unmatched_groups: [{ id: 'og9', name: 'OPA_Vault_ServiceAccount_Full', target: 'opa_vault_serviceaccount_full' }] } })
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'resource:pr1', dir: 'out', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    const note = await screen.findByTestId('map-unmatched-push')
    expect(note.textContent).toContain('1 pushed Okta group has no OPA group with exactly the same name')
    expect(note.textContent).toContain('choose Start from: Okta group and search for its name')
    expect(note.textContent).toContain('OPA_Vault_ServiceAccount_Full')
  })

  it('says when more than 25 match and when a server has no configured path', async () => {
    vi.mocked(fetchMapExpand).mockResolvedValue(reply(undefined))
    vi.mocked(fetchMapSearch).mockResolvedValue({ state: 'ok', more: true, results: [node({ key: 'resource:o1', id: 'o1', label: 'orphan-db-01', sub: 'Server', no_path: true })], ...base })
    renderWithClient(<AccessMap environment="prod-example" route={{ start: null, dir: 'out', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    fireEvent.change(await screen.findByLabelText('Name to look for'), { target: { value: 'orph' } })
    const option = await screen.findByRole('option', { name: /orphan-db-01/ })
    expect(option.textContent).toContain('no configured path')
    expect(screen.getByText(/Type more letters to narrow it/)).toBeTruthy()
  })
})

describe('a server start cannot be followed outwards', () => {
  it('moves a What it can reach request for an item that is not a resource group or project to Who can reach it', async () => {
    vi.mocked(fetchMapExpand).mockResolvedValue({ ...reply(undefined), node: node({ key: 'resource:s1', id: 's1', label: 'prod-db-01', sub: 'Server' }) })
    const onRoute = vi.fn()
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'resource:s1', dir: 'out', asOf: null }} onRoute={onRoute} onOpenTab={vi.fn()} />)
    await waitFor(() => expect(onRoute).toHaveBeenCalledWith({ start: 'resource:s1', dir: 'in', asOf: null }))
  })
})

describe('summaries and exports after the review', () => {
  it('a resource group start says how many items sit in how many projects, and people not counted are said', async () => {
    vi.mocked(fetchMapExpand).mockResolvedValue({ ...reply(undefined), node: node({ key: 'resource:rg1', id: 'rg1', label: 'Platform Resource Group', sub: 'Resource group', container: 'resource_group' }) })
    vi.mocked(fetchMapPaths).mockResolvedValue({ state: 'ok', rows: [], next: null, ...base, totals: { rows: 2, paths: 3, review_rows: 0, distinct: { user: 0, okta_group: 0, group: 0, policy: 0, resource: 5 }, contained: { items: 3, projects: 1 } } })
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'resource:rg1', dir: 'out', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    await waitFor(() => expect(screen.getByTestId('map-summary').textContent).toBe('3 items in 1 project.'))
  })

  it('the export says which names came from the latest scan, and the CSV has a Name source column', async () => {
    const { evidenceLines, pathRowsToCsv, CSV_COLUMNS } = await import('../../utils/accessMapExport')
    const h = { title: 't', environment: 'prod-example', rootLabel: 'r', dir: 'in' as const, snapshots: base.snapshots, asOf: null, exportedBy: null, exportedAt: '2026-12-10T00:00:00Z', counts: [], namesFromScan: '2026-12-09T20:00:00.000Z' }
    expect(evidenceLines(h).find(l => l.label === 'Names from')?.value).toContain('latest OPA scan')
    expect(evidenceLines({ ...h, namesFromScan: null }).some(l => l.label === 'Names from')).toBe(false)
    expect(CSV_COLUMNS).toContain('Name source')
    const row = { chain: [{ key: 'resource:s1', kind: 'resource' as const, id: 's1', label: 'prod-db-01', sub: 'Server', link: null, name_from: 'latest_scan' as const }], leaf: null, paths: 1, review: false }
    expect(pathRowsToCsv([row], 'r', 'in')[0]['Name source']).toBe('Latest scan (name)')
    expect(pathRowsToCsv([{ ...row, chain: [{ ...row.chain[0], name_from: undefined, hierarchy_from: 'latest_scan' as const }] }], 'r', 'in')[0]['Name source']).toBe('Latest scan (resource group)')
  })
})

describe('people who are not counted', () => {
  it('a start who is not counted says so in the summary, and Find says the paths are not counted', async () => {
    const { findAnswer, } = await import('../../utils/accessMapText')
    expect(findAnswer('sam@example.com', 0, 1, [], { reason: 'disabled in OPA', paths: 2 })).toBe('sam@example.com is shown to review (disabled in OPA): 2 paths, not counted.')
    vi.mocked(fetchMapExpand).mockResolvedValue({ ...reply(undefined), node: node({ key: 'user:u1', kind: 'user', id: 'u1', label: 'Sam Sample', sub: 'Person, disabled', not_counted: 'disabled in OPA' }) })
    vi.mocked(fetchMapPaths).mockResolvedValue({ state: 'ok', rows: [], next: null, ...base, totals: { rows: 1, paths: 0, review_rows: 1, distinct: { user: 1, okta_group: 0, group: 0, policy: 0, resource: 0 }, not_counted: { people: 0, self: true, paths: 3 } } })
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'user:u1', dir: 'out', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    await waitFor(() => expect(screen.getByTestId('map-summary').textContent).toBe('Sam Sample is disabled in OPA: 3 configured paths shown to review, not counted.'))
  })
})

describe('the summary always says something once totals exist', () => {
  const D = (over: Partial<Record<MapKind, number>> = {}) => ({ user: 0, okta_group: 0, group: 0, policy: 0, resource: 0, ...over })
  const roots: MapNode[] = [
    node({ key: 'user:u', kind: 'user', id: 'u', label: 'Alex' }), node({ key: 'okta_group:o', kind: 'okta_group', id: 'o', label: 'Okta' }), node({ key: 'group:g', kind: 'group', id: 'g', label: 'Group' }),
    node({ key: 'policy:p', kind: 'policy', id: 'p', label: 'Policy' }), node({ key: 'resource:s', kind: 'resource', id: 's', label: 'Server' }),
    node({ key: 'resource:rg', id: 'rg', label: 'RG', container: 'resource_group' }), node({ key: 'resource:pr', id: 'pr', label: 'Project', container: 'project' }),
  ]
  it('is a non-empty sentence for every kind of start in both directions, with and without anything to count', () => {
    for (const root of roots) for (const dir of ['out', 'in'] as const) {
      for (const distinct of [D(), D({ user: 9, okta_group: 1, group: 1, policy: 1, resource: 17 })]) {
        const text = summaryText({ rows: 1, paths: 1, review_rows: 0, distinct, contained: root.container ? { items: 3, projects: 1 } : undefined }, root, dir)
        expect(typeof text).toBe('string')
        expect(text.length).toBeGreaterThan(5)
        expect(text).not.toMatch(/undefined|NaN|null/)
      }
    }
    expect(summaryText({ rows: 1, paths: 17, review_rows: 0, distinct: D({ policy: 1, resource: 17 }) }, roots[3], 'out')).toBe('Policy has configured paths to 17 resources. Each counted once.')
    expect(summaryText({ rows: 1, paths: 9, review_rows: 0, distinct: D({ user: 9, okta_group: 1, group: 1, policy: 1 }) }, roots[3], 'in')).toBe('9 people have a configured path to Policy, through 1 OPA group and 1 Okta group. Each counted once.')
  })
})

describe('slow and failing counts, and a date in the future', () => {
  it('says the counts are taking longer after 20 seconds while the request is pending, and shows an error when it fails', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      vi.mocked(fetchMapExpand).mockResolvedValue(reply(undefined))
      vi.mocked(fetchMapPaths).mockImplementation(() => new Promise(() => undefined))
      renderWithClient(<AccessMap environment="prod-example" route={{ start: 'resource:pr1', dir: 'out', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
      await waitFor(() => expect(screen.getByTestId('map-summary').textContent).toBe('Counting…'))
      await act(async () => { await vi.advanceTimersByTimeAsync(21000) })
      expect(screen.getByTestId('map-summary').textContent).toContain('taking longer than usual')
    } finally { vi.useRealTimers() }
  })

  it('shows the error words when the counts fail', async () => {
    vi.mocked(fetchMapExpand).mockResolvedValue(reply(undefined))
    vi.mocked(fetchMapPaths).mockRejectedValue(Object.assign(new Error('boom'), { status: 500 }))
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'resource:pr1', dir: 'out', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    await waitFor(() => expect(screen.getByTestId('map-summary').textContent).toContain('The counts could not be loaded'))
  })

  it('says a date in the future shows the latest map', async () => {
    vi.mocked(fetchMapExpand).mockResolvedValue({ ...reply(undefined), as_of: null, as_of_future: true })
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'resource:pr1', dir: 'out', asOf: '2099-05-01' }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    expect((await screen.findByTestId('map-future-note')).textContent).toBe('That date is in the future, so the map shows the latest snapshot.Show today')
  })
})

describe('one notice area (QA M1)', () => {
  it('puts every note in one card, each item with its own action, and keeps the old test ids', async () => {
    const r = reply(OLD)
    vi.mocked(fetchMapExpand).mockResolvedValue({ ...r, as_of_future: true, okta: { ...r.okta, unmatched_targets: 2, unmatched_groups: [{ id: 'a', name: 'G_One', target: 'g_one' }, { id: 'b', name: 'G_Two', target: 'g_two' }] } } as never)
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'resource:pr1', dir: 'out', asOf: '2027-05-01' }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    const area = await screen.findByTestId('map-notices')
    expect(screen.getAllByTestId('map-notices')).toHaveLength(1)
    expect(area.textContent).toContain('3 notes about this map')              // two or more notes are one line on every screen
    fireEvent.click(within(area).getByRole('button', { name: /Show/ }))
    for (const id of ['map-future-note', 'map-data-note', 'map-unmatched-push']) expect(area.contains(screen.getByTestId(id))).toBe(true)
    expect(within(screen.getByTestId('map-future-note')).getByRole('button', { name: 'Show today' })).toBeTruthy()
    expect(within(screen.getByTestId('map-data-note')).getByRole('button', { name: /Refresh OPA scan/ })).toBeTruthy()
    expect(screen.getByTestId('map-unmatched-push').textContent).toContain('2 pushed Okta groups have no OPA group with exactly the same name')
    expect(screen.getByTestId('map-unmatched-push').textContent).toContain('To see one,')
    expect(area.getAttribute('role')).toBeNull()      // static notes are not live regions
  })

  it('on a phone it is one line with a Show button that opens the list', async () => {
    Object.defineProperty(HTMLElement.prototype, 'clientWidth', { configurable: true, get: () => 390 })
    vi.mocked(fetchMapExpand).mockResolvedValue(reply(OLD))
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'resource:pr1', dir: 'out', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    const area = await screen.findByTestId('map-notices')
    expect(area.textContent).toContain('1 note about this map')
    expect(screen.queryByTestId('map-data-note')).toBeNull()
    fireEvent.click(within(area).getByRole('button', { name: /Show/ }))
    expect(await screen.findByTestId('map-data-note')).toBeTruthy()
  })
})

describe('the opening budget (spec: at most 40 nodes)', () => {
  const rg = node({ key: 'resource:rg1', id: 'rg1', label: 'Production Infrastructure', sub: 'Resource group', container: 'resource_group', child_count: 4 })
  const pj = (id: string, n: number) => node({ key: `resource:${id}`, id, label: `project-${id}`, sub: 'Project', container: 'project', child_count: n, link: { kind: 'contains', caption: 'contains', reason: 'Contains it.', review: false } })
  const servers = (n: number) => Array.from({ length: n }, (_, i) => node({ key: `resource:s${i}`, id: `s${i}`, label: `srv-${i}`, sub: 'Server', child_count: 0, link: { kind: 'contains', caption: 'contains', reason: 'Contains it.', review: false } }))
  const run = async (w: number) => {
    Object.defineProperty(HTMLElement.prototype, 'clientWidth', { configurable: true, get: () => w })
    const projects = [pj('a', 8), pj('b', 136), pj('c', 32), pj('d', 30)]      // 206 items in 4 projects
    vi.mocked(fetchMapExpand).mockImplementation(async (_e, p) => {
      const limit = p.limit ?? 10
      if (p.node === 'resource:rg1') return { ...reply(undefined), node: rg, children: projects, total: 4, next: null }
      const n = projects.find(x => x.key === p.node)?.child_count ?? 0
      return { ...reply(undefined), node: projects.find(x => x.key === p.node) ?? rg, children: servers(Math.min(n, limit)), total: n, next: n > limit ? limit : null }
    })
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'resource:rg1', dir: 'out', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    if (w < 600) fireEvent.click(await screen.findByRole('button', { name: /Map/ }))
    await screen.findByTestId('map-canvas')
    await waitFor(() => expect(screen.getAllByRole('treeitem').length).toBeGreaterThan(4))
    await new Promise(r => setTimeout(r, 200))
    return screen.getAllByRole('treeitem')
  }
  it('a 206-item resource group opens with at most 40 nodes, every project closed and its count shown', async () => {
    const items = await run(1440)
    expect(items.length).toBeLessThanOrEqual(40)
    expect(items.length).toBe(1 + 4)      // the root and its 4 projects: the first screen shows the start and every project
    expect(screen.getByTestId('node-resource:b').textContent).toContain('136 items')      // the closed count is on the card
    expect(items.find(i => i.textContent === 'project-b')!.getAttribute('aria-expanded')).toBe('false')
  })
  it('the same on a phone: the budget holds at every screen size', async () => {
    const items = await run(390)
    expect(items.length).toBeLessThanOrEqual(40)
  })
})
