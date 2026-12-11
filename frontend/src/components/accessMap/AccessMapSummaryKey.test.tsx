import { act, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchMapExpand, fetchMapPaths, fetchWhoami } from '../../api/client'
import { renderWithClient } from '../../test/renderWithClient'
import type { MapDir, MapExpandResponse, MapNode, MapPathsResponse } from '../../types/accessMap'
import { AccessMap } from './AccessMap'

// Canary 5.62.2: the click-through read the summary right after a Direction click, saw the OLD direction's counts (the address had
// changed, React had not drawn yet), stopped waiting, then read "Counting…" a few ms later and reported "stuck for more than 20 s"
// after 43 ms. The summary now says which map it counts (data-for) and whether the count is in (data-counted), so a reader or a
// test can tell a line left over from the previous map from the current one. This replays the captured sequence.

vi.mock('../../api/client', async orig => ({
  ...(await orig<typeof import('../../api/client')>()),
  fetchMapExpand: vi.fn(), fetchMapSearch: vi.fn(), fetchMapPaths: vi.fn(), fetchMapFind: vi.fn(), logMapExport: vi.fn(), fetchWhoami: vi.fn(),
}))

const base = { snapshots: { opa_access_state: { snapshot_id: 7, captured_at: '2026-12-08T09:12:00.000Z', status: 'ok' }, okta_group_push: null }, as_of: null, index: { built_seconds: 0, bytes_estimate: 0 } }
const okta = { push: { state: 'never_captured' as const }, rules: { state: 'never_captured' as const }, has_push: false, mappings: 0, unmatched_targets: 0, partial_groups: [] }
const mk = (kind: MapNode['kind'], id: string, label: string, child_count = 0): MapNode => ({ key: `${kind}:${id}`, kind, id, side: kind === 'user' ? 'person' : 'opa', label, sub: '', link: null, child_count })
const root = mk('okta_group', 'o1', 'Example-Okta-Group', 1)
const expand = (dir: MapDir): MapExpandResponse => ({ state: 'ok', node: root, children: dir === 'out' ? [mk('group', 'g1', 'Example-OPA-Group')] : [mk('user', 'u1', 'Person Example')], total: 1, next: null, ...base, okta })
const paths = (dir: MapDir): MapPathsResponse => ({
  state: 'ok', rows: [], next: null, ...base, okta,
  totals: dir === 'out'
    ? { rows: 2, paths: 34, review_rows: 0, distinct: { user: 0, okta_group: 1, group: 1, policy: 2, resource: 32 } }
    : { rows: 1, paths: 1, review_rows: 0, distinct: { user: 1, okta_group: 1, group: 0, policy: 0, resource: 0 } },
} as MapPathsResponse)

beforeEach(() => {
  vi.mocked(fetchWhoami).mockResolvedValue({ email: 'admin@example.com', is_local: true, is_admin: true })
  vi.mocked(fetchMapExpand).mockImplementation(async (_e, p) => expand(p.dir))
  Object.defineProperty(HTMLElement.prototype, 'clientWidth', { configurable: true, get: () => 1100 })
})

describe('Access map summary after a Direction change', () => {
  it('never shows the previous direction\'s counts as the count of the new map, and says when the new count is in', async () => {
    let answerIn: (r: MapPathsResponse) => void = () => undefined
    vi.mocked(fetchMapPaths).mockImplementation((_e, p) => (p.dir === 'out' ? Promise.resolve(paths('out')) : new Promise(res => { answerIn = res })))
    const props = { environment: 'prod-example', onRoute: vi.fn(), onOpenTab: vi.fn() }
    const { rerender } = renderWithClient(<AccessMap {...props} route={{ start: 'okta_group:o1', dir: 'out', asOf: null }} />)

    const sum = () => screen.getByTestId('map-summary')
    await waitFor(() => expect(sum().textContent).toMatch(/has configured paths to 32 resources, through 2 policies and 1 OPA group/))
    expect(sum().dataset.for).toBe('okta_group:o1|out|')
    expect(sum().dataset.counted).toBe('yes')

    // The Direction click: the route changes; the expand answers at once, the paths answer is still on its way (as captured).
    rerender(<AccessMap {...props} route={{ start: 'okta_group:o1', dir: 'in', asOf: null }} />)
    await waitFor(() => expect(vi.mocked(fetchMapPaths).mock.calls.some(c => c[1].dir === 'in')).toBe(true))
    await waitFor(() => expect(screen.queryByTestId('map-summary')).toBeTruthy())
    // Whatever the line says before the answer, it is marked as not counted for the new map, and never shows the old counts under the new key.
    expect(sum().dataset.for).toBe('okta_group:o1|in|')
    expect(sum().dataset.counted).toBe('no')
    expect(sum().textContent).toBe('Counting…')

    await act(async () => { answerIn(paths('in')) })
    await waitFor(() => expect(sum().dataset.counted).toBe('yes'))
    expect(sum().dataset.for).toBe('okta_group:o1|in|')
    expect(sum().textContent).toMatch(/1 person has a configured path to Example-Okta-Group\. Each counted once\./)
    expect(screen.queryByText(/taking longer than usual/)).toBeNull()
  })
})
