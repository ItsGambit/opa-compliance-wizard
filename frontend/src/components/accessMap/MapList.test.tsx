import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { MapPathRow, MapTotals } from '../../types/accessMap'
import { MapList } from './MapList'

const row = (name: string): MapPathRow => ({ paths: 1, review: false, leaf: { kind: 'resource', count: 1, by_kind: { Server: 1 }, sample: [name], review: 0 },
  chain: [{ key: 'policy:p', kind: 'policy', id: 'p', label: name, sub: '', link: null }, { key: 'resource:r', kind: 'resource', id: 'r', label: name, sub: '', link: { kind: 'grant', caption: 'ssh: admin', reason: '', review: false } }] })
const totals: MapTotals = { rows: 120, paths: 120, review_rows: 0, distinct: { user: 0, okta_group: 0, group: 0, policy: 1, resource: 120 } }

describe('List sorting scope (QA M9)', () => {
  it('says it sorts the rows loaded so far when more are waiting, and shows a Grant column when a row has one', () => {
    render(<MapList rows={[row('b-host'), row('a-host')]} dir="out" totals={totals} rootLabel="Pull" hasOkta={false} reviewOnly={false} onReviewOnly={() => undefined} hasMore onMore={() => undefined} loading={false} compact={false} onOpenNode={() => undefined} />)
    expect(screen.queryByTestId('sort-scope')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: /^Policy/ }))
    expect(screen.getByTestId('sort-scope').textContent).toContain('2 rows loaded so far, not all 120')
    expect(screen.getByRole('columnheader', { name: /Grant/ })).toBeTruthy()
  })
})

describe('List of a resource group (5.63.0)', () => {
  const holds = (project: string, n: number): MapPathRow => ({ paths: n, review: false, leaf: { kind: 'resource', count: n, by_kind: { Server: n }, sample: ['web-01'], review: 0 },
    chain: [{ key: 'resource:rg1', kind: 'resource', id: 'rg1', label: 'Production Infrastructure', sub: 'Resource group', link: null },
      { key: `resource:${project}`, kind: 'resource', id: project, label: project, sub: 'Project', link: { kind: 'contains', caption: 'contains', reason: '', review: false } }] })
  const props = { dir: 'out' as const, totals, rootLabel: 'Production Infrastructure', hasOkta: false, reviewOnly: false, onReviewOnly: () => undefined, hasMore: false, onMore: () => undefined, loading: false, onOpenNode: () => undefined }

  it('on a phone each row is named by its project, not by the resource group every row is under', () => {
    render(<MapList rows={[holds('gateways', 8), holds('prod-linux-fleet', 136)]} compact {...props} />)
    const heads = screen.getAllByRole('heading', { level: 3 }).map(h => h.textContent)
    expect(heads).toEqual(['gateways', 'prod-linux-fleet'])
  })
  it('on a wide screen the table has a Project column, not the empty policy columns', () => {
    render(<MapList rows={[holds('gateways', 8), holds('prod-linux-fleet', 136)]} compact={false} {...props} />)
    expect(screen.getByRole('columnheader', { name: /Project/ })).toBeTruthy()
    expect(screen.queryByRole('columnheader', { name: /OPA group/ })).toBeNull()
    expect(screen.getByText('prod-linux-fleet')).toBeTruthy()
  })
})
