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
