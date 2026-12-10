import { describe, expect, it } from 'vitest'
import { COL_W, PAD_LEFT, PAD_TOP, HEADER_H, ROW_H, columnsFor, layoutTree, linkPath } from './accessMapLayout'

describe('layoutTree', () => {
  const items = [
    { path: 'r', parent: null, column: 0 },
    { path: 'r/a', parent: 'r', column: 1 },
    { path: 'r/a/x', parent: 'r/a', column: 2 },
    { path: 'r/a/y', parent: 'r/a', column: 2 },
    { path: 'r/b', parent: 'r', column: 1 },
  ]

  it('gives leaves successive rows, centres a parent on its children and takes x from the column', () => {
    const { pos } = layoutTree(items)
    const row = (n: number) => PAD_TOP + HEADER_H + n * ROW_H
    expect(pos['r/a/x']).toEqual({ x: PAD_LEFT + 2 * COL_W, y: row(0), column: 2 })
    expect(pos['r/a/y'].y).toBe(row(1))
    expect(pos['r/a'].y).toBe(row(0.5))
    expect(pos['r/b'].y).toBe(row(2))
    expect(pos.r.y).toBe((row(0.5) + row(2)) / 2)
  })

  it('is deterministic: the same items give the same drawing', () => {
    expect(layoutTree(items)).toEqual(layoutTree([...items]))
  })

  it('a column can be skipped (a person linked straight to an OPA group) and a closed branch is one row', () => {
    const r = layoutTree([{ path: 'p', parent: null, column: 0 }, { path: 'p/g', parent: 'p', column: 2 }])
    expect(r.pos['p/g'].x).toBe(PAD_LEFT + 2 * COL_W)
    expect(r.pos.p.y).toBe(r.pos['p/g'].y)
    expect(r.links).toEqual([{ from: 'p', to: 'p/g' }])
  })

  it('a "more" row is just another leaf at the end of its group', () => {
    const r = layoutTree([{ path: 'r', parent: null, column: 0 }, { path: 'r/a', parent: 'r', column: 1 }, { path: 'r/more', parent: 'r', column: 1 }])
    expect(r.pos['r/more'].y - r.pos['r/a'].y).toBe(ROW_H)
  })

  it('an empty list still has a height', () => {
    expect(layoutTree([]).height).toBeGreaterThan(0)
  })
})

describe('columnsFor', () => {
  it('puts the root in column 0 in either direction and drops the Okta column when no Okta data was read', () => {
    expect(columnsFor('out', 'user', true).kinds).toEqual(['user', 'okta_group', 'group', 'policy', 'resource'])
    expect(columnsFor('out', 'user', false).kinds).toEqual(['user', 'group', 'policy', 'resource'])
    expect(columnsFor('out', 'group', false).index.group).toBe(0)
    expect(columnsFor('in', 'resource', true).kinds).toEqual(['resource', 'policy', 'group', 'okta_group', 'user'])
    expect(columnsFor('in', 'policy', true).index.policy).toBe(0)
  })
})

describe('linkPath', () => {
  it('is a rounded elbow that ends level, so the caption sits above a straight run', () => {
    const d = linkPath(10, 20, 110, 80)
    expect(d.startsWith('M10,20')).toBe(true)
    expect(d.endsWith('L110,80')).toBe(true)
    expect(d).toContain('Q')
    expect(linkPath(10, 20, 110, 20)).toBe('M10,20 L110,20')
  })
})
