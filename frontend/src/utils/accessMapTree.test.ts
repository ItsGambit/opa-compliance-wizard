import { describe, expect, it } from 'vitest'
import type { MapExpandResponse, MapNode } from '../types/accessMap'
import { NODE_CEILING, applyChildren, clearFind, drawnByKindOnPath, drawnCount, mergeChains, newTree, pathOf, setOpen, visibleItems } from './accessMapTree'

const node = (key: string, child_count = 0): MapNode => {
  const [kind, id] = key.split(':')
  return { key, kind: kind as MapNode['kind'], id, side: 'opa', label: id, sub: '', link: null, child_count }
}
const page = (children: MapNode[], total = children.length, next: number | null = null): MapExpandResponse => ({
  state: 'ok', node: null, children, total, next, snapshots: {}, as_of: null, index: { built_seconds: 0, bytes_estimate: 0 },
  okta: { push: { state: 'never_captured' }, rules: { state: 'never_captured' }, has_push: false, mappings: 0, unmatched_targets: 0, partial_groups: [] },
})

describe('map tree', () => {
  it('opens a node with its first page and a "more" row when the server has more', () => {
    let t = newTree(node('group:g', 40), 'in')
    t = applyChildren(t, t.rootPath, page([node('user:a'), node('user:b')], 40, 2), false)
    const items = visibleItems(t)
    expect(items.map(i => i.type)).toEqual(['node', 'node', 'node', 'more'])
    const more = items[3]
    expect(more.type === 'more' && more.remaining).toBe(38)
    expect(items[1].type === 'node' && items[1].setSize).toBe(3)       // two people and the "more" row
  })

  it('appends the next page and keeps the first', () => {
    let t = newTree(node('group:g', 4), 'in')
    t = applyChildren(t, t.rootPath, page([node('user:a'), node('user:b')], 4, 2), false)
    t = applyChildren(t, t.rootPath, page([node('user:c'), node('user:d')], 4, null), true)
    expect(visibleItems(t).filter(i => i.type === 'node').length).toBe(5)
    expect(t.nodes[t.rootPath].next).toBeNull()
  })

  it('closing a node hides its children without losing them', () => {
    let t = newTree(node('group:g', 1), 'in')
    t = applyChildren(t, t.rootPath, page([node('user:a')]), false)
    t = setOpen(t, t.rootPath, false)
    expect(visibleItems(t).length).toBe(1)
    t = setOpen(t, t.rootPath, true)
    expect(visibleItems(t).length).toBe(2)
  })

  it('the same item under two parents is two nodes with two paths', () => {
    let t = newTree(node('user:u', 2), 'out')
    t = applyChildren(t, t.rootPath, page([node('group:a', 1), node('group:b', 1)]), false)
    t = applyChildren(t, pathOf(t.rootPath, 'group:a'), page([node('policy:p')]), false)
    t = applyChildren(t, pathOf(t.rootPath, 'group:b'), page([node('policy:p')]), false)
    expect(drawnCount(t)).toBe(5)
  })

  it('stops at the ceiling, says so, and does not offer a next page past it', () => {
    let t = newTree(node('group:g', 1000), 'in')
    for (let i = 0; i < 20; i += 1) {
      const kids = Array.from({ length: 25 }, (_, k) => node(`user:u${i}-${k}`))
      t = applyChildren(t, t.rootPath, page(kids, 1000, 25 * (i + 1)), i > 0)
    }
    expect(drawnCount(t)).toBe(NODE_CEILING)
    expect(t.limitReached).toBe(true)
    expect(t.nodes[t.rootPath].next).toBeNull()
  })

  it('merging the chains of a find opens each branch, draws every path and remembers what is on the answer', () => {
    let t = newTree(node('user:u', 2), 'out')
    t = applyChildren(t, t.rootPath, page([node('group:a', 1), node('group:b', 1)]), false)
    const chains = [[node('user:u'), node('group:a'), node('policy:p'), node('resource:s')], [node('user:u'), node('group:b'), node('policy:q'), node('resource:s')]]
    t = mergeChains(t, chains, 's')
    expect(visibleItems(t).filter(i => i.type === 'node').length).toBe(7)
    expect(t.find?.hits.size).toBe(2)
    expect(t.find?.paths.has(pathOf(t.rootPath, 'group:a'))).toBe(true)
    expect(clearFind(t).find).toBeNull()
  })
})

describe('drawnByKindOnPath (R3, 5.64.0)', () => {
  const policy = (id: string, inactive = false): MapNode => ({ ...node(`policy:${id}`, 1), link: inactive ? { kind: 'policy_inactive', caption: 'inactive', reason: 'x', review: true } : null })
  it('counts a group only when it is on a counted path: not under an inactive policy, not when everything below it is a dead end', () => {
    let t = newTree(node('resource:r', 2), 'in')
    t = applyChildren(t, t.rootPath, page([policy('live'), policy('off', true)]), false)
    t = applyChildren(t, pathOf(t.rootPath, 'policy:live'), page([node('group:g-on', 1), node('group:g-empty', 1)]), false)
    t = applyChildren(t, pathOf(pathOf(t.rootPath, 'policy:live'), 'group:g-on'), page([node('user:u1')]), false)
    t = applyChildren(t, pathOf(pathOf(t.rootPath, 'policy:live'), 'group:g-empty'), page([{ ...node('user:u2'), not_counted: 'disabled in OPA' }]), false)
    t = applyChildren(t, pathOf(t.rootPath, 'policy:off'), page([node('group:g-behind-off', 1)]), false)
    const d = drawnByKindOnPath(t)
    expect(d.group).toBe(1)          // only g-on
    expect(d.policy).toBe(1)         // the inactive policy is not counted either
    expect(d.user).toBe(2)           // people are counted as drawn
  })
})
