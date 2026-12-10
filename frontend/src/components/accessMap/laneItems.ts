import type { MapDir, MapNode } from '../../types/accessMap'
import type { LaneItem } from '../../utils/accessMapLanes'
import { FIND_IN_GROUP_MIN, type MapTree, type VisibleItem } from '../../utils/accessMapTree'
import { childCountText, laneCaption } from '../../utils/accessMapText'

export const HEAD_H = 50

export const reviewOf = (n: MapNode): boolean => !!n.link?.review || (n.flags ?? []).includes('okta_inactive')
/** The items of the tree as the lane layout wants them. */
export function laneItemsFor(items: VisibleItem[], tree: MapTree, dir: MapDir, hasOkta: boolean, colOf: (n: MapNode) => number): LaneItem[] {
  const out: LaneItem[] = []
  for (const it of items) {
    if (it.type === 'find') continue
    if (it.type === 'note') {
      out.push({ path: it.path, parent: it.parent, type: 'note', column: childColumn(items, it, colOf), title: '', sub: '', caption: '', linkKind: '', review: true, childCount: 0, open: false, alsoVia: 0, round: false, count: it.count })
      continue
    }
    if (it.type === 'more') {
      out.push({ path: it.path, parent: it.parent, type: 'more', column: childColumn(items, it, colOf), title: '', sub: '', caption: '', linkKind: '', review: false, childCount: 0, open: false, alsoVia: 0, round: false, remaining: it.remaining, findInGroup: (tree.nodes[it.parent]?.total ?? 0) > FIND_IN_GROUP_MIN })
      continue
    }
    const n = it.v.node
    out.push({
      path: it.path, parent: it.v.parent, type: 'node', column: colOf(n), kind: n.kind, title: n.label, sub: n.sub, caption: laneCaption(n.link), linkKind: n.link?.kind ?? '', review: reviewOf(n),
      childCount: n.child_count, open: it.v.open, alsoVia: n.also_via ?? 0, round: n.side !== 'opa', countText: n.child_count > 0 ? childCountText(dir, n, hasOkta) : undefined,
      kindLabel: n.sub.split(',')[0], project: n.project, resourceGroup: n.resource_group,
    })
  }
  return out
}

function childColumn(items: VisibleItem[], more: Extract<VisibleItem, { type: 'more' | 'note' | 'find' }>, colOf: (n: MapNode) => number): number {
  const sib = items.filter(i => i.type === 'node' && i.v.parent === more.parent)
  const last = sib[sib.length - 1]
  if (last && last.type === 'node') return colOf(last.v.node)
  const par = items.find(i => i.type === 'node' && i.path === more.parent)
  return (par && par.type === 'node' ? colOf(par.v.node) : 0) + 1
}

