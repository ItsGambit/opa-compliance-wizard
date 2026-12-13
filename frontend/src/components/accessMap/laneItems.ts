import type { MapDir, MapNode } from '../../types/accessMap'
import type { LaneItem } from '../../utils/accessMapLanes'
import { FIND_IN_GROUP_MIN, type MapTree, type VisibleItem } from '../../utils/accessMapTree'
import { childCountText, laneCaption } from '../../utils/accessMapText'

export const HEAD_H = 50

export const reviewOf = (n: MapNode): boolean => !!n.link?.review || (n.flags ?? []).includes('okta_inactive')
/** The items of the tree as the lane layout wants them. */
/** The Okta groups that fold into the OPA group above them (a resource group or project read "Who can reach it": the lane of Okta groups is dropped, the OPA card says it is pushed from Okta). */
export function foldedOkta(items: VisibleItem[], tree: MapTree): Set<string> {
  const out = new Set<string>()
  for (const it of items) if (it.type === 'node' && it.v.node.kind === 'okta_group' && it.v.parent && tree.nodes[it.v.parent]?.node.kind === 'group') out.add(it.path)
  return out
}

/** "Pushed from Okta, active" from the push link's own words ("pushed, active", "push error"). */
export const foldLine = (cap: string): string => (cap.startsWith('pushed, ') ? `Pushed from Okta, ${cap.slice(8)}` : `Okta push: ${cap}`)

export function laneItemsFor(items: VisibleItem[], tree: MapTree, dir: MapDir, hasOkta: boolean, colOf: (n: MapNode) => number, fold = false): LaneItem[] {
  const out: LaneItem[] = []
  const folded = fold ? foldedOkta(items, tree) : new Set<string>()
  const up = (p: string | null): string | null => { let c = p; while (c && folded.has(c)) c = tree.nodes[c]?.parent ?? null; return c }
  const foldInto = new Map<string, { line: string; review: boolean }>()
  for (const f of folded) { const v = tree.nodes[f]; if (v?.parent) foldInto.set(v.parent, { line: foldLine(laneCaption(v.node.link)), review: reviewOf(v.node) }) }
  for (const it of items) {
    if (it.type === 'node' && folded.has(it.path)) continue
    if (it.type === 'find') continue
    if (it.type === 'note') {
      out.push({ path: it.path, parent: up(it.parent), type: 'note', column: childColumn(items, it, colOf), title: '', sub: '', caption: '', linkKind: '', review: true, childCount: 0, open: false, alsoVia: 0, round: false, count: it.count })
      continue
    }
    if (it.type === 'more') {
      out.push({ path: it.path, parent: up(it.parent), type: 'more', column: childColumn(items, it, colOf), title: '', sub: '', caption: '', linkKind: '', review: false, childCount: 0, open: false, alsoVia: 0, round: false, remaining: it.remaining, findInGroup: (tree.nodes[it.parent]?.total ?? 0) > FIND_IN_GROUP_MIN })
      continue
    }
    const n = it.v.node
    out.push({
      path: it.path, parent: up(it.v.parent), type: 'node', column: colOf(n), kind: n.kind, title: n.label, sub: n.sub, extra: foldInto.get(it.path)?.line ?? (n.not_listed_before_naming ? 'Not listed for this date' : undefined), caption: laneCaption(n.link), linkKind: n.link?.kind ?? '', review: reviewOf(n) || !!foldInto.get(it.path)?.review, off: n.link?.kind === 'policy_inactive',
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

