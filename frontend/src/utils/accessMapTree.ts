// The Access map's tree state (5.62.0): what is drawn, what is open, what has loaded. Pure functions over one plain object, so the
// component only decides when to fetch. A node is identified by its PATH (the keys from the root), because the same item can be drawn
// once per path ("Also via 1 more path"); the ceiling of drawn nodes is the product limit of the spec.
import type { MapDir, MapExpandResponse, MapKind, MapNode } from '../types/accessMap'

export const NODE_CEILING = 400
export const FIRST_PAGE = 10
export const NEXT_PAGE = 25

export interface VNode {
  path: string
  node: MapNode
  parent: string | null
  childPaths: string[]
  open: boolean
  loading: boolean
  /** Children have been asked for at least once. */
  loaded: boolean
  next: number | null
  total: number
  /** An OPA group (read "Who can reach it"): people in the pushed Okta group who are not members of the OPA group. */
  inOktaOnly?: number
  error?: string
}

export interface MapTree {
  dir: MapDir
  rootPath: string
  nodes: Record<string, VNode>
  limitReached: boolean
  /** "Find in this map": the paths on the answer (everything else is dimmed), and the item asked for. */
  find: { paths: Set<string>; hits: Set<string>; text: string } | null
}

export const pathOf = (parent: string | null, key: string): string => (parent ? `${parent}>${key}` : key)

export function newTree(root: MapNode, dir: MapDir): MapTree {
  const path = pathOf(null, root.key)
  return { dir, rootPath: path, nodes: { [path]: { path, node: root, parent: null, childPaths: [], open: false, loading: false, loaded: false, next: null, total: root.child_count, }, }, limitReached: false, find: null }
}

export function drawnCount(tree: MapTree): number {
  return Object.keys(tree.nodes).length
}

/** The item kinds in drawing order (depth first): nodes and the "N more" rows that follow a group's loaded children. */
export type VisibleItem =
  | { type: 'node'; path: string; depth: number; v: VNode; posInSet: number; setSize: number }
  | { type: 'more'; path: string; parent: string; depth: number; remaining: number; posInSet: number; setSize: number }
  | { type: 'find'; path: string; parent: string; depth: number; posInSet: number; setSize: number }
  | { type: 'note'; path: string; parent: string; depth: number; count: number }

export const morePath = (parent: string): string => `${parent}>__more`
export const notePath = (parent: string): string => `${parent}>__note`
export const findPath = (parent: string): string => `${parent}>__find`
/** Above this many children a group offers "Find in this group" and says the map never draws them all. */
export const FIND_IN_GROUP_MIN = 200

export function visibleItems(tree: MapTree): VisibleItem[] {
  const out: VisibleItem[] = []
  const walk = (path: string, depth: number, pos: number, size: number) => {
    const v = tree.nodes[path]
    if (!v) return
    out.push({ type: 'node', path, depth, v, posInSet: pos, setSize: size })
    if (!v.open) return
    const kids = v.childPaths
    const hasMore = v.next !== null
    const hasFind = v.total > FIND_IN_GROUP_MIN && hasMore
    const setSize = kids.length + (hasMore ? 1 : 0) + (hasFind ? 1 : 0)
    kids.forEach((c, i) => walk(c, depth + 1, i + 1, setSize))
    if (hasMore) out.push({ type: 'more', path: morePath(path), parent: path, depth: depth + 1, remaining: Math.max(v.total - kids.length, 0), posInSet: kids.length + 1, setSize })
    if (hasFind) out.push({ type: 'find', path: findPath(path), parent: path, depth: depth + 1, posInSet: setSize, setSize })
    if ((v.inOktaOnly ?? 0) > 0) out.push({ type: 'note', path: notePath(path), parent: path, depth: depth + 1, count: v.inOktaOnly! })
  }
  walk(tree.rootPath, 1, 1, 1)
  return out
}

/** Adds one page of children under `path` (replacing a first page, appending a later one), up to the ceiling. */
export function applyChildren(tree: MapTree, path: string, resp: MapExpandResponse, append: boolean): MapTree {
  const parent = tree.nodes[path]
  if (!parent) return tree
  const nodes = { ...tree.nodes }
  let childPaths = append ? [...parent.childPaths] : []
  if (!append) for (const old of parent.childPaths) removeSubtree(nodes, old)
  let limitReached = tree.limitReached
  let room = NODE_CEILING - Object.keys(nodes).length
  let taken = 0
  for (const c of resp.children) {
    const p = pathOf(path, c.key)
    if (nodes[p]) { childPaths.push(p); taken += 1; continue }
    if (room <= 0) { limitReached = true; break }
    nodes[p] = { path: p, node: c, parent: path, childPaths: [], open: false, loading: false, loaded: false, next: null, total: c.child_count }
    childPaths.push(p)
    room -= 1
    taken += 1
  }
  const stopped = taken < resp.children.length
  nodes[path] = { ...parent, node: { ...parent.node, facts: resp.node?.facts ?? parent.node.facts }, childPaths, open: true, loading: false, loaded: true,
    next: stopped ? null : resp.next, total: resp.total, inOktaOnly: resp.in_okta_only ?? parent.inOktaOnly, error: undefined }
  return { ...tree, nodes, limitReached }
}

function removeSubtree(nodes: Record<string, VNode>, path: string): void {
  const v = nodes[path]
  if (!v) return
  for (const c of v.childPaths) removeSubtree(nodes, c)
  delete nodes[path]
}

export function setOpen(tree: MapTree, path: string, open: boolean): MapTree {
  const v = tree.nodes[path]
  if (!v || v.open === open) return tree
  return { ...tree, nodes: { ...tree.nodes, [path]: { ...v, open } } }
}

export function setLoading(tree: MapTree, path: string, loading: boolean, error?: string): MapTree {
  const v = tree.nodes[path]
  if (!v) return tree
  return { ...tree, nodes: { ...tree.nodes, [path]: { ...v, loading, error } } }
}

/** Merges the chains of a "Find in this map" answer into the tree: every branch on a path opens, the answer's nodes are drawn, and
 * the tree remembers which paths are on the answer so the rest can be dimmed. */
export function mergeChains(tree: MapTree, chains: MapNode[][], text: string): MapTree {
  const nodes = { ...tree.nodes }
  const onPath = new Set<string>()
  const hits = new Set<string>()
  let limitReached = tree.limitReached
  for (const chain of chains) {
    let parentPath: string | null = null
    for (const n of chain) {
      const p = pathOf(parentPath, n.key)
      if (!nodes[p]) {
        if (!parentPath) break
        if (Object.keys(nodes).length >= NODE_CEILING) { limitReached = true; break }
        nodes[p] = { path: p, node: n, parent: parentPath, childPaths: [], open: false, loading: false, loaded: false, next: null, total: n.child_count }
        const par = nodes[parentPath]
        nodes[parentPath] = { ...par, childPaths: [...par.childPaths, p] }
      }
      onPath.add(p)
      if (parentPath) nodes[parentPath] = { ...nodes[parentPath], open: true }
      parentPath = p
    }
    if (parentPath) hits.add(parentPath)
  }
  return { ...tree, nodes, limitReached, find: { paths: onPath, hits, text } }
}

export function clearFind(tree: MapTree): MapTree {
  return tree.find ? { ...tree, find: null } : tree
}

/** The pages already loaded under a node, for the screen-reader sentence "1 of 4,812". */
export function loadedCount(tree: MapTree, path: string): number {
  return tree.nodes[path]?.childPaths.length ?? 0
}

export function chainOf(tree: MapTree, path: string): VNode[] {
  const out: VNode[] = []
  let cur: string | null = path
  while (cur) { const v: VNode | undefined = tree.nodes[cur]; if (!v) break; out.unshift(v); cur = v.parent }
  return out
}

/** What the export header's "Drawn" counts (R3, 5.64.0): each item once per kind, and a group or a policy only when it is on a counted path. An inactive
 * policy grants nothing, so it is not counted, nor is anything that reaches only through it, nor a group whose drawn children all lead nowhere. A branch
 * not yet opened counts as unknown, so it still counts; this matches the totals' `on_path` as far as the drawing shows. */
export function drawnByKindOnPath(tree: MapTree): Record<MapKind, number> {
  const memo = new Map<string, boolean>()
  const dead = (path: string): boolean => {
    const hit = memo.get(path)
    if (hit !== undefined) return hit
    const v = tree.nodes[path]
    let isDead = false
    if (v.node.kind === 'policy' && v.node.link?.kind === 'policy_inactive') isDead = true
    else if ((v.node.kind === 'group' || v.node.kind === 'okta_group' || v.node.kind === 'policy') && v.loaded && v.childPaths.length > 0) isDead = v.childPaths.every(c => tree.nodes[c] && dead(c))
    else if (v.node.kind === 'user' && v.node.not_counted) isDead = true
    memo.set(path, isDead)
    return isDead
  }
  const underDead = (path: string): boolean => { for (let p: string | null = tree.nodes[path]?.parent ?? null; p; p = tree.nodes[p]?.parent ?? null) { const n = tree.nodes[p].node; if (n.kind === 'policy' && n.link?.kind === 'policy_inactive') return true } return false }
  const seen: Record<MapKind, Set<string>> = { user: new Set(), okta_group: new Set(), group: new Set(), policy: new Set(), resource: new Set() }
  for (const [path, v] of Object.entries(tree.nodes)) {
    const k = v.node.kind
    if (k === 'policy' && v.node.link?.kind === 'policy_inactive') continue
    if ((k === 'group' || k === 'okta_group') && (dead(path) || underDead(path))) continue
    seen[k].add(v.node.id)
  }
  return { user: seen.user.size, okta_group: seen.okta_group.size, group: seen.group.size, policy: seen.policy.size, resource: seen.resource.size }
}
