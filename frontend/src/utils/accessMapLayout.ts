// The Access map's layout (5.62.0): a left-to-right tree in columns by kind. A pure function: the same items always give the same
// coordinates, so a drawing (and an exported image) is reproducible. No text is measured here; labels are truncated at draw time only.
import type { MapDir, MapKind } from '../types/accessMap'

export const COL_W = 232
export const ROW_H = 88
export const PAD_LEFT = 100
export const PAD_TOP = 64
export const HEADER_H = 36

const ORDER: Record<MapDir, MapKind[]> = {
  out: ['user', 'okta_group', 'group', 'policy', 'resource'],
  in: ['resource', 'policy', 'group', 'okta_group', 'user'],
}

export const COLUMN_HEADS: Record<MapDir, Record<MapKind, string>> = {
  out: { user: 'Person', okta_group: 'Okta groups', group: 'OPA groups', policy: 'Policies', resource: 'Resources' },
  in: { resource: 'Resource', policy: 'Policies', group: 'OPA groups', okta_group: 'Okta groups', user: 'People in the OPA group' },
}

/** The column of each kind: the root is column 0, kinds before it are dropped, and the Okta column is dropped when no Okta data was read. */
export function columnsFor(dir: MapDir, rootKind: MapKind, hasOkta: boolean): { kinds: MapKind[]; index: Record<MapKind, number> } {
  const all = ORDER[dir]
  const from = Math.max(all.indexOf(rootKind), 0)
  const kinds = all.slice(from).filter(k => hasOkta || k !== 'okta_group' || k === rootKind)
  const index = {} as Record<MapKind, number>
  kinds.forEach((k, i) => { index[k] = i })
  for (const k of all) if (!(k in index)) index[k] = k === 'okta_group' ? index.group ?? 0 : 0
  return { kinds, index }
}

export interface LayoutItem {
  path: string
  parent: string | null
  column: number
}

export interface Placed { x: number; y: number; column: number }
export interface LayoutResult {
  pos: Record<string, Placed>
  links: { from: string; to: string }[]
  width: number
  height: number
  columnX: number[]
}

export const colX = (column: number): number => PAD_LEFT + column * COL_W
/** The junction of a node with children sits this far right of its disc. */
export const JUNCTION_DX = 62

/**
 * Leaves take successive rows; a parent sits at the middle of its first and last child; x comes from the column. `items` must be in
 * depth-first order (a parent before its children, children in the order they are drawn).
 */
export function layoutTree(items: LayoutItem[], columns = 5, extraRight = 0): LayoutResult {
  const children = new Map<string, string[]>()
  const byPath = new Map<string, LayoutItem>()
  for (const it of items) {
    byPath.set(it.path, it)
    if (it.parent) children.set(it.parent, [...(children.get(it.parent) ?? []), it.path])
  }
  const pos: Record<string, Placed> = {}
  let row = 0
  const place = (path: string): number => {
    const kids = children.get(path) ?? []
    let y: number
    if (kids.length === 0) {
      y = PAD_TOP + HEADER_H + row * ROW_H
      row += 1
    } else {
      const ys = kids.map(place)
      y = (ys[0] + ys[ys.length - 1]) / 2
    }
    pos[path] = { x: colX(byPath.get(path)!.column), y, column: byPath.get(path)!.column }
    return y
  }
  const roots = items.filter(i => !i.parent)
  roots.forEach(r => place(r.path))
  const links: { from: string; to: string }[] = []
  for (const it of items) if (it.parent) links.push({ from: it.parent, to: it.path })
  const maxCol = Math.max(columns - 1, ...items.map(i => i.column), 0)
  return {
    pos,
    links,
    width: colX(maxCol) + 78 + extraRight,
    height: PAD_TOP + HEADER_H + Math.max(row, 1) * ROW_H + 24,
    columnX: Array.from({ length: maxCol + 1 }, (_, i) => colX(i)),
  }
}

/** A cubic link from a parent's junction (jx, jy) to a child's disc edge (cx, cy). */
export function linkPath(jx: number, jy: number, cx: number, cy: number): string {
  // leaves the junction sideways, turns in a rounded elbow and runs level into the child, as the caption sits above that level run
  if (Math.abs(cy - jy) < 2) return `M${jx},${jy} L${cx},${cy}`
  const r = Math.min(26, Math.abs(cy - jy) / 2, Math.max(cx - jx, 0) / 2)
  const dir = cy > jy ? 1 : -1
  const bx = jx + Math.min(10, Math.max(cx - jx, 0) / 3)
  return `M${jx},${jy} L${bx - r},${jy} Q${bx},${jy} ${bx},${jy + dir * r} L${bx},${cy - dir * r} Q${bx},${cy} ${bx + r},${cy} L${cx},${cy}`
}

/** Where the Okta | OPA seam is: between the Okta-side columns (person, Okta groups) and the OPA-side ones. Null when there is no Okta data. */
export function seamPosition(kinds: MapKind[], hasOkta: boolean): number | null {
  if (!hasOkta) return null
  const oktaSide = (k: MapKind) => k === 'user' || k === 'okta_group'
  const idx = kinds.findIndex((k, i) => i > 0 && oktaSide(k) !== oktaSide(kinds[i - 1]))
  if (idx < 0) return null
  return (colX(idx - 1) + colX(idx)) / 2 - 2
}

