// The Access map's layout (5.62.0): a left-to-right tree in columns by kind. A pure function: the same items always give the same
// coordinates, so a drawing (and an exported image) is reproducible. No text is measured here; labels are truncated at draw time only.
import type { MapDir, MapKind } from '../types/accessMap'

/** The narrowest gap between two columns: room for a node label (half each side of the parent) plus an edge label of about 20 characters. */
export const COL_W = 260
/** The widest gap: a 2-column map on a wide canvas spreads out to this and no further, so links never become long empty runs. */
export const MAX_COL_W = 520
/** Text is not measured; these are the widths of the 13 px / 12 px labels, rounded up so a drawn label is never wider than reserved. */
export const LABEL_CHARS = 26
/** An edge label is cut at this many characters however wide the gap (the full text is in its title and the tooltip). */
export const CAPTION_MAX = 48
export const LABEL_CHAR_W = 7.4
export const CAP_CHAR_W = 6.6
/** Half the width reserved for a node label (the label is centred on its disc). */
export const LABEL_HALF = (LABEL_CHARS * LABEL_CHAR_W) / 2
export const ROW_H = 88
/** An exported image wraps names over up to three lines instead of cutting them, so its rows are taller. */
export const EXPORT_ROW_H = 118
export const PAD_LEFT = 120
/** Clear space right of the last column: half a node label (the last column's labels are centred on their discs) and a margin. */
export const PAD_RIGHT = 112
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

/**
 * A resource group or a project followed outwards (what sits inside it) is drawn in its own columns, not the policy-path ones:
 * Resource group | Projects | Resources, or Project | Resources. Containers are `resource` nodes with `container` set, so the column
 * comes from that, not from the kind. Anything that is not a container is in the last column.
 */
export function containerColumns(root: 'resource_group' | 'project'): { heads: string[]; of: (n: { container?: 'resource_group' | 'project' }) => number } {
  const heads = root === 'resource_group' ? ['Resource group', 'Projects', 'Resources'] : ['Project', 'Resources']
  const of = (n: { container?: 'resource_group' | 'project' }) => (n.container === 'resource_group' ? 0 : n.container === 'project' ? (root === 'project' ? 0 : 1) : heads.length - 1)
  return { heads, of }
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
  gap: number
  left: number
}

export const colX = (column: number, gap: number = COL_W, left = 0): number => left + PAD_LEFT + column * gap
/** The node radius and the clear space before a child's disc where an edge label ends. */
const EDGE_END = 15 + 2 + 4

/**
 * The gap between columns for a canvas `width` px wide: as wide as the canvas allows (so a 2-column map is not packed at the far left),
 * never below COL_W (labels stay clear of each other; a narrow canvas pans) and never above MAX_COL_W.
 */
export function gapFor(columns: number, width: number, extraRight = 0): number {
  if (columns <= 1) return COL_W
  const room = (width - PAD_LEFT - PAD_RIGHT - extraRight) / (columns - 1)
  return Math.round(Math.min(MAX_COL_W, Math.max(COL_W, room)))
}

/** When even the widest gap leaves the map narrower than the canvas, the whole map is centred: the space left over is split each side. */
export function offsetFor(columns: number, width: number, gap: number, extraRight = 0): number {
  const content = PAD_LEFT + Math.max(columns - 1, 0) * gap + PAD_RIGHT + extraRight
  return Math.max(0, Math.floor((width - content) / 2))
}

/** How many characters of an edge label fit between the parent's label and the child's disc at this gap, never more than CAPTION_MAX. */
export function captionChars(gap: number): number {
  return Math.max(10, Math.min(CAPTION_MAX, Math.floor((gap - LABEL_HALF - EDGE_END) / CAP_CHAR_W)))
}
/** The junction of a node with children sits this far right of its disc. */
export const JUNCTION_DX = 62

/**
 * Leaves take successive rows; a parent sits at the middle of its first and last child; x comes from the column. `items` must be in
 * depth-first order (a parent before its children, children in the order they are drawn).
 */
export function layoutTree(items: LayoutItem[], columns = 5, extraRight = 0, gap: number = COL_W, left = 0, rowH: number = ROW_H, rootAtTop = false): LayoutResult {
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
      y = PAD_TOP + HEADER_H + row * rowH
      row += 1
    } else {
      const ys = kids.map(place)
      y = (ys[0] + ys[ys.length - 1]) / 2
    }
    pos[path] = { x: colX(byPath.get(path)!.column, gap, left), y, column: byPath.get(path)!.column }
    return y
  }
  const roots = items.filter(i => !i.parent)
  roots.forEach(r => place(r.path))
  // a start with a big subtree sits at the top of its column (row 0), not half way down it, so the first screen shows it and its children
  if (rootAtTop) for (const r of roots) pos[r.path].y = PAD_TOP + HEADER_H
  const links: { from: string; to: string }[] = []
  for (const it of items) if (it.parent) links.push({ from: it.parent, to: it.path })
  const maxCol = Math.max(columns - 1, ...items.map(i => i.column), 0)
  return {
    pos,
    links,
    width: colX(maxCol, gap, left) + PAD_RIGHT + extraRight,
    height: PAD_TOP + HEADER_H + Math.max(row, 1) * rowH + 24,
    columnX: Array.from({ length: maxCol + 1 }, (_, i) => colX(i, gap, left)),
    gap,
    left,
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
export function seamPosition(kinds: MapKind[], hasOkta: boolean, gap: number = COL_W, left = 0): number | null {
  if (!hasOkta) return null
  const oktaSide = (k: MapKind) => k === 'user' || k === 'okta_group'
  const idx = kinds.findIndex((k, i) => i > 0 && oktaSide(k) !== oktaSide(kinds[i - 1]))
  if (idx < 0) return null
  return (colX(idx - 1, gap, left) + colX(idx, gap, left)) / 2 - 2
}

