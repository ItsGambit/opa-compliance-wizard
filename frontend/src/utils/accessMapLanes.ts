// The Access map's lanes layout (5.63.0): one column per kind over the page width, a card per item, a stack for leaves that share a link,
// and one card across the Okta | OPA seam for an Okta group and the OPA group of the same name. A pure function: the same items and width always
// give the same boxes, so the drawing, the tests and the exported image agree. No text is measured in a browser: line counts come from a
// conservative character width (as the 5.62.0 layout did), so a drawn name is never longer than the room reserved for it.
import type { MapKind } from '../types/accessMap'
import { KIND_PLURAL, plural } from './accessMapText'

// -- constants (px) -------------------------------------------------------------------------------------------------------------------
export const PAD = 16
export const MIN_COL_W = 150
export const MAX_COL_W = 300
export const MIN_GUTTER = 36
export const MAX_GUTTER = 110
/** The widest the last column grows to when the other columns have reached their maximum (it becomes a small table). */
export const LAST_COL_MAX = 860
export const PORT = 17
export const CARD_PAD_X = 10
export const CARD_PAD_Y = 10
export const VIA_H = 22
export const DISC = 24
export const DISC_GAP = 8
export const NAME_LH = 17
export const SUB_LH = 15
/** Widths of a drawn character: a 13 px semibold name and a 12 px caption, rounded up so a line is never wider than reserved. */
export const NAME_CHAR_W = 8
export const SUB_CHAR_W = 6.9
export const ROW_PAD_Y = 7
export const STACK_HEAD_H = 28
export const TABLE_HEAD_H = 22
export const FIND_H = 32
export const MORE_H = 34
export const SIBLING_GAP = 12
export const ROOT_SIBLING_GAP = 20
/** A name is cut (middle ellipsis keeping the end) only past this many lines; the whole name is in the tip and the details. */
export const MAX_NAME_LINES = 4
/** A stack of this width or wider is a small table (Name, Kind, Project, Resource group). */
export const TABLE_MIN_W = 520
/** Below this much room for the map the layout is the phone outline. */
export const OUTLINE_MAX_WIDTH = 900

/** Breaks a name after `_ - . / @ :` and spaces so it wraps at word edges; a word longer than the line is cut at the line. */
export function breakName(text: string, chars: number): string[] {
  const parts = text.split(/(?<=[_\-./@: ])|(?<=[a-z])(?=[A-Z][a-z])/)
  const lines: string[] = []
  let cur = ''
  for (const part of parts) {
    if (cur && cur.length + part.length > chars) { lines.push(cur.trimEnd()); cur = '' }
    cur += part
    while (cur.length > chars) { lines.push(cur.slice(0, chars)); cur = cur.slice(chars) }
  }
  if (cur) lines.push(cur.trimEnd())
  return lines.length ? lines : ['']
}

/** At most `maxLines` lines; a longer name keeps its start and its end around a middle ellipsis (the end of an id or host name is the part that tells items apart). */
export function wrapName(text: string, chars: number, maxLines = MAX_NAME_LINES): string[] {
  const lines = breakName(text, chars)
  if (lines.length <= maxLines) return lines
  const keep = Math.max(chars * maxLines - 2, 8)
  const head = Math.ceil(keep * 0.6)
  const tail = keep - head
  return breakName(`${text.slice(0, head)}…${text.slice(text.length - tail)}`, chars).slice(0, maxLines)
}

export const charsFor = (width: number, per: number): number => Math.max(4, Math.floor(width / per))

// -- input ----------------------------------------------------------------------------------------------------------------------------
export interface LaneItem {
  path: string
  parent: string | null
  type: 'node' | 'more' | 'note'
  column: number
  kind?: MapKind
  title: string
  /** The line under the name ("OPA group, 6 members"). */
  sub: string
  /** A second line under it: "Pushed from Okta, active" on an OPA card that an Okta group folded into. */
  extra?: string
  /** What the link into this item says ("member, rule group"); empty for the start. */
  caption: string
  /** The link kind, for the line style and for deciding which leaves share a stack. */
  linkKind: string
  review: boolean
  /** A policy that is inactive in OPA and grants nothing: drawn with a grey dashed outline and the word, apart from the amber of an item to review. */
  off?: boolean
  /** A closed branch says how many it holds. */
  childCount: number
  open: boolean
  alsoVia: number
  /** Round-cornered (Okta side, person) or square (OPA). */
  round: boolean
  /** The closed branch's count in words ("214 servers"), drawn under a closed card. */
  countText?: string
  /** Where it sits, for the table form of a stack. */
  kindLabel?: string
  project?: string | null
  resourceGroup?: string | null
  /** Items that cannot be opened and have no link kind of their own to repaint (a stack row). */
  inactive?: boolean
  // more / note
  remaining?: number
  findInGroup?: boolean
  count?: number
}

export interface Column { index: number; head: string; side: 'okta' | 'opa' | 'none'; x: number; w: number }

export interface HalfBox { path: string; side: 'okta' | 'opa'; x: number; w: number }
export interface RowBox { path: string; y: number; h: number; nameLines: string[]; sub: string; subLines: string[]; alsoVia: number; cells?: string[][]; review: boolean }
/** The share of a table's width for Name, Kind, Project and Resource group. */
export const TABLE_SHARES = [0.36, 0.12, 0.22, 0.30] as const

export interface UnitBase { id: string; x: number; y: number; w: number; h: number; sh: number; kids: Unit[]; tail: string }
export interface CardUnit extends UnitBase {
  type: 'card'
  item: LaneItem
  nameLines: string[]
  subLines: string[]
  capLines: string[]
  hasVia: boolean
  /** The closed branch's count line, when it has one. */
  countLine: string | null
}
export interface PairUnit extends UnitBase {
  type: 'pair'
  a: LaneItem
  b: LaneItem
  nameLines: string[]
  capA: string[]
  capB: string[]
  /** Where the seam between the two halves is, relative to the card's left edge. */
  split: number
  halves: [HalfBox, HalfBox]
}
export interface StackUnit extends UnitBase {
  /** The header: one line, or two when the caption and the count do not fit side by side (the count drops under the caption). */
  headH: number
  headLines: string[]
  countLine2: boolean
  type: 'stack'
  items: LaneItem[]
  rows: RowBox[]
  headCaption: string
  linkKind: string
  review: boolean
  /** "7 servers" and the part of it to review, said in the header. */
  countText: string
  table: string[] | null
  more: { parent: string; y: number; remaining: number; label: string } | null
  find: { parent: string; y: number; label: string } | null
}
export interface MoreUnit extends UnitBase { type: 'more'; parent: string; remaining: number; label: string; find: boolean }
export interface NoteUnit extends UnitBase { type: 'note'; item: LaneItem; lines: string[] }
export type Unit = CardUnit | PairUnit | StackUnit | MoreUnit | NoteUnit

export interface Wire { d: string; kind: string; to: string[]; stem: boolean }
export interface Junction { path: string; x: number; y: number; open: boolean; count: string | null }

export interface LanesResult {
  columns: Column[]
  roots: Unit[]
  units: Unit[]
  /** Every tree path to the unit that draws it (a pair draws two). */
  unitOf: Record<string, Unit>
  wires: Wire[]
  junctions: Junction[]
  width: number
  height: number
  gutter: number
}

export interface LaneOptions {
  width: number
  heads: string[]
  sides: ('okta' | 'opa' | 'none')[]
  /** The exported image draws at a fixed width: three lines per name are not enough room to be sure, so names wrap in full. */
  forExport?: boolean
  /** Column weights (the last column is wider when it is a table). Default 1 each. */
  weights?: number[]
}

const ONE = <T,>(a: T[]): T | null => (a.length === 1 ? a[0] : null)

/** A mock-up `mergePairs`: an Okta group whose only child is the OPA group of the same name (or the other way round in "Who can reach it") is one card. */
function pairable(a: LaneItem, kids: LaneItem[]): LaneItem | null {
  if (a.type !== 'node' || !a.kind) return null
  // the partner is the only child in the next lane; anything else the card leads to (people in OPA only, in the other direction) hangs from the pair
  const next = kids.filter(k => k.type === 'node' && k.column === a.column + 1)
  const b = ONE(next)
  if (!b || !b.kind) return null
  const ok = (a.kind === 'okta_group' && b.kind === 'group') || (a.kind === 'group' && b.kind === 'okta_group')
  if (!ok || a.title !== b.title) return null
  if (b.linkKind !== 'pushed' && b.linkKind !== 'push_error') return null
  return b
}

/** What a stack header calls its count: "3 servers" is the caller's words for the first row's kind. */
const stackKey = (i: LaneItem): string => `${i.linkKind}|${i.caption}|${i.kind}`

/** An empty lane (nothing drawn in it yet) keeps just enough room for its heading, so the lanes that hold cards get the width. */
export const EMPTY_LANE_W = 104
export function columnMetrics(n: number, W: number, weights: number[], lastStretch: boolean, empty: boolean[] = [], headMin: number[] = []): { widths: number[]; gutter: number } {
  const w = weights.map((x, i) => (empty[i] ? 0.4 : x))
  const sum = w.reduce((a, b) => a + b, 0)
  const minOf = (i: number) => (empty[i] ? Math.max(EMPTY_LANE_W, headMin[i] ?? 0) : MIN_COL_W)
  let gut = MIN_GUTTER
  let unit = (W - 2 * PAD - (n - 1) * gut) / sum
  let widths: number[]
  if (unit > MAX_COL_W) {
    unit = MAX_COL_W
    widths = w.map((x, i) => Math.max(minOf(i), Math.floor(unit * Math.min(x, 1.15))))
    gut = Math.floor(Math.max(40, Math.min(MAX_GUTTER, ((W - 2 * PAD - widths.reduce((a, b) => a + b, 0)) / Math.max(1, n - 1)) * 0.5)))
    const used = widths.reduce((a, b) => a + b, 0) + (n - 1) * gut
    if (lastStretch && !empty[n - 1]) widths[n - 1] = Math.min(LAST_COL_MAX, widths[n - 1] + (W - 2 * PAD - used))
  } else {
    // the lanes that hold cards share what the empty ones do not need
    const emptyW = w.reduce((a, _x, i) => a + (empty[i] ? minOf(i) : 0), 0)
    const fullSum = w.reduce((a, x, i) => a + (empty[i] ? 0 : x), 0) || 1
    const per = Math.max(MIN_COL_W, (W - 2 * PAD - (n - 1) * gut - emptyW) / fullSum)
    widths = w.map((x, i) => (empty[i] ? minOf(i) : Math.floor(Math.min(per * x, MAX_COL_W * 1.15))))
  }
  return { widths, gutter: Math.floor(gut) }
}

export function layoutLanes(items: LaneItem[], o: LaneOptions): LanesResult {
  const n = Math.max(o.heads.length, ...items.map(i => i.column + 1), 1)
  const heads = o.heads.concat(Array(Math.max(0, n - o.heads.length)).fill(''))
  const weights = o.weights ?? heads.map(() => 1)
  const usedCol = Array.from({ length: n }, (_, i) => items.some(it => it.column === i))
  const { widths, gutter } = columnMetrics(n, o.width, weights, true, usedCol.map(u => !u), heads.map(h => Math.ceil(h.length * 7.4) + 12))
  const xs: number[] = []
  let x = PAD
  for (let i = 0; i < n; i++) { xs.push(x); x += widths[i] + gutter }
  const totalW = x - gutter + PAD
  const columns: Column[] = heads.map((head, index) => ({ index, head, side: o.sides[index] ?? 'opa', x: xs[index], w: widths[index] }))

  // children by parent, in drawing order
  const kidsOf = new Map<string | null, LaneItem[]>()
  for (const it of items) kidsOf.set(it.parent, [...(kidsOf.get(it.parent) ?? []), it])
  const consumed = new Set<string>()
  const unitOf: Record<string, Unit> = {}
  const units: Unit[] = []
  let seq = 0

  const nameChars = (w: number, withDisc: boolean) => charsFor(w - 2 * CARD_PAD_X - (withDisc ? DISC + DISC_GAP : 0), NAME_CHAR_W)
  const subChars = (w: number, withDisc: boolean) => charsFor(w - 2 * CARD_PAD_X - (withDisc ? DISC + DISC_GAP : 0), SUB_CHAR_W)
  const lines = (t: string, c: number, max = o.forExport ? 6 : MAX_NAME_LINES) => wrapName(t, c, max)
  const capLines = (t: string, w: number, review = false) => (t ? breakName(t, charsFor(w - 2 * CARD_PAD_X - 28 - (review ? 18 : 0), SUB_CHAR_W + 0.4)) : [])

  const base = (id: string, col: number, w: number): UnitBase => ({ id, x: xs[col], y: 0, w, h: 0, sh: 0, kids: [], tail: id })

  function cardUnit(it: LaneItem): CardUnit {
    const col = Math.min(it.column, n - 1)
    const w = widths[col]
    const nameLines = lines(it.title, nameChars(w, true))
    const subLines = [...(it.sub ? breakName(it.sub, subChars(w, true)).slice(0, 3) : []), ...(it.extra ? breakName(it.extra, subChars(w, true)).slice(0, 2) : [])]
    const cap = capLines(it.caption, w, it.review && !it.off)
    const hasVia = it.parent !== null && (it.caption !== '' || it.linkKind !== '')
    const countLine = it.childCount > 0 && !it.open && it.countText ? it.countText : null
    const extra = it.alsoVia ? 1 : 0
    const textH = nameLines.length * NAME_LH + (subLines.length + extra + (countLine ? 1 : 0)) * SUB_LH
    const viaH = hasVia ? Math.max(VIA_H, cap.length * SUB_LH + 6) : (it.parent === null ? VIA_H : 0)
    const h = CARD_PAD_Y + viaH + Math.max(DISC, textH) + CARD_PAD_Y
    return { ...base(`u${seq++}`, col, w), h, sh: h, tail: it.path, type: 'card', item: it, nameLines, subLines, capLines: cap, hasVia: hasVia || it.parent === null, countLine }
  }

  function pairUnit(a: LaneItem, b: LaneItem): PairUnit {
    const col = Math.min(a.column, n - 2)
    const wa = widths[col]
    const wb = widths[col + 1]
    const w = wa + gutter + wb
    const nameLines = lines(a.title, nameChars(wa, false))      // the name stays on its own side of the seam
    const capA = capLines(a.caption, wa, a.review)
    const capB = capLines(b.caption, wb, b.review)
    const viaH = Math.max(VIA_H, capA.length * SUB_LH + 6, capB.length * SUB_LH + 6)
    const h = CARD_PAD_Y + viaH + nameLines.length * NAME_LH + 6 + DISC + CARD_PAD_Y
    const u: PairUnit = { ...base(`u${seq++}`, col, w), h, sh: h, tail: b.path, type: 'pair', a, b, nameLines, capA, capB, split: wa + gutter / 2, halves: [{ path: a.path, side: a.kind === 'okta_group' ? 'okta' : 'opa', x: 0, w: wa }, { path: b.path, side: b.kind === 'okta_group' ? 'okta' : 'opa', x: wa + gutter, w: wb }] }
    return u
  }

  function build(parentPath: string | null, alsoFrom: string | null = null): Unit[] {
    const out: Unit[] = []
    const kids = [...(kidsOf.get(parentPath) ?? []), ...(alsoFrom ? kidsOf.get(alsoFrom) ?? [] : [])].filter(k => !consumed.has(k.path))
    const nodes = kids.filter(k => k.type === 'node')
    let i = 0
    while (i < kids.length) {
      const it = kids[i]
      if (it.type === 'more') {
        const prev = out[out.length - 1]
        if (prev && prev.type === 'stack' && !prev.more && prev.items[0].parent === it.parent) {
          // "Show 25 more" belongs to the list above it
          const lab = it.remaining! <= 25 ? `Show all ${it.remaining!.toLocaleString()}` : 'Show 25 more'
          prev.more = { parent: it.parent!, y: 0, remaining: it.remaining!, label: lab }
          if (it.findInGroup) prev.find = { parent: it.parent!, y: 0, label: `Find in these ${(prev.items.length + it.remaining!).toLocaleString()}` }
          i += 1
          continue
        }
        const w = widths[Math.min(it.column, n - 1)]
        const label = it.remaining! <= 25 ? `Show all ${it.remaining!.toLocaleString()}` : 'Show 25 more'
        const hh = MORE_H + (it.findInGroup ? FIND_H : 0)
        const u: MoreUnit = { ...base(`u${seq++}`, Math.min(it.column, n - 1), w), h: hh, sh: hh, tail: it.path, type: 'more', parent: it.parent!, remaining: it.remaining!, label, find: !!it.findInGroup }
        out.push(u); unitOf[it.path] = u; units.push(u)
        i += 1
        continue
      }
      if (it.type === 'note') {
        const w = widths[Math.min(it.column, n - 1)]
        const noteLines = breakName('Not members of the OPA group, so no path through it.', charsFor(w - 2 * CARD_PAD_X, SUB_CHAR_W))
        const noteH = CARD_PAD_Y * 2 + NAME_LH + noteLines.length * SUB_LH
        const u: NoteUnit = { ...base(`u${seq++}`, Math.min(it.column, n - 1), w), h: noteH, sh: noteH, tail: it.path, type: 'note', item: it, lines: noteLines }
        out.push(u); unitOf[it.path] = u; units.push(u)
        i += 1
        continue
      }
      // a pair: an Okta group and its same-name OPA group
      const pairKids = kidsOf.get(it.path) ?? []
      const partner = pairable(it, pairKids)
      if (partner) {
        consumed.add(partner.path)
        const u = pairUnit(it, partner)
        u.kids = build(partner.path, it.path)
        out.push(u); unitOf[it.path] = u; unitOf[partner.path] = u; units.push(u)
        i += 1
        continue
      }
      // a stack: two or more leaves that share a link
      const leaf = (x: LaneItem) => x.type === 'node' && x.childCount === 0 && x.kind !== undefined && x.parent !== null && !(kidsOf.get(x.path)?.length)
      if (leaf(it)) {
        let j = i
        while (j + 1 < kids.length && kids[j + 1].type === 'node' && kids[j + 1].parent === it.parent && leaf(kids[j + 1]) && stackKey(kids[j + 1]) === stackKey(it)) j += 1
        if (j > i) {
          const run = kids.slice(i, j + 1)
          const u = stackUnit(run)
          out.push(u); for (const r of run) unitOf[r.path] = u
          units.push(u)
          i = j + 1
          continue
        }
      }
      const u = cardUnit(it)
      u.kids = build(it.path)
      out.push(u); unitOf[it.path] = u; units.push(u)
      i += 1
    }
    void nodes
    return out
  }

  function stackUnit(run: LaneItem[]): StackUnit {
    const col = Math.min(run[0].column, n - 1)
    const w = widths[col]
    const table = w >= TABLE_MIN_W && run.some(r => r.kind === 'resource') ? ['Name', 'Kind', 'Project', 'Resource group'] : null
    const nameW = table ? Math.round(w * TABLE_SHARES[0]) : w
    const rows: RowBox[] = []
    const first0 = run[0]
    const total = run.length
    const countGuess = `${total + 25} servers, ${run.filter(r => r.review).length} to review`
    // the caption is never cut: it wraps in the room beside the count, or the count drops under it
    const room = w - 2 * CARD_PAD_X - 28
    const side = breakName(first0.caption, charsFor(room - countGuess.length * SUB_CHAR_W - 12, SUB_CHAR_W + 0.4))
    const line2 = side.length > 1
    const headLines = line2 ? breakName(first0.caption, charsFor(room, SUB_CHAR_W + 0.4)) : side
    const headH = Math.max(STACK_HEAD_H, 12 + headLines.length * SUB_LH + (line2 ? SUB_LH : 0) + 2)
    let y = headH + (table ? TABLE_HEAD_H : 0)
    for (const r of run) {
      const nl = lines(r.title, nameChars(nameW, true))
      const sub = table ? '' : r.sub
      const subN = sub ? breakName(sub, subChars(w, true)).length : 0
      const cellLines = table ? [r.kindLabel ?? '', r.project ?? '', r.resourceGroup ?? ''].map((c, ci) => (c ? breakName(c, charsFor(w * TABLE_SHARES[ci + 1] - 8, SUB_CHAR_W)) : [''])) : undefined
      const cellH = cellLines ? Math.max(...cellLines.map(c => c.length)) * SUB_LH : 0
      const h = ROW_PAD_Y * 2 + Math.max(DISC - 6, nl.length * NAME_LH + subN * SUB_LH + (r.alsoVia ? SUB_LH : 0) + (r.review ? SUB_LH : 0), cellH + (r.review ? SUB_LH : 0))
      rows.push({ path: r.path, y, h, nameLines: nl, sub, subLines: sub ? breakName(sub, subChars(w, true)) : [], alsoVia: r.alsoVia, review: r.review, cells: cellLines })
      y += h
    }
    const first = run[0]
    const review = run.some(r => r.review)
    const u: StackUnit = { ...base(`u${seq++}`, col, w), h: y, sh: y, tail: first.path, type: 'stack', items: run, rows, headCaption: first.caption, headLines, headH, countLine2: line2, linkKind: first.linkKind, review, countText: '', table, more: null, find: null }
    return u
  }

  function finishStack(u: StackUnit): void {
    let y = u.rows.length ? u.rows[u.rows.length - 1].y + u.rows[u.rows.length - 1].h : u.headH
    if (u.find) { u.find.y = y; y += FIND_H }
    if (u.more) { u.more.y = y; y += MORE_H }
    u.h = y; u.sh = y
  }

  const roots = build(null)
  for (const u of units) if (u.type === 'stack') finishStack(u)

  // top-down: a parent level with its first child, siblings one gap apart
  const place = (u: Unit, y: number, depth: number): void => {
    u.y = y
    let cy = y
    const gap = depth === 0 ? ROOT_SIBLING_GAP : SIBLING_GAP
    u.kids.forEach((k, idx) => { if (idx > 0) cy += gap; place(k, cy, depth + 1); cy += k.sh })
    u.sh = Math.max(u.h, u.kids.length ? cy - y : 0)
  }
  let ry = PAD
  for (const r of roots) { place(r, ry, 0); ry += r.sh + ROOT_SIBLING_GAP }

  // wires: one neutral trunk per parent, each child leaves it in its own line style
  const wires: Wire[] = []
  const junctions: Junction[] = []
  const walk = (u: Unit): void => {
    if (u.kids.length) {
      const x1 = u.x + u.w
      const y1 = u.y + PORT
      const bx = x1 + Math.min(18, gutter / 2)
      const last = u.kids[u.kids.length - 1]
      const ly = last.y + PORT
      if (u.kids.length > 1 || ly - y1 > 1) wires.push({ d: `M${x1},${y1} H${bx} V${ly - (ly - y1 > 1 ? 8 : 0)}`, kind: 'stem', to: u.kids.map(k => k.tail), stem: true })
      for (const k of u.kids) {
        const y2 = k.y + PORT
        const kind = wireKind(k)
        const d = y2 - y1 < 1 ? (u.kids.length === 1 ? `M${x1},${y1} H${k.x}` : `M${bx},${y2} H${k.x}`) : `M${bx},${y2 - 8} Q${bx},${y2} ${bx + 8},${y2} H${k.x}`
        wires.push({ d, kind, to: [headPath(k)], stem: false })
        walk(k)
      }
    }
  }
  const headPath = (u: Unit): string => (u.type === 'pair' ? u.a.path : u.type === 'stack' ? u.items[0].path : u.type === 'card' ? u.item.path : u.type === 'note' ? u.item.path : u.parent)
  const wireKind = (u: Unit): string => (u.type === 'card' ? u.item.linkKind : u.type === 'pair' ? u.a.linkKind : u.type === 'stack' ? u.linkKind : 'named')
  roots.forEach(walk)
  for (const u of units) {
    if (u.type === 'card' && u.item.childCount > 0) junctions.push({ path: u.item.path, x: u.x + u.w, y: u.y + PORT, open: u.item.open, count: u.item.open ? null : u.item.countText ?? null })
    if (u.type === 'pair' && u.b.childCount > 0) junctions.push({ path: u.b.path, x: u.x + u.w, y: u.y + PORT, open: u.b.open, count: u.b.open ? null : u.b.countText ?? null })
  }
  const height = Math.max(...units.map(u => u.y + u.h), 0) + PAD
  return { columns, roots, units, unitOf, wires, junctions, width: Math.max(o.width, totalW), height, gutter }
}

/** The kind of lane each column heads: Okta side (person, Okta group), OPA side, or none (a plain list of people on the OPA group in "Who can reach it"). */
export const sideOf = (k: MapKind, dir: 'out' | 'in'): 'okta' | 'opa' | 'none' => (k === 'okta_group' ? 'okta' : k === 'user' ? (dir === 'in' ? 'none' : 'okta') : 'opa')

/** "214 servers", "7 people": the stack's own noun, from what its rows are. */
/** The footer of a stack: the button and, to its right, how many are not drawn. In a lane too narrow for both, or when the button already says "Show all N", only the button. */
export function moreFooter(w: number, label: string, remaining: number): { label: string; right: string | null } {
  const right = /^Show all/.test(label) ? null : `${remaining.toLocaleString()} not drawn yet`
  const need = (label.length + (right?.length ?? 0)) * SUB_CHAR_W + CARD_PAD_X * 2 + 24
  return { label, right: right && need <= w ? right : null }
}

export function stackNoun(it: LaneItem, n: number): string {
  const k = it.kind
  if (k && k !== 'resource') return plural(n, { user: 'person', okta_group: 'Okta group', group: 'OPA group', policy: 'policy', resource: 'item' }[k], KIND_PLURAL[k])
  const word = (it.kindLabel ?? 'item').toLowerCase()
  return plural(n, word, word.endsWith('y') ? `${word.slice(0, -1)}ies` : `${word}s`)
}

/** True when a name was really shortened (a middle ellipsis the name does not have itself): only then is the tooltip needed. */
export const wasCut = (lines: string[], label: string): boolean => !label.includes('…') && lines.some(l => l.includes('…'))
