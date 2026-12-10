import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { Minus, Plus, Maximize2 } from 'lucide-react'
import type { MapDir, MapKind, MapNode } from '../../types/accessMap'
import { EXPORT_ROW_H, COLUMN_HEADS, containerColumns, HEADER_H, JUNCTION_DX, LABEL_CHARS, PAD_TOP, captionChars, COL_W, columnsFor, gapFor, layoutTree, offsetFor, linkPath, seamPosition, type LayoutResult } from '../../utils/accessMapLayout'
import { FIND_IN_GROUP_MIN, findPath, type MapTree, type VisibleItem } from '../../utils/accessMapTree'
import { childCountText, nodeSentence, plural } from '../../utils/accessMapText'
import { usePanZoom, MIN_ZOOM, MAX_ZOOM } from './usePanZoom'
import { iconFor } from './mapIcons'

// The Access map's drawing (5.62.0): one hand-written <svg> (ADR: no graph library), classes and tokens only. The tree semantics live in a
// visually hidden HTML tree that holds the roles and the focus (the robust option of the ADR's screen-reader fallback); the SVG mirrors it.

const R = 15            // half the node disc
const TIP_LINE = 44     // characters per tip line

const trunc = (s: string, n: number) => (s.length > n ? `${s.slice(0, n - 1)}…` : s)

function wrap(text: string, width: number): string[] {
  const words = text.split(/\s+/)
  const lines: string[] = []
  let cur = ''
  for (const w of words) {
    if ((cur + ' ' + w).trim().length > width && cur) { lines.push(cur); cur = w } else cur = (cur + ' ' + w).trim()
  }
  if (cur) lines.push(cur)
  return lines
}

export interface CanvasProps {
  tree: MapTree
  items: VisibleItem[]
  dir: MapDir
  hasOkta: boolean
  rootKind: MapKind
  selectedPath: string | null
  focusPath: string | null
  /** "Opens at 100% centred on the root" on a phone and when fitting would shrink the text below the floor. */
  phone: boolean
  onFocusPath: (path: string) => void
  onSelect: (path: string) => void
  onToggle: (path: string) => void
  onLoadMore: (parent: string) => void
  onFindInGroup: (parent: string) => void
  onAnnounce: (text: string) => void
  /** Bumped by the owner of the map to re-fit (a new root, or the Fit button). */
  fitSignal: number
  /** For the exported image: no pan/zoom chrome, and the whole map at 100%. */
  forExport?: boolean
  idPrefix?: string
}

export function MapCanvas(p: CanvasProps) {
  const { tree, items, dir, hasOkta, rootKind, selectedPath, focusPath } = p
  const host = useRef<HTMLDivElement>(null)
  const treeRef = useRef<HTMLUListElement>(null)
  const [width, setWidth] = useState(900)
  const [tipPath, setTipPath] = useState<string | null>(null)
  const [treeFocused, setTreeFocused] = useState(false)
  const { columns, layout, nodeItems } = useMemo(() => {
    const rootContainer = dir === 'out' ? tree.nodes[tree.rootPath]?.node.container : undefined
    const cc = rootContainer ? containerColumns(rootContainer) : null
    const base = columnsFor(dir, rootKind, hasOkta)
    const cols = cc ? { kinds: cc.heads.map(() => 'resource' as MapKind), index: base.index, heads: cc.heads } : { ...base, heads: base.kinds.map(k => COLUMN_HEADS[dir][k]) }
    const colOf = (n: MapNode): number => (cc ? cc.of(n) : cols.index[n.kind])
    const li = items.filter(it => it.type !== 'find').map(it => ({ path: it.path, parent: it.type === 'node' ? it.v.parent : it.parent, column: it.type === 'node' ? colOf(it.v.node) : it.type === 'note' ? cols.index.user : childColumn(items, it, colOf) }))
    const extra = items.some(it => (it.type === 'more' && (tree.nodes[it.parent]?.total ?? 0) > FIND_IN_GROUP_MIN) || it.type === 'note') ? 170 : 0
    const ncols = Math.max(cols.kinds.length, ...li.map(i => i.column + 1))
    return { columns: cols, layout: (() => { const gap = p.forExport ? COL_W : gapFor(ncols, width, extra); return layoutTree(li, cols.kinds.length, extra, gap, p.forExport ? 0 : offsetFor(ncols, width, gap, extra), p.forExport ? EXPORT_ROW_H : undefined, !p.forExport) })(), nodeItems: items }
  }, [items, dir, rootKind, hasOkta, tree.nodes, tree.rootPath, width, p.forExport])
  const pz = usePanZoom({ min: MIN_ZOOM, max: MAX_ZOOM })

  useLayoutEffect(() => {
    const el = host.current
    if (!el) return
    const measure = () => setWidth(el.clientWidth || 900)
    measure()
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    return () => ro.disconnect()
  }, [])

  const height = p.forExport ? layout.height : Math.max(360, Math.min(layout.height * Math.max(pz.k, 0.6) + 8, 1200))

  // The map opens at 100% (text is never below 12 px at the default zoom), centred on the root; Fit is a button.
  useEffect(() => {
    if (p.forExport) return
    const root = layout.pos[tree.rootPath]
    const ty = Math.min(0, Math.max(height - layout.height, height / 2 - (root?.y ?? height / 2)))
    pz.set(1, p.phone ? 112 - (root?.x ?? 0) : 0, ty)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tree.rootPath, p.fitSignal, p.phone])

  const visible = useMemo(() => {
    const m = new Map<string, VisibleItem>()
    for (const it of nodeItems) m.set(it.path, it)
    return m
  }, [nodeItems])

  // keep the focused node in view
  useEffect(() => {
    if (p.forExport || !focusPath) return
    const at = layout.pos[focusPath]
    if (!at) return
    const sx = at.x * pz.k + pz.tx
    const sy = at.y * pz.k + pz.ty
    let dx = 0, dy = 0
    if (sx < 90) dx = 90 - sx
    else if (sx > width - 130) dx = width - 130 - sx
    if (sy < PAD_TOP + HEADER_H) dy = PAD_TOP + HEADER_H - sy
    else if (sy > height - 60) dy = height - 60 - sy
    if (dx || dy) pz.set(pz.k, pz.tx + dx, pz.ty + dy)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusPath])

  // roving focus: the focused tree item holds the real focus
  useEffect(() => {
    if (!focusPath || p.forExport) return
    const li = treeRef.current?.querySelector<HTMLElement>(`[data-path="${CSS.escape(focusPath)}"]`)
    if (li && document.activeElement !== li && treeRef.current?.contains(document.activeElement)) li.focus()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusPath])

  const navItems = useMemo(() => items.filter(it => it.type !== 'note'), [items])
  const orderIndex = useMemo(() => new Map(navItems.map((it, i) => [it.path, i])), [navItems])
  const seamX = useMemo(() => seamPosition(columns.kinds, hasOkta, layout.gap, layout.left), [columns, hasOkta, layout.gap, layout.left])
  const dimmedFor = tree.find?.text ?? null

  const onKeyDown = useCallback((e: React.KeyboardEvent) => {
    if (!focusPath) return
    const i = orderIndex.get(focusPath) ?? 0
    const it = navItems[i]
    const go = (j: number) => { const t = navItems[Math.max(0, Math.min(navItems.length - 1, j))]; if (t) p.onFocusPath(t.path) }
    let handled = true
    switch (e.key) {
      case 'ArrowDown': go(i + 1); break
      case 'ArrowUp': go(i - 1); break
      case 'Home': go(0); break
      case 'End': go(navItems.length - 1); break
      case 'ArrowRight':
        if (it?.type === 'node') {
          if (it.v.node.child_count > 0 && !it.v.open) p.onToggle(it.path)
          else if (it.v.open && it.v.childPaths.length) p.onFocusPath(it.v.childPaths[0])
        }
        break
      case 'ArrowLeft':
        if (it?.type === 'node') {
          if (it.v.open && it.v.childPaths.length) p.onToggle(it.path)
          else if (it.v.parent) p.onFocusPath(it.v.parent)
        } else if (it?.type === 'more' || it?.type === 'find') p.onFocusPath(it.parent)
        break
      case 'Enter': case ' ':
        if (it?.type === 'more') p.onLoadMore(it.parent)
        else if (it?.type === 'find') p.onFindInGroup(it.parent)
        else if (it?.type === 'node') p.onSelect(it.path)
        break
      case '+': case '=': pz.zoomBy(1.2); break
      case '-': case '_': pz.zoomBy(1 / 1.2); break
      case '0': pz.set(1, 0, 0); p.onAnnounce('Zoom 100%'); break
      default:
        handled = false
        if (e.key.length === 1 && /\S/.test(e.key) && !e.ctrlKey && !e.metaKey && !e.altKey) {
          typeahead.current = { text: (typeahead.current.text + e.key.toLowerCase()).slice(-12), at: Date.now() }
          const prefix = typeahead.current.text
          const names = navItems.map(x => (x.type === 'node' ? x.v.node.label.toLowerCase() : ''))
          const from = names[i]?.startsWith(prefix) ? i : i + 1
          const found = [...names.slice(from), ...names.slice(0, from)].findIndex(n => n.startsWith(prefix))
          if (found >= 0) { go((from + found) % names.length); handled = true }
        }
    }
    if (handled) e.preventDefault()
  }, [focusPath, navItems, orderIndex, p, pz])
  const typeahead = useRef({ text: '', at: 0 })
  useEffect(() => {
    const id = setInterval(() => { if (Date.now() - typeahead.current.at > 700) typeahead.current.text = '' }, 400)
    return () => clearInterval(id)
  }, [])

  // Escape hides the tip without moving focus or the pointer (WCAG 1.4.13); it comes back for the next item
  const [tipDismissed, setTipDismissed] = useState<string | null>(null)
  const wanted = tipPath ?? (treeFocused ? focusPath : null)
  const shownTip = wanted && wanted !== tipDismissed ? wanted : null
  useEffect(() => {
    if (!shownTip) return
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') setTipDismissed(shownTip) }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [shownTip])
  useEffect(() => { if (tipDismissed && wanted !== tipDismissed) setTipDismissed(null) }, [wanted, tipDismissed])       // the link's reason shows for the focused item too, not only under the pointer
  const tipFor = shownTip ? layout.pos[shownTip] : null
  const tipNode = shownTip ? (visible.get(shownTip) as Extract<VisibleItem, { type: 'node' }> | undefined) : undefined

  return (
    <div ref={host} className="amap-canvas" data-testid="map-canvas">
      <svg
        ref={pz.svgRef}
        className={`amap-svg ${pz.panning ? 'is-panning' : ''}`}
        width={width}
        height={height}
        viewBox={`0 0 ${width} ${height}`}
        role="img"
        aria-label="Access map drawing. The tree below it and the List view carry the same paths."
        {...pz.handlers}
      >
        <g data-testid="map-pan" transform={`translate(${pz.tx} ${pz.ty}) scale(${pz.k})`}>
          {seamX !== null && (
            <g>
              <line className="amap-seam" x1={seamX} x2={seamX} y1={PAD_TOP - 6} y2={layout.height - 12} />
              <text className="amap-seamt" x={seamX - 8} y={PAD_TOP + 6} textAnchor="end">{seamLabel(columns.kinds, true)}</text>
              <text className="amap-seamt" x={seamX + 8} y={PAD_TOP + 6}>{seamLabel(columns.kinds, false)}</text>
            </g>
          )}
          {layout.links.map(l => <Link key={`${l.from}->${l.to}`} full={!!p.forExport} layout={layout} from={l.from} to={l.to} visible={visible} tree={tree} tipPath={tipPath} setTip={setTipPath} />)}
          {nodeItems.map(it => it.type === 'note' ? <NoteMark key={it.path} it={it} layout={layout} /> : it.type === 'node'
            ? <NodeMark key={it.path} full={!!p.forExport} it={it} layout={layout} tree={tree} dir={dir} hasOkta={hasOkta} selected={selectedPath === it.path} focused={treeFocused && focusPath === it.path && !p.forExport}
                onSelect={p.onSelect} onToggle={p.onToggle} setTip={setTipPath} dimmed={!!tree.find && !tree.find.paths.has(it.path)} hit={!!tree.find?.hits.has(it.path)} />
            : it.type === 'find' ? null
            : <MoreMark key={it.path} it={it} layout={layout} focused={treeFocused && focusPath === it.path && !p.forExport} findFocused={treeFocused && focusPath === findPath(it.parent)}
                onLoadMore={p.onLoadMore} onFindInGroup={p.onFindInGroup} tree={tree} />)}
          {tipFor && tipNode?.type === 'node' && !p.forExport && (
            <Tip x={tipFor.x} y={tipFor.y} below={tipFor.y * pz.k + pz.ty < 150} view={{ k: pz.k, tx: pz.tx, width }} name={tipNode.v.node.label}
              grants={tipNode.v.node.link?.kind === 'grant' ? grantsOf(tipNode.v.node.link.caption) : null} text={tipNode.v.node.link ? linkText(tipNode.v.node.link) : null} />
          )}
        </g>
        {/* pinned column headings: they follow the pan sideways only */}
        <g aria-hidden="true">
          <rect className="amap-headbg" x={0} y={0} width={width} height={HEADER_H} />
          <line className="amap-headrule" x1={0} x2={width} y1={HEADER_H} y2={HEADER_H} />
          {columns.heads.map((h, i) => <text key={`${h}-${i}`} className="amap-colh" x={(layout.columnX[i] ?? 0) * pz.k + pz.tx} y={HEADER_H / 2 + 4} textAnchor="middle">{h}</text>)}
        </g>
      </svg>
      {!p.forExport && (
        <div className="amap-zoom" role="group" aria-label="Zoom">
          <button type="button" aria-label="Zoom out" onClick={() => pz.zoomBy(1 / 1.2)}><Minus size={14} aria-hidden="true" /></button>
          <span aria-live="off" data-testid="map-zoom">{Math.round(pz.k * 100)}%</span>
          <button type="button" aria-label="Zoom in" onClick={() => pz.zoomBy(1.2)}><Plus size={14} aria-hidden="true" /></button>
          <button type="button" aria-label="Fit the map to the screen" onClick={() => { const k = Math.min(1, (width - 16) / layout.width); pz.set(Math.max(k, MIN_ZOOM), 0, 0); p.onAnnounce('Map fitted to the screen') }}><Maximize2 size={14} aria-hidden="true" /></button>
        </div>
      )}
      {/* the tree: real elements with roles, one tab stop, the focus lives here; the drawing above mirrors it */}
      <ul ref={treeRef} role="tree" aria-label="Access map tree. The List view has the same paths." className="sr-only" onKeyDown={onKeyDown} onFocus={() => setTreeFocused(true)} onBlur={e => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setTreeFocused(false) }} data-testid="map-tree">
        {navItems.map(it => {
          const focused = (focusPath ?? tree.rootPath) === it.path
          if (it.type === 'more') {
            return (
              <li key={it.path} id={`${p.idPrefix ?? 'amap'}-${it.path}`} data-path={it.path} role="treeitem" aria-level={it.depth} aria-posinset={it.posInSet} aria-setsize={it.setSize} tabIndex={focused ? 0 : -1}
                onFocus={() => p.onFocusPath(it.path)} aria-label={`Show more. ${it.remaining.toLocaleString()} more. Press Enter to load the next page. Level ${it.depth}, ${it.posInSet} of ${it.setSize}.`}>
                Show more
              </li>
            )
          }
          if (it.type === 'find') {
            return (
              <li key={it.path} id={`${p.idPrefix ?? 'amap'}-${it.path}`} data-path={it.path} role="treeitem" aria-level={it.depth} aria-posinset={it.posInSet} aria-setsize={it.setSize} tabIndex={focused ? 0 : -1}
                onFocus={() => p.onFocusPath(it.path)} aria-label={`Find in this group. The map never draws all of them. Press Enter to search. Level ${it.depth}, ${it.posInSet} of ${it.setSize}.`}>
                Find in this group
              </li>
            )
          }
          const v = it.v
          return (
            <li key={it.path} id={`${p.idPrefix ?? 'amap'}-${it.path}`} data-path={it.path} role="treeitem" aria-level={it.depth} aria-posinset={it.posInSet} aria-setsize={it.setSize}
              aria-expanded={v.node.child_count > 0 ? v.open : undefined} aria-selected={selectedPath === it.path} tabIndex={focused ? 0 : -1}
              onFocus={() => p.onFocusPath(it.path)}
              aria-label={nodeSentence(v.node, { dir, hasOkta, level: it.depth, pos: it.posInSet, size: it.setSize, open: v.open, dimmedFor: tree.find && !tree.find.paths.has(it.path) ? dimmedFor : null }) + (v.inOktaOnly ? ` ${v.inOktaOnly.toLocaleString()} in Okta only, not in OPA: not members of the OPA group, so no path through it.` : '')}>
              {v.node.label}
            </li>
          )
        })}
      </ul>
    </div>
  )
}

/** "ssh: admin" is how the map words a grant on its edge; the tip says "Grants:" once, so a leading "<kind>:" is dropped. */
const grantsOf = (caption: string): string => caption.replace(/^[A-Za-z ]{2,24}:\s*/, '')
/** What the tip says about the link: for a grant nothing beyond "Grants:" unless the reason adds something; otherwise the caption and the reason, each once. */
function linkText(l: NonNullable<MapNode['link']>): string | null {
  const low = l.reason.toLowerCase()
  if (l.kind === 'grant') return low.includes(grantsOf(l.caption).toLowerCase()) ? null : l.reason
  return low.includes(l.caption.toLowerCase()) ? l.reason : `${l.caption}. ${l.reason}`
}

function childColumn(items: VisibleItem[], more: Extract<VisibleItem, { type: 'more' | 'note' | 'find' }>, colOf: (n: MapNode) => number): number {
  const sib = items.filter(i => i.type === 'node' && i.v.parent === more.parent)
  const last = sib[sib.length - 1]
  if (last && last.type === 'node') return colOf(last.v.node)
  const par = items.find(i => i.type === 'node' && i.path === more.parent)
  return (par && par.type === 'node' ? colOf(par.v.node) : 0) + 1
}

function seamLabel(kinds: MapKind[], left: boolean): string {
  const leftIsOkta = kinds[0] === 'user' || kinds[0] === 'okta_group'
  return (left ? leftIsOkta : !leftIsOkta) ? 'Okta' : 'OPA'
}

function Link({ full, layout, from, to, visible, tree, tipPath, setTip }: { full: boolean; layout: LayoutResult; from: string; to: string; visible: Map<string, VisibleItem>; tree: MapTree; tipPath: string | null; setTip: (p: string | null) => void }) {
  const a = layout.pos[from]
  const b = layout.pos[to]
  const child = visible.get(to)
  if (!a || !b) return null
  const jx = a.x + JUNCTION_DX
  const link = child?.type === 'node' ? child.v.node.link : null
  const kind = link?.kind ?? 'named'
  const review = !!link?.review
  const dim = !!tree.find && !tree.find.paths.has(to)
  const on = !!tree.find?.paths.has(to)
  const x2 = b.x - R - 2
  // an inactive policy's link says just "inactive" on the drawing (the node under it says "Policy, inactive"); "grants nothing" is in the tip and the details
  const shownCaption = link?.kind === 'policy_inactive' ? 'inactive' : link?.caption ?? ''
  return (
    <g className={dim ? 'amap-dim' : undefined} onMouseEnter={() => child?.type === 'node' && setTip(to)} onMouseLeave={() => tipPath === to && setTip(null)}>
      <path d={`M${a.x + R},${a.y} L${jx},${a.y}`} className="amap-lk k-stem" />
      <path d={linkPath(jx, a.y, x2, b.y)} className={`amap-lk k-${kind} ${link?.matched_by_name ? 'is-match' : ''} ${on ? 'is-on' : ''}`} />
      {link?.caption && wrapLines(shownCaption, captionChars(layout.gap), full ? 3 : 2).map((l, i, all) => <text key={i} className={`amap-cap ${review ? 'is-review' : ''}`} x={x2 - 4} y={b.y - 9 - 14 * (all.length - 1 - i)} textAnchor="end">{l}{i === 0 && !full && <title>{link.caption}</title>}</text>)}
    </g>
  )
}

function NodeMark({ full, it, layout, tree, dir, hasOkta, selected, focused, onSelect, onToggle, setTip, dimmed, hit }: {
  full: boolean
  it: Extract<VisibleItem, { type: 'node' }>; layout: LayoutResult; tree: MapTree; dir: MapDir; hasOkta: boolean; selected: boolean; focused: boolean
  onSelect: (p: string) => void; onToggle: (p: string) => void; setTip: (p: string | null) => void; dimmed: boolean; hit: boolean
}) {
  const v = it.v
  const n = v.node
  const at = layout.pos[it.path]
  if (!at) return null
  const Icon = iconFor(n)
  const isRoot = it.path === tree.rootPath
  const review = !!n.link?.review || (n.flags ?? []).includes('okta_inactive')
  const round = n.side !== 'opa'
  const hasKids = n.child_count > 0
  const jx = at.x + JUNCTION_DX
  // an exported image cannot be hovered: the whole name is written, over up to three lines, and the rows are taller to hold them
  const labelLines = full ? wrapLines(n.label, LABEL_CHARS, 3) : [n.label]
  const subY = at.y + 44 + (full ? 14 * (labelLines.length - 1) : 0)
  const cls = ['amap-nd', isRoot ? 'is-root' : '', review ? 'is-review' : '', selected ? 'is-sel' : '', focused ? 'is-focus' : '', hit ? 'is-hit' : ''].filter(Boolean).join(' ')
  return (
    <g className={dimmed ? 'amap-dim' : undefined}>
      <g className={cls} data-testid={`node-${n.key}`} data-path={it.path} onClick={() => onSelect(it.path)} onMouseEnter={() => n.link && setTip(it.path)} onMouseLeave={() => setTip(null)}>
        <rect x={at.x - 38} y={at.y - 22} width={76} height={74} fill="transparent" />
        {round
          ? <circle className="disc" cx={at.x} cy={at.y} r={R} />
          : <rect className="disc" x={at.x - R} y={at.y - R} width={R * 2} height={R * 2} rx={7} />}
        <Icon className="gl" x={at.x - 8} y={at.y - 8} width={16} height={16} strokeWidth={2} aria-hidden="true" />
        {focused && (round ? <circle className="ring" cx={at.x} cy={at.y} r={R + 4} /> : <rect className="ring" x={at.x - R - 4} y={at.y - R - 4} width={R * 2 + 8} height={R * 2 + 8} rx={10} />)}
        {full
          ? labelLines.map((l, i) => <text key={i} className="lab" x={at.x} y={at.y + 28 + 14 * i} textAnchor="middle">{l}</text>)
          : <text className="lab" x={at.x} y={at.y + 28} textAnchor="middle">{trunc(n.label, LABEL_CHARS)}<title>{n.label}</title></text>}
        <text className={`sub ${review ? 'is-review' : ''}`} x={at.x} y={subY} textAnchor="middle">{full ? subText(n) : trunc(subText(n), 34)}</text>
        {n.also_via ? <text className="also" x={at.x} y={subY + 15} textAnchor="middle">Also via {plural(n.also_via, 'more path', 'more paths')}</text> : null}
      </g>
      {hasKids && (
        <g className={`amap-jn ${v.open ? '' : 'is-closed'}`} data-testid={`junction-${n.key}`} onClick={e => { e.stopPropagation(); onToggle(it.path) }}>
          <circle className="hit" cx={jx} cy={at.y} r={22} />
          <circle className="dot" cx={jx} cy={at.y} r={8.5} />
          <path d={v.open ? `M${jx - 4},${at.y} h8` : `M${jx - 4},${at.y} h8 M${jx},${at.y - 4} v8`} />
          {!v.open && <text className="amap-jn-count" x={jx + 14} y={at.y + 4}>{childCountText(dir, n, hasOkta)}</text>}
        </g>
      )}
      {v.loading && <text className="amap-jn-count" x={jx + 14} y={at.y + 4}>Loading…</text>}
    </g>
  )
}

function subText(n: MapNode): string {
  if (n.link?.kind === 'in_okta_only') return 'Not in the OPA group'
  if (n.link?.kind === 'push_error') return `${n.sub}, push error`
  return n.sub
}

function NoteMark({ it, layout }: { it: Extract<VisibleItem, { type: 'note' }>; layout: LayoutResult }) {
  const at = layout.pos[it.path]
  if (!at) return null
  return (
    <g className="amap-more is-note" data-testid="in-okta-only-note">
      <rect x={at.x - 100} y={at.y - 14} width={200} height={28} rx={14} />
      <text className="is-review" x={at.x} y={at.y + 4} textAnchor="middle">{it.count.toLocaleString()} in Okta only, not in OPA</text>
      <text className="sub" x={at.x + 100} y={at.y + 31} textAnchor="end">Not members of the OPA group, so no path through it.</text>
    </g>
  )
}

function MoreMark({ it, layout, focused, findFocused, onLoadMore, onFindInGroup, tree }: { it: Extract<VisibleItem, { type: 'more' }>; layout: LayoutResult; focused: boolean; findFocused: boolean; onLoadMore: (p: string) => void; onFindInGroup: (p: string) => void; tree: MapTree }) {
  const at = layout.pos[it.path]
  if (!at) return null
  const label = it.remaining <= 25 ? `${it.remaining.toLocaleString()} more` : 'Show 25 more'
  const parent = tree.nodes[it.parent]
  return (
    <g>
      <g className={`amap-more ${focused ? 'is-focus' : ''}`} data-testid={`more-${it.parent}`} onClick={() => onLoadMore(it.parent)}>
        <rect x={at.x - 74} y={at.y - 14} width={148} height={28} rx={14} />
        <text x={at.x} y={at.y + 4} textAnchor="middle">{label}</text>
        <text className="sub" x={at.x} y={at.y + 31} textAnchor="middle">{it.remaining.toLocaleString()} not drawn yet</text>
      </g>
      {parent && parent.total > FIND_IN_GROUP_MIN && (
        <g className={`amap-more ${findFocused ? 'is-focus' : ''}`} data-testid={`find-in-${it.parent}`} onClick={() => onFindInGroup(it.parent)}>
          <rect x={at.x + 84} y={at.y - 14} width={150} height={28} rx={14} />
          <text x={at.x + 159} y={at.y + 4} textAnchor="middle">Find in this group</text>
        </g>
      )}
    </g>
  )
}

function Tip({ x, y, name, grants, text, below, view }: { x: number; y: number; name: string; grants: string | null; text: string | null; below?: boolean; view?: { k: number; tx: number; width: number } }) {
  // the full name, then one line for what the link grants (or why it exists); every line wraps so a long name never runs off the tip
  const lines = [...breakLong(name, TIP_LINE), ...(grants ? wrap(`Grants: ${grants}`, TIP_LINE) : []), ...(text ? wrap(text, TIP_LINE) : [])]
  const nameCount = breakLong(name, TIP_LINE).length
  const w = Math.min(Math.max(1, ...lines.map(l => l.length)) * 6.6 + 24, 340)
  const h = 12 + lines.length * 16
  // starts just left of the node's centre and runs right, so it does not sit on the node's own edge label (which ends left of the disc)
  let tx = x - 20
  if (view) { const lo = (8 - view.tx) / view.k; const hi = (view.width - 8 - view.tx) / view.k - w; tx = Math.max(lo, Math.min(hi, tx)) }       // on screen even on a phone
  const ax = Math.max(tx + 10, Math.min(tx + w - 10, x))
  // above the node; below its labels when there is no room above (the first row sits under the pinned column headings)
  const ty = below ? y + 66 : y - R - 18 - h
  return (
    <g className="amap-tip" pointerEvents="none" aria-hidden="true" data-testid="map-tip">
      <rect x={tx} y={ty} width={w} height={h} rx={6} />
      <path d={below ? `M${ax - 6},${ty} L${ax},${ty - 7} L${ax + 6},${ty}` : `M${ax - 6},${ty + h} L${ax},${ty + h + 7} L${ax + 6},${ty + h}`} />
      {lines.map((l, i) => <text key={i} className={i < nameCount ? 't1' : ''} x={tx + 12} y={ty + 17 + 16 * i}>{l}</text>)}
    </g>
  )
}

/** Breaks a name with no spaces after _ - . and / so it wraps at word edges. */
/** Wraps at separators over at most `maxLines` lines; what does not fit on the last line is cut with an ellipsis. */
function wrapLines(text: string, width: number, maxLines: number): string[] {
  const lines = breakLong(text, width)
  if (lines.length <= maxLines) return lines.map(l => l.trimEnd())
  return [...lines.slice(0, maxLines - 1).map(l => l.trimEnd()), trunc(lines.slice(maxLines - 1).join(''), width)]
}

function breakLong(text: string, width: number): string[] {
  const parts = text.split(/(?<=[_\-./ ])/)
  const lines: string[] = []
  let cur = ''
  for (const part of parts) {
    if (cur && cur.length + part.length > width) { lines.push(cur); cur = '' }
    cur += part
    while (cur.length > width) { lines.push(cur.slice(0, width)); cur = cur.slice(width) }
  }
  if (cur) lines.push(cur)
  return lines
}
