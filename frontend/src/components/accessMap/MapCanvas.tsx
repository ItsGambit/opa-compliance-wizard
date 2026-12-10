import { useCallback, useEffect, useLayoutEffect, useMemo, useRef, useState } from 'react'
import { Minus, Plus, Maximize2, TriangleAlert, Search } from 'lucide-react'
import type { MapDir, MapKind, MapNode } from '../../types/accessMap'
import { COLUMN_HEADS, columnsFor, containerColumns } from '../../utils/accessMapLayout'
import { OUTLINE_MAX_WIDTH, CARD_PAD_X, CARD_PAD_Y, DISC, DISC_GAP, FIND_H, MORE_H, NAME_LH, PORT, SUB_LH, VIA_H, layoutLanes, sideOf, wasCut, moreFooter, TABLE_SHARES, stackNoun, breakName, NAME_CHAR_W, MAX_NAME_LINES, type CardUnit, type LaneItem, type LanesResult, type MoreUnit, type NoteUnit, type PairUnit, type StackUnit } from '../../utils/accessMapLanes'
import { findPath, type MapTree, type VisibleItem, type VNode } from '../../utils/accessMapTree'
import { childCountText, halfSub, laneCaption, nodeSentence, plural } from '../../utils/accessMapText'
import { usePanZoom, MIN_ZOOM, MAX_ZOOM } from './usePanZoom'
import { iconFor } from './mapIcons'

// The Access map's drawing (5.63.0, "lanes"): one hand-written <svg> (ADR: no graph library), classes and tokens only. Cards sit in one lane
// per kind; the layout is a pure function (utils/accessMapLanes.ts). The tree semantics live in a visually hidden HTML tree that holds the
// roles and the focus (the robust option of the ADR's screen-reader fallback); the SVG mirrors it. The drawing is at its real size: the
// svg is as wide as the measured canvas and nothing is stretched with a viewBox.

const TIP_LINE = 44     // characters per tip line
import { HEAD_H, foldLine, foldedOkta, laneItemsFor, reviewOf } from './laneItems'
const BAND_H = 18
const EXPORT_WIDTH = 1500

export interface CanvasProps {
  tree: MapTree
  items: VisibleItem[]
  dir: MapDir
  hasOkta: boolean
  rootKind: MapKind
  selectedPath: string | null
  focusPath: string | null
  /** A phone: the same tree drawn as an indented outline, one column wide. */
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
  const useWidth = p.forExport ? EXPORT_WIDTH : width
  // below about 900 px of map the same tree is an indented outline: full names, no panning, 44 px targets (it also reflows at 400% zoom, which a drawing cannot)
  const outline = !p.forExport && width < OUTLINE_MAX_WIDTH
  const fold = dir === 'in' && !!tree.nodes[tree.rootPath]?.node.container
  const folded = useMemo(() => (fold ? foldedOkta(items, tree) : new Set<string>()), [fold, items, tree])
  const { layout } = useMemo(() => {
    const rootContainer = dir === 'out' ? tree.nodes[tree.rootPath]?.node.container : undefined
    const cc = rootContainer ? containerColumns(rootContainer) : null
    const base = columnsFor(dir, rootKind, hasOkta)
    const keep = fold ? base.kinds.filter(k => k !== 'okta_group') : base.kinds
    const index = {} as Record<MapKind, number>
    keep.forEach((k, i) => { index[k] = i })
    const kinds: MapKind[] = cc ? cc.heads.map(() => 'resource' as MapKind) : keep
    const headsText = cc ? cc.heads : keep.map(k => COLUMN_HEADS[dir][k])
    const colOf = (n: MapNode): number => (cc ? cc.of(n) : index[n.kind] ?? base.index[n.kind])
    const li = laneItemsFor(items, tree, dir, hasOkta, colOf, fold)
    const sides = kinds.map(k => (cc ? 'opa' : sideOf(k, dir)))
    return { layout: layoutLanes(li, { width: useWidth, heads: headsText, sides, forExport: p.forExport }) }
  }, [items, dir, rootKind, hasOkta, tree, useWidth, p.forExport, fold])
  const pz = usePanZoom({ min: MIN_ZOOM, max: MAX_ZOOM })
  // sideways only: the page scrolls up and down, so the map never holds a vertical offset of its own
  const maxPan = Math.max(0, layout.width * pz.k - useWidth)
  const tx = p.forExport ? 0 : Math.min(0, Math.max(-maxPan, pz.tx))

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

  // a new start: back to 100%, left edge
  useEffect(() => {
    if (p.forExport) return
    pz.set(1, 0, 0)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [tree.rootPath, p.fitSignal])

  const height = p.forExport ? layout.height + HEAD_H : Math.max(240, layout.height * pz.k + 56)       // room under the last row for the zoom control

  const visible = useMemo(() => {
    const m = new Map<string, VisibleItem>()
    for (const it of items) m.set(it.path, it)
    return m
  }, [items])

  // keep the focused item in view: sideways by panning, up and down by the browser's own scroll
  useEffect(() => {
    if (p.forExport || !focusPath) return
    const u = layout.unitOf[focusPath]
    if (!u) return
    const sx = u.x * pz.k + tx
    let dx = 0
    if (sx < 8) dx = 8 - sx
    else if (sx + u.w * pz.k > width - 8) dx = Math.max(width - 8 - (sx + u.w * pz.k), 8 - sx)
    if (dx) pz.set(pz.k, tx + dx, 0)
    // The page only scrolls for a keyboard move, and only UP AND DOWN: scrollIntoView can also scroll the page sideways (it did, past the clipped
    // drawing), so the scroll is done by hand on the page's own scroller and never touches scrollLeft. Opening a map never moves the page.
    if (!treeRef.current?.contains(document.activeElement)) return
    const el = host.current?.querySelector<SVGGraphicsElement>(`[data-path="${CSS.escape(focusPath)}"]`)
    const scroller = host.current?.closest('main')
    if (el && scroller) {
      const r = el.getBoundingClientRect()
      const sr = scroller.getBoundingClientRect()
      const top = sr.top + 70
      const bottom = sr.bottom - Math.min(sr.height * 0.5, 360)
      if (r.top < top) scroller.scrollTop -= top - r.top
      else if (r.bottom > bottom) scroller.scrollTop += r.bottom - bottom
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusPath])

  // roving focus: the focused tree item holds the real focus
  useEffect(() => {
    if (!focusPath || p.forExport) return
    const li = treeRef.current?.querySelector<HTMLElement>(`[data-path="${CSS.escape(focusPath)}"]`)
    if (li && document.activeElement !== li && treeRef.current?.contains(document.activeElement)) li.focus()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [focusPath])

  const navItems = useMemo(() => items.filter((it): it is Exclude<VisibleItem, { type: 'note' }> => it.type !== 'note' && !folded.has(it.path)), [items, folded])
  const orderIndex = useMemo(() => new Map(navItems.map((it, i) => [it.path, i])), [navItems])
  const dimmedFor = tree.find?.text ?? null
  // the push an Okta group (folded into the OPA row) reports, said on the row itself, also on the phone outline
  const foldLines = useMemo(() => { const m = new Map<string, string>(); for (const f of folded) { const v = tree.nodes[f]; if (v?.parent) m.set(v.parent, foldLine(laneCaption(v.node.link))) } return m }, [folded, tree.nodes])
  // a folded Okta group is not a level of its own: the people under it sit one level under the OPA card
  const foldedAbove = (path: string): number => { let n = 0; let cur = tree.nodes[path]?.parent ?? null; while (cur) { if (folded.has(cur)) n += 1; cur = tree.nodes[cur]?.parent ?? null } return n }
  // phone outline: the path above the row you are on stays pinned at the top, so a deep row never loses where it sits
  const pinChain = useMemo(() => { const out: VNode[] = []; let cur: string | null = focusPath ?? selectedPath; while (cur) { const v: VNode | undefined = tree.nodes[cur]; if (!v) break; out.unshift(v); cur = v.parent } return out }, [tree.nodes, focusPath, selectedPath])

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
          else if (it.v.open && it.v.childPaths.length) { let k: string | undefined = it.v.childPaths[0]; while (k && folded.has(k)) k = tree.nodes[k]?.childPaths[0]; if (k) p.onFocusPath(k) }
        }
        break
      case 'ArrowLeft':
        if (it?.type === 'node') {
          if (it.v.open && it.v.childPaths.length) p.onToggle(it.path)
          else if (it.v.parent) { let k: string | null = it.v.parent; while (k && folded.has(k)) k = tree.nodes[k]?.parent ?? null; if (k) p.onFocusPath(k) }
        } else if (it?.type === 'more' || it?.type === 'find') { let k: string | null = it.parent; while (k && folded.has(k)) k = tree.nodes[k]?.parent ?? null; if (k) p.onFocusPath(k) }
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
  }, [focusPath, navItems, orderIndex, p, pz, folded, tree.nodes])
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
  useEffect(() => { if (tipDismissed && wanted !== tipDismissed) setTipDismissed(null) }, [wanted, tipDismissed])
  const tipUnit = shownTip ? layout.unitOf[shownTip] : null
  const tipNode = shownTip ? (visible.get(shownTip) as Extract<VisibleItem, { type: 'node' }> | undefined) : undefined

  const state = (path: string) => ({ selected: selectedPath === path, focused: treeFocused && focusPath === path && !p.forExport, hit: !!tree.find?.hits.has(path), dimmed: !!tree.find && !tree.find.paths.has(path) })
  const common = { tree, setTip: setTipPath, onSelect: p.onSelect, forExport: !!p.forExport, state }
  const oy = p.forExport ? HEAD_H : 0
  const headSvg = (
    <Heads layout={layout} k={p.forExport ? 1 : pz.k} tx={tx} width={useWidth} />
  )

  return (
    <div ref={host} className="amap-canvas" data-testid="map-canvas">
      {!outline && (<>
      {!p.forExport && <svg className="amap-heads" width={width} height={HEAD_H} aria-hidden="true" focusable="false">{headSvg}</svg>}
      <svg
        ref={pz.svgRef}
        className={`amap-svg ${pz.panning ? 'is-panning' : ''}`}
        width={useWidth}
        height={height}
        viewBox={`0 0 ${useWidth} ${height}`}
        role="img"
        aria-label="Access map drawing. The tree below it and the List view carry the same paths."
        {...pz.handlers}
      >
        <g data-testid="map-pan" transform={`translate(${tx} ${oy}) scale(${p.forExport ? 1 : pz.k})`}>
          <Bands layout={layout} />
          {layout.wires.map((w, i) => <Wire key={i} w={w} tree={tree} visible={visible} tipPath={tipPath} setTip={setTipPath} layout={layout} />)}
          {layout.units.map(u => (
            u.type === 'card' ? <CardMark key={u.id} u={u} {...common} isRoot={u.item.path === tree.rootPath} />
            : u.type === 'pair' ? <PairMark key={u.id} u={u} {...common} />
            : u.type === 'stack' ? <StackMark key={u.id} u={u} {...common} onLoadMore={p.onLoadMore} onFindInGroup={p.onFindInGroup} focusedMore={treeFocused && focusPath === `${u.more?.parent}>__more`} focusedFind={treeFocused && !!u.find && focusPath === findPath(u.find.parent)} />
            : u.type === 'more' ? <MoreMark key={u.id} u={u} onLoadMore={p.onLoadMore} onFindInGroup={p.onFindInGroup} focused={treeFocused && focusPath === `${u.parent}>__more`} findFocused={treeFocused && focusPath === findPath(u.parent)} />
            : <NoteMark key={u.id} u={u} />
          ))}
          {layout.junctions.map(j => <Junction key={j.path} j={j} node={tree.nodes[j.path]?.node} loading={!!tree.nodes[j.path]?.loading} onToggle={p.onToggle} />)}
          {tipUnit && tipNode?.type === 'node' && !p.forExport && (
            <Tip x={tipUnit.x} y={tipUnit.y} below={tipUnit.y * pz.k < 40} h={tipUnit.h} view={{ k: pz.k, tx, width }} name={tipNode.v.node.label}
              grants={tipNode.v.node.link?.kind === 'grant' ? grantsOf(tipNode.v.node.link.caption) : null} text={tipNode.v.node.link ? linkText(tipNode.v.node.link) : null} />
          )}
        </g>
        {p.forExport && <g aria-hidden="true">{headSvg}</g>}
      </svg>
      {!p.forExport && (
        <div className="amap-zoom" role="group" aria-label="Zoom">
          <button type="button" aria-label="Zoom out" onClick={() => pz.zoomBy(1 / 1.2)}><Minus size={14} aria-hidden="true" /></button>
          <span aria-live="off" data-testid="map-zoom">{Math.round(pz.k * 100)}%</span>
          <button type="button" aria-label="Zoom in" onClick={() => pz.zoomBy(1.2)}><Plus size={14} aria-hidden="true" /></button>
          <button type="button" aria-label="Fit the map to the screen" onClick={() => { const k = Math.min(1, (width - 16) / layout.width); pz.set(Math.max(k, MIN_ZOOM), 0, 0); p.onAnnounce('Map fitted to the screen') }}><Maximize2 size={14} aria-hidden="true" /></button>
        </div>
      )}
      </>)}
      {outline && pinChain.length > 1 && (
        <div className="amap-pin" aria-hidden="true" data-testid="map-pin">
          <span className="amap-pin-k">Inside</span> {pinChain.slice(0, -1).map(n => n.node.label).join(' › ')}
        </div>
      )}
      {/* the tree: real elements with roles, one tab stop, the focus lives here; the drawing above mirrors it */}
      <ul ref={treeRef} role="tree" aria-label="Access map tree. The List view has the same paths." className={outline ? 'amap-outline' : 'sr-only'} onKeyDown={onKeyDown} onFocus={() => setTreeFocused(true)} onBlur={e => { if (!e.currentTarget.contains(e.relatedTarget as Node | null)) setTreeFocused(false) }} data-testid="map-tree">
        {navItems.map(it => {
          const focused = (focusPath ?? tree.rootPath) === it.path
          if (it.type === 'more') {
            return (
              <li key={it.path} id={`${p.idPrefix ?? 'amap'}-${it.path}`} data-path={it.path} role="treeitem" aria-level={it.depth} aria-posinset={it.posInSet} aria-setsize={it.setSize} tabIndex={focused ? 0 : -1}
                onFocus={() => p.onFocusPath(it.path)} aria-label={`Show more. ${it.remaining.toLocaleString()} more. Press Enter to load the next page. Level ${it.depth}, ${it.posInSet} of ${it.setSize}.`}>
                {outline ? <button type="button" tabIndex={-1} className={`amap-ol-btn amap-ind-${Math.min(it.depth - 1, 4)}`} onClick={() => p.onLoadMore(it.parent)}>{it.remaining <= 25 ? `Show all ${it.remaining.toLocaleString()}` : 'Show 25 more'}<span>{it.remaining.toLocaleString()} not drawn yet</span></button> : 'Show more'}
              </li>
            )
          }
          if (it.type === 'find') {
            return (
              <li key={it.path} id={`${p.idPrefix ?? 'amap'}-${it.path}`} data-path={it.path} role="treeitem" aria-level={it.depth} aria-posinset={it.posInSet} aria-setsize={it.setSize} tabIndex={focused ? 0 : -1}
                onFocus={() => p.onFocusPath(it.path)} aria-label={`Find in this group. The map never draws all of them. Press Enter to search. Level ${it.depth}, ${it.posInSet} of ${it.setSize}.`}>
                {outline ? <button type="button" tabIndex={-1} className={`amap-ol-btn amap-ind-${Math.min(it.depth - 1, 4)}`} onClick={() => p.onFindInGroup(it.parent)}>Find in this group</button> : 'Find in this group'}
              </li>
            )
          }
          const v = it.v
          const pair = layout.unitOf[it.path]?.type === 'pair'
          const pairNote = pair ? ` One card with ${v.node.kind === 'okta_group' ? 'the OPA group' : 'the Okta group'} of the same name, joined by the push.` : ''
          return (
            <li key={it.path} id={`${p.idPrefix ?? 'amap'}-${it.path}`} data-path={it.path} role="treeitem" aria-level={it.depth - foldedAbove(it.path)} aria-posinset={it.posInSet} aria-setsize={it.setSize}
              aria-expanded={v.node.child_count > 0 ? v.open : undefined} aria-selected={selectedPath === it.path} tabIndex={focused ? 0 : -1}
              onFocus={() => p.onFocusPath(it.path)}
              aria-label={nodeSentence(v.node, { dir, hasOkta, level: it.depth - foldedAbove(it.path), pos: it.posInSet, size: it.setSize, open: v.open, dimmedFor: tree.find && !tree.find.paths.has(it.path) ? dimmedFor : null }) + pairNote + (v.inOktaOnly ? ` ${v.inOktaOnly.toLocaleString()} in Okta only, not in OPA: not members of the OPA group, so no path through it.` : '')}>
              {outline ? <OutlineRow extra={foldLines.get(it.path)} it={it} v={v} dir={dir} hasOkta={hasOkta} selected={selectedPath === it.path} dimmed={!!tree.find && !tree.find.paths.has(it.path)} focused={treeFocused && focusPath === it.path}
                onSelect={p.onSelect} onToggle={p.onToggle} /> : v.node.label}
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

// -- headings and the Okta | OPA bands ---------------------------------------------------------------------------------------------------

function Heads({ layout, k, tx, width }: { layout: LanesResult; k: number; tx: number; width: number }) {
  const cols = layout.columns
  // a band runs over each run of columns on one side; a column with no side (people on the OPA group) has none
  const runs: { side: 'okta' | 'opa'; from: number; to: number }[] = []
  cols.forEach((c, i) => { if (c.side === 'none') return; const r = runs[runs.length - 1]; if (r && r.side === c.side && r.to === i - 1) r.to = i; else runs.push({ side: c.side, from: i, to: i }) })
  const X = (v: number) => v * k + tx
  return (
    <>
      <rect className="amap-headbg" x={0} y={0} width={width} height={HEAD_H} />
      {runs.length > 1 || runs.some(r => r.side === 'okta') ? runs.map(r => (
        <g key={`${r.side}-${r.from}`}>
          <text className="amap-band" x={X(cols[r.from].x)} y={BAND_H - 5}>{r.side === 'okta' ? 'In Okta' : 'In OPA'}</text>
          <line className="amap-bandrule" x1={X(cols[r.from].x)} x2={X(cols[r.to].x + cols[r.to].w)} y1={BAND_H} y2={BAND_H} />
        </g>
      )) : null}
      {cols.map(c => <text key={c.index} className="amap-colh" x={X(c.x)} y={BAND_H + 20}>{c.head}</text>)}
      <line className="amap-headrule" x1={0} x2={width} y1={HEAD_H - 0.5} y2={HEAD_H - 0.5} />
    </>
  )
}

function Bands({ layout }: { layout: LanesResult }) {
  const okta = layout.columns.filter(c => c.side === 'okta')
  if (!okta.length || okta.length === layout.columns.length) return null
  const g = layout.gutter / 2
  const first = okta[0]
  const last = okta[okta.length - 1]
  const x = first.index === 0 ? 0 : first.x - g
  const x2 = last.x + last.w + g
  return <rect className="amap-tint" x={x} y={0} width={Math.max(0, x2 - x)} height={layout.height} aria-hidden="true" />
}

// -- wires ------------------------------------------------------------------------------------------------------------------------------

function Wire({ w, tree, visible, tipPath, setTip, layout }: { w: LanesResult['wires'][number]; tree: MapTree; visible: Map<string, VisibleItem>; tipPath: string | null; setTip: (p: string | null) => void; layout: LanesResult }) {
  void layout
  const dim = !!tree.find && w.to.every(t => !tree.find!.paths.has(t))
  const on = !!tree.find && w.to.some(t => tree.find!.paths.has(t))
  const first = w.to[0]
  const child = first ? visible.get(first) : undefined
  const match = child?.type === 'node' && child.v.node.link?.matched_by_name
  return (
    <path d={w.d} className={`amap-lk k-${w.kind} ${match ? 'is-match' : ''} ${on && !w.stem ? 'is-on' : ''} ${dim ? 'amap-dim' : ''}`} data-testid={w.stem ? undefined : 'map-wire'}
      onMouseEnter={() => child?.type === 'node' && setTip(first)} onMouseLeave={() => tipPath === first && setTip(null)} />
  )
}

function Junction({ j, node, loading, onToggle }: { j: LanesResult['junctions'][number]; node?: MapNode; loading: boolean; onToggle: (p: string) => void }) {
  if (!node) return null
  return (
    <g className={`amap-jn ${j.open ? '' : 'is-closed'}`} data-testid={`junction-${node.key}`} onClick={e => { e.stopPropagation(); onToggle(j.path) }}>
      <circle className="hit" cx={j.x} cy={j.y} r={22} />
      <circle className="dot" cx={j.x} cy={j.y} r={8} />
      <path d={j.open ? `M${j.x - 3.5},${j.y} h7` : `M${j.x - 3.5},${j.y} h7 M${j.x},${j.y - 3.5} v7`} />
      {loading && <text className="amap-jn-count" x={j.x + 14} y={j.y + 4}>Loading…</text>}
    </g>
  )
}

// -- cards ------------------------------------------------------------------------------------------------------------------------------

interface MarkProps {
  tree: MapTree
  setTip: (p: string | null) => void
  onSelect: (p: string) => void
  forExport: boolean
  state: (path: string) => { selected: boolean; focused: boolean; hit: boolean; dimmed: boolean }
}

/** A short sample of the link into a card, in its own line style: the first line of every card, so meaning never rests on colour alone. */
function Sample({ kind, x, y, review }: { kind: string; x: number; y: number; review: boolean }) {
  return <path d={`M${x},${y} h22`} className={`amap-lk amap-smp k-${kind || 'named'} ${review ? 'is-review' : ''}`} />
}

function Via({ item, x, y, lines }: { item: LaneItem; x: number; w: number; y: number; lines: string[] }) {
  if (!item.parent) return <text className="amap-cap" x={x + CARD_PAD_X} y={y + 14}>The map starts here</text>
  const warn = item.review && !item.off
  const shift = warn ? 18 : 0
  return (
    <>
      <Sample kind={item.linkKind} x={x + CARD_PAD_X} y={y + 10} review={warn} />
      {warn && <TriangleAlert className="amap-warn-ic" x={x + CARD_PAD_X + 28} y={y + 3} width={13} height={13} aria-hidden="true" />}
      {lines.map((l, i) => <text key={i} className={`amap-cap ${warn ? 'is-review' : ''}`} x={x + CARD_PAD_X + 28 + shift} y={y + 14 + i * SUB_LH}>{l}</text>)}
    </>
  )
}

function CardMark({ u, tree, setTip, onSelect, forExport, state, isRoot }: MarkProps & { u: CardUnit; isRoot: boolean }) {
  const it = u.item
  const n = tree.nodes[it.path]?.node
  if (!n) return null
  const st = state(it.path)
  const Icon = iconFor(n)
  const y0 = u.y + CARD_PAD_Y
  const viaH = u.hasVia ? Math.max(VIA_H, u.capLines.length * SUB_LH + 6) : 0
  const my = y0 + viaH
  const tx = u.x + CARD_PAD_X + DISC + DISC_GAP
  const off = n.link?.kind === 'policy_inactive'
  const cls = ['amap-nd', 'amap-card', isRoot ? 'is-root' : '', it.review && !off ? 'is-review' : '', off ? 'is-off' : '', st.selected ? 'is-sel' : '', st.focused ? 'is-focus' : '', st.hit ? 'is-hit' : ''].filter(Boolean).join(' ')
  const rx = it.round ? 12 : 4
  let ty = my + 13
  return (
    <g className={st.dimmed ? 'amap-dim' : undefined}>
      <g className={cls} data-testid={`node-${n.key}`} data-path={it.path} onClick={() => onSelect(it.path)} onMouseEnter={() => n.link && setTip(it.path)} onMouseLeave={() => setTip(null)}>
        <rect className="box" x={u.x + 0.5} y={u.y + 0.5} width={u.w - 1} height={u.h - 1} rx={rx} />
        {u.hasVia && <Via item={it} x={u.x} w={u.w} y={y0} lines={u.capLines} />}
        {it.round ? <circle className="disc" cx={u.x + CARD_PAD_X + DISC / 2} cy={my + DISC / 2} r={DISC / 2} /> : <rect className="disc" x={u.x + CARD_PAD_X} y={my} width={DISC} height={DISC} rx={7} />}
        <Icon className="gl" x={u.x + CARD_PAD_X + 5} y={my + 5} width={14} height={14} strokeWidth={2} aria-hidden="true" />
        {u.nameLines.map((l, i) => { const e = <text key={i} className="lab" x={tx} y={ty}>{l}{i === 0 && !forExport && wasCut(u.nameLines, n.label) && <title>{n.label}</title>}</text>; ty += NAME_LH; return e })}
        {u.subLines.map((l, i) => { const e = <text key={`s${i}`} className="sub" x={tx} y={ty - 1}>{l}</text>; ty += SUB_LH; return e })}
        {it.alsoVia ? <text className="also" x={tx} y={ty - 1}>Also via {plural(it.alsoVia, 'more path', 'more paths')}</text> : null}
        {it.alsoVia ? (ty += SUB_LH, null) : null}
        {u.countLine && <text className="also" x={tx} y={ty - 1}>{u.countLine}</text>}
      </g>
    </g>
  )
}

function PairMark({ u, tree, setTip, onSelect, forExport, state }: MarkProps & { u: PairUnit }) {
  const na = tree.nodes[u.a.path]?.node
  const nb = tree.nodes[u.b.path]?.node
  if (!na || !nb) return null
  const sa = state(u.a.path)
  const sb = state(u.b.path)
  const y0 = u.y + CARD_PAD_Y
  const viaH = Math.max(VIA_H, u.capA.length * SUB_LH + 6, u.capB.length * SUB_LH + 6)
  const nameY = y0 + viaH + 13
  const rowY = y0 + viaH + u.nameLines.length * NAME_LH + 6
  const review = u.a.review || u.b.review
  const bx = u.x + u.halves[1].x
  const dim = sa.dimmed && sb.dimmed
  const half = (side: 0 | 1, it: LaneItem, n: MapNode, st: ReturnType<typeof state>, cap: string[]) => {
    const h = u.halves[side]
    const hx = u.x + h.x
    const cls = ['amap-nd', 'amap-half', it.review ? 'is-review' : '', st.selected ? 'is-sel' : '', st.focused ? 'is-focus' : '', st.hit ? 'is-hit' : ''].filter(Boolean).join(' ')
    const Icon = iconFor(n)
    return (
      <g className={cls} data-testid={`node-${n.key}`} data-path={it.path} onClick={() => onSelect(it.path)} onMouseEnter={() => n.link && setTip(it.path)} onMouseLeave={() => setTip(null)}>
        <rect className="hl" x={hx - (side === 1 ? 5 : 0) + 0.5} y={u.y + 0.5} width={h.w + (side === 1 ? 5 : 0) + (side === 0 ? 5 : 0) - 1} height={u.h - 1} rx={side === 0 ? 12 : 4} />
        <rect className="hit" x={hx - (side === 1 ? u.halves[1].x - u.split : 0)} y={u.y} width={h.w + u.halves[1].x - u.split} height={u.h} fill="transparent" />
        <Via item={it} x={hx} w={h.w} y={y0} lines={cap} />
        <circle className="disc" cx={hx + CARD_PAD_X + 10} cy={rowY + DISC / 2} r={DISC / 2 - 2} />
        <Icon className="gl" x={hx + CARD_PAD_X + 4} y={rowY + 6} width={12} height={12} strokeWidth={2} aria-hidden="true" />
        <text className="sub" x={hx + CARD_PAD_X + 28} y={rowY + 16}>{halfSub(n.sub)}</text>
      </g>
    )
  }
  return (
    <g className={dim ? 'amap-dim' : undefined}>
      <rect className={`box amap-card amap-pair ${review ? 'is-review' : ''}`} x={u.x + 0.5} y={u.y + 0.5} width={u.w - 1} height={u.h - 1} rx={12} />
      {/* the seam runs beside the captions and the counts, never through the name that spans both halves */}
      <line className="amap-seamline" x1={u.x + u.split} x2={u.x + u.split} y1={u.y + 4} y2={y0 + viaH - 2} />
      <line className="amap-seamline" x1={u.x + u.split} x2={u.x + u.split} y1={rowY - 2} y2={u.y + u.h - 4} />
      {half(0, u.a, na, sa, u.capA)}
      {half(1, u.b, nb, sb, u.capB)}
      {u.nameLines.map((l, i) => <text key={i} className="lab" pointerEvents="none" x={u.x + CARD_PAD_X} y={nameY + i * NAME_LH}>{l}{i === 0 && !forExport && wasCut(u.nameLines, na.label) && <title>{na.label}</title>}</text>)}
      <rect x={bx} y={u.y} width={0} height={0} aria-hidden="true" />
    </g>
  )
}

function StackMark({ u, tree, setTip, onSelect, forExport, state, onLoadMore, onFindInGroup, focusedMore, focusedFind }: MarkProps & { u: StackUnit; onLoadMore: (p: string) => void; onFindInGroup: (p: string) => void; focusedMore: boolean; focusedFind: boolean }) {
  const first = tree.nodes[u.items[0].path]?.node
  if (!first) return null
  const allDim = u.items.every(i => state(i.path).dimmed)
  const x = u.x
  const reviewN = u.items.filter(i => i.review).length
  const count = u.items.length + (u.more?.remaining ?? 0)
  const nameX = x + CARD_PAD_X + 22
  return (
    <g className={allDim ? 'amap-dim' : undefined}>
      <rect className={`box amap-card amap-stack ${u.review ? 'is-review' : ''}`} x={x + 0.5} y={u.y + 0.5} width={u.w - 1} height={u.h - 1} rx={u.items[0].round ? 12 : 4} />
      <Sample kind={u.linkKind} x={x + CARD_PAD_X} y={u.y + 15} review={u.review} />
      {u.headLines.map((l, i) => <text key={i} className={`amap-cap ${u.review ? 'is-review' : ''}`} x={x + CARD_PAD_X + 28} y={u.y + 19 + i * SUB_LH}>{l}</text>)}
      <text className="amap-cap amap-cnt" x={u.countLine2 ? x + CARD_PAD_X + 28 : x + u.w - CARD_PAD_X} y={u.y + 19 + (u.countLine2 ? u.headLines.length * SUB_LH : 0)} textAnchor={u.countLine2 ? 'start' : 'end'}>{stackNoun(u.items[0], count)}{reviewN ? `, ${reviewN} to review` : ''}</text>
      {u.table && <g aria-hidden="true">{u.table.map((h, i) => <text key={h} className="amap-th" x={x + (i === 0 ? nameX - x : tableX(u.w, i))} y={u.y + u.headH + 14}>{h}</text>)}</g>}
      {u.rows.map((r, ri) => {
        const it = u.items[ri]
        const n = tree.nodes[r.path]?.node
        if (!n) return null
        const st = state(r.path)
        const Icon = iconFor(n)
        const cls = ['amap-nd', 'amap-row', it.review ? 'is-review' : '', st.selected ? 'is-sel' : '', st.focused ? 'is-focus' : '', st.hit ? 'is-hit' : '', st.dimmed ? 'amap-dim' : ''].filter(Boolean).join(' ')
        const ry = u.y + r.y
        return (
          <g key={r.path} className={cls} data-testid={`node-${n.key}`} data-path={r.path} onClick={() => onSelect(r.path)} onMouseEnter={() => n.link && setTip(r.path)} onMouseLeave={() => setTip(null)}>
            <rect className="rowbg" x={x + 1} y={ry} width={u.w - 2} height={r.h} />
            <line className="rowrule" x1={x + 1} x2={x + u.w - 1} y1={ry} y2={ry} />
            <Icon className="gl" x={x + CARD_PAD_X} y={ry + ROWP} width={15} height={15} strokeWidth={2} aria-hidden="true" />
            {r.nameLines.map((l, i) => <text key={i} className="lab is-row" x={nameX} y={ry + ROWP + 12 + i * NAME_LH}>{l}{i === 0 && !forExport && wasCut(r.nameLines, n.label) && <title>{n.label}</title>}</text>)}
            {r.cells && r.cells.map((cl, i) => cl.map((t, j) => <text key={`${i}-${j}`} className="sub" x={x + tableX(u.w, i + 1)} y={ry + ROWP + 12 + j * SUB_LH}>{t}</text>))}
            {r.subLines.map((l, si) => <text key={`rs${si}`} className="sub" x={nameX} y={ry + ROWP + 12 + r.nameLines.length * NAME_LH - 2 + si * SUB_LH}>{l}</text>)}
            {r.review && <><TriangleAlert className="amap-warn-ic" x={nameX} y={ry + r.h - ROWP - 13} width={12} height={12} aria-hidden="true" /><text className="sub is-review" x={nameX + 16} y={ry + r.h - ROWP - 2}>To review</text></>}
            {r.alsoVia ? <text className="also" x={nameX} y={ry + r.h - ROWP - 1 - (r.review ? SUB_LH : 0)}>Also via {plural(r.alsoVia, 'more path', 'more paths')}</text> : null}
            {st.focused && <rect className="ring" x={x + 2} y={ry + 1} width={u.w - 4} height={r.h - 2} rx={4} />}
          </g>
        )
      })}
      {u.find && (
        <g className={`amap-more ${focusedFind ? 'is-focus' : ''}`} data-testid={`find-in-${u.find.parent}`} onClick={() => onFindInGroup(u.find!.parent)}>
          <rect x={x + 8} y={u.y + u.find.y + 3} width={u.w - 16} height={FIND_H - 8} rx={6} />
          <Search className="amap-find-ic" x={x + 16} y={u.y + u.find.y + 10} width={13} height={13} aria-hidden="true" />
          <text className="is-find" x={x + 36} y={u.y + u.find.y + 19}>{u.find.label}</text>
        </g>
      )}
      {u.more && (
        <g className={`amap-more is-bar ${focusedMore ? 'is-focus' : ''}`} data-testid={`more-${u.more.parent}`} onClick={() => onLoadMore(u.more!.parent)}>
          <line className="rowrule is-dash" x1={x + 1} x2={x + u.w - 1} y1={u.y + u.more.y} y2={u.y + u.more.y} />
          <text x={x + CARD_PAD_X} y={u.y + u.more.y + 21}>{u.more.label}</text>
          {moreFooter(u.w, u.more.label, u.more.remaining).right && <text className="sub" x={x + u.w - CARD_PAD_X} y={u.y + u.more.y + 21} textAnchor="end">{moreFooter(u.w, u.more.label, u.more.remaining).right}</text>}
        </g>
      )}
    </g>
  )
}
const ROWP = 7
/** The left edge of table column `i` (0 is the name) in a stack `w` wide. */
const tableX = (w: number, i: number): number => CARD_PAD_X + Math.round(w * TABLE_SHARES.slice(0, i).reduce((a, b) => a + b, 0)) - (i === 0 ? 0 : 0)

function MoreMark({ u, onLoadMore, onFindInGroup, focused, findFocused }: { u: MoreUnit; onLoadMore: (p: string) => void; onFindInGroup: (p: string) => void; focused: boolean; findFocused: boolean }) {
  return (
    <g>
      <g className={`amap-more ${focused ? 'is-focus' : ''}`} data-testid={`more-${u.parent}`} onClick={() => onLoadMore(u.parent)}>
        <rect x={u.x} y={u.y + 3} width={Math.min(u.w, 190)} height={MORE_H - 8} rx={14} />
        <text x={u.x + Math.min(u.w, 190) / 2} y={u.y + 21} textAnchor="middle">{u.label}</text>
      </g>
      {u.find && (
        <g className={`amap-more ${findFocused ? 'is-focus' : ''}`} data-testid={`find-in-${u.parent}`} onClick={() => onFindInGroup(u.parent)}>
          <rect x={u.x} y={u.y + MORE_H + 3} width={Math.min(u.w, 190)} height={FIND_H - 8} rx={14} />
          <text x={u.x + Math.min(u.w, 190) / 2} y={u.y + MORE_H + 21} textAnchor="middle">Find in this group</text>
        </g>
      )}
    </g>
  )
}

function NoteMark({ u }: { u: NoteUnit }) {
  return (
    <g className="amap-more is-note" data-testid="in-okta-only-note">
      <rect x={u.x + 0.5} y={u.y + 0.5} width={u.w - 1} height={u.h - 1} rx={6} />
      <text className="is-review" x={u.x + CARD_PAD_X} y={u.y + CARD_PAD_Y + 12}>{(u.item.count ?? 0).toLocaleString()} in Okta only, not in OPA</text>
      {u.lines.map((l, i) => <text key={i} className="sub" x={u.x + CARD_PAD_X} y={u.y + CARD_PAD_Y + 12 + NAME_LH + i * SUB_LH}>{l}</text>)}
    </g>
  )
}

function Tip({ x, y, h, name, grants, text, below, view }: { x: number; y: number; h: number; name: string; grants: string | null; text: string | null; below?: boolean; view?: { k: number; tx: number; width: number } }) {
  // the full name, then one line for what the link grants (or why it exists); every line wraps so a long name never runs off the tip
  const wrap = (t: string) => breakName(t, TIP_LINE)
  const nameLines = wrap(name)
  const lines = [...nameLines, ...(grants ? wrap(`Grants: ${grants}`) : []), ...(text ? wrap(text) : [])]
  const w = Math.min(Math.max(1, ...lines.map(l => l.length)) * 6.6 + 24, 340)
  const th = 12 + lines.length * 16
  let tx = x + 8
  if (view) { const lo = (8 - view.tx) / view.k; const hi = (view.width - 8 - view.tx) / view.k - w; tx = Math.max(lo, Math.min(hi, tx)) }
  // under the card (a tip above it would cover the card above); above when it is the first row
  const ty = below ? y + h + 6 : y - th - 6
  void MAX_NAME_LINES; void NAME_CHAR_W; void PORT
  return (
    <g className="amap-tip" pointerEvents="none" aria-hidden="true" data-testid="map-tip">
      <rect x={tx} y={ty} width={w} height={th} rx={6} />
      {lines.map((l, i) => <text key={i} className={i < nameLines.length ? 't1' : ''} x={tx + 12} y={ty + 17 + 16 * i}>{l}</text>)}
    </g>
  )
}


/** One row of the phone outline: the same tree turned on its side. Indent stops at four levels; each level gets a rail of its own (5.63.0). */
function OutlineRow({ extra, it, v, dir, hasOkta, selected, dimmed, focused, onSelect, onToggle }: { extra?: string; it: Extract<VisibleItem, { type: 'node' }>; v: Extract<VisibleItem, { type: 'node' }>['v']; dir: MapDir; hasOkta: boolean; selected: boolean; dimmed: boolean; focused: boolean; onSelect: (p: string) => void; onToggle: (p: string) => void }) {
  const n = v.node
  const Icon = iconFor(n)
  const review = reviewOf(n)
  const kids = n.child_count > 0
  const cap = laneCaption(n.link)
  return (
    <div className={`amap-ol amap-ind-${Math.min(it.depth - 1, 4)} ${selected ? 'is-sel' : ''} ${review ? 'is-review' : ''} ${dimmed ? 'amap-dim' : ''} ${focused ? 'is-focus' : ''} ${n.side === 'opa' ? 'is-opa' : 'is-okta'}`} data-testid={`node-${n.key}`}>
      <button type="button" tabIndex={-1} className="amap-ol-main" onClick={() => onSelect(it.path)} aria-label={`Details of ${n.label}`}>
        <span className="amap-ol-disc" aria-hidden="true"><Icon size={14} strokeWidth={2} /></span>
        <span className="amap-ol-txt">
          {cap && <span className={`amap-ol-cap ${review ? 'is-review' : ''}`}>{review && <TriangleAlert size={12} aria-hidden="true" />} {cap}</span>}
          <span className="amap-ol-name">{n.label}</span>
          <span className="amap-ol-sub">{n.sub}{extra ? `, ${extra}` : ''}{n.also_via ? ` · Also via ${plural(n.also_via, 'more path', 'more paths')}` : ''}</span>
        </span>
      </button>
      {kids && <button type="button" tabIndex={-1} className="amap-ol-tog" aria-label={`${v.open ? 'Close' : 'Open'} ${n.label}: ${childCountText(dir, n, hasOkta)}`} onClick={() => onToggle(it.path)}>{v.open ? <Minus size={16} aria-hidden="true" /> : <><Plus size={16} aria-hidden="true" /><span>{childCountText(dir, n, hasOkta)}</span></>}</button>}
    </div>
  )
}
