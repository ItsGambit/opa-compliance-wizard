import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { Download, List as ListIcon, Network, Search, X } from 'lucide-react'
import { fetchMapExpand, fetchMapFind, fetchMapPaths, fetchMapSearch, logMapExport } from '../../api/client'
import { useWhoami } from '../../api/hooks'
import { isBuilding, type MapBuilding, type MapDir, type MapExpandResponse, type MapKind, type MapNode, type MapPathRow, type MapPathsResponse, type MapChainNode, type MapSearchKind, type MapSnapshots } from '../../types/accessMap'
import { toast } from '../../hooks/useToast'
import { COMPACT_MAX_WIDTH } from '../explorer/layout'
import { CONFIG_SENTENCE, CONFIG_SHORT, DIR_LABEL, STAGE_A_NOTE, STAGE_A_NOTE_TITLE, directionsFor, findAnswer, plural, reviewChipText, summaryText } from '../../utils/accessMapText'
import { NODE_CEILING, applyChildren, drawnByKindOnPath, chainOf, clearFind, mergeChains, newTree, setLoading, setOpen, visibleItems, type MapTree } from '../../utils/accessMapTree'
import { CSV_COLUMNS, evidenceLines, pathRowsToCsv, reconcileCounts, type EvidenceHeader } from '../../utils/accessMapExport'
import { downloadTextFile, toCsv } from '../../utils/export'
import { formatDateTimeZone } from '../../utils/format'
import type { MapRoute } from '../../utils/route'
import { ActionMenu } from '../ActionMenu'
import { StatusBadge } from '../StatusBadge'
import { MapCanvas } from './MapCanvas'
import { useMapDataNotice } from './MapDataNote'
import { MapNotices, type Notice } from './MapNotices'
import { MapDetails } from './MapDetails'
import { ComboList } from './MapCombo'
import { useComboNav } from './useComboNav'
import { MapList } from './MapList'
import { legendFor } from './mapLegend'
import { bakeSvg, composeExportSvg, downloadPng, lightHost, printPage } from './mapExport'
import { createRoot } from 'react-dom/client'
import { ChevronLeft, ChevronRight } from 'lucide-react'
import { bindPrefsToPerson, readPane, writePane } from '../../utils/accessMapPrefs'

// The Access map tab of the Access Explorer (5.62.0, tracker #158): pick a person, an Okta group, an OPA group, a policy or a server, and see
// every CONFIGURED path to the other end of the chain, drawn left to right and as a list. It reads the sealed snapshots only, one node's
// children at a time; it never loads the whole access model and never says whether a connection would succeed.

const START_KINDS: { value: MapSearchKind; label: string }[] = [
  { value: 'user', label: 'Person' }, { value: 'group', label: 'OPA group' }, { value: 'okta_group', label: 'Okta group' }, { value: 'policy', label: 'Policy' },
  { value: 'resource_group', label: 'Resource group' }, { value: 'project', label: 'Project' }, { value: 'resource', label: 'Server or other resource' },
]

interface Props {
  environment: string
  route: MapRoute
  onRoute: (r: MapRoute) => void
  onOpenTab: (node: MapNode) => void
}

/** The map for the newest snapshots is still being built (and no older one is kept): the caller says so and asks again later. */
class Rebuilding extends Error {
  startedAt: string | null
  failed: boolean
  constructor(startedAt: string | null, failed: boolean) { super('The access map is being built'); this.startedAt = startedAt; this.failed = failed }
}
function ready<T extends { state: string }>(r: T | MapBuilding): T {
  if (isBuilding(r)) throw new Rebuilding(r.started_at, r.failed)
  return r
}

function useWidth(ref: React.RefObject<HTMLElement | null>): number {
  const [w, setW] = useState(0)
  useEffect(() => {
    const el = ref.current
    if (!el) return
    const measure = () => setW(el.clientWidth)
    measure()
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    return () => ro.disconnect()
  }, [ref])
  return w
}

/** The most nodes the map opens with (spec 5.62.0): a bigger branch opens closed with its count, and the reader opens it. */
export const OPENING_BUDGET = 40
/** The rows the opening walk may draw in all (a stack of ten rows is one node of the budget above, but it is ten rows), and the branches it opens in one step. */
const OPENING_ROWS = 150
const OPENING_PARALLEL = 8
/** The most folded Okta groups the opening walk opens in one go (R1); an OPA card with a folded group beyond this stays closed. */
const FOLDED_OPEN_MAX = 16
const FIRST_PAGE_ROWS = 10

export function AccessMap({ environment, route, onRoute, onOpenTab }: Props) {
  const wrap = useRef<HTMLDivElement>(null)
  const width = useWidth(wrap)
  const compact = width > 0 && width < COMPACT_MAX_WIDTH
  const { data: who } = useWhoami()
  const start = route.start
  // a direction the start cannot be followed in (a person "Who can reach it") is never used: the one it can be is (5.62.2, QA M1)
  const startKind = (route.start?.split(':')[0] ?? null) as MapKind | null
  // A resource start may be a resource group or a project (both directions) or an item (only "Who can reach it"); the route cannot tell, the server says (a 400 below).
  const dir: MapDir = startKind && startKind !== 'resource' && !directionsFor(startKind).includes(route.dir) ? directionsFor(startKind)[0] : route.dir
  const asOf = route.asOf
  const [view, setView] = useState<'map' | 'list'>('map')
  const [tree, setTree] = useState<MapTree | null>(null)
  const treeRef = useRef<MapTree | null>(null)
  treeRef.current = tree
  const [snapshots, setSnapshots] = useState<MapSnapshots | null>(null)
  const [state, setState] = useState<'idle' | 'loading' | 'building' | 'ok' | 'no_snapshot' | 'not_found' | 'error'>('idle')
  const [buildingSince, setBuildingSince] = useState<string | null>(null)
  const [buildFailed, setBuildFailed] = useState(false)
  const [reloadTick, setReloadTick] = useState(0)
  const [errorText, setErrorText] = useState<string | null>(null)
  const [selected, setSelected] = useState<string | null>(null)
  const [focusPath, setFocusPath] = useState<string | null>(null)
  const [fitSignal, setFitSignal] = useState(0)
  const [announce, setAnnounce] = useState('')
  const [reviewOnly, setReviewOnly] = useState(false)
  const [reviewCursor, setReviewCursor] = useState(0)
  const [reviewLine, setReviewLine] = useState<string | null>(null)
  const [findCursor, setFindCursor] = useState(0)
  const [paneWidth, setPaneWidth] = useState(readPane)
  const generation = useRef(0)
  const listOpenedRef = useRef(false)

  // A phone opens on the List, with Map one tap away.
  useEffect(() => {
    if (width > 0 && !listOpenedRef.current) { listOpenedRef.current = true; if (width < COMPACT_MAX_WIDTH) setView('list') }
  }, [width])

  const hasOkta = !!snapshots?.okta.has_push
  const root = tree ? tree.nodes[tree.rootPath].node : null
  // the Start field keeps the name while the map is being built or reloaded
  const [lastRootLabel, setLastRootLabel] = useState<string | null>(null)
  useEffect(() => { if (root?.label) setLastRootLabel(root.label) }, [root?.label])

  const say = useCallback((t: string) => setAnnounce(t), [])

  // While an older map is served and a newer one is built, ask again every 10 seconds; when the note is gone, redraw from the new one.
  const newerBuilding = !!snapshots?.stale && state === 'ok'
  useEffect(() => {
    if (!newerBuilding || !start) return
    const id = setInterval(() => {
      fetchMapExpand(environment, { node: start, dir, asOf, limit: 0 }).then(r => { if (!isBuilding(r) && !r.stale) setReloadTick(n => n + 1) }).catch(() => undefined)
    }, 10000)
    return () => clearInterval(id)
  }, [newerBuilding, environment, start, dir, asOf])

  // -- the first draw: the root, its first page, and the second level when it is small enough ---------------------------------
  useEffect(() => {
    if (!start) { setTree(null); setState('idle'); return }
    const gen = ++generation.current
    setState('loading'); setSelected(null); setFocusPath(null); setErrorText(null)
    void (async () => {
      try {
        const resp = ready(await fetchMapExpand(environment, { node: start, dir, asOf }))
        if (gen !== generation.current) return
        setSnapshots(resp)
        if (resp.state === 'no_snapshot') { setTree(null); setState('no_snapshot'); return }
        if (!resp.node) { setTree(null); setState('not_found'); return }
        if (dir === 'out' && resp.node.kind === 'resource' && !resp.node.container) { onRoute({ start, dir: 'in', asOf }); return }      // an item (not a resource group or project) can only be followed in
        let t = applyChildren(newTree(resp.node, dir), newTree(resp.node, dir).rootPath, resp, false)
        const foldStart = dir === 'in' && !!resp.node.container         // an Okta lane that folds into the OPA cards is shown whole, after the walk, never drawn in two steps
        setTree(t); if (!foldStart) setState('ok'); setFocusPath(t.rootPath); setFitSignal(n => n + 1)
        // Levels open while the drawing stays at 40 nodes or fewer (a phone: two levels, the rest closed)
        // A node with more than 10 children stays closed with its count on the junction ("214 servers"); the reader opens it.
        // A resource group opens with its projects all closed (each says how many items it holds), so the first screen has the start and every project;
        // a project opens with the first page of its items (paged like any big branch). A big container is never drawn fully expanded.
        const isContainer = dir === 'out' && !!resp.node.container
        const all = resp.children.map(c => ({ path: `${t.rootPath}>${c.key}`, node: c }))
        // The chain is drawn down to its end: a branch whose children are the last link (the resources of a policy, the people of a group) opens
        // whatever its size, because its first page is drawn as one stack, which counts as one node of the budget (design review M-1).
        const hasPush = resp.okta.has_push
        const endsChain = (n: MapNode) => (dir === 'out' ? n.kind === 'policy' : n.kind === 'okta_group' || (n.kind === 'group' && !hasPush))
        const opens = (n: MapNode) => n.child_count > 0 && (n.child_count <= 10 || endsChain(n))
        const cost = (n: MapNode) => (endsChain(n) ? 1 : Math.min(10, n.child_count))
        let level = isContainer ? [] : all.filter(x => opens(x.node))
        let total = 1 + resp.children.length
        // the opening budget of the spec: at most 40 nodes drawn, on every screen size
        // A stack counts as one node of the budget, but it draws up to ten rows and costs a request: so the rows drawn are capped too, and no more than a
        // few branches open at once (design review M-1 and fix-check N3).
        let real = 1 + resp.children.length
        for (let depth = 0; depth < (compact ? 1 : 4) && level.length; depth += 1) {
          level = level.slice(0, OPENING_PARALLEL)
          const projected = level.reduce((sum, x) => sum + cost(x.node), 0)
          const projectedRows = level.reduce((sum, x) => sum + Math.min(FIRST_PAGE_ROWS, x.node.child_count), 0)
          if (total + projected > OPENING_BUDGET || real + projectedRows > OPENING_ROWS) break
          const pages = await Promise.all(level.map(x => fetchMapExpand(environment, { node: x.node.key, dir, asOf, ctx: x.node.ctx, via: start }).then(r => (isBuilding(r) ? null : { x, r })).catch(() => null)))
          if (gen !== generation.current) return
          const nextLevel: typeof level = []
          for (const pg of pages) if (pg) {
            t = applyChildren(t, pg.x.path, pg.r, false)
            total += endsChain(pg.x.node) ? 1 : pg.r.children.length
            real += pg.r.children.length
            for (const c of pg.r.children) if (opens(c)) nextLevel.push({ path: `${pg.x.path}>${c.key}`, node: c })
          }
          setTree(t)
          level = nextLevel
        }
        if (foldStart) {
          // R1 (5.64.0): the Okta groups are folded into their OPA card, so an OPA card the walk opened must hold its Okta groups' people too, or it
          // would read as open with nothing under it. A card whose folded groups could not all be opened (too many, a failed or slow request) is shown closed.
          const pending: { card: string; path: string; node: MapNode }[] = []
          for (const [cardPath, v] of Object.entries(t.nodes)) {
            if (!v.open || v.node.kind !== 'group') continue
            for (const c of v.childPaths) { const cv = t.nodes[c]; if (cv?.node.kind === 'okta_group' && cv.node.child_count > 0 && !cv.loaded) pending.push({ card: cardPath, path: c, node: cv.node }) }
          }
          const batch = pending.slice(0, FOLDED_OPEN_MAX)
          const done = await Promise.all(batch.map(x => fetchMapExpand(environment, { node: x.node.key, dir, asOf, ctx: x.node.ctx, via: start }).then(r => (isBuilding(r) ? null : { x, r })).catch(() => null)))
          if (gen !== generation.current) return
          const loadedPaths = new Set<string>()
          for (const d of done) if (d) { t = applyChildren(t, d.x.path, d.r, false); loadedPaths.add(d.x.path) }
          for (const card of new Set(pending.filter(x => !loadedPaths.has(x.path)).map(x => x.card))) t = setOpen(t, card, false)
          setTree(t)
        }
        setState('ok'); setFitSignal(n => n + 1)      // centre on the root once the opening state is drawn
      } catch (e) {
        if (gen !== generation.current) return
        if (e instanceof Rebuilding) { setTree(null); setState('building'); setBuildingSince(e.startedAt); setBuildFailed(e.failed); return }
        const status = (e as { status?: number } | null)?.status
        setState(status === 404 ? 'not_found' : 'error'); setErrorText(status === 403 ? 'The Access map needs the View archive and Live read permissions on this environment. Ask its owner or an administrator.' : (e as Error).message)
      }
    })()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [environment, start, dir, asOf, reloadTick])

  // While the map is built in the background the page asks again every few seconds; a failed build waits longer.
  useEffect(() => {
    if (state !== 'building') return
    const id = setTimeout(() => setReloadTick(n => n + 1), buildFailed ? 15000 : 3000)
    return () => clearTimeout(id)
  }, [state, buildFailed, reloadTick])

  // Opening a map is audited by the server (a request that names no `via`, or names itself); a step down always names the start as `via`.
  const fetchChildrenRef = useRef<(p: string, append: boolean) => Promise<void>>(async () => undefined)
  const openFoldedRef = useRef<(p: string) => void>(() => undefined)
  const fetchChildren = useCallback(async (path: string, append: boolean) => {
    const t = treeRef.current
    const v = t?.nodes[path]
    if (!t || !v) return
    const gen = generation.current
    setTree(cur => (cur ? setLoading(cur, path, true) : cur))
    try {
      const resp: MapExpandResponse = ready(await fetchMapExpand(environment, { node: v.node.key, dir, asOf, ctx: v.node.ctx, after: append ? (v.next ?? v.childPaths.length) : 0, via: start ?? undefined }))
      if (gen !== generation.current) return
      setTree(cur => {
        if (!cur) return cur
        const next = applyChildren(cur, path, resp, append)
        const left = next.nodes[path]
        say(left.next !== null ? `Showing ${left.childPaths.length.toLocaleString()} of ${resp.total.toLocaleString()}` : next.limitReached ? `This map is at its limit of ${NODE_CEILING} items. Close a branch, or use the List view, which has every path.` : `Showing ${resp.total.toLocaleString()} of ${resp.total.toLocaleString()}`)
        return next
      })
      setTimeout(() => openFoldedRef.current(path), 0)         // after the children are in the tree
    } catch (e) {
      if (gen !== generation.current) return
      setTree(cur => (cur ? setLoading(cur, path, false, (e as Error).message) : cur))
      say(e instanceof Rebuilding ? 'The access map is being rebuilt. Try again in a moment.' : `Could not load this branch: ${(e as Error).message}`)
    }
  }, [environment, dir, asOf, start, say])
  fetchChildrenRef.current = fetchChildren

  // For a resource group or project read "Who can reach it" the Okta groups are folded into their OPA card (no card, no control of their own), so
  // opening an OPA card opens the Okta groups under it too, or their people could not be reached on the map.
  const openFolded = useCallback((path: string) => {
    const t = treeRef.current
    if (!t || dir !== 'in' || !t.nodes[t.rootPath]?.node.container || t.nodes[path]?.node.kind !== 'group') return
    for (const c of t.nodes[path].childPaths) { const cv = t.nodes[c]; if (cv?.node.kind === 'okta_group' && cv.node.child_count > 0 && !cv.loaded) void fetchChildrenRef.current(c, false) }
  }, [dir])
  openFoldedRef.current = openFolded

  const toggle = useCallback((path: string) => {
    const v = treeRef.current?.nodes[path]
    if (!v) return
    if (v.open) { setTree(cur => (cur ? setOpen(cur, path, false) : cur)); say(`${v.node.label} closed`); return }
    if (v.loaded) { setTree(cur => (cur ? setOpen(cur, path, true) : cur)); say(`${v.node.label} open`); openFolded(path); return }
    void fetchChildren(path, false)
  }, [fetchChildren, say, openFolded])

  const loadMore = useCallback((parent: string) => { void fetchChildren(parent, true) }, [fetchChildren])

  const items = useMemo(() => (tree ? visibleItems(tree) : []), [tree])
  const rootKind: MapKind = root?.kind ?? 'user'

  // -- the List: the same paths, 50 rows at a time --------------------------------------------------------------------------------
  const [rows, setRows] = useState<MapPathRow[]>([])
  const [rowsNext, setRowsNext] = useState<number | null>(null)
  const [rowsLoading, setRowsLoading] = useState(false)
  const pathsFirst = useQuery({
    queryKey: ['map_paths', environment, start, dir, asOf, reviewOnly],
    queryFn: async () => ready(await fetchMapPaths(environment, { root: start!, dir, asOf, limit: 50, reviewFirst: true, review: reviewOnly })),
    enabled: !!start && state === 'ok', retry: false, refetchOnWindowFocus: false,
  })
  useEffect(() => { if (pathsFirst.data) { setRows(pathsFirst.data.rows); setRowsNext(pathsFirst.data.next) } }, [pathsFirst.data])
  const totals = pathsFirst.data?.totals
  const [slow, setSlow] = useState(false)
  useEffect(() => {
    setSlow(false)
    if (!pathsFirst.isPending || !start || state !== 'ok') return
    const id = setTimeout(() => setSlow(true), 20000)
    return () => clearTimeout(id)
  }, [pathsFirst.isPending, start, dir, asOf, state])
  const moreRows = async () => {
    if (rowsNext === null || !start) return
    setRowsLoading(true)
    try {
      const r = ready(await fetchMapPaths(environment, { root: start, dir, asOf, limit: 50, after: rowsNext, reviewFirst: true, review: reviewOnly }))
      setRows(cur => [...cur, ...r.rows]); setRowsNext(r.next)
    } catch (e) { say(`Could not load more rows: ${errorWords(e)}`); toast({ title: 'More rows could not be loaded', description: errorWords(e), variant: 'error' }) } finally { setRowsLoading(false) }
  }

  // -- find in this map -------------------------------------------------------------------------------------------------------
  const [findText, setFindText] = useState('')
  const [findResults, setFindResults] = useState<MapNode[] | null>(null)
  const [findStatus, setFindStatus] = useState<string | null>(null)
  const [findProblem, setFindProblem] = useState<string | null>(null)      // a failed or rebuilding search is said as such, never as "No match"
  const [groupFind, setGroupFind] = useState<string | null>(null)
  const [groupText, setGroupText] = useState('')
  const [groupResults, setGroupResults] = useState<MapNode[] | null>(null)
  useEffect(() => {
    const q = findText.trim()
    if (q.length < 2 || !start || state !== 'ok') { setFindResults(null); setFindProblem(null); return }
    const id = setTimeout(() => {
      fetchMapFind(environment, { root: start, dir, asOf, q }).then(r => { const x = ready(r); setFindProblem(null); setFindResults(x.results ?? []); say(`${(x.results ?? []).length} results`) }).catch(e => { const m = e instanceof Rebuilding ? 'The map is being rebuilt; try again in a moment.' : `Search failed: ${errorWords(e)}`; setFindProblem(m); setFindResults([]); say(m) })
    }, 250)
    return () => clearTimeout(id)
  }, [findText, environment, start, dir, asOf, state, say])
  useEffect(() => {
    const q = groupText.trim()
    if (q.length < 2 || !groupFind) { setGroupResults(null); return }
    const id = setTimeout(() => {
      const gn = tree?.nodes[groupFind]?.node
      fetchMapSearch(environment, { kind: dir === 'in' ? 'user' : 'resource', q, asOf, within: gn?.key, ctx: gn?.ctx }).then(r => { const x = ready(r); setGroupResults(x.results); say(`${x.results.length} results`) }).catch(() => setGroupResults([]))
    }, 250)
    return () => clearTimeout(id)
  }, [groupText, groupFind, environment, asOf, dir, tree, say])

  const findNav = useComboNav(findResults, r => void chooseFind(r), () => { setFindResults(null); setFindProblem(null) })
  const chooseFind = async (target: MapNode) => {
    if (!start) return
    try {
      const r = ready(await fetchMapFind(environment, { root: start, dir, asOf, target: target.key }))
      const chains = r.paths ?? []
      setTree(cur => (cur ? mergeChains(cur, chains, target.label) : cur))
      const sentence = findAnswer(target.label, r.total_paths ?? 0, r.policy_count ?? 0, r.grants ?? [], r.not_counted ? { reason: r.not_counted, paths: r.uncounted_paths ?? 0 } : undefined)
      setFindStatus(sentence); setFindCursor(0); say(sentence); setFindResults(null); setFindText(''); setGroupFind(null); setGroupResults(null); setGroupText('')
      if (view === 'map' && (r.total_paths ?? 0) > (r.shown_paths ?? 0)) say(`${sentence} The map draws ${r.shown_paths} of them; the List has every path.`)
    } catch (e) { say(`Find failed: ${(e as Error).message}`) }
  }
  const clearFindNow = () => { setTree(cur => (cur ? clearFind(cur) : cur)); setFindStatus(null); setFindCursor(0); say('Find cleared') }
  // the paths of the answer, in drawing order: Previous and Next walk the places the item appears
  const findHits = useMemo(() => (tree?.find ? items.filter(i => i.type === 'node' && tree.find!.hits.has(i.path)).map(i => i.path) : []), [items, tree])
  const stepFind = (by: number) => {
    if (!findHits.length) return
    const i = (findCursor + by + findHits.length) % findHits.length
    setFindCursor(i); select(findHits[i])
    say(`Path ${i + 1} of ${findHits.length}${i === 0 && by > 0 && findHits.length > 1 && findCursor === findHits.length - 1 ? ', back at the first' : ''}`)
  }

  // -- details --------------------------------------------------------------------------------------------------------------------
  const selChain = tree && selected ? chainOf(tree, selected) : null
  const selNode = selChain ? selChain[selChain.length - 1].node : null
  const facts = useQuery({
    queryKey: ['map_node', environment, selNode?.key, dir, selNode?.ctx ?? null, asOf],
    queryFn: async () => ready(await fetchMapExpand(environment, { node: selNode!.key, dir, asOf, limit: 0, ctx: selNode!.ctx, via: start })),
    enabled: !!selNode, retry: false, refetchOnWindowFocus: false,
  })
  const select = (path: string) => { setSelected(path); setFocusPath(path) }
  const closeDetails = () => { const p = selected; setSelected(null); if (p) setFocusPath(p); setTimeout(() => wrap.current?.querySelector<HTMLElement>(`[role="treeitem"][data-path="${CSS.escape(p ?? '')}"]`)?.focus(), 0) }

  // what this browser kept belongs to one person: when another signs in, it goes
  useEffect(() => { void bindPrefsToPerson(who?.sub).then(cleared => { if (cleared) setPaneWidth(readPane()) }) }, [who?.sub])

  // -- picking where to start -----------------------------------------------------------------------------------------------------
  const setStart = (key: string | null, nextDir?: MapDir, container?: MapNode['container']) => {
    const kind = key ? (key.split(':')[0] as MapKind) : 'user'
    const allowed = directionsFor(kind, container)
    const d = nextDir && allowed.includes(nextDir) ? nextDir : allowed.includes(dir) ? dir : allowed[0]
    onRoute({ start: key, dir: d, asOf })
    setFindStatus(null); setReviewOnly(false); setReviewLine(null); setReviewCursor(0); setFindCursor(0)
  }
  const startFromHere = (n: MapNode) => { setSelected(null); setStart(n.key, directionsFor(n.kind, n.container).includes(dir) ? dir : directionsFor(n.kind, n.container)[0], n.container) }

  // -- review items ---------------------------------------------------------------------------------------------------------------
  const reviewPaths = useMemo(() => items.filter(i => i.type === 'node' && (i.v.node.link?.review || (i.v.node.flags ?? []).includes('okta_inactive'))).map(i => i.path), [items])
  const stepReview = () => {
    if (view === 'list') { setReviewOnly(v => !v); return }
    if (!reviewPaths.length) { const m = 'No item to review is drawn on this map. Open more branches, or use the List, which has every one.'; setReviewLine(m); say(m); return }
    const p = reviewPaths[reviewCursor % reviewPaths.length]
    setReviewCursor(c => c + 1); select(p)
    const n = tree!.nodes[p].node
    const line = `To review, ${(reviewCursor % reviewPaths.length) + 1} of ${reviewPaths.length}: ${n.label}. ${n.link?.reason ?? ''}`.trim()
    setReviewLine(line)
    say(line)
  }

  // -- export ---------------------------------------------------------------------------------------------------------------------
  const exportRef = useRef<HTMLDivElement>(null)
  const drawnByKind = useMemo(() => (tree ? drawnByKindOnPath(tree) : { user: 0, okta_group: 0, group: 0, policy: 0, resource: 0 }), [tree])

  const header = (): EvidenceHeader | null => {
    if (!tree || !root || !snapshots || !totals) return null
    return { title: `Access map: ${root.label}`, environment, rootLabel: root.label, dir, snapshots: snapshots.snapshots, asOf: snapshots.as_of_future ? null : asOf, exportedBy: who?.email ?? null, exportedAt: new Date().toISOString(),
      counts: reconcileCounts(totals, drawnByKind), namesFromScan: !asOf && snapshots.map_data?.names_from_scan ? snapshots.map_data.scan_at ?? 'the latest scan' : null }
  }
  const audit = (format: 'png' | 'pdf' | 'csv', counts: ReturnType<typeof reconcileCounts>) => {
    if (!start) return
    void logMapExport(environment, { format, root: start, dir, as_of: asOf, drawn: Object.fromEntries(counts.map(c => [c.kind, c.drawn])), omitted: Object.fromEntries(counts.map(c => [c.kind, c.notDrawn])) }).catch(() => undefined)
  }
  const [busy, setBusy] = useState<string | null>(null)
  const renderForExport = async (): Promise<{ svg: string; w: number; h: number } | null> => {
    if (!tree || !exportRef.current) return null
    const host = lightHost()
    document.body.appendChild(host)
    const mount = document.createElement('div')
    host.appendChild(mount)
    const rootEl = createRoot(mount)
    try {
      rootEl.render(<MapCanvas tree={tree} items={items} dir={dir} hasOkta={hasOkta} rootKind={rootKind} selectedPath={null} focusPath={null} phone={false} forExport idPrefix="amap-x"
        onFocusPath={() => undefined} onSelect={() => undefined} onToggle={() => undefined} onLoadMore={() => undefined} onFindInGroup={() => undefined} onAnnounce={() => undefined} fitSignal={0} />)
      await new Promise(r => setTimeout(r, 60))
      const svg = mount.querySelector('svg.amap-svg') as SVGSVGElement | null
      if (!svg) return null
      const w = Number(svg.getAttribute('width')) || 1200
      const h = Number(svg.getAttribute('height')) || 800
      // the drawing already sits below its heading strip (translate 0, HEAD_H): resetting the transform here put the headings over the first row
      svg.querySelectorAll('.amap-zoom').forEach(g => g.remove())
      return { svg: bakeSvg(svg), w, h }
    } finally { rootEl.unmount(); host.remove() }
  }
  const exportImage = async (kind: 'png' | 'pdf') => {
    const hd = header()
    if (!hd) return
    setBusy(kind)
    try {
      const inner = await renderForExport()
      if (!inner) throw new Error('The map could not be drawn for export.')
      const legend = legendFor(Object.values(tree!.nodes).flatMap(v => (v.node.link ? [v.node.link.kind] : [])))
      const note = hd.counts.some(c => c.notDrawn > 0) ? undefined : undefined
      const page = composeExportSvg(inner.svg, inner.w, inner.h, hd, legend, note)
      const base = `access-map-${(root?.label ?? 'map').replace(/[^A-Za-z0-9_-]+/g, '-').slice(0, 40)}`
      if (kind === 'png') await downloadPng(page, base)
      else if (!printPage(page, hd.title)) { toast({ title: 'The browser blocked the new window', description: 'Allow pop-ups for this page and try again.', variant: 'error' }); return }
      audit(kind, hd.counts)
    } catch (e) {
      toast({ title: kind === 'png' ? 'The image could not be exported' : 'The PDF could not be prepared', description: (e as Error).message, variant: 'error' })
    } finally { setBusy(null) }
  }
  const exportCsv = async () => {
    const hd = header()
    if (!hd || !start || !root) return
    setBusy('csv')
    try {
      const all: Record<string, string>[] = []
      let after: number | null = 0
      while (after !== null) {
        const r: MapPathsResponse = ready(await fetchMapPaths(environment, { root: start, dir, asOf, limit: 500, after, detail: true }))
        all.push(...pathRowsToCsv(r.rows, root.label, dir))
        after = r.next
      }
      const body = all.length ? all : [Object.fromEntries(CSV_COLUMNS.map(c => [c, ''])) as Record<string, string>]
      const evidence = [...evidenceLines(hd).map(l => ({ Item: l.label, Value: l.value })), { Item: 'Configuration', Value: CONFIG_SENTENCE }]
      const csv = toCsv([{ title: `Access map: ${root.label}`, rows: body }, { title: 'Evidence', rows: evidence }])      // every cell through the shared formula-safe writer
      downloadTextFile(`access-map-${root.label.replace(/[^A-Za-z0-9_-]+/g, '-').slice(0, 40)}.csv`, csv, 'text/csv')
      audit('csv', hd.counts)
    } catch (e) { toast({ title: 'The CSV could not be exported', description: (e as Error).message, variant: 'error' }) } finally { setBusy(null) }
  }

  // -- render ---------------------------------------------------------------------------------------------------------------------
  const opaAt = snapshots?.snapshots.opa_access_state?.captured_at
  const oktaAt = snapshots?.snapshots.okta_group_push?.captured_at
  const apart = opaAt && oktaAt ? Math.abs(new Date(opaAt).getTime() - new Date(oktaAt).getTime()) > 86_400_000 : false
  const okta = snapshots?.okta
  // A past date keeps its own snapshot (nothing is completed from the scan), but one counted before the naming rules of 5.68.0 still says it shows less access than OPA gave.
  const mapData = snapshots?.map_data
  const dataNotice = useMapDataNotice(environment, !asOf || snapshots?.as_of_future ? mapData : mapData?.before_naming_rules ? { ...mapData, older_snapshot: false } : undefined, () => onRoute({ ...route, asOf: null }))
  const unmatchedN = okta?.unmatched_group_count ?? okta?.unmatched_groups?.length ?? 0
  const notices: Notice[] = []
  if (snapshots?.stale) {
    notices.push({ id: 'stale', testId: 'map-stale-note', node: snapshots.stale.reason === 'failed'
      ? <p className="m-0 flex-1 min-w-60"><strong>A newer map could not be built{snapshots.stale.since ? ` (tried ${formatDateTimeZone(snapshots.stale.since)})` : ''}; showing the map from {opaAt ? formatDateTimeZone(opaAt) : 'the older snapshots'}.</strong> It is tried again automatically; this page updates by itself when it works. System health has the details.</p>
      : <p className="m-0 flex-1 min-w-60"><strong>Showing the map from {opaAt ? formatDateTimeZone(opaAt) : 'the older snapshots'}; a newer one is being built</strong>{snapshots.stale.since ? ` (started ${formatDateTimeZone(snapshots.stale.since)})` : ''}. This page updates by itself when it is ready.</p> })
  }
  if (snapshots?.as_of_future) {
    notices.push({ id: 'future', testId: 'map-future-note', node: <><p className="m-0 flex-1 min-w-60"><strong>That date is in the future, so the map shows the latest snapshot.</strong></p><button type="button" className="btn-secondary min-h-11 sm:min-h-8" onClick={() => onRoute({ start, dir, asOf: null })}>Show today</button></> })
  }
  if (dataNotice) notices.push({ id: 'data', testId: 'map-data-note', node: dataNotice, openByDefault: !!mapData?.before_naming_rules })
  if (snapshots?.sealed_partial && snapshots.sealed_partial.length > 0) {
    notices.push({ id: 'partial', testId: 'map-sealed-partial', node: <p className="m-0 flex-1 min-w-60"><strong>Some names are missing from this date&apos;s snapshot</strong> ({snapshots.sealed_partial.join(', ')} did not fit when it was saved), so those items show ids or are not scoped. The daily snapshot itself is complete.</p> })
  }
  if (okta && unmatchedN > 0) {
    const names = okta.unmatched_groups!.slice(0, 5).map(g => g.name ?? g.id).join(', ')
    const more = unmatchedN > 5 ? ` and ${unmatchedN - 5} more` : ''
    notices.push({ id: 'unmatched', testId: 'map-unmatched-push', node: <p className="m-0 flex-1 min-w-60"><strong>{unmatchedN === 1 ? '1 pushed Okta group has no OPA group with exactly the same name' : `${unmatchedN.toLocaleString()} pushed Okta groups have no OPA group with exactly the same name`}:</strong> {names}{more}. The map matches pushed groups by exact name, including capital letters, so it shows no OPA group for {unmatchedN === 1 ? 'it' : 'them'}. To see {unmatchedN === 1 ? 'it' : 'one'}, choose Start from: Okta group and search for its name.</p> })
  }
  if (okta && okta.push.state !== 'ok' && okta.push.state !== 'never_captured') {
    notices.push({ id: 'push', testId: 'map-push-note', node: okta.push.state === 'refused'
      ? <p className="m-0 flex-1 min-w-60"><strong>Group push could not be read with this token&apos;s role.</strong> Okta refused it{okta.push.error_code ? ` (${okta.push.error_code})` : ''}. {okta.push.has_earlier ? 'The map shows the earlier read.' : 'The map shows no Okta groups.'} Group rules, if read, are still shown. This is not an error of the capture.</p>
      : <p className="m-0 flex-1 min-w-60"><strong>The latest read of group push did not finish.</strong> {okta.push.has_earlier ? 'The map shows the earlier read.' : 'The map shows no Okta groups.'}</p> })
  }
  if (apart) notices.push({ id: 'apart', testId: 'map-apart-note', node: <p className="m-0 flex-1 min-w-60"><strong>The two snapshots are more than a day apart.</strong> The OPA scan and the Okta read were taken on different days, so a path can reflect either.</p> })
  // an inactive policy grants nothing: the server counts them for every row, and the sentence, this line and the export header all use that number
  const inactivePolicies = totals?.not_counted?.inactive_policies ?? 0
  const summary = totals && root ? summaryText(totals, root, dir) : null
  const legend = useMemo(() => legendFor(tree ? Object.values(tree.nodes).flatMap(v => (v.node.link ? [v.node.link.kind] : [])) : []), [tree])
  const kindNow = ((root?.container ?? start?.split(':')[0]) as MapSearchKind | undefined) ?? 'user'
  const [pickKind, setPickKind] = useState<MapSearchKind>(kindNow)
  useEffect(() => { if (start) setPickKind(((root?.container ?? start.split(':')[0]) as MapSearchKind)) }, [start, root?.container])

  const bar = (
    <div className={view === 'map' ? 'amap-bar' : 'card p-3'} data-testid="map-bar">
          <div className="flex flex-wrap items-center gap-x-3 gap-y-2">
        <p className="m-0 text-[0.9375rem]" data-testid="map-summary" data-for={`${start}|${dir}|${asOf ?? ''}`} data-counted={summary ? 'yes' : 'no'} role={pathsFirst.isError ? 'alert' : undefined}>{summary ?? (pathsFirst.isError ? `The counts could not be loaded: ${errorWords(pathsFirst.error)}` : slow ? 'Counting is taking longer than usual. The map below is still correct; the List and the counts follow when the server answers.' : 'Counting…')}</p>
        {totals && totals.review_rows > 0 && (
          <button type="button" className="amap-chip is-warn min-h-11 sm:min-h-7" aria-pressed={view === 'list' ? reviewOnly : undefined} onClick={stepReview}>
            <span aria-hidden="true" className="h-2 w-2 rounded-full bg-current" />{reviewChipText(view, reviewPaths.length, totals.review_rows)}
          </button>
        )}
        <div className="ml-auto flex flex-wrap items-center gap-2">
        {start && startKind && directionsFor(startKind, root?.container).length > 1 && (
              <div role="group" aria-label="Direction" className="inline-flex rounded-[var(--radius)] border border-border-input bg-bg-card overflow-hidden">
                {directionsFor(startKind, root?.container).map(d => <button key={d} type="button" aria-pressed={dir === d} onClick={() => onRoute({ start, dir: d, asOf })} className={`min-h-11 sm:min-h-9 px-3 text-[0.8125rem] font-medium ${dir === d ? 'bg-accent-dim text-accent-text font-semibold' : 'text-text-dim hover:bg-bg-hover'} ${d === 'in' ? 'border-l border-border' : ''}`}>{DIR_LABEL[d]}</button>)}
              </div>
            )}

          <label className="relative">
            <span className="sr-only">Find in this map</span>
            <Search size={14} aria-hidden="true" className="absolute left-2.5 top-2.5 text-text-faint" />
            <input className="text-input pl-8 w-64 max-w-full max-sm:min-h-11" role="combobox" aria-expanded={!!findResults} aria-controls="amap-find-list" aria-autocomplete="list" aria-activedescendant={findNav.activeId('amap-find-list')} placeholder="Find in this map" value={findText} onChange={e => setFindText(e.target.value)} onKeyDown={findNav.onKeyDown} aria-describedby="amap-find-help" />
          </label>
          {findStatus && <button type="button" className="btn-secondary min-h-9" onClick={clearFindNow}><X size={12} aria-hidden="true" /> Clear</button>}
        </div>
      </div>
      {inactivePolicies > 0 && !root?.not_counted?.startsWith('inactive') && <p className="amap-notcounted" data-testid="map-not-counted"><strong>Not counted:</strong> {plural(inactivePolicies, 'inactive policy', 'inactive policies')}, which {inactivePolicies === 1 ? 'grants' : 'grant'} nothing. {inactivePolicies === 1 ? 'It is' : 'They are'} marked “inactive” on the map, with a grey dashed outline.</p>}
      {findStatus && (
        <div className="amap-answer" data-testid="find-answer-bar">
          <p className="m-0 text-sm flex-1 min-w-60" role="status" data-testid="find-answer">{findStatus}</p>
          {findHits.length > 1 && (
            <div className="flex items-center gap-1.5" role="group" aria-label="Paths to this item">
              <span className="text-xs text-text-dim" aria-live="off">Path {findCursor + 1} of {findHits.length}</span>
              <button type="button" className="btn-secondary !px-0 w-9 h-9 min-h-11 sm:min-h-9 justify-center" aria-label="Previous path" onClick={() => stepFind(-1)}><ChevronLeft size={14} aria-hidden="true" /></button>
              <button type="button" className="btn-secondary !px-0 w-9 h-9 min-h-11 sm:min-h-9 justify-center" aria-label="Next path" onClick={() => stepFind(1)}><ChevronRight size={14} aria-hidden="true" /></button>
            </div>
          )}
        </div>
      )}
      {reviewLine && view === 'map' && <p className="amap-reviewline" data-testid="review-line">{reviewLine}</p>}
    </div>
  )
  const barRest = (
    <>
          <p id="amap-find-help" className="sr-only">Searches every branch under the start, open or not. Choosing a result opens each branch that reaches it and draws all of its paths.</p>
      {findResults && <ComboList id="amap-find-list" label="Find results" items={findResults} active={findNav.active} onPick={r => void chooseFind(r)} empty={`Nothing on this map matches “${findText.trim()}”.`} problem={findProblem} showKind query={findText} hint="Up and Down choose. Enter shows its paths. Escape closes." testId="find-results" className="amap-pop m-0 p-1 list-none max-h-64 overflow-auto" />}
      {groupFind && (
        <div className="card p-3 flex flex-col gap-2" data-testid="group-find">
          <label className="text-sm font-medium" htmlFor="amap-group-find">Find a {dir === 'in' ? 'person' : 'resource'} in {tree?.nodes[groupFind]?.node.label}</label>
          <div className="flex gap-2"><input id="amap-group-find" className="text-input flex-1" value={groupText} onChange={e => setGroupText(e.target.value)} autoFocus /><button type="button" className="btn-secondary" onClick={() => { setGroupFind(null); setGroupText('') }}>Close</button></div>
          {groupResults && <ul className="m-0 p-0 list-none">{groupResults.length === 0 && <li className="text-sm text-text-dim">No match.</li>}{groupResults.map(r => <li key={r.key}><button type="button" className="w-full text-left px-2 py-1 rounded hover:bg-bg-hover" onClick={() => void chooseFind(r)}>{r.label}<span className="ml-2 text-xs text-text-faint">{r.sub}</span></button></li>)}</ul>}
        </div>
      )}
      {tree?.limitReached && <p className="m-0 px-3 py-2 rounded border border-warn/40 bg-warn/10 text-sm" role="status">This map is at its limit of {NODE_CEILING} items. Close a branch, or use the List view, which has every path.</p>}

    </>
  )
  const detailsMode: 'pane' | 'dock' | 'sheet' = compact ? 'sheet' : width >= 1700 ? 'pane' : 'dock'
  const detailsEl = selChain && selNode ? <MapDetails chain={selChain} dir={dir} resp={facts.data} loading={facts.isLoading} mode={detailsMode} paneWidth={paneWidth} onPaneWidth={w => { setPaneWidth(w); writePane(w) }} onClose={closeDetails} onStartFromHere={startFromHere} onOpenIn={onOpenTab} /> : null

  return (
    <div ref={wrap} className="flex flex-col gap-3 min-w-0 max-w-full overflow-x-clip" data-testid="access-map" data-map-state={state}>
      <StartPicker environment={environment} asOf={asOf} kind={pickKind} onKind={setPickKind} rootLabel={root?.label ?? lastRootLabel}
        onStart={(key, d, container) => setStart(key, d, container)} onAsOf={v => onRoute({ start, dir, asOf: v || null })}
        view={view} onView={v => { setView(v); if (v === 'map' && compact) setTimeout(() => wrap.current?.querySelector('[data-testid="map-canvas"]')?.scrollIntoView?.({ block: 'start' }), 80) }} canExport={state === 'ok' && !!totals} onExport={k => (k === 'csv' ? void exportCsv() : void exportImage(k))} busy={busy} />

      {state === 'idle' && (
        <div className="card p-5 flex flex-col gap-4" data-testid="map-empty">
          <div>
            <h2 className="m-0 text-base font-semibold">Pick where to start</h2>
            <p className="m-0 mt-1 text-sm text-text-dim">Start from a person, a group, a policy or a server to see every configured path to the other end of the chain. {CONFIG_SHORT}.</p>
          </div>
          <ul className="amap-tiles" aria-label="Choose what to start from">
            {START_KINDS.map(k => (
              <li key={k.value}><button type="button" className="amap-tile" onClick={() => { setPickKind(k.value); document.getElementById('amap-q')?.focus() }}>{k.label}</button></li>
            ))}
          </ul>
        </div>
      )}
      {state === 'loading' && <div className="card p-6 text-sm text-text-dim text-center" role="status">Opening the map…</div>}
      {state === 'building' && (
        <div className="card p-6 text-sm text-text-dim text-center" role="status" data-testid="map-building">
          {!buildFailed && <div className="amap-building-bar" aria-hidden="true"><span /></div>}
          {buildFailed
            ? <><strong className="text-text">The access map could not be built from the latest snapshots.</strong> It will try again in a moment. If this stays, open System health.</>
            : <><strong className="text-text">Building the access map from the latest snapshots…</strong>{buildingSince ? ` (started ${formatDateTimeZone(buildingSince)})` : ''} This page opens by itself when it is ready; a large organisation can take a minute or two.</>}
        </div>
      )}
      {state === 'no_snapshot' && <div className="card p-4 text-sm" role="status"><strong>No OPA access state is stored for this date.</strong> The Access map reads the daily snapshot of the OPA scan. Refresh the data from the footer or the Overview, or choose a later date.</div>}
      {state === 'not_found' && <div className="card p-4 text-sm" role="status">That item is not in the stored snapshots for this date.</div>}
      {state === 'error' && (
        <div className="card p-4 text-sm text-loss flex flex-wrap items-center gap-3" role="alert">
          <span>{errorText ?? 'The map could not be loaded.'}{!errorText?.includes('System health') && <> If it keeps failing, open <a className="text-accent-text underline underline-offset-2" href="#/health">System health</a>.</>}</span>
          <button type="button" className="btn-secondary" onClick={() => setReloadTick(n => n + 1)}>Try again</button>
        </div>
      )}

      {state === 'ok' && tree && root && snapshots && (
        <>
          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-[0.8125rem] text-text-dim" data-testid="map-times">
            <span>OPA scan <b className="font-medium text-text">{opaAt ? formatDateTimeZone(opaAt) : 'none'}</b></span>
            {okta?.has_push && oktaAt && <span>Okta groups, rules and push <b className="font-medium text-text">{formatDateTimeZone(oktaAt)}</b></span>}
            {!asOf && !snapshots.stale && <StatusBadge label="Current" variant="active" />}
            {snapshots.stale && <StatusBadge label="Older map" variant="warn" />}
            <span>{CONFIG_SHORT}</span>
          </div>
          <MapNotices compact={compact} notices={notices} />
          {view === 'map' ? (
            <div className="amap-frame min-w-0 max-w-full" data-testid="map-frame">
              {bar}
              {barRest}
              <div className={`flex ${detailsMode === 'pane' ? 'flex-row' : 'flex-col'} items-stretch`}>
                <div className="min-w-0 flex-1 flex flex-col">
                  <MapCanvas tree={tree} items={items} dir={dir} hasOkta={hasOkta} rootKind={rootKind} selectedPath={selected} focusPath={focusPath} phone={compact}
                    onFocusPath={setFocusPath} onSelect={select} onToggle={toggle} onLoadMore={loadMore} onFindInGroup={p => { setGroupFind(p); setGroupText('') }} onAnnounce={say} fitSignal={fitSignal} />
                  {!hasOkta && (okta?.push.state === 'never_captured' || okta?.push.state === 'ok' || !okta) && (
                    <p className="m-0 px-3.5 py-2.5 border-t border-border-sub bg-warn-soft text-[0.8125rem] text-text" data-testid="stage-a-note"><strong className="text-warn">{STAGE_A_NOTE_TITLE}</strong> {STAGE_A_NOTE}</p>
                  )}
                  <div className="px-3.5 py-2.5 flex flex-col gap-1.5 border-t border-border-sub">
                    <ul className="amap-legend" aria-label="Legend" data-testid="map-legend">
                      {legend.map(l => <li key={l.id}>{l.box
                        ? <svg width="30" height="14" aria-hidden="true"><rect x="1" y="1" width="28" height="12" rx="3" fill="none" stroke={`var(${l.token})`} strokeWidth={l.width ?? 1.5} strokeDasharray={l.dash} /></svg>
                        : <svg width="30" height="8" aria-hidden="true"><line x1="0" x2="30" y1="4" y2="4" stroke={`var(${l.token})`} strokeWidth={l.width ?? 2} strokeDasharray={l.dash} strokeLinecap="round" /></svg>}{l.label}</li>)}
                      {hasOkta && <><li><svg width="12" height="12" aria-hidden="true"><circle cx="6" cy="6" r="5" fill="none" stroke="var(--color-border-input)" strokeWidth="1.25" /></svg>In Okta</li><li><svg width="12" height="12" aria-hidden="true"><rect x="1" y="1" width="10" height="10" rx="3" fill="none" stroke="var(--color-border-input)" strokeWidth="1.25" /></svg>In OPA</li></>}
                    </ul>
                    <p className="m-0 text-xs text-text-faint">Up and Down move through the map in order. Right opens. Left closes or goes back. Enter opens details. Ctrl or Command with scroll zooms; drag to move.</p>
                  </div>
                </div>
                {detailsMode === 'pane' && detailsEl}
              </div>
              {detailsMode === 'dock' && detailsEl}
            </div>
          ) : (
            <>
              {bar}
              {barRest}
              <MapList beforeNaming={!!mapData?.before_naming_rules} rows={rows} dir={dir} totals={totals} rootLabel={root.label} hasOkta={hasOkta} reviewOnly={reviewOnly} onReviewOnly={setReviewOnly} hasMore={rowsNext !== null} onMore={() => void moreRows()} loading={rowsLoading || pathsFirst.isFetching} compact={compact}
                onOpenNode={(n: MapChainNode) => { setView('map'); const hit = tree && Object.values(tree.nodes).find(v => v.node.key === n.key); if (hit) select(hit.path) }} />
            </>
          )}
          {detailsMode === 'sheet' && detailsEl}
        </>
      )}

      <p className="m-0 max-w-[86ch] text-[0.8125rem] text-text-dim" data-testid="config-sentence">{CONFIG_SENTENCE}</p>
      <div className="sr-only" role="status" aria-live="polite" aria-atomic="true" data-testid="map-live">{announce}</div>
      <div ref={exportRef} hidden />
    </div>
  )
}

/** An error in words a person can act on: a refused request, a rebuild in progress, or what the server said. */
function errorWords(e: unknown): string {
  if (e instanceof Rebuilding) return 'the map is being rebuilt; try again in a moment.'
  const status = (e as { status?: number } | null)?.status
  if (status === 403) return 'this role cannot read the Access map (it needs View archive and Live read).'
  if (status === 400) return 'the server did not accept this request.'
  return `${(e as Error)?.message || 'the request failed'}. Try again in a moment.`
}

// -- the start picker --------------------------------------------------------------------------------------------------------------
function StartPicker({ environment, asOf, kind, onKind, rootLabel, onStart, onAsOf, view, onView, canExport, onExport, busy }: {
  environment: string; asOf: string | null; kind: MapSearchKind; onKind: (k: MapSearchKind) => void; rootLabel: string | null
  onStart: (key: string | null, dir?: MapDir, container?: MapNode['container']) => void; onAsOf: (v: string) => void
  view: 'map' | 'list'; onView: (v: 'map' | 'list') => void; canExport: boolean; onExport: (k: 'png' | 'pdf' | 'csv') => void; busy: string | null
}) {
  const [q, setQ] = useState('')
  const [results, setResults] = useState<MapNode[] | null>(null)
  const [more, setMore] = useState(false)
  const [announceN, setAnnounceN] = useState('')
  const [problem, setProblem] = useState<string | null>(null)       // a failed or rebuilding search is never worded as "No match" (QA M6)
  useEffect(() => { setQ(rootLabel ?? '') }, [rootLabel])
  useEffect(() => {
    const text = q.trim()
    if (text.length < 2 || text === rootLabel) { setResults(null); setProblem(null); return }
    const id = setTimeout(() => {
      fetchMapSearch(environment, { kind, q: text, asOf }).then(r => { if (isBuilding(r)) { const m = 'The map is being built. Try again in a moment.'; setProblem(m); setResults([]); setAnnounceN(m); return } setProblem(null); setResults(r.results); setMore(!!r.more); setAnnounceN(`${r.results.length}${r.more ? ' or more' : ''} results`) }).catch(e => { const m = `Search failed: ${errorWords(e)}`; setProblem(m); setResults([]); setAnnounceN(m) })
    }, 250)
    return () => clearTimeout(id)
  }, [q, kind, environment, asOf, rootLabel])
  const nav = useComboNav(results, r => { setResults(null); onStart(r.key, undefined, r.container) }, () => { setResults(null); setProblem(null) })
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-end gap-x-3 gap-y-2">
        <div className="flex flex-wrap items-center gap-2">
          <label className="text-[0.8125rem] font-medium text-text-dim" htmlFor="amap-kind">Start from</label>
          <select id="amap-kind" className="text-input !w-auto max-sm:min-h-11" value={kind} onChange={e => { onKind(e.target.value as MapSearchKind); setQ(''); setResults(null) }}>
            {START_KINDS.map(k => <option key={k.value} value={k.value}>{k.label}</option>)}
          </select>
          <div className="relative">
            <label className="sr-only" htmlFor="amap-q">Name to look for</label>
            <Search size={14} aria-hidden="true" className="absolute left-2.5 top-2.5 text-text-faint" />
            <input id="amap-q" className="text-input pl-8 w-52 max-w-full max-sm:min-h-11" role="combobox" aria-expanded={!!results} aria-controls="amap-q-list" aria-autocomplete="list" aria-activedescendant={nav.activeId('amap-q-list')} placeholder="Type 2 or more letters" title={q || undefined} value={q} onChange={e => setQ(e.target.value)} onKeyDown={nav.onKeyDown} />
            {results && <ComboList id="amap-q-list" query={q} hint="Up and Down choose. Enter starts the map. Escape closes." label="Start items" items={results} active={nav.active} onPick={r => { setResults(null); onStart(r.key, undefined, r.container) }} empty="No match. Try fewer letters, or other words from the name." problem={problem} more={more} className="card absolute z-30 mt-1 w-80 max-w-[90vw] max-h-72 overflow-auto m-0 p-1 list-none" />}
          </div>
          <span className="sr-only" role="status" aria-live="polite">{announceN}</span>
        </div>
        <div className="ml-auto flex flex-wrap items-center gap-2">
          <label className="inline-flex items-center gap-1.5 text-[0.8125rem] text-text-dim">As of <input type="date" className="text-input !w-auto max-sm:min-h-11" value={asOf ?? ''} onChange={e => onAsOf(e.target.value)} aria-describedby="amap-asof-help" /></label>
          <span id="amap-asof-help" className="sr-only">Draws the stored snapshots as they were at the end of that day. Empty means the latest.</span>
          <div role="group" aria-label="View" className="inline-flex rounded-[var(--radius)] border border-border-input bg-bg-card overflow-hidden">
            <button type="button" aria-pressed={view === 'map'} onClick={() => onView('map')} className={`inline-flex items-center gap-1.5 min-h-11 sm:min-h-9 px-3 text-[0.8125rem] font-medium ${view === 'map' ? 'bg-accent-dim text-accent-text font-semibold' : 'text-text-dim hover:bg-bg-hover'}`}><Network size={14} aria-hidden="true" />Map</button>
            <button type="button" aria-pressed={view === 'list'} onClick={() => onView('list')} className={`inline-flex items-center gap-1.5 min-h-11 sm:min-h-9 px-3 text-[0.8125rem] font-medium border-l border-border ${view === 'list' ? 'bg-accent-dim text-accent-text font-semibold' : 'text-text-dim hover:bg-bg-hover'}`}><ListIcon size={14} aria-hidden="true" />List</button>
          </div>
          <ActionMenu label={busy ? 'Exporting…' : 'Export'} menuLabel="Export the map" menuHeader="Exports contain names and e-mail addresses from the map, and the e-mail address of the person exporting." buttonClassName="btn-secondary max-sm:min-h-11" items={[
            { key: 'png', label: 'PNG image (light theme)', disabled: !canExport || !!busy || view === 'list' && false, onSelect: () => onExport('png') },
            { key: 'pdf', label: 'PDF (print dialog)', disabled: !canExport || !!busy, onSelect: () => onExport('pdf') },
            { key: 'csv', label: 'CSV of every path', disabled: !canExport || !!busy, onSelect: () => onExport('csv') },
          ]} buttonContent={<><Download size={14} aria-hidden="true" /> {busy ? 'Exporting…' : 'Export'}</>} />
        </div>
      </div>
    </div>
  )
}

