import { useEffect, useRef, useState } from 'react'
import { X } from 'lucide-react'
import type { MapDir, MapExpandResponse, MapKind, MapNode } from '../../types/accessMap'
import { formatDateTimeZone } from '../../utils/format'
import type { VNode } from '../../utils/accessMapTree'
import { KIND_LABEL, childCountText, grantReason, plural } from '../../utils/accessMapText'
import { iconFor } from './mapIcons'
import { PANE_WIDTHS, snapPane } from '../../utils/accessMapPrefs'

// The details panel of the Access map (5.62.0): what the item is, WHY this link exists as numbered sentences, what it leads to, its facts
// and which snapshot each fact was read from. A panel on the right on a wide screen; a screen-level bottom sheet on a phone (at most 85%
// of the height, the body scrolls, the close button and the two actions stay pinned).

type Facts = Record<string, unknown>
const str = (v: unknown): string | null => (typeof v === 'string' && v ? v : null)
const num = (v: unknown): number | null => (typeof v === 'number' ? v : null)

export interface DetailsProps {
  /** The path from the root to the selected node, root first. */
  chain: VNode[]
  dir: MapDir
  resp: MapExpandResponse | undefined
  loading: boolean
  /** 'pane' beside the map on a wide screen, 'dock' under it when there is no room beside it, 'sheet' on a phone. */
  mode: 'pane' | 'dock' | 'sheet'
  paneWidth?: number
  onPaneWidth?: (w: number) => void
  onClose: () => void
  onStartFromHere: (node: MapNode) => void
  onOpenIn: (node: MapNode) => void
}

const KIND_LOWER: Record<MapKind, string> = { user: 'person', okta_group: 'Okta group', group: 'OPA group', policy: 'policy', resource: 'resource' }
const OPEN_IN_LABEL: Record<MapKind, string> = { user: 'Open in Users', okta_group: 'Open Okta apps & policies', group: 'Open in Groups', policy: 'Open in Policies', resource: 'Open in Resources' }

export function MapDetails({ chain, dir, resp, loading, mode, paneWidth = 432, onPaneWidth, onClose, onStartFromHere, onOpenIn }: DetailsProps) {
  const sel = chain[chain.length - 1]
  const root = chain[0]
  const node = sel.node
  const facts = (resp?.node?.facts ?? node.facts ?? {}) as Facts
  const closeRef = useRef<HTMLButtonElement>(null)
  const Icon = iconFor(node)
  useEffect(() => { closeRef.current?.focus() }, [node.key])
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => { if (e.key === 'Escape') { e.stopPropagation(); onClose() } }
    document.addEventListener('keydown', onKey)
    return () => document.removeEventListener('keydown', onKey)
  }, [onClose])
  const opaTime = resp?.snapshots?.opa_access_state?.captured_at
  const oktaTime = resp?.snapshots?.okta_group_push?.captured_at

  const why = chain.slice(1).reverse().map(v => v.node).filter(n => n.link)
  const whyEl = (
    <section aria-labelledby="amap-why-h">
      <h3 id="amap-why-h" className="amap-dh">{why.length === 0 ? 'Start' : dir === 'out' ? `Why ${root.node.label} is linked to this ${KIND_LOWER[node.kind]}` : `Why this ${KIND_LOWER[node.kind]} is linked to ${root.node.label}`}</h3>
      {why.length === 0 ? <p className="text-sm text-text-dim m-0">This is where the map starts.</p> : (
        <ol className="list-none p-0 text-sm text-text m-0 flex flex-col gap-2 [overflow-wrap:anywhere]" data-testid="why-chain">
          {why.map((n, i) => <li key={n.key} className="grid grid-cols-[22px_1fr] gap-x-2"><span className="amap-step" aria-hidden="true">{i + 1}</span><span><strong>{KIND_LABEL[n.kind]}</strong> {n.label}: {grantReason(n.link!)}</span></li>)}
        </ol>
      )}
      {node.partial && <p className="text-xs text-warn mt-3 mb-0">{node.partial}. Members past that were not read, so an absent person is not shown as having no access.</p>}
    </section>
  )
  const leadsEl = (
    <section aria-labelledby="amap-leads-h">
      <h3 id="amap-leads-h" className="amap-dh">What this leads to</h3>
      <Leads node={node} facts={facts} dir={dir} />
    </section>
  )
  const factsEl = (
    <section aria-labelledby="amap-facts-h">
      <h3 id="amap-facts-h" className="amap-dh">Facts</h3>
      <FactList node={node} facts={facts} />
    </section>
  )
  const readEl = (
    <section aria-labelledby="amap-read-h">
      <h3 id="amap-read-h" className="amap-dh">Read from</h3>
      <dl className="m-0 flex flex-col gap-2.5 text-[0.8125rem]">
        <div><dt className="text-text-dim">OPA scan</dt><dd className="m-0">{opaTime ? formatDateTimeZone(opaTime) : 'No stored scan'}</dd></div>
        {(node.kind === 'group' || node.kind === 'okta_group' || node.kind === 'user') && <div><dt className="text-text-dim">Okta groups, rules and push</dt><dd className="m-0">{oktaTime ? formatDateTimeZone(oktaTime) : 'Not collected'}</dd></div>}
      </dl>
    </section>
  )
  const body = <div className="flex flex-col gap-5">{whyEl}{leadsEl}{factsEl}{readEl}</div>

  const header = (
    <div className="flex items-center gap-2.5">
      <span className={`inline-flex h-8 w-8 items-center justify-center border-[1.5px] border-accent-text bg-accent-dim text-accent-text ${node.side === 'opa' ? 'rounded-[7px]' : 'rounded-full'}`}><Icon size={16} aria-hidden="true" /></span>
      <div className="min-w-0 flex-1"><h2 id="amap-details-title" className="m-0 text-[1.0625rem] font-semibold [overflow-wrap:anywhere]" title={node.label}><BreakableName text={node.label} /></h2><p className="m-0 text-[0.8125rem] text-text-dim">{node.sub}</p></div>
      <button ref={closeRef} type="button" className="btn-secondary !px-0 w-11 h-11 justify-center" aria-label="Close details" onClick={onClose}><X size={16} aria-hidden="true" /></button>
    </div>
  )
  const actions = (
    <div className="flex flex-wrap gap-2">
      <button type="button" className="btn-secondary min-h-11" onClick={() => onStartFromHere(node)}>Start the map from here</button>
      <button type="button" className="btn-secondary min-h-11" onClick={() => onOpenIn(node)}>{OPEN_IN_LABEL[node.kind]}</button>
    </div>
  )

  if (mode === 'sheet') {
    return (
      <>
        <div className="amap-sheet-scrim" onClick={onClose} aria-hidden="true" />
        <section className="amap-sheet" role="dialog" aria-modal="true" aria-labelledby="amap-details-title" data-testid="map-details"
          onKeyDown={e => {
            // the sheet is modal: Tab and Shift+Tab stay inside it while it is open
            if (e.key !== 'Tab') return
            const f = Array.from(e.currentTarget.querySelectorAll<HTMLElement>('button:not([disabled]), a[href], input, select, textarea, [tabindex]:not([tabindex="-1"])'))
            if (!f.length) return
            const first = f[0], last = f[f.length - 1]
            if (e.shiftKey && document.activeElement === first) { e.preventDefault(); last.focus() }
            else if (!e.shiftKey && document.activeElement === last) { e.preventDefault(); first.focus() }
            else if (!e.currentTarget.contains(document.activeElement)) { e.preventDefault(); first.focus() }
          }}>
          <div className="px-4 pt-5 pb-2.5 border-b border-border-sub">{header}</div>
          <div className="overflow-auto px-4 py-3" aria-busy={loading}>{body}</div>
          <div className="px-4 py-3 border-t border-border">{actions}</div>
        </section>
      </>
    )
  }
  if (mode === 'dock') {
    return (
      <aside className="amap-dock" aria-labelledby="amap-details-title" data-testid="map-details" data-mode="dock" aria-busy={loading}>
        <div className="flex flex-wrap items-center gap-x-4 gap-y-2 px-4 pt-3 pb-3 border-b border-border-sub">
          <div className="min-w-0 flex-1 basis-72">{header}</div>
          {actions}
        </div>
        <div className="grid gap-x-8 gap-y-5 px-4 py-4 md:grid-cols-3 [overflow-wrap:anywhere]">
          <div className="flex flex-col gap-5">{whyEl}{leadsEl}</div>
          {factsEl}
          {readEl}
        </div>
      </aside>
    )
  }
  const snaps = PANE_WIDTHS as readonly number[]
  const move = (to: number) => { onPaneWidth?.(to) }
  return (
    <aside className="amap-panel relative border-l border-border p-4 overflow-x-hidden overflow-y-auto [overflow-wrap:anywhere] shrink-0 max-h-[820px] w-[var(--amap-pane)]" ref={el => { el?.style.setProperty('--amap-pane', `${paneWidth}px`) }} aria-labelledby="amap-details-title" data-testid="map-details" data-mode="pane" aria-busy={loading}>
      <div role="separator" aria-orientation="vertical" aria-label="Details width" aria-valuemin={snaps[0]} aria-valuemax={snaps[snaps.length - 1]} aria-valuenow={paneWidth}
        aria-valuetext={`Details width, ${paneWidth} pixels${paneWidth === 432 ? ', default' : ''}`} tabIndex={0} className="amap-grip"
        onKeyDown={e => {
          const i = snaps.indexOf(paneWidth)
          if (e.key === 'ArrowLeft') { move(snaps[Math.min(snaps.length - 1, i + 1)]); e.preventDefault() }
          else if (e.key === 'ArrowRight') { move(snaps[Math.max(0, i - 1)]); e.preventDefault() }
          else if (e.key === 'Home') { move(snaps[0]); e.preventDefault() }
          else if (e.key === 'End') { move(snaps[snaps.length - 1]); e.preventDefault() }
        }}
        onPointerDown={e => {
          const startX = e.clientX
          const startW = paneWidth
          const el = e.currentTarget
          el.setPointerCapture?.(e.pointerId)
          const up = (ev: PointerEvent) => { el.removeEventListener('pointerup', up); move(snapPane(startW + (startX - ev.clientX))) }
          el.addEventListener('pointerup', up)
        }} />
      {header}
      <div className="mt-4">{body}</div>
      <div className="mt-4">{actions}</div>
    </aside>
  )
}

function Leads({ node, facts, dir }: { node: MapNode; facts: Facts; dir: MapDir }) {
  if (node.kind === 'policy') {
    const rules = Array.isArray(facts.rules) ? (facts.rules as { name?: string | null; privileges?: string; conditions?: string[]; resources?: number | null }[]) : []
    return (
      <ul className="m-0 p-0 list-none text-sm">
        {rules.map((r, i) => (
          <li key={i} className="flex flex-col gap-0.5 py-1.5 border-t border-border-sub first:border-t-0">
            <span className="font-medium">{r.name ?? 'Rule'}</span>
            <span className="text-text-dim text-[0.8125rem]">{r.privileges}{r.resources != null ? `, ${plural(r.resources, 'resource', 'resources')}` : ''}</span>
            {(r.conditions ?? []).map(c => <span key={c} className="text-text-dim text-[0.8125rem]">{c}</span>)}
          </li>
        ))}
        {rules.length === 0 && <li className="text-text-dim">No rules in the stored snapshot.</li>}
      </ul>
    )
  }
  const n = node.child_count
  if (n === 0) return <p className="text-sm text-text-dim m-0">{node.link?.kind === 'in_okta_only' ? 'No path through this group.' : 'Nothing further in this direction.'}</p>
  return <p className="text-sm m-0">{childCountText(dir, node, true)}</p>
}

/** A name that may be long with no spaces (OPA_Group_Service_Account): break after _ - . and / first, so a break never lands mid-word. */
function BreakableName({ text }: { text: string }) {
  const parts = text.split(/(?<=[_\-./])/)
  return <>{parts.map((part, i) => <span key={i}>{part}{i < parts.length - 1 && <wbr />}</span>)}</>
}

function CopyId({ id }: { id: string }) {
  const [done, setDone] = useState(false)
  return (
    <span className="flex flex-wrap items-baseline gap-x-2 gap-y-0.5">
      <code className="font-mono text-xs [overflow-wrap:anywhere]" data-testid="map-id">{id}</code>
      <button type="button" className="text-accent-text underline underline-offset-2 text-xs shrink-0 min-h-11 min-w-11 px-3 -my-3.5 -mx-1.5" onClick={() => { void navigator.clipboard?.writeText(id).then(() => { setDone(true); setTimeout(() => setDone(false), 1500) }) }}>{done ? 'Copied' : 'Copy'}</button>
    </span>
  )
}

function FactList({ node, facts }: { node: MapNode; facts: Facts }) {
  const rows: [string, React.ReactNode][] = []
  if (node.kind === 'group') {
    rows.push(['Members in OPA', (num(facts.opa_members) ?? 0).toLocaleString()])
    if (facts.okta_members != null) rows.push(['Members in Okta', (num(facts.okta_members) ?? 0).toLocaleString()])
    if (num(facts.in_okta_only) != null && Array.isArray(facts.okta_sources) && facts.okta_sources.length) rows.push(['In Okta only', (num(facts.in_okta_only) ?? 0).toLocaleString()])
    const roles = Array.isArray(facts.roles) ? (facts.roles as string[]) : []
    rows.push(['OPA roles', roles.length ? roles.join(', ') : 'None'])
  } else if (node.kind === 'okta_group') {
    rows.push(['Members read', `${(num(facts.members_read) ?? 0).toLocaleString()}${facts.truncated ? ' (partly read)' : ''}`])
    const pushes = Array.isArray(facts.pushes_to) ? (facts.pushes_to as { name?: string; status?: string; last_push?: string | null; error_summary?: string | null }[]) : []
    for (const p of pushes) rows.push(['Push to OPA', `${pushes.length > 1 ? `${p.name ?? 'an OPA group'}: ` : ''}${(p.status ?? 'unknown').toLowerCase()} (matched by name)${p.last_push ? `, last ${formatDateTimeZone(p.last_push)}` : ''}${p.error_summary ? `, ${p.error_summary}` : ''}`])
    const rules = Array.isArray(facts.rules) ? (facts.rules as { name?: string | null; expression?: string | null }[]) : []
    rows.push(['Rule that assigns to the Okta group', rules.length ? rules.map(r => r.name ?? 'a rule').join(', ') : 'No rule'])
  } else if (node.kind === 'user') {
    rows.push(['E-mail', str(facts.email) ?? 'None'])
    rows.push(['OPA status', str(facts.status) ?? 'Unknown'])
    if (facts.okta_status) rows.push(['Okta status', String(facts.okta_status).toLowerCase()])
    rows.push(['OPA groups', (num(facts.opa_groups) ?? 0).toLocaleString()])
    if (facts.groups_unreadable) rows.push(['Groups', 'Could not be read at the scan'])
  } else if (node.kind === 'policy') {
    rows.push(['State', facts.active ? 'Active' : 'Inactive'])
    rows.push(['OPA groups', (num(facts.groups) ?? 0).toLocaleString()])
    const rel = Array.isArray(facts.relationships) ? (facts.relationships as { name?: string | null }[]) : []
    if (rel.length) rows.push(['Relationships', rel.map(r => r.name ?? 'a relationship').join(', ')])
    if (facts.truncated) rows.push(['Resources', 'Too many to seal; counts only'])
    if (facts.scope_partial) rows.push(['Assignments', 'Too large to seal: for those groups the whole list of the policy is shown'])
  } else {
    rows.push(['Kind', str(facts.kind_label) ?? 'Resource'])
    const fromScan = (node.hierarchy_from ?? facts.hierarchy_from) === 'latest_scan' ? ' (from the latest scan; the saved snapshot has none)' : ''
    if (facts.project) rows.push(['Project', `${String(facts.project)}${fromScan}`])
    if (facts.resource_group) rows.push(['Resource group', `${String(facts.resource_group)}${fromScan}`])
    if (typeof facts.contains === 'number') rows.push(['Holds', plural(facts.contains, 'item', 'items')])
    rows.push(['Policies', (num(facts.policies) ?? 0).toLocaleString()])
    if (facts.name_from === 'latest_scan') rows.push(['Name', `${node.label} (from the latest scan; the saved snapshot has none)`])
    else if (facts.name_sealed === false) rows.push(['Name', 'Not in this older snapshot; the id is shown'])
  }
  rows.push([`${KIND_LABEL[node.kind]} ID`, <CopyId key="id" id={node.id} />])
  return (
    <dl className="flex flex-col gap-2.5 m-0 text-[0.8125rem]" data-testid="map-facts">
      {rows.map(([k, v], i) => <div key={`${k}-${i}`} className="flex flex-col gap-0.5 min-w-0"><dt className="text-text-dim">{k}</dt><dd className="m-0 min-w-0 [overflow-wrap:anywhere]">{v}</dd></div>)}
    </dl>
  )
}
