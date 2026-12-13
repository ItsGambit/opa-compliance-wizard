import { useMemo, useState } from 'react'
import { ArrowDown, ArrowUp, ChevronsUpDown } from 'lucide-react'
import type { MapChainNode, MapDir, MapKind, MapPathRow, MapTotals } from '../../types/accessMap'
import { grantWords, plural } from '../../utils/accessMapText'
import { Badge } from '../ui/Badge'

// The List view of the Access map (5.62.0): the same paths as a real table, one row per path (a row stands for many paths when a policy
// reaches many resources, and says how many in its Paths column). It is the full alternative to the drawing, not a fallback: sortable
// headers, rows to review first, a "show only to review" filter, the same details, the same export. Below 560 px the rows are cards.

type SortKey = 'okta' | 'rule' | 'group' | 'named' | 'policy' | 'grant' | 'leaf' | 'paths' | 'project'
const REVIEW_WORDS: Record<string, string> = { opa_only: 'In OPA only', in_okta_only: 'In Okta only', push_error: 'Push error', policy_inactive: 'Policy inactive', okta_inactive: 'Suspended in Okta', opa_disabled: 'Disabled in OPA' }
/** Why a row is to review, in the words the map uses on its links. */
const REVIEW_ORDER = ['policy_inactive', 'opa_disabled', 'okta_inactive', 'push_error', 'in_okta_only', 'opa_only']
/** Every reason the row is to review, the most important first. A row through an inactive policy never says "In OPA only": that is not why it reaches nothing. */
function reviewReasons(r: MapPathRow): string[] {
  const kinds = new Set<string>(r.chain.map(n => n.link?.kind as string | undefined).filter((k): k is string => !!k && !!REVIEW_WORDS[k]))
  if (kinds.has('policy_inactive')) kinds.delete('opa_only')
  const words = REVIEW_ORDER.filter(k => kinds.has(k)).map(k => REVIEW_WORDS[k])
  return words.length ? words : ['To review']
}
const reviewBadges = (r: MapPathRow) => reviewReasons(r).map(w => <Badge key={w} tone="warn">{w}</Badge>)
const find = (chain: MapChainNode[], kind: MapKind) => chain.find(n => n.kind === kind)

export const NOT_LISTED_BEFORE_NAMING = 'Not listed for this date: OCW releases before 5.68.0 did not list servers for label rules that reached more than one resource group.'

function cells(r: MapPathRow, dir: MapDir, beforeNaming = false) {
  const og = find(r.chain, 'okta_group')
  const g = find(r.chain, 'group')
  const pol = find(r.chain, 'policy')
  const named = dir === 'out' ? pol?.link : g?.link
  const leafText = r.leaf
    ? `${r.leaf.count.toLocaleString()} ${r.leaf.kind === 'resource' ? (Object.keys(r.leaf.by_kind).length === 1 ? Object.keys(r.leaf.by_kind)[0].toLowerCase() + (r.leaf.count === 1 ? '' : 's') : 'resources') : r.leaf.count === 1 ? 'person' : 'people'}`
    : r.end === 'in_okta_only' ? 'None through this group' : r.chain.some(n => n.link?.kind === 'policy_inactive') ? 'None: the policy is inactive' : beforeNaming && pol?.not_listed_before_naming ? NOT_LISTED_BEFORE_NAMING : 'None'
  const sample = r.leaf && r.leaf.count > 1 ? `${r.leaf.sample.slice(0, 3).join(', ')}${r.leaf.count > 3 ? ` and ${(r.leaf.count - 3).toLocaleString()} more` : ''}` : r.leaf?.sample[0] ?? ''
  // a resource group or project start: every link is "contains", so a row is named by its project (5.63.0: the phone List named every row after the resource group)
  const below = r.chain.slice(1)
  const holds = below.length > 0 && below.every(n => n.link?.kind === 'contains')
  const proj = holds ? below.find(n => n.sub === 'Project') : undefined
  return {
    holds, project: proj?.label ?? '', heading: holds ? (proj ?? below[0]).label : '',
    okta: og?.label ?? '', rule: og ? (og.link?.rules?.length ? og.link.rules.join('; ') : 'No rule') : '', group: g?.label ?? (r.end === 'in_okta_only' ? '' : ''),
    grant: grantWords(r.chain.find(n => n.link?.kind === 'grant')?.link?.caption ?? ''),
    named: named?.kind === 'assignment' ? 'By assignment' : named?.kind === 'named' ? 'Named in policy' : '', policy: pol?.label ?? '', leafText, sample,
    note: r.end === 'in_okta_only' ? 'No path through this group' : '',
  }
}

export function MapList({ rows, dir, totals, rootLabel, hasOkta, reviewOnly, onReviewOnly, hasMore, onMore, loading, compact, onOpenNode, beforeNaming = false }: {
  /** The date shown was counted before the naming rules of 5.68.0: a policy with nothing listed says why. */
  beforeNaming?: boolean
  
  rows: MapPathRow[]
  dir: MapDir
  totals: MapTotals | undefined
  rootLabel: string
  hasOkta: boolean
  reviewOnly: boolean
  onReviewOnly: (v: boolean) => void
  hasMore: boolean
  onMore: () => void
  loading: boolean
  compact: boolean
  onOpenNode: (n: MapChainNode) => void
}) {
  const [sort, setSort] = useState<{ key: SortKey; desc: boolean } | null>(null)
  const sorted = useMemo(() => {
    if (!sort) return rows
    const val = (r: MapPathRow, k: SortKey): string | number => { const c = cells(r, dir, beforeNaming); return k === 'paths' ? r.paths : k === 'leaf' ? c.leafText : c[k] }
    return [...rows].sort((a, b) => {
      const x = val(a, sort.key), y = val(b, sort.key)
      const d = typeof x === 'number' && typeof y === 'number' ? x - y : String(x).localeCompare(String(y), undefined, { numeric: true })
      return sort.desc ? -d : d
    })
  }, [rows, sort, dir])
  const heading = totals
    ? (dir === 'out'
      ? `${plural(totals.paths, 'path', 'paths')} to ${plural(totals.distinct.resource, 'resource', 'resources')}, in ${plural(totals.rows, 'row', 'rows')}`
      : `${plural(totals.paths, 'path', 'paths')} from ${plural(totals.distinct.user || 0, 'person', 'people')}, in ${plural(totals.rows, 'row', 'rows')}`)
    : 'Loading the paths…'

  const hasGrant = rows.some(r => cells(r, dir, beforeNaming).grant)       // a grant is on a row only when its path ends at one resource; the column appears when any row has one
  const holds = rows.length > 0 && rows.every(r => cells(r, dir, beforeNaming).holds)
  const cols: { key: SortKey; label: string; show: boolean; className?: string }[] = holds
    ? [{ key: 'project', label: 'Project', show: rows.some(r => cells(r, dir, beforeNaming).project) }, { key: 'leaf', label: 'Items', show: true }, { key: 'paths', label: 'Paths', show: true, className: 'text-right' }]
    : dir === 'out'
    ? [{ key: 'okta', label: 'Okta group', show: hasOkta }, { key: 'rule', label: 'Rule that assigns to the Okta group', show: hasOkta }, { key: 'group', label: 'OPA group', show: true }, { key: 'named', label: 'How the group is named', show: true },
      { key: 'policy', label: 'Policy', show: true }, { key: 'grant', label: 'Grant', show: hasGrant }, { key: 'leaf', label: 'Resources', show: true }, { key: 'paths', label: 'Paths', show: true, className: 'text-right' }]
    : [{ key: 'policy', label: 'Policy', show: true }, { key: 'group', label: 'OPA group', show: true }, { key: 'named', label: 'How the group is named', show: true }, { key: 'okta', label: 'Okta group', show: hasOkta },
      { key: 'grant', label: 'Grant', show: hasGrant }, { key: 'leaf', label: 'People', show: true }, { key: 'paths', label: 'Paths', show: true, className: 'text-right' }]
  const visible = cols.filter(c => c.show)

  const head = (
    <div className="flex flex-wrap items-center justify-between gap-2 px-3.5 py-3">
      <h2 className="m-0 text-[0.9375rem] font-normal" aria-live="polite">{rootLabel ? <strong className="font-semibold">{heading}</strong> : heading}</h2>
      {sort && hasMore && totals && <p className="m-0 basis-full text-xs text-text-dim" role="status" data-testid="sort-scope">Sorted within the {rows.length.toLocaleString()} rows loaded so far, not all {totals.rows.toLocaleString()}. Show more adds the next rows at the end.</p>}
      {totals && totals.review_rows > 0 && (
        <button type="button" className="amap-chip is-warn min-h-11 sm:min-h-7" aria-pressed={reviewOnly} onClick={() => onReviewOnly(!reviewOnly)}>
          {reviewOnly ? 'Show all rows' : `Show only ${totals.review_rows.toLocaleString()} to review`}
        </button>
      )}
    </div>
  )

  if (compact) {
    return (
      <section className="card p-0" aria-label="Paths as a list" data-testid="map-list">
        {head}
        <ul className="m-0 p-0 list-none px-3">
          {sorted.map((r, i) => {
            const c = cells(r, dir, beforeNaming)
            return (
              <li key={i} className={`py-3 border-t border-border-sub ${r.review ? '-mx-3 px-3 bg-warn-soft/60' : ''}`}>
                <h3 className="m-0 mb-1.5 text-[0.9375rem] font-semibold">{c.note ? 'No path through this group' : (c.group || c.policy || c.heading || rootLabel)}{r.review && <span className="ml-2 align-middle inline-flex flex-wrap gap-1">{reviewBadges(r)}</span>}</h3>
                <ol className="m-0 p-0 list-none text-[0.8125rem]">
                  {c.okta && <li className="grid grid-cols-[84px_minmax(0,1fr)] [overflow-wrap:anywhere] gap-x-2 py-0.5"><span className="text-text-dim">Okta group</span><span>{c.okta}</span></li>}
                  {c.group && <li className="grid grid-cols-[84px_minmax(0,1fr)] [overflow-wrap:anywhere] gap-x-2 py-0.5"><span className="text-text-dim">OPA group</span><span>{c.group}{c.named && <em className="block not-italic text-text-dim">{c.named}</em>}</span></li>}
                  {c.policy && <li className="grid grid-cols-[84px_minmax(0,1fr)] [overflow-wrap:anywhere] gap-x-2 py-0.5"><span className="text-text-dim">Policy</span><span>{c.policy}</span></li>}
                  {c.project && <li className="grid grid-cols-[84px_minmax(0,1fr)] [overflow-wrap:anywhere] gap-x-2 py-0.5"><span className="text-text-dim">Project</span><span>{c.project}</span></li>}
                  <li className="grid grid-cols-[84px_minmax(0,1fr)] [overflow-wrap:anywhere] gap-x-2 py-0.5"><span className="text-text-dim">{c.holds ? 'Items' : dir === 'out' ? 'Resources' : 'People'}</span><span>{c.leafText}{c.sample && <em className="block not-italic text-text-dim">{c.sample}</em>}</span></li>
                </ol>
              </li>
            )
          })}
        </ul>
        {hasMore && <button type="button" className="btn-secondary mx-3 my-3 min-h-11 w-[calc(100%-1.5rem)] justify-center" onClick={onMore} disabled={loading}>{loading ? 'Loading…' : 'Show 50 more'}</button>}
        {rows.length === 0 && !loading && <p className="px-3.5 pb-3 text-sm text-text-dim">No paths in the stored snapshots.</p>}
      </section>
    )
  }

  return (
    <section className="card p-0 overflow-hidden" aria-label="Paths as a list" data-testid="map-list">
      {head}
      <div className="overflow-x-auto" role="region" aria-label="Paths, scrolls sideways" tabIndex={0}>
        <table className="w-full text-[0.8125rem] border-collapse">
          <thead>
            <tr>
              {visible.map(c => {
                const active = sort?.key === c.key
                return (
                  <th key={c.key} scope="col" aria-sort={active ? (sort!.desc ? 'descending' : 'ascending') : 'none'}
                    className={`px-2.5 py-2 text-left align-bottom text-xs font-semibold text-text-dim bg-bg-subtle border-y border-border first:pl-3.5 last:pr-3.5 ${c.className ?? ''}`}>
                    <button type="button" className="inline-flex items-center gap-1 text-left bg-transparent border-0 p-0 font-[inherit] text-[inherit] cursor-pointer" onClick={() => setSort(active && !sort!.desc ? { key: c.key, desc: true } : { key: c.key, desc: false })}>
                      {c.label}
                      {active ? (sort!.desc ? <ArrowDown size={12} aria-hidden="true" /> : <ArrowUp size={12} aria-hidden="true" />) : <ChevronsUpDown size={12} aria-hidden="true" className="opacity-70" />}
                    </button>
                  </th>
                )
              })}
            </tr>
          </thead>
          <tbody>
            {sorted.map((r, i) => {
              const c = cells(r, dir, beforeNaming)
              const single = r.leaf && r.leaf.count === 1
              const resNode = r.chain[r.chain.length - 1]
              return (
                <tr key={i} className={r.review ? 'bg-warn-soft/60' : ''}>
                  {visible.map(col => {
                    const v = col.key === 'leaf' ? c.leafText : col.key === 'paths' ? r.paths.toLocaleString() : c[col.key]
                    return (
                      <td key={col.key} className={`px-2.5 py-2 align-top border-b border-border-sub first:pl-3.5 last:pr-3.5 ${col.className ?? ''} ${col.key === 'paths' ? 'tabular-nums' : ''}`}>
                        {col.key === 'leaf'
                          ? <>{single && resNode ? <button type="button" className="text-accent-text underline underline-offset-2 bg-transparent border-0 p-0 text-left cursor-pointer" onClick={() => onOpenNode(resNode)}>{r.leaf!.sample[0]}</button> : v}
                              {c.sample && !single && <small className="block text-xs text-text-dim">{c.sample}</small>}</>
                          : col.key === 'group'
                            ? <>{c.note ? <><span>{v}</span><small className="block text-xs text-warn font-semibold">{c.note}</small></> : v}{r.review && !c.note && <small className="flex flex-wrap gap-1">{reviewBadges(r)}</small>}</>
                            : v}
                      </td>
                    )
                  })}
                </tr>
              )
            })}
            {rows.length === 0 && !loading && <tr><td colSpan={visible.length} className="px-3.5 py-3 text-text-dim">No paths in the stored snapshots.</td></tr>}
          </tbody>
        </table>
      </div>
      {hasMore && <div className="p-3"><button type="button" className="btn-secondary" onClick={onMore} disabled={loading}>{loading ? 'Loading…' : 'Show 50 more'}</button></div>}
    </section>
  )
}
