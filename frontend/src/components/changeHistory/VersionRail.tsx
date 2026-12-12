import { useRef } from 'react'
import type { HistoryObject, HistoryVersion } from '../../types/changeHistory'
import { Badge } from '../ui/Badge'
import { CHANGE_LABELS, exactTime, noEventHead, plural, shortTime, soFar, zoneLabel } from '../../utils/changeHistory'

export interface RailState { key: string; number: number; version: HistoryVersion | null }

/** The versions of one object, newest first. Each version button is named with its number, whether it is the current one and which side of the
 * comparison it is ("v5, current, seen 10 Dec 06:02, shown as After"); Up and Down move between them. Partial reads are dashed markers: they are
 * not versions and are not counted. */
export function VersionRail({ object, states, markers, beforeKey, afterKey, onPick, onCompare }: {
  object: HistoryObject
  states: RailState[]
  markers: HistoryVersion[]
  beforeKey: string
  afterKey: string
  onPick: (key: string) => void
  onCompare: (afterKey: string, beforeKey: string) => void
}) {
  const ref = useRef<HTMLOListElement>(null)
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (e.key !== 'ArrowDown' && e.key !== 'ArrowUp' && e.key !== 'Home' && e.key !== 'End') return
    const els = Array.from(ref.current?.querySelectorAll<HTMLButtonElement>('button[data-version]') ?? [])
    const at = els.indexOf(document.activeElement as HTMLButtonElement)
    if (at < 0) return
    e.preventDefault()
    els[e.key === 'Home' ? 0 : e.key === 'End' ? els.length - 1 : Math.max(0, Math.min(els.length - 1, at + (e.key === 'ArrowDown' ? 1 : -1)))].focus()
  }
  const tabKey = states.some(s => s.key === afterKey) ? afterKey : states[0]?.key      // one tab stop in the list; the arrow keys move within it
  // markers sit between the states they fall between, by time
  const items: ({ t: 'state'; s: RailState; i: number } | { t: 'marker'; m: HistoryVersion })[] = []
  states.forEach((s, i) => {
    const seen = s.version?.seen_at ?? object.first_seen_at
    for (const m of markers) if (!items.some(x => x.t === 'marker' && x.m === m) && m.seen_at >= seen && (i === 0 || m.seen_at < (states[i - 1].version?.seen_at ?? '9'))) items.push({ t: 'marker', m })
    items.push({ t: 'state', s, i })
  })
  const unplaced = markers.filter(m => !items.some(x => x.t === 'marker' && x.m === m))
  return (
    <section aria-labelledby="ch-versions" className="card">
      <div className="border-b border-border px-4 py-3"><h2 id="ch-versions" className="text-sm font-semibold text-text">Versions <span className="font-normal text-text-faint">({object.versions_kept} kept)</span></h2></div>
      <p className="border-b border-border-sub px-4 py-2.5 text-xs text-text-dim">Choose a version to compare. Up and Down move between versions.</p>
      <ol ref={ref} onKeyDown={onKeyDown} className="m-0 list-none p-0" aria-label="Versions, newest first">
        {[...unplaced.map(m => ({ t: 'marker' as const, m })), ...items].map(x => x.t === 'marker' ? (
          <li key={`m${x.m.version_id}`} className="border-b border-border-sub px-4 py-3">
            <div className="flex items-center gap-2"><Badge tone="warn">Partial read</Badge><span className="text-[0.8125rem] text-text-dim"><time dateTime={x.m.seen_at} title={exactTime(x.m.seen_at)}>{shortTime(x.m.seen_at)}</time></span></div>
            <p className="mt-1 text-xs text-text-dim">{x.m.what_changed || 'Part of this object could not be read.'} Not a version, and not counted toward the {object.versions_kept} kept.</p>
          </li>
        ) : (
          <RailItem key={x.s.key} s={x.s} current={x.i === 0} object={object} before={x.s.key === beforeKey} after={x.s.key === afterKey} tabStop={x.s.key === tabKey}
            older={states[x.i + 1]} onPick={onPick} onCompare={onCompare} />
        ))}
      </ol>
      <p className="px-4 py-3 text-xs text-text-faint">
        Times are in {zoneLabel()}. {object.versions_pruned > 0 ? `Older versions not listed: ${object.versions_pruned.toLocaleString()}. The sealed snapshots are kept. ` : ''}A partial read is shown with a dashed marker.
      </p>
    </section>
  )
}

function RailItem({ s, current, object, before, after, tabStop, older, onPick, onCompare }: {
  s: RailState; current: boolean; object: HistoryObject; before: boolean; after: boolean; tabStop: boolean; older: RailState | undefined
  onPick: (key: string) => void; onCompare: (afterKey: string, beforeKey: string) => void
}) {
  const v = s.version
  const seen = v ? v.seen_at : object.first_seen_at
  const side = after ? 'shown as After' : before ? 'shown as Before' : ''
  const name = `v${s.number}${current ? ', current' : ''}, seen ${shortTime(seen)}${side ? `, ${side}` : ''}`
  const first = !v && object.first_is_baseline && object.versions_pruned === 0
  return (
    <li className={`border-b border-border-sub px-4 py-3 last:border-b-0 ${after ? 'bg-accent-dim' : before ? 'bg-bg-subtle' : ''}`}>
      <div className="flex flex-wrap items-center gap-1.5">
        <button type="button" data-version aria-current={after ? 'true' : undefined} tabIndex={tabStop ? 0 : -1} aria-label={name} onClick={() => onPick(s.key)}
          className="min-h-6 rounded-[var(--radius-sm)] text-sm font-semibold text-accent-text underline underline-offset-2 max-sm:min-h-11 max-sm:px-1">v{s.number}</button>
        {current && <Badge tone="info">Current</Badge>}
        {v ? <Badge tone={v.change === 'removed' ? 'bad' : v.change === 'added' ? 'ok' : 'neutral'}>{CHANGE_LABELS[v.change]}</Badge> : <Badge tone="info">{first ? 'First recorded' : 'Oldest kept'}</Badge>}
        {after && <Badge tone="outline">After</Badge>}
        {before && <Badge tone="outline">Before</Badge>}
      </div>
      {v ? (
        <>
          <p className="mt-1 text-[0.8125rem] text-text">{v.change === 'removed' ? 'No longer in the complete read' : v.what_changed}</p>
          <p className="text-xs text-text-dim">Seen <time dateTime={v.seen_at} title={exactTime(v.seen_at)}>{shortTime(v.seen_at)}</time></p>
          <p className="text-xs text-text-dim">First seen after <time dateTime={v.window_from} title={exactTime(v.window_from)}>{shortTime(v.window_from)}</time></p>
          <p className="text-xs text-text-dim">{v.events_total ? plural(v.events_total, 'System Log event') + (soFar(v) ? ' so far' : '') : noEventHead(v)}</p>
        </>
      ) : (
        <>
          <p className="mt-1 text-[0.8125rem] text-text">{first ? `First read of this ${object.object_label.replace(/^Okta /, '')}` : 'Earliest version still listed'}</p>
          <p className="text-xs text-text-dim">Seen <time dateTime={seen} title={exactTime(seen)}>{shortTime(seen)}</time></p>
          {first && <p className="text-xs text-text-dim">OCW’s first read of this {object.object_label.replace(/^Okta /, '')}</p>}
        </>
      )}
      {older && (
        <button type="button" className="mt-1 min-h-6 text-[0.8125rem] font-medium text-accent-text underline underline-offset-2 max-sm:min-h-11" onClick={() => onCompare(s.key, older.key)}>
          Compare v{s.number} with v{older.number}
        </button>
      )}
    </li>
  )
}
