import { Fragment } from 'react'
import { AppWindow, ChevronRight, Shield } from 'lucide-react'
import type { HistoryGap, HistoryRow } from '../../types/changeHistory'
import { Badge, type Tone } from '../ui/Badge'
import { Note } from '../ui/Note'
import { CHANGE_LABELS, dayHeading, errorWords, eventsText, exactTime, marginText, noEventLines, plural, shortTime, soFar, windowText, zoneLabel } from '../../utils/changeHistory'

const CHANGE_TONE: Record<string, Tone> = { added: 'ok', changed: 'neutral', removed: 'bad', became_unreadable: 'warn' }

import { type FeedItem as Item } from '../../utils/changeHistory'
import { ReadUntil } from './UnreadLogNote'

function gapText(g: HistoryGap): string {
  return `The Okta read of ${g.kind === 'okta_apps' ? 'apps' : 'policies'} at ${shortTime(g.at)} did not finish: ${errorWords(g.error_code, g.status)}.`
}

export function FeedList({ items, onOpen }: { items: Item[]; onOpen: (row: HistoryRow) => void }) {
  const zone = zoneLabel()
  return (
    <div className="card overflow-hidden">
      <div className="hidden grid-cols-[minmax(0,1.1fr)_minmax(0,1.5fr)_minmax(0,1fr)_minmax(0,1fr)] gap-x-6 border-b border-border bg-bg-subtle px-4 py-2 text-[0.8125rem] font-semibold text-text-dim min-[1200px]:grid" aria-hidden="true">
        <div>Object</div><div>What changed</div><div>Seen between, {zone}</div><div>System Log events</div>
      </div>
      <div>
        {items.map(item => item.kind === 'rows' ? (
          <section key={item.key} aria-labelledby={`ch-day-${item.day}`}>
            <h2 id={`ch-day-${item.day}`} className="border-b border-border-sub bg-bg-card px-4 py-2.5 text-[0.8125rem] font-semibold text-text">
              {dayHeading(item.rows[0].seen_at)} <span className="ml-2 font-normal text-text-faint">{plural(item.rows.length, 'change')}</span>
            </h2>
            <ul className="m-0 list-none p-0">
              {item.rows.map(r => <Row key={r.version_id} row={r} onOpen={onOpen} />)}
            </ul>
          </section>
        ) : (
          <Fragment key={item.key}>
            <h2 className="border-b border-border-sub px-4 py-2.5 text-[0.8125rem] font-semibold text-text">{dayHeading(item.day + 'T12:00:00')} <span className="ml-2 font-normal text-text-faint">read did not finish</span></h2>
            <div className="px-4 py-3">
              <Note tone="warn">
                <strong>{item.gaps.map(gapText).join(' ')}</strong> Nothing was marked as removed. A change made then shows in the window of the next read that finished.
              </Note>
            </div>
          </Fragment>
        ))}
      </div>
    </div>
  )
}

function Row({ row, onOpen }: { row: HistoryRow; onOpen: (row: HistoryRow) => void }) {
  const Icon = row.object_type === 'okta_app' ? AppWindow : Shield
  const events = eventsText(row)
  const none = noEventLines(row)
  const margin = marginText(row)
  const partlyRead = soFar(row) && !!events
  const label = `${row.name ?? row.object_id}, ${row.object_label}`
  return (
    <li className="grid grid-cols-1 gap-x-6 gap-y-2 border-b border-border-sub px-4 py-3.5 last:border-b-0 min-[1200px]:grid-cols-[minmax(0,1.1fr)_minmax(0,1.5fr)_minmax(0,1fr)_minmax(0,1fr)]">
      <div className="flex min-w-0 items-start gap-3">
        <span aria-hidden="true" className="mt-0.5 flex h-8 w-8 shrink-0 items-center justify-center rounded-[var(--radius-sm)] border border-accent-border bg-accent-dim text-accent-text"><Icon size={16} /></span>
        <div className="min-w-0">
          <div className="break-words text-sm font-semibold text-text">{row.name ?? row.object_id}</div>
          <div className="text-xs text-text-faint">{row.object_label}</div>
        </div>
      </div>
      <div className="min-w-0">
        <div className="flex flex-wrap items-center gap-1.5">
          <Badge tone={CHANGE_TONE[row.change] ?? 'neutral'}>{CHANGE_LABELS[row.change]}</Badge>
          {row.partial && <Badge tone="warn">Part not fully read</Badge>}
        </div>
        <p className="mt-1.5 text-sm text-text">{row.change === 'removed' ? removedText(row) : row.what_changed}</p>
        <button type="button" data-version-id={row.version_id} onClick={() => onOpen(row)} className="mt-1 inline-flex min-h-6 items-center gap-0.5 text-[0.8125rem] font-medium text-accent-text underline underline-offset-2 max-sm:min-h-11">
          View changes <span className="sr-only">to {label}</span> <ChevronRight size={13} aria-hidden="true" />
        </button>
      </div>
      <div className="min-w-0 text-sm text-text">
        <span className="block text-xs text-text-faint min-[1200px]:sr-only">Seen between</span>
        <span title={`${exactTime(row.window_from)} to ${exactTime(row.seen_at)}`}>{windowText(row.window_from, row.seen_at)}</span>
      </div>
      <div className="min-w-0 text-sm">
        <span className="sr-only">System Log events: </span>
        {events ? <span className="break-words text-text">{events}</span> : (
          <>
            <span className="text-text">{none.head}</span>
            {none.reason && <span className="mt-0.5 block text-xs text-text-faint">{none.reason}</span>}
          </>
        )}
        {partlyRead && <span className="mt-0.5 block text-xs text-text-faint">{row.coverage?.state === 'unknown' ? 'No record of reading the System Log for this window.' : <>Partly read: System Log read up to <ReadUntil iso={row.coverage?.read_until} />.</>}</span>}
        {margin && <span className="mt-0.5 block text-xs text-text-faint">Also {margin}. Open the change to see {(row.events_margin_total ?? 0) + (row.events_elsewhere_total ?? 0) === 1 ? 'it' : 'them'}.</span>}
      </div>
    </li>
  )
}

function removedText(row: HistoryRow): string {
  const deleted = row.events.some(e => e.event_type.endsWith('.delete'))
  return deleted ? 'Deleted in Okta (System Log delete event).' : `Not in the complete read of ${shortTime(row.seen_at)}. OCW cannot tell whether it was deleted.`
}
