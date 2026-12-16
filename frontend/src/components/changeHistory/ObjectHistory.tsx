import { useEffect, useMemo, useRef, useState } from 'react'
import { Download, Loader2, RefreshCw } from 'lucide-react'
import { downloadChangeHistory } from '../../api/client'
import { useChangeHistoryDiff, useChangeHistoryObject } from '../../api/hooks'
import { useChangeHistoryRefresh } from '../../hooks/useChangeHistoryRefresh'
import { useRefreshActions, useRefreshStatus } from '../../hooks/useRefresh'
import { toast } from '../../hooks/useToast'
import type { ApiErrorBody } from '../../types'
import type { HistoryEvent, HistoryVersion } from '../../types/changeHistory'
import { Badge } from '../ui/Badge'
import { Note } from '../ui/Note'
import { Segmented } from '../ui/Segmented'
import { ActionMenu } from '../ActionMenu'
import { Select } from '../Select'
import { CopyButton } from './CopyButton'
import { DiffGrid, DiffLegend } from './DiffGrid'
import { EvidenceBlock } from './EvidenceBlock'
import { ExportInfoDialog } from './ExportInfoDialog'
import { ReadUntil, UnreadLogNote } from './UnreadLogNote'
import { VersionRail, type RailState } from './VersionRail'
import { describeOps, eventWords, exactTime, noEventLines, plural, sectionLabel, shortTime, soFar, utcText, windowText, zoneLabel } from '../../utils/changeHistory'

/** One object's history: versions on the left, what changed between two of them on the right. On a phone the changes come first and the versions after. */
export function ObjectHistory({ environment, object, version, onBack }: { environment: string; object: { type: string; id: string }; version?: number | null; onBack: () => void }) {
  const q = useChangeHistoryObject(environment, object.type, object.id)
  const data = q.data
  const rows = useMemo(() => (data?.versions ?? []).filter(v => !v.marker), [data])
  const markers = useMemo(() => (data?.versions ?? []).filter(v => v.marker), [data])
  const states: RailState[] = useMemo(() => {
    const list: RailState[] = rows.map(v => ({ key: String(v.version_id), number: v.number ?? 0, version: v }))
    const oldest = rows[rows.length - 1]
    if (oldest && oldest.change !== 'added' && oldest.number) list.push({ key: 'base', number: oldest.number - 1, version: null })
    if (!oldest && data) list.push({ key: 'base', number: 1, version: null })
    return list
  }, [rows, data])
  const [afterKey, setAfterKey] = useState('')
  const [beforeKey, setBeforeKey] = useState('')
  const [inline, setInline] = useState(false)
  const [infoOpen, setInfoOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const exportRef = useRef<HTMLButtonElement | null>(null)
  const h1Ref = useRef<HTMLHeadingElement | null>(null)
  useChangeHistoryRefresh(environment)
  // arriving from the list: the page's heading takes focus so a screen reader says where it is
  useEffect(() => { if (data) h1Ref.current?.focus() }, [!!data]) // eslint-disable-line react-hooks/exhaustive-deps
  // The version the link named is After and the one before it is Before; a version that has been pruned (or never existed) falls back to the newest. This is
  // applied when the object or the named version changes, not when the data is fetched again: a finished read must not undo the person's own choice.
  const applied = useRef('')
  useEffect(() => {
    if (!states.length) return
    const key = `${object.type}:${object.id}:${version ?? ''}`
    const choose = (at: number) => { setAfterKey(states[at].key); setBeforeKey((states[at + 1] ?? states[at]).key) }
    if (applied.current !== key) {
      applied.current = key
      choose(version ? Math.max(0, states.findIndex(s => s.key === String(version))) : 0)
    } else if (!states.some(s => s.key === afterKey)) choose(0)                 // the chosen version no longer exists: the newest
  }, [states, version, object.type, object.id, afterKey])
  const after = states.find(s => s.key === afterKey)
  const before = states.find(s => s.key === beforeKey)
  const afterIdx = states.findIndex(s => s.key === afterKey)
  const beforeIdx = states.findIndex(s => s.key === beforeKey)
  const comparable = afterIdx >= 0 && beforeIdx > afterIdx
  const pick = useMemo(() => {
    if (!comparable || !after?.version) return null
    if (beforeIdx === afterIdx + 1) return { version: after.version.version_id } // the version's own before and after
    return { from: before?.version ? before.version.version_id : ('base' as const), to: after.version.version_id }
  }, [comparable, after, before, beforeIdx, afterIdx])
  const diff = useChangeHistoryDiff(environment, object.type, object.id, pick)
  const { start } = useRefreshActions(environment)
  const running = useRefreshStatus(environment).data?.status === 'running'
  const afterVersion = after?.version ?? null
  const onlyBaseline = !!data && rows.length === 0

  useEffect(() => {
    const vid = Number(afterKey)
    if (!Number.isInteger(vid) || vid <= 0 || !afterKey) return
    const next = `#/reports/change_history?object=${object.type}:${encodeURIComponent(object.id)}&v=${vid}`
    if (window.location.hash !== next) window.history.replaceState(window.history.state, '', next)   // a copied link shows this comparison; no new history entry
  }, [afterKey, object.type, object.id])

  const pickState = (key: string) => {
    const i = states.findIndex(s => s.key === key)
    setAfterKey(key)
    if (beforeIdx <= i) setBeforeKey((states[i + 1] ?? states[i]).key)
  }
  const download = async () => {
    setBusy(true)
    try { await downloadChangeHistory(environment, 'json', { type: object.type, id: object.id }) }
    catch (e) { toast({ title: 'Could not download the JSON', description: (e as Error & { body?: ApiErrorBody }).message, variant: 'error' }) }
    finally { setBusy(false) }
  }

  if (q.isLoading) return <div className="card p-4 text-sm text-text-faint" role="status">Loading this object’s history…</div>
  if (q.isError || !data) {
    return (
      <div className="flex flex-col gap-3">
        <nav aria-label="Breadcrumb" className="text-sm"><button type="button" className="font-medium text-accent-text underline underline-offset-2" onClick={onBack}>Change history</button></nav>
        <div className="card p-4 text-sm text-loss" role="alert">{(q.error as Error & { body?: ApiErrorBody })?.message ?? 'Could not load this object’s history.'}{(q.error as { status?: number } | null)?.status === 404 ? ' It is older than the history OCW keeps, or in another environment.' : ''}</div>
      </div>
    )
  }
  const o = data.object
  const noun = o.object_label.replace(/^Okta /, '')
  const unknownNow = Array.from(new Set(rows.flatMap(v => v.summary.unknown ?? []).concat(markers.flatMap(m => m.summary.unknown ?? []))))
  const fromWord = (s: RailState | undefined) => (s ? `v${s.number}${s.version ? ` · seen ${shortTime(s.version.seen_at)}` : ` · seen ${shortTime(o.first_seen_at)}`}` : '')
  const options = states.map(s => ({ value: s.key, label: `v${s.number} · seen ${shortTime(s.version ? s.version.seen_at : o.first_seen_at)}` }))
  const parts = diff.data?.parts ?? []
  const diffError = parts.find(p => p.error)?.error
  const unknownInDiff = Array.from(new Set(parts.flatMap(p => p.unknown)))

  return (
    <div className="flex flex-col gap-4">
      <nav aria-label="Breadcrumb" className="text-sm">
        <ol className="m-0 flex list-none items-center gap-2 p-0">
          <li><button type="button" className="font-medium text-accent-text underline underline-offset-2" onClick={onBack}>Change history</button></li>
          <li aria-hidden="true" className="text-text-faint">›</li>
          <li aria-current="page" className="text-text-dim">{o.name ?? o.object_id}</li>
        </ol>
      </nav>
      <header className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
        <div className="min-w-0">
          <h1 ref={h1Ref} tabIndex={-1} className="break-words text-2xl font-semibold leading-tight text-text outline-none min-[760px]:text-[1.75rem]">{o.name ?? o.object_id}</h1>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <Badge tone="info">Okta</Badge><Badge tone="outline">{noun.replace(/^./, c => c.toUpperCase())}</Badge>
            {o.state === 'removed' && <Badge tone="bad">Removed</Badge>}
            <span className="text-xs text-text-dim">Id <code className="font-mono">{o.object_id}</code></span>
            <CopyButton text={o.object_id} label="Copy object id" />
          </div>
        </div>
        <ActionMenu triggerRef={exportRef} label="Export this object" menuLabel="Export this object" buttonClassName="btn-secondary" buttonContent={<><Download size={14} aria-hidden="true" /> Export this object</>}
          items={[{ key: 'json', label: busy ? 'Preparing the JSON…' : 'Download JSON, with seals', disabled: busy || onlyBaseline, onSelect: () => void download() },
                  { key: 'info', label: 'What is in an export', separated: true, onSelect: () => setInfoOpen(true) }]} />
        <ExportInfoDialog open={infoOpen} onOpenChange={setInfoOpen} returnFocusRef={exportRef} />
      </header>

      <UnreadLogNote rows={rows} running={running} onSync={() => void start(['log'])} />

      {unknownNow.length > 0 && (
        <Note tone="warn" role="status">
          <strong>{unknownNow.map(sectionLabel).join(', ').replace(/^./, c => c.toUpperCase())} were not fully read in at least one read.</strong> A change to a part that was not read is shown as one net change since the last full read, and OCW says it cannot tell when in that time it happened. A partial read is never shown as a removal.
        </Note>
      )}

      <div className="grid grid-cols-1 items-start gap-4 min-[900px]:grid-cols-[minmax(18rem,0.9fr)_minmax(0,2.4fr)]">
        <div className="order-2 min-[900px]:order-1">
          <VersionRail object={o} states={states} markers={markers} beforeKey={comparable ? beforeKey : ''} afterKey={onlyBaseline ? '' : afterKey} onPick={pickState}
            onCompare={(a, b) => { setAfterKey(a); setBeforeKey(b) }} />
        </div>
        <div className="order-1 flex min-w-0 flex-col gap-4 min-[900px]:order-2">
          {onlyBaseline ? (
            <section className="card flex flex-col gap-3 p-6" aria-labelledby="ch-first">
              <h2 id="ch-first" className="text-base font-semibold text-text">History starts here</h2>
              <p className="max-w-[62ch] text-sm text-text-dim">OCW first read this {noun} on {shortTime(o.first_seen_at)} ({zoneLabel()}). There is no earlier version to compare with. The next change will show here with its before and after.</p>
              <div className="flex flex-wrap gap-2">
                <button type="button" className="btn-primary" onClick={() => void start(['okta'])} disabled={running}>
                  {running ? <Loader2 size={14} className="animate-spin" aria-hidden="true" /> : <RefreshCw size={14} aria-hidden="true" />} Read Okta now</button>
                <a className="btn-secondary" href="#/reports/okta_apps">View the current settings</a>
              </div>
            </section>
          ) : (
            <section className="card" aria-labelledby="ch-what">
              <div className="border-b border-border px-4 py-3"><h2 id="ch-what" className="text-sm font-semibold text-text">What changed</h2></div>
              <div className="grid grid-cols-2 items-end gap-3 px-4 py-3 sm:flex sm:flex-wrap">
                <div className="flex min-w-0 flex-col gap-1 [&_button]:w-full [&_button]:min-w-0 sm:[&_button]:w-auto"><span id="ch-before-l" className="text-xs font-semibold text-text-dim">Before</span><Select ariaLabel="Before version" value={beforeKey} onValueChange={setBeforeKey} placeholder="Before" options={options.filter((_, i) => i > Math.max(afterIdx, -1))} /></div>
                <span aria-hidden="true" className="hidden pb-2 text-text-faint sm:inline">›</span>
                <div className="flex min-w-0 flex-col gap-1 [&_button]:w-full [&_button]:min-w-0 sm:[&_button]:w-auto"><span id="ch-after-l" className="text-xs font-semibold text-text-dim">After</span><Select ariaLabel="After version" value={afterKey} onValueChange={pickState} placeholder="After" options={options.filter((_, i) => i < states.length - 1)} /></div>
                <div className="col-span-2 sm:col-span-1 sm:ml-auto"><Segmented label="Layout" value={inline ? 'inline' : 'side'} onChange={v => setInline(v === 'inline')} options={[{ value: 'side', label: 'Side by side' }, { value: 'inline', label: 'Inline' }]} /></div>
              </div>
              <div className="border-t border-border-sub px-4 py-3" aria-live="polite" aria-atomic="true">
                {diff.isLoading && <p className="text-sm text-text-faint">Checking the sealed items and working out the changes…</p>}
                {diff.isError && <p className="text-sm text-loss" role="alert">{(diff.error as Error)?.message ?? 'Could not work out the changes.'}</p>}
                {diff.data && (
                  <>
                    <p className="text-[0.9375rem] font-semibold text-text">{describeOps(parts.flatMap(p => p.ops), unknownInDiff)}</p>
                    {afterVersion && comparable && beforeIdx === afterIdx + 1 && (
                      <p className="mt-1 text-[0.8125rem] text-text-dim">
                        Changed between <time dateTime={afterVersion.window_from} title={exactTime(afterVersion.window_from)}>{shortTime(afterVersion.window_from)}</time> and <time dateTime={afterVersion.seen_at} title={exactTime(afterVersion.seen_at)}>{shortTime(afterVersion.seen_at)}</time>
                        {afterVersion.window_basis === 'read' ? '. The first time comes from OCW’s own log of reads.' : '.'} Times are in {zoneLabel()}.
                      </p>
                    )}
                    {comparable && beforeIdx > afterIdx + 1 && <p className="mt-1 text-[0.8125rem] text-text-dim">This compares two versions with changes between them. It shows the net difference, not each step.</p>}
                  </>
                )}
              </div>
              {diff.data && (
                <>
                  <div className="border-t border-border-sub px-4 py-3"><DiffLegend /></div>
                  {diffError ? (
                    <div className="px-4 pb-4"><Note tone="bad" role="alert"><strong>{diffError.message}</strong> No values are shown for an item that does not match what was sealed. This is an integrity problem: choose Verify the chain in the Overview's Refresh menu.</Note></div>
                  ) : (
                    <DiffGrid names={diff.data.names} parts={parts} beforeLabel={`${fromWord(before)}, before`} afterLabel={`${fromWord(after)}, after`} inline={inline} complete={unknownInDiff.length === 0} />
                  )}
                </>
              )}
              {!comparable && <p className="px-4 py-5 text-sm text-text-dim">Choose an older version for Before and a newer one for After.</p>}
            </section>
          )}

          {afterVersion && !onlyBaseline && <EventsCard version={afterVersion} noun={noun} />}
          {afterVersion && !onlyBaseline && <EvidenceBlock version={afterVersion} />}
        </div>
      </div>
    </div>
  )
}

function EventsCard({ version, noun }: { version: HistoryVersion; noun: string }) {
  const own = version.events.filter(e => !e.belongs_to)
  const people = Array.from(new Set(version.events.filter(e => (e.position ?? 'in_window') === 'in_window').map(e => e.actor_login || e.actor).filter((x): x is string => !!x)))
  const heading = `System Log events for this ${noun}, ${windowText(version.window_from, version.seen_at)}, ${zoneLabel()}`
  const inWindowShown = version.events.filter(e => (e.position ?? 'in_window') === 'in_window').length
  const outside = own.some(e => e.position === 'margin_before' || e.position === 'margin_after')
  const elsewhere = version.events.some(e => e.belongs_to)
  const partial = soFar(version)
  return (
    <section className="card p-4" aria-labelledby="ch-events">
      <h2 id="ch-events" className="text-sm font-semibold text-text">{heading}</h2>
      {version.events_total ? (
        <p className="mt-1 text-[0.8125rem] text-text"><strong>{partial ? 'So far, ' : ''}{plural(version.events_total, 'event')} name{version.events_total === 1 ? 's' : ''} this {noun} in this window{people.length === 1 ? ', by one person' : people.length > 1 ? `, by ${people.length} people` : ''}.</strong> Okta does not say which field each event changed.{version.events_capped ? ' There are more events than OCW lists here.' : ''}</p>
      ) : (
        <p className="mt-1 text-[0.8125rem] text-text-dim">{noEventCard(version)}</p>
      )}
      {partial && version.events_total > 0 && (
        <p className="mt-1 text-[0.8125rem] text-text-dim">{version.coverage?.state === 'unknown' ? 'OCW has no record of reading the System Log for this window.' : partlyRead(version)}</p>
      )}
      {version.events.length > 0 && (
        <>
          {(outside || elsewhere) && (
            <p className="mt-1 text-xs text-text-faint">Events up to 5 minutes outside the window are listed too, marked as before or after it, because Okta’s event time and OCW’s read time can differ. They are not in the count above.{elsewhere ? ' An event that also falls inside another change’s window is marked with that window and counted there.' : ''}</p>
          )}
          <div className="mt-3 overflow-x-auto" role="region" aria-label="System Log events, scrolls sideways" tabIndex={0}>
            <table className="w-full min-w-[34rem] text-left text-sm">
              <thead><tr className="border-b border-border bg-bg-subtle text-[0.8125rem] text-text-dim"><th scope="col" className="px-3 py-2 font-semibold">Time</th><th scope="col" className="px-3 py-2 font-semibold">Event</th><th scope="col" className="px-3 py-2 font-semibold">Actor</th><th scope="col" className="px-3 py-2 font-semibold">Result</th></tr></thead>
              <tbody>{version.events.map(e => <EventRow key={e.uuid} e={e} />)}</tbody>
            </table>
          </div>
          {version.events_total > inWindowShown && <p className="mt-2 text-xs text-text-faint">Showing the {inWindowShown} newest of {version.events_total} in this window.</p>}
        </>
      )}
    </section>
  )
}

function partlyRead(v: HistoryVersion) {
  const ru = v.coverage?.read_until, wf = v.window_from
  // a finished read that stopped before this window starts, while OCW still holds events from it (a pass that stopped early)
  if (ru && wf && Date.parse(ru) < Date.parse(wf)) return <>OCW holds some events from this window, but a finished read of the System Log reached only <ReadUntil iso={ru} />. Sync the System Log to look for the rest.</>
  return <>Partly read: the System Log has been read up to <ReadUntil iso={v.coverage?.read_until} />; this window ends at <time dateTime={v.seen_at} title={utcText(v.seen_at)}>{shortTime(v.seen_at)}</time>. Sync the System Log to look for the rest.</>
}

/** The line for a window with no event inside it. A window the System Log was not read for says so first, in the viewer's own time. */
function noEventCard(v: HistoryVersion) {
  const state = v.coverage?.state
  if (state === 'not_read') return <>Not read yet. The System Log has been read up to <ReadUntil iso={v.coverage?.read_until} />, before this window starts. Sync the System Log to look for events in it.</>
  if (state === 'partial') return partlyRead(v)
  if (state === 'unknown') return 'OCW has no record of reading the System Log for this window. Sync the System Log to look for events in it.'
  const lines = noEventLines(v)
  return lines.reason ? `${lines.head}. ${lines.reason}` : `${lines.head}.`
}

function positionNote(e: HistoryEvent): string | null {
  if (e.belongs_to) return `Inside v${e.belongs_to.number}’s window`
  if (e.position === 'margin_before') return 'Just before this window'
  if (e.position === 'margin_after') return 'Just after this window'
  return null
}

function EventRow({ e }: { e: HistoryEvent }) {
  return (
    <tr className="border-b border-border-sub align-top">
      <td className="px-3 py-2 whitespace-nowrap" title={exactTime(e.published)}>{shortTime(e.published)}{positionNote(e) && <div className="text-xs text-text-dim">{positionNote(e)}</div>}</td>
      <td className="px-3 py-2"><div>{eventWords(e)}</div><code className="font-mono text-xs text-text-dim">{e.event_type}</code>
        {e.change_details && e.change_details.length > 0 && (
          <details className="mt-1 text-xs text-text-dim"><summary className="cursor-pointer font-medium text-accent-text">Okta’s change details</summary>
            {e.change_details.map((c, i) => <div key={i} className="mt-1"><div>From: <code className="break-all font-mono">{c.from}</code></div><div>To: <code className="break-all font-mono">{c.to}</code></div></div>)}
            <p className="mt-1">Raw text from the archived event, cut at 2,000 characters. OCW does not interpret it.</p>
          </details>)}
      </td>
      <td className="px-3 py-2 break-words">{e.actor_login || e.actor || '—'}</td>
      <td className="px-3 py-2"><Badge tone={e.outcome === 'SUCCESS' ? 'ok' : e.outcome ? 'bad' : 'neutral'}>{e.outcome ? e.outcome.charAt(0) + e.outcome.slice(1).toLowerCase() : 'Unknown'}</Badge></td>
    </tr>
  )
}
