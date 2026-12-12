import { useEffect, useMemo, useRef } from 'react'
import { Download, History, Loader2, RefreshCw } from 'lucide-react'
import { useEnvironments, useChangeHistoryFeed } from '../../api/hooks'
import { downloadChangeHistory } from '../../api/client'
import { useChangeHistoryRefresh } from '../../hooks/useChangeHistoryRefresh'
import { useRefreshActions, useRefreshStatus } from '../../hooks/useRefresh'
import { toast } from '../../hooks/useToast'
import type { ApiErrorBody } from '../../types'
import type { HistoryQuery, HistoryRow } from '../../types/changeHistory'
import { EMPTY_HISTORY_ROUTE, type HistoryRoute } from '../../utils/route'
import { RANGES, groupFeed, plural, shortTime, windowText, zoneLabel } from '../../utils/changeHistory'
import { ActionMenu } from '../ActionMenu'
import { Note } from '../ui/Note'
import { PageHeader } from '../ui/PageHeader'
import { ExportInfoDialog } from './ExportInfoDialog'
import { FeedFilters } from './FeedFilters'
import { FeedList } from './FeedList'
import { HistoryStrip } from './HistoryStrip'
import { ObjectHistory } from './ObjectHistory'
import { UnreadLogNote } from './UnreadLogNote'
import { useState } from 'react'

const SUBTITLE = "How Okta policies and apps changed, worked out from OCW's sealed daily reads. Each change says between which two reads it was seen. The page lists System Log events for the object in that window; it does not say who changed which field."

function rangeQuery(h: HistoryRoute): { from?: string; to?: string } {
  if (h.range === 'custom' && h.from && h.to) return { from: h.from, to: h.to }
  const days = RANGES.find(r => r.value === h.range)?.days ?? 30
  return { from: new Date(Date.now() - days * 86_400_000).toISOString().slice(0, 19) + 'Z' }
}

/** Reports > Change history (5.65.0): the feed of what changed, and one object's history. The route (`route.history`) says which. */
export function ChangeHistoryPage({ history, navigate }: { history?: HistoryRoute; navigate: (h: HistoryRoute | undefined) => void }) {
  const h = history ?? EMPTY_HISTORY_ROUTE
  const { data: environments } = useEnvironments()
  const environment = environments?.active ?? undefined
  if (!environment) return <div className="card p-4 text-sm text-text-dim">Select an environment to see its change history.</div>
  if (h.object) return <ObjectHistory environment={environment} object={h.object} version={h.version} onBack={() => navigate({ ...h, object: null, version: null })} />
  return <Feed environment={environment} h={h} navigate={navigate} />
}

/** The version whose row opened the object page: focus goes back to its button when the feed returns (and to the page's heading on the way in). */
let lastOpenedVersion: number | null = null

function Feed({ environment, h, navigate }: { environment: string; h: HistoryRoute; navigate: (h: HistoryRoute | undefined) => void }) {
  const exportRef = useRef<HTMLButtonElement | null>(null)
  useChangeHistoryRefresh(environment)
  const range = useMemo(() => rangeQuery(h), [h.range, h.from, h.to]) // eslint-disable-line react-hooks/exhaustive-deps
  const query: Omit<HistoryQuery, 'cursor'> = useMemo(() => ({ type: h.type ?? undefined, change: h.change ?? undefined, q: h.q || undefined, ...range, limit: 50 }), [h.type, h.change, h.q, range])
  const feed = useChangeHistoryFeed(environment, query)
  const { start } = useRefreshActions(environment)
  const refresh = useRefreshStatus(environment)
  const running = refresh.data?.status === 'running'
  const [infoOpen, setInfoOpen] = useState(false)
  const [busy, setBusy] = useState(false)
  const rows: HistoryRow[] = useMemo(() => feed.data?.pages.flatMap(p => p.rows) ?? [], [feed.data])
  const first = feed.data?.pages[0]
  const strip = first?.strip
  const items = useMemo(() => groupFeed(rows, strip?.gaps ?? []), [rows, strip])
  const zone = zoneLabel()
  const filtered = !!(h.q || h.type || h.change)
  const neverRead = !!strip && Object.values(strip.kinds).every(k => !k.last_snapshot_at)
  const building = strip?.history.state === 'building'
  const failed = strip?.history.state === 'failed'

  // coming back from an object: focus its row's button again, so a keyboard or screen-reader user is where they were
  useEffect(() => {
    if (lastOpenedVersion === null || !items.length) return
    const el = document.querySelector<HTMLElement>(`[data-version-id="${lastOpenedVersion}"]`)
    if (el) { el.focus(); lastOpenedVersion = null }
  }, [items])
  const patch = (p: Partial<HistoryRoute>) => navigate({ ...h, ...p, object: null, version: null })
  const exportCsv = async () => {
    setBusy(true)
    try {
      await downloadChangeHistory(environment, 'csv', { type: h.type, change: h.change, q: h.q, ...range })
    } catch (e) {
      toast({ title: 'Could not download the CSV', description: (e as Error & { body?: ApiErrorBody }).message, variant: 'error' })
    } finally { setBusy(false) }
  }
  const readNow = () => { void start(['okta']) }   // the lists are asked again when the read finishes (useChangeHistoryRefresh)
  const exportItems = [
    { key: 'csv', label: busy ? 'Preparing the CSV…' : 'Download CSV (the list as shown)', disabled: busy || !rows.length, onSelect: () => void exportCsv() },
    { key: 'info', label: 'What is in an export', separated: true, onSelect: () => setInfoOpen(true) },
  ]

  return (
    <div className="flex flex-col gap-4">
      <PageHeader group="Evidence" title="Change history" subtitle={SUBTITLE}
        actions={<ActionMenu triggerRef={exportRef} label="Export" menuLabel="Export" buttonContent={<><Download size={14} aria-hidden="true" /> Export</>} items={exportItems} buttonClassName="btn-secondary" />}
        primary={<button type="button" className="btn-secondary" onClick={readNow} disabled={running}>
          {running ? <Loader2 size={14} className="animate-spin" aria-hidden="true" /> : <RefreshCw size={14} aria-hidden="true" />} {running ? 'Reading…' : 'Read Okta now'}
        </button>} />
      <ExportInfoDialog open={infoOpen} onOpenChange={setInfoOpen} returnFocusRef={exportRef} />

      {feed.isLoading && <div className="card p-4 text-sm text-text-faint" role="status">Loading the change history…</div>}
      {feed.isError && <div className="card p-4 text-sm text-loss" role="alert">{(feed.error as Error & { body?: ApiErrorBody })?.message ?? 'Could not load the change history.'}</div>}

      {strip && neverRead && (
        <section className="card flex flex-col gap-4 p-6" aria-labelledby="ch-never">
          <span aria-hidden="true" className="flex h-10 w-10 items-center justify-center rounded-full bg-bg-subtle text-text-dim"><History size={20} /></span>
          <div>
            <h2 id="ch-never" className="text-base font-semibold text-text">No reads yet, so there is nothing to compare</h2>
            <p className="mt-1 max-w-[62ch] text-sm text-text-dim">OCW records each policy and app as it is at its first read. Changes show from the second read on.</p>
          </div>
          <div><button type="button" className="btn-primary" onClick={readNow} disabled={running}><RefreshCw size={14} aria-hidden="true" /> Read Okta now</button></div>
          <ol className="grid max-w-3xl list-none grid-cols-1 gap-3 p-0 sm:grid-cols-3">
            <Step title="First read" body="Records each policy and app as it is now." />
            <Step title="Second read" body="Runs at the next scheduled read, or when you read again. It lists what changed." />
            <Step title="After that" body={`Keeps up to ${strip.versions_kept} versions of each object. Change this in Settings.`} />
          </ol>
        </section>
      )}

      {strip && !neverRead && (
        <>
          {building && <Note tone="info" role="status">History is being built from the earlier reads. The list fills in as it goes; it is complete when this note goes away.</Note>}
          {failed && <Note tone="warn" role="alert">History could not be updated after the last read. The list shows what was derived before; it tries again by itself. The reads themselves are unaffected.</Note>}
          <UnreadLogNote rows={rows} running={running} onSync={() => void start(['log'])} />
          <HistoryStrip environment={environment} strip={strip} total={first?.total} totalCapped={first?.total_capped} />
          <FeedFilters route={h} onChange={patch} />
          {items.length === 0 ? (
            <section className="card flex flex-col items-center gap-3 px-6 py-10 text-center" aria-labelledby="ch-empty">
              <span aria-hidden="true" className="flex h-10 w-10 items-center justify-center rounded-full bg-bg-subtle text-text-dim"><History size={20} /></span>
              <h2 id="ch-empty" className="text-base font-semibold text-text">{filtered ? 'No changes match these filters' : 'No changes seen in this range'}</h2>
              <p className="max-w-[62ch] text-sm text-text-dim">
                {filtered ? `OCW found no change that matches in the ${rangeWords(h)}.` : `OCW found no change in the ${rangeWords(h)}.`} Each read is compared with the one before it; the first read of an object is its starting point, not a change.
              </p>
              <div className="flex flex-wrap justify-center gap-2">
                {filtered && <button type="button" className="btn-primary" onClick={() => patch({ q: '', type: null, change: null })}>Clear all filters</button>}
                {h.range !== '90d' && <button type="button" className="btn-secondary" onClick={() => patch({ range: '90d' })}>Search the last 90 days</button>}
              </div>
            </section>
          ) : (
            <>
              <FeedList items={items} onOpen={r => { lastOpenedVersion = r.version_id; navigate({ ...h, object: { type: r.object_type, id: r.object_id }, version: r.version_id }) }} />
              <div className="flex flex-wrap items-center justify-between gap-3 text-sm text-text-dim">
                <span aria-live="polite">Showing {rows.length.toLocaleString()} of {first?.total.toLocaleString()}{first?.total_capped ? '+' : ''} changes</span>
                {feed.hasNextPage && <button type="button" className="btn-secondary" onClick={() => void feed.fetchNextPage()} disabled={feed.isFetchingNextPage}>{feed.isFetchingNextPage ? 'Loading…' : 'Show 50 more'}</button>}
              </div>
              <p className="max-w-[110ch] text-xs leading-relaxed text-text-faint">
                {strip.longest_gap ? `Longest gap between Okta reads in this range: ${plural(Math.round(strip.longest_gap.hours), 'hour')} (${windowText(strip.longest_gap.from, strip.longest_gap.to)}). ` : ''}
                A change made and undone inside a gap is not seen. "System Log events" lists archived events for the object in the window; it does not show who changed which field. "What changed" names the kind of change and counts, never old or new values: open View changes to see them. Hover a time for its exact value with the UTC offset. Times are in {zone}; last Okta read {shortTime(strip.kinds.okta_policies?.last_read_at)}.
              </p>
            </>
          )}
        </>
      )}
    </div>
  )
}

function Step({ title, body }: { title: string; body: string }) {
  return <li className="rounded-[var(--radius)] border border-border bg-bg-subtle p-3"><div className="text-sm font-semibold text-text">{title}</div><p className="mt-1 text-[0.8125rem] text-text-dim">{body}</p></li>
}

function rangeWords(h: HistoryRoute): string {
  if (h.range === 'custom') return 'range you chose'
  return { '24h': 'last 24 hours', '7d': 'last 7 days', '30d': 'last 30 days', '90d': 'last 90 days' }[h.range]
}
