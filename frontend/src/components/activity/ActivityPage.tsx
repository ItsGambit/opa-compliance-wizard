import { useMemo, useState } from 'react'
import { useInfiniteQuery } from '@tanstack/react-query'
import { useEnvironments } from '../../api/hooks'
import { fetchActivity } from '../../api/observability'
import { COPY, type ActivityEntry, type ActivityPage as ActivityPageData } from '../../types/observability'
import { ACTIVITY_KINDS, ACTIVITY_KIND_LABEL, labelFor, plain } from '../../utils/obsLabels'
import type { ObsQuery } from '../../utils/obsRoute'
import { formatReference, logsHrefForReference, parseReference } from '../../utils/reference'
import { openAuditLogFor, openRunDetailsFor } from '../../utils/upgradeRequested'
import { ErrorNotice } from '../ErrorNotice'
import { Badge } from '../ui/Badge'
import { Note } from '../ui/Note'
import { PageHeader } from '../ui/PageHeader'
import { Segmented } from '../ui/Segmented'

const RANGE_HOURS: Record<string, number> = { '1h': 1, '24h': 24, '7d': 168, '30d': 720 }
const OUTCOME_WORD: Record<string, string> = { failed: 'Failed', partial: 'Partly done', cancelled: 'Cancelled', skipped: 'Skipped' }

function dayLabel(iso: string, now = new Date()): string {
  const d = new Date(iso)
  if (d.toDateString() === now.toDateString()) return 'Today'
  const y = new Date(now); y.setDate(now.getDate() - 1)
  if (d.toDateString() === y.toDateString()) return 'Yesterday'
  return d.toLocaleDateString(undefined, { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' })
}

/** The Activity timeline (spec 8.1): what the server did and when, in plain sentences, newest first. It is not evidence, and says so. Each
 * line links to the Logs by its reference, and to the Audit Log when that has entries with the same reference. Administrators only. */
export function ActivityPage({ query, onQueryChange }: { query: ObsQuery; onQueryChange: (next: ObsQuery) => void }) {
  const range = query.range ?? '7d'
  const patch = (p: Record<string, string | null>) => {
    const next: ObsQuery = { ...query }
    for (const [k, v] of Object.entries(p)) { if (v === null) delete next[k]; else next[k] = v }
    onQueryChange(next)
  }
  const { data, isLoading, isError, error, refetch, isFetching, hasNextPage, fetchNextPage, isFetchingNextPage } = useInfiniteQuery<ActivityPageData, Error>({
    queryKey: ['activity', JSON.stringify(query)],
    queryFn: ({ pageParam }) => fetchActivity({
      kind: query.kind, env: query.env, ref: query.ref, outcome: query.outcome, cursor: pageParam as string | null, limit: 50,
      since: new Date(Date.now() - (RANGE_HOURS[range] ?? 168) * 3_600_000).toISOString(),
    }),
    initialPageParam: null as string | null,
    getNextPageParam: last => last.next_cursor ?? undefined,
    staleTime: 0,
    retry: false,
  })
  const entries = useMemo(() => (data?.pages ?? []).flatMap(p => p.entries ?? []), [data])
  const days = useMemo(() => {
    const out: { label: string; items: ActivityEntry[] }[] = []
    for (const e of entries) {
      const label = dayLabel(e.ts)
      const last = out[out.length - 1]
      if (last && last.label === label) last.items.push(e); else out.push({ label, items: [e] })
    }
    return out
  }, [entries])
  const filtered = !!(query.kind || query.env || query.outcome || query.ref)
  const { data: envs } = useEnvironments()
  const envNames = useMemo(() => Array.from(new Set([...(envs?.environments ?? []).map(e => e.name), ...(query.env ? [query.env] : [])])).sort(), [envs, query.env])
  const [refDraft, setRefDraft] = useState(query.ref ?? '')
  const refInvalid = refDraft.trim() !== '' && !parseReference(refDraft)

  return (
    <div className="flex flex-col gap-4">
      <PageHeader group="Monitor" title="Activity" subtitle="What the server did and when: starts and restarts, upgrades, refreshes, imports, checks and alerts, in plain sentences." />
      <Note tone="neutral">{COPY.activity_not_evidence}</Note>

      <div className="card flex flex-wrap items-end gap-3 p-3.5" role="search" aria-label="Activity filters">
        <label className="flex flex-col gap-1 text-[0.8125rem] font-semibold text-text">Kind
          <select className="text-input min-w-[11rem] font-normal" value={query.kind ?? ''} onChange={e => patch({ kind: e.target.value || null })}>
            <option value="">All kinds</option>
            {ACTIVITY_KINDS.map(k => <option key={k} value={k}>{ACTIVITY_KIND_LABEL[k]}</option>)}
          </select>
        </label>
        <label className="flex flex-col gap-1 text-[0.8125rem] font-semibold text-text">Environment
          <select className="text-input min-w-[11rem] font-normal" value={query.env ?? ''} onChange={e => patch({ env: e.target.value || null })}>
            <option value="">All environments</option>
            {envNames.map(n => <option key={n} value={n}>{n}</option>)}
          </select>
        </label>
        <label className="flex flex-col gap-1 text-[0.8125rem] font-semibold text-text">Reference
          <input className="text-input w-44 font-mono font-normal" maxLength={20} placeholder="3f9a-1c2b-77d0" aria-invalid={refInvalid} aria-describedby={refInvalid ? 'activity-ref-error' : undefined}
            value={refDraft} onChange={e => {
              setRefDraft(e.target.value)
              const parsed = parseReference(e.target.value)
              if (parsed) patch({ ref: parsed }); else if (e.target.value.trim() === '') patch({ ref: null })
            }} />
          {refInvalid && <span id="activity-ref-error" className="text-xs font-normal text-loss">A reference looks like 3f9a-1c2b-77d0.</span>}
        </label>
        <label className="inline-flex h-9 cursor-pointer items-center gap-2 text-sm text-text">
          <input type="checkbox" className="accent-accent h-4 w-4" checked={query.outcome === 'failed'} onChange={e => patch({ outcome: e.target.checked ? 'failed' : null })} />
          Failed only
        </label>
        <div className="flex flex-col gap-1">
          <span className="text-[0.8125rem] font-semibold text-text">Time range</span>
          <Segmented label="Time range" value={range} onChange={v => patch({ range: v })}
            options={[{ value: '1h', label: '1 hour' }, { value: '24h', label: '24 hours' }, { value: '7d', label: '7 days' }, { value: '30d', label: '30 days' }]} />
        </div>
        {filtered && <button type="button" className="btn-secondary btn-sm ml-auto" onClick={() => { setRefDraft(''); onQueryChange({}) }}>Clear filters</button>}
      </div>

      {isError && <ErrorNotice title="Could not load the activity" error={error} onRetry={() => void refetch()} retrying={isFetching} />}
      {isLoading && <div className="py-6 text-center text-sm text-text-faint">Loading…</div>}
      {!isLoading && !isError && entries.length === 0 && (
        <p className="py-8 text-center text-sm text-text-dim">{filtered ? 'No activity matches. Try a wider time range or fewer filters.' : COPY.activity_empty}</p>
      )}

      {days.map(day => (
        <section key={day.label} aria-label={day.label} className="flex flex-col gap-1.5">
          <h2 className="text-xs font-semibold text-text-faint">{day.label}</h2>
          <ul className="card m-0 list-none divide-y divide-border-sub p-0">
            {day.items.map((e, i) => (
              <li key={`${e.ts}-${e.event ?? ''}-${i}`} className="flex flex-col gap-1 px-4 py-3 min-[760px]:flex-row min-[760px]:items-start min-[760px]:gap-4">
                <time dateTime={e.ts} className="w-28 shrink-0 text-[0.8125rem] tabular-nums text-text-dim">{new Date(e.ts).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit', timeZoneName: 'short' })}</time>
                <div className="min-w-0 flex-1">
                  <p className="m-0 text-sm text-text [overflow-wrap:anywhere]">{plain(e.text)}</p>
                  <div className="mt-1 flex flex-wrap items-center gap-x-3 gap-y-1 text-[0.8125rem] text-text-dim">
                    <Badge tone="outline">{labelFor(ACTIVITY_KIND_LABEL, e.kind)}</Badge>
                    {e.outcome && e.outcome !== 'ok' && <Badge tone={e.outcome === 'failed' ? 'bad' : 'warn'}>{OUTCOME_WORD[e.outcome] ?? e.outcome}</Badge>}
                    {e.env && <span>{e.env}</span>}
                    {e.correlation_id && (
                      <>
                        <span>Reference <span className="font-mono">{formatReference(e.correlation_id)}</span></span>
                        <a className="text-accent-text underline" href={logsHrefForReference(e.correlation_id)}>Logs</a>
                        {e.report_run && <a className="text-accent-text underline" href="#/updates" onClick={ev => { ev.preventDefault(); openRunDetailsFor(e.report_run!) }}>Run details<span className="sr-only"> for {formatReference(e.report_run)}</span></a>}
                        {e.has_audit_entries && <a className="text-accent-text underline" href="#/audit_log" onClick={ev => { ev.preventDefault(); openAuditLogFor(formatReference(e.correlation_id!)) }}>Audit Log</a>}
                      </>
                    )}
                  </div>
                </div>
              </li>
            ))}
          </ul>
        </section>
      ))}

      {hasNextPage && (
        <button type="button" className="btn-secondary self-center text-xs" disabled={isFetching} onClick={() => void fetchNextPage()}>
          {isFetchingNextPage ? 'Loading…' : 'Load older activity'}
        </button>
      )}
    </div>
  )
}
