import { useEffect, useMemo, useRef, useState } from 'react'
import { useInfiniteQuery, useQueryClient } from '@tanstack/react-query'
import { Check, Copy, Download, Pause, Play, RefreshCw } from 'lucide-react'
import { fetchLogs, logsDownloadUrl } from '../../api/observability'
import { COPY, LOG_FIELD_NAMES, type LogRecord, type LogsPage as LogsPageData } from '../../types/observability'
import { buildLogsQuery, countNewLines, formatLineTime, formatMs, lineKey, type CustomRange } from '../../utils/logsQuery'
import { COMPONENT_LABEL, labelFor, plain } from '../../utils/obsLabels'
import type { ObsQuery } from '../../utils/obsRoute'
import { formatReference, logsHrefForReference } from '../../utils/reference'
import { openAuditLogFor } from '../../utils/upgradeRequested'
import { formatDateTimeZone } from '../../utils/format'
import { ErrorNotice } from '../ErrorNotice'
import { ExpandableRow, Table, TD, TH } from '../ui/DataTable'
import { Note } from '../ui/Note'
import { PageHeader } from '../ui/PageHeader'
import { DownloadDialog } from './DownloadDialog'
import { LevelWord } from './LevelWord'
import { LogsFilters } from './LogsFilters'

const DEFAULT_POLL_MS = 2000
const DEFAULT_LIVE_MINUTES = 15
const PAGE_SIZE = 100

/** The zone the Time column is shown in (the browser's own), so a time is never read as the server's. */
function localZone(): string {
  try { return Intl.DateTimeFormat().resolvedOptions().timeZone || 'local time' } catch { return 'local time' }
}

/** The Logs page (spec 6.3), administrators only; not behind the Settings unlock, so it still works when the archive cannot be opened.
 * Filters live in the hash (`query`), so a link, Back and reload all land on the same view. Live is a poll with a cursor every two
 * seconds while the tab is visible; it stops by itself after 15 minutes. New lines are announced as a count, never line by line. */
export function LogsPage({ query, onQueryChange }: {
  query: ObsQuery
  /** Replaces the hash query (an empty object clears it). */
  onQueryChange: (next: ObsQuery) => void
}) {
  const [custom, setCustom] = useState<CustomRange | null>(null)
  const [live, setLive] = useState(false)
  const [livePaused, setLivePaused] = useState(false)
  const [downloading, setDownloading] = useState(false)
  const [open, setOpen] = useState<ReadonlySet<string>>(new Set())
  const [announce, setAnnounce] = useState('')
  const queryClient = useQueryClient()

  const patch = (p: Record<string, string | null>) => {
    const next: ObsQuery = { ...query }
    for (const [k, v] of Object.entries(p)) { if (v === null) delete next[k]; else next[k] = v }
    onQueryChange(next)
  }
  const filterKey = JSON.stringify(query) + JSON.stringify(custom)
  const apiQuery = (cursor?: string | null) => ({ ...buildLogsQuery(query, custom, Date.now(), PAGE_SIZE), cursor: cursor ?? null })

  const liveActive = live && !livePaused
  const result = useInfiniteQuery<LogsPageData, Error>({
    queryKey: ['logs', filterKey],
    queryFn: ({ pageParam }) => fetchLogs(apiQuery(pageParam as string | null)),
    initialPageParam: null as string | null,
    getNextPageParam: last => last.next_cursor ?? undefined,
    refetchInterval: liveActive ? (result => result.state.data?.pages[0]?.live_poll_ms ?? DEFAULT_POLL_MS) : false,
    refetchIntervalInBackground: false,
    staleTime: 0,
    retry: false,
  })
  const { data, isLoading, isError, error, refetch, isFetching, hasNextPage, fetchNextPage, isFetchingNextPage } = result
  const first = data?.pages[0]
  const lines = useMemo(() => (data?.pages ?? []).flatMap(p => p.lines ?? []), [data])

  // Live: stops itself after the server's limit (15 minutes), and only ever shows the newest page.
  const liveMinutes = first?.live_max_minutes ?? DEFAULT_LIVE_MINUTES
  useEffect(() => {
    if (!live) return
    setLivePaused(false)
    const id = setTimeout(() => setLivePaused(true), liveMinutes * 60_000)
    return () => clearTimeout(id)
  }, [live, liveMinutes])
  const toggleLive = (on: boolean) => {
    setLive(on)
    if (on) queryClient.setQueryData<typeof data>(['logs', filterKey], d => (d ? { pages: d.pages.slice(0, 1), pageParams: d.pageParams.slice(0, 1) } : d))
    setAnnounce('')
  }

  // New lines since the last poll, announced as a count (polite), once per poll that brought some.
  const previous = useRef<LogRecord[]>([])
  useEffect(() => {
    if (liveActive && previous.current.length) {
      const n = countNewLines(previous.current, lines)
      if (n > 0) setAnnounce(COPY.logs_new_lines.replace('{n}', String(n)))
    }
    previous.current = lines
  }, [lines, liveActive])

  const toggleRow = (id: string) => setOpen(prev => { const next = new Set(prev); if (next.has(id)) next.delete(id); else next.add(id); return next })
  const clearAll = () => { setCustom(null); onQueryChange({}) }
  const unreadable = first?.file_ok === false
  const refMissing = !!query.ref && first?.reference_found === false
  const stoppedAt = first?.stopped_at ? formatDateTimeZone(first.stopped_at) : null

  const liveButton = (
    <button type="button" role="switch" aria-checked={live} aria-label={live && livePaused ? 'Live (paused)' : 'Live'} onClick={() => toggleLive(!live)} className="btn-secondary">
      {live && !livePaused ? <Pause size={14} aria-hidden="true" /> : <Play size={14} aria-hidden="true" />}
      Live
      <span aria-hidden="true" className="text-text-dim">{live ? (livePaused ? 'paused' : 'on') : 'off'}</span>
    </button>
  )
  const actions = (
    <>
      {liveButton}
      <button type="button" className="btn-secondary" onClick={() => void refetch()} disabled={isFetching}>
        <RefreshCw size={14} aria-hidden="true" className={isFetching ? 'animate-spin' : ''} />Refresh
      </button>
      <button type="button" className="btn-primary" onClick={() => setDownloading(true)}><Download size={14} aria-hidden="true" />Download</button>
    </>
  )

  return (
    <div className="flex flex-col gap-4">
      <PageHeader group="Monitor" title="Logs" count={first && !isLoading ? `${lines.length.toLocaleString()}${hasNextPage ? '+' : ''} ${lines.length === 1 && !hasNextPage ? 'line' : 'lines'}` : undefined}
        subtitle="What the server wrote about itself: requests, jobs, errors and restarts. Passwords, tokens, e-mail addresses and server addresses are never written. Kept for 30 days by default."
        actions={actions} />

      <LogsFilters query={query} custom={custom} onPatch={patch} onCustom={setCustom} onClear={clearAll} />

      <div role="status" aria-live="polite" className="sr-only">{announce}</div>
      {liveActive && <p className="text-xs text-text-dim">Live: checking for new lines every {Math.round((first?.live_poll_ms ?? DEFAULT_POLL_MS) / 1000)} seconds while this tab is open. Showing the newest {PAGE_SIZE} lines.</p>}
      {live && livePaused && (
        <Note tone="info">
          {COPY.logs_live_paused}{' '}
          <button type="button" className="font-semibold text-accent-text underline" onClick={() => toggleLive(true)}>{COPY.logs_live_resume}</button>
        </Note>
      )}

      {isError && <ErrorNotice title="Could not load the logs" error={error} onRetry={() => void refetch()} retrying={isFetching} />}
      {unreadable && <Note tone="warn" role="alert">{COPY.logs_unreadable}</Note>}
      {refMissing && !unreadable && <Note tone="warn">{COPY.logs_ref_not_found.replace('{days}', String(first?.keep_days ?? 30))}</Note>}
      {query.ref && first?.audit_log_has_entries && (
        <p className="text-sm">
          <a href="#/audit_log" className="text-accent-text underline" onClick={e => { e.preventDefault(); openAuditLogFor(formatReference(query.ref)) }}>Audit Log entries with this reference</a>
        </p>
      )}
      {stoppedAt && <Note tone="info">{COPY.logs_search_stopped.replace('{when}', stoppedAt)}</Note>}

      {isLoading ? (
        <div className="py-6 text-center text-sm text-text-faint">Loading…</div>
      ) : !isError && !unreadable && lines.length === 0 ? (
        <div className="flex flex-col items-center gap-3 py-8 text-center">
          <p className="text-sm text-text-dim">{COPY.logs_empty}</p>
          <button type="button" className="btn-secondary" onClick={clearAll}>{COPY.logs_empty_button}</button>
        </div>
      ) : lines.length > 0 ? (
        <Table aria-label="Log lines, newest first" compact="hide">
          <thead>
            <tr>
              <th scope="col" className="w-10 bg-bg-subtle px-2 py-2.5"><span className="sr-only">Show every field</span></th>
              <TH keep>{`Time (${localZone()})`}</TH>
              <TH keep>Level</TH>
              <TH>Component</TH>
              <TH keep>Message</TH>
              <TH align="right">Duration</TH>
            </tr>
          </thead>
          <tbody>
            {lines.map((line, i) => {
              const id = `log-${i}-${lineKey(line)}`
              return (
                <ExpandableRow key={id} id={`log-row-${i}`} expanded={open.has(id)} onToggle={() => toggleRow(id)} colSpan={6}
                  label={`${plain(line.level)} ${plain(line.msg)}`}
                  cells={<>
                    <TD keep><time dateTime={plain(line.ts)} title={`${plain(line.ts)} (UTC)`} className="whitespace-nowrap font-mono text-[0.8125rem] text-text">{formatLineTime(plain(line.ts))}</time></TD>
                    <TD keep><LevelWord level={line.level} /></TD>
                    <TD>{labelFor(COMPONENT_LABEL, line.component)}</TD>
                    <TD keep><span className="[overflow-wrap:anywhere] text-text">{plain(line.msg)}</span>{typeof line.repeat === 'number' && line.repeat > 0 ? <span className="ml-2 text-xs text-text-faint">repeated {line.repeat.toLocaleString()} times</span> : null}</TD>
                    <TD align="right"><span className="whitespace-nowrap tabular-nums">{formatMs(line.ms)}</span></TD>
                  </>}
                  detail={<LineDetail line={line} />} />
              )
            })}
          </tbody>
        </Table>
      ) : null}

      {hasNextPage && !liveActive && (
        <button type="button" className="btn-secondary self-center text-xs" disabled={isFetching} onClick={() => void fetchNextPage()}>
          {isFetchingNextPage ? 'Loading…' : 'Load older lines'}
        </button>
      )}
      {hasNextPage && liveActive && <p className="text-center text-xs text-text-dim">Turn Live off to load older lines.</p>}

      <DownloadDialog open={downloading} onOpenChange={setDownloading}
        filteredUrl={keep => logsDownloadUrl(buildLogsQuery(query, custom), keep, false)}
        allUrl={keep => logsDownloadUrl(buildLogsQuery(query, custom), keep, true)} />
    </div>
  )
}

/** Every field of one line as a key-value list, in the schema's order, with "Copy line" (the JSON) and a link to everything with the same reference. */
function LineDetail({ line }: { line: LogRecord }) {
  const [copied, setCopied] = useState(false)
  const record = line as unknown as Record<string, unknown>
  const keys = LOG_FIELD_NAMES.filter(k => record[k] !== undefined && record[k] !== null)
  const copy = async () => {
    try { await navigator.clipboard.writeText(JSON.stringify(line)); setCopied(true); setTimeout(() => setCopied(false), 2000) } catch { /* nothing to copy to */ }
  }
  return (
    <div className="pt-3">
      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 text-[0.8125rem]">
        {keys.map(k => {
          const v = record[k]
          return (
            <div key={k} className="contents">
              <dt className="font-mono text-text-faint">{k}</dt>
              <dd className="m-0 min-w-0 break-all text-text-dim">
                {k === 'ts' ? <>{String(v)} <span className="text-text-faint">(UTC)</span></>
                  : k === 'correlation_id' ? <>{formatReference(String(v))} <a className="ml-2 text-accent-text underline" href={logsHrefForReference(String(v))}>Show everything with this reference</a></>
                    : Array.isArray(v) ? <pre className="m-0 whitespace-pre-wrap font-mono text-xs">{v.join('\n')}</pre> : String(v)}
              </dd>
            </div>
          )
        })}
      </dl>
      <div className="mt-3 flex items-center gap-2">
        <button type="button" className="btn-secondary btn-sm" onClick={() => void copy()}>
          {copied ? <Check size={13} aria-hidden="true" /> : <Copy size={13} aria-hidden="true" />}{copied ? 'Copied' : 'Copy line'}
        </button>
        <span role="status" className="sr-only">{copied ? 'Line copied' : ''}</span>
      </div>
    </div>
  )
}
