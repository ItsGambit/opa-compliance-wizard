import { Fragment, useEffect, useMemo, useState } from 'react'
import { useInfiniteQuery } from '@tanstack/react-query'
import { Download, RefreshCw, Search } from 'lucide-react'
import { backfillMfaLogEvents, fetchAuditLog, upgradeBundleUrl } from '../api/client'
import { toast } from '../hooks/useToast'
import { AuditLogShiftedError, fetchAuditPage, nextAuditPageParam, type AuditPageParam } from '../utils/auditPaging'
import { auditActionLabel } from '../utils/auditLabels'
import { isUpgradeAction, upgradeTone } from '../utils/auditUpgrade'
import { cellValue, formatDateTime } from '../utils/format'
import { formatBytes } from '../utils/upgrade'
import { takeAuditSearch } from '../utils/upgradeRequested'
import { REPO_SECURITY_URL } from '../utils/links'
import { shortSha } from '../utils/upgradeFlow'
import { HighlightedText, useFuzzyFilter } from '../utils/fuzzySearch'
import { pageMeta } from '../utils/pageMeta'
import { Badge } from './ui/Badge'
import { ExpandableRow, Table, TD, TH } from './ui/DataTable'
import { PageHeader } from './ui/PageHeader'

/** Every write action across every environment and user, admin-only, for
 * compliance visibility -- a full page (was a modal popup, AuditLogDialog)
 * per explicit user feedback that this deserves the same real-page
 * treatment as Compliance Reports, plus real field-by-field rendering
 * (was a raw <pre>{JSON.stringify(details)}</pre> blob) closer to how
 * Okta's own System Log presents an event. client_ip/user_agent are new
 * fields captured as of 2026-09-30 (see create_secret_folders.py's
 * log_audit_event) -- shown as "—" on any entry written before that
 * change, since neither was ever captured for those. */
export function AuditLogPage() {
  const [query, setQuery] = useState(takeAuditSearch)
  // UI-13: Refresh first runs the MFA backfill (Okta lookups) -- guarded
  // by its own flag so repeated clicks can't queue several of them.
  const [refreshing, setRefreshing] = useState(false)
  // The rows opened in this view, by their position in the loaded log (the same stable key the rows use).
  const [open, setOpen] = useState<ReadonlySet<number>>(new Set())
  const toggle = (position: number) => setOpen(prev => { const next = new Set(prev); if (next.has(position)) next.delete(position); else next.add(position); return next })

  // UI-13 (external review, 2026-10-05): "Load more" used to change the
  // query key (limit 50 -> 100 -> ...), so the whole list blanked to
  // "Loading…" and re-downloaded every earlier entry. Pages of PAGE_SIZE by
  // offset instead (the API supports it); a refetch re-reads every loaded
  // page in order (TanStack infinite-query behaviour).
  // Each older page must line up with the last entry shown (see
  // utils/auditPaging): if new activity shifted the log, the list is
  // refetched from the newest entry instead of showing duplicates/gaps.
  const { data, isLoading, isFetching, isFetchingNextPage, isError, error, refetch, fetchNextPage, hasNextPage } = useInfiniteQuery({
    queryKey: ['audit_log'],
    queryFn: ({ pageParam }) => fetchAuditPage(pageParam, fetchAuditLog),
    initialPageParam: { offset: 0, anchor: null } as AuditPageParam,
    getNextPageParam: nextAuditPageParam,
    refetchOnReconnect: false,
  })

  // A shift (new activity while paging) is answered by one reload from
  // the newest entry; the toast says what actually happened.
  const reloadAfterShift = async () => {
    const reloaded = await refetch()
    if (reloaded.error) {
      toast({ title: 'Could not reload the audit log', description: reloaded.error.message, variant: 'error' })
      return false
    }
    toast({ title: 'The audit log changed while loading', description: 'New activity arrived, so the list was reloaded from the newest entry. Use "Load more" again to go further back.', variant: 'default' })
    return true
  }

  const loadMore = async () => {
    const result = await fetchNextPage()
    if (result.error instanceof AuditLogShiftedError) await reloadAfterShift()
  }
  const entries = useMemo(() => (data?.pages ?? []).flatMap(p => p.entries), [data])

  // A failed fetch (network blip, expired session, a 403 if admin status
  // lapsed mid-session) previously left the page showing whatever it last
  // successfully loaded with ZERO indication anything went wrong -- the
  // Refresh button's spinner would stop and nothing else would happen,
  // which is indistinguishable from "the button doesn't do anything."
  // Surface it the same way every mutation in this app already does.
  useEffect(() => {
    if (isError && !(error instanceof AuditLogShiftedError)) {
      toast({ title: 'Could not refresh audit log', description: (error as Error)?.message, variant: 'error' })
    }
  }, [isError, error])

  // Same gap on the SUCCESS side, reported directly by the user: clicking
  // Refresh when there's genuinely nothing new looks identical to the
  // button doing nothing at all -- no visible change, no message either
  // way. This only fires for an explicit click (not the initial mount
  // fetch, which has nothing to "compare" against yet), and always says
  // something -- either how many new entries arrived or that there
  // weren't any -- so every outcome of clicking Refresh is visible.
  //
  // Also triggers a backfill attempt for any access_control.update entry
  // still missing Okta MFA corroboration (see engine.backfill_mfa_log_events)
  // BEFORE re-fetching, so a late-indexed Okta event shows up in the same
  // click rather than requiring a separate action -- directly requested:
  // "when refresh is pressed it goes out and looks for items it needs from
  // Okta logs... deltas from system log lag is also captured." A failure
  // here is swallowed, not surfaced as an error -- it's a best-effort
  // enhancement to the refresh, not the refresh's own success/failure.
  const handleRefresh = async () => {
    if (refreshing) return
    setRefreshing(true)
    try {
      await doRefresh()
    } finally {
      setRefreshing(false)
    }
  }

  const doRefresh = async () => {
    const previousTopTimestamp = entries[0]?.timestamp
    const previousTopAction = entries[0]?.action
    let backfillBusy = false
    const backfill = await backfillMfaLogEvents().catch((err: Error & { body?: { reason?: string } }) => {
      // 409 reason=busy (5.40.3): another Refresh's MFA lookups are still running.
      backfillBusy = err.body?.reason === 'busy'
      return null
    })
    const result = await refetch()
    if (result.error) {
      // Activity landed between the pages of this refresh: reload once
      // more and say so; any other error is reported by the effect above.
      if (result.error instanceof AuditLogShiftedError) await reloadAfterShift()
      return
    }
    const freshEntries = result.data?.pages[0]?.entries ?? []
    const isNew = freshEntries[0] && (freshEntries[0].timestamp !== previousTopTimestamp || freshEntries[0].action !== previousTopAction)
    const backfillNote = backfill && backfill.updated_count > 0
      ? ` Found Okta MFA corroboration for ${backfill.updated_count} earlier ${backfill.updated_count === 1 ? 'entry' : 'entries'}.`
      : backfillBusy ? ' (MFA corroboration lookups from another refresh are still running.)' : ''
    toast({
      title: 'Audit log refreshed',
      description: (isNew ? 'New activity loaded.' : 'No new entries since last refresh.') + backfillNote,
      variant: 'default',
    })
  }

  // Fuzzy-matches action/actor/client_ip/user_agent AND every value inside
  // `details` (flattened to a real searchable field, _detailsText, since
  // useFuzzyFilter needs an actual property on each item -- not just a
  // key name) -- same useFuzzyFilter/HighlightedText infrastructure every
  // other list/table in this app already uses, per the standing
  // "implement globally, not per-view" rule.
  const searchableEntries = useMemo(
    () => entries.map((entry, position) => ({ ...entry, _position: position, _detailsText: Object.values(entry.details ?? {}).map(v => cellValue(v)).join(' ') })),
    [entries]
  )
  const results = useFuzzyFilter(searchableEntries, query, ['action', 'actor_email', 'actor_sub', 'client_ip', 'user_agent', '_detailsText'])

  const meta = pageMeta({ tab: 'audit_log', reportsSubTab: 'browse' })
  const zone = Intl.DateTimeFormat().resolvedOptions().timeZone
  const refreshButton = (
    <button type="button" className="btn-secondary" onClick={handleRefresh} disabled={isFetching || refreshing}>
      <RefreshCw size={14} aria-hidden="true" className={isFetching || refreshing ? 'animate-spin' : ''} /> Refresh
    </button>
  )
  return (
    <div className="flex flex-col gap-4">
      <PageHeader group={meta.group} title={meta.title} subtitle={meta.subtitle} primary={refreshButton} />
      <div className="flex items-center gap-1.5 text-input w-full max-w-md">
        <Search size={14} className="shrink-0 text-text-faint" aria-hidden="true" />
        <input
          type="text"
          aria-label="Search the loaded audit log entries"
          placeholder="Search action, actor, IP, details…"
          value={query}
          onChange={e => setQuery(e.target.value)}
          className="flex-1 bg-transparent outline-none placeholder:text-placeholder"
        />
      </div>

      {/* UI-13: the search runs over what is loaded, and says so. */}
      {query.trim() && entries.length > 0 && (
        <div className="text-xs text-text-dim" role="status">
          Searching the {entries.length.toLocaleString()} most recent entries loaded
          {hasNextPage ? ' — use "Load more" below to search further back.' : ' (the whole log).'}
        </div>
      )}

      {isError && !(error instanceof AuditLogShiftedError) && (
        <div className="card p-3 text-sm text-loss">
          Could not load the audit log: {(error as Error)?.message ?? 'unknown error'}. What's shown
          below (if anything) may be stale — click Refresh to try again.
        </div>
      )}

      {isLoading ? (
        <div className="text-xs text-text-faint py-6 text-center">Loading…</div>
      ) : entries.length === 0 ? (
        <div className="text-xs text-text-faint py-6 text-center">No audit log entries yet.</div>
      ) : results.length === 0 ? (
        <div className="text-xs text-text-faint py-6 text-center">No entries match "{query}".</div>
      ) : (
        <Table aria-label="Audit log entries" compact="hide">
          <thead>
            <tr>
              <th scope="col" className="w-10 bg-bg-subtle px-2 py-2.5"><span className="sr-only">Show details</span></th>
              <TH keep>Action</TH>
              <TH>Actor</TH>
              <TH>Environment</TH>
              <TH>IP address</TH>
              <TH keep wrap>{`Time (${zone})`}</TH>
            </tr>
          </thead>
          <tbody>
            {results.map(({ item: entry, matches }) => {
              const actionMatch = matches.find(m => m.key === 'action')
              const actor = entry.actor_email ?? entry.actor_sub ?? null
              const detailEntries = Object.entries(entry.details ?? {})
              // 5.46.0: the update check and signing-key changes are server-side system events too (actor "update check"/"deploy.sh"),
              // unless an admin or the CLI changed a setting (those carry an actor).
              const isSystemUpgradeEvent = entry.action.startsWith('upgrade.') && !actor
              // 5.48.0: the updater's own rows say trigger "ocw-updater"; the app's scheduler ones (due, missed, failed to start) have no actor either.
              const systemLabel = entry.details?.trigger === 'ocw-updater' ? 'ocw-updater (server)'
                : ['upgrade.check', 'upgrade.missed', 'upgrade.started_by_schedule', 'upgrade.failed'].includes(entry.action) ? 'scheduler (server)'
                  : 'update check (server)'
              // 5.53.0: every upgrade.* entry gets the upgrade marking, whether or not an admin is behind it. The failure set lives in utils/auditUpgrade.
              // 5.56.0: the coloured left border became a badge in the Action cell (it says the word, colour is not the only signal).
              const isDeployEvent = entry.action.startsWith('deploy.') || isUpgradeAction(entry.action)
              const isDeployFailure = entry.action === 'deploy.failed' || (isUpgradeAction(entry.action) && upgradeTone(entry.action, entry.details) === 'failure')
              const actionLabel = auditActionLabel(entry.action, entry.details)
              const actorText = isSystemUpgradeEvent ? systemLabel : entry.action.startsWith('deploy.') ? 'deploy.sh (server)' : actor ?? 'local / CLI'
              // The environment's name is `details.name` in nearly every entry the server writes (sync, refresh, snapshots, environment.*,
              // overview and report reads); the evidence package entries carry it as `details.environment`. Nothing else is read.
              const envName = typeof entry.details?.name === 'string' ? entry.details.name : typeof entry.details?.environment === 'string' ? entry.details.environment : '—'
              const id = `audit-${entry._position}`
              return (
                <ExpandableRow
                  // UI-13: timestamp+action collided for entries written in the same second; the entry's position in the loaded log is
                  // unique (and stable across Load more, which only appends).
                  key={`${entry._position}-${entry.timestamp}-${entry.action}`}
                  id={id}
                  label={entry.action}
                  colSpan={6}
                  expanded={open.has(entry._position)}
                  onToggle={() => toggle(entry._position)}
                  cells={<>
                    <TD keep>
                      <div className="flex flex-wrap items-center gap-x-2 gap-y-1">
                        <span className="font-mono text-[0.8125rem] text-text [overflow-wrap:anywhere]" title={entry.action}>{actionMatch?.indices?.length ? <HighlightedText text={entry.action} indices={actionMatch.indices} /> : <BreakableCode text={entry.action} />}</span>
                        {isDeployEvent && <Badge tone={isDeployFailure ? 'bad' : 'info'}>{isDeployFailure ? 'Failed' : entry.action.startsWith('deploy.') ? 'Deploy' : 'Update'}</Badge>}
                      </div>
                      {actionLabel && <div className="text-xs text-text-faint">{actionLabel}</div>}
                    </TD>
                    <TD>{actorText}</TD>
                    <TD>{envName}</TD>
                    <TD>{entry.client_ip ?? '—'}</TD>
                    <TD keep><span className="@min-[760px]:whitespace-nowrap">{formatDateTime(entry.timestamp)}</span></TD>
                  </>}
                  detail={
                    <>
                      <dl className="grid grid-cols-[auto_1fr] gap-x-4 gap-y-1.5 pt-3 text-[0.8125rem]">
                        <dt className="text-text-faint">Actor</dt>
                        <dd className="m-0 text-text-dim">{actorText}</dd>
                        {/* A server-side update event has no browser behind it: leave out the empty IP / agent rows. */}
                        {!(isSystemUpgradeEvent && !entry.client_ip && !entry.user_agent) && (
                          <>
                            <dt className="text-text-faint">IP address</dt>
                            <dd className="m-0 text-text-dim">{entry.client_ip ?? '—'}</dd>
                            <dt className="text-text-faint">User agent</dt>
                            <dd className="m-0 break-all text-text-dim">{entry.user_agent ?? '—'}</dd>
                          </>
                        )}
                        {(isSystemUpgradeEvent ? [...detailEntries].sort(([a], [b]) => (a === 'correlation_id' ? -1 : b === 'correlation_id' ? 1 : 0)) : detailEntries)
                          .filter(([key, value]) => !(key === 'trigger' && value === 'ocw-updater'))   // the Actor row already says it
                          .map(([key, value]) => (
                            <FieldRow key={key} label={key} value={key === 'bundle' ? bundleText(value) : value} />
                          ))}
                      </dl>
                      <BundleDownload entry={entry} />
                    </>
                  }
                />
              )
            })}
          </tbody>
        </Table>
      )}

      {hasNextPage && (
        <button
          type="button"
          className="btn-secondary self-center text-xs"
          disabled={isFetching}
          onClick={() => { void loadMore() }}
        >
          {isFetchingNextPage ? 'Loading…' : 'Load more'}
        </button>
      )}
    </div>
  )
}

/** 5.48.0 (artboard 11): a failed upgrade's entry names its redacted support bundle; admins who have no shell on the server download it here. */
function BundleDownload({ entry }: { entry: { action: string; details?: Record<string, unknown> } }) {
  const bundle = entry.details?.bundle as { name?: unknown; size?: unknown } | null | undefined
  if (!bundle || typeof bundle !== 'object' || typeof bundle.name !== 'string' || !/^ocw-support-[A-Za-z0-9._-]+\.tar\.gz$/.test(bundle.name)) return null
  if (entry.action !== 'upgrade.failed' && entry.action !== 'upgrade.bundle_created') return null
  const size = typeof bundle.size === 'number' ? formatBytes(bundle.size) : ''
  return (
    <div className="flex items-center gap-2 flex-wrap mt-2.5 pt-2.5 border-t border-border-sub">
      <a className="btn-primary no-underline !text-xs" href={upgradeBundleUrl(bundle.name)} download={bundle.name}>
        <Download size={12} aria-hidden="true" />Download support bundle{size && ` (${size})`}
      </a>
      <span className="rounded border border-border px-1.5 py-0.5 text-xs text-text-dim">Redacted · e-mails, subjects, hosts, env names, secrets</span>
      <span className="text-xs text-text-faint">Attach it to a private report (<a href={REPO_SECURITY_URL} target="_blank" rel="noreferrer noopener" className="underline">SECURITY.md</a>). Nothing is sent automatically.</span>
      <a href="#/updates" className="text-xs text-accent-text underline ml-auto">Open on the Updates page</a>
    </div>
  )
}

/** The bundle field of an upgrade.failed entry as one line (name, size, short hash) instead of its raw JSON. */
function bundleText(value: unknown): string {
  const b = value as { name?: unknown; size?: unknown; sha256?: unknown } | null
  if (!b || typeof b !== 'object' || typeof b.name !== 'string') return cellValue(value)
  return [b.name, typeof b.size === 'number' ? formatBytes(b.size) : null, typeof b.sha256 === 'string' ? `sha256 ${shortSha(b.sha256)}` : null].filter(Boolean).join(' · ')
}

/** "base_domain" -> "Base domain" (sentence case, 5.56.0). */
function sentence(key: string): string {
  const t = key.replace(/_/g, ' ')
  return t.charAt(0).toUpperCase() + t.slice(1)
}

function FieldRow({ label, value }: { label: string; value: unknown }) {
  return (
    <>
      <dt className="text-text-faint">{sentence(label)}</dt>
      <dd className="m-0 break-all text-text-dim">{cellValue(value) || '—'}</dd>
    </>
  )
}

/** A raw action code (upgrade.bundle_created) that wraps after a dot or an underscore, never in the middle of a word. The text is unchanged;
 * only break opportunities are added, so copy and search see the same code. */
function BreakableCode({ text }: { text: string }) {
  const parts = text.split(/(?<=[._:/-])/)
  return <>{parts.map((p, i) => <Fragment key={i}>{p}{i < parts.length - 1 && <wbr />}</Fragment>)}</>
}
