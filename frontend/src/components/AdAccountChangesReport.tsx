import { useMemo, useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Camera, RefreshCw } from 'lucide-react'
import { startOktaCapture } from '../api/client'
import { useAdAccountChanges, useEnvironments } from '../api/hooks'
import { toast } from '../hooks/useToast'
import type { AdAccountChange, AdChangeType, ApiErrorBody } from '../types'
import { formatDateTime } from '../utils/format'
import { ExportButtons } from './ExportButtons'
import { Select } from './Select'
import { StatusBadge } from './StatusBadge'

// The AD account changes report (5.55.0). Okta's System Log records nothing when an Active Directory account that OPA manages
// is disabled, leaves every assignment rule's scope, is deleted or is re-created: OPA drops the object and, when the account
// returns, makes a NEW one (new id, history reset, manual user match lost). So the changes are DERIVED here from two stored
// snapshots of OPA's own account list, and every row says exactly that: seen between two snapshots, cause not known.

const ALL = '__all__'
const TYPE_OPTIONS: { value: string; label: string }[] = [
  { value: ALL, label: 'All changes' },
  { value: 'recreated', label: 'Re-created as a new object' },
  { value: 'removed', label: 'Removed from OPA' },
  { value: 'match_lost', label: 'Manual user match lost' },
  { value: 'rotation_failing', label: 'Rotation failing' },
  { value: 'changed', label: 'Changed' },
  { value: 'added', label: 'New in OPA' },
]
const BADGE: Record<AdChangeType, 'error' | 'warn' | 'neutral' | 'created'> = {
  recreated: 'error', removed: 'error', match_lost: 'error', rotation_failing: 'warn', changed: 'neutral', added: 'created',
}

function Tile({ label, value, warn }: { label: string; value: number | string; warn?: boolean }) {
  return (
    <div className="card px-3 py-2 min-w-24">
      <div className={`text-lg font-bold leading-tight ${warn ? 'text-loss' : 'text-text'}`}>{value}</div>
      <div className="text-[0.625rem] text-text-faint uppercase tracking-wide">{label}</div>
    </div>
  )
}

function when(c: AdAccountChange): string {
  const r = c.removal_seen_between
  if (r) {
    const same = r.older_snapshot === c.seen_between.older_snapshot && r.newer_snapshot === c.seen_between.newer_snapshot
    if (same) return `Removed and returned between ${formatDateTime(c.seen_between.from)} and ${formatDateTime(c.seen_between.to)}`
    return `Removed between ${formatDateTime(r.from)} and ${formatDateTime(r.to)}; returned between ${formatDateTime(c.seen_between.from)} and ${formatDateTime(c.seen_between.to)}`
  }
  return `Seen between ${formatDateTime(c.seen_between.from)} and ${formatDateTime(c.seen_between.to)}`
}

function sidText(sid: string | null | undefined): string {
  return sid ? sid.split('-').slice(-1)[0].replace(/^/, '…-') : '—'
}

function Detail({ c }: { c: AdAccountChange }) {
  return (
    <div className="text-xs text-text-dim flex flex-col gap-0.5">
      <div>{c.detail}</div>
      {c.type === 'recreated' && (
        <div>
          Old OPA id <span className="font-mono">{c.old?.id?.slice(0, 8)}</span> → new <span className="font-mono">{c.new?.id?.slice(0, 8)}</span>
          {' · '}SID {c.sid_changed ? `changed (${sidText(c.old?.sid)} → ${sidText(c.new?.sid)}): the account was deleted and created again` : 'unchanged: the account was disabled or moved and came back, but OPA still made a new object'}
          {c.match_lost && <> {' · '}the manual match to {c.old?.matched_user?.name ?? 'an OPA user'} was lost and must be applied again</>}
        </div>
      )}
      {c.type === 'recreated' && c.removal_seen_between && (
        <div className="text-text-faint">
          It left the list between {formatDateTime(c.removal_seen_between.from)} and {formatDateTime(c.removal_seen_between.to)}, and came back in the window shown.
        </div>
      )}
      {c.type === 'removed' && c.old && (
        <div className="text-text-faint">Was in {c.old.project?.name ?? 'a project'}{c.old.matched_user?.name ? `, matched to ${c.old.matched_user.name}` : ''}; its OPA id <span className="font-mono">{c.old.id?.slice(0, 8)}</span> is gone.</div>
      )}
      {(c.type === 'changed' || c.type === 'match_lost') && c.fields && c.fields.length > 0 && (
        <div className="text-text-faint">Fields: {c.fields.join(', ').replace(/_/g, ' ')}.</div>
      )}
    </div>
  )
}

export function AdAccountChangesReport() {
  const { data: environments } = useEnvironments()
  const environment = environments?.active ?? undefined
  const queryClient = useQueryClient()
  const [filter, setFilter] = useState<string>(ALL)
  const [starting, setStarting] = useState(false)
  const { data: report, isLoading, isError, error, refetch, isFetching } = useAdAccountChanges(environment)
  const capturing = starting || report?.capture?.status === 'running'

  const rows = useMemo(
    () => (report?.changes ?? []).filter(c => filter === ALL || c.type === filter),
    [report, filter],
  )
  const exportSections = useMemo(() => [{
    title: 'AD account changes',
    rows: rows.map(c => ({
      Change: c.label, Account: c.account, 'Seen from': c.seen_between.from, 'Seen to': c.seen_between.to,
      'Old OPA id': c.old?.id ?? '', 'New OPA id': c.new?.id ?? '', 'SID changed': c.sid_changed == null ? '' : c.sid_changed ? 'yes' : 'no',
      'Manual match lost': c.match_lost == null ? '' : c.match_lost ? 'yes' : 'no', Detail: c.detail,
    })),
  }], [rows])

  const capture = async () => {
    if (!environment) return
    setStarting(true)
    try {
      await startOktaCapture(environment, 'ad_accounts')
      queryClient.invalidateQueries({ queryKey: ['ad_account_changes', environment] })
      await refetch()
    } catch (e) {
      toast({ title: 'Could not record the accounts', description: (e as Error & { body?: ApiErrorBody }).message, variant: 'error' })
    } finally {
      setStarting(false)
    }
  }

  if (!environment) return <div className="card p-4 text-sm text-text-dim">Select an environment to see its Active Directory account changes.</div>
  if (isLoading) return <div className="card p-4 text-sm text-text-faint">Loading…</div>
  if (isError || !report) return <div className="card p-4 text-sm text-loss" role="alert">{(error as Error & { body?: ApiErrorBody })?.message ?? 'Could not load the report.'}</div>

  const s = report.summary
  const gap = report.coverage?.longest_gap_hours
  return (
    <div className="flex flex-col gap-3">
      <div className="card p-3 text-xs text-text-dim flex flex-col gap-1">
        <div className="font-semibold text-text text-sm">How this report works</div>
        <div>
          Okta's System Log records nothing when an Active Directory account that OPA manages is disabled, leaves every assignment rule's scope,
          is deleted or is re-created. OPA drops the account and, if it returns, creates a <em>new</em> object: new id, rotation history reset,
          manual user match lost. This report compares OPA's own list of those accounts, recorded at each refresh, and shows what changed between two recordings.
        </div>
        <div>
          It shows <strong>that</strong> a change happened and <strong>between which two recordings</strong>; it does not show who did it or why (disabled, moved out of scope and deleted all look the same
          from OPA's side), and an account that changed and changed back between two recordings is not seen. Compare with your Active Directory records.
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        <Select ariaLabel="Filter by kind of change" value={filter} onValueChange={setFilter} placeholder="All changes" options={TYPE_OPTIONS} />
        <button type="button" className="btn-secondary !px-2 text-xs" onClick={capture} disabled={capturing} title="Read OPA's account list now and add it to the record">
          {capturing ? <RefreshCw size={12} className="animate-spin" aria-hidden="true" /> : <Camera size={12} aria-hidden="true" />} {capturing ? 'Recording…' : 'Record now'}
        </button>
        <button type="button" className="btn-secondary !px-2 text-xs" onClick={() => refetch()} disabled={isFetching}>
          <RefreshCw size={12} aria-hidden="true" /> Reload
        </button>
        <ExportButtons sections={exportSections} filenameBase="opa-ad-account-changes" />
      </div>

      {report.state === 'never_captured' ? (
        <div className="card p-4 text-sm text-text-dim" role="status">{report.message}</div>
      ) : (
        <>
          <div className="flex flex-wrap gap-2">
            <Tile label="Re-created" value={s.recreated} warn={s.recreated > 0} />
            <Tile label="Removed" value={s.removed} warn={s.removed > 0} />
            <Tile label="Match lost" value={s.match_lost} warn={s.match_lost > 0} />
            <Tile label="Rotation failing" value={s.rotation_failing} warn={s.rotation_failing > 0} />
            <Tile label="Changed" value={s.changed} />
            <Tile label="New" value={s.added} />
            <Tile label="Accounts now" value={report.latest?.accounts ?? '—'} />
          </div>

          {report.message && <div className="card p-3 text-sm text-text-dim" role="status">{report.message}</div>}
          {report.still_missing && report.still_missing.length > 0 && (
            <div className="card p-3 text-sm text-loss border-loss/40" role="alert">
              Not in OPA's list as of the latest recording: {report.still_missing.join(', ')}. If you expect these accounts to be managed, check that they are enabled and inside an assignment rule's OU scope.
            </div>
          )}
          {report.unreadable && report.unreadable.length > 0 && (
            <div className="card p-3 text-xs text-warn border-warn/40" role="status">
              {report.unreadable.length} recording{report.unreadable.length === 1 ? '' : 's'} could not read OPA's list ({report.unreadable.map(u => `${formatDateTime(u.captured_at)} ${u.status}${u.error_code ? ` HTTP ${u.error_code}` : ''}`).join('; ')}).
              These are kept as a record and are not compared as if the list had been empty.
            </div>
          )}
          {report.coverage && (
            <div className="text-xs text-text-faint">
              {report.snapshots} recording{report.snapshots === 1 ? '' : 's'}, {formatDateTime(report.coverage.first)} to {formatDateTime(report.coverage.last)}
              {gap != null && <> · longest gap between readable recordings: {gap} hour{gap === 1 ? '' : 's'} (a change that is undone within a gap is not seen)</>}.
            </div>
          )}

          {rows.length === 0 ? (
            <div className="card p-4 text-sm text-text-dim" role="status">
              {(report.changes ?? []).length === 0 ? 'No change has been seen between any two recordings.' : 'No change of this kind.'}
            </div>
          ) : (
            <div className="card p-0 overflow-x-auto" role="region" aria-label="Changes, scrolls sideways" tabIndex={0}>
              <table className="w-full min-w-[640px] text-sm">
                <thead>
                  <tr className="text-left text-xs text-text-faint border-b border-border">
                    <th className="px-3 py-1.5 font-medium">Change</th>
                    <th className="px-3 py-1.5 font-medium">Account</th>
                    <th className="px-3 py-1.5 font-medium">When</th>
                    <th className="px-3 py-1.5 font-medium">What the record shows</th>
                  </tr>
                </thead>
                <tbody>
                  {rows.map((c, i) => (
                    <tr key={`${c.type}:${c.account}:${c.seen_between.newer_snapshot}:${i}`} className="border-b border-border/50 align-top">
                      <td className="px-3 py-1.5"><StatusBadge label={c.label} variant={BADGE[c.type]} /></td>
                      <td className="px-3 py-1.5 text-text-dim">
                        <div>{c.account}</div>
                        {c.new?.distinguished_name && <div className="text-[0.6875rem] text-text-faint break-all">{c.new.distinguished_name}</div>}
                      </td>
                      <td className="px-3 py-1.5 text-xs text-text-dim whitespace-nowrap">{when(c)}</td>
                      <td className="px-3 py-1.5"><Detail c={c} /></td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </>
      )}
    </div>
  )
}
