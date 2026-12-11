import { useId } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Minus, Plus, RefreshCw } from 'lucide-react'
import { rebuildChangeHistory } from '../../api/client'
import { useChangeHistoryStatus } from '../../api/hooks'
import { toast } from '../../hooks/useToast'
import { Badge } from '../ui/Badge'
import { Note } from '../ui/Note'
import { VERSIONS_MAX, VERSIONS_MIN, estimateBytes, formatBytes, shortTime } from '../../utils/changeHistory'

/** "Versions kept per object": a stepper (2 to 100) with the worst-case space it needs, worked out from the number of objects tracked now. The label, the help and
 * the limits are read out with the control. Part of the sync settings form; it is saved with it. */
export function VersionsKeptField({ id, value, saved, onChange, environment, disabled }: { id: string; value: string; saved: number; onChange: (v: string) => void; environment: string; disabled?: boolean }) {
  const status = useChangeHistoryStatus(environment).data
  const n = Number(value)
  const valid = Number.isInteger(n) && n >= VERSIONS_MIN && n <= VERSIONS_MAX
  const step = (d: number) => onChange(String(Math.min(VERSIONS_MAX, Math.max(VERSIONS_MIN, (valid ? n : saved) + d))))
  const helpId = `${id}-help`
  const counts = status?.counts
  const est = counts && valid ? estimateBytes(counts.objects, counts.items ?? counts.objects, n) : null
  return (
    <div className="field">
      <label htmlFor={id} className="block text-sm font-semibold text-text">Versions kept per object</label>
      <p id={helpId} className="mt-1 text-xs text-text-dim">
        How many versions of each Okta policy and app are listed in Change history. Lowering it hides older versions; the sealed snapshots are kept either way. Raising it lists older versions again only after Rebuild history.
      </p>
      <div className="mt-2 flex flex-wrap items-center gap-3">
        <div className="inline-flex items-center rounded-[var(--radius)] border border-border-input bg-bg-card">
          <button type="button" aria-label="Keep one version fewer" onClick={() => step(-1)} disabled={disabled || (valid && n <= VERSIONS_MIN)} className="flex h-9 w-9 items-center justify-center text-text-dim hover:bg-bg-hover disabled:opacity-40 max-sm:h-11 max-sm:w-11"><Minus size={14} aria-hidden="true" /></button>
          <input id={id} type="number" inputMode="numeric" min={VERSIONS_MIN} max={VERSIONS_MAX} step={1} value={value} onChange={e => onChange(e.target.value)} disabled={disabled}
            aria-describedby={helpId} aria-invalid={!valid || undefined} className="h-9 w-14 border-x border-border-input bg-transparent text-center text-sm font-semibold text-text max-sm:h-11" />
          <button type="button" aria-label="Keep one version more" onClick={() => step(1)} disabled={disabled || (valid && n >= VERSIONS_MAX)} className="flex h-9 w-9 items-center justify-center text-text-dim hover:bg-bg-hover disabled:opacity-40 max-sm:h-11 max-sm:w-11"><Plus size={14} aria-hidden="true" /></button>
        </div>
        <span className="text-xs text-text-faint">From {VERSIONS_MIN} to {VERSIONS_MAX}</span>
      </div>
      {!valid && <p role="alert" className="mt-1 text-xs text-loss">Versions kept must be a whole number from {VERSIONS_MIN} to {VERSIONS_MAX}.</p>}
      {valid && n < saved && <p className="mt-1 text-xs text-text-dim">Saving {n} hides the oldest versions now. They return only after Rebuild history with a higher number.</p>}
      {est !== null && counts && (
        <div className="mt-2">
          <p className="text-xs text-text-dim">About {formatBytes(est)} at most for the {counts.objects.toLocaleString()} objects tracked now, if every one changed {n - 1} times. The sealed snapshots are not part of this.</p>
        </div>
      )}
    </div>
  )
}

const TRACKED = [
  { object: 'Okta policy', tracked: 'Name, description, status, priority, conditions, settings, mapped apps, and for each rule its name, status, order, conditions and actions', never: 'Okta’s own last-updated time' },
  { object: 'Okta device assurance policy', tracked: 'Every setting Okta reports for it', never: 'Who created or last edited it, and Okta’s own last-updated time' },
  { object: 'Okta app', tracked: 'Label, sign-on mode, status, features, self service, universal logout, sign-in policy, assigned groups, and directly assigned users (id and status)', never: 'Credentials and app settings, which OCW does not read' },
]

/** The Status and Maintenance cards and the "What is tracked" table that go with the setting. */
/** `captureOn` is the SAVED capture setting; `capturePending` is true while the form's draft differs from it (the pause has not happened yet). */
export function ChangeHistoryPanel({ environment, canEdit, captureOn = true, capturePending = false }: { environment: string; canEdit: boolean; captureOn?: boolean; capturePending?: boolean }) {
  const q = useChangeHistoryStatus(environment)
  const qc = useQueryClient()
  const d = q.data
  const rebuild = async () => {
    try {
      await rebuildChangeHistory(environment)
      toast({ title: 'Rebuilding the history', description: 'It is worked out again from the sealed snapshots. The list fills in as it goes.', variant: 'success' })
      void qc.invalidateQueries({ queryKey: ['change_history_status', environment] })
      void qc.invalidateQueries({ queryKey: ['change_history'] })
    } catch (e) {
      toast({ title: 'Could not rebuild the history', description: (e as Error).message, variant: 'error' })
    }
  }
  const progress = d ? Object.values(d.kinds).reduce((a, k) => ({ done: a.done + k.last_snapshot_id, total: a.total + k.newest_snapshot_id }), { done: 0, total: 0 }) : null
  const tableId = useId()
  return (
    <div className="flex max-w-3xl flex-col gap-4">
      <section className="card p-5" aria-labelledby={`${tableId}-status`}>
        <h3 id={`${tableId}-status`} className="text-[1.0625rem] font-semibold text-text">Change history status</h3>
        {!d ? <p className="mt-2 text-sm text-text-faint" role="status">Loading…</p> : (
          <>
            <dl className="mt-3 grid grid-cols-1 gap-x-8 gap-y-3 sm:grid-cols-2">
              <Fact name="State">{!captureOn ? <Badge tone="warn">Paused</Badge> : capturePending ? <Badge tone="info">Pauses when you save</Badge> : <Badge tone={d.state === 'ready' ? 'ok' : d.state === 'building' ? 'info' : 'warn'}>{d.state === 'ready' ? 'Up to date' : d.state === 'building' ? 'Being built' : 'Needs attention'}</Badge>}</Fact>
              <Fact name="Last update">{d.updated_at ? shortTime(d.updated_at) : 'Not yet'}</Fact>
              <Fact name="Objects tracked">{d.counts?.objects.toLocaleString() ?? '—'}</Fact>
              <Fact name="Versions listed">{d.counts?.versions.toLocaleString() ?? '—'}</Fact>
              <Fact name="Older versions not listed">{d.counts?.pruned.toLocaleString() ?? '—'}</Fact>
            </dl>
            {/* always mounted, so a note that appears when the form changes is announced (the same pattern as the save bar's status) */}
            <div role="status" className="mt-3 empty:hidden">{(!captureOn || capturePending) && <Note tone="info" role="none">{captureOn ? 'The capture is turned off in the form above. History pauses when you save: no new reads are stored and no new versions are listed. What is already listed stays.' : 'Paused: the Okta apps, policies and groups capture is off, so no new reads are stored and no new versions are listed. What is already listed stays.'}</Note>}</div>
            {d.state === 'building' && progress && progress.total > 0 && (
              <div className="mt-3"><p className="text-xs text-text-dim">Reading earlier reads: {progress.done.toLocaleString()} of {progress.total.toLocaleString()} stored reads worked through. You can keep using OCW.</p>
                <progress className="mt-1 h-1.5 w-72 max-w-full" value={progress.done} max={progress.total} aria-label="History build progress" /></div>
            )}
            {d.state === 'failed' && <div className="mt-3"><Note tone="warn" role="alert">The last update did not finish. It tries again by itself. The reads themselves are not affected.</Note></div>}
          </>
        )}
      </section>

      <section className="card p-5" aria-labelledby={`${tableId}-maint`}>
        <h3 id={`${tableId}-maint`} className="text-[1.0625rem] font-semibold text-text">Maintenance</h3>
        <div className="mt-3 flex flex-wrap items-start justify-between gap-3">
          <div className="min-w-0 max-w-[46ch]">
            <div className="text-sm font-semibold text-text">Rebuild history</div>
            <p className="mt-1 text-xs text-text-dim">Works every version out again from the sealed snapshots. Nothing sealed is changed. It cannot be started twice within ten minutes.</p>
          </div>
          <button type="button" className="btn-secondary" onClick={() => void rebuild()} disabled={!canEdit || d?.state === 'building'} title={!canEdit ? 'Needs the permission to change sync settings' : undefined}><RefreshCw size={14} aria-hidden="true" /> Rebuild history</button>
        </div>
      </section>

      <section className="card p-5" aria-labelledby={`${tableId}-tracked`}>
        <h3 id={`${tableId}-tracked`} className="text-[1.0625rem] font-semibold text-text">What is tracked</h3>
        <p className="mt-1 text-xs text-text-dim">OCW compares what it reads. It reads only what is listed here, and it never writes to Okta.</p>
        <table className="mt-3 hidden w-full text-left text-sm min-[760px]:table">
          <caption className="sr-only">What is tracked and what is never kept, by kind of object</caption>
          <thead><tr className="border-b border-border bg-bg-subtle text-[0.8125rem] text-text-dim"><th scope="col" className="px-3 py-2 font-semibold">Object</th><th scope="col" className="px-3 py-2 font-semibold">Tracked</th><th scope="col" className="px-3 py-2 font-semibold">Never kept</th></tr></thead>
          <tbody>{TRACKED.map(r => <tr key={r.object} className="border-b border-border-sub align-top"><th scope="row" className="px-3 py-2.5 font-semibold text-text">{r.object}</th><td className="px-3 py-2.5 text-text">{r.tracked}</td><td className="px-3 py-2.5 text-text-dim">{r.never}</td></tr>)}</tbody>
        </table>
        <ul className="m-0 mt-3 flex list-none flex-col gap-3 p-0 min-[760px]:hidden" aria-label="What is tracked and what is never kept, by kind of object">
          {TRACKED.map(r => <li key={r.object} className="rounded-[var(--radius)] border border-border-sub p-3"><div className="text-sm font-semibold text-text">{r.object}</div><div className="mt-1 text-sm text-text"><span className="font-semibold text-text-dim">Tracked: </span>{r.tracked}</div><div className="mt-1 text-sm text-text-dim"><span className="font-semibold">Never kept: </span>{r.never}</div></li>)}
        </ul>
      </section>
    </div>
  )
}

function Fact({ name, children }: { name: string; children: React.ReactNode }) {
  return <div><dt className="text-xs text-text-faint">{name}</dt><dd className="m-0 mt-0.5 text-sm text-text">{children}</dd></div>
}
