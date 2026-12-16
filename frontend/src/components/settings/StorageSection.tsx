import { useState } from 'react'
import * as AlertDialog from '@radix-ui/react-alert-dialog'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { isStepUpRequired } from '../../api/client'
import { checkStorageNow, fetchStorageStatus, saveStorageChange } from '../../api/storage'
import { toast } from '../../hooks/useToast'
import { STORAGE_COVERS, type StorageChange, type StorageMethodKind, type StorageView } from '../../types/storage'
import { formatDateOnly } from '../../utils/format'
import { beginStepUp } from '../../utils/stepUp'
import { ErrorNotice } from '../ErrorNotice'
import { Note } from '../ui/Note'
import { SettingsRow } from '../ui/SettingsRow'

const NOTE_MIN = 10
const NOTE_MAX = 500
const METHOD_ORDER: StorageMethodKind[] = ['host', 'cloud', 'sed', 'network', 'other']
const METHOD_TEXT: Record<StorageMethodKind, string> = {
  host: 'Host or hypervisor encrypts the virtual disk (for example BitLocker or an encrypted datastore on the host)',
  cloud: 'Cloud provider encrypts the volume',
  sed: 'Self-encrypting drive (hardware)',
  network: 'Storage server encrypts it (network storage)',
  other: 'Other',
}

function isoDay(offsetDays: number): string {
  const d = new Date(Date.now() + offsetDays * 86_400_000)
  return d.toISOString().slice(0, 10)
}

/** Whether the requirement would let work through with the given switch values: the same rule as the server's gate. */
export function passes(view: Pick<StorageView, 'effective'>, acceptDeclared: boolean): boolean {
  return view.effective === 'encrypted' || (view.effective === 'declared' && acceptDeclared)
}

/** Settings > Storage (5.69.0): the status in words, the administrator's declaration that the platform encrypts it, and the optional
 * "Require encrypted storage". Behind the Settings unlock; a save asks for a fresh MFA approval in hosted mode and is written to the audit log.
 * The page only reports and records: it never claims Encrypted without detection, and a declaration is shown as a declaration. */
export function StorageSection() {
  const queryClient = useQueryClient()
  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({ queryKey: ['storage_status'], queryFn: fetchStorageStatus, staleTime: 0 })
  const [kind, setKind] = useState<StorageMethodKind | ''>('')
  const [note, setNote] = useState('')
  const [reviewBy, setReviewBy] = useState(isoDay(365))
  const [confirmed, setConfirmed] = useState(false)
  const [stopPrompt, setStopPrompt] = useState<StorageChange | null>(null)

  const save = useMutation({
    mutationFn: (change: StorageChange) => saveStorageChange(change),
    onSuccess: (resp, change) => {
      if (isStepUpRequired(resp)) {
        beginStepUp(resp.action_id, { kind: 'environment_change', action: resp.action, label: 'Storage settings', startedAt: Date.now(), reopen: 'storage' })
        return
      }
      queryClient.setQueryData(['storage_status'], resp)
      void queryClient.invalidateQueries({ queryKey: ['system_health'] })
      setStopPrompt(null)
      if (change.kind === 'declare') { setKind(''); setNote(''); setConfirmed(false); setReviewBy(isoDay(365)) }
      toast({ title: SAVED[change.kind](change), variant: 'success' })
    },
    onError: (e: Error) => toast({ title: 'Could not save the storage settings', description: e.message, variant: 'error' }),
  })
  const check = useMutation({
    mutationFn: checkStorageNow,
    onSuccess: () => { window.setTimeout(() => { void queryClient.invalidateQueries({ queryKey: ['storage_status'] }); void queryClient.invalidateQueries({ queryKey: ['system_health'] }) }, 4000) },
    onError: (e: Error) => toast({ title: 'Could not start the check', description: e.message, variant: 'error' }),
  })

  if (isLoading) return <div className="py-4 text-xs text-text-faint">Loading…</div>
  if (isError || !data) return <ErrorNotice title="Could not load the storage settings" error={error} onRetry={() => void refetch()} retrying={isFetching} />

  const status = data.health[0]
  const canDeclare = data.detected_status !== 'encrypted'
  const noteLen = note.trim().length
  const declareProblem = !kind ? 'Choose how the platform encrypts this storage.' : noteLen < NOTE_MIN ? `The note needs at least ${NOTE_MIN} characters.` : noteLen > NOTE_MAX ? `The note can be at most ${NOTE_MAX} characters.`
    : !confirmed ? 'Tick the box to confirm you have checked.' : null
  const requireOn = data.require.on
  const turnOn = (on: boolean, accept: boolean) => {
    const change: StorageChange = { kind: 'require', on, accept_declared: accept }
    if (on && !passes(data, accept)) setStopPrompt({ ...change, confirm_stop: true })
    else save.mutate(change)
  }
  const stopWord = data.detected_status === 'not_encrypted' ? 'Not encrypted' : data.effective === 'declared' ? 'Declared encrypted, which this setting does not accept' : "Can't tell"

  return (
    <div className="flex max-w-4xl flex-col gap-5">
      <Note tone={status?.state === 'ok' ? 'info' : 'warn'}>
        {status?.reading}
        {status?.what_to_do && <> {status.what_to_do}</>}
      </Note>

      <div className="card p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-[0.9375rem] font-semibold text-text">What OCW found</h3>
          <button type="button" className="btn-secondary btn-sm" onClick={() => check.mutate()} disabled={check.isPending}>Check now</button>
        </div>
        <p className="mb-0 mt-1 max-w-[78ch] text-[0.8125rem] text-text-dim">
          {data.last_checked ? <>Last checked <time dateTime={data.last_checked}>{formatDateOnly(data.last_checked)}</time>. </> : null}
          The full reading, path by path, is in <a href="#/health" className="text-accent-text underline">System health</a>.
        </p>
        <p className="mb-0 mt-3 max-w-[78ch] border-l-2 border-border-input pl-3 text-[0.8125rem] text-text-dim"><strong className="text-text">What this covers.</strong> {STORAGE_COVERS}</p>
      </div>

      <div className="card p-5">
        <h3 className="text-[0.9375rem] font-semibold text-text">Platform encryption declaration</h3>
        {data.declaration ? (
          <>
            <p className="mb-1 mt-1 max-w-[78ch] text-[0.8125rem] text-text-dim">
              Declared encrypted by an administrator on {formatDateOnly(data.declaration.declared_at)}: {data.declaration.method_label}. Review by {formatDateOnly(data.declaration.review_by)}.
              OCW does not detect this: the declaration and its note appear on evidence package cover sheets, and the detected reading stays visible beside it.
            </p>
            <blockquote className="my-3 max-w-[78ch] border-l-2 border-border-input pl-3 text-sm text-text">{data.declaration.note}</blockquote>
            {data.declaration.review === 'due' && <Note tone="warn">Declaration due for review since {formatDateOnly(data.declaration.review_by)}. It stays in force until you confirm or remove it.</Note>}
            {data.declaration.review === 'detection_changed' && <Note tone="warn">OCW now finds no encryption under the archive (it could not tell before). Check the declaration.</Note>}
            <div className="mt-3 flex flex-wrap gap-2">
              <button type="button" className="btn-secondary" disabled={save.isPending} onClick={() => save.mutate({ kind: 'confirm' })}>Confirm declaration</button>
              <button type="button" className="btn-secondary" disabled={save.isPending} onClick={() => save.mutate({ kind: 'remove' })}>Remove declaration</button>
            </div>
          </>
        ) : !canDeclare ? (
          <p className="mb-0 mt-1 max-w-[78ch] text-[0.8125rem] text-text-dim">OCW detects encryption under the archive ({data.method}), so there is nothing to declare.</p>
        ) : (
          <form onSubmit={e => { e.preventDefault(); if (!declareProblem && kind) save.mutate({ kind: 'declare', method_kind: kind, note: note.trim(), review_by: reviewBy, confirmed }) }} noValidate>
            <p className="mb-1 mt-1 max-w-[78ch] text-[0.8125rem] text-text-dim">
              Use this when the platform encrypts the storage in a way OCW cannot see from inside this system. {data.detected_status === 'not_encrypted' && 'OCW found no encryption in this system. Declare only if the encryption is below it, such as a self-encrypting drive.'}
            </p>
            <fieldset className="mt-3 border-0 p-0">
              <legend className="text-sm font-semibold text-text">How is it encrypted?</legend>
              <div className="mt-1.5 flex flex-col gap-1.5">
                {METHOD_ORDER.map(m => (
                  <label key={m} className="flex items-start gap-2 text-sm text-text max-sm:min-h-11 max-sm:items-center">
                    <input type="radio" name="storage-method" value={m} checked={kind === m} onChange={() => setKind(m)} className="mt-1" />
                    <span>{METHOD_TEXT[m]}</span>
                  </label>
                ))}
              </div>
            </fieldset>
            <SettingsRow id="storage-note-row" title="Note" htmlFor="storage-note" description="Say what encrypts it and where you checked. This note appears on evidence package cover sheets.">
              <textarea id="storage-note" aria-describedby="storage-note-row-desc storage-note-count" rows={3} maxLength={NOTE_MAX + 100} className="text-input w-full max-w-xl" value={note} onChange={e => setNote(e.target.value)} />
              <p id="storage-note-count" aria-live="polite" className="mt-1 text-xs text-text-faint">{noteLen} of {NOTE_MAX} characters (at least {NOTE_MIN}).</p>
            </SettingsRow>
            <SettingsRow title="Review by" htmlFor="storage-review" description="OCW asks you to confirm the declaration by this date. The default is 12 months; the longest is 24.">
              <input id="storage-review" type="date" className="text-input w-48" value={reviewBy} min={isoDay(1)} max={isoDay(731)} onChange={e => setReviewBy(e.target.value)} />
            </SettingsRow>
            <label className="mt-2 flex items-start gap-2 text-sm text-text max-sm:min-h-11 max-sm:items-center">
              <input type="checkbox" checked={confirmed} onChange={e => setConfirmed(e.target.checked)} className="mt-1" />
              <span>I have checked that this storage is encrypted. This is recorded in the audit log under my name.</span>
            </label>
            <div className="mt-4 flex flex-wrap items-center gap-3">
              <button type="submit" className="btn-primary" disabled={save.isPending || !!declareProblem}>Declare encrypted</button>
              {declareProblem && <span className="text-xs text-text-faint">{declareProblem}</span>}
            </div>
          </form>
        )}
      </div>

      <div className="card p-5">
        <h3 className="text-[0.9375rem] font-semibold text-text">Require encrypted storage</h3>
        <label className="mt-2 flex items-start gap-2 text-sm text-text max-sm:min-h-11 max-sm:items-center">
          <input type="checkbox" checked={requireOn} disabled={save.isPending} onChange={e => turnOn(e.target.checked, data.require.accept_declared)} className="mt-1" aria-describedby="storage-require-desc" />
          <span><span className="font-semibold">Require encrypted storage</span>
            <span id="storage-require-desc" className="block text-[0.8125rem] text-text-dim">When storage is not encrypted, OCW stops syncs, scans, CSV imports and evidence package builds. Reading the archive, settings and upgrades keep working. It is off by default.</span></span>
        </label>
        <label className="mt-3 flex items-start gap-2 text-sm text-text max-sm:min-h-11 max-sm:items-center">
          <input type="checkbox" checked={data.require.accept_declared} disabled={save.isPending} onChange={e => (requireOn ? turnOn(true, e.target.checked) : save.mutate({ kind: 'require', accept_declared: e.target.checked }))} className="mt-1" />
          <span>Accept a declaration as encrypted</span>
        </label>
        <p className="mb-0 mt-3 max-w-[78ch] text-xs text-text-faint">If you lose your sign-in while this is on, an operator can turn it off on the server with <code>sudo ocw-updater storage require off</code>. It is written to the audit log.</p>
      </div>

      <AlertDialog.Root open={!!stopPrompt} onOpenChange={o => { if (!o) setStopPrompt(null) }}>
        <AlertDialog.Portal>
          <AlertDialog.Overlay className="fixed inset-0 z-[60] bg-black/60" />
          <AlertDialog.Content className="card fixed left-1/2 top-1/2 z-[61] w-[calc(100vw-2rem)] -translate-x-1/2 -translate-y-1/2 p-5 sm:w-[28rem]">
            <AlertDialog.Title className="text-sm font-semibold text-text">Turn on and stop work?</AlertDialog.Title>
            <AlertDialog.Description className="mt-2 text-xs leading-relaxed text-text-dim">
              Storage is {stopWord} now, so this stops syncs, scans, imports and evidence package builds at once. Reading the archive, settings and upgrades keep working.
            </AlertDialog.Description>
            <div className="mt-4 flex flex-wrap justify-end gap-2">
              <AlertDialog.Cancel asChild><button type="button" className="btn-secondary">Cancel</button></AlertDialog.Cancel>
              <button type="button" className="btn-primary" disabled={save.isPending} onClick={() => stopPrompt && save.mutate(stopPrompt)}>Turn on and stop them</button>
            </div>
          </AlertDialog.Content>
        </AlertDialog.Portal>
      </AlertDialog.Root>
    </div>
  )
}

const SAVED: Record<StorageChange['kind'], (c: StorageChange) => string> = {
  declare: () => 'Declaration saved',
  confirm: () => 'Declaration confirmed',
  remove: () => 'Declaration removed',
  require: c => (c.kind === 'require' && c.on === true ? 'Encrypted storage is now required' : c.kind === 'require' && c.on === false ? 'Encrypted storage is no longer required' : 'Storage settings saved'),
}
