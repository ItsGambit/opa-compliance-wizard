import { useEffect, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { Lock, LockOpen } from 'lucide-react'
import { isStepUpRequired, startFolderBuilderUnlock } from '../../../api/client'
import { useAddons } from '../../../api/hooks'
import { toast } from '../../../hooks/useToast'
import { beginStepUp } from '../../../utils/stepUp'
import { Note } from '../../../components/ui/Note'
import { flagRestore } from '../utils/draft'

const EXPIRING_SOON_SECONDS = 60
const LAST_CALL_SECONDS = 30

/** What a screen reader hears while the unlock runs: the minute it is on, then "1 minute left", then the last half minute. Never a count of
 * seconds (a status that changed every second was announced sixty times). */
export function announcement(left: number): string {
  if (left > EXPIRING_SOON_SECONDS) return `Unlocked for changes in OPA and Okta, ${Math.ceil(left / 60)} minutes left`
  if (left > LAST_CALL_SECONDS) return 'Unlocked for changes in OPA and Okta, 1 minute left'
  return 'Unlocked for changes in OPA and Okta, less than 30 seconds left'
}

/** Folder Builder asks for a fresh MFA before anything is created, changed or deleted in OPA or Okta, then stays open for ten minutes.
 * Reading, previewing and loading a folder tree need no unlock. This is a different window from the Settings unlock and never opens
 * Settings. The server checks every change; this only explains it and starts the approval. `returnTo` is the screen the person was on:
 * the approval brings them back to it, and the folder tree is kept across it (credentials typed on a form are not: type them after). */
export function UnlockBar({ returnTo = 'builder' }: { returnTo?: 'builder' | 'addons' }) {
  const { data, dataUpdatedAt, refetch } = useAddons()
  const info = data?.addons['folder-builder']?.unlock
  const [, tick] = useState(0)
  const left = info ? Math.max(0, Math.ceil(info.seconds_left - (Date.now() - dataUpdatedAt) / 1000)) : 0
  useEffect(() => {
    if (!info?.required || !info.seconds_left) return
    const id = setInterval(() => tick(n => n + 1), 1000)
    return () => clearInterval(id)
  }, [info?.required, info?.seconds_left, dataUpdatedAt])
  const ranOut = !!info?.required && info.seconds_left > 0 && left === 0
  useEffect(() => { if (ranOut) void refetch() }, [ranOut, refetch])

  const unlock = useMutation({
    mutationFn: () => startFolderBuilderUnlock(),
    onSuccess: resp => {
      if (isStepUpRequired(resp)) {
        if (returnTo === 'builder') flagRestore()          // the tree comes back with the page
        beginStepUp(resp.action_id, { kind: 'environment_change', action: resp.action, label: 'Folder Builder unlock', startedAt: Date.now(), reopen: returnTo })
        return
      }
      void refetch()
    },
    onError: (err: Error) => toast({ title: 'Could not start the unlock', description: err.message, variant: 'error' }),
  })

  if (!info) return null
  if (!info.required) {
    return <Note tone="neutral">No MFA in local mode: this computer has no login gate, so changes in OPA and Okta are allowed without a second factor. Each one is recorded in the Audit Log.</Note>
  }
  if (left > 0) {
    const label = left >= EXPIRING_SOON_SECONDS ? `${Math.floor(left / 60)} min left` : `Expires in ${left} s`
    return (
      <div className="flex flex-wrap items-center gap-3 text-[0.8125rem] text-text-dim">
        <LockOpen size={15} aria-hidden="true" className={left < EXPIRING_SOON_SECONDS ? 'text-warn' : 'text-accent-text'} />
        {/* the sentence a screen reader hears changes by the minute; the exact countdown beside it is for the eyes only */}
        <span role="status" className="sr-only">{announcement(left)}</span>
        <span aria-hidden="true">Unlocked for changes in OPA and Okta · {label}</span>
        {left < EXPIRING_SOON_SECONDS && (
          <button type="button" className="btn-secondary !py-0.5 !px-2" disabled={unlock.isPending} onClick={() => unlock.mutate()}>Confirm again</button>
        )}
      </div>
    )
  }
  return (
    <div className="card flex flex-wrap items-center justify-between gap-3 p-4">
      <div className="flex min-w-0 items-start gap-2.5 text-[0.8125rem] text-text">
        <Lock size={16} aria-hidden="true" className="mt-px shrink-0 text-text-faint" />
        <span>
          Creating, changing or deleting anything in OPA or Okta needs a fresh MFA. You can still load, edit and preview a tree without it.{' '}
          {returnTo === 'builder'
            ? 'Your tree is kept while you sign in.'
            : 'Anything you have typed on this page, such as a credential, is not kept while you sign in: confirm first, then type it.'}
        </span>
      </div>
      <button type="button" className="btn-primary" disabled={unlock.isPending} onClick={() => unlock.mutate()}>
        {unlock.isPending ? 'Starting…' : 'Confirm with MFA'}
      </button>
    </div>
  )
}
