import { useState } from 'react'
import { AlertTriangle, CalendarClock, Info, X } from 'lucide-react'
import { useUpgradeNotice } from '../api/hooks'
import { formatDateTime } from '../utils/format'
import { browserZone, maintenanceWhen } from '../utils/upgradeFlow'

const DISMISS_PREFIX = 'opa-upgrade-notice-dismissed:'

function readDismissed(key: string): boolean {
  try { return sessionStorage.getItem(key) === '1' } catch { return false }
}
function writeDismissed(key: string): void {
  try { sessionStorage.setItem(key, '1') } catch { /* in-memory only */ }
}

const STYLE = {
  info: 'bg-accent-dim text-text border-accent/40',
  warn: 'bg-warn/10 text-text border-warn/40',
  err: 'bg-loss/15 text-text border-loss/40',
}

/** What a running upgrade is doing, in words every signed-in user can act on. The backup's length follows the size of the stored
 * data (minutes for a large archive), so a restart "within the next minute" is said only once the restart has begun. */
export function runningPhaseText(step: string | null | undefined): string {
  if (step === 'switching' || step === 'restarting' || step === 'health_check' || step === 'rolling_back') {
    return 'The app is restarting now and will be back within a minute or so; you will stay signed in.'
  }
  if (step === 'backup') {
    return 'It is making a safety copy of the stored data first, which takes a few minutes when there is a lot of it. The app restarts when the copy is done; you will stay signed in.'
  }
  return 'The app will restart during the upgrade, after a safety copy of the stored data is made; you will stay signed in.'
}

/** The ONE banner of the upgrade feature, by priority (artboards 03, 07, 08a, 10): an upgrade running or failed beats a scheduled one, which beats
 * "an update is available" (admins only). Same look as the announcement banner. Available and scheduled can be dismissed for this browser session;
 * running and failed stay. */
export function UpgradeNoticeBanner({ canAdmin = false, onOpenUpdates }: { canAdmin?: boolean; onOpenUpdates?: () => void }) {
  const { data: notice } = useUpgradeNotice()
  const [dismissed, setDismissed] = useState<string | null>(null)
  // 5.53.0: administrators get the recent key revocation with the notice itself, so the red banner works while Updates is locked.
  const rev = canAdmin ? notice?.revocation ?? null : null
  // One banner at a time. A running or failed upgrade comes first; then a signing-key revocation (red, stays); then the rest.
  const urgent = notice?.kind === 'running' || notice?.kind === 'failed'
  if (rev && !urgent) {
    return (
      <div role="alert" className={`w-full border-b px-4 py-2 flex items-center gap-2 text-xs ${STYLE.err}`}>
        <AlertTriangle size={14} className="shrink-0" aria-hidden="true" />
        <span className="flex-1">
          Release-key revocation applied on {formatDateTime(rev.applied_at ?? '')}: {rev.revoked.length === 1 ? 'the signing key' : 'signing keys'}{' '}
          {rev.revoked.join(', ')} {rev.revoked.length === 1 ? 'is' : 'are'} revoked{rev.added.length > 0 ? ' and a new key is trusted' : ''}.
          Releases signed by the old key after the revocation are no longer accepted.{' '}
          {onOpenUpdates && <button type="button" className="underline bg-transparent border-0 p-0 cursor-pointer text-inherit" onClick={onOpenUpdates}>Review on the Updates page</button>}
        </span>
      </div>
    )
  }
  if (!notice || notice.kind === 'none') return null

  if (notice.kind === 'available') {
    const key = DISMISS_PREFIX + 'available:' + notice.version
    if (dismissed === key || readDismissed(key)) return null
    return (
      <div role="status" className={`w-full border-b px-4 py-2 flex items-center gap-2 text-xs ${STYLE.info}`}>
        <Info size={14} className="shrink-0" aria-hidden="true" />
        <span className="flex-1">Version {notice.version} of OPA Compliance Wizard is available. Admins can review and upgrade from the Updates page.</span>
        <button type="button" className="shrink-0 opacity-70 hover:opacity-100" title="Dismiss" aria-label="Dismiss announcement" onClick={() => { writeDismissed(key); setDismissed(key) }}>
          <X size={13} aria-hidden="true" />
        </button>
      </div>
    )
  }
  if (notice.kind === 'scheduled') {
    const key = DISMISS_PREFIX + notice.version + notice.when_utc
    if (dismissed === key || readDismissed(key)) return null
    const ms = Date.parse(notice.when_utc)
    const down = notice.downtime_estimate_seconds != null ? Math.max(notice.downtime_estimate_seconds + 5, 30) : 60
    return (
      <div role="status" className={`w-full border-b px-4 py-2 flex items-center gap-2 text-xs ${STYLE.warn}`}>
        <CalendarClock size={14} className="shrink-0 text-warn" aria-hidden="true" />
        <span className="flex-1">
          Scheduled maintenance: OPA Compliance Wizard will upgrade to {notice.version} on {maintenanceWhen(ms, browserZone())}.
          Expect about {down <= 75 ? 'one minute' : `${Math.round(down / 60)} minutes`} of downtime, plus the time to back up the stored data first (a few minutes when there is a lot of it).
        </span>
        <button type="button" className="shrink-0 opacity-70 hover:opacity-100" title="Dismiss" aria-label="Dismiss announcement" onClick={() => { writeDismissed(key); setDismissed(key) }}>
          <X size={13} aria-hidden="true" />
        </button>
      </div>
    )
  }
  if (notice.kind === 'running') {
    return (
      <div role="status" className={`w-full border-b px-4 py-2 flex items-center gap-2 text-xs ${STYLE.warn}`}>
        <Info size={14} className="shrink-0 text-warn" aria-hidden="true" />
        <span className="flex-1">
          Upgrade to {notice.version ?? 'a newer version'} in progress{notice.started_at ? ` (started ${new Date(notice.started_at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })})` : ''}.
          {' '}{runningPhaseText(notice.step ?? notice.run?.step)}
        </span>
      </div>
    )
  }
  const operator = notice.result === 'failed_needs_operator'
  const at = notice.at ? new Date(notice.at).toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' }) : null
  return (
    <div role="alert" className={`w-full border-b px-4 py-2 flex items-center gap-2 text-xs ${STYLE.err}`}>
      <AlertTriangle size={14} className="shrink-0 text-loss" aria-hidden="true" />
      <span className="flex-1">
        {operator
          ? `The upgrade${notice.version ? ` to ${notice.version}` : ''} failed and could not be rolled back automatically. An operator must act on the server. Admins: see the Updates page.`
          : notice.result === 'rolled_back'
            ? (notice.archive_restored
              ? `The upgrade${notice.version ? ` to ${notice.version}` : ''} failed${at ? ` at ${at}` : ''}. The archive was restored from the backup taken for it, and the app is running ${notice.rolled_back_to ?? 'the previous version'} and is healthy. Admins: see the Updates page.`
              : `The upgrade${notice.version ? ` to ${notice.version}` : ''} failed${at ? ` at ${at}` : ''} and was rolled back automatically. The app is running ${notice.rolled_back_to ?? 'the previous version'} and is healthy. Admins: see the Updates page.`)
            : notice.nothing_changed
              ? `The upgrade${notice.version ? ` to ${notice.version}` : ''} could not start and nothing was changed. Admins: see the Updates page.`
              : `The upgrade${notice.version ? ` to ${notice.version}` : ''} failed${at ? ` at ${at}` : ''}. Admins: see the Updates page for what the updater did.`}
      </span>
    </div>
  )
}
