import { AlertTriangle } from 'lucide-react'
import { formatDateTimeZone } from '../utils/format'

interface Props {
  builtAt: string
  /** The current time (ms), kept stable by the caller so the text does not shift while reading. */
  now: number
  /** Said after the age, e.g. why the scheduled refresh did not renew the scan. */
  extra?: string
  /** What the scan's data is: "Policies, groups and memberships" (Access Explorer), "The account list" (Service Accounts). */
  subject: string
  onRefresh: () => void
  /** Administrators get the link to the Audit Log entry (Access Explorer only). */
  auditLink?: boolean
}

/** The "this OPA scan is N days old" banner, shared by the Access Explorer and the Service Accounts report (5.66.0: both read the stored
 * scan, so both say when it is old and offer the one action that renews it). Shown by the caller only for a stale scan. */
export function ScanStaleBanner({ builtAt, now, extra = '', subject, onRefresh, auditLink }: Props) {
  const ageDays = Math.floor((now - new Date(builtAt).getTime()) / 86_400_000)
  const ageHours = Math.floor((now - new Date(builtAt).getTime()) / 3_600_000)
  return (
    <div className="card p-3 border-warn/40 bg-warn/10 text-xs text-text flex items-start gap-2" role="status">
      <AlertTriangle size={14} aria-hidden="true" className="text-warn shrink-0 mt-0.5" />
      <span>
        <strong>This OPA scan is {ageDays >= 1 ? `${ageDays} day${ageDays === 1 ? '' : 's'}` : `${ageHours} hours`} old.</strong>{extra}{' '}
        {subject}: shown as of {formatDateTimeZone(builtAt)}; changes since then are not included.{' '}
        <button type="button" className="text-accent-text underline underline-offset-2" onClick={onRefresh}>Refresh OPA scan</button>
        {auditLink && <> · <a className="text-accent-text underline underline-offset-2" href="#/audit_log">Open the Audit Log entry</a></>}
      </span>
    </div>
  )
}
