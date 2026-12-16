import type { ReactNode } from 'react'
import { StatusBadge } from '../StatusBadge'
import { formatDateTimeZone } from '../../utils/format'

interface Props {
  /** When the stored OPA scan was read (ISO), and the display name of its environment. */
  builtAt: string | null
  environmentName: string | null
  freshness: 'current' | 'stale' | 'very_stale' | 'unknown'
  /** The activity line (coverageNote) and the live-check control; absent for a service user. */
  activity?: ReactNode
  /** Why activity was not read ("Activity not read yet…"); shown instead of `activity` when set. */
  unreadNote?: ReactNode
  serviceNote?: ReactNode
  sources?: ReactNode
  /** The page above already shows when the scan was read and whether it is current (the Users view): the scan line is kept in the page but not shown,
   * so the one strip says only what activity covers. The resource page has no such header and shows it. */
  scanShownAbove?: boolean
}

/** One quiet strip of provenance: the scan (with its environment and time, and Current or stale), what activity covers, and the live-check
 * button. "Sources and times" holds the rest. */
export function FreshnessStrip({ builtAt, environmentName, freshness, activity, unreadNote, serviceNote, sources, scanShownAbove }: Props) {
  const word = freshness === 'current' ? 'Current' : freshness === 'stale' ? 'Stale' : freshness === 'very_stale' ? 'Very stale' : null
  return (
    <div className="xp-strip" data-testid="freshness-strip" data-scan-above={scanShownAbove ? 'true' : undefined}>
      <p className="xp-strip-line xp-strip-scan">
        <span>{builtAt ? <>Access from the OPA scan of <strong>{environmentName ?? 'this environment'}</strong>, {formatDateTimeZone(builtAt)}</> : 'Access from the stored OPA scan'}</span>
        {word && <StatusBadge label={word} variant={freshness === 'current' ? 'active' : 'warn'} />}
      </p>
      {serviceNote ? <p className="xp-strip-line xp-mute">{serviceNote}</p>
        : unreadNote ? <p className="xp-strip-line xp-mute" data-testid="evidence-note">{unreadNote}</p>
        : activity ? <p className="xp-strip-line xp-mute" data-testid="evidence-note">{activity}</p> : null}
      {sources && <details className="xp-more"><summary>Sources and times</summary>{sources}</details>}
    </div>
  )
}
