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
}

/** One quiet strip of provenance: the scan (with its environment and time, and Current or stale), what activity covers, and the live-check
 * button. "Sources and times" holds the rest. */
export function FreshnessStrip({ builtAt, environmentName, freshness, activity, unreadNote, serviceNote, sources }: Props) {
  const word = freshness === 'current' ? 'Current' : freshness === 'stale' ? 'Stale' : freshness === 'very_stale' ? 'Very stale' : null
  return (
    <div className="xp-strip" data-testid="freshness-strip">
      <p className="xp-strip-line">
        {builtAt ? <>Access from the OPA scan of <strong>{environmentName ?? 'this environment'}</strong>, {formatDateTimeZone(builtAt)}</> : 'Access from the stored OPA scan'}
        {word && <> <StatusBadge label={word} variant={freshness === 'current' ? 'active' : 'warn'} /></>}
      </p>
      {serviceNote ? <p className="xp-strip-line xp-mute">{serviceNote}</p>
        : unreadNote ? <p className="xp-strip-line xp-mute" data-testid="evidence-note">{unreadNote}</p>
        : activity ? <p className="xp-strip-line xp-mute" data-testid="evidence-note">{activity}</p> : null}
      {sources && <details className="xp-more"><summary>Sources and times</summary>{sources}</details>}
    </div>
  )
}
