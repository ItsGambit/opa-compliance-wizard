import type { ReactNode } from 'react'
import { StatusBadge } from '../StatusBadge'
import { formatDateTimeZone } from '../../utils/format'

interface Props {
  /** When the stored OPA scan was read (ISO), and the display name of its environment. */
  builtAt: string | null
  environmentName: string | null
  freshness: 'current' | 'stale' | 'very_stale' | 'unknown'
  /** The one activity sentence ("Activity read to <time>. From the archive; newer activity is not included."), and the live-check control beside it. */
  summary?: ReactNode
  control?: ReactNode
  /** The detail behind it, in "Sources and times" (scan time, last-used source and range). */
  sources?: ReactNode
  /** A service user has no last-used at all: its own note replaces the activity sentence. */
  serviceNote?: ReactNode
  /** The page above already says when the scan was read and whether it is current (the Users view): the strip then holds only the activity. The line is
   * not drawn at all. The resource page has no such header and draws it. */
  scanShownAbove?: boolean
}

/** One quiet strip of provenance: (on the resource page) the scan with its environment and time and Current or stale; what activity covers and the
 * live-check button; "Sources and times" for the rest. */
export function FreshnessStrip({ builtAt, environmentName, freshness, summary, control, sources, serviceNote, scanShownAbove }: Props) {
  const word = freshness === 'current' ? 'Current' : freshness === 'stale' ? 'Stale' : freshness === 'very_stale' ? 'Very stale' : null
  return (
    <div className="xp-strip" data-testid="freshness-strip">
      {!scanShownAbove && (
        <p className="xp-strip-line">
          <span>{builtAt ? <>Access from the OPA scan of <strong>{environmentName ?? 'this environment'}</strong>, {formatDateTimeZone(builtAt)}</> : 'Access from the stored OPA scan'}</span>
          {word && <StatusBadge label={word} variant={freshness === 'current' ? 'active' : 'warn'} />}
        </p>
      )}
      {serviceNote ? <p className="xp-strip-line xp-mute">{serviceNote}</p> : (summary || sources) && (
        <div data-testid="evidence-note">
          {summary && <p className="xp-strip-line xp-mute">{summary}{control}</p>}
          {sources && <details className="xp-more"><summary>Sources and times</summary><div className="xp-sources">{sources}</div></details>}
        </div>
      )}
    </div>
  )
}
