import { useId } from 'react'
import { Loader2, RefreshCw } from 'lucide-react'
import { formatDateTimeZone } from '../../utils/format'

interface Props {
  /** The "Check since last sync" request is running. */
  checking: boolean
  /** Why the last check failed (the server's own words), or null. */
  error: string | null
  /** When the last live check of this person finished (ISO), or null when none ran since the stored answer was read. */
  checkedAt: string | null
  onCheck: () => void
  /** 'since': an archive answer exists, so the check reads from the last sync onward. 'full': nothing was read, so it reads the last 90 days. */
  mode?: 'since' | 'full'
}

/** The one place a person's "Last accessed" answer can reach Okta (5.66.0): an explicit button that reads the live System Log once for
 * this person, from the last sync onward. Opening, switching and refreshing the screen never do. Says what a click costs before it is
 * pressed, and what it did afterwards; the answer itself stays visible while it runs. */
export function LiveCheck({ checking, error, checkedAt, onCheck, mode = 'since' }: Props) {
  const helpId = useId()
  return (
    <span className="flex flex-wrap items-center gap-x-3 gap-y-1.5 mt-2" data-testid="live-check">
      <button type="button" className="btn-secondary !py-1 !px-2 text-xs min-h-7 max-[560px]:min-h-9" aria-disabled={checking} aria-describedby={helpId} onClick={() => { if (!checking) onCheck() }}>
        {checking ? <Loader2 size={12} aria-hidden="true" className="animate-spin" /> : <RefreshCw size={12} aria-hidden="true" />}
        {checking ? 'Checking…' : checkedAt ? 'Check again' : mode === 'full' ? 'Check the live System Log' : 'Check since last sync'}
      </button>
      <span id={helpId} className="text-text-faint">{mode === 'full' ? 'Reads the last 90 days of the Okta System Log once for this person.' : 'Reads the Okta System Log once for this person, from the last sync onward.'}</span>
      {/* A live region that is always in the page, so the result is announced when its text changes (one inserted already filled is often missed). */}
      <span role="status" className="sr-only">{checking ? 'Checking the live System Log.' : error ? '' : checkedAt ? `Checked live ${formatDateTimeZone(checkedAt)}. Includes activity since the last sync.` : ''}</span>
      {checkedAt && !checking && !error && <span aria-hidden="true">Checked live {formatDateTimeZone(checkedAt)}: includes activity since the last sync.</span>}
      {error && <span role="alert" className="text-warn">Could not check the live System Log: {error} The stored answer above still applies. Try again in a minute.</span>}
    </span>
  )
}
