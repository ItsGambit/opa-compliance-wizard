import { Loader2, RefreshCw } from 'lucide-react'
import type { HistoryRow } from '../../types/changeHistory'
import { shortTime, unreadLogNote, utcText } from '../../utils/changeHistory'
import { Note } from '../ui/Note'

/** A time the System Log was read up to, in the viewer's own time; the UTC value is only in the hover. */
export function ReadUntil({ iso }: { iso: string | null | undefined }) {
  if (!iso) return <>an unknown time</>
  return <time dateTime={iso} title={utcText(iso)}>{shortTime(iso)}</time>
}

/** Shown when the System Log has not been read up to the end of some window on the page: an empty events list there is not an answer. The button
 * reads the System Log only (the Okta policy and app read has its own button). */
export function UnreadLogNote({ rows, running, onSync }: { rows: Pick<HistoryRow, 'coverage' | 'events_total'>[]; running: boolean; onSync: () => void }) {
  const note = unreadLogNote(rows)
  if (!note) return null
  return (
    <Note tone="info" role="status">
      <strong>The System Log has been read up to <ReadUntil iso={note.readUntil} />.</strong>{' '}
      {note.none ? 'The changes after that time show “Not read yet” instead of their events.' : 'Some changes end after that time, so the events listed for them may be incomplete.'}
      <div className="mt-2">
        <button type="button" className="btn-secondary" onClick={onSync} disabled={running}>
          {running ? <Loader2 size={14} className="animate-spin" aria-hidden="true" /> : <RefreshCw size={14} aria-hidden="true" />} {running ? 'Syncing the System Log…' : 'Sync the System Log now'}
        </button>
      </div>
    </Note>
  )
}
