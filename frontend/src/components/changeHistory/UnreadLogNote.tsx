import { Loader2, RefreshCw } from 'lucide-react'
import type { HistoryRow } from '../../types/changeHistory'
import { shortTime, unreadLogNote, zoneLabel } from '../../utils/changeHistory'
import { Note } from '../ui/Note'

/** Shown when the System Log has not been read up to the end of some window on the page: an empty events list there is not an answer. The button
 * reads the System Log only (the Okta policy and app read has its own button). */
export function UnreadLogNote({ rows, running, onSync }: { rows: Pick<HistoryRow, 'coverage'>[]; running: boolean; onSync: () => void }) {
  const note = unreadLogNote(rows)
  if (!note) return null
  return (
    <Note tone="info" role="status">
      <strong>The System Log has been read up to {shortTime(note.readUntil)} ({zoneLabel()}).</strong>{' '}
      {note.none ? 'The changes after that time show “Not read yet” instead of their events.' : 'Some changes end after that time, so the events listed for them may be incomplete.'}
      <div className="mt-2">
        <button type="button" className="btn-secondary" onClick={onSync} disabled={running}>
          {running ? <Loader2 size={14} className="animate-spin" aria-hidden="true" /> : <RefreshCw size={14} aria-hidden="true" />} {running ? 'Reading…' : 'Sync the System Log now'}
        </button>
      </div>
    </Note>
  )
}
