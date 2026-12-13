import type { ReactNode } from 'react'
import { Loader2, RefreshCw } from 'lucide-react'
import { useEnvironments } from '../../api/hooks'
import { useRefreshActions, useRefreshStatus } from '../../hooks/useRefresh'
import type { MapData } from '../../types/accessMap'
import { mapDataNote } from '../../utils/accessMapText'
import { activeRow, can } from '../../utils/environmentRows'
import { formatDateTimeZone } from '../../utils/format'

/** The notice (one item of the map's notice area) while the saved snapshot was taken by a version before this one's map data (5.62.2, #164 and
 * #166): what is missing, where it is read from meanwhile, and when a new snapshot is saved. Offers the same permission-checked scan as the
 * footer's Sync now. Null when nothing needs saying. */
export function useMapDataNotice(environment: string, data: MapData | undefined, onShowToday?: () => void): ReactNode | null {
  const note = mapDataNote(data, formatDateTimeZone)
  const { data: environments } = useEnvironments()
  const { start } = useRefreshActions(environment)
  const { data: status } = useRefreshStatus(environment)
  if (!note) return null
  const row = activeRow(environments)
  const canScan = !row || (can(row, 'sync_now') && can(row, 'live_read'))
  const running = status?.status === 'running'
  // a past date counted before the naming rules: the way out is today's map, not a scan
  const pastOnly = !!data?.before_naming_rules && !data?.older_snapshot && !!onShowToday
  return (
    <>
      <p className="m-0 flex-1 min-w-60"><strong>{note.headline}</strong> {note.body}</p>
      {pastOnly && (
        <button type="button" className="btn-secondary min-h-11 sm:min-h-8" onClick={onShowToday}>Show today</button>
      )}
      {canScan && !pastOnly && (
        <button type="button" className="btn-secondary min-h-11 sm:min-h-8" disabled={running} onClick={() => void start(undefined, 'Refresh OPA scan')}>
          {running ? <Loader2 size={14} className="animate-spin" aria-hidden="true" /> : <RefreshCw size={14} aria-hidden="true" />}{running ? 'Refreshing…' : 'Refresh OPA scan'}
        </button>
      )}
    </>
  )
}
