/** The downtime an administrator is shown before approving an upgrade (5.60.0).
 * The maintenance page is up from the start of the backup, so the backup is part of the downtime and, on a large archive, most of it.
 * The backup is a copy of the archive: about 2 minutes for every 1.5 GB (80 seconds per GB), the figure the upgrade guide gives. The
 * rest is the release's own estimate for the switch and the restart. An estimate, never a promise: a slow or busy disk takes longer. */
export const BACKUP_SECONDS_PER_GB = 80
const GB = 1_000_000_000

export interface DowntimeEstimate {
  /** Switch and restart: the release's estimate with a small margin. */
  restartSeconds: number
  /** The backup, from the archive's size; null when the size is not known. */
  backupSeconds: number | null
  /** Both together; null when the archive's size is not known. */
  totalSeconds: number | null
}

export function downtimeEstimate(manifestSeconds: number | null | undefined, dbBytes: number | null | undefined): DowntimeEstimate {
  const restartSeconds = Math.max((manifestSeconds ?? 60) + 5, 30)
  if (typeof dbBytes !== 'number' || !Number.isFinite(dbBytes) || dbBytes <= 0) return { restartSeconds, backupSeconds: null, totalSeconds: null }
  const backupSeconds = Math.ceil((dbBytes / GB) * BACKUP_SECONDS_PER_GB)
  return { restartSeconds, backupSeconds, totalSeconds: restartSeconds + backupSeconds }
}

function about(seconds: number): string {
  if (seconds < 90) return 'about a minute'
  return `about ${Math.round(seconds / 60)} minutes`
}

/** "about 3 minutes" when the archive's size is known, else "about a minute plus the backup". Short: for a line with other facts. */
export function downtimeShort(e: DowntimeEstimate): string {
  return e.totalSeconds != null ? about(e.totalSeconds) : `${about(e.restartSeconds)} plus the backup`
}

/** The sentence that says where the time goes. */
export function downtimeDetail(e: DowntimeEstimate): string {
  if (e.totalSeconds == null || e.backupSeconds == null) {
    return 'Other users see the maintenance page from the start of the backup. The backup takes about 2 minutes for every 1.5 GB of archive; the archive\'s size is not known here, so no total is shown.'
  }
  const share = e.backupSeconds >= e.restartSeconds ? 'Most of it is the backup' : 'Part of it is the backup'
  return `${share}: other users see the maintenance page from the start of the backup, which is estimated from the archive's size (${about(e.backupSeconds)}); the switch and the restart take ${about(e.restartSeconds)}. A slow or busy disk takes longer.`
}

/** For a place that has no archive size (a schedule made earlier, the notice other users see). */
export const DOWNTIME_NO_SIZE = 'about a minute plus the backup of the archive (about 2 minutes for every 1.5 GB)'
