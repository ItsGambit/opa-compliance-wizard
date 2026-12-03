import { useServerHealth } from '../api/hooks'
import { formatDateTime } from '../utils/format'
import { DiagnosticsButton } from './DiagnosticsButton'

const KIND_WORDS: Record<string, string> = {
  open_files: 'Out of open files', database_unreadable: 'Archive database would not open', disk_full: 'Disk full', out_of_memory: 'Out of memory',
  database_locked: 'Archive database locked',
}
const CAUSE_WORDS: Record<string, string> = {
  missing: 'file missing', permission_denied: 'not allowed to use the file', folder_not_writable: 'folder not writable', read_only_volume: 'volume is read-only',
  out_of_files: 'out of open files', disk_full: 'disk full', corrupt: 'file damaged', locked: 'locked by another process', unknown: 'cause not found',
}
const KIND_PLACE: Record<string, string> = { job: 'Background job', vendor: 'Okta or OPA call', audit: 'Audit Log write', other: 'Server' }
/** What the Where column shows: a route for a request error, a plain label for what the log reported. */
function whereOf(e: { kind: string; route: string }): string {
  if (e.kind === 'job') return `${KIND_PLACE.job}: ${e.route.replace(/^job:/, '').replace(/_/g, ' ')}`
  if (e.kind === 'vendor') { const [, vendor, endpoint] = e.route.split(':'); return `${KIND_PLACE.vendor}: ${vendor === 'okta' ? 'Okta' : 'OPA'} ${endpoint ?? ''}`.trim() }
  if (e.kind === 'audit') return KIND_PLACE.audit
  return e.route
}

/** 5.58.2: the server's open handles and its last 50 unexpected errors (administrators; on the Updates page). Route templates and error
 * classes only: no names, queries or messages. */
export function ServerHealthPanel() {
  const { data } = useServerHealth(true)
  if (!data) return null
  const { process: proc, errors } = data
  return (
    <section aria-label="Server health" className="card p-4">
      <div className="flex flex-wrap items-start justify-between gap-2">
        <h2 className="text-sm font-semibold text-text m-0">Server health</h2>
        <DiagnosticsButton />
      </div>
      <p className="mt-1 text-sm text-text-dim">
        Open files: {proc.open_files ?? 'unknown'}{proc.file_limit ? ` of ${proc.file_limit}` : ''}. Database connections open: {proc.open_database_handles}.
        {' '}Unexpected errors: {errors.last_hour} in the last hour, {errors.last_24h} in the last 24 hours.
      </p>
      {errors.entries.length === 0 ? (
        <p className="mt-2 text-sm text-text-dim">No unexpected errors since the server started.</p>
      ) : (
        <table className="mt-2 w-full text-sm">
          <caption className="sr-only">The latest unexpected server errors</caption>
          <thead><tr className="text-left text-xs text-text-faint"><th scope="col">Last seen</th><th scope="col">Where</th><th scope="col">Error</th><th scope="col">Times</th></tr></thead>
          <tbody>
            {errors.entries.map(e => (
              <tr key={`${e.kind}:${e.route}:${e.error_class}:${e.resource ?? ''}`}>
                <td><time dateTime={e.last_at}>{formatDateTime(e.last_at)}</time></td>
                <td>{e.kind === 'request' || e.kind === 'resource' ? <code>{e.route}</code> : whereOf(e)}</td>
                <td>{e.resource ? `${KIND_WORDS[e.resource] ?? 'Resource error'}${e.cause ? `: ${CAUSE_WORDS[e.cause] ?? e.cause}` : ''} (${e.error_class})` : e.error_class}</td>
                <td>{e.count}</td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </section>
  )
}
