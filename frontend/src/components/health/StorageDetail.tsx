import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { checkStorageNow, fetchStorageStatus } from '../../api/storage'
import { toast } from '../../hooks/useToast'
import { STORAGE_COVERS, type StoragePath } from '../../types/storage'
import { formatDateTimeZone } from '../../utils/format'
import { StatusWord } from '../ui/StatusWord'

const KIND_LABEL: Record<string, string> = { archive: 'The archive', data: 'The data folder', settings: 'The settings file', logs: 'The logs folder', backups: 'The backup folder' }
const KIND_LOWER: Record<string, string> = { archive: 'the archive', data: 'the data folder', settings: 'the settings file', logs: 'the logs folder', backups: 'the backup folder' }
const SOURCE_LABEL = { app: 'This application’s check', root: 'The root updater’s check', 'app+root': 'This application’s check, confirmed by the root updater', disagree: 'This application’s check and the root updater’s check gave different answers' } as const
const ROOT_DROPPED = { stale_or_future: 'The root updater’s last reading is too old, or dated in the future, so it is not used.', other_place: 'The root updater’s last reading is about different paths than this check, so it is not used.', failed: 'The root updater’s last check could not finish.' } as const
// Can't tell is the existing neutral "Unknown" state: amber is kept for a risk OCW has found (design review H2)
const PATH_STATE = { encrypted: 'ok', not_encrypted: 'warning', cant_tell: 'unknown' } as const
const PATH_WORD = { encrypted: 'Encrypted', not_encrypted: 'Not encrypted', cant_tell: "Can't tell" } as const

function cap(t: string): string { return `${t.charAt(0).toUpperCase()}${t.slice(1)}${t.endsWith('.') ? '' : '.'}` }

/** What was found for one path, in words that match the finding: a path with no layer says so with its filesystem and device. */
function pathReading(p: StoragePath): string | null {
  if (p.status === 'not_encrypted') {
    const on = [p.fstype, p.chain.length > 1 ? p.chain[p.chain.length - 1] : null].filter(Boolean).join(' on ')
    return `No encryption layer under ${KIND_LOWER[p.kind] ?? p.kind}${on ? ` (${on})` : ''}.`
  }
  return p.reason ? cap(p.reason) : null
}

/** Paths that share a status, method and reading are one row (the archive and the data folder usually sit on the same disk). */
function groupPaths(paths: StoragePath[]): { kinds: string[]; p: StoragePath }[] {
  const out: { kinds: string[]; p: StoragePath }[] = []
  for (const p of paths) {
    const same = out.find(g => g.p.status === p.status && g.p.method === p.method && g.p.reason === p.reason && g.p.mount === p.mount && g.p.required === p.required)
    if (same) same.kinds.push(p.kind)
    else out.push({ kinds: [p.kind], p })
  }
  return out
}

function PathRow({ kinds, p }: { kinds: string[]; p: StoragePath }) {
  const names = kinds.map(k => KIND_LABEL[k] ?? k)
  const title = names.length === 1 ? names[0] : `${names[0]}${names.length > 2 ? `, ${names.slice(1, -1).map(n => n.toLowerCase()).join(', ')}` : ''} and ${names[names.length - 1].toLowerCase()}`
  const reading = pathReading(p)
  return (
    <li className="flex flex-col gap-0.5 border-t border-border-sub py-2 first:border-t-0">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="text-sm font-semibold text-text">{title}{!p.required && <span className="font-normal text-text-dim"> (shown, not required)</span>}</span>
        <StatusWord state={PATH_STATE[p.status]} />
        <span className="text-[0.8125rem] text-text">{PATH_WORD[p.status]}{p.method ? `: ${p.method}` : ''}</span>
      </div>
      {reading && <div className="text-[0.8125rem] text-text-dim">{reading}</div>}
      {p.chain.length > 0 && <div className="break-words font-mono text-xs text-text-dim"><span className="sr-only">Layers, top to bottom: </span>{p.chain.join(' → ')}{p.mount ? ` · mounted at ${p.mount}` : ''}{p.cipher && p.cipher.length > 0 ? ` · cipher ${p.cipher.join(', ')}` : ''}</div>}
    </li>
  )
}

/** The detail under the "Storage encryption" item of System health (5.69.0): path by path, the layers, where the answer came from, Check now, and what
 * disk encryption does and does not cover. Opens on request; the reading above it is the summary. */
export function StorageDetail() {
  const queryClient = useQueryClient()
  const { data, isError } = useQuery({ queryKey: ['storage_status'], queryFn: fetchStorageStatus, staleTime: 30_000 })
  const check = useMutation({
    mutationFn: checkStorageNow,
    onSuccess: r => {
      toast({ title: r.started ? 'Checking the storage' : 'A check is already running', description: r.started ? 'The result appears here in a few seconds.' : undefined, variant: 'default' })
      window.setTimeout(() => { void queryClient.invalidateQueries({ queryKey: ['storage_status'] }); void queryClient.invalidateQueries({ queryKey: ['system_health'] }) }, 4000)
    },
    onError: (e: Error) => toast({ title: 'Could not start the check', description: e.message, variant: 'error' }),
  })
  return (
    <details className="mt-2 text-[0.8125rem]" data-testid="storage-detail">
      <summary className="cursor-pointer font-medium text-accent-text underline underline-offset-2 max-sm:py-3">Storage details and what this covers</summary>
      <div className="mt-2 flex max-w-[78ch] flex-col gap-3">
        {isError || !data ? <p className="m-0 text-text-dim">The details could not be loaded.</p> : (
          <>
            {data.paths.length > 0 && <ul className="m-0 list-none p-0">{groupPaths(data.paths).map(g => <PathRow key={g.kinds.join('+')} kinds={g.kinds} p={g.p} />)}</ul>}
            <p className="m-0 text-text-dim">
              {data.source ? `${SOURCE_LABEL[data.source]}. ` : ''}{data.last_checked ? <>Storage last checked <time dateTime={data.last_checked}>{formatDateTimeZone(data.last_checked)}</time>. </> : null}
              {data.source === 'app' && (data.root_dropped ? ROOT_DROPPED[data.root_dropped] : 'The root updater has not recorded a reading yet.')}
            </p>
            <div><button type="button" className="btn-secondary btn-sm max-sm:min-h-11" onClick={() => check.mutate()} disabled={check.isPending}>Check storage now</button>
              {' '}<a href="#/settings/storage" className="ml-2 inline-block max-sm:py-3 text-accent-text underline">Open Settings &gt; Storage</a></div>
            <p className="m-0 border-l-2 border-border-input pl-3 text-text-dim"><strong className="text-text">What this covers.</strong> {STORAGE_COVERS}</p>
          </>
        )}
      </div>
    </details>
  )
}
