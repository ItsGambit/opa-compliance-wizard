import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { checkStorageNow, fetchStorageStatus } from '../../api/storage'
import { toast } from '../../hooks/useToast'
import { STORAGE_COVERS, type StoragePath } from '../../types/storage'
import { formatDateTimeZone } from '../../utils/format'
import { StatusWord } from '../ui/StatusWord'

const KIND_LABEL: Record<string, string> = { archive: 'The archive', data: 'The data folder', settings: 'The settings file', logs: 'The logs folder' }
const SOURCE_LABEL = { app: 'This application’s check', root: 'The root updater’s check', 'app+root': 'This application’s check, confirmed by the root updater' } as const
const PATH_STATE = { encrypted: 'ok', not_encrypted: 'warning', cant_tell: 'warning' } as const
const PATH_WORD = { encrypted: 'Encrypted', not_encrypted: 'Not encrypted', cant_tell: "Can't tell" } as const

function PathRow({ p }: { p: StoragePath }) {
  return (
    <li className="flex flex-col gap-0.5 border-t border-border-sub py-2 first:border-t-0">
      <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
        <span className="text-sm font-semibold text-text">{KIND_LABEL[p.kind] ?? p.kind}{!p.required && <span className="font-normal text-text-dim"> (shown, not required)</span>}</span>
        <StatusWord state={PATH_STATE[p.status]} />
        <span className="text-[0.8125rem] text-text">{PATH_WORD[p.status]}{p.method ? `: ${p.method}` : ''}</span>
      </div>
      {p.reason && <div className="text-[0.8125rem] text-text-dim">{p.reason.charAt(0).toUpperCase() + p.reason.slice(1)}{p.reason.endsWith('.') ? '' : '.'}</div>}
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
      <summary className="cursor-pointer font-medium text-accent-text underline underline-offset-2">Storage details and what this covers</summary>
      <div className="mt-2 flex max-w-[78ch] flex-col gap-3">
        {isError || !data ? <p className="m-0 text-text-dim">The details could not be loaded.</p> : (
          <>
            {data.paths.length > 0 && <ul className="m-0 list-none p-0">{data.paths.map(p => <PathRow key={p.kind} p={p} />)}</ul>}
            <p className="m-0 text-text-dim">
              {data.source ? `${SOURCE_LABEL[data.source]}. ` : ''}{data.last_checked ? <>Last checked <time dateTime={data.last_checked}>{formatDateTimeZone(data.last_checked)}</time>. </> : null}
              {data.source === 'app' && 'The root updater has not recorded a reading yet.'}
            </p>
            <div><button type="button" className="btn-secondary btn-sm" onClick={() => check.mutate()} disabled={check.isPending}>Check now</button>
              {' '}<a href="#/settings/storage" className="ml-2 text-accent-text underline">Open Settings &gt; Storage</a></div>
            <p className="m-0 border-l-2 border-border-input pl-3 text-text-dim"><strong className="text-text">What this covers.</strong> {STORAGE_COVERS}</p>
          </>
        )}
      </div>
    </details>
  )
}
