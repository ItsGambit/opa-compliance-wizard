import { useState } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { Download } from 'lucide-react'
import { downloadLogFile } from '../../api/client'
import { toast } from '../../hooks/useToast'
import { COPY } from '../../types/observability'
import { DialogCloseButton } from '../DialogCloseButton'

/** "Download log lines" (spec 6.3 and 11.4): says what is removed, offers the one tick box, and saves the file from the server's answer and
 * says how many lines it holds, or why it could not be made. The server redacts at export, caps the size and rate-limits; nothing here touches the lines. */
export function DownloadDialog({ open, onOpenChange, filteredUrl, allUrl, onStarted }: {
  open: boolean
  onOpenChange: (open: boolean) => void
  /** Builds the URL for the chosen scope and tick box. */
  filteredUrl: (keepEnvNames: boolean) => string
  allUrl: (keepEnvNames: boolean) => string
  onStarted?: (scope: 'filtered' | 'all') => void
}) {
  const [keep, setKeep] = useState(false)
  const [scope, setScope] = useState<'filtered' | 'all'>('filtered')
  const [busy, setBusy] = useState(false)
  const go = async () => {
    setBusy(true)
    try {
      const done = await downloadLogFile(scope === 'all' ? allUrl(keep) : filteredUrl(keep))
      toast({ title: 'Logs downloaded', description: `${done.lines.toLocaleString()} ${done.lines === 1 ? 'line' : 'lines'}${done.truncated ? ' (the file was cut at 50 MB; narrow the filters for the rest)' : ''}.`, variant: 'success' })
      onStarted?.(scope)
      onOpenChange(false)
    } catch (err) {
      toast({ title: 'Could not download the logs', description: err instanceof Error ? err.message : 'Try again in a minute.', variant: 'error' })
    } finally {
      setBusy(false)
    }
  }
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-black/50" />
        <Dialog.Content className="fixed left-1/2 top-1/2 z-50 w-[min(92vw,30rem)] -translate-x-1/2 -translate-y-1/2 rounded-[var(--radius)] border border-border bg-bg-card p-5 shadow-xl">
          <div className="flex items-start justify-between gap-3">
            <Dialog.Title className="text-base font-semibold text-text">{COPY.download_title}</Dialog.Title>
            <DialogCloseButton />
          </div>
          <Dialog.Description className="mt-2 text-sm leading-normal text-text-dim">{COPY.download_body}</Dialog.Description>
          <fieldset className="mt-4 flex flex-col gap-2 border-0 p-0">
            <legend className="mb-1 text-sm font-semibold text-text">Which lines</legend>
            <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-text">
              <input type="radio" name="log-scope" checked={scope === 'filtered'} onChange={() => setScope('filtered')} className="accent-accent h-4 w-4" />
              The lines that match the current filters
            </label>
            <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-text">
              <input type="radio" name="log-scope" checked={scope === 'all'} onChange={() => setScope('all')} className="accent-accent h-4 w-4" />
              All retained lines
            </label>
          </fieldset>
          <label className="mt-3 inline-flex cursor-pointer items-center gap-2 text-sm text-text">
            <input type="checkbox" checked={keep} onChange={e => setKeep(e.target.checked)} className="accent-accent h-4 w-4" />
            {COPY.download_keep_env}
          </label>
          <p className="mt-2 text-xs text-text-dim">The file is a compressed .jsonl, up to 50 MB. One download every 30 seconds.</p>
          <div className="mt-5 flex justify-end gap-2">
            <button type="button" className="btn-secondary" onClick={() => onOpenChange(false)}>{COPY.download_cancel}</button>
            <button type="button" className="btn-primary" disabled={busy} onClick={() => void go()}><Download size={14} aria-hidden="true" />{COPY.download_button}</button>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
