import { useEffect, useRef } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { DialogCloseButton } from '../DialogCloseButton'

/** "What is in an export": the panel behind the Export menu's last item. A real dialog (focus moves in, Esc closes, focus returns to the control that opened it). */
export function ExportInfoDialog({ open, onOpenChange }: { open: boolean; onOpenChange: (open: boolean) => void }) {
  // The dialog is opened from a menu item that unmounts with its menu, so Radix has no trigger to give focus back to. Remember the last menu button that had
  // focus (the Export button) and return to it when the dialog closes.
  const opener = useRef<HTMLElement | null>(null)
  useEffect(() => {
    const onFocusIn = (e: FocusEvent) => { const b = (e.target as HTMLElement | null)?.closest?.('[aria-haspopup="menu"]'); if (b instanceof HTMLElement) opener.current = b }
    document.addEventListener('focusin', onFocusIn)
    return () => document.removeEventListener('focusin', onFocusIn)
  }, [])
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-black/50" />
        <Dialog.Content aria-describedby="ch-export-info-desc" onCloseAutoFocus={e => { if (opener.current && document.contains(opener.current)) { e.preventDefault(); opener.current.focus() } }} className="card fixed left-1/2 top-1/2 z-50 flex max-h-[85dvh] w-[min(34rem,calc(100vw-2rem))] -translate-x-1/2 -translate-y-1/2 flex-col gap-3 overflow-y-auto p-5 shadow-[var(--shadow-xl)]">
          <div className="flex items-start justify-between gap-3">
            <Dialog.Title className="text-base font-semibold text-text">What is in an export</Dialog.Title>
            <DialogCloseButton />
          </div>
          <Dialog.Description id="ch-export-info-desc" className="text-sm text-text-dim">
            Two files can be downloaded. Each download is written to the audit log with the number of rows or versions, never with the names in them.
          </Dialog.Description>
          <ul className="flex list-disc flex-col gap-2 pl-5 text-sm text-text-dim">
            <li><strong className="text-text">CSV of the list.</strong> The rows of the list with the filters you have set, up to 5,000. Times are UTC, written as ISO 8601.</li>
            <li><strong className="text-text">JSON of one object, with seals.</strong> Every kept version with the sealed snapshot and item it comes from, their hashes, the snapshot hash, the sealed record that holds it, both bounds of the time window and which one is sealed, and the changes worked out when you download. The file says it is an index into the sealed snapshots, which are the evidence.</li>
            <li><strong className="text-text">System Log events</strong> in a file are the events found for that object in that window. They do not say who changed which field.</li>
            <li><strong className="text-text">Files are not encrypted.</strong> Keep them as you would keep any record of your configuration.</li>
          </ul>
          <div className="flex justify-end"><Dialog.Close className="btn-secondary">Close</Dialog.Close></div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
