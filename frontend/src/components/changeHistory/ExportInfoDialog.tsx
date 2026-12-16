import * as Dialog from '@radix-ui/react-dialog'
import { DialogCloseButton } from '../DialogCloseButton'

/** "What is in an export": the panel behind the Export menu's last item. A real dialog (focus moves in, Esc closes, focus returns to the Export button the menu belongs to). */
export function ExportInfoDialog({ open, onOpenChange, returnFocusRef }: { open: boolean; onOpenChange: (open: boolean) => void; returnFocusRef: React.MutableRefObject<HTMLElement | null> }) {
  return (
    <Dialog.Root open={open} onOpenChange={onOpenChange}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-50 bg-black/50" />
        <Dialog.Content aria-describedby="ch-export-info-desc" onCloseAutoFocus={e => { const to = returnFocusRef.current; if (to && document.contains(to)) { e.preventDefault(); to.focus() } }} className="card fixed left-1/2 top-1/2 z-50 flex max-h-[85dvh] w-[min(34rem,calc(100vw-2rem))] -translate-x-1/2 -translate-y-1/2 flex-col gap-3 overflow-y-auto p-5 shadow-[var(--shadow-xl)]">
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
            <li><strong className="text-text">Names and logins.</strong> Where a change names an Okta user or group, the file adds the name and Okta login from OCW's stored snapshots, with the date of that snapshot, and a note when Okta had deactivated the user or no longer had them. The separate e-mail field is never added; in many orgs the login itself looks like an e-mail address. An id with no stored name has no entry.</li>
            <li><strong className="text-text">System Log events</strong> in a file are the events found for that object in that window, and up to 5 minutes either side of it. Each event says whether it is inside the window, just before it or just after it. An event that also falls inside another change's window is marked with that window. For each window, the file also says whether OCW had read the System Log that far. Events do not say who changed which field.</li>
            <li><strong className="text-text">Files are not encrypted, and the JSON file holds people's names and logins.</strong> Store and share it as you would other personal data.</li>
          </ul>
          <div className="flex justify-end"><Dialog.Close className="btn-secondary">Close</Dialog.Close></div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
