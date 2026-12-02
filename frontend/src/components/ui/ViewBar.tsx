import { useState } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { BookmarkPlus, Trash2 } from 'lucide-react'
import { useSavedViews } from '../../hooks/useSavedViews'
import { toast } from '../../hooks/useToast'
import { MAX_NAME_LENGTH, queryFor, selectionOf, type ViewPage } from '../../utils/savedViews'
import { DialogCloseButton } from '../DialogCloseButton'
import { Segmented } from './Segmented'

/** Saved views (5.57.0): "View: All, <your views>" plus "Save view…". A view is the current filters under a name, kept in this browser
 * only. Applying a view sets the same filters the URL carries, so the address bar always shows the filters (not the name). */
export function ViewBar({ page, selection, onApply, what }: {
  page: ViewPage
  /** The filters now in force: criterion ids or status keys, in the fixed order. */
  selection: readonly string[]
  onApply: (selection: string[]) => void
  /** For the dialog text: "reports list" or "Users list". */
  what: string
}) {
  const { views, save, remove } = useSavedViews(page)
  const [open, setOpen] = useState(false)
  const [name, setName] = useState('')
  const [error, setError] = useState<string | null>(null)

  const query = queryFor(page, selection)
  const active = query ? views.find(v => v.query === query) : undefined
  const value = !query ? 'all' : active ? `v:${active.name}` : ''
  const options = [{ value: 'all', label: 'All' }, ...views.map(v => ({ value: `v:${v.name}`, label: v.name }))]

  const submit = (e: React.FormEvent) => {
    e.preventDefault()
    if (!query) return
    const r = save(name, query)
    if (!r.ok) { setError(r.reason); return }
    setOpen(false)
    toast({ title: `Saved the view "${r.name}"`, description: 'Kept in this browser only.', variant: 'success' })
  }

  return (
    <div className="flex flex-wrap items-center gap-2">
      <span className="text-xs font-semibold text-text-dim">View</span>
      <Segmented label="Saved views" value={value} options={options}
        onChange={v => onApply(v === 'all' ? [] : selectionOf(page, views.find(x => `v:${x.name}` === v)?.query ?? ''))} />
      <button type="button" className="btn-secondary btn-sm" disabled={!query || !!active}
        title={!query ? `Choose a filter first, then save it as a view.` : active ? `Already saved as "${active.name}".` : undefined}
        onClick={() => { setName(''); setError(null); setOpen(true) }}>
        <BookmarkPlus size={13} aria-hidden="true" /> Save view…
      </button>
      {active && (
        <button type="button" className="btn-secondary btn-sm" aria-label={`Remove view ${active.name}`}
          onClick={() => { remove(active.name); toast({ title: `Removed the view "${active.name}"`, variant: 'success' }) }}>
          <Trash2 size={13} aria-hidden="true" /> Remove view
        </button>
      )}
      <Dialog.Root open={open} onOpenChange={setOpen}>
        <Dialog.Portal>
          <Dialog.Overlay className="fixed inset-0 bg-black/55 z-40" />
          <Dialog.Content aria-describedby="save-view-help" className="card fixed top-1/2 left-1/2 -translate-x-1/2 -translate-y-1/2 z-50 w-[calc(100vw-2rem)] sm:w-96 p-5">
            <form onSubmit={submit} className="flex flex-col gap-3" noValidate>
              <div className="flex items-start justify-between gap-3">
                <Dialog.Title className="text-base font-semibold text-text">Save this view</Dialog.Title>
                <DialogCloseButton />
              </div>
              <p id="save-view-help" className="m-0 text-xs text-text-dim">
                Saves the filters now set on the {what}, not a list of names. Kept in this browser only; nobody else sees it.
              </p>
              <label className="flex flex-col gap-1 text-sm text-text-dim">
                Name
                <input type="text" className="text-input" value={name} maxLength={MAX_NAME_LENGTH + 20} autoFocus autoComplete="off"
                  aria-invalid={error ? true : undefined} aria-describedby={error ? 'save-view-error' : undefined}
                  onChange={e => { setName(e.target.value); setError(null) }} />
                <span className="text-xs text-text-faint">1 to {MAX_NAME_LENGTH} characters, different from your other views here.</span>
              </label>
              {error && <p id="save-view-error" role="alert" className="m-0 text-xs text-loss">{error}</p>}
              <div className="flex justify-end gap-2">
                <Dialog.Close asChild><button type="button" className="btn-secondary">Cancel</button></Dialog.Close>
                <button type="submit" className="btn-primary">Save view</button>
              </div>
            </form>
          </Dialog.Content>
        </Dialog.Portal>
      </Dialog.Root>
    </div>
  )
}
