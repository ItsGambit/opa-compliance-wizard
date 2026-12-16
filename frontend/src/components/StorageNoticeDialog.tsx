import { useState, type ReactNode } from 'react'
import * as AlertDialog from '@radix-ui/react-alert-dialog'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { acknowledgeStorage, fetchStorageStatus } from '../api/storage'
import { toast } from '../hooks/useToast'

/** The first sign-in after an install or upgrade, for administrators only, when the storage is Not encrypted or OCW can't tell (5.69.0).
 * "I understand" is the only thing that records an acknowledgement (in the audit log, under the administrator's name). "Open storage settings" remembers
 * that this administrator has seen this status (no audit entry), so the dialog does not return for the same status; Escape closes it for this page load
 * and records nothing. It returns when the status gets worse. Nothing here claims the storage is or is not encrypted beyond what OCW detected. */
export function StorageNoticeDialog({ onOpenSettings }: { onOpenSettings: () => void }) {
  const queryClient = useQueryClient()
  const [away, setAway] = useState(false)
  const { data } = useQuery({ queryKey: ['storage_status'], queryFn: fetchStorageStatus, staleTime: 60_000, retry: false })
  const ack = useMutation({
    mutationFn: (seen: boolean) => acknowledgeStorage(seen),
    onSuccess: view => { queryClient.setQueryData(['storage_status'], view) },
    onError: (e: Error) => toast({ title: 'Could not record that', description: e.message, variant: 'error' }),
  })
  const open = !!data?.needs_acknowledgement && !away
  if (!data || !open) return null
  const notEncrypted = data.effective === 'not_encrypted'
  const unfinished = !notEncrypted && /could not finish|no check has finished|no fresh check/i.test(data.reason ?? '')      // the check itself failed: the next step is System health, not Settings
  return (
    <AlertDialog.Root open onOpenChange={o => { if (!o) setAway(true) }}>
      <AlertDialog.Portal>
        <AlertDialog.Overlay className="fixed inset-0 z-[60] bg-black/60" />
        <AlertDialog.Content className="card fixed left-1/2 top-1/2 z-[61] flex max-h-[90dvh] w-[calc(100vw-2rem)] -translate-x-1/2 -translate-y-1/2 flex-col gap-3 overflow-y-auto p-5 sm:w-[32rem]">
          <AlertDialog.Title className="text-base font-semibold text-text">
            {notEncrypted ? "This server's storage is not encrypted" : "OCW can't tell whether this server's storage is encrypted"}
          </AlertDialog.Title>
          <AlertDialog.Description asChild>
            <div className="flex flex-col gap-2 text-sm leading-relaxed text-text-dim">
              {notEncrypted ? (
                <>
                  <p className="m-0">The archive holds people's names, e-mail addresses and sign-in history, and the stored Okta and OPA credentials. On this server they are kept on a disk with no encryption, so anyone who gets the disk or a copy of it can read them.</p>
                  <p className="m-0">Disk encryption protects a disk that is switched off or taken away. It does not protect a running server: anyone who can sign in to the server or to OCW can still read the data.</p>
                </>
              ) : (
                <>
                  <p className="m-0">{sentence(data.reason)}</p>
                  <p className="m-0">{second(data.reason)}</p>
                </>
              )}
            </div>
          </AlertDialog.Description>
          <div className="mt-1 flex flex-col gap-2 sm:flex-row-reverse sm:flex-wrap sm:justify-start">
            <button type="button" className="btn-primary max-sm:min-h-11" disabled={ack.isPending} onClick={() => ack.mutate(false)}>I understand</button>
            <button type="button" className="btn-secondary max-sm:min-h-11" onClick={() => { setAway(true); ack.mutate(true); if (unfinished) window.location.hash = '#/health'; else onOpenSettings() }}>{unfinished ? 'Open System health' : 'Open storage settings'}</button>
          </div>
        </AlertDialog.Content>
      </AlertDialog.Portal>
    </AlertDialog.Root>
  )
}

/** The second paragraph, by what OCW could not see (design review N2): who to ask, and where to declare the answer. */
function second(reason: string | null): ReactNode {
  const r = (reason ?? '').toLowerCase()
  const record = <>declare it in <strong className="text-text">Settings &gt; Storage</strong>.</>
  if (r.includes('could not finish') || r.includes('no check has finished') || r.includes('no fresh check')) return <>Run <strong className="text-text">Check storage now</strong> in System health. If it keeps failing, download the diagnostics file in System health and send it to support.</>
  if (r.includes('network')) return <>The archive holds people's names, sign-in history and the stored Okta and OPA credentials. Check with whoever runs the storage server. If it encrypts the data, {record}</>
  if (r.includes('container')) return <>The archive holds people's names, sign-in history and the stored Okta and OPA credentials. Check the host that runs the container. If it encrypts the disk, {record}</>
  return <>The archive holds people's names, sign-in history and the stored Okta and OPA credentials, so whether the host encrypts the disk matters. Check with whoever runs the host. If it encrypts the disk, {record}</>
}

/** The reason as sentences: "this is a virtual machine; encryption by the host cannot be seen from inside it" becomes two. */
function sentence(reason: string | null): string {
  const parts = (reason ?? 'OCW could not examine this storage').trim().replace(/\.$/, '').split(/;\s+/)
  return parts.map(p => `${p.charAt(0).toUpperCase()}${p.slice(1)}.`).join(' ')
}
