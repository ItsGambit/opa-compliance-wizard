import { useState } from 'react'
import * as AlertDialog from '@radix-ui/react-alert-dialog'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { acknowledgeStorage, fetchStorageStatus } from '../api/storage'
import { toast } from '../hooks/useToast'

/** The first sign-in after an install or upgrade, for administrators only, when the storage is Not encrypted or OCW can't tell (5.69.0).
 * "I understand" is the only thing that records an acknowledgement (in the audit log, under the administrator's name); Escape and "Open storage
 * settings" close it for this page load and record nothing, so it returns at the next page load until a button records it. Returns when the status
 * gets worse. Nothing here claims the storage is or is not encrypted beyond what OCW detected. */
export function StorageNoticeDialog({ onOpenSettings }: { onOpenSettings: () => void }) {
  const queryClient = useQueryClient()
  const [away, setAway] = useState(false)
  const { data } = useQuery({ queryKey: ['storage_status'], queryFn: fetchStorageStatus, staleTime: 60_000, retry: false })
  const ack = useMutation({
    mutationFn: acknowledgeStorage,
    onSuccess: view => { queryClient.setQueryData(['storage_status'], view) },
    onError: (e: Error) => toast({ title: 'Could not record that', description: e.message, variant: 'error' }),
  })
  const open = !!data?.needs_acknowledgement && !away
  if (!data || !open) return null
  const notEncrypted = data.effective === 'not_encrypted'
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
                <p className="m-0">{sentence(data.reason)} If you know the platform encrypts it, record that in <strong className="text-text">Settings &gt; Storage</strong>.</p>
              )}
            </div>
          </AlertDialog.Description>
          <div className="mt-1 flex flex-wrap justify-end gap-2">
            <button type="button" className="btn-secondary" onClick={() => { setAway(true); onOpenSettings() }}>Open storage settings</button>
            <button type="button" className="btn-primary" disabled={ack.isPending} onClick={() => ack.mutate()}>I understand</button>
          </div>
        </AlertDialog.Content>
      </AlertDialog.Portal>
    </AlertDialog.Root>
  )
}

function sentence(reason: string | null): string {
  const t = (reason ?? 'OCW could not examine this storage').trim().replace(/\.$/, '')
  return `${t.charAt(0).toUpperCase()}${t.slice(1)}.`
}
