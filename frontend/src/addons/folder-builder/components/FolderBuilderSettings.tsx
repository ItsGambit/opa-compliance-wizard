import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { useAddons } from '../../../api/hooks'
import { fetchFolderBuilderStatus, removeWriteCredential, saveWriteCredential } from '../api'
import { toast } from '../../../hooks/useToast'
import { ErrorNotice } from '../../../components/ErrorNotice'
import { Note } from '../../../components/ui/Note'
import { SettingsRow } from '../../../components/ui/SettingsRow'
import { UnlockBar } from './UnlockBar'

/** Settings > Add-ons > Folder Builder: the credential Folder Builder changes things with, for the active environment. Entering or
 * removing it needs the Folder Builder unlock (a fresh MFA, ten minutes). Values are never shown again after they are saved. */
export default function FolderBuilderSettings() {
  const queryClient = useQueryClient()
  const { data, error, refetch } = useQuery({ queryKey: ['folder_builder_status'], queryFn: fetchFolderBuilderStatus, retry: false })
  const [keyId, setKeyId] = useState('')
  const [keySecret, setKeySecret] = useState('')
  const [oktaToken, setOktaToken] = useState('')
  const wc = data?.write_credential
  const unlockInfo = useAddons().data?.addons['folder-builder']?.unlock
  // On a server the form stays shut until the fresh MFA is done: the approval leaves the page, and a typed secret would not survive it.
  const locked = !!unlockInfo?.required && unlockInfo.seconds_left === 0

  const refresh = () => { void queryClient.invalidateQueries({ queryKey: ['folder_builder_status'] }); void queryClient.invalidateQueries({ queryKey: ['audit_log'] }) }
  const save = useMutation({
    mutationFn: () => saveWriteCredential({ key_id: keyId, key_secret: keySecret, okta_api_token: oktaToken }),
    onSuccess: () => { setKeyId(''); setKeySecret(''); setOktaToken(''); toast({ title: 'Write credential saved', variant: 'success' }); refresh() },
    onError: (err: Error & { body?: { error?: string } }) => toast({ title: 'Could not save the credential', description: err.body?.error ?? err.message, variant: 'error' }),
  })
  const remove = useMutation({
    mutationFn: () => removeWriteCredential(),
    onSuccess: () => { toast({ title: 'Write credential removed', variant: 'success' }); refresh() },
    onError: (err: Error & { body?: { error?: string } }) => toast({ title: 'Could not remove the credential', description: err.body?.error ?? err.message, variant: 'error' }),
  })

  if (error) {
    return (
      <div className="flex flex-col gap-2">
        <Note tone="neutral">The write credential belongs to an environment. Connect to one first (the environment picker at the top), then come back here.</Note>
        <ErrorNotice title="Could not read the write credential's state" error={error} onRetry={() => void refetch()} />
      </div>
    )
  }
  if (!data || !wc) return <div className="text-xs text-text-faint">Loading…</div>
  const canSave = (keyId.trim() && keySecret.trim()) || oktaToken.trim()
  return (
    <div className="flex flex-col gap-3">
      <UnlockBar returnTo="addons" />
      <SettingsRow title={`Write credential for '${data.environment}'`} description={
        wc.mode === 'separate' ? 'Folder Builder changes things with its own credential.'
          : wc.mode === 'shared' ? 'This environment still writes with the same credential it reads with. That works, but a credential of its own is better.'
            : 'Folder Builder has no credential for this environment yet, so it cannot change anything here.'}>
        <ul className="m-0 list-none p-0 text-[0.8125rem] text-text-dim">
          <li>OPA service-user key: {wc.opa ? (wc.mode === 'shared' ? 'shared with reporting' : 'saved') : 'not set'}</li>
          {wc.okta_needed && <li>Okta API token: {wc.okta ? (wc.mode === 'shared' ? 'shared with reporting' : 'saved') : 'not set (needed only to create Okta groups)'}</li>}
        </ul>
      </SettingsRow>
      <SettingsRow title="Enter or replace" description={`Use a service user that has the roles creating folders, projects and policies needs. The values are kept in the credential store of the account this server runs as, and never shown again.${locked ? ' Confirm with MFA above first; the boxes open afterwards.' : ''}`}>
        <div className="flex max-w-[420px] flex-col gap-2">
          <label htmlFor="fb-key-id" className="text-xs font-medium text-text">OPA write key id</label>
          <input id="fb-key-id" className="text-input w-full" autoComplete="off" disabled={locked} value={keyId} onChange={e => setKeyId(e.target.value)} />
          <label htmlFor="fb-key-secret" className="text-xs font-medium text-text">OPA write key secret</label>
          <input id="fb-key-secret" className="text-input w-full" type="password" autoComplete="new-password" disabled={locked} value={keySecret} onChange={e => setKeySecret(e.target.value)} />
          {wc.okta_needed && (
            <>
              <label htmlFor="fb-okta-token" className="text-xs font-medium text-text">Okta write API token (only to create Okta groups)</label>
              <input id="fb-okta-token" className="text-input w-full" type="password" autoComplete="new-password" disabled={locked} value={oktaToken} onChange={e => setOktaToken(e.target.value)} />
              <p className="text-xs text-text-faint m-0">Changes in Okta need an API token. The OIDC app the tool may use for reading is read-only and cannot be used here.</p>
            </>
          )}
          <div className="flex gap-2">
            <button type="button" className="btn-primary" disabled={locked || !canSave || save.isPending} onClick={() => save.mutate()}>{save.isPending ? 'Saving…' : 'Save'}</button>
            {wc.mode === 'separate' && (
              <button type="button" className="btn-secondary" disabled={remove.isPending} onClick={() => remove.mutate()}>{remove.isPending ? 'Removing…' : 'Remove'}</button>
            )}
          </div>
        </div>
      </SettingsRow>
      {wc.mode === 'shared' && <Note tone="warn">Once you save a credential of its own here, this environment never goes back to sharing the reading credential.</Note>}
    </div>
  )
}
