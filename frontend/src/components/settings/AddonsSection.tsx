import { lazy, Suspense, type ComponentType } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { isStepUpRequired, setAddonEnabled } from '../../api/client'
import { useAddons } from '../../api/hooks'
import { toast } from '../../hooks/useToast'
import type { AddonStatus } from '../../types'
import { beginStepUp } from '../../utils/stepUp'
import { AddonMissing } from '../AddonMissing'
import { ADDON_DOCS_URL } from '../FolderBuilderRoute'
import { ErrorNotice } from '../ErrorNotice'
import { SettingsGate } from '../SettingsGate'
import { Note } from '../ui/Note'

// The credential form belongs to the add-on; it is loaded only while the add-on is on.
const settingsModules = import.meta.glob('../../addons/folder-builder/components/FolderBuilderSettings.tsx')
const FolderBuilderSettings = lazy(() => {
  const load = Object.values(settingsModules)[0]
  return load ? (load() as Promise<{ default: ComponentType }>) : Promise.resolve({ default: AddonMissing })
})

/** 5.62.0: Settings > Add-ons. Installing is never done here (it needs root on the server, see the docs): this page turns an installed
 * add-on on or off and says why one was refused. Behind the Settings unlock like every Settings section; turning on or off then
 * asks for its own fresh MFA in hosted mode. */
export function AddonsSection({ onNotNow }: { onNotNow: () => void }) {
  return (
    <SettingsGate area="settings" reopen="addons" what="Add-ons" onNotNow={onNotNow}>
      <AddonCards />
    </SettingsGate>
  )
}

function AddonCards() {
  const { data, isLoading, error, refetch } = useAddons()
  if (isLoading) return <div className="py-4 text-xs text-text-faint">Loading…</div>
  if (error || !data) return <ErrorNotice title="Could not load the add-ons" error={error} onRetry={() => void refetch()} />
  const fb = data.addons['folder-builder']
  return (
    <div className="flex flex-col gap-4">
      <p className="max-w-[78ch] text-[0.8125rem] text-text-dim">
        This tool reads from OPA and Okta and changes nothing there. An add-on is a separate, signed download that adds something it
        does not do by itself. It is installed on the server by someone with root access, then turned on here.
      </p>
      {fb ? <FolderBuilderCard addon={fb} /> : null}
      {typeof data.refused_writes === 'number' && data.refused_writes > 0 && (
        <Note tone="warn">This server refused {data.refused_writes} request(s) that were not reads, which should never happen. See the Logs.</Note>
      )}
    </div>
  )
}

function FolderBuilderCard({ addon }: { addon: AddonStatus }) {
  const queryClient = useQueryClient()
  const toggle = useMutation({
    mutationFn: (enable: boolean) => setAddonEnabled(addon.name, enable),
    onSuccess: (resp, enable) => {
      if (isStepUpRequired(resp)) {
        beginStepUp(resp.action_id, {
          kind: 'environment_change', action: resp.action, label: enable ? 'Turn on Folder Builder' : 'Turn off Folder Builder',
          startedAt: Date.now(), reopen: 'addons',
        })
        return
      }
      toast({ title: enable ? 'Folder Builder is on' : 'Folder Builder is off', variant: 'success' })
      for (const key of ['addons', 'audit_log']) void queryClient.invalidateQueries({ queryKey: [key] })
    },
    onError: (err: Error & { body?: { error?: string } }) =>
      toast({ title: 'Could not change Folder Builder', description: err.body?.error ?? err.message, variant: 'error' }),
  })
  const busy = toggle.isPending
  return (
    <div className="card p-5" aria-labelledby="addon-fb-title">
      <div className="flex flex-wrap items-start justify-between gap-3">
        <div className="min-w-0">
          <h3 id="addon-fb-title" className="text-sm font-semibold text-text">Folder Builder</h3>
          <p className="mt-1 max-w-[70ch] text-[0.8125rem] text-text-dim">
            Creates OPA vault folders, resource groups, projects and access policies, can change an existing policy, and can create an
            Okta group and push it to OPA. It is the only part of this tool that changes anything in OPA or Okta.
          </p>
        </div>
        {addon.state === 'off' && (
          <button type="button" className="btn-primary" disabled={busy} onClick={() => toggle.mutate(true)}>{busy ? 'Working…' : 'Turn on'}</button>
        )}
        {addon.state === 'on' && (
          <button type="button" className="btn-secondary" disabled={busy} onClick={() => toggle.mutate(false)}>{busy ? 'Working…' : 'Turn off'}</button>
        )}
      </div>

      <div className="mt-3 flex flex-col gap-3">
        {addon.state === 'not_installed' && (
          <Note tone="neutral">
            Not installed. This install can only read from OPA and Okta.
            {addon.other_versions && addon.other_versions.length > 0 && (
              <> A copy for version {addon.other_versions.join(', ')} is on the server, but this tool is version {addon.core_version}; an add-on works only with the exact version it was made for.</>
            )}{' '}
            <a className="text-accent-text underline" href={ADDON_DOCS_URL} target="_blank" rel="noreferrer">How to install it</a>
          </Note>
        )}
        {addon.state === 'off' && (
          <Note tone="neutral">
            Installed (version {addon.version}, signed with key {addon.signed_by}) and turned off. Turning it on needs a fresh MFA; every change it
            makes afterwards does too.
          </Note>
        )}
        {addon.state === 'refused' && (
          <Note tone="bad" role="alert">
            Folder Builder was not loaded. {addon.reason_text} Nothing it contains has run. Install it again from the signed download, or
            leave it off.
          </Note>
        )}
        {addon.state === 'on' && (
          <>
            <Note tone="info">
              On (version {addon.version}). New setups change things in OPA and Okta with a credential of their own. An environment that used Folder Builder before 5.62.0 keeps using its reporting credential until you enter one; the form below says which applies.
            </Note>
            <Suspense fallback={<div className="text-xs text-text-faint">Loading…</div>}>
              <FolderBuilderSettings />
            </Suspense>
          </>
        )}
      </div>
    </div>
  )
}
