import { useEffect, useRef, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { isStepUpRequired, saveSharedPermissions } from '../../api/client'
import { useSharedPermissions } from '../../api/hooks'
import { toast } from '../../hooks/useToast'
import type { PermissionSetting, SharedCapabilityKey } from '../../types'
import { SOURCE_LABELS, changedSettings, mainAddressOnly } from '../../utils/sharedPermissions'
import { beginStepUp } from '../../utils/stepUp'
import { ErrorNotice } from '../ErrorNotice'
import { PermissionSettingsList } from '../PermissionSettingsList'
import { SettingsGate } from '../SettingsGate'
import { useRegisterSettingsDraft } from '../settingsDraft'
import { SaveBar } from './SaveBar'

/** 5.42.0, admin-only: the GLOBAL defaults for what users may do with an
 * environment someone else owns and has shared with them. Owners decide
 * whether to share; admins decide what sharing allows. Each environment can
 * override these in Settings > Environments. Saving needs a fresh MFA
 * approval behind the hosted login gate. A Settings section since 5.56.0. */
export function SharedPermissionsSection({ draft, onNotNow }: {
  /** Settings restored after an MFA approval that didn't complete. */
  draft?: Partial<Record<SharedCapabilityKey, PermissionSetting>>
  onNotNow: () => void
}) {
  // 5.53.0: reading these settings needs the Settings unlock (MFA behind the hosted login gate).
  return (
    <SettingsGate area="settings" reopen="shared_permissions" what="Shared permissions" onNotNow={onNotNow}>
      <SharedPermissionsBody draft={draft} />
    </SettingsGate>
  )
}

function SharedPermissionsBody({ draft }: { draft?: Partial<Record<SharedCapabilityKey, PermissionSetting>> }) {
  const open = true
  const queryClient = useQueryClient()
  const { data, isLoading, isError, error, refetch, isFetching } = useSharedPermissions(open)
  const [settings, setSettings] = useState<Partial<Record<SharedCapabilityKey, PermissionSetting>>>({})

  // Seeded once per opening (a background refetch must not wipe an edit).
  const seeded = useRef(false)
  const stored = (): Partial<Record<SharedCapabilityKey, PermissionSetting>> => {
    const out: Partial<Record<SharedCapabilityKey, PermissionSetting>> = {}
    for (const cap of data?.capabilities ?? []) {
      const d = data?.defaults[cap.key]
      out[cap.key] = d && d.source === 'default' ? d.value : 'inherit'
    }
    return out
  }
  useEffect(() => {
    if (!open) {
      seeded.current = false
      return
    }
    if (data && !seeded.current) {
      seeded.current = true
      setSettings({ ...stored(), ...(draft ?? {}) })
    }
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, data])

  const changes = data ? changedSettings(stored(), settings) : {}
  const hasChanges = Object.keys(changes).length > 0
  useRegisterSettingsDraft('shared_permissions', () => (hasChanges ? { permissionsDraft: { settings } } : null))

  const save = useMutation({
    mutationFn: () => saveSharedPermissions(changes),
    onSuccess: (resp) => {
      if (isStepUpRequired(resp)) {
        beginStepUp(resp.action_id, {
          kind: 'environment_change', action: resp.action, label: 'Shared permissions (global defaults)',
          startedAt: Date.now(), reopen: 'shared_permissions', permissionsDraft: { settings },
        })
        return
      }
      toast({ title: 'Shared permissions saved', variant: 'success' })
      queryClient.invalidateQueries({ queryKey: ['shared_permissions'] })
      queryClient.invalidateQueries({ queryKey: ['environments'] })
      // The page stays open: the form re-reads what was stored.
      seeded.current = false
    },
    onError: (err: Error) => toast({ title: 'Could not save shared permissions', description: err.message, variant: 'error' }),
  })

  const discard = () => { setSettings(stored()) }

  return (
    <div className="card p-5">
      <p className="mb-4 max-w-[78ch] text-[0.8125rem] leading-relaxed text-text-dim">
        What a user may do with an environment that another user owns and has shared. Shared users act with the
        owner's stored credentials. Owners are never limited by these settings, and they still decide whether to
        share at all. Each environment can override these defaults (Environments, then Shared permissions).
      </p>

      {isLoading && <div className="text-xs text-text-dim">Loading…</div>}
      {isError && <ErrorNotice title="Could not load shared permissions" error={mainAddressOnly(error)} onRetry={() => refetch()} retrying={isFetching} />}
      {data && (
        <PermissionSettingsList
          capabilities={data.capabilities}
          settings={settings}
          onChange={(key, value) => setSettings(s => ({ ...s, [key]: value }))}
          inherited={key => ({ value: data.capabilities.find(c => c.key === key)!.builtin, from: 'built-in default' })}
          current={key => ({ value: data.defaults[key].value, from: SOURCE_LABELS[data.defaults[key].source] })}
          disabled={save.isPending}
        />
      )}
      <SaveBar saving={save.isPending} saveDisabled={!hasChanges} discardDisabled={!hasChanges} onSave={() => save.mutate()} onDiscard={discard} />
    </div>
  )
}
