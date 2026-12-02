import { useEffect, useState } from 'react'
import { useMutation } from '@tanstack/react-query'
import { toast } from '../../hooks/useToast'
import { useAccessControl } from '../../api/hooks'
import { prepareAccessControl } from '../../api/client'
import type { AccessControlConfig } from '../../types'
import { beginStepUp } from '../../utils/stepUp'
import { SettingsGate } from '../SettingsGate'
import { useRegisterSettingsDraft } from '../settingsDraft'
import { SaveBar } from './SaveBar'
import { SettingsRow } from '../ui/SettingsRow'

/** 5.53.0: the section opens with the Settings unlock gate (hosted mode asks for MFA before anything is read); the form and its
 * request live in the body, which is only mounted once the gate lets it through. */
export function AccessControlSection({ draft, onNotNow }: {
  /** Input restored after a Settings unlock (or an approval that did not complete). */
  draft?: AccessControlConfig
  onNotNow: () => void
}) {
  return (
    <SettingsGate area="settings" reopen="access_control" what="Access control" onNotNow={onNotNow}>
      <AccessControlBody draft={draft} />
    </SettingsGate>
  )
}

function AccessControlBody({ draft }: { draft?: AccessControlConfig }) {
  const { data: config } = useAccessControl(true)

  const [adminGroupId, setAdminGroupId] = useState('')
  const [userGroupId, setUserGroupId] = useState('')
  const [restrictLogin, setRestrictLogin] = useState(false)

  // Re-seed the form from the server every time the dialog opens, same
  // reasoning as BannerSection -- a second admin's more recent edit
  // isn't silently clobbered by whatever this browser happened to have open.
  useEffect(() => {
    const source = draft ?? config
    if (source) {
      setAdminGroupId(source.admin_group_id ?? '')
      setUserGroupId(source.user_group_id ?? '')
      setRestrictLogin(source.restrict_login)
    }
  }, [config, draft])
  // Kept across a Settings unlock (the gate asks for it only when the user unlocks).
  useRegisterSettingsDraft('access_control', () => ({
    accessControlDraft: { admin_group_id: adminGroupId.trim() || null, user_group_id: userGroupId.trim() || null, restrict_login: restrictLogin },
  }))

  // Phase 3: validates+stores the proposed config server-side (keyed by
  // an opaque action_id) BEFORE ever leaving this page -- the browser
  // carries only that id through the step-up redirect, never the actual
  // settings (closes the gap where a step-up cookie, once issued, could
  // previously be replayed to apply ANY payload within its TTL, not just
  // the one shown on screen here).
  const prepareMutation = useMutation({
    mutationFn: (values: AccessControlConfig) => prepareAccessControl(values),
    // 5.42.0: the shared step-up helper -- it also records that this round
    // trip is the Access Control save, so App.tsx finishes the right change.
    onSuccess: ({ action_id }) => beginStepUp(action_id, { kind: 'access_control' }),
    onError: (err: Error) => toast({ title: 'Could not start the save flow', description: err.message, variant: 'error' }),
  })

  const canSave = !restrictLogin || adminGroupId.trim() || userGroupId.trim()

  // Saving requires a FRESH MFA challenge, not just the existing admin
  // session -- prepare the pending change server-side, then leave the
  // page entirely for Okta's step-up redirect (see server/auth_gate.py's
  // /step-up route). There's no reliable popup/iframe path for step-up
  // given third-party cookie restrictions, and this app's ordinary login
  // is already a full redirect, so this follows the same shape rather
  // than inventing a new one. App.tsx finalizes the save on the way back
  // in (?stepup_complete=1) -- it needs no payload of its own anymore,
  // since the server already has the exact reviewed values.
  const handleSaveClick = () => {
    prepareMutation.mutate({
      admin_group_id: adminGroupId.trim() || null,
      user_group_id: userGroupId.trim() || null,
      restrict_login: restrictLogin,
    })
  }

  const discard = () => {
    setAdminGroupId(config?.admin_group_id ?? '')
    setUserGroupId(config?.user_group_id ?? '')
    setRestrictLogin(config?.restrict_login ?? false)
  }

  return (
    <div className="card p-5">
      <p className="mb-2 max-w-[78ch] text-[0.8125rem] text-text-dim">
        Okta group IDs (not names; find each group in the Okta Admin Console, the ID is in the URL) that control who can use this
        dashboard and who gets admin rights.
      </p>
      <SettingsRow id="ac-login" title="Login group" htmlFor="access-control-user-group" description="Okta group ID of the people who may sign in when login is restricted.">
        <input id="access-control-user-group" aria-describedby="ac-login-desc" className="text-input w-full max-w-md font-mono" value={userGroupId}
          onChange={e => setUserGroupId(e.target.value)} placeholder="e.g. 00g9z8y7x6w5v4u3t2s1" />
      </SettingsRow>
      <SettingsRow id="ac-admin" title="Administrator group" htmlFor="access-control-admin-group" description="Okta group ID of the people who get admin rights.">
        <input id="access-control-admin-group" aria-describedby="ac-admin-desc" className="text-input w-full max-w-md font-mono" value={adminGroupId}
          onChange={e => setAdminGroupId(e.target.value)} placeholder="e.g. 00g1a2b3c4d5e6f7g8h9" />
      </SettingsRow>
      <SettingsRow id="ac-restrict" title="Restrict login to these groups"
        description="When off (the default), any authenticated Okta user can sign in and only admin rights are gated. When on, anyone in neither group is denied at login. A change takes effect on each user's next login, not instantly.">
        <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-text">
          <input type="checkbox" aria-describedby="ac-restrict-desc" checked={restrictLogin} onChange={e => setRestrictLogin(e.target.checked)} className="accent-accent h-4 w-4" />
          Restrict login to these groups
        </label>
      </SettingsRow>
      <SaveBar hostedOnly saving={prepareMutation.isPending} saveDisabled={!canSave} onSave={handleSaveClick} onDiscard={discard} />
    </div>
  )
}
