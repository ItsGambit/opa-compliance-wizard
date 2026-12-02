import { Fragment, useEffect, useRef, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { CalendarClock, Globe, KeyRound, Lock, Pencil, Plus, Trash2, X } from 'lucide-react'
import { activateEnvironment, deleteEnvironment, isStepUpRequired, saveEnvironment, setEnvironmentShared, type ApiError } from '../../api/client'
import { toast } from '../../hooks/useToast'
import { useSettingsEnvironments } from '../../api/hooks'
import type { EnvironmentFormValues, SettingsEnvironment } from '../../types'
import { can, canManageSync, isActiveRow, isAddressable } from '../../utils/environmentRows'
import { beginStepUp, environmentDraftFrom, type PendingStepUp } from '../../utils/stepUp'
import { EnvironmentPermissionsEditor } from '../EnvironmentPermissionsEditor'
import { ErrorNotice } from '../ErrorNotice'
import { SettingsGate } from '../SettingsGate'
import { useRegisterSettingsDraft } from '../settingsDraft'
import { EnvironmentForm } from '../EnvironmentForm'
import { Badge } from '../ui/Badge'
import { ExpandableRow, Table, TD, TH } from '../ui/DataTable'

interface Props {
  // True only for a verified Okta-admin-group member (see
  // server/auth_gate.py's OKTA_ADMIN_GROUP_ID check + serve.py's
  // _is_admin_from_headers). When true, Edit/Delete/Share are enabled on
  // EVERY environment, not just this user's own -- the backend already
  // enforces the real permission boundary (upsert_environment/
  // delete_environment/set_environment_shared's is_admin bypass); this is
  // purely about not showing disabled controls to someone who can
  // actually use them.
  isAdmin?: boolean
  /** 5.42.0: may edit shared-environment permissions (verified admin, or
   * the local-mode operator -- /api/whoami's can_admin). */
  canAdmin?: boolean
  /** 5.42.0: a change from this page whose MFA approval didn't complete --
   * its form reopens with the user's input. */
  restore?: Extract<PendingStepUp, { kind: 'environment_change' }> | null
  /** "Not now" at the unlock prompt. */
  onNotNow: () => void
}

const SHARED_ROW_CAPABILITIES = [
  ['view_archive', 'archived reports'], ['live_read', 'live queries'], ['tenant_write', 'changes in OPA / Okta'],
  ['sync_now', 'Sync now'], ['sync_settings', 'sync settings'], ['import_csv', 'CSV import'],
  ['reset_watermark', 'watermark reset'],
] as const

/** 5.53.0: the environment details (OPA domain, team, key id, Okta URL, sync schedule) are read after the Settings unlock
 * (hosted mode: MFA first), not from the list every screen uses. The page header is always there; the body below is only
 * mounted, and so only fetches, once the gate lets it through. A Settings section since 5.56.0 (it was a dialog). */
export function EnvironmentsSection({ isAdmin, canAdmin, restore, onNotNow }: Props) {
  return (
    <SettingsGate area="settings" reopen="environments" what="Environments" onNotNow={onNotNow}>
      <EnvironmentsBody isAdmin={isAdmin} canAdmin={canAdmin} restore={restore} />
    </SettingsGate>
  )
}

function EnvironmentsBody({ isAdmin, canAdmin, restore }: Pick<Props, 'isAdmin' | 'canAdmin' | 'restore'>) {
  const open = true
  const { data, isLoading, isError, error, refetch, isFetching } = useSettingsEnvironments()
  const [editing, setEditingState] = useState<SettingsEnvironment | 'new' | null>(null)
  const [formDraft, setFormDraft] = useState<Partial<EnvironmentFormValues> | undefined>(undefined)
  const [permissionsFor, setPermissionsFor] = useState<string | null>(null)
  const [detailFor, setDetailFor] = useState<string | null>(null)
  // The form's live input, for a Settings unlock mid-edit. Only the non-secret fields are ever handed on.
  const liveForm = useRef<EnvironmentFormValues | null>(null)
  useRegisterSettingsDraft('environment', () => {
    const v = liveForm.current
    if (!v || editing === null) return null
    return { environmentDraft: { id: v.id, name: v.name, base_domain: v.base_domain, team_name: v.team_name, key_id: v.key_id, okta_url: v.okta_url } }
  })
  const [confirmingDelete, setConfirmingDelete] = useState<string | null>(null)
  // UI-16: sharing hands every logged-in user working use of the
  // environment's credentials -- one click no longer does it.
  const [confirmingShare, setConfirmingShare] = useState<string | null>(null)
  const queryClient = useQueryClient()

  // Environment-scoped caches are dropped by App when the active
  // environment actually changes (UI-05); here only the list itself.
  const invalidateList = () => {
    void queryClient.invalidateQueries({ queryKey: ['environments'] })
    void queryClient.invalidateQueries({ queryKey: ['settings_environments'] })
  }

  const saveMutation = useMutation({
    mutationFn: (values: EnvironmentFormValues) => saveEnvironment(values),
    onSuccess: (resp, values) => {
      if (isStepUpRequired(resp)) {
        // 5.42.0: hosted mode -- approve this save with MFA first.
        beginStepUp(resp.action_id, {
          kind: 'environment_change', action: resp.action, label: `Save environment '${values.name.trim()}'`,
          startedAt: Date.now(), environmentDraft: environmentDraftFrom(values), reopen: 'environments',
        })
        return
      }
      toast(resp.activated
        ? { title: `Connected to '${resp.active}'`, variant: 'success' }
        : { title: `Saved '${values.name}'`, description: "It belongs to another user, so your active environment didn't change.", variant: 'success' })
      setEditing(null)
      invalidateList()
      // UI-22: drop the submitted secrets from the mutation's memory.
      saveMutation.reset()
    },
    onError: (err: ApiError) => {
      if (err.body?.saved) {
        // FE-11/UI-16: the record WAS written (502 "Saved, but could not
        // connect") -- show it in the list and close the form, so a second
        // submit doesn't look like the only way forward.
        toast({ title: 'Saved, but could not connect', description: err.message, variant: 'error' })
        setEditing(null)
        invalidateList()
        saveMutation.reset()
        return
      }
      toast({ title: 'Could not connect', description: err.message, variant: 'error' })
    },
  })

  // UI-16: a fresh form never shows the previous attempt's error.
  const setEditing = (next: SettingsEnvironment | 'new' | null) => {
    saveMutation.reset()
    setFormDraft(undefined)
    setEditingState(next)
  }

  // 5.42.0: reopen the per-environment permissions a not-applied save came from.
  useEffect(() => {
    if (open && restore?.permissionsDraft?.environmentId) setPermissionsFor(restore.permissionsDraft.environmentId)
  }, [open, restore])

  // 5.42.0: reopen the form a not-applied save came from, with its input.
  useEffect(() => {
    if (!open || !restore?.environmentDraft || !data) return
    const draft = restore.environmentDraft
    const target = draft.id ? data.environments.find(e => e.id === draft.id) : undefined
    saveMutation.reset()
    setEditingState(target ?? 'new')
    setFormDraft(draft)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [open, restore, data !== undefined])

  const activateMutation = useMutation({
    // UI-07: by name (what the server resolves) plus the row's id, so the
    // server refuses instead of activating a different same-named tenant.
    mutationFn: (env: SettingsEnvironment) => activateEnvironment(env.name, env.id),
    onSuccess: (resp) => {
      toast({ title: `Switched to '${resp.active}'`, variant: 'success' })
      invalidateList()
    },
    onError: (err: Error) => {
      toast({ title: 'Could not activate', description: err.message, variant: 'error' })
      invalidateList()
    },
  })

  const deleteMutation = useMutation({
    mutationFn: ({ name, id }: { name: string; id: string }) => deleteEnvironment(name, id),
    onSuccess: (resp, { name }) => {
      if (isStepUpRequired(resp)) {
        beginStepUp(resp.action_id, {
          kind: 'environment_change', action: resp.action, label: `Delete '${name}'`, startedAt: Date.now(), reopen: 'environments',
        })
        return
      }
      toast({ title: `Deleted '${name}'`, variant: 'default' })
      setConfirmingDelete(null)
      invalidateList()
    },
    onError: (err: Error) => toast({ title: 'Could not delete', description: err.message, variant: 'error' }),
  })

  const shareMutation = useMutation({
    // `id` (the real storage key -- see Environment.id) disambiguates an
    // admin's share toggle from a same-named environment under a
    // different owner.
    mutationFn: ({ name, shared, id }: { name: string; shared: boolean; id: string }) => setEnvironmentShared(name, shared, id),
    onSuccess: (resp, { name, shared }) => {
      if (isStepUpRequired(resp)) {
        beginStepUp(resp.action_id, {
          kind: 'environment_change', action: resp.action, label: shared ? `Share '${name}'` : `Make '${name}' private`,
          startedAt: Date.now(), reopen: 'environments',
        })
        return
      }
      toast({ title: resp.shared ? `'${resp.name}' is now shared` : `'${resp.name}' is now private`, variant: 'success' })
      setConfirmingShare(null)
      invalidateList()
    },
    onError: (err: Error) => toast({ title: 'Could not change sharing', description: err.message, variant: 'error' }),
  })

  // UI-16: reopening starts clean -- no half-open edit panel or pending "Delete …?" prompt from an earlier visit. (The body is
  // unmounted whenever the dialog closes, so every opening starts from nothing.)

  const saveApiError = (saveMutation.error as ApiError | null)?.body?.error

  return (
    <>
          {isLoading && <div className="text-xs text-text-faint mb-4">Loading…</div>}
          {isError && <div className="mb-4"><ErrorNotice title="Could not load the environments" error={error} onRetry={() => { void refetch() }} retrying={isFetching} /></div>}
          {data && data.environments.length === 0 && (
            <div className="text-xs text-text-faint mb-4">No environments saved yet.</div>
          )}
          {data && data.environments.length > 0 && (
          <div className="mb-4">
          <Table aria-label="Environments" compact="hide">
            <thead>
              <tr>
                <TH narrow><span className="sr-only">Show details</span></TH>
                <TH scope="col" keep>Environment</TH>
                <TH>Connection</TH>
                <TH>Sharing</TH>
                <TH>Compliance sync</TH>
                <TH>Actions</TH>
              </tr>
            </thead>
            <tbody>
            {data.environments.map(env => {
              const active = isActiveRow(env, data)
              const addressable = isAddressable(env)
              const canEdit = env.is_own || !!isAdmin
              const sync = env.sync_schedule
              const nameEl = (
                <>
                    <div className="flex flex-wrap items-center gap-1.5">
                      <span className="text-sm font-medium text-text">{env.name}</span>
                      {active && <Badge tone="info">active</Badge>}
                      {!env.is_own && isAdmin && (
                        <Badge tone="warn" title="You're viewing/managing this via admin override — it's owned by another user">Admin</Badge>
                      )}
                    </div>
                    {!addressable && (
                      <div className="mt-1 text-xs text-text-faint">
                        {env.is_own || env.shared
                          ? `Hidden by your own environment named '${env.name}' — rename one of them to use this one.`
                          : "Another user's private environment — you can manage it here, but not activate it."}
                      </div>
                    )}
                </>
              )
              const connEl = (
                <>
                    <div className="text-xs text-text-faint">
                      {env.base_domain} · team {env.team_name} · key {env.key_id.slice(0, 8)}…
                      {env.has_okta_token ? ' · Okta connected' : ' · no Okta token (can\'t create groups)'}
                    </div>
                    {!env.is_own && env.permissions && (
                      <div className="mt-1 text-xs text-text-dim">
                        {/* 5.42.0: what this shared environment lets YOU do (an admin decides). */}
                        You can use: {SHARED_ROW_CAPABILITIES.filter(([k]) => can(env, k)).map(([, label]) => label).join(', ') || 'nothing beyond activating it'}.
                        {SHARED_ROW_CAPABILITIES.some(([k]) => !can(env, k)) && (
                          <> Not allowed for shared users: {SHARED_ROW_CAPABILITIES.filter(([k]) => !can(env, k)).map(([, label]) => label).join(', ')}.</>
                        )}
                      </div>
                    )}
                </>
              )
              const shareEl = (
                <>
                    {canEdit ? (
                      <button
                        type="button"
                        title={env.shared ? 'Shared — click to make private' : 'Private — click to share with every other logged-in user'}
                        aria-label={env.shared ? `Sharing for ${env.name}: shared. Make private` : `Sharing for ${env.name}: private. Share`}
                        disabled={shareMutation.isPending}
                        onClick={() => {
                          if (env.shared) shareMutation.mutate({ name: env.name, shared: false, id: env.id })
                          else setConfirmingShare(env.id)
                        }}
                        className="btn-secondary btn-sm"
                      >
                        {env.shared ? <Globe size={12} aria-hidden="true" /> : <Lock size={12} aria-hidden="true" />}
                        {env.shared ? 'Shared' : 'Private'}
                      </button>
                    ) : (
                      <Badge tone="neutral" title="Shared with you by another user — you can use it, but only its owner can change sharing or delete it">
                        <Globe size={12} aria-hidden="true" /> Shared with you
                      </Badge>
                    )}
                </>
              )
              const syncEl = (
                <>
                    {sync.enabled
                      ? <Badge tone="ok">{sync.interval_hours ? `on · every ${sync.interval_hours} hour${sync.interval_hours === 1 ? '' : 's'}` : `on · daily at ${sync.run_time} UTC`}</Badge>
                      : <Badge tone="neutral">off</Badge>}
                </>
              )
              const actionsEl = (
                <>
                    <div className="flex flex-wrap items-center gap-1.5">
                      {canManageSync(env) && (
                        <a className="btn-secondary btn-sm" href={`#/settings/environments/sync/${encodeURIComponent(env.id)}`}
                          aria-label={`Compliance sync settings for ${env.name}`}>
                          <CalendarClock size={12} aria-hidden="true" /> Sync settings
                        </a>
                      )}
                      {canAdmin && (
                        <button
                          type="button"
                          className="btn-secondary btn-sm"
                          aria-expanded={permissionsFor === env.id}
                          aria-label={`Shared permissions for ${env.name}`}
                          title="What other users may do with this environment when it is shared (admins only)"
                          onClick={() => setPermissionsFor(p => (p === env.id ? null : env.id))}
                        >
                          <KeyRound size={12} aria-hidden="true" /> Shared permissions
                        </button>
                      )}
                      <button
                        type="button"
                        className="btn-secondary btn-sm"
                        title={canEdit ? 'Edit' : "Owned by another user — you can't edit it"}
                        aria-label={`Edit ${env.name}`}
                        disabled={!canEdit}
                        onClick={() => setEditing(env)}
                      >
                        <Pencil size={12} aria-hidden="true" /> Edit
                      </button>
                      <button
                        type="button"
                        className="btn-danger-outline btn-sm"
                        title={canEdit ? 'Delete' : "Owned by another user — you can't delete it"}
                        aria-label={`Delete ${env.name}`}
                        disabled={!canEdit}
                        onClick={() => setConfirmingDelete(env.id)}
                      >
                        <Trash2 size={12} aria-hidden="true" /> Delete
                      </button>
                      {!active && addressable && (
                        <button
                          type="button"
                          className="btn-primary btn-sm"
                          disabled={activateMutation.isPending}
                          onClick={() => activateMutation.mutate(env)}
                          aria-label={`Activate ${env.name}`}
                        >
                          Activate
                        </button>
                      )}
                    </div>
                </>
              )
              return (
                <Fragment key={env.id}>
                <ExpandableRow id={`env-row-${env.id}`} narrowOnly expanded={detailFor === env.id} onToggle={() => setDetailFor(d => (d === env.id ? null : env.id))}
                  label={env.name} colSpan={6}
                  cells={<>
                    <TD keep>{nameEl}</TD>
                    <TD>{connEl}</TD>
                    <TD>{shareEl}</TD>
                    <TD>{syncEl}</TD>
                    <TD>{actionsEl}</TD>
                  </>}
                  detail={<dl className="m-0 flex flex-col gap-3 pt-1 text-sm">
                    <div><dt className="text-xs text-text-faint">Connection</dt><dd className="m-0">{connEl}</dd></div>
                    <div><dt className="text-xs text-text-faint">Sharing</dt><dd className="m-0">{shareEl}</dd></div>
                    <div><dt className="text-xs text-text-faint">Compliance sync</dt><dd className="m-0">{syncEl}</dd></div>
                    <div><dt className="text-xs text-text-faint">Actions</dt><dd className="m-0">{actionsEl}</dd></div>
                  </dl>} />
                {((canAdmin && permissionsFor === env.id) || confirmingShare === env.id || confirmingDelete === env.id) && (
                  <tr className="bg-bg-subtle">
                    <td colSpan={6} className="px-3.5 py-3">
                  {canAdmin && permissionsFor === env.id && (
                    <EnvironmentPermissionsEditor
                      env={env}
                      draft={restore?.permissionsDraft?.environmentId === env.id ? restore.permissionsDraft.settings : undefined}
                      draftUser={restore?.permissionsDraft?.environmentId === env.id ? restore.permissionsDraft.user : undefined}
                    />
                  )}
                  {confirmingShare === env.id && (
                    <div className="flex flex-wrap items-center gap-2 text-[0.8125rem] text-warn" role="group" aria-label={`Confirm sharing ${env.name}`}>
                      Share "{env.name}"? Every logged-in user will be able to use its service credentials (read and
                      write through this app).
                      <button
                        type="button"
                        className="btn-primary btn-sm"
                        disabled={shareMutation.isPending}
                        onClick={() => shareMutation.mutate({ name: env.name, shared: true, id: env.id })}
                      >
                        {shareMutation.isPending ? 'Sharing…' : 'Yes, share'}
                      </button>
                      <button type="button" className="btn-secondary btn-sm" onClick={() => setConfirmingShare(null)}>
                        Cancel
                      </button>
                    </div>
                  )}
                  {confirmingDelete === env.id && (
                    <div className="flex flex-wrap items-center gap-2 text-[0.8125rem] text-loss" role="group" aria-label={`Confirm deleting ${env.name}`}>
                      Delete "{env.name}"?
                      <button
                        type="button"
                        className="btn-danger btn-sm"
                        disabled={deleteMutation.isPending}
                        onClick={() => deleteMutation.mutate({ name: env.name, id: env.id })}
                      >
                        Yes, delete
                      </button>
                      <button type="button" className="btn-secondary btn-sm" onClick={() => setConfirmingDelete(null)}>
                        Cancel
                      </button>
                    </div>
                  )}
                    </td>
                  </tr>
                )}
                </Fragment>
              )
            })}
            </tbody>
          </Table>
          </div>
          )}

          {editing === null ? (
            <button type="button" className="btn-secondary self-start" onClick={() => setEditing('new')}>
              <Plus size={13} aria-hidden="true" /> Add environment
            </button>
          ) : (
            <div className="card p-3">
              <div className="flex items-center justify-between mb-2">
                <span className="section-label">{editing === 'new' ? 'New environment' : `Edit '${editing.name}'`}</span>
                <button type="button" aria-label="Close the form" title="Close the form" className="text-text-faint hover:text-text-dim" onClick={() => setEditing(null)}>
                  <X size={14} aria-hidden="true" />
                </button>
              </div>
              <EnvironmentForm
                key={`${editing === 'new' ? 'new' : editing.id}-${formDraft ? 'draft' : 'clean'}`}
                initial={editing === 'new' ? undefined : editing}
                draft={formDraft}
                submitLabel={editing === 'new' ? 'Save & Connect' : 'Save & Reconnect'}
                isSubmitting={saveMutation.isPending}
                errorMessage={saveApiError}
                onSubmit={values => saveMutation.mutate(values)}
                onValuesChange={values => { liveForm.current = values }}
              />
            </div>
          )}
    </>
  )
}
