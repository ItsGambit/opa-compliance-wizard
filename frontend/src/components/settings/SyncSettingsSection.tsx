import { useState } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Cloud, FileText, Play, ShieldCheck } from 'lucide-react'
import { importSyncCsv, isStepUpRequired, resetSyncWatermark, saveSyncSchedule } from '../../api/client'
import { useCsvFiles, useWhoami } from '../../api/hooks'
import { useIntegrityCheck } from '../../hooks/useIntegrityCheck'
import { useSyncJob } from '../../hooks/useSyncJob'
import { toast } from '../../hooks/useToast'
import type { IngestionScope, SettingsEnvironment, SyncSchedule } from '../../types'
import { getSyncProgressPercent } from '../../utils/syncProgress'
import { canAdminFrom } from '../../utils/whoami'
import { can, permissionReason } from '../../utils/environmentRows'
import { beginStepUp } from '../../utils/stepUp'
import { useRegisterSettingsDraft } from '../settingsDraft'
import { IntegrityResultView } from '../IntegrityResultView'
import { Select } from '../Select'
import { ChangeHistoryPanel, VersionsKeptField } from './ChangeHistorySettings'

interface Props {
  env: SettingsEnvironment
  /** 5.42.0: settings restored after an MFA approval that didn't complete --
   * the dialog opens with them. */
  restoreDraft?: SyncSchedule
}

type FirstRunChoice = 'backfill' | 'csv' | 'fresh'

/** "14:00" (UTC, as the form stores/sends it) -> "= 7:00 AM in your local
 * timezone" -- or a plain explanation if the field is empty/malformed,
 * never a raw "Invalid Date". Recomputed on every render so it always
 * reflects whatever's currently typed, not just the value at mount. */
function formatLocalEquivalent(utcHHMM: string): string {
  const match = /^(\d{2}):(\d{2})$/.exec(utcHHMM)
  if (!match) return 'Enter a time to see your local equivalent.'
  const [, hh, mm] = match
  const today = new Date()
  const utcDate = new Date(Date.UTC(today.getUTCFullYear(), today.getUTCMonth(), today.getUTCDate(), Number(hh), Number(mm)))
  const local = utcDate.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit' })
  const tz = Intl.DateTimeFormat().resolvedOptions().timeZone
  return `= ${local} in your local time (${tz})`
}

/** Per-environment compliance-sync settings: enable/disable the daily
 * background sync, ingestion scope (curated vs. everything -- governs
 * what's actually WRITTEN on ingest, not a later filter, see
 * audit_store.py), retention, and a manual "Sync now". On first-ever
 * enable for an environment with no prior sync_state, shows a 3-way
 * choice (live 90-day backfill / CSV import / start fresh) before
 * saving, matching the reviewed mockup exactly. */
export function SyncSettingsSection({ env, restoreDraft, onClose }: Props & { onClose: () => void }) {
  // 5.42.0: on an environment shared with this user, each part follows what
  // an admin allows shared users (the server enforces the same thing).
  const canEditSettings = can(env, 'sync_settings')
  const canSyncNow = can(env, 'sync_now')
  const canImport = can(env, 'import_csv')
  const canReset = can(env, 'reset_watermark')
  const [firstRunPrompt, setFirstRunPrompt] = useState(false)
  const [firstRunChoice, setFirstRunChoice] = useState<FirstRunChoice>('backfill')
  // Bare filename, not a full path -- the backend's import_csv route
  // confines csv_path to a bare basename resolved inside PROJECT_ROOT
  // (same _safe_csv_path pattern /api/csv already uses), so this reuses
  // that same file list/picker instead of a free-text path field.
  const [csvFile, setCsvFile] = useState<string | undefined>(undefined)
  const { data: csvFiles } = useCsvFiles()
  const { data: whoami } = useWhoami()
  const queryClient = useQueryClient()
  const job = useSyncJob(env.name)
  const integrity = useIntegrityCheck(env.name)

  // Initialised from the saved schedule each time the dialog opens (this
  // component mounts with it).
  const initial = restoreDraft ?? env.sync_schedule
  const [enabled, setEnabled] = useState(initial.enabled)
  const [runTime, setRunTime] = useState(initial.run_time)
  // 5.55.0: '' = once a day at the run time; otherwise a whole number of hours (1 to 168) between full refreshes.
  const [intervalHours, setIntervalHours] = useState<string>(initial.interval_hours != null ? String(initial.interval_hours) : '')
  const [ingestionScope, setIngestionScope] = useState<IngestionScope>(initial.ingestion_scope)
  const [retentionDays, setRetentionDays] = useState<string>(
    initial.retention_days != null ? String(initial.retention_days) : ''
  )
  const [retentionMaxSizeMb, setRetentionMaxSizeMb] = useState<string>(
    initial.retention_max_size_mb != null ? String(initial.retention_max_size_mb) : ''
  )
  // 5.61.0 (renamed 5.62.0: Okta apps, policies and groups capture), on unless the saved setting says otherwise (a schedule saved before 5.61.0 has no value: on).
  const [appsPoliciesCapture, setAppsPoliciesCapture] = useState<boolean>(initial.okta_apps_policies_capture !== false)
  const [saving, setSaving] = useState(false)
  // 5.65.0: states kept per object in Change history; saved with the schedule
  const [versionsKept, setVersionsKept] = useState<string>(String(initial.change_history_versions_kept ?? 5))
  // Kept across a Settings unlock while this dialog is open (only valid whole numbers; an empty or odd entry means "no limit").
  const wholeOrNull = (raw: string) => (/^[1-9]\d*$/.test(raw.trim()) ? Number(raw) : null)
  useRegisterSettingsDraft('sync_schedule', () => ({
    syncDraft: {
      environmentId: env.id,
      schedule: { enabled, run_time: runTime, interval_hours: wholeOrNull(intervalHours), ingestion_scope: ingestionScope, okta_apps_policies_capture: appsPoliciesCapture, change_history_versions_kept: Number.isInteger(Number(versionsKept)) ? Number(versionsKept) : undefined, retention_days: wholeOrNull(retentionDays), retention_max_size_mb: wholeOrNull(retentionMaxSizeMb) },
    },
  }))

  // UI-09 / ENG2-04 (external review, 2026-10-05): validate here with the
  // same rules the server enforces (create_secret_folders.py's
  // validate_sync_schedule_config), so a typo is caught before the request
  // and the message names the field. The inputs' min="1" below and this
  // check both exist because the placeholders say "Forever"/"No limit":
  // a user typing 0 means "no limit", and 0 used to be sent as-is, which
  // made the next sync's prune delete every non-curated event.
  const validationError = (): string | null => {
    if (!intervalHours.trim() && !/^([01]\d|2[0-3]):[0-5]\d$/.test(runTime)) return 'Run time must be a 24-hour HH:MM time (UTC).'
    if (intervalHours.trim()) {
      const h = Number(intervalHours)
      if (!Number.isInteger(h) || h < 1 || h > 168) return 'Hours between refreshes must be a whole number from 1 to 168, or empty for once a day.'
    }
    const kept = Number(versionsKept)
    if (!Number.isInteger(kept) || kept < 2 || kept > 100) return 'Versions kept per object must be a whole number from 2 to 100.'
    for (const [label, raw] of [['Retention (days)', retentionDays], ['Max size (MB)', retentionMaxSizeMb]] as const) {
      if (!raw.trim()) continue
      const n = Number(raw)
      if (!Number.isInteger(n) || n < 1) return `${label} must be a whole number of at least 1, or empty for no limit.`
    }
    return null
  }

  // With an interval set, Run time is disabled and not validated; send it only when it is a valid time, so a cleared field
  // cannot make the server refuse the save (the stored value stays as it was).
  const runTimeValid = /^([01]\d|2[0-3]):[0-5]\d$/.test(runTime)
  const buildConfig = (): SyncSchedule => ({
    enabled,
    ...(intervalHours.trim() && !runTimeValid ? {} : { run_time: runTime }),
    interval_hours: intervalHours.trim() ? Number(intervalHours) : null,
    ingestion_scope: ingestionScope,
    okta_apps_policies_capture: appsPoliciesCapture,
    change_history_versions_kept: Number(versionsKept),
    retention_days: retentionDays.trim() ? Number(retentionDays) : null,
    retention_max_size_mb: retentionMaxSizeMb.trim() ? Number(retentionMaxSizeMb) : null,
  } as SyncSchedule)

  /** Returns true only if the schedule was actually saved -- the first-run
   * flow must never start a 90-day backfill or a CSV import on the back of
   * a save that failed (it used to: the error was swallowed here and the
   * caller carried on). */
  const doSave = async (config: SyncSchedule): Promise<boolean> => {
    setSaving(true)
    try {
      const resp = await saveSyncSchedule(env.name, config)
      if (isStepUpRequired(resp)) {
        // 5.42.0: hosted mode -- approve with MFA first; the page leaves here.
        // (A first-run backfill or CSV import is started separately after
        // the approval: Sync now, or the import, from this dialog.)
        beginStepUp(resp.action_id, {
          kind: 'environment_change', action: resp.action, label: `Sync settings for '${env.name}'`,
          startedAt: Date.now(), syncDraft: { environmentId: env.id, schedule: config }, reopen: 'environments',
        })
        return false
      }
      queryClient.invalidateQueries({ queryKey: ['environments'] })
      toast({ title: config.enabled ? (config.interval_hours ? `Refresh every ${config.interval_hours} hour${config.interval_hours === 1 ? '' : 's'} enabled` : 'Daily refresh enabled') : 'Scheduled refresh disabled', variant: 'success' })
      return true
    } catch (err) {
      toast({ title: 'Could not save sync settings', description: err instanceof Error ? err.message : String(err), variant: 'error' })
      return false
    } finally {
      setSaving(false)
    }
  }

  const handleSaveClick = () => {
    const problem = validationError()
    if (problem) {
      toast({ title: 'Check the sync settings', description: problem, variant: 'error' })
      return
    }
    const config = buildConfig()
    // Only prompt for a first-run choice when actually turning sync ON
    // for the first time ever (no prior sync_state at all) -- toggling
    // settings on an already-synced environment just saves normally.
    if (config.enabled && job.status?.is_first_sync) {
      setFirstRunPrompt(true)
      return
    }
    void doSave(config)
  }

  const handleFirstRunContinue = async () => {
    const config = buildConfig()
    if (!(await doSave(config))) return // keep the prompt open; nothing else may start on a failed save
    setFirstRunPrompt(false)
    if (firstRunChoice === 'backfill' && canSyncNow) {
      job.start()
    } else if (firstRunChoice === 'csv' && csvFile) {
      setSaving(true)
      try {
        const result = await importSyncCsv(env.name, csvFile, config.ingestion_scope)
        if (isStepUpRequired(result)) {
          beginStepUp(result.action_id, {
            kind: 'environment_change', action: result.action, label: `Import ${csvFile} into '${env.name}'`,
            startedAt: Date.now(), reopen: 'environments',
          })
          return
        }
        toast({
          title: `Imported ${result.inserted} event(s) from CSV`,
          description: result.skipped_unparseable
            ? `${result.skipped_unparseable} row(s) had a timestamp that could not be read and were not imported.`
            : undefined,
          variant: result.skipped_unparseable ? 'error' : 'success',
        })
        job.refreshStatus()
      } catch (err) {
        toast({ title: 'CSV import failed', description: err instanceof Error ? err.message : String(err), variant: 'error' })
      } finally {
        setSaving(false)
      }
    }
    // 'fresh' -- nothing further to do, tonight's scheduled run starts the archive
  }

  // what differs from the saved schedule, by name: the save bar says so while something is unsaved (and stays out of the way otherwise)
  const dirtyNames = [
    enabled !== initial.enabled && 'Scheduled refresh',
    (intervalHours.trim() !== (initial.interval_hours != null ? String(initial.interval_hours) : '') || (!intervalHours.trim() && runTime !== initial.run_time)) && 'Refresh time',
    ingestionScope !== initial.ingestion_scope && 'What to ingest',
    retentionDays.trim() !== (initial.retention_days != null ? String(initial.retention_days) : '') && 'Retention (days)',
    retentionMaxSizeMb.trim() !== (initial.retention_max_size_mb != null ? String(initial.retention_max_size_mb) : '') && 'Max size',
    appsPoliciesCapture !== (initial.okta_apps_policies_capture !== false) && 'Okta apps, policies and groups capture',
    versionsKept.trim() !== String(initial.change_history_versions_kept ?? 5) && 'Versions kept per object',
  ].filter((x): x is string => !!x)

  const state = job.status?.sync_state
  const isRunning = job.phase === 'running' || job.phase === 'starting'

  // A backfill walks day-by-day (see audit_store.sync_okta_events) -- see
  // getSyncProgressPercent's own docstring for the real (not animated)
  // percent computation, shared with Footer.tsx's own "Sync now" trigger.
  const fetchSteps = (job.status?.steps ?? []).filter(s => s.key === 'fetch' && s.detail)
  const syncProgressPercent = getSyncProgressPercent(job.status?.steps ?? [])

  return (
    <div className="flex flex-col gap-4">
    <div className="card max-w-3xl p-5">
          <h2 className="mb-3 text-[1.0625rem] font-semibold text-text">Compliance sync: {env.name}</h2>

          {!firstRunPrompt ? (
            <>
              <div className="flex flex-col gap-3">
                {!canEditSettings && (
                  <p className="text-xs text-text-dim" role="note">{permissionReason(env, 'sync_settings')} The settings below are shown read-only.</p>
                )}
                <fieldset disabled={!canEditSettings} className="flex flex-col gap-3 disabled:opacity-70">
                <label className="flex items-center gap-2 text-sm text-text cursor-pointer">
                  <input type="checkbox" checked={enabled} onChange={e => setEnabled(e.target.checked)} className="accent-accent" />
                  Enable scheduled refresh
                </label>
                <p className="text-xs text-text-dim -mt-2">Each scheduled refresh reads the OPA scan, the Okta scan and the System Log in one job. The settings below govern the System Log part.</p>

                <div className="field">
                  <label className="flex items-start gap-2 text-sm text-text cursor-pointer">
                    <input type="checkbox" checked={appsPoliciesCapture} onChange={e => setAppsPoliciesCapture(e.target.checked)} className="accent-accent mt-0.5"
                      aria-describedby={`${env.id}-apps-policies-help`} />
                    <span>Okta apps, policies and groups capture</span>
                  </label>
                  <p id={`${env.id}-apps-policies-help`} className="text-xs text-text-faint mt-1">
                    On: each refresh reads Okta's policies, apps, devices, the groups and users they name, and the group rules and the groups pushed to Okta Privileged Access with their members (names, e-mail addresses and device names), at most once a day, and stores a copy only when it changed. Reading group push needs an Okta role that can view it; if the token's role cannot, that part is skipped and says so.
                    Off: nothing is read and nothing new is stored; what is already stored is kept and can still be viewed. Change history needs this capture: turn it off and Okta history pauses too.
                  </p>
                </div>

                <div className="border-t border-border-sub pt-3"><h3 className="mb-2 text-sm font-semibold text-text">Change history</h3><VersionsKeptField id={`${env.id}-versions-kept`} value={versionsKept} saved={initial.change_history_versions_kept ?? 5} onChange={setVersionsKept} environment={env.name} disabled={!canEditSettings} /></div>

                <fieldset className="field">
                  <legend className="section-label block mb-1">What to ingest</legend>
                  <div className="flex flex-col gap-2">
                    <label className="card p-2.5 flex items-start gap-2 cursor-pointer">
                      <input type="radio" checked={ingestionScope === 'curated'} onChange={() => setIngestionScope('curated')} className="mt-0.5" />
                      <div>
                        <div className="text-xs font-medium text-text">Curated events only</div>
                        <div className="text-xs text-text-faint">MFA, lifecycle, PAM access, policy changes. Smallest footprint.</div>
                      </div>
                    </label>
                    <label className="card p-2.5 flex items-start gap-2 cursor-pointer">
                      <input type="radio" checked={ingestionScope === 'all'} onChange={() => setIngestionScope('all')} className="mt-0.5" />
                      <div>
                        <div className="text-xs font-medium text-text">Everything</div>
                        <div className="text-xs text-text-faint">Every Okta System Log event. Maximum flexibility, more storage.</div>
                      </div>
                    </label>
                  </div>
                </fieldset>

                <div className="grid grid-cols-2 gap-2">
                  <div className="field">
                    <label htmlFor={`${env.id}-interval`} className="section-label block mb-1">Refresh every (hours)</label>
                    <input id={`${env.id}-interval`} type="number" min="1" max="168" step="1" placeholder="Once a day" className="text-input w-full"
                      value={intervalHours} onChange={e => setIntervalHours(e.target.value)} />
                    <p className="text-xs text-text-faint mt-1">Empty = once a day at the run time. A full refresh includes the OPA scan, which can take a long time on a large team.</p>
                  </div>
                  <div className="field">
                    <label htmlFor={`${env.id}-run-time`} className="section-label block mb-1">Run time (UTC)</label>
                    <input id={`${env.id}-run-time`} type="time" className="text-input w-full" value={runTime} onChange={e => setRunTime(e.target.value)}
                      disabled={intervalHours.trim() !== ''} aria-describedby={intervalHours.trim() !== '' ? `${env.id}-run-time-help` : undefined} />
                    {/* Directly addresses a real mix-up: the "(UTC)" label
                        alone was easy to miss on a native time picker,
                        confirmed live when a 14:00 UTC schedule was
                        entered assuming local time -- showing the
                        equivalent in the viewer's own timezone right next
                        to the input makes the UTC framing impossible to
                        miss without requiring any mental math. */}
                    {intervalHours.trim() !== '' ? (
                      <p id={`${env.id}-run-time-help`} className="text-xs text-text-dim mt-1">Not used while an interval is set</p>
                    ) : (
                      <p className="text-xs text-text-faint mt-1">
                        {formatLocalEquivalent(runTime)}
                      </p>
                    )}
                  </div>
                  <div className="field">
                    <label htmlFor={`${env.id}-retention-days`} className="section-label block mb-1">Retention (days)</label>
                    <input
                      id={`${env.id}-retention-days`}
                      disabled={!env.is_own}
                      type="number" min="1" step="1" placeholder="Forever" className="text-input w-full"
                      value={retentionDays} onChange={e => setRetentionDays(e.target.value)}
                    />
                  </div>
                  <div className="field">
                    <label htmlFor={`${env.id}-retention-mb`} className="section-label block mb-1">Max size (MB)</label>
                    <input
                      id={`${env.id}-retention-mb`}
                      disabled={!env.is_own}
                      type="number" min="1" step="1" placeholder="No limit" className="text-input w-full"
                      value={retentionMaxSizeMb} onChange={e => setRetentionMaxSizeMb(e.target.value)}
                    />
                  </div>
                </div>
                <p className="text-xs text-text-faint">
                  Curated events are never pruned regardless of retention or ingestion scope. Leave a limit empty for
                  no limit — 0 is not accepted. The size cap counts this environment's own archived event payload. The per-person weekly sign-in counts behind the Overview follow the retention window. Names in Okta snapshots (admins, the Okta status of OPA principals) are kept until the environment's archive is purged.
                  {!env.is_own && ' Only the owner can change retention: it deletes archived events.'}
                </p>
                </fieldset>

                {job.statusError && (
                  <div className="card p-2.5 text-xs text-loss">Could not load the sync status: {job.statusError}</div>
                )}

                {state && (
                  <div className="card p-2.5 text-xs text-text-dim flex flex-col gap-1">
                    <div>Last successful sync: {state.last_sync_completed_at ? new Date(state.last_sync_completed_at).toLocaleString() : 'never'}</div>
                    <div>Events covered up to: {state.last_synced_at ? new Date(state.last_synced_at).toLocaleString() : '—'}</div>
                    {state.last_import_at && <div>Last CSV import: {new Date(state.last_import_at).toLocaleString()}</div>}
                    <div>Total events archived: {state.total_events_ingested}</div>
                    {state.last_sync_status === 'error' && <div className="text-loss">Last error: {state.last_sync_error}</div>}
                    {/* DATA-03 remedy: an unusable watermark (a poisoned pre-5.40.2
                        CSV import, a clock jump) has exactly one supported way out. */}
                    {state.last_sync_status === 'error' && state.last_sync_error?.includes('watermark') && (
                      <button
                        type="button"
                        className="btn-secondary self-start"
                        disabled={saving || isRunning || !canReset}
                        title={permissionReason(env, 'reset_watermark') || undefined}
                        onClick={async () => {
                          setSaving(true)
                          try {
                            const resp = await resetSyncWatermark(env.name)
                            if (isStepUpRequired(resp)) {
                              beginStepUp(resp.action_id, {
                                kind: 'environment_change', action: resp.action,
                                label: `Reset the sync watermark of '${env.name}'`, startedAt: Date.now(), reopen: 'environments',
                              })
                              return
                            }
                            toast({ title: 'Sync watermark reset', description: 'The next sync will backfill the full 90-day window.', variant: 'success' })
                            job.refreshStatus()
                          } catch (err) {
                            toast({ title: 'Could not reset the watermark', description: err instanceof Error ? err.message : String(err), variant: 'error' })
                          } finally {
                            setSaving(false)
                          }
                        }}
                      >
                        Reset watermark
                      </button>
                    )}
                    {state.last_sync_status === 'error' && state.last_sync_error?.includes('watermark') && !canReset && (
                      <div className="text-text-dim">{permissionReason(env, 'reset_watermark')}</div>
                    )}
                  </div>
                )}

                {isRunning && (
                  <div className="card p-2.5 flex flex-col gap-1.5">
                    <div className="flex items-center justify-between text-xs text-text">
                      <span className="flex items-center gap-2">
                        <span className="inline-block w-3 h-3 rounded-full border-2 border-accent border-t-transparent animate-spin" />
                        Syncing…
                      </span>
                      {syncProgressPercent !== null && <span className="text-text-faint">{syncProgressPercent}%</span>}
                    </div>
                    <div className="h-1.5 w-full rounded-full bg-bg-hover overflow-hidden">
                      <div
                        className="h-full rounded-full bg-accent transition-[width] duration-300"
                        style={{ width: `${syncProgressPercent ?? 8}%` }}
                      />
                    </div>
                    {fetchSteps.length > 0 && (
                      <div className="text-xs text-text-faint truncate">
                        {fetchSteps[fetchSteps.length - 1].detail}
                      </div>
                    )}
                  </div>
                )}

                {job.phase === 'error' && (
                  <div className="card p-2.5 text-xs text-loss">
                    Sync failed: {job.error ?? job.status?.error ?? 'Unknown error'}
                  </div>
                )}

                {job.phase === 'done' && (
                  <div className="card p-2.5 text-xs text-win">
                    Sync complete — {job.status?.result?.inserted ?? 0} new event(s) archived.
                  </div>
                )}

                <button
                  type="button"
                  className="btn-secondary self-start"
                  disabled={isRunning || !env.name || !canSyncNow}
                  title={permissionReason(env, 'sync_now') || undefined}
                  // Runs the System Log part of the refresh with the saved scope (save first to change it).
                  onClick={() => job.start()}
                >
                  <Play size={12} aria-hidden="true" /> {isRunning ? 'Syncing…' : 'Sync System Log now'}
                </button>
                {!canSyncNow && <p className="text-xs text-text-dim">{permissionReason(env, 'sync_now')}</p>}

                {/* FE-15: the evidence-chain check, reachable from the UI. */}
                <div className="card p-2.5 flex flex-col gap-2">
                  <div className="text-xs font-medium text-text flex items-center gap-1.5">
                    <ShieldCheck size={13} aria-hidden="true" /> Evidence chain
                  </div>
                  <p className="text-xs text-text-dim">
                    Checks that this archive's ingestion records still link up end to end.
                    {canAdminFrom(whoami) && ' The deep check also re-reads every sealed event and can take a while on a large archive.'}
                  </p>
                  <div className="flex flex-wrap gap-2">
                    <button
                      type="button"
                      className="btn-secondary text-xs"
                      disabled={integrity.state.phase === 'checking'}
                      onClick={() => integrity.run(false)}
                    >
                      {integrity.state.phase === 'checking' && !integrity.state.deep ? 'Checking…' : 'Verify'}
                    </button>
                    {canAdminFrom(whoami) && (
                      <button
                        type="button"
                        className="btn-secondary text-xs"
                        disabled={integrity.state.phase === 'checking'}
                        onClick={() => integrity.run(true)}
                      >
                        {integrity.state.phase === 'checking' && integrity.state.deep ? 'Deep check running…' : 'Deep check'}
                      </button>
                    )}
                  </div>
                  <IntegrityResultView state={integrity.state} />
                </div>
              </div>

              <div className={`${dirtyNames.length ? 'sticky bottom-0 z-10 ' : ''}-mx-5 -mb-5 mt-5 flex flex-wrap items-center justify-end gap-2 border-t border-border bg-bg-card px-5 py-3`}>
                <p role="status" className="mr-auto text-[0.8125rem] text-text-dim">{dirtyNames.length > 0 ? `${dirtyNames.length} ${dirtyNames.length === 1 ? 'change' : 'changes'} not saved: ${dirtyNames.join(', ')}` : ''}</p>
                <button type="button" className="btn-secondary" onClick={onClose}>Cancel</button>
                {/* Save waits for the sync status to have loaded: the first-run
                    prompt keys off is_first_sync, and saving before that answer
                    exists would skip the prompt for a brand-new environment. */}
                <button
                  type="button"
                  className="btn-primary"
                  disabled={saving || !job.statusLoaded || !canEditSettings}
                  title={!canEditSettings ? permissionReason(env, 'sync_settings') : !job.statusLoaded ? 'Loading sync status…' : undefined}
                  onClick={handleSaveClick}
                >
                  Save
                </button>
              </div>
            </>
          ) : (
            <>
              <p className="text-xs text-text-faint mb-4">
                Okta only retains 90 days of System Log history. Choose how to start the archive for{' '}
                <strong>{env.name}</strong> — you can change the ingestion scope later any time.
              </p>
              <div className="flex flex-col gap-2 mb-4">
                <label className="card p-2.5 flex items-start gap-2 cursor-pointer">
                  <input type="radio" checked={firstRunChoice === 'backfill'} disabled={!canSyncNow} onChange={() => setFirstRunChoice('backfill')} className="mt-0.5" />
                  <Cloud size={14} className="mt-0.5 text-text-faint" />
                  <div>
                    <div className="text-xs font-medium text-text">Backfill last 90 days (live)</div>
                    <div className="text-xs text-text-faint">Pulls the full available window from Okta's System Log API.</div>
                  </div>
                </label>
                <label className="card p-2.5 flex items-start gap-2 cursor-pointer">
                  <input type="radio" checked={firstRunChoice === 'csv'} disabled={!canImport} onChange={() => setFirstRunChoice('csv')} className="mt-0.5" />
                  <FileText size={14} className="mt-0.5 text-text-faint" />
                  <div className="flex-1">
                    <div className="text-xs font-medium text-text">Import from a CSV export</div>
                    <div className="text-xs text-text-faint mb-1.5">
                      Already have a System Log CSV export? Drop it in the project folder, then pick it below — zero API calls.
                    </div>
                    {firstRunChoice === 'csv' && (
                      <Select
                        value={csvFile}
                        onValueChange={setCsvFile}
                        ariaLabel="System Log CSV file to import"
                        placeholder="Choose a .csv file from the project folder"
                        options={(csvFiles ?? []).map(f => ({ value: f, label: f }))}
                      />
                    )}
                  </div>
                </label>
                <label className="card p-2.5 flex items-start gap-2 cursor-pointer">
                  <input type="radio" checked={firstRunChoice === 'fresh'} onChange={() => setFirstRunChoice('fresh')} className="mt-0.5" />
                  <Play size={14} className="mt-0.5 text-text-faint" />
                  <div>
                    <div className="text-xs font-medium text-text">Start fresh</div>
                    <div className="text-xs text-text-faint">No backfill — accumulates from tonight's first run only.</div>
                  </div>
                </label>
              </div>
              <div className="flex justify-end gap-2">
                <button type="button" className="btn-secondary" onClick={() => setFirstRunPrompt(false)}>Back</button>
                <button
                  type="button"
                  className="btn-primary"
                  disabled={saving || (firstRunChoice === 'csv' && !csvFile)}
                  onClick={handleFirstRunContinue}
                >
                  Continue
                </button>
              </div>
            </>
          )}
    </div>
    {!firstRunPrompt && <ChangeHistoryPanel environment={env.name} canEdit={canEditSettings} captureOn={initial.okta_apps_policies_capture !== false} capturePending={appsPoliciesCapture !== (initial.okta_apps_policies_capture !== false)} />}
    </div>
  )
}
