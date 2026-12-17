import { useEffect, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { useAddons, useEnvironments, useUpgradeNotice, useWhoami } from './api/hooks'
import { isSessionExpiredError, saveAccessControl, saveEnvironmentChange, type ApiError } from './api/client'
import { useHashRoute } from './hooks/useHashRoute'
import { toast } from './hooks/useToast'
import { AccessExplorer, ACCESS_SUB_TABS } from './components/AccessExplorer'
import { AccessModelProvider } from './components/AccessModelProvider'
import { AnnouncementBanner } from './components/AnnouncementBanner'
import { StorageNoticeDialog } from './components/StorageNoticeDialog'
import { AuditLogPage } from './components/AuditLogPage'
import { ActivityPage } from './components/activity/ActivityPage'
import { DegradedBar } from './components/DegradedBar'
import { HealthLine } from './components/health/HealthLine'
import { HealthPage } from './components/health/HealthPage'
import { LogsPage } from './components/logs/LogsPage'
import { RegionBoundary } from './components/ErrorBoundaries'
import { ObsErrorBoundary } from './components/ObsErrorBoundary'
import { setViewerIsAdmin } from './utils/viewerRole'
import { plainErrorText } from './utils/oktaKey'
import { ComplianceReports } from './components/ComplianceReports'
import { FrameworkGroupings } from './components/FrameworkGroupings'
import { asFramework } from './utils/frameworks'
import { EnvironmentScope } from './components/EnvironmentScope'
import { Footer } from './components/Footer'
import { FolderBuilderRoute } from './components/FolderBuilderRoute'
import { SecretsAccessDashboard } from './components/SecretsAccessDashboard'
import { ServiceAccountsDashboard } from './components/ServiceAccountsDashboard'
import { OktaAdminsReport } from './components/OktaAdminsReport'
import { AdAccountChangesReport } from './components/AdAccountChangesReport'
import { ChangeHistoryPage } from './components/changeHistory/ChangeHistoryPage'
import { OktaAppsPoliciesReport } from './components/OktaAppsPoliciesReport'
import { OverviewPage } from './components/Overview'
import { CrossChecks } from './components/CrossChecks'
import { EvidencePackage, type EvidenceResume } from './components/EvidencePackage'
import { REPORTS_SUB_TABS, SideNav } from './components/SideNav'
import { UpgradeNoticeBanner } from './components/UpgradeNoticeBanner'
import { markBundleRequested, rememberRequested } from './utils/upgradeRequested'
import { UpdatesPage, type UpdatesHeader } from './components/UpdatesPage'
import { UpdateKeysPage } from './components/UpdateKeysPage'
import { activeRow, can, environmentScopeKey } from './utils/environmentRows'
import { canAdminFrom } from './utils/whoami'
import { SettingsGate } from './components/SettingsGate'
import { SettingsPage, type SettingsSectionId } from './components/settings/SettingsPage'
import { TopBar } from './components/layout/TopBar'
import { CommandMenuHost } from './components/CommandMenuHost'
import { FirstRunSetup, SetupCard } from './components/SetupChecklist'
import { PageHeader } from './components/ui/PageHeader'
import { pageMeta } from './utils/pageMeta'
import { SharedEnvironmentNotice } from './components/SharedEnvironmentNotice'
import { clearPendingStepUp, readPendingStepUp, restoreFromUnlock, settingsRouteForRestore, stepUpReturnAction, type PendingStepUp } from './utils/stepUp'

// Every navigable view is a hash route (see utils/route.ts) so the browser
// keeps a history entry per in-app navigation -- the mouse back button on
// a compliance report returns to the reports home, not out of the app.
const ROUTE_VOCAB = {
  tabs: ['overview', 'reports', 'access', 'builder', 'audit_log', 'logs', 'activity', 'health', 'updates', 'update_keys', 'settings'],
  reportsSubTabs: REPORTS_SUB_TABS.map(t => t.value),
  accessSubTabs: ACCESS_SUB_TABS.map(t => t.value),
}

export default function App() {
  const { route, navigate } = useHashRoute(ROUTE_VOCAB)
  const { tab: activeTab, accessSubTab, reportsSubTab } = route
  const setActiveTab = (tab: string) => navigate({ tab })
  const setAccessSubTab = (accessSubTab: string) => navigate({ tab: 'access', accessSubTab })
  const setReportsSubTab = (reportsSubTab: string) => navigate({ tab: 'reports', reportsSubTab })
  const openSettings = (section: SettingsSectionId, env: string | null = null) => navigate({ tab: 'settings', settingsSection: section, settingsEnv: env })
  const [drawerOpen, setDrawerOpen] = useState(false)
  // 5.48.0: the Updates page tells the header what to say in each state (progress, starting) and when it is a full page (confirmation).
  const [updatesHeader, setUpdatesHeader] = useState<UpdatesHeader>({ subtitle: null, fullPage: false })
  // 5.42.0: an Environments change whose step-up approval didn't complete --
  // its screen reopens with the user's input (see utils/stepUp.ts).
  const [restore, setRestore] = useState<Extract<PendingStepUp, { kind: 'environment_change' }> | null>(null)
  // 5.53.0: an evidence package build that went through the MFA step-up: the inputs the person had, and the build the approved
  // save started (or why it did not start). The Evidence package page picks it up.
  const [evidenceResume, setEvidenceResume] = useState<EvidenceResume | null>(null)
  const { data: environments, isLoading: environmentsLoading } = useEnvironments()
  const { data: whoami } = useWhoami()
  const { data: addons } = useAddons()
  // UI-06: the Audit Log and banner settings follow what the server will
  // actually serve this caller (verified admin, or a local-mode operator).
  const canAdmin = canAdminFrom(whoami)
  useEffect(() => { setViewerIsAdmin(canAdmin) }, [canAdmin])
  // 5.51.0: archive viewers (view_archive + live_read on the active environment) may open the Overview's counts; the lists of names stay admin-only.
  const activeEnvRow = activeRow(environments)
  const canViewOverview = canAdmin || (!!activeEnvRow && can(activeEnvRow, 'view_archive') && can(activeEnvRow, 'live_read'))
  const isConfigured = !!environments?.active
  // 5.53.0: the Updates badge reads the notice (administrators get the newer version with it), so it works while Updates is locked.
  const { data: upgradeNotice } = useUpgradeNotice()
  const queryClient = useQueryClient()
  // 5.50.0: the Overview is the home page for administrators; everyone else lands on Compliance Reports.
  useEffect(() => {
    if (whoami && environments && !canViewOverview && activeTab === 'overview') navigate({ tab: 'reports', reportsSubTab: 'browse' })
  }, [whoami, environments, canViewOverview, activeTab, navigate])

  // UI-05: the content below is scoped to the active tenant (see
  // EnvironmentScope) -- its id plus the connection fields, so a
  // "Save & Reconnect" to a different team/org also resets it.
  const scopeKey = environmentScopeKey(environments)

  // Completes the Access Control save flow after the browser comes back
  // from Okta's step-up (fresh MFA) redirect -- see
  // AccessControlDialog.tsx's Save button, which already validated and
  // stored the pending settings server-side (POST /api/access_control/
  // prepare) before navigating away. This finalize call takes no payload
  // of its own (Phase 3): the server retrieves the exact reviewed values
  // via the action_id bound into the step-up cookie itself, never
  // anything this component could supply. Runs once per completed
  // step-up, not on every render -- the effect strips the query param
  // immediately, so a page refresh afterward can't accidentally replay it.
  const finishStepUpMutation = useMutation({
    mutationFn: () => saveAccessControl(),
    onSuccess: ({ saved_at }) => {
      // Phase 10: confirms Phase 3's new guarantee is legible to the
      // admin who just relied on it -- the save was approved via a
      // validated step-up MFA transaction bound to this exact change,
      // not just "a save happened" the same way a generic toast would
      // read regardless of whether that protection existed at all.
      toast({
        title: 'Access control settings saved',
        description: `Approved via step-up MFA at ${new Date(saved_at).toLocaleString()}`,
        variant: 'success',
      })
      queryClient.invalidateQueries({ queryKey: ['access_control'] })
    },
    onError: (err: Error & { body?: { reason?: string } }) => {
      // FE-11: say what to do, not just what broke -- the step-up proof
      // lasts two minutes and is single-use.
      const expired: boolean = isSessionExpiredError(err as unknown)
      const reason = err.body?.reason
      toast({
        title: 'Could not save access control settings',
        description: expired || reason === 'expired'
          ? 'The step-up sign-in expired before the save finished. Open Access control and save again.'
          : reason === 'already_consumed' || reason === 'not_found'
            ? 'This change was already applied or abandoned. Open Access control to check the current settings.'
            : err.message,
        variant: 'error',
      })
    },
  })

  // 5.53.0: the MFA that opens Settings or Updates was approved at the gate. It is finished by the same save route as every other
  // approved change, but it changes no setting: the server only records that this sign-in may read Settings for a short window.
  const finishSettingsUnlock = useMutation({
    mutationFn: (_pending: Extract<PendingStepUp, { kind: 'settings_unlock' }>) => saveEnvironmentChange(),
    onSuccess: (_resp, pending) => {
      clearPendingStepUp()
      toast({
        title: 'Settings unlocked for 10 minutes',
        description: `Approved via step-up MFA at ${new Date().toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' })}. Every save still asks again.`,
        variant: 'success',
      })
      queryClient.invalidateQueries({ queryKey: ['settings_status'] })
      queryClient.invalidateQueries({ queryKey: ['audit_log'] })
      // The Updates page is a route: it is still there, and now opens. A Settings section reopens with the user's input put back.
      if (pending.reopen === 'updates') setActiveTab('updates')
      else if (pending.reopen === 'settings') openSettings('environments')
      setRestore(restoreFromUnlock(pending))
    },
    onError: (err: ApiError, pending) => {
      clearPendingStepUp()
      const reason = err.body?.reason
      toast({
        title: 'Settings not unlocked',
        description: reason === 'step_up_unavailable'
          ? "This site cannot unlock Settings: its nginx configuration predates the step-up location. An operator must regenerate the site."
          : isSessionExpiredError(err as unknown) || reason === 'expired'
            ? 'The MFA approval expired before Settings opened. Nothing changed; unlock again.'
            : reason === 'session_changed'
              ? 'You signed in again while approving. Nothing changed; unlock again.'
              : reason === 'already_consumed' || reason === 'not_found'
                ? 'This approval was already used or abandoned. Nothing changed; unlock again.'
                : err.message,
        variant: 'error',
      })
      if (pending.reopen === 'updates') setActiveTab('updates')
      else if (pending.reopen === 'settings') openSettings('environments')
      setRestore(restoreFromUnlock(pending))     // nothing was unlocked, but nothing typed is lost either
    },
  })

  // 5.42.0: the same finish step for an Environments change (create, edit,
  // delete, share, sync settings, CSV import, watermark reset, archive purge,
  // shared permissions) -- the server runs the request it stored before the
  // redirect. On failure the screen reopens with the user's input.
  const finishEnvironmentChange = useMutation({
    mutationFn: (_pending: Extract<PendingStepUp, { kind: 'environment_change' }>) => saveEnvironmentChange(),
    onSuccess: (resp, pending) => {
      clearPendingStepUp()
      if (pending.action === 'upgrade.request') {
        // 5.48.0: an upgrade request the gate just approved (now / schedule / reschedule / cancel / second approval).
        const kind = String(resp.kind ?? '')
        const version = typeof resp.version === 'string' ? resp.version : null
        const OPS: Record<string, string> = { rollback: 'Rollback', restore: 'Restore', clear_failure: 'Clear failure', bundle: 'Support bundle' }
        const label = OPS[kind] ? 'requested' : kind === 'cancel' ? 'cancelled' : resp.awaiting_second_approval ? 'waiting for a second admin'
          : kind === 'schedule' ? 'scheduled' : kind === 'reschedule' ? 'rescheduled' : 'requested'
        if ((kind === 'apply' || kind === 'approve_second') && typeof resp.correlation_id === 'string' && !resp.awaiting_second_approval) {
          rememberRequested({ correlationId: resp.correlation_id, version: version ?? '', approvedAt: new Date().toISOString(), email: whoami?.email ?? null, stepUp: true })
        } else if (['rollback', 'restore', 'clear_failure', 'bundle'].includes(kind) && typeof resp.correlation_id === 'string') {
          rememberRequested({ correlationId: resp.correlation_id, version: '', approvedAt: new Date().toISOString(), email: whoami?.email ?? null, stepUp: true,
            kind: kind as 'rollback' | 'restore' | 'clear_failure' | 'bundle' })
          if (kind === 'bundle') markBundleRequested()
        }
        toast({
          title: OPS[kind] ? `${OPS[kind]}: requested` : kind === 'cancel' ? 'Upgrade request cancelled' : `Upgrade${version ? ` to ${version}` : ''}: ${label}`,
          description: `Approved via step-up MFA at ${new Date().toLocaleString()}.`, variant: 'success',
        })
        setActiveTab('updates')
        for (const key of ['upgrade_status', 'upgrade_notice', 'settings_status', 'audit_log']) queryClient.invalidateQueries({ queryKey: [key] })
        return
      }
      if (pending.action === 'folder_builder.unlock') {
        // 5.62.0: the Folder Builder unlock (ten minutes). Back to the page the person left.
        toast({ title: 'Folder Builder is unlocked for 10 minutes', description: 'Approved via step-up MFA.', variant: 'success' })
        if (pending.reopen === 'addons') openSettings('addons')   // started in Settings: back to Settings
        else setActiveTab('builder')
        for (const key of ['addons', 'audit_log']) queryClient.invalidateQueries({ queryKey: [key] })
        return
      }
      const active = typeof resp.active === 'string' ? resp.active : null
      toast({
        title: resp.activated && active ? `Connected to '${active}'` : `${pending.label}: done`,
        description: 'Approved via step-up MFA.',
        variant: 'success',
      })
      for (const key of ['environments', 'settings_environments', 'settings_status', 'banner', 'shared_permissions', 'orphaned_archives', 'audit_log', 'sync_status', 'upgrade_status', 'addons', 'okta_key']) {
        queryClient.invalidateQueries({ queryKey: [key] })
      }
    },
    onError: (err: ApiError, pending) => {
      clearPendingStepUp()
      const reason = err.body?.reason
      if (err.body?.saved) {
        // The environment WAS saved (502 "Saved, but could not connect").
        queryClient.invalidateQueries({ queryKey: ['environments'] })
        toast({ title: 'Saved, but could not connect', description: plainErrorText(err.message), variant: 'error' })
        return
      }
      if (pending.action === 'folder_builder.unlock') {
        if (pending.reopen === 'addons') openSettings('addons')
        else setActiveTab('builder')   // nothing to restore: the page is where the person was
      } else {
        setRestore(pending)
      }
      toast({
        title: `${pending.label}: not applied`,
        description: isSessionExpiredError(err as unknown) || reason === 'expired'
          ? 'The MFA approval expired before the change was applied. Your input is restored -- try again.'
          : reason === 'already_consumed' || reason === 'not_found'
            ? 'This approval was already used or abandoned. Your input is restored -- check the current state and try again.'
            : reason === 'secrets_expired'
              ? 'The secrets you typed are no longer held by the server (they are never stored). Enter them again and save.'
              : err.message,
        variant: 'error',
      })
    },
  })

  const finishEvidencePackage = useMutation({
    mutationFn: (_inputs: EvidenceResume) => saveEnvironmentChange(),
    onSuccess: (resp, inputs) => setEvidenceResume({ ...inputs, jobId: String(resp.job_id) }),
    onError: (err: ApiError, inputs) => {
      const reason = err.body?.reason
      setEvidenceResume({
        ...inputs,
        error: isSessionExpiredError(err as unknown) || reason === 'expired'
          ? 'The MFA approval expired before the build started.'
          : reason === 'already_consumed' || reason === 'not_found' ? 'This approval was already used or abandoned.' : err.message,
      })
      toast({ title: 'Evidence package not built', description: err.message, variant: 'error' })
    },
  })

  useEffect(() => {
    const url = new URL(window.location.href)
    const returned = url.searchParams.get('stepup_complete') === '1'
    if (returned) {
      url.searchParams.delete('stepup_complete')
      window.history.replaceState({}, '', url.toString())
    }
    const pending = readPendingStepUp(Date.now(), returned)
    const next = stepUpReturnAction(returned, pending)
    if (pending?.kind === 'settings_unlock') {
      if (next === 'finish_settings_unlock') {
        finishSettingsUnlock.mutate(pending)
      } else {
        // Back without finishing the MFA step (cancelled at Okta, or the tab was reopened): nothing was unlocked.
        clearPendingStepUp()
        toast({ title: 'Settings not unlocked', description: 'The MFA step was not completed. Nothing changed.', variant: 'error' })
        if (pending.reopen === 'updates') setActiveTab('updates')
        else if (pending.reopen === 'settings') openSettings('environments')
        setRestore(restoreFromUnlock(pending))
      }
      return
    }
    if (pending?.kind === 'evidence_package') {
      // 5.53.0: the MFA approval of an evidence package build. It is finished by the same save route as every approved change,
      // never mistaken for the Access Control save, and it never opens Settings. The Evidence package page gets the period and the
      // acknowledgement back, with the build (or the reason there is none).
      clearPendingStepUp()
      const base = { environmentId: pending.environmentId, period: pending.period, gapsAcknowledged: pending.gapsAcknowledged, framework: pending.framework }
      navigate({ tab: 'reports', reportsSubTab: 'evidence_package' })
      if (next === 'finish_evidence_package') {
        finishEvidencePackage.mutate(base)
      } else {
        setEvidenceResume(base)
        toast({ title: 'Evidence package not built', description: 'The MFA step was not completed, so nothing was built. Your choices are restored.', variant: 'error' })
      }
      return
    }
    if (pending?.kind === 'environment_change') {
      if (next === 'finish_environment_change') {
        finishEnvironmentChange.mutate(pending)
      } else {
        // Back without finishing the MFA step (cancelled at Okta, or the
        // tab was reopened): nothing changed on the server.
        clearPendingStepUp()
        if (pending.action === 'folder_builder.unlock') { if (pending.reopen === 'addons') openSettings('addons'); else setActiveTab('builder') }
        else setRestore(pending)
        toast({
          title: `${pending.label}: not applied`,
          description: pending.action === 'folder_builder.unlock'
            ? "The MFA approval wasn't completed, so nothing was unlocked."
            : "The MFA approval wasn't completed, so nothing changed. Your input is restored.",
          variant: 'error',
        })
      }
      return
    }
    if (next !== 'finish_access_control') {
      if (pending?.kind === 'access_control') clearPendingStepUp()  // never came back: nothing to finish
      return
    }
    clearPendingStepUp()
    finishStepUpMutation.mutate()
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [])

  // Reopen the screen a not-applied change came from: the Settings section (or the sync settings of one environment) it was made in.
  useEffect(() => {
    if (!restore) return
    if (restore.reopen === 'updates') { setActiveTab('updates'); setRestore(null); return }
    const target = settingsRouteForRestore(restore)
    openSettings(target.section as SettingsSectionId, target.env)
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, [restore])

  if (environmentsLoading) {
    return (
      <>
        <AnnouncementBanner />
        <div className="px-6 py-16 text-center text-sm text-text-faint">Loading…</div>
      </>
    )
  }

  if (!isConfigured) {
    return (
      <>
        <AnnouncementBanner />
        <div className="px-6 py-8">
          <div className="max-w-4xl mx-auto">
            <FirstRunSetup draft={restore?.action === 'environment.upsert' ? restore.environmentDraft : undefined} />
          </div>
          <Footer />
        </div>
      </>
    )
  }

  const generic = pageMeta({ tab: activeTab, reportsSubTab, updatesSubtitle: updatesHeader.subtitle })
  // Pages that draw their own header (they have actions in it): the Overview, the reports list, the Access Explorer, the Audit Log and Settings.
  const ownHeader = activeTab === 'overview' || activeTab === 'access' || activeTab === 'audit_log' || activeTab === 'settings' || activeTab === 'logs' || activeTab === 'activity' || activeTab === 'health'
    || (activeTab === 'reports' && (reportsSubTab === 'browse' || reportsSubTab === 'change_history'))
  const showGenericHeader = !ownHeader && !(activeTab === 'updates' && updatesHeader.fullPage)
  const notNow = () => navigate(canViewOverview ? { tab: 'overview' } : { tab: 'reports', reportsSubTab: 'browse' })

  return (
    <div className="flex flex-col h-dvh">
      <RegionBoundary region="announcement banner"><AnnouncementBanner /></RegionBoundary>
      {canAdmin && <RegionBoundary region="storage notice"><StorageNoticeDialog onOpenSettings={() => openSettings('storage')} /></RegionBoundary>}
      <RegionBoundary region="upgrade notice"><UpgradeNoticeBanner canAdmin={canAdmin} onOpenUpdates={() => setActiveTab('updates')} /></RegionBoundary>
      <TopBar onMenu={() => setDrawerOpen(o => !o)} onManageEnvironments={() => openSettings('environments')} />
      <RegionBoundary region="status bar"><DegradedBar /></RegionBoundary>
      <div className="flex flex-1 min-h-0">
        <SideNav
          activeTab={activeTab}
          onTabChange={setActiveTab}
          reportsSubTab={reportsSubTab}
          onReportsSubTabChange={setReportsSubTab}
          canAdmin={canAdmin}
          canViewOverview={canViewOverview}
          folderBuilder={!!addons?.addons['folder-builder']?.active}
          updateCount={canAdmin && upgradeNotice?.update_available ? 1 : 0}
          drawerOpen={drawerOpen}
          onDrawerClose={() => setDrawerOpen(false)}
        />

        <EnvironmentScope scopeKey={scopeKey}>
        <AccessModelProvider>
        <CommandMenuHost navigate={navigate} openSettings={s => openSettings(s)} canAdmin={canAdmin} isAdmin={!!whoami?.is_admin} canViewOverview={canViewOverview} />
        <main className="min-w-0 flex-1 overflow-y-auto px-3.5 py-4 min-[760px]:px-8 min-[760px]:py-7 flex flex-col gap-4 min-[760px]:gap-[22px]">
          {showGenericHeader && <PageHeader group={generic.group} title={generic.title} subtitle={generic.subtitle} />}

          <RegionBoundary region="shared environment notice"><SharedEnvironmentNotice /></RegionBoundary>

          {activeTab === 'overview' && canViewOverview && <OverviewPage afterHeader={<>{canAdmin && <HealthLine />}<SetupCard openSettings={openSettings} openUpdates={() => setActiveTab('updates')} /></>} onOpenReports={() => navigate({ tab: 'reports', reportsSubTab: 'browse' })}
            onOpenEvidencePackage={() => navigate({ tab: 'reports', reportsSubTab: 'evidence_package' })}
            onOpenOktaAdmins={() => navigate({ tab: 'reports', reportsSubTab: 'okta_admins' })} onOpenAccessUsers={() => navigate({ tab: 'access', accessSubTab: 'users' })}
            onOpenServiceAccounts={() => navigate({ tab: 'reports', reportsSubTab: 'service_accounts' })}
            onOpenUserLifecycle={day => navigate({ tab: 'reports', reportsSubTab: 'browse', reportKey: 'provisioning', criterion: null, reportRange: { from: day, to: day } })} />}
          {activeTab === 'reports' && reportsSubTab === 'browse' && (
            <ComplianceReports selectedReport={route.reportKey} initialRange={route.reportRange} onSelectReport={key => navigate({ tab: 'reports', reportsSubTab: 'browse', reportKey: key })}
              criterion={route.criterion} onCriterionChange={criterion => navigate({ tab: 'reports', reportsSubTab: 'browse', reportKey: null, criterion })}
              framework={route.framework ?? null} onFrameworkChange={framework => navigate({ tab: 'reports', reportsSubTab: 'browse', reportKey: null, criterion: null, framework: framework === 'soc2' ? null : framework })}
              onOpenEvidencePackage={() => navigate({ tab: 'reports', reportsSubTab: 'evidence_package' })} />
          )}
          {activeTab === 'reports' && reportsSubTab === 'groupings' && (
            <FrameworkGroupings framework={asFramework(route.framework)} initialRange={route.reportRange ?? null}
              onChange={(framework, range) => navigate({ tab: 'reports', reportsSubTab: 'groupings', framework: framework === 'soc2' ? null : framework, reportRange: range })}
              onOpenReport={key => navigate({ tab: 'reports', reportsSubTab: 'browse', reportKey: key })} onOpenSettings={canAdmin && environments?.active_id ? () => openSettings('environments', environments.active_id!) : undefined} />
          )}
          {activeTab === 'reports' && reportsSubTab === 'evidence_package' && (
            <EvidencePackage resume={evidenceResume} onResumeConsumed={() => setEvidenceResume(null)} />
          )}
          {activeTab === 'reports' && reportsSubTab === 'secrets_access' && <SecretsAccessDashboard />}
          {activeTab === 'reports' && reportsSubTab === 'service_accounts' && <ServiceAccountsDashboard />}
          {activeTab === 'reports' && reportsSubTab === 'okta_admins' && <OktaAdminsReport />}
          {activeTab === 'reports' && reportsSubTab === 'change_history' && <ChangeHistoryPage history={route.history} navigate={h => navigate({ tab: 'reports', reportsSubTab: 'change_history', history: h })} />}
          {activeTab === 'reports' && reportsSubTab === 'ad_changes' && <AdAccountChangesReport />}
          {activeTab === 'reports' && reportsSubTab === 'okta_apps' && <OktaAppsPoliciesReport />}
          {activeTab === 'reports' && reportsSubTab === 'cross_checks' && <CrossChecks />}
          {activeTab === 'access' && <AccessExplorer subTab={accessSubTab} onSubTabChange={setAccessSubTab} onOpenEnvironments={() => openSettings('environments')} canAdmin={canAdmin}
            usersStatuses={route.statuses} onUsersStatusesChange={statuses => navigate({ tab: 'access', accessSubTab: 'users', statuses })}
            mapRoute={route.map} onMapRouteChange={map => navigate({ tab: 'access', accessSubTab: 'map', map })}
            usersRoute={route.usersRoute} onUsersRouteChange={usersRoute => navigate({ tab: 'access', accessSubTab: 'users', usersRoute })} onHome={() => navigate({ tab: 'overview' })} />}
          {activeTab === 'builder' && <FolderBuilderRoute canAdmin={canAdmin} />}
          {activeTab === 'audit_log' && canAdmin && <AuditLogPage />}
          {activeTab === 'logs' && canAdmin && <ObsErrorBoundary page="Logs" bareHref="#/logs" bareLabel="Open Logs without filters" resetKey={JSON.stringify(route.obsQuery)}><LogsPage query={route.obsQuery} onQueryChange={q => navigate({ tab: 'logs', obsQuery: q })} /></ObsErrorBoundary>}
          {activeTab === 'activity' && canAdmin && <ObsErrorBoundary page="Activity" bareHref="#/activity" bareLabel="Open Activity without filters" resetKey={JSON.stringify(route.obsQuery)}><ActivityPage query={route.obsQuery} onQueryChange={q => navigate({ tab: 'activity', obsQuery: q })} /></ObsErrorBoundary>}
          {activeTab === 'health' && canAdmin && <ObsErrorBoundary page="System health" bareHref="#/overview" bareLabel="Go to the Overview"><HealthPage /></ObsErrorBoundary>}
          {activeTab === 'settings' && (
            <SettingsPage
              section={route.settingsSection}
              settingsEnv={route.settingsEnv}
              isAdmin={whoami?.is_admin}
              canAdmin={canAdmin}
              restore={restore}
              onRestoreDone={() => setRestore(null)}
              dataLocationNotice={whoami?.data_location_notice}
              onNotNow={notNow}
              navigateTo={openSettings}
            />
          )}
          {/* 5.53.0: Updates (and its signing-key page) open after the Settings unlock: MFA first behind the hosted login gate. */}
          {activeTab === 'updates' && canAdmin && (
            <SettingsGate area="updates" reopen="updates" what="Updates" onNotNow={() => navigate({ tab: 'overview' })}>
              <UpdatesPage onOpenKeys={() => setActiveTab('update_keys')} onHeader={setUpdatesHeader} />
            </SettingsGate>
          )}
          {activeTab === 'update_keys' && canAdmin && (
            <SettingsGate area="updates" reopen="updates" what="Updates" onNotNow={() => navigate({ tab: 'overview' })}>
              <UpdateKeysPage onBack={() => setActiveTab('updates')} />
            </SettingsGate>
          )}

          <Footer />
        </main>
        </AccessModelProvider>
        </EnvironmentScope>
      </div>
    </div>
  )
}
