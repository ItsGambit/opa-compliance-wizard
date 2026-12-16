import { useEffect, useState } from 'react'
import { Loader2, RefreshCw } from 'lucide-react'
import { useEnvironments, useSyncStatus } from '../api/hooks'
import { useAccessModel } from '../hooks/useAccessModel'
import { BootstrapProgressPanel } from './BootstrapProgressPanel'
import { GroupsTab } from './GroupsTab'
import { PoliciesTab } from './PoliciesTab'
import { ProjectsTab } from './ProjectsTab'
import { RelationshipsTab } from './RelationshipsTab'
import { ResourceGroupsTab } from './ResourceGroupsTab'
import { ResourcesTab } from './ResourcesTab'
import { UsersView } from './UsersView'
import { Segmented } from './ui/Segmented'
import { PageHeader } from './ui/PageHeader'
import { pageMeta } from '../utils/pageMeta'
import { ExportButtons } from './ExportButtons'
import { exportFileBase, useAccessExportLog } from '../hooks/useAccessExportLog'
import { accessModelExportSections } from '../utils/exportSections'
import { formatDateTimeZone } from '../utils/format'
import { ageText, formatDayYear, scanFreshness, staleBadgeText } from '../utils/refresh'
import { ScanStaleBanner } from './ScanStaleBanner'
import { StatusBadge } from './StatusBadge'
import { AccessMap } from './accessMap/AccessMap'
import type { MapRoute, UsersRoute } from '../utils/route'
import { ResourcePage } from './explorer/page/ResourcePage'
import type { MapNode } from '../types/accessMap'
import { setMapHandoff } from '../utils/mapHandoff'

// Exported so App.tsx / SideNav can render these as sidebar sub-nav items
// (this used to be an internal tab bar rendered inside this component --
// moved to the sidebar per the Okta-console-style redesign, see the
// "splendid-floating-moth" plan).
export const ACCESS_SUB_TABS = [
  { value: 'map', label: 'Access map' },   // 5.62.0: the default tab; the other tabs' whole-model load waits until one of them is opened
  { value: 'resource_groups', label: 'Resource Groups' },
  { value: 'projects', label: 'Projects' },
  { value: 'resources', label: 'Resources' },
  { value: 'policies', label: 'Policies' },
  { value: 'relationships', label: 'Relationships' },
  { value: 'users', label: 'Users' },
  { value: 'groups', label: 'Groups' },
]

interface Props {
  subTab: string
  /** 5.56.0: the view switch moved from the sidebar to the top of this page. */
  onSubTabChange: (value: string) => void
  /** Opens Settings > Environments (a refused service key is fixed there). */
  onOpenEnvironments?: () => void
  /** The Audit Log is for administrators: the stale banner links to it only for them. */
  canAdmin?: boolean
  /** 5.57.0: the Users status chips in force (the hash query `?status=`), and how to change them. Optional: the view also works on its own. */
  usersStatuses?: string[]
  onUsersStatusesChange?: (statuses: string[]) => void
  /** 5.62.0: the Access map's start, direction and date (the hash query), and how to change them. */
  mapRoute?: MapRoute
  onMapRouteChange?: (r: MapRoute) => void
  /** 5.70.0: the person (and the resource, as a full page) the hash names, and how to change it. */
  usersRoute?: UsersRoute
  onUsersRouteChange?: (r: UsersRoute | undefined) => void
  onHome?: () => void
}

const TAB_FOR_NODE: Record<MapNode['kind'], string> = { user: 'users', okta_group: 'groups', group: 'groups', policy: 'policies', resource: 'resources' }

const ASOF_HELP_ID = 'access-explorer-asof-help'

/** A clock that ticks once a minute, so "6 h ago" stays true while the page is open. */
function useMinuteClock(): number {
  const [now, setNow] = useState(() => Date.now())
  useEffect(() => {
    const id = setInterval(() => setNow(Date.now()), 60_000)
    return () => clearInterval(id)
  }, [])
  return now
}

export function AccessExplorer({ subTab, onSubTabChange, onOpenEnvironments, canAdmin, usersStatuses, onUsersStatusesChange, mapRoute, onMapRouteChange, usersRoute, onUsersRouteChange, onHome }: Props) {
  // UI-10: model + job live in AccessModelProvider (survives page switches). 5.51.0: the model is the stored OPA scan.
  const { job, model: displayedModel, meta, loading, loadError, ensureLoaded, refresh, stop, updateModel } = useAccessModel()
  const { data: environments } = useEnvironments()
  const envName = environments?.environments.find(e => e.id === environments.active_id)?.name ?? environments?.active ?? null
  const { data: syncStatus } = useSyncStatus(environments?.active ?? undefined)
  const logExport = useAccessExportLog('all')
  const now = useMinuteClock()

  // 5.62.0: opening the Access Explorer no longer downloads the whole model; the map reads the archive one node at a time.
  // 5.70.0: a resource page reads the stored scan itself and never starts one, so it does not ask the provider to load (or scan).
  const pageRoute = subTab === 'users' && !!usersRoute?.resourceRef && !!usersRoute.env
  useEffect(() => { if (subTab !== 'map' && !pageRoute) ensureLoaded() }, [ensureLoaded, subTab, pageRoute])

  // A refresh is in progress only while the job is actually starting or
  // running -- a FAILED refresh used to keep "Refreshing…" (and a disabled
  // button) on screen until the bottom panel's Retry was found.
  const isRefreshing = displayedModel !== null && (job.phase === 'starting' || job.phase === 'running')
  const refreshFailed = displayedModel !== null && job.phase === 'error'
  // The failed-refresh panel can be dismissed (the previous data stays);
  // any new job phase brings it back.
  const [dismissedFailure, setDismissedFailure] = useState(false)
  useEffect(() => { setDismissedFailure(false) }, [job.phase])

  const meta_ = pageMeta({ tab: 'access', reportsSubTab: 'browse' })
  if (pageRoute && usersRoute?.resourceRef && usersRoute.env) {
    const person = usersRoute.userId
    return (
      <div className="flex flex-col gap-4 min-w-0 max-w-full overflow-x-clip">
        <ResourcePage route={{ ...usersRoute, resourceRef: usersRoute.resourceRef, env: usersRoute.env }} heldModel={displayedModel} builtAt={meta?.built_at ?? null}
          onBackToPerson={() => onUsersRouteChange?.({ userId: person, resourceRef: null, env: null })}
          onHome={() => onHome?.()}
          onOpenResource={ref => onUsersRouteChange?.({ userId: person, resourceRef: ref, env: usersRoute.env })} />
      </div>
    )
  }
  if (subTab === 'map') {
    const { data: env } = { data: environments }
    return (
      <div className="flex flex-col gap-4 min-w-0 max-w-full overflow-x-clip">
        <PageHeader group={meta_.group} title={meta_.title} subtitle={meta_.subtitle} inlineSubtitle />
        <div className="flex flex-wrap items-center justify-between gap-3">
          <Segmented label="View" value={subTab} onChange={onSubTabChange} options={ACCESS_SUB_TABS.map(t => ({ value: t.value, label: t.label }))} />
        </div>
        {env?.active
          ? <AccessMap environment={env.active} route={mapRoute ?? { start: null, dir: 'out', asOf: null }} onRoute={r => onMapRouteChange?.(r)} onOpenTab={n => { setMapHandoff({ kind: n.kind, id: n.id, name: n.label }); onSubTabChange(TAB_FOR_NODE[n.kind]) }} />
          : <div className="card p-4 text-sm text-text-dim">No active environment. Pick one in the top bar.</div>}
      </div>
    )
  }
  if (!displayedModel) {
    if (loading) return <div className="flex flex-col gap-4 min-w-0 max-w-full overflow-x-clip"><PageHeader group={meta_.group} title={meta_.title} subtitle={meta_.subtitle} inlineSubtitle /><div className="flex flex-wrap items-center justify-between gap-3"><Segmented label="View" value={subTab} onChange={onSubTabChange} options={ACCESS_SUB_TABS.map(t => ({ value: t.value, label: t.label }))} /></div><div className="card p-6 text-sm text-text-dim text-center" role="status">Opening the stored OPA scan…</div></div>
    return (
      <div className="flex flex-col gap-4 min-w-0 max-w-full overflow-x-clip">
      <PageHeader group={meta_.group} title={meta_.title} subtitle={meta_.subtitle} inlineSubtitle />
      <div className="flex flex-wrap items-center justify-between gap-3"><Segmented label="View" value={subTab} onChange={onSubTabChange} options={ACCESS_SUB_TABS.map(t => ({ value: t.value, label: t.label }))} /></div>
      <BootstrapProgressPanel
        phase={loadError ? 'error' : job.phase}
        stepDefs={job.stepDefs}
        events={job.events}
        error={loadError ?? job.error}
        onRetry={refresh}
        variant="fullpage"
      />
      </div>
    )
  }

  const builtAt = meta?.built_at ?? null
  const stale = builtAt ? staleBadgeText(builtAt, now) : null
  const freshness = builtAt ? scanFreshness(builtAt, now) : 'unknown'

  const unreadable = (displayedModel.warnings ?? []).filter(w => (w as { status?: unknown }).status !== 'redacted')
  const hiddenValues = (displayedModel.warnings ?? []).filter(w => (w as { status?: unknown }).status === 'redacted')
  const scheduledOpa = syncStatus?.sync_state?.last_refresh?.scheduled?.parts?.opa
  const scheduledAt = syncStatus?.sync_state?.last_refresh?.scheduled?.finished_at
  const scheduledNote = scheduledOpa && scheduledOpa.state !== 'ok'
    ? ` The scheduled refresh on ${formatDayYear(scheduledAt)} did not finish its OPA part (${(scheduledOpa.message ?? 'it did not complete').split('. ')[0].replace(/\.$/, '')}).` : ''

  return (
    <div className="flex flex-col gap-4 min-w-0 max-w-full overflow-x-clip">
      {stale && builtAt && !isRefreshing && (
        <ScanStaleBanner builtAt={builtAt} now={now} extra={scheduledNote} subject="Policies, groups and memberships" onRefresh={refresh} auditLink={canAdmin} />
      )}
      <PageHeader
        group={meta_.group}
        title={meta_.title}
        subtitle={meta_.subtitle}
        actions={<ExportButtons sections={accessModelExportSections(displayedModel)} filenameBase={exportFileBase('access-explorer-all', null, false)} onExport={format => logExport({ format, subjectId: null, filtered: false, rows: displayedModel.policies.length })} verbose />}
        primary={
          <button type="button" className="btn-secondary shrink-0 max-[560px]:w-full max-[560px]:justify-center" aria-disabled={isRefreshing} aria-describedby={ASOF_HELP_ID} onClick={() => { if (!isRefreshing) refresh() }}>
            {isRefreshing ? <Loader2 size={14} aria-hidden="true" className="animate-spin" /> : <RefreshCw size={14} aria-hidden="true" />}
            {isRefreshing ? 'Refreshing…' : 'Refresh OPA scan'}
          </button>
        }
      />
      <div className="flex flex-wrap items-center justify-between gap-3">
        <Segmented label="View" value={subTab} onChange={onSubTabChange} options={ACCESS_SUB_TABS.map(t => ({ value: t.value, label: t.label }))} />
        <span className="inline-flex flex-wrap items-center gap-2 rounded-[var(--radius)] border border-border bg-bg-card px-2.5 py-1.5 text-xs text-text-dim" aria-describedby={ASOF_HELP_ID}>
          {builtAt ? (
            <>
              <span className="text-text-faint">{isRefreshing ? 'Showing the OPA scan' : 'OPA scan'}{envName ? ` of ${envName}` : ''} as of</span> {formatDateTimeZone(builtAt)}
              <span className="text-text-faint">·</span> {ageText(builtAt, now)}
              {isRefreshing ? <StatusBadge label="Refreshing…" variant="exists" />
                : stale ? <StatusBadge label={stale} variant={freshness === 'very_stale' ? 'error' : 'warn'} />
                : <StatusBadge label="Current" variant="active" />}
              {meta?.modified_at && <StatusBadge label="Edited since the scan" variant="neutral" />}
            </>
          ) : <span>OPA scan</span>}
        </span>
        <span id={ASOF_HELP_ID} className="sr-only">Policies, groups and resources are read from the stored scan. Refresh OPA scan reads OPA again.</span>
      </div>
      {unreadable.length > 0 && (
        <div className="card p-3 border-warn/40 text-xs text-warn flex flex-col gap-1" role="status">
          <div className="font-medium">Some sections are incomplete — this service key could not read them, so they are shown empty:</div>
          {unreadable.map((w, i) => (
            <div key={`${i}:${w.section}`}>{w.message}</div>
          ))}
        </div>
      )}
      {hiddenValues.length > 0 && (
        <div className="card p-3 text-xs text-text-dim" role="status">{hiddenValues.map(w => w.message).join(' ')}</div>
      )}

      {subTab === 'resource_groups' && <ResourceGroupsTab model={displayedModel} />}
      {subTab === 'projects' && <ProjectsTab model={displayedModel} />}
      {subTab === 'resources' && <ResourcesTab model={displayedModel} />}
      {subTab === 'policies' && <PoliciesTab model={displayedModel} />}
      {subTab === 'relationships' && <RelationshipsTab model={displayedModel} />}
      {subTab === 'users' && (
        <UsersView
          model={displayedModel}
          statuses={usersStatuses}
          onStatusesChange={onUsersStatusesChange}
          builtAt={builtAt}
          routeUserId={usersRoute?.userId}
          onUserChange={id => onUsersRouteChange?.({ userId: id, resourceRef: null, env: null })}
          onUserGroupRemoved={(userId, groupId) =>
            updateModel(prev => ({
              ...prev,
              users: prev.users.map(u => (u.id === userId ? { ...u, groups: u.groups.filter(g => g.id !== groupId) } : u)),
            }))
          }
        />
      )}
      {subTab === 'groups' && <GroupsTab model={displayedModel} />}

      {builtAt && subTab !== 'users' && (  // the Users view says it in its detail card
        <p className="text-xs text-muted m-0">
          Policy grants come from the stored OPA scan ({formatDateTimeZone(builtAt)}). "Last accessed" and "Resource evidence" come from the synced System Log archive, and from the live System Log only when you use the check button; they are not part of the scan.
        </p>
      )}

      {(isRefreshing || (refreshFailed && !dismissedFailure)) && (
        <BootstrapProgressPanel
          phase={job.phase}
          stepDefs={job.stepDefs}
          events={job.events}
          error={job.error}
          onRetry={refresh}
          onDismiss={() => setDismissedFailure(true)}
          previousBuiltAt={builtAt}
          failureState={job.failureState}
          auditLine={job.auditLine}
          onStop={stop}
          onOpenEnvironments={onOpenEnvironments}
          variant="bottom"
        />
      )}
    </div>
  )
}
