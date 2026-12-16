import { useCallback, useEffect, useMemo, useRef, useState } from 'react'
import { peekMapHandoff } from '../utils/mapHandoff'
import { useEnvironments, useLiveAccessCheck, useUserResourceAccess } from '../api/hooks'
import type { AccessModel, ResourceAccessInfo, ResourceAccessResponse } from '../types'
import { coverageNote } from '../utils/accessEvidence'
import { aggregateResources, tally, trackedRequests, type AccessLookup, type AccessResource } from '../utils/accessResources'
import { policiesUsingGroup, rulesGrantedToGroupIds } from '../utils/policy'
import { ExplorerLayout } from './explorer/ExplorerLayout'
import { useExplorerLayout } from './explorer/explorerContext'
import { FreshnessStrip } from './explorer/FreshnessStrip'
import { ExportButtons } from './ExportButtons'
import { useAccessExportLog } from '../hooks/useAccessExportLog'
import { personAccessSections, personExportBase } from '../utils/personAccessExport'
import { ResourceExportButtons } from './explorer/ResourceExportButtons'
import { PersonRailBar } from './explorer/PersonRailBar'
import { ResourceDrawer } from './explorer/ResourceDrawer'
import { ResourceInspector } from './explorer/ResourceInspector'
import { UserPoliciesTab } from './explorer/UserPoliciesTab'
import { rowButtonId, sectionHeaderId } from './explorer/useSectionState'
import type { RowSelection } from './explorer/ExplorerRows'
import { activitySentence, archiveNote } from '../utils/accessEvidence'
import { scanFreshness } from '../utils/refresh'
import { GrantsMain } from './explorer/GrantsMain'
import { GroupRemoveSlot } from './GroupRemoveSlot'
import { LiveCheck } from './explorer/LiveCheck'
import { UserDetail } from './explorer/UserDetail'
import { UserRail } from './explorer/UserRail'
import { useGrantsExplorer } from './explorer/useGrantsExplorer'

/** Okta lifecycle flags per OPA user id (cross-check C1), from the newest lookup; absent when none has been run. */
export interface OktaUserFlags {
  capturedAt: string | null
  users: Record<string, { okta_state: string | null; flag: 'inactive' | 'absent' | 'unknown' | null }>
}

interface Props {
  model: AccessModel
  okta?: OktaUserFlags
  /** Lets this tab remove a group from a user's own `groups` in the
   * already-loaded model, without forcing the ~30s+ full re-bootstrap
   * Access Explorer otherwise only does on an explicit Refresh click --
   * we already know the outcome of a successful removal locally. */
  onUserGroupRemoved: (userId: string, groupId: string) => void
  /** 5.57.0: the status chips in force and how to change them (the hash query); local state when not given. */
  statuses?: string[]
  onStatusesChange?: (statuses: string[]) => void
  /** 5.70.0: when the stored scan was read, for the freshness strip. */
  builtAt?: string | null
  /** 5.70.0: the person a link names (`#/access/users/<id>`), and how to change it; local state when not given. */
  routeUserId?: string
  onUserChange?: (userId: string) => void
}

export function UsersTab({ model, okta, onUserGroupRemoved, statuses: statusesProp, onStatusesChange, builtAt, routeUserId, onUserChange }: Props) {
  const [localStatuses, setLocalStatuses] = useState<string[]>([])
  const statuses = statusesProp ?? localStatuses
  const setStatuses = (s: string[]) => { if (onStatusesChange) onStatusesChange(s); else setLocalStatuses(s) }
  const [localUserId, setLocalUserId] = useState<string | undefined>(() => { const h = peekMapHandoff('user'); return h && model.users.some(u => u.id === h.id) ? h.id : undefined })
  const userId = routeUserId && model.users.some(u => u.id === routeUserId) ? routeUserId : localUserId
  const setUserId = (id: string) => { setLocalUserId(id); onUserChange?.(id) }
  const [tab, setTab] = useState<'resources' | 'policies'>('resources')
  const { data: environments } = useEnvironments()
  const activeEnv = environments?.environments.find(e => e.id === environments.active_id) ?? environments?.environments.find(e => e.name === environments.active) ?? null
  // One stable "now" per screen so relative times do not shift while reading.
  const [now] = useState(() => Date.now())
  const user = model.users.find(u => u.id === userId)
  const isServiceAccount = user?.user_type === 'service'

  const flags = useMemo(() => (okta ? Object.fromEntries(Object.entries(okta.users).map(([id, u]) => [id, u.flag])) : undefined), [okta])

  // "Privileged": the same rule as the Overview's "people with privileged OPA roles" (the server's is_powerful_opa_role and opa_role_index):
  // a member of a group that carries a role named pam_admin, resource_admin or ending in "admin" (compared in lower case), or of a group
  // a resource group names as a delegated resource admin group.
  const privilegedIds = useMemo(() => {
    const adminGroups = new Set(model.groups.filter(g => !g.deleted_at && (g.roles ?? []).some(r => typeof r === 'string' && /admin$/.test(r.trim().toLowerCase()))).map(g => g.id))
    for (const rg of model.resource_groups ?? []) for (const g of rg.delegated_resource_admin_groups ?? []) if (g?.id) adminGroups.add(g.id)
    return new Set(model.users.filter(u => u.groups.some(g => adminGroups.has(g.id))).map(u => u.id))
  }, [model.groups, model.users, model.resource_groups])

  const oktaFlag = user ? okta?.users[user.id]?.flag ?? null : null
  const groupIds = useMemo(() => new Set(user?.groups.map(g => g.id) ?? []), [user])
  const grants = useMemo(() => (user ? rulesGrantedToGroupIds(model.policies, groupIds) : []), [model.policies, groupIds, user])
  const resources = useMemo(
    () => aggregateResources(grants, { groupsFor: policy => policy.principals.user_groups.filter(g => groupIds.has(g.id)), personId: user?.id }),
    [grants, groupIds, user?.id]
  )

  // Only resource_kinds with a verified, working System Log mapping (see
  // create_secret_folders.py's RESOURCE_ACCESS_EVENT_TYPES) are queried
  // here; everything else is left out entirely. secret_folder grants have
  // no event of their own, but expand to their child_secrets -- queried
  // here as plain "secret" resources. SaaS/Okta account kinds are queried
  // by access_tracking_id (their OPA-internal id), not the displayed id --
  // see that field's comment in types/index.ts.
  const trackedResources = useMemo(() => trackedRequests(resources), [resources])

  // A service account (e.g. this dashboard's own) has no Okta identity/
  // email, so the System Log actor lookup behind this can never resolve --
  // skip firing a request known to fail rather than surface an error for
  // something that was never going to work.
  const accessQuery = useUserResourceAccess(user?.id, trackedResources, !isServiceAccount)
  const { data: storedAccess, isError: accessIsError, error: accessError, refetch: refetchAccess, isFetching: accessFetching, dataUpdatedAt } = accessQuery
  // 5.66.0: the answer above is the archive as of its last sync (no Okta call). "Check since last sync" runs one live top-up for this
  // person and its answer replaces the stored one on screen until the person, the resources or the stored answer change.
  const liveCheck = useLiveAccessCheck()
  const [live, setLive] = useState<{ userId: string; key: string; response: ResourceAccessResponse; at: string } | null>(null)
  const [liveError, setLiveError] = useState<string | null>(null)
  useEffect(() => { setLive(null); setLiveError(null) }, [user?.id, trackedResources, dataUpdatedAt])
  const trackedKey = trackedResources.map(r => `${r.resource_kind}:${r.resource_id}`).sort().join(',')
  const liveHere = live && live.userId === user?.id && live.key === trackedKey ? live : null   // a live answer is only shown for the person and resources it was asked about
  const accessResponse = liveHere ? liveHere.response : storedAccess
  const accessResults = accessResponse?.results
  const runLiveCheck = () => {
    if (!user) return
    const userId = user.id
    setLiveError(null)
    liveCheck.mutate({ userId, resources: trackedResources }, {
      onSuccess: response => setLive({ userId, key: trackedKey, response, at: new Date().toISOString() }),
      onError: err => setLiveError(err instanceof Error ? err.message : String(err)),
    })
  }
  // UI-12: undefined for a service account (no lookup runs, so no
  // "Last accessed" section), and an explicit error state when it failed.
  const accessLookup = useMemo<AccessLookup | undefined>(() => {
    if (isServiceAccount || !user) return undefined
    if (accessIsError) {
      return { status: 'error', message: accessError instanceof Error ? accessError.message : String(accessError), onRetry: () => { void refetchAccess() }, retrying: accessFetching }
    }
    // A user with nothing trackable sends no request at all (so no data ever
    // arrives): that is an empty, finished lookup, not a pending one. Without
    // this the usage filters stayed disabled for such a user.
    if (trackedResources.length === 0) return { status: 'ready', byId: new Map<string, ResourceAccessInfo>() }
    if (!accessResults) return { status: 'loading' }
    return { status: 'ready', byId: new Map<string, ResourceAccessInfo>(Object.entries(accessResults)) }
  }, [isServiceAccount, user, accessIsError, accessError, refetchAccess, accessFetching, accessResults, trackedResources])
  const supportedInfos = accessResults ? Object.values(accessResults).filter(i => i.supported) : []
  const nothingRead = supportedInfos.length > 0 && supportedInfos.every(i => i.source === 'none')
  const unreadNote = nothingRead ? `Activity not read yet. ${archiveNote(supportedInfos[0]) ?? 'No Okta lookup is stored, so use cannot be matched in the archive.'}` : undefined
  const liveControl = <LiveCheck checking={liveCheck.isPending} error={liveError} checkedAt={liveHere ? liveHere.at : null} onCheck={runLiveCheck} mode={nothingRead ? 'full' : 'since'} />
  const haveActivity = !!accessResults && trackedResources.length > 0
  const strip = (
    <FreshnessStrip scanShownAbove builtAt={builtAt ?? null} environmentName={activeEnv?.name ?? null} freshness={builtAt ? scanFreshness(builtAt, now) : 'unknown'}
      summary={haveActivity ? (nothingRead ? unreadNote : activitySentence(Object.values(accessResults), liveHere ? liveHere.at : null)) : undefined}
      control={haveActivity ? liveControl : undefined}
      sources={haveActivity && !nothingRead ? coverageNote(Object.values(accessResults), now) : undefined}
      serviceNote={isServiceAccount ? 'Last used does not apply to a service account.' : undefined} />
  )

  const ex = useGrantsExplorer({ resources, lookup: accessLookup, resetKey: user?.id ?? '' })

  // Group removal is a Folder Builder add-on feature: the control (and the change behind it) is only there while the add-on is on.
  const removeControl = (group: { id: string; name: string }, label: string) => {
    if (!user) return null
    return (
      <GroupRemoveSlot
        groupId={group.id}
        groupName={group.name}
        userName={user.name}
        label={label}
        otherPolicyCount={policiesUsingGroup(model.policies, group.id).length - 1}
        onRemoved={groupId => onUserGroupRemoved(user.id, groupId)}
      />
    )
  }

  // Groups that actually back a policy the user gets access through are the
  // ones removal means something for (same rule as before: the old chips
  // only appeared next to a granting policy).
  const grantingGroupIds = useMemo(() => {
    const ids = new Set<string>()
    for (const { policy } of grants) for (const g of policy.principals.user_groups) if (groupIds.has(g.id)) ids.add(g.id)
    return ids
  }, [grants, groupIds])

  const logExport = useAccessExportLog('users')
  const personSections = useMemo(() => (user ? personAccessSections({
    person: user, model, resources: ex.visible.map(v => v.resource), environmentName: activeEnv?.name ?? null, builtAt: builtAt ?? null,
    filterLine: ex.filtering ? `Filtered: ${ex.visible.length} of ${ex.total} rows` : undefined,
  }) : []), [user, model, ex.visible, ex.filtering, ex.total, activeEnv?.name, builtAt])
  const personActions = user ? (
    <div role="group" aria-label="Export this person's ways in" className="flex items-center gap-2 flex-wrap">
      <span className="text-xs text-text-dim">Export this person's ways in</span>
    <ExportButtons sections={personSections} filenameBase={personExportBase(user.id, builtAt ?? null, ex.filtering)}
      onExport={format => logExport({ format, subjectId: user.id, filtered: ex.filtering, rows: personSections[1]?.rows.length ?? 0 })} />
    </div>
  ) : null
  const policyCounts = useMemo(() => {
    const byId = new Map<string, boolean>()
    for (const { policy } of grants) byId.set(policy.id, policy.active !== false)
    return { total: byId.size, inEffect: [...byId.values()].filter(Boolean).length }
  }, [grants])
  const namedCount = useMemo(() => tally(resources).named, [resources])
  const userList = (close?: () => void) => (
    <UserRail users={model.users} flags={flags} privilegedIds={privilegedIds} statuses={statuses} onStatusesChange={setStatuses} selectedId={userId} onSelect={id => { setUserId(id); close?.() }} />
  )
  const rail = (
    <>
      {userList()}
    </>
  )
  const railBar = <PersonRailBar personName={user ? (user.details?.full_name || user.name) : null} userCount={model.users.length}>{close => userList(close)}</PersonRailBar>
  const groupAction = (g: { id: string; name: string }) => (grantingGroupIds.has(g.id) ? removeControl(g, 'Remove') : null)

  return (
    <ExplorerLayout rail={rail} railBar={railBar} railLabel="Choose a person and filter the list" wideMin={900} railWidth="264px">
      {!user ? (
        routeUserId && !model.users.some(u => u.id === routeUserId)
          ? <p className="xp-note" role="status">This person is not in the latest scan. Choose a person in the list.</p>
          : <p className="xp-note">Select a user to see everything they have access to through their groups.</p>
      ) : (
        <div className="flex flex-col gap-4" key={user.id}>
          <UserDetail user={user} model={model} grants={grants} groupIds={groupIds} namedResources={user.groups_error ? null : namedCount} renderGroupAction={groupAction} actions={personActions}
            okta={okta ? { state: okta.users[user.id]?.okta_state ?? null, flag: oktaFlag, capturedAt: okta.capturedAt } : undefined} />
          {strip}
          <PersonTabs tab={tab} onTab={setTab} resourcesCount={user.groups_error ? null : namedCount} policies={policyCounts} />
          {tab === 'policies' ? (
            <div role="tabpanel" id="xp-panel-policies" aria-labelledby="xp-tab-policies"><UserPoliciesTab user={user} model={model} grants={grants} groupIds={groupIds} /></div>
          ) : (
            <div role="tabpanel" id="xp-panel-resources" aria-labelledby="xp-tab-resources" className="flex flex-col gap-4">
              <ResourcesPane ex={ex} now={now} user={user} resources={resources} lookup={accessLookup} environmentId={activeEnv?.id ?? null} envName={activeEnv?.name ?? null} model={model} builtAt={builtAt ?? null}
                renderGroupAction={g => removeControl(g, 'Remove from group')}
                emptyMessage={user.groups_error ? 'Groups could not be read for this user, so it is not known what they can access.' : "No policy grants access via this user's groups."} />
            </div>
          )}
        </div>
      )}
    </ExplorerLayout>
  )
}

function PersonTabs({ tab, onTab, resourcesCount, policies }: { tab: 'resources' | 'policies'; onTab: (t: 'resources' | 'policies') => void; resourcesCount: number | null; policies: { total: number; inEffect: number } }) {
  const order = ['resources', 'policies'] as const
  const label = { resources: 'Access by resource', policies: 'Policies' }
  const count = { resources: resourcesCount === null ? 'unknown' : `${resourcesCount} named`, policies: `${policies.total} · ${policies.inEffect} in effect` }
  return (
    <div role="tablist" aria-label="What to show for this person" className="xp-tabs"
      onKeyDown={e => {
        const at = order.indexOf(tab)
        const next = e.key === 'ArrowRight' ? order[(at + 1) % 2] : e.key === 'ArrowLeft' ? order[(at + 1) % 2] : e.key === 'Home' ? order[0] : e.key === 'End' ? order[1] : null
        if (!next) return
        e.preventDefault(); onTab(next); document.getElementById(`xp-tab-${next}`)?.focus()
      }}>
      {order.map(t => <button key={t} id={`xp-tab-${t}`} type="button" role="tab" aria-selected={tab === t} aria-controls={`xp-panel-${t}`} tabIndex={tab === t ? 0 : -1} onClick={() => onTab(t)}>{label[t]} <span className="xp-tab-count">{count[t]}</span></button>)}
    </div>
  )
}

interface PaneProps {
  ex: ReturnType<typeof useGrantsExplorer>
  now: number
  user: AccessModel['users'][number]
  resources: AccessResource[]
  lookup?: AccessLookup
  environmentId: string | null
  envName: string | null
  model: AccessModel
  builtAt: string | null
  renderGroupAction: (g: { id: string; name: string }) => React.ReactNode
  emptyMessage: string
}

/** The list with its details: an inspector beside it at >= 900 px, a drawer below. Selecting a row never moves focus away from the list. */
function ResourcesPane({ ex, now, user, resources, lookup, environmentId, envName, model, builtAt, renderGroupAction, emptyMessage }: PaneProps) {
  const { detailMode } = useExplorerLayout()
  const [selectedId, setSelectedId] = useState<string | null>(null)
  const [drawerOpen, setDrawerOpen] = useState(false)
  const [focusSignal, setFocusSignal] = useState(0)
  const opener = useRef<string | null>(null)
  const flat = useMemo(() => ex.visibleSections.flatMap(s => s.visible.map(v => ({ id: `${s.id}:${v.resource.key}`, sectionId: s.id, resource: v.resource }))), [ex.visibleSections])
  const byId = useMemo(() => new Map<string, AccessResource>(resources.map(r => [`${r.typeId}:${r.key}`, r])), [resources])
  const selected = selectedId ? byId.get(selectedId) ?? null : null
  const index = flat.findIndex(r => r.id === selectedId)
  const hidden = !!selected && index < 0
  const personName = user.details?.full_name || user.name
  const select = useCallback((id: string) => { opener.current = id; setSelectedId(id); if (detailMode === 'drawer') setDrawerOpen(true) }, [detailMode])
  const closeDrawer = () => {
    setDrawerOpen(false)
    const id = opener.current
    // focus goes back to the row that opened the drawer, or to its section's heading when a filter has hidden it
    window.setTimeout(() => {
      const row = id ? document.getElementById(rowButtonId(id)) : null
      if (row) { row.focus(); return }
      const sectionId = id ? id.split(':')[0] : null
      if (sectionId) document.getElementById(sectionHeaderId(sectionId))?.focus()
    }, 0)
  }
  useEffect(() => { if (detailMode === 'inspector') setDrawerOpen(false) }, [detailMode])
  const selection: RowSelection = {
    selectedId, onSelect: id => select(id),
    onGoToDetails: detailMode === 'inspector' ? () => setFocusSignal(n => n + 1) : undefined,
  }
  const statusRow = flat[index]
  const common = { personName, lookup, now, renderGroupAction }
  const exportSlot = selected && model ? <ResourceExportButtons person={user} model={model} resource={selected} envId={environmentId} envName={envName} builtAt={builtAt} /> : null
  return (
    <div className="xp-split" data-detail={detailMode}>
      <div className="xp-list-pane">
        <GrantsMain ex={ex} now={now} searchLabel="Search this user's access" selection={selection} renderDetail={() => null} emptyMessage={emptyMessage} />
      </div>
      {detailMode === 'inspector' && (
        <ResourceInspector resource={selected} personId={user.id} environmentId={environmentId} hidden={hidden} focusSignal={focusSignal} exportSlot={exportSlot} {...common} />
      )}
      {detailMode === 'drawer' && drawerOpen && selected && statusRow && (
        <ResourceDrawer resource={selected} personId={user.id} environmentId={environmentId} exportSlot={exportSlot} {...common}
          neighbours={{ prev: flat[index - 1]?.resource ?? null, next: flat[index + 1]?.resource ?? null, index, total: flat.length }}
          onPrev={() => { const p = flat[index - 1]; if (p) { opener.current = p.id; setSelectedId(p.id) } }} onNext={() => { const n = flat[index + 1]; if (n) { opener.current = n.id; setSelectedId(n.id) } }}
          onClose={closeDrawer} />
      )}
    </div>
  )
}
