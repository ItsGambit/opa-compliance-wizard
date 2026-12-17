import { useInfiniteQuery, useMutation, useQuery } from '@tanstack/react-query'
import { fetchChangeHistory, fetchChangeHistoryDiff, fetchChangeHistoryObject, fetchChangeHistoryStatus } from './client'
import type { HistoryFeed, HistoryQuery } from '../types/changeHistory'
import { fetchAlertSettings, fetchAppStatus, fetchLogSettings, fetchSystemHealth, fetchWhatsNew } from './observability'
import { ApiError } from './client'
import { busyRetryDelay, shouldRetryBusy } from './queryClient'
import { pollStreak, retryDelayMs } from '../utils/upgradeOutage'
import { STATUS_POLL_SECONDS } from '../types/observability'
import type { AuditLogEntry, OktaEntity } from '../types'
import {
  fetchAccessControl,
  fetchAddons,
  fetchAdConnectionDiscoveryConfig,
  fetchBanner,
  fetchCsvFiles,
  fetchEnvironments,
  fetchGroups,
  fetchProjects,
  fetchFrameworks,
  fetchGroupings,
  fetchReportDefs,
  fetchReportSheet,
  fetchResourceGroupSecurityPolicies,
  fetchResourceGroups,
  fetchResourceHistory,
  fetchSecretsAccessReport,
  fetchServiceAccount,
  fetchServiceAccountsReport,
  fetchSettingsEnvironments,
  fetchSettingsStatus,
  fetchSharedPermissions,
  fetchSyncStatus,
  fetchAuditLog,
  fetchConfigSnapshotDiff,
  fetchConfigSnapshots,
  fetchCrossChecks,
  fetchOktaAdminsReport,
  fetchAdAccountChanges,
  fetchOktaAppsPolicies,
  fetchOktaLinks,
  fetchOktaPolicyDetail,
  searchOktaEntities,
  fetchOverview,
  fetchPeopleList,
  fetchUpgradeNotice,
  fetchServerHealth,
  fetchUpgradeStatus,
  isSettingsLockedError,
  fetchUserResourceAccess,
  fetchVersion,
  fetchWhoami,
  fetchWorkloadRoles,
  runReport,
} from './client'

export function useEnvironments() {
  return useQuery({
    queryKey: ['environments'],
    queryFn: fetchEnvironments,
    // The server session (and so the active environment) is per user, not
    // per tab: another tab's Activate changes it here too. Refetching this
    // cheap list on focus is what lets App notice and reset the tenant
    // scope (UI-05) -- an exception to the app-wide no-focus-refetch rule.
    refetchOnWindowFocus: true,
    staleTime: 0,
  })
}

/** 5.53.0: the environment list WITH its configuration (OPA domain, team, key id, Okta URL, sync schedule). Server-side it needs
 * the Settings unlock, so it is only asked for from inside an unlocked Settings screen. */
export function useSettingsEnvironments(enabled = true) {
  return useQuery({
    queryKey: ['settings_environments'],
    queryFn: fetchSettingsEnvironments,
    enabled,
    refetchOnWindowFocus: true,
    staleTime: 0,
  })
}

/** 5.53.0: where this sign-in stands with the Settings unlock. `area` makes a local-mode server record the opening. Polled
 * gently so a lock from another tab, or a save that renewed the window, shows up; the countdown itself runs in the browser
 * from `seconds_left` (the browser never compares its clock with the server's). */
export function useSettingsStatus(area: 'settings' | 'updates', enabled = true) {
  return useQuery({
    queryKey: ['settings_status', area],
    queryFn: () => fetchSettingsStatus(area),
    enabled,
    staleTime: 0,
    refetchOnWindowFocus: true,
    // 5.60.0: while the check fails (the maintenance page during an upgrade, a restart) it is repeated every 5 s, so the gate
    // follows the server again as soon as the application answers. The gate keeps its last known state meanwhile.
    refetchInterval: query => (query.state.status === 'error' || query.state.error ? 5_000 : 30_000),
  })
}

/** Counts the asks in a row that got nothing usable, for the back-off below. An answer from the application (also a refusal) and
 * the maintenance page with its progress both count as answers: the page is served at once and its steps are worth reading every 2 s. */
function withStreak<T>(p: Promise<T>): Promise<T> {
  return p.then(v => { pollStreak.ok(); return v }, e => {
    if (e instanceof ApiError && ((e.status > 0 && e.status < 500) || e.maintenance)) pollStreak.ok()
    else pollStreak.fail()
    throw e
  })
}

/** 5.46.0: the update-check status. Admin-only on the server, so it is only
 * asked for when the caller can admin; refreshed gently (the check itself
 * runs once a day on the server). */
export function useUpgradeStatus(enabled: boolean, pollMs?: number) {
  return useQuery({
    queryKey: ['upgrade_status'],
    queryFn: () => withStreak(fetchUpgradeStatus()),
    enabled,
    staleTime: pollMs ? 0 : 60_000,
    // 5.48.0: while an upgrade is starting or running the page polls (2 s). The server restarts underneath it, so a failed
    // poll is not retried here (the next tick is the retry) and the last good answer stays on screen.
    // 5.60.0: slower asks while nothing answers at all (2 s, then up to 8 s), back to 2 s at the first answer or maintenance page.
    refetchInterval: pollMs ? () => retryDelayMs(pollStreak.get()) : 10 * 60_000,
    ...(pollMs ? { retry: false, refetchIntervalInBackground: true } : {
      // 5.53.0: a locked answer is final (retrying it only keeps the page on "Loading…"); anything else gets the usual few tries.
      retry: (count: number, err: unknown) => !isSettingsLockedError(err) && count < 3,
    }),
  })
}

/** 5.58.2: the server's health for administrators, every 30 s (nothing is asked of anyone else). */
export function useServerHealth(enabled: boolean) {
  return useQuery({
    queryKey: ['server_health'],
    queryFn: fetchServerHealth,
    enabled,
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: true,
    staleTime: 15_000,
    retry: false,
  })
}

/** 5.48.0: the one-line upgrade banner for every signed-in user (scheduled / running / failed; admins also "available"). */
export function useUpgradeNotice(pollMs?: number) {
  return useQuery({
    queryKey: ['upgrade_notice'],
    queryFn: () => fetchUpgradeNotice(),
    refetchOnWindowFocus: true,
    staleTime: pollMs ? 0 : 30_000,
    // 5.53.0: the Updates page asks every 2 s while an upgrade runs, so its step list keeps moving when the status is locked.
    refetchInterval: pollMs ?? 60_000,
    ...(pollMs ? { retry: false, refetchIntervalInBackground: true } : {}),
  })
}

/** 5.62.0: which add-ons are on. Read by the menu and the Folder Builder page; refetched on focus so a turned-off add-on goes away. */
export function useAddons() {
  return useQuery({
    queryKey: ['addons'],
    queryFn: fetchAddons,
    staleTime: 30_000,
    refetchOnWindowFocus: true,
  })
}

export function useBanner() {
  return useQuery({
    queryKey: ['banner'],
    queryFn: fetchBanner,
    refetchOnWindowFocus: true,
    staleTime: 0,
    // Refetch on focus/reconnect (not staleTime: Infinity like
    // useWhoami/useVersion above) -- unlike identity/version, a banner is
    // meant to change while the page is already open (an admin flips it
    // on mid-incident) and should show up without a manual reload.
  })
}

export function useAccessControl(enabled: boolean) {
  return useQuery({
    queryKey: ['access_control'],
    queryFn: fetchAccessControl,
    // Always fresh when the dialog opens: another admin may have changed it.
    staleTime: 0,
    // Only ever opened by an admin from the dialog -- gated by `enabled`
    // (React Query's own conditional-fetch flag) so a non-admin's browser
    // never even attempts this admin-only request in the background.
    enabled,
  })
}

/** 5.42.0, admin-only: the shared-environment permission settings. Fetched
 * only while an admin screen that shows them is open. */
export function useSharedPermissions(enabled: boolean) {
  return useQuery({
    queryKey: ['shared_permissions'],
    queryFn: fetchSharedPermissions,
    staleTime: 0,
    enabled,
  })
}

export function useWhoami() {
  return useQuery({
    queryKey: ['whoami'],
    queryFn: fetchWhoami,
    // Identity for a given browser session never changes mid-session (a
    // change means a real re-login, which reloads the page anyway) --
    // no point refetching on focus/reconnect like data-bearing queries do.
    staleTime: Infinity,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
}

export function useVersion() {
  return useQuery({
    queryKey: ['version'],
    queryFn: fetchVersion,
    // Version only changes on a real deploy, which restarts the server --
    // same no-refetch reasoning as useWhoami above.
    staleTime: Infinity,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
}

export function useResourceGroups(enabled = true) {
  return useQuery({
    queryKey: ['resource_groups'],
    queryFn: async () => (await fetchResourceGroups()).resource_groups,
    enabled,
  })
}

export function useProjects(resourceGroupId: string | undefined, enabled = true) {
  return useQuery({
    queryKey: ['projects', resourceGroupId],
    queryFn: async () => (await fetchProjects(resourceGroupId!)).projects,
    enabled: enabled && !!resourceGroupId,
  })
}

export function useCsvFiles() {
  return useQuery({
    queryKey: ['csv_files'],
    queryFn: async () => (await fetchCsvFiles()).files,
  })
}

/** Identity + current group memberships of the service account running
 * this dashboard -- used to render "already a member" / "+ Add" wherever
 * a group is shown as (or picked to become) a security-policy or
 * resource-group principal. See ServiceAccountGroupStatus. */
export function useServiceAccount(enabled = true) {
  return useQuery({
    queryKey: ['service_account'],
    queryFn: fetchServiceAccount,
    enabled,
  })
}

export function useGroups(enabled = true) {
  return useQuery({
    queryKey: ['groups'],
    queryFn: async () => (await fetchGroups()).groups,
    enabled,
  })
}

export function useResourceGroupSecurityPolicies(resourceGroupId: string | undefined, enabled = true) {
  return useQuery({
    queryKey: ['security_policies', resourceGroupId],
    queryFn: async () => (await fetchResourceGroupSecurityPolicies(resourceGroupId!)).policies,
    enabled: enabled && !!resourceGroupId,
  })
}

export function useWorkloadRoles(enabled = true) {
  return useQuery({
    queryKey: ['workload_roles'],
    queryFn: async () => (await fetchWorkloadRoles()).workload_roles,
    enabled,
  })
}

/** Fires once `userId` and `resources` are both non-empty (e.g. right after selecting a user in UsersTab) and reads the archive as of its
 * last sync: since 5.66.0 this makes NO Okta call (the person's Okta id comes from the stored Okta lookup), so opening, switching and
 * refreshing the screen cost nothing at Okta. It is reloaded when a sync or refresh finishes (invalidateArchiveQueries), not on a timer.
 * The live top-up is `useLiveAccessCheck`, run only from a button. */
export function useUserResourceAccess(
  userId: string | undefined,
  resources: { resource_kind: string; resource_id: string; account_name?: string; name_unique?: boolean; server_id?: string }[],
  // A service user (e.g. this dashboard's own service account) has no
  // Okta identity/email, so System Log's actor lookup can never resolve
  // for it — the server already fails that gracefully rather than
  // crashing, but there's no point firing a request known to fail before
  // it's even sent. Callers pass false for a service-type user.
  trackable = true
) {
  const resourceKey = resources.map(r => `${r.resource_kind}:${r.resource_id}`).sort().join(',')
  return useQuery({
    queryKey: ['user_resource_access', userId, resourceKey],
    queryFn: () => fetchUserResourceAccess(userId!, resources),
    enabled: trackable && !!userId && resources.length > 0,
    staleTime: Infinity,   // a stored read: it changes when a sync or refresh finishes (invalidated there), never by the clock
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
}

/** The explicit "Check since last sync" button (5.66.0): one live System Log top-up for one person, run once per click. A mutation, so it
 * is never retried, refetched or run by opening a screen. */
export function useLiveAccessCheck() {
  return useMutation({
    mutationFn: ({ userId, resources }: { userId: string; resources: { resource_kind: string; resource_id: string; account_name?: string; name_unique?: boolean; server_id?: string }[] }) =>
      fetchUserResourceAccess(userId, resources, true),
  })
}

export function useSecretsAccessReport(resourceGroupId: string | undefined, projectId: string | undefined) {
  return useQuery({
    queryKey: ['secrets_access_report', resourceGroupId, projectId],
    queryFn: () => fetchSecretsAccessReport(resourceGroupId!, projectId!),
    enabled: !!resourceGroupId && !!projectId,
    retry: false, // a 409 (no Okta token configured) won't resolve by retrying
  })
}

/** Tenant-wide SaaS / Okta service-account report (5.40.0) -- fires as
 * soon as the dashboard mounts (no picker to wait for, unlike
 * useSecretsAccessReport). Keyed by the active environment so switching
 * environments can never keep showing the previous one's accounts.
 *
 * 5.66.0: a stored read. The roster is the stored OPA scan's and the history
 * is the archive's; nothing here calls OPA or Okta. Still no automatic
 * refetch (staleTime: Infinity, no focus/reconnect refetch): the report is
 * reloaded when a sync or a refresh finishes (invalidateArchiveQueries) and
 * by the Refresh button, which starts the OPA part of the refresh job. */
export function useServiceAccountsReport(environment: string | undefined, rotationLimit?: number) {
  return useQuery({
    queryKey: ['service_accounts_report', environment, rotationLimit],
    queryFn: () => fetchServiceAccountsReport(rotationLimit),
    enabled: !!environment,
    retry: false, // a 409 (never synced / no environment) or 404 (no scan yet) won't resolve by retrying
    staleTime: Infinity,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
}

export function useReportDefs(environment: string | undefined, from?: string, to?: string) {
  return useQuery({
    queryKey: ['report_defs', environment, from, to],
    queryFn: async () => (await fetchReportDefs(environment, from, to)).reports,
    enabled: !!environment,
  })
}

/** 5.71.0: the three frameworks' items, notes and fixed texts. Static data of the version: read once. */
export function useFrameworks() {
  return useQuery({
    queryKey: ['frameworks'],
    queryFn: fetchFrameworks,
    staleTime: Infinity,
    refetchOnWindowFocus: false,
    refetchOnReconnect: false,
  })
}

/** 5.71.0: one framework's groupings for a UTC period. `enabled` false (no environment, an invalid range) runs nothing. */
export function useGroupings(environment: string | undefined, framework: string, from: string | undefined, to: string | undefined, enabled = true) {
  return useQuery({
    queryKey: ['groupings', environment, framework, from, to],
    queryFn: () => fetchGroupings(environment!, framework, from!, to!),
    enabled: enabled && !!environment && !!from && !!to,
    retry: shouldRetryBusy,
    retryDelay: busyRetryDelay,
  })
}

/** 5.71.0: the "How this report was produced" sheet for the range on screen. */
export function useReportSheet(environment: string | undefined, reportKey: string, from: string | undefined, to: string | undefined, limit: number, enabled = true) {
  return useQuery({
    queryKey: ['report_sheet', environment, reportKey, from, to, limit],
    queryFn: () => fetchReportSheet(environment!, reportKey, from!, to!, limit),
    enabled: enabled && !!environment && !!from && !!to,
    retry: shouldRetryBusy,
    retryDelay: busyRetryDelay,
  })
}

/** `enabled` false (e.g. an invalid date range) runs nothing. While a new
 * range loads, the previous rows stay on screen (UI-04; isPlaceholderData
 * tells the caller they are the old range's). */
export function useReport(reportKey: string | undefined, environment: string | undefined, from?: string, to?: string, enabled = true) {
  return useQuery({
    queryKey: ['report', reportKey, environment, from, to],
    queryFn: () => runReport(reportKey!, environment, from, to),
    enabled: enabled && !!reportKey && !!environment,
    // Only across a date-range change of the SAME report and environment --
    // never another report's rows under this report's title.
    // Never while disabled (an invalid range): TanStack applies
    // placeholderData to a disabled pending query too, which would label
    // the old rows "loading" forever.
    placeholderData: (prev, prevQuery) =>
      enabled && prevQuery && prevQuery.queryKey[1] === reportKey && prevQuery.queryKey[2] === environment ? prev : undefined,
  })
}

/** The Resources tab's per-resource drill-down -- mirrors useReport's exact
 * shape, just keyed by a resource's own id (and, for kinds with no
 * log-side id at all -- see fetchResourceHistory -- an exact display-name
 * fallback) instead of a report_key. */
export function useResourceHistory(
  resourceId: string | undefined,
  environment: string | undefined,
  from?: string,
  to?: string,
  resourceName?: string,
  enabled = true
) {
  return useQuery({
    queryKey: ['resource_history', resourceId, environment, from, to, resourceName],
    queryFn: () => fetchResourceHistory(resourceId!, environment, from, to, resourceName),
    enabled: enabled && !!resourceId && !!environment,
    // Same resource only: never show another resource's history under
    // this one's name while it loads.
    placeholderData: (prev, prevQuery) =>
      enabled && prevQuery && prevQuery.queryKey[1] === resourceId && prevQuery.queryKey[2] === environment && prevQuery.queryKey[5] === resourceName
        ? prev
        : undefined,
  })
}

/** A plain point-in-time read of one environment's sync state -- "when was
 * this last actually synced from live Okta" (e.g. the Footer's "Last Okta
 * import" line). Deliberately NOT useSyncJob (frontend/src/hooks/
 * useSyncJob.ts) -- that hook exists to DRIVE a sync job (start + poll
 * until done), which is overkill for something that just wants to display
 * a timestamp once. No polling here; a caller that needs live progress
 * should use useSyncJob instead. */
export function useSyncStatus(environmentName: string | undefined) {
  return useQuery({
    queryKey: ['sync_status', environmentName],
    queryFn: () => fetchSyncStatus(environmentName!),
    enabled: !!environmentName,
  })
}

/** One AD connection's discovery configuration, from the stored OPA scan (5.66.0: no OPA call; it was read when the scan ran). Fired once
 * a connection row is clicked in ResourcesTab; reloaded when a scan finishes, not on a timer. */
export function useAdConnectionDiscoveryConfig(connectionId: string | undefined) {
  return useQuery({
    queryKey: ['ad_connection_discovery_config', connectionId],
    queryFn: () => fetchAdConnectionDiscoveryConfig(connectionId!),
    enabled: !!connectionId,
    staleTime: Infinity,
    refetchOnWindowFocus: false,
  })
}

/** 5.48.0: the audit entries of one upgrade (same correlation id), from the most recent 200 entries. Admin-only (the audit log is). */
export function useRunAudit(correlationId: string | null | undefined, enabled = true) {
  return useQuery({
    queryKey: ['audit_log', 'run', correlationId],
    queryFn: async () => (await fetchAuditLog(200, 0)).entries,
    select: (entries: AuditLogEntry[]) => entries.filter(e => (e.details as { correlation_id?: unknown } | undefined)?.correlation_id === correlationId),
    enabled: enabled && !!correlationId,
    staleTime: 15_000,
  })
}

// ── Okta Admins report, cross-checks, snapshots, overview (5.50.0) ────────
// All read stored snapshots (no Okta call); a capture runs in the background on
// the server, so these poll while one is running and stop when it finishes.
const POLL_WHILE_CAPTURING = (query: { state: { data?: { capture?: { status?: string } } } }) =>
  query.state.data?.capture?.status === 'running' ? 2000 : false

export function useOktaAppsPolicies(environment: string | undefined, asOf?: string) {
  return useQuery({
    queryKey: ['okta_apps_policies', environment, asOf ?? null],
    queryFn: () => fetchOktaAppsPolicies(environment!, asOf),
    enabled: !!environment,
    retry: false,
    refetchInterval: POLL_WHILE_CAPTURING,
    refetchOnWindowFocus: false,
  })
}

export function useOktaLinks(environment: string | undefined, entity: OktaEntity | undefined, id: string | undefined, asOf?: string) {
  return useQuery({
    queryKey: ['okta_links', environment, entity, id, asOf ?? null],
    queryFn: () => fetchOktaLinks(environment!, entity!, id!, asOf),
    enabled: !!environment && !!entity && !!id,
    retry: false,
    refetchOnWindowFocus: false,
  })
}

export function useOktaPolicyDetail(environment: string | undefined, id: string | undefined, asOf?: string) {
  return useQuery({
    queryKey: ['okta_policy_detail', environment, id, asOf ?? null],
    queryFn: () => fetchOktaPolicyDetail(environment!, id!, asOf),
    enabled: !!environment && !!id,
    retry: false,
    refetchOnWindowFocus: false,
  })
}

export function useOktaSearch(environment: string | undefined, entity: OktaEntity, query: string, asOf?: string) {
  const q = query.trim()
  return useQuery({
    queryKey: ['okta_search', environment, entity, q, asOf ?? null],
    queryFn: () => searchOktaEntities(environment!, entity, q, asOf),
    enabled: !!environment && q.length >= 2,
    retry: false,
    refetchOnWindowFocus: false,
    staleTime: 30_000,
  })
}

export function useAdAccountChanges(environment: string | undefined, asOf?: string) {
  return useQuery({
    queryKey: ['ad_account_changes', environment, asOf ?? null],
    queryFn: () => fetchAdAccountChanges(environment!, asOf),
    enabled: !!environment,
    retry: false,
    refetchInterval: POLL_WHILE_CAPTURING,
    refetchOnWindowFocus: false,
  })
}

export function useOktaAdminsReport(environment: string | undefined, asOf?: string) {
  return useQuery({
    queryKey: ['okta_admins_report', environment, asOf ?? null],
    queryFn: () => fetchOktaAdminsReport(environment!, asOf),
    enabled: !!environment,
    retry: false,
    refetchInterval: POLL_WHILE_CAPTURING,
    refetchOnWindowFocus: false,
  })
}

export function useCrossChecks(environment: string | undefined, enabled = true) {
  return useQuery({
    queryKey: ['cross_checks', environment],
    queryFn: () => fetchCrossChecks(environment!),
    enabled: !!environment && enabled,
    retry: false,
    refetchInterval: POLL_WHILE_CAPTURING,
    refetchOnWindowFocus: false,
  })
}

export function useConfigSnapshots(environment: string | undefined, kind?: string) {
  return useQuery({
    queryKey: ['config_snapshots', environment, kind ?? null],
    queryFn: async () => (await fetchConfigSnapshots(environment!, kind)).snapshots,
    enabled: !!environment,
    retry: false,
    refetchOnWindowFocus: false,
  })
}

export function useConfigSnapshotDiff(environment: string | undefined, older: number | null, newer: number | null) {
  return useQuery({
    queryKey: ['config_snapshot_diff', environment, older, newer],
    queryFn: () => fetchConfigSnapshotDiff(environment!, older!, newer!),
    enabled: !!environment && older != null && newer != null && older !== newer,
    retry: false,
    refetchOnWindowFocus: false,
  })
}

export interface OverviewPollData { capture?: { status?: string }; trends?: { heat_map?: { state?: string } } }

/** How soon to read the Overview again: every 2 s while a capture runs, every 10 s while the heat map is being built (and only then: "none",
 * "failed" and "ready" are not waiting for anything the page can speed up), otherwise never. */
export function overviewRefetchInterval(data?: OverviewPollData): number | false {
  if (data?.capture?.status === 'running') return 2000
  return data?.trends?.heat_map?.state === 'building' ? 10_000 : false
}

export function useOverview(environment: string | undefined, asOf?: string, enabled = true, weeks?: number) {
  return useQuery({
    queryKey: ['overview', environment, asOf ?? null, weeks ?? null],
    queryFn: () => fetchOverview(environment!, asOf, weeks),
    refetchInterval: (query: { state: { data?: OverviewPollData } }) => overviewRefetchInterval(query.state.data),
    enabled: !!environment && enabled,
    retry: false,
    refetchOnWindowFocus: false,
  })
}

export function usePeopleList(environment: string | undefined, list: 'c1' | 'c5' | 'mfa_nonpr' | 'mfa_smsvoice' | null, asOf?: string) {
  return useQuery({
    queryKey: ['people_list', environment, list, asOf ?? null],
    queryFn: () => fetchPeopleList(environment!, list!, asOf),
    enabled: !!environment && !!list,
    retry: false,
    staleTime: 0,
    gcTime: 0, // names are not kept in the client cache once the drawer closes
    refetchOnWindowFocus: false,
  })
}

// ── 5.59.0: observability ────────────────────────────────────────────────────

/** The app's state for everyone signed in (spec 11.2): read every 30 seconds while the tab is visible. Replaces one of the older polls. */
export function useAppStatus() {
  return useQuery({
    queryKey: ['app_status'],
    queryFn: fetchAppStatus,
    refetchInterval: STATUS_POLL_SECONDS * 1000,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: true,
    staleTime: 10_000,
    retry: false,
  })
}

/** What changed after an upgrade (spec 8.2): read once per session by administrators. */
export function useWhatsNew(enabled: boolean) {
  return useQuery({ queryKey: ['whats_new'], queryFn: fetchWhatsNew, enabled, staleTime: 5 * 60_000, retry: false })
}

/** The whole System health page as data. Administrators only; not behind the Settings unlock (spec 7.1). */
export function useSystemHealth(enabled = true) {
  return useQuery({
    queryKey: ['system_health'],
    queryFn: fetchSystemHealth,
    enabled,
    refetchInterval: 30_000,
    refetchIntervalInBackground: false,
    staleTime: 10_000,
  })
}

export function useLogSettings(enabled = true) {
  return useQuery({ queryKey: ['log_settings'], queryFn: fetchLogSettings, enabled, staleTime: 0 })
}

export function useAlertSettings(enabled = true) {
  return useQuery({ queryKey: ['alert_settings'], queryFn: fetchAlertSettings, enabled, staleTime: 0 })
}

// ── Change history (5.65.0) ───────────────────────────────────────────────
/** While the history is being built (after an upgrade or a rebuild) the page asks again every few seconds so "read up to ..." moves. */
const HISTORY_POLL_MS = 5_000

export function useChangeHistoryFeed(environment: string | undefined, query: Omit<HistoryQuery, 'cursor'>) {
  return useInfiniteQuery({
    queryKey: ['change_history', environment, query],
    queryFn: ({ pageParam }) => fetchChangeHistory(environment!, { ...query, cursor: pageParam || undefined }),
    initialPageParam: '' as string,
    getNextPageParam: (last: HistoryFeed) => last.next_cursor ?? undefined,
    enabled: !!environment,
    retry: false,
    refetchOnWindowFocus: false,
    refetchInterval: q => (q.state.data?.pages[0]?.strip.history.state === 'building' ? HISTORY_POLL_MS : false),
  })
}

export function useChangeHistoryObject(environment: string | undefined, type: string | undefined, id: string | undefined) {
  return useQuery({
    queryKey: ['change_history_object', environment, type, id],
    queryFn: () => fetchChangeHistoryObject(environment!, type!, id!),
    enabled: !!environment && !!type && !!id,
    retry: false,
    refetchOnWindowFocus: false,
  })
}

export function useChangeHistoryDiff(environment: string | undefined, type: string | undefined, id: string | undefined, pick: { version: number } | { from: number | 'base'; to: number } | null) {
  return useQuery({
    queryKey: ['change_history_diff', environment, type, id, pick],
    queryFn: () => fetchChangeHistoryDiff(environment!, type!, id!, pick!),
    enabled: !!environment && !!type && !!id && !!pick,
    retry: false,
    refetchOnWindowFocus: false,
  })
}

export function useChangeHistoryStatus(environment: string | undefined) {
  return useQuery({
    queryKey: ['change_history_status', environment],
    queryFn: () => fetchChangeHistoryStatus(environment!),
    enabled: !!environment,
    retry: false,
    refetchOnWindowFocus: false,
    refetchInterval: q => (q.state.data?.state === 'building' ? HISTORY_POLL_MS : false),
  })
}
