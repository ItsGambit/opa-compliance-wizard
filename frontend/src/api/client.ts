import { parseMaintenanceProgress, type MaintenanceProgress } from '../utils/upgradeOutage'
import type { ReportFormat, UpgradeReportView } from '../types/upgradeReport'
import type { HistoryDiff, HistoryFeed, HistoryObjectResponse, HistoryQuery, HistoryStatus } from '../types/changeHistory'
import type { MapBuilding, MapDir, MapExpandResponse, MapFindResponse, MapPathsResponse, MapSearchKind, MapSearchResponse } from '../types/accessMap'
import type {
  AccessControlConfig,
  AddonStatus,
  AddonsResponse,
  AccessControlSaveResponse,
  AdConnectionDiscoveryConfig,
  ApiErrorBody,
  AuditLogEntry,
  BannerConfig,
  ComplianceReportDef,
  FrameworkGroupings,
  FrameworkId,
  FrameworksResponse,
  ReportSheet,
  ConfigSnapshotDiff,
  ConfigSnapshotListEntry,
  CrossChecksResponse,
  NamedPeopleList,
  OktaAdminsReport,
  AdAccountChangesReport,
  OktaAppsPoliciesReport,
  OktaEntity,
  OktaLinkItem,
  OktaLinks,
  OktaPolicyDetail,
  Overview,
  PrivilegedPerson,
  ComplianceReportResponse,
  CsvRow,
  EnvironmentFormValues,
  EnvironmentsResponse,
  SettingsEnvironmentsResponse,
  SettingsStatus,
  GrantUser,
  FolderSecurityPolicy,
  IngestionScope,
  IntegrityResult,
  OrphanedArchive,
  UpdateFrequency,
  UpgradeStatus,
  UpgradeNotice,
  ServerHealth,
  UpgradePreview,
  UpgradeRequestBody,
  StepUpRequiredOrResult,
  OpaGroup,
  Project,
  ResourceAccessResponse,
  ResourceGroup,
  ResourceHistoryResponse,
  SecretsAccessReport,
  ServiceAccountInfo,
  SharedPermissionsResponse,
  PermissionSetting,
  SharedCapabilityKey,
  StepUpRequired,
  ServiceAccountsReport,
  SyncSchedule,
  SyncStatusResponse,
  WorkloadRole,
  AccessModelResponse,
  RefreshPartName,
  RefreshStartResponse,
  RefreshStatus,
  EvidenceCoverage,
  EvidenceJob,
  EvidenceJobStarted,
  EvidencePeriod,
  OktaAuthMethod, OktaKeyState, OktaPublicJwk, OktaTestReport,
} from '../types'
import { browserZone } from '../utils/upgradeFlow'

/** Thrown for any non-2xx answer from the API. `status` lets callers (and
 * the QueryClient's retry policy, see queryClient.ts) tell a request that
 * can never succeed (4xx) from one worth retrying (5xx). */
export class ApiError extends Error {
  status: number
  body?: ApiErrorBody
  /** 5.60.0: the upgrade progress inside a maintenance answer (the app is down and nginx answers with its page). */
  maintenance?: MaintenanceProgress | null
  constructor(message: string, status: number, body?: ApiErrorBody) {
    super(message)
    this.name = 'ApiError'
    this.status = status
    this.body = body
  }
}

/** FE-05 (external review, 2026-10-05): the hosted login gate answers an
 * expired session with 401 -> nginx's error_page -> a redirect to Okta.
 * fetch() used to follow that cross-origin redirect and die as an opaque
 * "Failed to fetch". Requests now use redirect: 'manual', which hands back
 * a filtered response of type "opaqueredirect" (status 0, MDN
 * Response.type) instead -- and serve.py never redirects an /api call
 * itself, so that response (or a plain 401) can only mean the gate wants a
 * fresh login. */
export class SessionExpiredError extends Error {
  constructor(message = 'Your session has expired. Sign in again to continue.') {
    super(message)
    this.name = 'SessionExpiredError'
  }
}

type SessionExpiredListener = () => void
const sessionExpiredListeners = new Set<SessionExpiredListener>()

/** Subscribes to "the login gate refused a request" -- SessionExpiredDialog
 * listens and offers a fresh sign-in once, however many requests failed. */
export function onSessionExpired(listener: SessionExpiredListener): () => void {
  sessionExpiredListeners.add(listener)
  return () => { sessionExpiredListeners.delete(listener) }
}

export function isSessionExpiredError(err: unknown): err is SessionExpiredError {
  return err instanceof SessionExpiredError
}

type SessionRestoredListener = () => void
const sessionRestoredListeners = new Set<SessionRestoredListener>()

/** Fired when the user says they have signed in again (SessionExpiredDialog's
 * Continue) -- lets progress hooks re-attach to a job whose polling the
 * expiry stopped. */
export function onSessionRestored(listener: SessionRestoredListener): () => void {
  sessionRestoredListeners.add(listener)
  return () => { sessionRestoredListeners.delete(listener) }
}

export function notifySessionRestored(): void {
  sessionRestoredListeners.forEach(l => l())
}

interface ApiFetchOptions {
  /** false: report a gate redirect to the caller only (no global "session
   * expired" prompt) -- for the step-up save, where the redirect means the
   * two-minute step-up proof lapsed, not the session. */
  notifySessionExpired?: boolean
}

async function apiRequest(path: string, init?: RequestInit, { notifySessionExpired = true }: ApiFetchOptions = {}): Promise<Response> {
  // Content-Type only when there is a body to describe (FE-15).
  const headers: Record<string, string> = init?.body != null ? { 'Content-Type': 'application/json' } : {}
  const res = await fetch(path, {
    ...init,
    redirect: 'manual',
    headers: { ...headers, ...(init?.headers as Record<string, string> | undefined) },
  })
  let body: ApiErrorBody | null = null
  let maintenance: MaintenanceProgress | null = null
  if (!res.ok && res.type !== 'opaqueredirect') {
    try {
      // The body is read as text once: JSON is the application's own error; anything else on a 503 may be nginx's maintenance page.
      const text = typeof res.text === 'function' ? await res.text() : JSON.stringify(await res.json())
      try { body = JSON.parse(text) } catch { if (res.status === 503) maintenance = parseMaintenanceProgress(text) }
    } catch {
      // ignore — fall through to generic message
    }
  }
  // The gate's answer is a redirect (nginx turns its 401 into /login). A
  // bare 401 with no JSON error is treated the same; serve.py's own 401
  // (a proxy-secret misconfiguration) carries a JSON error and is shown as
  // that error -- signing in again can't fix it.
  if (res.type === 'opaqueredirect' || (res.status === 401 && !body?.error)) {
    const err = new SessionExpiredError()
    if (notifySessionExpired) sessionExpiredListeners.forEach(l => l())
    throw err
  }
  if (!res.ok) {
    const err = new ApiError(body?.error || `Request failed with status ${res.status}`, res.status, body ?? undefined)
    err.maintenance = maintenance
    throw err
  }
  return res
}

export async function apiFetch<T>(path: string, init?: RequestInit, options: ApiFetchOptions = {}): Promise<T> {
  const res = await apiRequest(path, init, options)
  return res.json() as Promise<T>
}

export function fetchEnvironments(): Promise<EnvironmentsResponse> {
  return apiFetch('/api/environments')
}

// ── Settings and Updates unlock (5.53.0) ─────────────────────────────────
// Behind the hosted login gate, reading Access control, Shared permissions, Orphaned archives, the environment details and
// the Updates page needs a fresh MFA, then stays open for a short window. Local mode has no MFA and says so.

/** The environment list with its configuration (OPA domain, team, key id, Okta URL, sync schedule). Needs the unlock. */
export function fetchSettingsEnvironments(): Promise<SettingsEnvironmentsResponse> {
  return apiFetch('/api/settings/environments')
}

/** Where the caller stands: hosted/local, unlocked or not, seconds left. In local mode `area` makes the server record the opening. */
export function fetchSettingsStatus(area?: 'settings' | 'updates'): Promise<SettingsStatus> {
  return apiFetch(`/api/settings/status${area ? `?area=${area}` : ''}`)
}

/** Asks for the MFA that opens Settings: hosted mode answers 202 StepUpRequired (hand it to beginStepUp); local mode answers
 * 200 {mode: 'local'} at once. */
export function startSettingsUnlock(): Promise<StepUpRequired | { mode: 'local'; mfa: false }> {
  return apiFetch('/api/settings/unlock', { method: 'POST', body: JSON.stringify({}) })
}

/** Ends the caller's own unlock now. */
export function lockSettings(): Promise<{ locked: true }> {
  return apiFetch('/api/settings/lock', { method: 'POST', body: JSON.stringify({}) })
}

/** True for the server's "unlock Settings first" answer (403 with reason settings_locked). Never a session expiry. */
export function isSettingsLockedError(err: unknown): boolean {
  return err instanceof ApiError && err.status === 403 && err.body?.reason === 'settings_locked'
}

// can_admin (UI-06): whether the admin-only routes will serve THIS caller --
// true for a verified admin, and for the operator of a local-mode run (no
// login gate there; the server exempts it). is_admin stays the verified-admin
// flag (Access Control needs the hosted step-up flow, so it keys off that).
export function fetchWhoami(): Promise<{ email: string | null; /** 5.63.0: the gate's opaque subject of the caller (never an address); null in local mode. */ sub?: string | null; is_local: boolean; is_admin: boolean; can_admin?: boolean; data_location_notice?: string | null }> {
  return apiFetch('/api/whoami')
}

export function fetchVersion(): Promise<{ version: string }> {
  return apiFetch('/api/version')
}

/** 5.62.0: which add-ons are on (anyone), and what is installed and why one was refused (administrators). */
export function fetchAddons(): Promise<AddonsResponse> {
  return apiFetch('/api/addons')
}

/** Turning an installed add-on on or off is a Settings change: in hosted mode the answer is 202 StepUpRequired first. */
export function setAddonEnabled(name: string, enabled: boolean): Promise<{ addon: AddonStatus } | StepUpRequired> {
  return apiFetch(`/api/addons/${enabled ? 'enable' : 'disable'}`, { method: 'POST', body: JSON.stringify({ name }) })
}

/** The Folder Builder unlock: a fresh MFA, then ten minutes in which changes in OPA and Okta are allowed. Local mode answers at once. */
export function startFolderBuilderUnlock(): Promise<StepUpRequired | { mode: 'local'; mfa: false }> {
  return apiFetch('/api/addons/unlock', { method: 'POST', body: JSON.stringify({ name: 'folder-builder' }) })
}

export function fetchBanner(): Promise<BannerConfig> {
  return apiFetch('/api/banner')
}

/** 5.53.0: the banner is an org-wide message, so in hosted mode the save answers 202 StepUpRequired first (like every
 * other setting); local mode applies at once. */
export function saveBanner(config: BannerConfig): Promise<BannerConfig | StepUpRequired> {
  return apiFetch('/api/banner', { method: 'POST', body: JSON.stringify(config) })
}

export function fetchUpgradeStatus(correlationId?: string): Promise<UpgradeStatus> {
  return apiFetch(`/api/upgrade/status${correlationId ? `?correlation_id=${encodeURIComponent(correlationId)}` : ''}`)
}

/** 5.48.0: read the release's signature file and manifest and run the preflight (no install, no step-up). */
export function reviewUpgrade(): Promise<{ preview: UpgradePreview }> {
  return apiFetch('/api/upgrade/preview', { method: 'POST', body: JSON.stringify({}) })
}

/** 5.48.0: upgrade now / schedule / reschedule / cancel / second approval. Hosted mode answers 202 StepUpRequired
 * (nothing is applied until the MFA approval returns); local mode applies at once. */
export function requestUpgrade<K extends UpgradeRequestBody>(body: K): Promise<StepUpRequiredOrResult> {
  return apiFetch('/api/upgrade/request', { method: 'POST', body: JSON.stringify(body) })
}

/** 5.58.2: the server's own health (administrators only). */
export function fetchServerHealth(): Promise<ServerHealth> {
  return apiFetch('/api/server_health')
}

/** 5.58.2: downloads the redacted diagnostics file (administrators). Throws with the server's own message when refused or rate-limited. */
export async function downloadDiagnostics(): Promise<void> {
  const resp = await fetch('/api/diagnostics', { credentials: 'same-origin' })
  if (!resp.ok) {
    let message = `The server answered ${resp.status}.`
    try { message = ((await resp.json()) as { error?: string }).error ?? message } catch { /* keep the status */ }
    throw new Error(message)
  }
  const blob = await resp.blob()
  const match = /filename="([^"]+)"/.exec(resp.headers.get('Content-Disposition') ?? '')
  const url = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = url
  a.download = match?.[1] ?? 'ocw-diagnostics.tar.gz'
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(url), 10_000)
}

/** 5.59.0: saves the redacted log download and says what came of it. The server answers 429 (one every 30 seconds) or an error in the one
 * error shape; those are thrown as messages instead of being saved as a file. Returns the line count and whether the 50 MB cap cut it. */
export async function downloadLogFile(url: string): Promise<{ lines: number; truncated: boolean }> {
  const resp = await fetch(url, { credentials: 'same-origin' })
  if (!resp.ok) {
    let message = `The server answered ${resp.status}.`
    try { message = ((await resp.json()) as { error?: string }).error ?? message } catch { /* keep the status */ }
    throw new Error(message)
  }
  const blob = await resp.blob()
  const match = /filename="([^"]+)"/.exec(resp.headers.get('Content-Disposition') ?? '')
  const href = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = href
  a.download = match?.[1] ?? 'ocw-logs.jsonl.gz'
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(href), 10_000)
  return { lines: Number(resp.headers.get('X-OCW-Lines') ?? 0) || 0, truncated: resp.headers.get('X-OCW-Truncated') === '1' }
}

/** The one-line banner for any signed-in user. */
export function fetchUpgradeNotice(): Promise<UpgradeNotice> {
  return apiFetch('/api/upgrade/notice')
}

/** Where the browser downloads a redacted support bundle (admin-only, audited; a plain GET with the session cookie). */
export function upgradeBundleUrl(name: string): string {
  return `/api/upgrade/bundle?name=${encodeURIComponent(name)}`
}

/** 5.60.0: one run's upgrade report (admin-only, read-only). Rejects with an ApiError (404) for a run that has none. */
export function fetchUpgradeReport(run: string): Promise<UpgradeReportView> {
  return apiFetch(`/api/upgrade/report?run=${encodeURIComponent(run)}&format=view`)
}

/** Where the browser downloads the text report or its JSON twin (admin-only, audited; a plain GET with the session cookie). */
export function upgradeReportUrl(run: string, format: ReportFormat): string {
  return `/api/upgrade/report?run=${encodeURIComponent(run)}&format=${format}`
}

/** Changes the update check's frequency / share-version switch. In hosted mode this is a
 * step-up change like the other settings: the answer is a StepUpRequired the caller hands to
 * beginStepUp; in local mode it applies at once and returns the new status. */
export function saveUpgradeSettings(settings: { repair_settings?: boolean; frequency?: UpdateFrequency; share_version?: boolean; second_approval?: boolean; channel?: 'stable' | 'prerelease' }): Promise<UpgradeStatus | StepUpRequired> {
  return apiFetch('/api/upgrade/settings', { method: 'POST', body: JSON.stringify(settings) })
}

/** "Check now": one request to the release server, at most once a minute. Never installs anything. */
export function checkUpgradeNow(): Promise<UpgradeStatus> {
  return apiFetch('/api/upgrade/check', { method: 'POST', body: JSON.stringify({}) })
}

export function fetchAccessControl(): Promise<AccessControlConfig> {
  return apiFetch('/api/access_control')
}

// Validates the proposed config and stores it server-side, keyed by an
// opaque action_id -- the browser carries ONLY that id through the Okta
// step-up redirect (see AccessControlDialog.tsx's handleSaveClick), never
// the actual settings. Closes the gap where a step-up cookie could
// previously be replayed to apply any payload, not just the one reviewed.
export function prepareAccessControl(config: AccessControlConfig): Promise<{ action_id: string }> {
  return apiFetch('/api/access_control/prepare', { method: 'POST', body: JSON.stringify(config) })
}

// Reachable only right after a completed step-up (fresh MFA) redirect --
// see AccessControlDialog.tsx's save flow and nginx's dedicated
// auth_request /verify_stepup gate on this exact path. Takes no body --
// the server retrieves the exact prepared payload via the action_id bound
// into the step-up cookie itself (X-Auth-Action-Id), never trusting
// anything the client sends here. Response includes step_up_verified/
// saved_at (Phase 10) so App.tsx can confirm the save was approved via a
// validated step-up transaction, not just show a generic "saved" toast.
export function saveAccessControl(): Promise<AccessControlSaveResponse> {
  // A redirect here means the step-up proof lapsed (nginx's /verify_stepup
  // gate), not the session: App.tsx says so; no global sign-in prompt.
  return apiFetch('/api/access_control/save', { method: 'POST' }, { notifySessionExpired: false })
}

// ── Step-up MFA for Environments changes (5.42.0) ────────────────────────
// Behind the hosted login gate every change made from the Environments area
// answers 202 StepUpRequired first: the server has checked and stored the
// change, nothing is applied yet. utils/stepUp.ts takes the browser through
// the gate's /step-up (the same round trip as the Access Control save) and
// App.tsx applies it on the way back with saveEnvironmentChange(). In local
// mode (no gate, no identity provider) the same calls apply at once.

export function isStepUpRequired(value: unknown): value is StepUpRequired {
  return typeof value === 'object' && value !== null && (value as { step_up_required?: unknown }).step_up_required === true
}

/** Applies the change the current step-up approval was for. No body: the
 * server runs the request it stored before the redirect (X-Auth-Action-Id,
 * from the step-up cookie), never anything sent here. */
export function saveEnvironmentChange(): Promise<Record<string, unknown> & { action: string; step_up_verified: boolean }> {
  // A redirect here means the step-up proof lapsed, not the session (same as saveAccessControl).
  return apiFetch('/api/environment_changes/save', { method: 'POST' }, { notifySessionExpired: false })
}

// activated=false (5.40.3): an admin edited ANOTHER owner's environment --
// it was saved, but it isn't the admin's to activate, so `active` is the
// admin's unchanged active environment (possibly null).
export function saveEnvironment(values: EnvironmentFormValues): Promise<{ activated: boolean; active: string | null; saved?: boolean } | StepUpRequired> {
  return apiFetch('/api/environments', { method: 'POST', body: JSON.stringify(values) })
}

/** `id` (5.40.7, UI-07): the row the user clicked. The server refuses
 * (409) if `name` no longer resolves to that environment for this user, so
 * a stale list can never activate a different, same-named tenant. */
export function activateEnvironment(name: string, id?: string): Promise<{ activated: boolean; active: string; active_id?: string }> {
  return apiFetch(`/api/environments/${encodeURIComponent(name)}/activate`, {
    method: 'POST',
    body: JSON.stringify(id ? { id } : {}),
  })
}

// `id` (the real owner-namespaced storage key, see Environment.id) is only
// ever passed for an admin deleting an environment they don't own -- their
// own environments are already unambiguous by name. Omit it (or pass
// undefined) when deleting your own -- the backend falls back to a
// by-name lookup scoped to the caller in that case.
export function deleteEnvironment(name: string, id?: string): Promise<{ deleted: string } | StepUpRequired> {
  const qs = id ? `?id=${encodeURIComponent(id)}` : ''
  return apiFetch(`/api/environments/${encodeURIComponent(name)}${qs}`, { method: 'DELETE' })
}

// Same `id` reasoning as deleteEnvironment above -- only needed for an
// admin overriding another owner's environment.
export function setEnvironmentShared(name: string, shared: boolean, id?: string): Promise<{ name: string; shared: boolean } | StepUpRequired> {
  return apiFetch(`/api/environments/${encodeURIComponent(name)}/share`, {
    method: 'POST',
    body: JSON.stringify({ shared, id }),
  })
}

export function saveSyncSchedule(name: string, schedule: SyncSchedule): Promise<{ name: string; sync_schedule: SyncSchedule } | StepUpRequired> {
  return apiFetch(`/api/environments/${encodeURIComponent(name)}/sync_schedule`, {
    method: 'POST',
    body: JSON.stringify(schedule),
  })
}

export function startSync(name: string, ingestionScope?: IngestionScope): Promise<{ started: boolean; already_running: boolean }> {
  return apiFetch(`/api/environments/${encodeURIComponent(name)}/sync/start`, {
    method: 'POST',
    body: JSON.stringify(ingestionScope ? { ingestion_scope: ingestionScope } : {}),
  })
}

export function fetchSyncStatus(name: string): Promise<SyncStatusResponse> {
  return apiFetch(`/api/environments/${encodeURIComponent(name)}/sync/status`)
}

export function importSyncCsv(
  name: string,
  csvPath: string,
  ingestionScope: IngestionScope
): Promise<{ inserted: number; scanned: number; skipped_unparseable?: number; chain_head?: string } | StepUpRequired> {
  return apiFetch(`/api/environments/${encodeURIComponent(name)}/sync/import_csv`, {
    method: 'POST',
    body: JSON.stringify({ csv_path: csvPath, ingestion_scope: ingestionScope }),
  })
}

/** DATA-03 remedy (5.40.2): clears the live-sync watermark so the next sync
 * backfills the full 90-day window. Only offered when the server reports an
 * unusable watermark. */
export function resetSyncWatermark(name: string): Promise<{ name: string; previous_watermark: string | null } | StepUpRequired> {
  return apiFetch(`/api/environments/${encodeURIComponent(name)}/sync/reset_watermark`, { method: 'POST' })
}

export function fetchResourceGroups(): Promise<{ resource_groups: ResourceGroup[] }> {
  return apiFetch('/api/resource_groups')
}

export function fetchProjects(resourceGroupId: string): Promise<{ projects: Project[] }> {
  return apiFetch(`/api/resource_groups/${encodeURIComponent(resourceGroupId)}/projects`)
}

export function fetchExistingFolders(resourceGroupId: string, projectId: string): Promise<{ rows: CsvRow[] }> {
  return apiFetch(
    `/api/resource_groups/${encodeURIComponent(resourceGroupId)}/projects/${encodeURIComponent(projectId)}/folders`
  )
}

export function fetchGroups(): Promise<{ groups: OpaGroup[] }> {
  return apiFetch('/api/groups')
}

export function fetchServiceAccount(): Promise<ServiceAccountInfo> {
  return apiFetch('/api/service_account')
}

export function fetchCsvFiles(): Promise<{ files: string[] }> {
  return apiFetch('/api/csv_files')
}

export function fetchCsv(file: string): Promise<{ rows: CsvRow[] }> {
  return apiFetch(`/api/csv?file=${encodeURIComponent(file)}`)
}

/** One step event of the OPA scan (the Access Explorer's scan is a background job: it is not cheap -- see build_access_model's
 * docstring -- so the UI shows real step-by-step progress instead of a bare spinner). See useAccessScanJob for the polling loop. */
export interface BootstrapStepEvent {
  key: string
  status: 'start' | 'progress' | 'done'
  detail: string | null
}

/** 5.51.0: the stored OPA scan (memory, else the local archive). Rejects with a 404 whose body.reason is "no_scan" when none was ever stored. */
export function fetchAccessModel(): Promise<AccessModelResponse> {
  return apiFetch('/api/access/model')
}

// ── The combined Refresh (5.51.0) ────────────────────────────────────────

/** Starts one refresh (default: the OPA scan, the Okta scan and the System Log sync), or attaches to the one already running. */
export function startRefresh(environment: string, parts?: RefreshPartName[], trigger?: 'explorer'): Promise<RefreshStartResponse> {
  return apiFetch(`/api/environments/${encodeURIComponent(environment)}/refresh`, { method: 'POST', body: JSON.stringify({ ...(parts ? { parts } : {}), ...(trigger ? { trigger } : {}) }) })
}

export function fetchRefreshStatus(environment: string): Promise<RefreshStatus> {
  return apiFetch(`/api/environments/${encodeURIComponent(environment)}/refresh/status`)
}

export function cancelRefresh(environment: string): Promise<{ cancelling: boolean; job_id: string | null }> {
  return apiFetch(`/api/environments/${encodeURIComponent(environment)}/refresh/cancel`, { method: 'POST', body: JSON.stringify({}) })
}

// ── Folder Builder: policy assignment ────────────────────────────────────

export function fetchResourceGroupSecurityPolicies(resourceGroupId: string): Promise<{ policies: FolderSecurityPolicy[] }> {
  return apiFetch(`/api/resource_groups/${encodeURIComponent(resourceGroupId)}/security_policies`)
}

export function fetchWorkloadRoles(): Promise<{ workload_roles: WorkloadRole[] }> {
  return apiFetch('/api/workload_roles')
}

/** 5.66.0: by default answers from the archive as of its last sync and makes no Okta call. `live: true` is the explicit "Check since last
 * sync" button: one System Log top-up from the last sync, audited on the server. */
export function fetchUserResourceAccess(
  userId: string,
  resources: { resource_kind: string; resource_id: string; account_name?: string; name_unique?: boolean; server_id?: string }[],
  live = false
): Promise<ResourceAccessResponse> {
  return apiFetch(`/api/access/users/${encodeURIComponent(userId)}/resource_access`, {
    method: 'POST',
    body: JSON.stringify(live ? { resources, live: true } : { resources }),
  })
}

// ── Secrets Access Dashboard ──────────────────────────────────────────────

export function fetchSecretsAccessReport(resourceGroupId: string, projectId: string): Promise<SecretsAccessReport> {
  return apiFetch(
    `/api/resource_groups/${encodeURIComponent(resourceGroupId)}/projects/${encodeURIComponent(projectId)}/secrets_access_report`
  )
}

// ── Compliance Reports ────────────────────────────────────────────────────

export function fetchReportDefs(environment?: string, from?: string, to?: string): Promise<{ reports: ComplianceReportDef[] }> {
  const params = new URLSearchParams()
  if (environment) params.set('environment', environment)
  if (from) params.set('from', from)
  if (to) params.set('to', to)
  const qs = params.toString()
  return apiFetch(`/api/reports${qs ? `?${qs}` : ''}`)
}

/** 5.71.0: the three framework groupings, the fixed texts and the framework-level evidence (static data shipped with the version). */
export function fetchFrameworks(): Promise<FrameworksResponse> {
  return apiFetch('/api/frameworks')
}

/** 5.71.0: the reports grouped under one framework's items for a UTC period, with the rows each holds (stored data only). */
export function fetchGroupings(environment: string, framework: string, since: string, until: string): Promise<FrameworkGroupings> {
  const qs = new URLSearchParams({ framework, since, until })
  return apiFetch(`/api/environments/${encodeURIComponent(environment)}/groupings?${qs.toString()}`)
}

/** 5.71.0: the groupings as a file (Markdown or CSV), with the disclaimer, the framework note, the range and the scope inside it. */
export async function fetchGroupingsFile(environment: string, framework: string, since: string, until: string, format: 'csv' | 'md'): Promise<Blob> {
  const qs = new URLSearchParams({ framework, since, until, format })
  const res = await apiRequest(`/api/environments/${encodeURIComponent(environment)}/groupings?${qs.toString()}`)
  return res.blob()
}

/** 5.71.0: the "How this report was produced" sheet for the range on screen. `limit` is the table's own row limit. */
export function fetchReportSheet(environment: string, reportKey: string, since: string, until: string, limit = 1000): Promise<ReportSheet> {
  const qs = new URLSearchParams({ since, until, limit: String(limit) })
  return apiFetch(`/api/environments/${encodeURIComponent(environment)}/reports/${encodeURIComponent(reportKey)}/production?${qs.toString()}`)
}

/** 5.71.0: one report's CSV with its sheet, as a zip. The CSV inside is the file export.csv writes. */
export async function fetchReportZip(environment: string, reportKey: string, since: string, until: string): Promise<{ blob: Blob; rows: number | null }> {
  const qs = new URLSearchParams({ since, until })
  const res = await apiRequest(`/api/environments/${encodeURIComponent(environment)}/reports/${encodeURIComponent(reportKey)}/export.zip?${qs.toString()}`)
  const header = res.headers.get('X-Report-Rows')
  return { blob: await res.blob(), rows: header !== null && /^\d+$/.test(header) ? Number(header) : null }
}

export function runReport(
  reportKey: string,
  environment?: string,
  from?: string,
  to?: string
): Promise<ComplianceReportResponse> {
  const params = new URLSearchParams()
  if (environment) params.set('environment', environment)
  if (from) params.set('from', from)
  if (to) params.set('to', to)
  const qs = params.toString()
  return apiFetch(`/api/reports/${encodeURIComponent(reportKey)}${qs ? `?${qs}` : ''}`)
}

/** One report's events for a UTC period as a complete CSV (5.53.0): the server writes every event of the range, with no
 * row cap, from one consistent read of the archive. `since` and `until` are UTC calendar days (YYYY-MM-DD), inclusive.
 * `rows` is the server's own count of data rows (null if the header is missing); the caller saves the blob. */
export async function fetchReportCsv(
  environment: string,
  reportKey: string,
  since: string,
  until: string
): Promise<{ blob: Blob; rows: number | null }> {
  const qs = new URLSearchParams({ since, until })
  const res = await apiRequest(
    `/api/environments/${encodeURIComponent(environment)}/reports/${encodeURIComponent(reportKey)}/export.csv?${qs.toString()}`
  )
  const header = res.headers.get('X-Report-Rows')
  const rows = header !== null && /^\d+$/.test(header) ? Number(header) : null
  return { blob: await res.blob(), rows }
}

/** The Resources tab's per-resource drill-down -- every compliance report
 * row about one specific resource (server/AD account/DB account/gateway/
 * etc.), scoped by that resource's own real id AND/OR its exact display
 * name. See audit_store.resource_history and server/serve.py's
 * /api/resources/* route.
 *
 * resourceName is a real, needed fallback (not a nice-to-have) -- confirmed
 * live 2026-09-30 that database accounts and individual Active Directory
 * accounts have NO discoverable log-side id at all (the System Log
 * references a different, unresolvable "Service Account" id for those two
 * kinds), so matching by resourceId alone finds nothing for them. Passing
 * both is safe for every other kind too -- the backend OR-matches whichever
 * is given, so this never narrows results for a kind that already works by
 * id alone. */
export function fetchResourceHistory(
  resourceId: string,
  environment?: string,
  from?: string,
  to?: string,
  resourceName?: string
): Promise<ResourceHistoryResponse> {
  const params = new URLSearchParams()
  if (environment) params.set('environment', environment)
  if (from) params.set('from', from)
  if (to) params.set('to', to)
  if (resourceName) params.set('resource_name', resourceName)
  const qs = params.toString()
  return apiFetch(`/api/resources/${encodeURIComponent(resourceId)}/history${qs ? `?${qs}` : ''}`)
}

/** On-demand only (fetched when an AD connection row is clicked in
 * ResourcesTab) -- see AdConnectionDiscoveryConfig's own comment for why
 * this isn't part of the bootstrap. */
export function fetchAdConnectionDiscoveryConfig(connectionId: string): Promise<AdConnectionDiscoveryConfig> {
  return apiFetch(`/api/active_directory_connections/${encodeURIComponent(connectionId)}/discovery_config`)
}

// ── Service Accounts Dashboard (5.40.0) ──────────────────────────────────

/** Tenant-wide by design (see the route's own comment in server/serve.py)
 * -- no resource group/project in the URL; the dashboard filters
 * client-side. 409 with reason "not_synced" until the active environment
 * has completed a compliance sync. */
export function fetchServiceAccountsReport(rotationLimit?: number): Promise<ServiceAccountsReport> {
  const qs = rotationLimit != null ? `?rotation_limit=${encodeURIComponent(String(rotationLimit))}` : ''
  return apiFetch(`/api/service_accounts_report${qs}`)
}

// ── Audit log (admin-only, see server/serve.py's /api/audit_log) ─────────

export function fetchAuditLog(limit?: number, offset?: number): Promise<{ entries: AuditLogEntry[] }> {
  const params = new URLSearchParams()
  if (limit != null) params.set('limit', String(limit))
  if (offset != null) params.set('offset', String(offset))
  const qs = params.toString()
  return apiFetch(`/api/audit_log${qs ? `?${qs}` : ''}`)
}

// Re-queries Okta's System Log for any access_control.update entries still
// missing MFA corroboration (indexing lag at save time -- see
// engine.backfill_mfa_log_events) and rewrites them in place. Called from
// AuditLogPage's Refresh button, right before re-fetching the log itself,
// so a delayed corroboration shows up without a separate action.
export function backfillMfaLogEvents(): Promise<{ updated_count: number }> {
  return apiFetch('/api/audit_log/backfill_mfa', { method: 'POST' })
}

// ── Orphaned archives (admin-only, DATA-12; UI 5.40.7) ───────────────────

/** Archives a deleted environment left behind. Admin-only on the server
 * (local mode exempt), same rule as the audit log. */
export function fetchOrphanedArchives(): Promise<{ archives: OrphanedArchive[] }> {
  return apiFetch('/api/archives/orphaned')
}

/** Irreversibly deletes every archive row for one orphaned environment_id.
 * The server refuses (409) while that environment still exists or a sync
 * is running, and audit-logs the per-table counts. */
export function purgeOrphanedArchive(environmentId: string): Promise<({ purged: string } & Record<string, number | string>) | StepUpRequired> {
  return apiFetch(`/api/archives/${encodeURIComponent(environmentId)}`, { method: 'DELETE' })
}

// ── Evidence chain (FE-15: was reachable only by URL) ────────────────────

/** Basic check (any user who can see the environment) or, with deep=true,
 * the admin-only re-hash of every sealed event. Deep answers 202
 * {status: "running"} while the background check is still going -- call
 * again until it answers 200 (hooks/useIntegrityCheck does). */
export function fetchIntegrity(name: string, deep = false): Promise<IntegrityResult | { status: 'running' }> {
  return apiFetch(`/api/environments/${encodeURIComponent(name)}/integrity${deep ? '?deep=1' : ''}`)
}

// ── Shared-environment permissions (admin-only, 5.42.0) ───────────────────

export function fetchSharedPermissions(): Promise<SharedPermissionsResponse> {
  return apiFetch('/api/shared_permissions')
}

/** The global defaults (no environmentId), one environment's overrides, or
 * (5.43.0, with `user`) one user's exceptions on that environment.
 * Step-up MFA in hosted mode, like every Environments change. */
export function saveSharedPermissions(
  changes: Partial<Record<SharedCapabilityKey, PermissionSetting>>,
  environmentId?: string,
  user?: GrantUser,
): Promise<{ changed: { capability: string; before: string; after: string }[] } | StepUpRequired> {
  const body = environmentId
    ? { environment_id: environmentId, changes, ...(user ? { user: { issuer: user.issuer, subject: user.subject } } : {}) }
    : { changes }
  return apiFetch('/api/shared_permissions', { method: 'POST', body: JSON.stringify(body) })
}

// ── Okta Admins report, snapshots, cross-checks, overview (5.50.0) ───────

function envPath(environment: string, tail: string): string {
  return `/api/environments/${encodeURIComponent(environment)}/${tail}`
}

/** Read from the stored snapshot (no Okta call). `asOf` is a date or timestamp. */
export function fetchOktaAppsPolicies(environment: string, asOf?: string): Promise<OktaAppsPoliciesReport> {
  return apiFetch(envPath(environment, `okta_apps_policies${asOf ? `?as_of=${encodeURIComponent(asOf)}` : ''}`))
}

/** What one user, group, app, policy or device is linked to, from the stored snapshots (no Okta call). */
export function fetchOktaLinks(environment: string, entity: OktaEntity, id: string, asOf?: string): Promise<OktaLinks> {
  const q = new URLSearchParams({ entity, id })
  if (asOf) q.set('as_of', asOf)
  return apiFetch(envPath(environment, `okta_apps_policies/links?${q.toString()}`))
}

export function searchOktaEntities(environment: string, entity: OktaEntity, query: string, asOf?: string): Promise<{ results: OktaLinkItem[] }> {
  const q = new URLSearchParams({ entity, q: query })
  if (asOf) q.set('as_of', asOf)
  return apiFetch(envPath(environment, `okta_apps_policies/search?${q.toString()}`))
}

export function fetchOktaPolicyDetail(environment: string, id: string, asOf?: string): Promise<OktaPolicyDetail> {
  const q = new URLSearchParams({ id })
  if (asOf) q.set('as_of', asOf)
  return apiFetch(envPath(environment, `okta_apps_policies/policy?${q.toString()}`))
}

// ── Access map (5.62.0): one node's children at a time, from the stored snapshots (no OPA or Okta call) ──
/** 5.64.0: how long a map request may take before the page stops waiting and says so ("Opening the map…" must never hang). */
export const MAP_TIMEOUT_MS = 30_000
export const MAP_TIMEOUT_TEXT = 'The map took too long to answer (30 seconds). The server may be busy. Try again; if it keeps failing, open System health.'

/** A map request with a time limit: a request that hangs ends in a plain-words error (the caller shows it with a way to retry), not a page that waits for ever. */
async function mapFetch<T>(path: string, init?: RequestInit): Promise<T> {
  try {
    return await apiFetch<T>(path, { ...init, signal: AbortSignal.timeout(MAP_TIMEOUT_MS) })
  } catch (e) {
    if (e instanceof DOMException && (e.name === 'TimeoutError' || e.name === 'AbortError')) throw new Error(MAP_TIMEOUT_TEXT)
    throw e
  }
}

function mapQuery(params: Record<string, string | number | null | undefined>): string {
  const q = new URLSearchParams()
  for (const [k, v] of Object.entries(params)) if (v !== null && v !== undefined && v !== '') q.set(k, String(v))
  return q.toString()
}

export function fetchMapExpand(environment: string, p: { node: string; dir: MapDir; asOf?: string | null; after?: number; limit?: number; ctx?: string | null; root?: boolean; via?: string | null }): Promise<MapExpandResponse | MapBuilding> {
  return mapFetch(envPath(environment, `access_map/expand?${mapQuery({ node: p.node, dir: p.dir, as_of: p.asOf, after: p.after, limit: p.limit, ctx: p.ctx, root: p.root ? 1 : undefined, via: p.via })}`))
}

export function fetchMapSearch(environment: string, p: { kind: MapSearchKind; q: string; asOf?: string | null; within?: string | null; ctx?: string | null }): Promise<MapSearchResponse | MapBuilding> {
  return mapFetch(envPath(environment, `access_map/search?${mapQuery({ kind: p.kind, q: p.q, as_of: p.asOf, within: p.within, ctx: p.ctx })}`))
}

export function fetchMapPaths(environment: string, p: { root: string; dir: MapDir; asOf?: string | null; after?: number; limit?: number; detail?: boolean; review?: boolean; reviewFirst?: boolean }): Promise<MapPathsResponse | MapBuilding> {
  return mapFetch(envPath(environment, `access_map/paths?${mapQuery({ root: p.root, dir: p.dir, as_of: p.asOf, after: p.after, limit: p.limit, detail: p.detail ? 1 : undefined, review: p.review ? 1 : undefined, first: p.reviewFirst ? 'review' : undefined })}`))
}

export function fetchMapFind(environment: string, p: { root: string; dir: MapDir; asOf?: string | null; q?: string; target?: string }): Promise<MapFindResponse | MapBuilding> {
  return mapFetch(envPath(environment, `access_map/find?${mapQuery({ root: p.root, dir: p.dir, as_of: p.asOf, q: p.q, target: p.target })}`))
}

/** Records that the image, the PDF or the CSV was taken (the file itself is built in the browser). */
export function logMapExport(environment: string, body: { format: 'png' | 'pdf' | 'csv'; root: string; dir: MapDir; as_of?: string | null; drawn: Record<string, number>; omitted: Record<string, number> }): Promise<{ logged: boolean }> {
  return apiFetch(envPath(environment, 'access_map/export_log'), { method: 'POST', body: JSON.stringify(body) })
}

export function fetchAdAccountChanges(environment: string, asOf?: string): Promise<AdAccountChangesReport> {
  return apiFetch(envPath(environment, `ad_account_changes${asOf ? `?as_of=${encodeURIComponent(asOf)}` : ''}`))
}

export function fetchOktaAdminsReport(environment: string, asOf?: string): Promise<OktaAdminsReport> {
  return apiFetch(envPath(environment, `okta_admins${asOf ? `?as_of=${encodeURIComponent(asOf)}` : ''}`))
}

export function fetchCrossChecks(environment: string): Promise<CrossChecksResponse> {
  return apiFetch(envPath(environment, 'cross_checks'))
}

export function fetchConfigSnapshots(environment: string, kind?: string): Promise<{ snapshots: ConfigSnapshotListEntry[] }> {
  return apiFetch(envPath(environment, `config_snapshots${kind ? `?kind=${encodeURIComponent(kind)}` : ''}`))
}

export function fetchConfigSnapshotDiff(environment: string, older: number, newer: number): Promise<ConfigSnapshotDiff> {
  return apiFetch(envPath(environment, `config_snapshots/diff?older=${older}&newer=${newer}`))
}

export function fetchConfigSnapshotExport(environment: string, snapshotId: number): Promise<Record<string, unknown>> {
  return apiFetch(envPath(environment, `config_snapshots/export?snapshot_id=${snapshotId}`))
}

/** Starts a background capture (Okta admins, or the Okta status of every OPA principal). */
export function startOktaCapture(environment: string, kind: 'okta_admins' | 'opa_principal_status' | 'inventory_counts' | 'mfa_aggregates' | 'ad_accounts' | 'okta_apps_policies'): Promise<{ started: boolean; already_running: boolean; started_at?: string | null }> {
  return apiFetch(envPath(environment, 'okta_snapshots/capture'), { method: 'POST', body: JSON.stringify({ kind }) })
}

/** Records that an Access Explorer export was taken: the view, the format, the subject's id, whether filters applied and the row count. Never a name. */
export function logAccessExplorerExport(environment: string, body: { view: string; format: 'csv' | 'md'; subject_id: string | null; resource_ref?: string; filtered: boolean; rows: number }): Promise<{ logged: boolean }> {
  return apiFetch(envPath(environment, 'access_explorer/export_log'), { method: 'POST', body: JSON.stringify(body) })
}

/** Records in the audit log that an export of the report was taken. */
export function logOktaAdminsExport(environment: string, format: 'csv' | 'md', asOf?: string): Promise<{ logged: boolean }> {
  return apiFetch(envPath(environment, 'okta_admins/export_log'), { method: 'POST', body: JSON.stringify({ format, as_of: asOf ?? null }) })
}

/** Admin-only aggregate of counts for the executive dashboard. */
export function fetchOverview(environment: string, asOf?: string, weeks?: number): Promise<Overview> {
  const params = new URLSearchParams({ environment })
  if (asOf) params.set('as_of', asOf)
  if (weeks) params.set('weeks', String(weeks))
  params.set('tz', browserZone())  // 5.58.0: the heat map is bucketed in the viewer's own time zone
  return apiFetch(`/api/overview?${params.toString()}`)
}

/** The names behind the Overview's privileged sign-in / MFA figures. Admin-only; every read is audited. */
export function fetchPrivilegedPeople(environment: string, asOf?: string, weeks?: number): Promise<{ weeks: number; people: PrivilegedPerson[]; generated_at: string; note: string }> {
  const params = new URLSearchParams({ environment })
  if (asOf) params.set('as_of', asOf)
  if (weeks) params.set('weeks', String(weeks))
  return apiFetch(`/api/overview/privileged?${params.toString()}`)
}

/** The named list behind an Overview count (C1 or C5). Admin-only; every read is audited. */
export function fetchPeopleList(environment: string, list: NamedPeopleList['list'], asOf?: string): Promise<NamedPeopleList> {
  const params = new URLSearchParams({ environment, list })
  if (asOf) params.set('as_of', asOf)
  return apiFetch(`/api/overview/people?${params.toString()}`)
}


// ── Evidence package (5.53.0) ────────────────────────────────────────────

function evidencePrepareUrl(environment: string): string {
  return `/api/evidence_packages/prepare?environment=${encodeURIComponent(environment)}`
}

/** The coverage check of a period: gap, zero-event, pruned and before-archive days, and the control matrix preview. Starts nothing. */
export function checkEvidencePackage(environment: string, period: EvidencePeriod, environmentId?: string, framework?: FrameworkId): Promise<EvidenceCoverage> {
  return apiFetch(evidencePrepareUrl(environment), {
    method: 'POST', body: JSON.stringify({ ...period, environment_id: environmentId, check_only: true, ...(framework ? { framework } : {}) }),
  })
}

/** Starts a build. Local mode answers 202 with the job; hosted mode answers 202 StepUpRequired first (nothing is built until the
 * MFA approval returns and the save runs). The server refuses unacknowledged gap days and a period with no coverage. */
export function prepareEvidencePackage(
  environment: string, period: EvidencePeriod, gapsAcknowledged: boolean, environmentId?: string, framework?: FrameworkId,
): Promise<EvidenceJobStarted | StepUpRequired> {
  return apiFetch(evidencePrepareUrl(environment), {
    method: 'POST', body: JSON.stringify({ ...period, gaps_acknowledged: gapsAcknowledged, environment_id: environmentId, ...(framework ? { framework } : {}) }),
  })
}

export function fetchEvidencePackage(jobId: string): Promise<EvidenceJob> {
  return apiFetch(`/api/evidence_packages/${encodeURIComponent(jobId)}`)
}

/** A plain GET with the session cookie; the server answers an attachment, repeatable for 15 minutes. */
export function evidencePackageDownloadUrl(jobId: string): string {
  return `/api/evidence_packages/${encodeURIComponent(jobId)}/download`
}

// ── Okta OIDC app: keys and the connection test (5.64.0) ─────────────────
// Key state needs the Settings unlock; creating and promoting a key need a fresh MFA in hosted mode (StepUpRequired first).
export function fetchOktaKeyState(name: string): Promise<{ state: OktaKeyState; okta_auth: OktaAuthMethod; client_id: string }> {
  return apiFetch(`/api/environments/${encodeURIComponent(name)}/okta/key`)
}

export function createOktaKey(name: string): Promise<{ jwk: OktaPublicJwk; state: OktaKeyState } | StepUpRequired> {
  return apiFetch(`/api/environments/${encodeURIComponent(name)}/okta/key`, { method: 'POST', body: JSON.stringify({}) })
}

export function promoteOktaKey(name: string): Promise<{ promoted: boolean; kid: string; test: OktaTestReport; state: OktaKeyState } | StepUpRequired> {
  return apiFetch(`/api/environments/${encodeURIComponent(name)}/okta/key/promote`, { method: 'POST', body: JSON.stringify({}) })
}

/** One read per feature, statuses only. `key: 'pending'` tests the new key before it is promoted. */
export function testOktaConnection(name: string, options: { key?: 'active' | 'pending'; method?: OktaAuthMethod } = {}): Promise<OktaTestReport> {
  return apiFetch(`/api/environments/${encodeURIComponent(name)}/okta/test`, { method: 'POST', body: JSON.stringify(options) })
}

// ── Change history (5.65.0) ───────────────────────────────────────────────
function historyQuery(q: Record<string, string | number | undefined | null>): string {
  const p = new URLSearchParams()
  for (const [k, v] of Object.entries(q)) if (v !== undefined && v !== null && v !== '') p.set(k, String(v))
  const s = p.toString()
  return s ? `?${s}` : ''
}

export function fetchChangeHistory(environment: string, query: HistoryQuery): Promise<HistoryFeed> {
  return apiFetch(envPath(environment, `change_history${historyQuery({ ...query })}`))
}

export function fetchChangeHistoryObject(environment: string, type: string, id: string): Promise<HistoryObjectResponse> {
  return apiFetch(envPath(environment, `change_history/object${historyQuery({ type, id })}`))
}

/** One version's own before and after (`version`), or the states after two versions of the same object (`from` and `to`). Version ids only: the server resolves the sealed items. */
export function fetchChangeHistoryDiff(environment: string, type: string, id: string, pick: { version: number } | { from: number | 'base'; to: number }): Promise<HistoryDiff> {
  return apiFetch(envPath(environment, `change_history/diff${historyQuery({ type, id, ...pick })}`))
}

export function fetchChangeHistoryStatus(environment: string): Promise<HistoryStatus> {
  return apiFetch(envPath(environment, 'change_history/status'))
}

export function rebuildChangeHistory(environment: string): Promise<{ started: boolean; derive_started: boolean }> {
  return apiFetch(envPath(environment, 'change_history/rebuild'), { method: 'POST', body: JSON.stringify({}) })
}

/** Saves a file the server built (CSV of the filtered feed, JSON of one object); the server audit-logs the export. */
export async function downloadChangeHistory(environment: string, kind: 'csv' | 'json', query: Record<string, string | number | undefined | null>): Promise<void> {
  const tail = kind === 'csv' ? 'change_history/feed.csv' : 'change_history/export.json'
  const res = await apiRequest(envPath(environment, `${tail}${historyQuery(query)}`))
  const blob = await res.blob()
  const match = /filename="([^"]+)"/.exec(res.headers.get('Content-Disposition') ?? '')
  const href = URL.createObjectURL(blob)
  const a = document.createElement('a')
  a.href = href
  a.download = match?.[1] ?? (kind === 'csv' ? 'change-history.csv' : 'change-history.json')
  document.body.appendChild(a)
  a.click()
  a.remove()
  setTimeout(() => URL.revokeObjectURL(href), 10_000)
}
