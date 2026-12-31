export type IngestionScope = 'curated' | 'all'

export interface SyncSchedule {
  enabled: boolean
  run_time: string // "HH:MM", UTC (used when interval_hours is null)
  interval_hours?: number | null // null/absent = one run a day at run_time; 1..168 = a full refresh every N hours
  ingestion_scope: IngestionScope
  retention_days: number | null
  retention_max_size_mb: number | null
  /** 5.61.0: read Okta's apps, policies, groups and devices on each refresh (default on; the stored snapshots are kept when off). */
  okta_apps_policies_capture?: boolean
  /** 5.65.0: states of each Okta policy and app kept in Change history (2 to 100, default 5). */
  change_history_versions_kept?: number
}

export interface Environment {
  // The real, stable environment_id (a random UUID4, server/serve.py's
  // _public_entry -- see create_secret_folders.py's Phase 1 UUID
  // migration, docs/fast-follow-redesign.md) -- unambiguous even when two
  // different owners each have an environment named the same thing
  // (confirmed exploitable without this: an admin's edit/share/delete
  // could silently target the wrong owner's environment, and the admin
  // listing could silently drop one of two same-named entries). Carries no
  // information about the owner or display name, unlike the retired
  // "{owner}::{name}" storage_name this replaced -- safe to appear in a
  // URL, browser history, or support screenshot. Send this, not `name`,
  // on any admin-override mutation (share/delete/edit) where ambiguity is
  // possible -- see EnvironmentManagerDialog.tsx.
  id: string
  name: string
  // Per-user environment scoping (server-hosted, logged-in deployments only --
  // both are always true for a local/standalone run, since there's only ever
  // one unscoped owner). `shared` = visible to every other logged-in user;
  // `is_own` = owned by whichever identity is asking right now. A saved
  // environment can be private to one owner (is_own=true, shared=false, only
  // that owner ever sees it), shared by its owner (is_own=true, shared=true),
  // or someone else's shared environment (is_own=false, shared=true) -- the
  // backend never reveals WHO another owner is, just whether it's yours.
  shared: boolean
  is_own: boolean
  /** 5.40.7 (UI-07): true when this row's NAME resolves to this very row
   * for the caller -- i.e. it is what activating, syncing or reporting by
   * that name would act on. False for another owner's private row (admin
   * view) and for a shared row hidden by the caller's own same-named
   * environment. Older servers omit it (treated as is_own || shared). */
  addressable?: boolean
  /** 5.42.0: what the CALLER may do with this environment -- the server's
   * own resolution (an owner's rows are all "allow", source "owner"). The
   * UI only mirrors it; the server enforces it. Older servers omit it. */
  permissions?: Record<SharedCapabilityKey, EffectivePermission>
  /** 5.42.0, admins only: this environment's stored overrides (a capability
   * absent here inherits the global default). */
  permission_overrides?: Partial<Record<SharedCapabilityKey, PermissionValue>>
  /** 5.53.0: an opaque token that changes when this environment's connection settings (OPA domain, team, Okta URL) change.
   * The list every screen reads no longer carries those settings, so the tenant scope (UI-05) keys on this instead. */
  scope?: string
}

/** 5.53.0: an environment as the Settings screens read it (GET /api/settings/environments, after the MFA unlock): the
 * switcher's row plus its non-secret configuration. */
export interface SettingsEnvironment extends Environment {
  base_domain: string
  team_name: string
  key_id: string
  okta_url: string
  has_okta_token: boolean
  /** 5.64.0: how the tool signs in to Okta ('token' unless the OIDC app was chosen), the app's client id, and whether a key is stored. */
  okta_auth?: OktaAuthMethod
  okta_client_id?: string
  has_okta_oidc_key?: boolean
  sync_schedule: SyncSchedule
  /** 5.53.0: the stored "Who can build evidence packages" choice (owners and admins only). */
  evidence_builders?: EvidenceBuilders
}

// ── Shared-environment permissions (5.42.0) ──────────────────────────────

export type SharedCapabilityKey =
  | 'view_archive' | 'live_read' | 'tenant_write' | 'import_csv' | 'reset_watermark' | 'sync_now' | 'sync_settings'
  | 'build_evidence_package'

export type PermissionValue = 'allow' | 'deny'
/** A stored setting: "inherit" is the absence of one. */
export type PermissionSetting = PermissionValue | 'inherit'
/** Where an effective value came from ("user" = an exception for the
 * caller themself, 5.43.0). */
export type PermissionSource = 'owner' | 'user' | 'override' | 'default' | 'built_in'

export interface EffectivePermission {
  value: PermissionValue
  source: PermissionSource
}

export interface SharedCapability {
  key: SharedCapabilityKey
  label: string
  description: string
  builtin: PermissionValue
}

export interface SharedPermissionDefault extends EffectivePermission {
  updated_at: string | null
  updated_by: string | null
}

/** 5.43.0: a user as the login gates identify them -- the Okta issuer of
 * the gate that signed them in plus their Okta user id there (an id alone
 * is only unique within one Okta org). */
export interface GrantUser {
  issuer: string
  subject: string
}

/** 5.43.0: one capability allowed or denied to one user on one environment
 * (beats the environment's override). */
export interface SharedPermissionGrant extends GrantUser {
  email: string | null
  capability: SharedCapabilityKey
  value: PermissionValue
}

/** 5.43.0: a user a login gate has vouched for, for the exception picker. */
export interface KnownIdentity extends GrantUser {
  email: string | null
  last_seen_at: string
}

export interface SharedPermissionsResponse {
  capabilities: SharedCapability[]
  defaults: Record<SharedCapabilityKey, SharedPermissionDefault>
  environments: Record<string, {
    name: string
    shared: boolean
    overrides: Partial<Record<SharedCapabilityKey, PermissionValue>>
    /** 5.43.0 (older servers omit it). */
    grants?: SharedPermissionGrant[]
    effective: Record<SharedCapabilityKey, EffectivePermission>
  }>
  /** 5.43.0 (older servers omit it). */
  identities?: KnownIdentity[]
}

/** 5.42.0: an Environments change answered "approve it with MFA first"
 * (hosted mode). Nothing has changed yet; the browser takes action_id
 * through the gate's /step-up and the change is applied on the way back. */
export interface StepUpRequired {
  step_up_required: true
  action_id: string
  action: string
}

export interface EnvironmentsResponse {
  environments: Environment[]
  active: string | null
  /** 5.40.7 (UI-07): the active environment's id -- compare rows by this,
   * never by name (an admin sees several owners' same-named rows). */
  active_id?: string | null
}

export interface SettingsEnvironmentsResponse extends Omit<EnvironmentsResponse, 'environments'> {
  environments: SettingsEnvironment[]
}

/** 5.53.0: GET /api/settings/status. Hosted: whether this sign-in has passed the MFA that opens Settings and Updates, and
 * how long is left (computed by the server; the browser never compares its clock with the server's). Local mode: no MFA. */
export interface SettingsStatus {
  mode: 'hosted' | 'local'
  mfa: boolean
  unlocked: boolean
  unlocked_until: string | null
  seconds_left: number
  local_notice: string | null
}

/** 5.62.0: one add-on's state (GET /api/addons). Anyone signed in gets `active`; administrators get the rest. */
export interface AddonStatus {
  name: string
  title: string
  active: boolean
  enabled: boolean
  installed?: boolean
  version?: string | null
  state?: 'not_installed' | 'off' | 'on' | 'refused'
  reason?: string | null
  reason_text?: string | null
  signed_by?: string | null
  core_version?: string
  other_versions?: string[]
  /** Folder Builder only, while it is on: whether a change needs a fresh MFA, and how long the caller's unlock has left. */
  unlock?: { required: boolean; seconds_left: number }
}

export interface AddonsResponse {
  addons: Record<string, AddonStatus>
  mode: 'hosted' | 'local'
  /** Administrators only: requests that were not reads and that the tool's transport refused (always 0 unless something is wrong). */
  refused_writes?: number
}

/** One archive left behind by a deleted environment (DATA-12). */
export interface OrphanedArchive {
  environment_id: string
  event_count: number
  bytes: number
  oldest_published: string | null
  newest_published: string | null
  manifest_count: number
}

/** GET /api/environments/{name}/integrity (see audit_store.verify_ingestion_chain). */
export interface IntegrityResult {
  valid: boolean
  manifest_count: number
  broken_at: number | string | null
  reason: string | null
  head_hash?: string | null
  legacy_manifests?: number
  deep?: boolean
  deep_applicable?: boolean
  verified_rows?: number
  unverifiable_rows?: number
  checked_at?: string | null
}

export interface SyncStepEvent {
  key: string
  status: 'start' | 'progress' | 'done'
  detail: string | null
}

export interface SyncState {
  environment: string
  last_synced_at: string | null
  /** Set only by a SUCCESSFUL sync as of 5.40.2 (DATA-05). */
  last_sync_completed_at: string | null
  last_sync_status: string | null
  last_sync_error: string | null
  total_events_ingested: number
  ingestion_scope: IngestionScope
  /** When a sync last STARTED (5.40.2). Older servers omit it. */
  last_sync_attempt_at?: string | null
  /** When a CSV import last ran (5.40.2, DATA-03 -- imports no longer move
   * the live-sync watermark). Older servers omit it. */
  last_import_at?: string | null
  /** 5.51.0: what the last scheduled and the last other refresh did to each part (state and a short message). */
  last_refresh?: { scheduled?: RefreshRecord | null; manual?: RefreshRecord | null } | null
}

// ── The combined Refresh (5.51.0) ──────────────────────────────────────────────────────────────────────────────
export type RefreshPartName = 'opa' | 'okta' | 'log'
export type RefreshPartState = 'not_requested' | 'pending' | 'running' | 'ok' | 'refused' | 'error' | 'skipped' | 'cancelled' | 'timed_out' | 'partial'
export interface RefreshStepEvent { key: string; status: 'start' | 'progress' | 'done' | 'error'; detail: string | null }
export interface RefreshPart {
  state: RefreshPartState
  message?: string
  steps?: RefreshStepEvent[]
  /** The OPA scan's ordered step list as [key, label] (the server owns the wording). */
  step_defs?: [string, string][]
  started_at?: string
  finished_at?: string
  built_at?: string
  counts?: Record<string, number>
  warnings?: number
  events_new?: number
  mode?: string | null
  /** For a failed OPA scan: the audit entry that records it, e.g. "access_scan.failed (OpaApiError: 403)". */
  audit_line?: string
  adopted?: boolean
  /** The Okta scan's four sub-parts. */
  sub?: Record<string, { state: string; message?: string }>
}
export interface RefreshStatus {
  status: 'idle' | 'running' | 'done'
  job_id: string | null
  trigger: 'manual' | 'scheduled' | 'explorer' | null
  started_at: string | null
  finished_at: string | null
  parts_requested: RefreshPartName[]
  parts: Record<RefreshPartName, RefreshPart>
  cancel_requested: boolean
  summary: string | null
  /** "you", "the schedule" or "another user": never a name. */
  started_by?: string | null
}
export interface RefreshRecord {
  finished_at: string | null
  trigger?: string | null
  parts: Partial<Record<RefreshPartName, { state: RefreshPartState; message?: string | null }>>
}
export interface RefreshStartResponse { started: boolean; already_running: boolean; job_id: string | null; upgrade_starting?: boolean }

/** GET /api/access/model: the stored OPA scan with when it was read. */
export interface AccessModelResponse {
  model: AccessModel
  built_at: string
  age_seconds: number | null
  source: 'memory' | 'cache'
  stale: boolean
  very_stale: boolean
  counts: Record<string, number>
  warnings: number
  modified_at: string | null
}

export interface SyncStatusResponse {
  status: 'idle' | 'running' | 'done' | 'error'
  /** "csv_import" while a CSV import holds the ingest slot (not a sync). */
  kind?: string
  steps: SyncStepEvent[]
  error: string | null
  result?: {
    inserted: number; scanned: number; since: string; chunks: number; pruned: number; cutoff: string | null
    /** 5.40.2: day-chunks that hit the page cap and were resumed from
     * their newest returned event (DATA-09), and the evidence chain head
     * sealed by this sync (DATA-04). Older servers omit both. */
    incomplete_chunks?: number
    chain_head?: string
  }
  sync_state: SyncState | null
  is_first_sync: boolean
}

/** 5.57.0: one finished refresh run in the Overview's history. `seconds` is null when the log entry had no usable length. */
export interface RefreshHistoryRun {
  started_at: string
  seconds: number | null
  outcome: 'ok' | 'failed_part' | 'stopped'
  trigger: 'manual' | 'scheduled' | 'other'
}

/** 5.58.0: the events heat map, read from the server's precomputed rollup (counts only). cells[day][hour], Monday first, in `timezone`. */
export interface HeatMapData {
  state: 'none' | 'building' | 'failed' | 'ready'
  progress: number
  /** Only when state is 'failed': a short reason and when the server will try again (UTC). */
  error?: { message: string; retry_at: string | null }
  timezone: string
  weeks: number
  from: string
  to: string
  days: string[]
  cells: number[][] | null
  total: number
  max: number
  busiest: { day: number; hour: number; events: number } | null
}

export interface AuditLogEntry {
  timestamp: string
  actor_email: string | null
  actor_sub: string | null
  action: string
  details: Record<string, unknown>
  // New as of 2026-09-30 (Okta's own System Log always captures both;
  // this log never did) -- undefined/null on any entry written before
  // this change, since neither was ever captured for those; rendered as
  // "—", not backfilled (there's no real data to backfill).
  client_ip?: string | null
  user_agent?: string | null
}

export type ComplianceControl = 'CC6' | 'CC7' | 'CC8'

/** 5.71.0: how closely a report's records relate to an item. Shown as a word (Closely, Partly, Loosely to partly, Loosely related), never as a score. */
export type MappingConfidence = 'high' | 'medium' | 'low_medium' | 'low'

/** 5.53.0: one mapped control from the server's control catalogue. 5.71.0: the three frameworks, with the relation, the rationale and the limits of each mapping. */
export interface ComplianceControlMapping {
  framework: string
  id: string
  status: 'proposed' | 'auditor-reviewed'
  confidence?: MappingConfidence
  rationale?: string
  limits?: string[]
}

export type FrameworkId = 'soc2' | 'iso27001_2022' | 'sox_itgc'

export interface FrameworkInfo {
  id: FrameworkId
  name: string
  short: string
  cite: string
  /** The framework's own notes, one paragraph each (SOX: the scoping sentence, the grouping note and the identifier sentence). */
  note: string[]
  item_word: string
  areas: { id: string; name: string }[]
  items: { id: string; label: string; area: string; no_report?: { reason: string } }[]
}

/** 5.71.0: GET /api/frameworks, static data shipped with the version. */
export interface FrameworksResponse {
  version: string
  texts: { label: string; disclaimer: string; non_affiliation: string; no_report: string; zero_rows: string; repeat_note: string; sox_objective_prefix: string }
  frameworks: FrameworkInfo[]
}

export interface ScopeBadgeInfo { kind: 'curated' | 'everything'; text: string; description: string }

export interface GroupingReport { key: string; label: string; relation: string; confidence: MappingConfidence; rows: number; rationale: string; limits: string[]; known_limits: string[] }
export interface GroupingEvidence { source: 'archive' | 'change_history'; title: string; rows: number; text: string; relation: string; confidence: MappingConfidence; rationale: string; limits: string[] }
export interface GroupingItem {
  id: string; cite: string; label: string; area: string; area_name: string
  /** The label every screen and file shows: SOX objectives carry their prefix ("Objective (this project's wording): ..."). */
  display_label: string
  reports: GroupingReport[]; evidence: GroupingEvidence[]; no_report: string | null
}
/** 5.71.0: GET /api/environments/<name>/groupings. Never carries a total across items, a percentage or a status. */
export interface FrameworkGroupings {
  framework: { id: FrameworkId; name: string; short: string; item_word: string; cite: string }
  period: { start: string; end: string }
  has_coverage: boolean
  scope: ScopeBadgeInfo
  data_as_of: string | null
  /** The coverage the disclaimer points at: the sheet's own sentence from the same snapshot. */
  coverage: { sentence: string; gap_days: number; before_the_archive_began_days: number; after_data_as_of_days: number; data_as_of: string | null; text: string }
  label: string
  disclaimer: string
  notes: string[]
  repeat_note: string
  zero_rows: string
  no_report: string
  objective_prefix: string
  archive: { events: number; sealed_when_read: number; sealed_later: number; not_sealed: number }
  areas: { id: string; name: string; items: GroupingItem[] }[]
  not_mapped: { key: string; label: string; reason: string; rows: number }[]
  not_mapped_heading: string
  catalogue_version: string
}

/** 5.71.0: GET /api/environments/<name>/reports/<key>/production, the "How this report was produced" sheet. */
export interface ReportSheet {
  title: string
  identity: { report: string; report_key: string; ocw_version: string; catalogue_version: string; environment: string; source: string; generated_at: string }
  selection: { event_types: string[]; period: { start: string; end: string }; period_sentence: string; no_other_filter: string; order: string }
  counts: {
    total: number; rows_in_file: number; by_type: Record<string, number>; by_outcome: Record<string, number>; first_event: string | null; last_event: string | null
    by_source: { read_through_the_api: number; imported_from_a_system_log_csv: number }
    kept_since: Record<string, string | null>; kept_since_lines: string[]; zero_event_types: string[]
  }
  truncation: string
  /** False for a package sheet of a report that has no report file in that package. */
  has_file?: boolean
  coverage: {
    days_in_period: number; days_the_archive_read: number; gap_days: number; zero_event_days: number; pruned_days: number; before_the_archive_began_days: number
    after_data_as_of_days: number; archive_start: string | null; data_as_of: string | null; scope: ScopeBadgeInfo; sentence: string
    /** The coverage statement: days read, gap days, the days before the archive began and after the newest data (only when there are some) and the data-as-of time. */
    text: string
  }
  integrity: { chain_head: string | null; rows: number; sealed_when_read: number; sealed_later: number; not_sealed: number; sentence: string }
  exclusions: { known_limits: string[]; mappings: { framework: string; short: string; name: string; mappings: { id: string; cite: string; relation: string; rationale: string; limits: string[] }[]; not_mapped: string | null; note: string[] }[] }
  columns: Record<string, string>
  independent_count: { api: string; console: string; note: string }
  statement: string
  disclaimer: { label: string; text: string }
  methodology: string
  sox_scoping?: string
}

export interface ComplianceReportDef {
  key: string
  label: string
  control: ComplianceControl
  /** 5.53.0: the controls this report is mapped to; older servers omit both fields. */
  controls?: ComplianceControlMapping[]
  mapping_status?: 'proposed' | 'auditor-reviewed'
  /** 5.53.0: plain-text note on what the report shows and how rows are chosen, and its known limits. */
  methodology?: string
  known_limits?: string[]
  /** 5.71.0: the frameworks this report proposes nothing under, and why. */
  not_mapped?: { framework: string; reason: string }[]
  description: string
  event_types: string[]
  count?: number
}

export interface ComplianceReportTarget {
  id: string
  type: string
  alternateId: string
  displayName: string
}

export interface ComplianceReportRow {
  uuid: string
  user: string
  actor_alternate_id: string | null
  action: string
  event_type: string
  timestamp: string
  resource: string
  resource_type: string
  resource_type_detail: string
  resource_id: string
  resource_alternate_id: string
  /** 5.58.1: a second target a row needs next to the affected resource -- "Granted to" (admin privilege grants: the
   * person who received the role), "Added to group" / "Removed from group", "On server". Empty when the event has none.
   * Optional so an older server's rows still type-check. */
  related_label?: string
  related_resource?: string
  related_alternate_id?: string
  related_id?: string
  outcome: string
  /** Why the outcome was what it was -- empty on most success rows, a
   * real string on a denial/failure (e.g. "Authenticator method
   * unanswered"). From Okta's own outcome.reason. */
  outcome_reason: string
  /** From Okta's own client.ipAddress -- empty for system-triggered
   * events with no originating client (e.g. PAM credential rotation). */
  client_ip: string
  /** Short "{city}, {state}, {country}" string from Okta's own
   * client.geographicalContext -- empty when client_ip is. */
  client_geo: string
  /** Okta's own transaction/request id for this event -- lets an admin
   * jump from this row to the exact matching entry in Okta's own System
   * Log UI/API for follow-up investigation. */
  request_id: string | null
  targets: ComplianceReportTarget[]
}

// UI-03/DATA-07 (external review, 2026-10-05): rows is capped at `limit`
// (1000 by default, 5000 max) server-side -- total is the REAL, uncapped
// count for the same filters (audit_store.count_events), and truncated is
// true whenever rows.length < total. Without these, a report silently
// held only the newest `limit` events with nothing on screen saying so,
// dropping the oldest part of a long evidence window.
export interface ComplianceReportResponse {
  report: string
  environment: string
  rows: ComplianceReportRow[]
  total: number
  truncated: boolean
}

/** GET /api/resources/{id}/history -- same ComplianceReportRow shape as
 * every report, just scoped to one resource's own id instead of one
 * report_key's event types. See audit_store.resource_history.
 * total/truncated: see ComplianceReportResponse's comment above. */
export interface ResourceHistoryResponse {
  resource_id: string
  environment: string
  rows: ComplianceReportRow[]
  total: number
  truncated: boolean
}

export type BannerVariant = 'info' | 'warning' | 'danger'

export interface BannerConfig {
  enabled: boolean
  message: string
  variant: BannerVariant
  dismissible: boolean
}

/** GET /api/upgrade/status (5.46.0): the opt-in, notify-only update check and the pinned signing keys. */
export type UpdateFrequency = 'daily' | 'manual' | 'off'

export interface UpgradeKey {
  key_id: string
  role: 'release' | 'standby'
  alg: string
  status: 'active' | 'retired' | 'revoked'
  since: string
  revoked_at: string | null
}

export interface UpgradeRevocation {
  serial: number | null
  issued_at: string | null
  applied_at: string | null
  reason: string | null
  advisory_url: string | null
  revoked: string[]
  added: string[]
  signed_by: string | null
  source: string | null
}

export interface UpgradeStatus {
  installed_version: string
  installed_at: string | null
  check: {
    enabled: boolean
    source: 'env_off' | 'env_on' | 'setting' | 'default_off'
    env_locked: boolean
    env_invalid_value: string | null
    prompt_needed: boolean
    share_version: boolean
    mirror: boolean
    /** 5.48.0: the optional two-person rule for upgrades (off by default). */
    second_approval?: boolean
    /** 5.72.1: set when the updates settings file cannot be trusted; the two-person rule is then on and upgrades are refused until it is repaired. */
    settings_damaged?: { file: string; cause: string } | null
    /** 5.49.0: the release channel and who set it (absent on servers without channels). */
    channel?: 'stable' | 'prerelease'
    channel_source?: 'env' | 'setting' | 'default'
    /** null until an admin has answered the one-time question. */
    frequency: UpdateFrequency | null
    /** The release-check URL this server uses (the default, or a configured mirror). */
    url?: string
  }
  latest: {
    version: string
    published_at: string | null
    release_url: string | null
    signed_artifact: boolean | null
    /** 5.49.0: the newest release is a pre-release (only when the prerelease channel is on). */
    prerelease?: boolean
    size: number | null
    notes_title: string | null
    notes: string | null
  } | null
  update_available: boolean
  last_check: {
    at: string | null
    status: 'ok' | 'error' | 'rate_limited' | null
    code: string | null
    next_at: string | null
    consecutive_failures: number
    failing_since: string | null
    by: string | null
  }
  signing_keys: { pinned: boolean; serial: number | null; error: string | null; keys: UpgradeKey[] }
  /** The revocation applied in the last 30 days, if any (drives the red notice). */
  revocation: UpgradeRevocation | null
  server: { time: string; zone: string | null; utc_offset_minutes: number }
  /** 5.48.0: the in-app upgrade flow (absent in older servers and in fixtures that predate it). */
  upgrade_run?: UpgradeRun | null
  upgrade?: UpgradeView
}

/** 5.48.0: one health check of the updater (fixed ids, plain-text detail). */
export interface UpgradeHealthCheck { id: string; ok: boolean; detail: string }

/** The root-owned updater's current or last run (state.json, fields only). */
export interface UpgradeRun {
  correlation_id: string | null
  action: 'apply' | 'rollback' | 'restore' | string | null
  version_from: string | null
  version_to: string | null
  step: string | null
  result: 'completed' | 'rolled_back' | 'failed' | 'failed_needs_operator' | null
  reason_code: string | null
  /** 5.51.0: the updater's own words (what happened, whether anything changed, what to do). Runs recorded by an earlier release have none. */
  reason_text?: string | null
  changed?: string | null
  next_step?: string | null
  started_at: string | null
  updated_at: string | null
  seconds: number | null
  failed_step: string | null
  operator_reason: string | null
  bundle: { name: string; size: number; sha256: string } | null
  schema_before: number | null
  schema_after: number | null
  steps_done?: { step: string; at: string; seconds: number; detail?: Record<string, string | number | boolean | string[]> }[] | null
  /** 5.60.0: how long the maintenance page was up in this run, in seconds (absent for runs by an older updater). */
  maintenance_seconds?: number | null
  chain_heads_recorded?: number | null
  step_started_at?: string | null
  /** 5.60.0: how far the backup (or putting a backup back) is, measured by the updater. */
  operator_closed_at?: string | null
  operator_closed_by?: string | null
  progress?: { phase: string | null; stage?: string | null; pct: number | null; rate_bps?: number | null; eta_s?: number | null; elapsed_s?: number | null; label?: string } | null
  health?: UpgradeHealthCheck[] | null
  rollback_health?: UpgradeHealthCheck[] | null
  rolled_back_to?: string | null
  rollback_seconds?: number | null
  failure?: { step: string | null; reason_code: string | null; detail: string | null; at: string | null } | null
  signed_by?: string | null
  sha256?: string | null
  requested_by?: string | null
  backup?: { name: string; size: number; integrity: string } | null
  manifest?: { migrations?: UpgradeMigration[]; expected_schema_version?: number | null } | null
  downtime_estimate_seconds?: number | null
}

export interface UpgradeMigration { version: number; since: string | null; rollback_safe: boolean; description?: string | null }

/** `kind: 'advice'` is a line that is optional to act on (shown with an information icon, never a pass or a failure). */
export interface UpgradePreflightItem { id: string; ok: boolean; text: string; kind?: 'advice' }

/** The signed release information the admin reviews before approving (server/updater/upgrade.py build_preview). */
export interface UpgradePreview {
  version: string
  installed_version: string
  sha256: string
  file: string
  size: number | null
  key_id: string
  key_status: string | null
  key_since: string | null
  key_role: string | null
  signed_at: string | null
  manifest: {
    min_upgrade_from: string | null
    downtime_estimate_seconds: number | null
    migrations: UpgradeMigration[]
    expected_schema_version: number | null
    changelog_excerpt: string | null
    nginx_template_changed: boolean
    activator_version: string | null
    built_at: string | null
  }
  manifest_source: string
  checked_at: string
  db_bytes?: number | null
  /** Where the updater keeps the pre-upgrade copies, and the free space the preflight saw. */
  backup_dir?: string
  free_bytes?: { opt: number | null; data: number | null }
  /** Releases between the installed one and the target, when the server knows them (not sent today). */
  crosses?: string[]
  preflight: UpgradePreflightItem[]
  preflight_ok: boolean
}

export interface UpgradeScheduleEntry {
  correlation_id: string
  version: string
  sha256: string
  when_utc: string
  entered: string | null
  entered_tz: string | null
  status: 'scheduled' | 'started' | 'missed' | 'cancelled' | 'replaced'
  actor_email: string | null
  approved_at: string
  key_id: string | null
}

export interface UpgradeBackup { name: string; size: number | null; taken_at: string; taken_before: string | null; integrity: string | null }

export interface UpgradeHistoryRow {
  correlation_id: string | null
  action: string | null
  version_from: string | null
  version_to: string | null
  result: string | null
  reason_code: string | null
  reason_text?: string | null
  changed?: string | null
  next_step?: string | null
  started_at: string | null
  updated_at: string | null
  seconds: number | null
  backup: string | null
  bundle: string | null
  /** 5.60.0: true when the updater kept a report for this run (older runs have none). */
  report?: boolean
  report_result?: string | null
  archive_state?: string | null
}

export interface UpgradeView {
  run: UpgradeRun | null
  updater: { ready: boolean; reason: string | null; activator: string | null; message: string }
  preview: UpgradePreview | null
  schedule: UpgradeScheduleEntry | null
  last: { kind: string; version: string | null; at: string; correlation_id: string | null; message?: string } | null
  pending_approval: {
    kind: 'apply' | 'schedule' | 'reschedule'
    version: string
    sha256: string
    when_utc: string | null
    entered: string | null
    first_email: string | null
    created_at: string
    expires_at: string
    correlation_id: string
    mine: boolean
  } | null
  settings: { second_approval: boolean }
  rejection: { correlation_id: string; code: string; message: string; at: string | null; reason_text?: string | null; changed?: string | null; next_step?: string | null } | null
  rollback: { available: boolean; until: string; to: string | null } | null
  /** The updater's published list of pre-upgrade copies (names, sizes, dates, integrity; no paths). */
  backups?: { backups: UpgradeBackup[]; updated_at: string; total_bytes: number | null } | null
  failures: Record<string, { count: number; last_code: string | null }>
  /** Updater self-refresh: set only while a refresh of the updater's own units and command failed or was skipped. */
  updater_files?: UpdaterFiles | null
  history: UpgradeHistoryRow[]
  zone: { iana: string | null }
  sync_hint: { last_sync_completed_at: string | null; daily_run_times_utc: string[]; interval_hours_utc?: number[] }
  step_up_required: boolean
  now: string
}

/** The one-line banner every signed-in user may see (GET /api/upgrade/notice). */
export type UpgradeNotice = UpgradeNoticeBase & UpgradeNoticeAdminExtras

/** 5.53.0: what administrators also get from the notice, so the Updates badge, the key-revocation banner and the progress
 * card work while Updates is locked. Never settings, keys or backups. */
export interface UpgradeNoticeAdminExtras {
  update_available?: string | null
  revocation?: UpgradeRevocation | null
  run?: UpgradeNoticeRun | null
}

/** The upgrade run as the notice carries it (server NOTICE_RUN_FIELDS): progress only, no step details, check text or failure text. */
export interface UpgradeNoticeRun {
  correlation_id: string | null
  action: string | null
  version_from: string | null
  version_to: string | null
  step: string | null
  result: UpgradeRun['result']
  reason_code: string | null
  failed_step: string | null
  started_at: string | null
  updated_at: string | null
  seconds: number | null
  rolled_back_to: string | null
  step_started_at: string | null
  backup?: { size: number | null; integrity: string | null } | null
  steps_done?: { step: string; at: string; seconds: number }[] | null
  health?: { id: string; ok: boolean }[] | null
}

export type UpgradeNoticeBase =
  | { kind: 'none' }
  | { kind: 'available'; version: string }
  | { kind: 'scheduled'; version: string; when_utc: string; downtime_estimate_seconds: number | null }
  | { kind: 'running'; version: string | null; started_at: string | null; step?: string | null }
  | { kind: 'failed'; result: string; version: string | null; rolled_back_to: string | null; at: string | null; archive_restored?: boolean; nothing_changed?: boolean }

export type StepUpRequiredOrResult = StepUpRequired | UpgradeRequestResult

export type UpgradeRequestBody =
  | { kind: 'apply'; version: string; sha256: string; acknowledged: boolean }
  | { kind: 'schedule' | 'reschedule'; version: string; sha256: string; acknowledged: boolean; when_utc: string; entered_tz?: string; entered_local?: string }
  | { kind: 'cancel' }
  | { kind: 'approve_second' }
  | { kind: 'rollback'; confirm: string }
  | { kind: 'restore'; confirm: string; backup?: string }
  | { kind: 'clear_failure' }
  | { kind: 'bundle'; include_hosts: boolean; for_correlation_id?: string }

export interface UpgradeRequestResult {
  kind: string
  correlation_id: string
  version?: string
  when_utc?: string
  awaiting_second_approval?: boolean
}

// Okta group IDs (not names) that gate login/admin rights across the whole
// dashboard -- see server/auth_gate.py + create_secret_folders.py's
// get/set_access_control_config. null means "not configured yet."
export interface AccessControlConfig {
  admin_group_id: string | null
  user_group_id: string | null
  restrict_login: boolean
}

// Phase 10: /api/access_control/save's response -- the config plus
// confirmation that THIS exact change was approved via a validated
// step-up MFA transaction (see Phase 3's pending_admin_actions), so the
// admin who just relied on that guarantee can see it confirmed instead
// of a generic "saved" toast.
export interface AccessControlSaveResponse extends AccessControlConfig {
  step_up_verified: boolean
  saved_at: string
}

export interface EnvironmentFormValues {
  // Only set when editing an EXISTING environment (see Environment.id) --
  // an admin editing another owner's environment needs this to
  // disambiguate from a same-named environment under a different owner.
  // Absent on a create (no id exists yet).
  id?: string
  name: string
  base_domain: string
  team_name: string
  key_id: string
  key_secret: string
  okta_url: string
  okta_api_token: string
  /** 5.64.0: 'token' (default) or 'oidc' (an OIDC API Services app, read-only by scope); the app's client id (not secret). */
  okta_auth?: OktaAuthMethod
  okta_client_id?: string
  /** 5.53.0: who may build evidence packages from this environment's archive: its owner only, or its owner and the people it is
   * shared with. A required choice in the form (preselected "owner"); a server older than 5.53.0 ignores it. */
  evidence_builders?: EvidenceBuilders
}

export type EvidenceBuilders = 'owner' | 'shared'

export interface ResourceGroup {
  id: string
  name: string
  description?: string
}

export interface Project {
  id: string
  name: string
}

export interface OpaGroup {
  id: string
  name: string
  roles: string[]
}

export interface CreateGroupResponse {
  created_in_okta: boolean
  pushed: boolean
  visible_in_opa: boolean
  group?: OpaGroup
  message?: string
  // Only present once visible_in_opa is true -- the server tries to add
  // the dashboard's own service account to every group it creates, so
  // callers don't have to do it manually. See ServiceAccountGroupStatus.
  service_account_added?: boolean
  service_account_warning?: string | null
}

export interface ServiceAccountInfo {
  id: string
  name: string
  group_ids: string[]
}

export interface FolderNode {
  id: string // client-only, for React keys / stable identity during edits
  name: string
  description: string
  children: FolderNode[]
}

export interface CsvRow {
  path: string
  description: string
  /** Only present when rows came from "Load Current Structure" (real OPA
   * folders), never from an actual CSV file on disk -- CSV load/save
   * only ever reads/writes path+description. */
  folder_id?: string
}

export interface PreviewTreeItem {
  path: string
  depth: number
  exists: boolean
  folder_id: string
  /** A folder with the same name already exists at this other path in the
   * project (never adopted as this path -- OPA decides on the create). */
  name_in_use_at?: string | null
}

export interface InvalidName {
  path: string
  name: string
}

export interface PreviewResponse {
  tree: PreviewTreeItem[]
  collisions: Record<string, string[]>
  /** Groups of planned paths whose names differ only by letter case. */
  case_variants?: string[][]
  invalid_names: InvalidName[]
}

export type ExecuteStatus = 'created' | 'skipped_exists' | 'error'

export interface ExecuteResultRow {
  path: string
  folder_id: string
  status: ExecuteStatus
  error_message: string
}

export interface ExecuteResponse {
  results: ExecuteResultRow[]
  collisions: Record<string, string[]>
  /** null when the results file could not be written (the run itself completed). */
  output_file: string | null
}

export interface ApiErrorBody {
  error: string
  /** 5.59.0: the one error shape (spec 11.1). Older servers send only `error`. */
  code?: string
  temporary?: boolean
  what_to_do?: string
  correlation_id?: string
  invalid_names?: InvalidName[]
  /** 502 "Saved, but could not connect": the record WAS written (FE-11). */
  saved?: boolean
  /** Machine-readable cause on some refusals (e.g. step-up "expired",
   * "already_consumed"; audit-log backfill "busy"; 5.42.0
   * "shared_permission_denied", "secrets_expired", "step_up_unavailable"). */
  reason?: string
  /** 5.53.0: a "settings_locked" refusal (403) names the scope that needs the MFA unlock. */
  scope?: string
  step_up_required?: boolean
  /** 5.52.0: a "busy_other_parts" refusal (409): the parts the running refresh is still working on, and the parts that were asked for. */
  running?: string[]
  missing?: string[]
  /** 5.42.0: the capability a shared_permission_denied refusal names. */
  capability?: string
  /** 5.42.0: the Environments change a step-up save applied (or refused). */
  action?: string
}

// ── Access Explorer ──────────────────────────────────────────────────────

export interface NamedRef {
  id: string
  name: string
  type?: string
}

export interface AccessResourceGroup {
  id: string
  name: string
  description?: string
  team_id?: string
  delegated_resource_admin_groups?: NamedRef[]
}

/** Every field the Project API returns (settings, counts, etc.) plus
 * resource_group_id, which build_access_model adds during the walk since
 * the Project object itself doesn't carry it. Kept as an open record
 * (rather than listing every field) so a "show everything" grid renders
 * new fields automatically if OPA's API grows more. */
export interface AccessProject extends Record<string, unknown> {
  id: string
  name: string
  resource_group_id: string
}

export interface AccessGroup {
  id: string
  name: string
  roles: string[]
  deleted_at?: string | null
}

/** The answer of POST /api/access/users/{id}/resource_access (5.66.0): the per-resource results plus where the person's Okta id came
 * from. `actor.state`: snapshot (the stored Okta lookup), okta_lookup (looked up live by the button), no_snapshot, not_in_snapshot,
 * not_permitted (no archive permission). `live` is true only for the explicit "Check since last sync" answer. */
export interface ResourceAccessResponse {
  results: Record<string, ResourceAccessInfo>
  live?: boolean
  actor?: { state: 'snapshot' | 'okta_lookup' | 'no_snapshot' | 'not_in_snapshot' | 'not_permitted'; lookup_at?: string | null }
}

export interface AccessUser {
  id: string
  name: string
  status?: string
  // "service" for an OPA-native Service User (e.g. this dashboard's own API
  // key) -- no Okta identity behind it, so no email/first/last name either.
  user_type?: 'human' | 'service'
  details?: { email?: string | null; first_name?: string | null; last_name?: string | null; full_name?: string | null }
  groups: NamedRef[]
  /** True when this user's groups could not be read while the model was built:
   * `groups` is then empty because of the error, not because they have none. */
  groups_error?: boolean
}

export interface PolicyPrincipals {
  user_groups: NamedRef[]
  workload_roles: NamedRef[]
}

/** One named resource a rule reaches (5.68.0: a label rule's servers are not rows of their own, see ServerSetRef). */
export interface ResolvedRow {
  kind: 'resolved'
  id: string
  name: string | null
  /** Raw selector_type (e.g. "secret" vs "secret_folder") -- resource_type
   * alone can't distinguish these, but System Log access-tracking only
   * works for one of them. See useUserResourceAccess. */
  resource_kind: string
  project_id: string | null
  project_name: string | null
  resource_group_id: string | null
  /** Only present for resource_kind "secret_folder" -- every secret nested anywhere in this folder's subtree (any depth). */
  child_secrets?: { id: string; name: string }[]
  /** Only present for SaaS/Okta/AD/database account kinds -- the account's OPA-internal id, which System Log events reference. */
  access_tracking_id?: string
  /** Only on relationship-derived resolutions -- which relationship/assignment produced this grant. */
  relationship_name?: string
  assignment_name?: string
  /** Accounts a selector was resolved to: the rule's own selector text, and the connection or domain the account is in. */
  via_selector?: string
  sub_label?: string | null
  /** Database / Active Directory accounts: the exact account name and whether it is unique among all accounts of that family. */
  account_name?: string | null
  name_unique?: boolean
  /** The object is in no project listing in the scan; `name` is the one the rule stored. */
  missing?: boolean
  server_id?: string
  server_name?: string | null
  /** Active Directory accounts limited to some servers: the scope in plain words, the servers it names (a set id into model.server_sets) and why not when it could not. */
  scope_text?: string
  scope_set?: string
  scope_reason?: UnresolvedReason
  server_os?: string | null
  server_os_type?: string | null
  /** A server reached by a label rule: matched across the team, by label. */
  label_scope?: 'team'
  matched_by?: string
  labels_matched?: string[][]
  /** Active Directory accounts (5.68.0). `owner` is the person an individual account belongs to (null: nobody). */
  account_type?: 'INDIVIDUAL' | 'SHARED' | null
  owner?: string | null
  owner_name?: string | null
  owner_in_scan?: boolean | null
  /** Whether the owner is a member of a group the rule's policy names (null: the owner's groups were not read). */
  owner_is_principal?: boolean | null
  match_status?: string | null
  upn?: string | null
}

/** A label rule's servers: stored once per distinct set in model.server_sets and shared between rules. */
export interface ServerSetRef {
  kind: 'server_set'
  set_id: string
  labels_matched: string[][]
  label_scope: 'team'
  matched_by: 'label'
  via_selector?: string
}

/** The part of a rule the scan could not name, with a category, a code and a reason. Never a list of guesses. */
export interface NotNamedRow {
  kind: 'not_named'
  heading: string
  rule_text: string
  reason: UnresolvedReason
  count?: number
  scope_text?: string
  scope_set?: string
}

/** A shared-by-name rule whose name matches no account today: it still matches one added later. */
export interface StandingRow {
  kind: 'standing_name'
  name: string
  heading: string
  note: string
  rule_text: string
  scope_text?: string
  scope_set?: string
}

export type PolicyRuleResolution = ResolvedRow | ServerSetRef | NotNamedRow | StandingRow

export interface UnresolvedReason {
  category: 'list_not_read' | 'rule_open' | 'rule_not_understood'
  code: string
  codes?: string[]
  text: string
}

export interface PolicyRulePrivilege {
  privilege_type: string
  flags: string[]
}

export interface PolicyRuleCondition {
  condition_type: string
  condition_value: Record<string, unknown>
}

export interface PolicyRule {
  name: string
  resource_type: string
  resource_type_label: string
  privileges: PolicyRulePrivilege[]
  conditions: PolicyRuleCondition[]
  resolutions: PolicyRuleResolution[]
  /** The rule matches nothing in the lists the scan read completely (5.68.0); it then has no rows. */
  empty?: { text: string }
}

export interface AccessPolicy {
  id: string
  name: string
  description: string
  active: boolean
  type?: string
  resource_group: NamedRef | null
  principals: PolicyPrincipals
  rules: PolicyRule[]
  /** Raw policy -> relationship link (see AccessRelationship below) --
   * empty for the vast majority of policies, which don't use the
   * relationship/assignment mechanism at all. Lets the Relationships tab
   * answer "which policies use this relationship" directly. */
  relationship_ids: string[]
}

// ── Access Explorer: tenant-wide resource inventory (Resources sub-tab) ──
// All six live-verified 2026-09-30 against a real tenant. Servers
// cover Windows/Linux/Gateway in one shape -- os_type distinguishes
// Windows/Linux, and a gateway is just a server whose services[] includes
// "broker" (confirmed live -- NOT a separate resource type/API).

export interface AccessServer {
  id: string
  hostname: string
  os_type: string
  os: string
  services: string[]
  state: string
  labels?: Record<string, string>
  managed: boolean
  access_address: string | null
  cloud_provider: string | null
  project_id: string
  project_name: string
  resource_group_id: string
  resource_group_name: string
}

export interface AccessSaasAccount {
  id: string
  privileged_resource_id?: string
  // Real field names confirmed live 2026-09-30 -- there is no
  // account_name field on the real API object (a prior version of this
  // type guessed wrong, causing every row to silently show a raw UUID
  // instead of a name). `name` is the human label (e.g. "Salesforce
  // account for example"), `username` is the login identity.
  name?: string
  username?: string
  project_id: string
  project_name: string
  resource_group_id: string
  resource_group_name: string
  [key: string]: unknown
}

export interface AccessOktaAccount {
  id: string
  okta_user_id?: string
  // Same real-field-names fix as AccessSaasAccount above.
  name?: string
  username?: string
  project_id: string
  project_name: string
  resource_group_id: string
  resource_group_name: string
  [key: string]: unknown
}

export interface AccessActiveDirectoryAccount {
  id: string
  account_name: string
  sam_account_name?: string
  upn?: string
  account_type?: 'INDIVIDUAL' | 'SHARED'
  match_status?: string
  matched_user?: NamedRef
  distinguished_name?: string
  sid?: string
  domain?: NamedRef
  email?: string
  account_status_detail?: string
  project_id: string
  project_name: string
  resource_group_id: string
  resource_group_name: string
}

export interface AccessDatabaseAccount {
  id: string
  account_name: string
  database_connection?: NamedRef
  database_connection_auth_type?: string
  account_status_detail?: string
  project_id: string
  project_name: string
  resource_group_id: string
  resource_group_name: string
}

export interface AccessWorkloadRole {
  id: string
  name: string
  description: string
  linux_server_username?: string
  created_at?: string
}

// The rest of the "connections" family -- all tenant-wide, all distinct
// from the per-project ACCOUNT resources they back (a connection is the
// integration config; an account is one discovered identity reachable
// through it). All confirmed live 2026-09-30.

export interface AccessWorkloadConnection {
  id: string
  name: string
  type: string
  description?: string
  status?: string
  created_at?: string
  updated_at?: string
}

export interface AccessGateway {
  id: string
  name: string
  access_address?: string
  default_address?: string
  cloud_provider?: string
  refuse_connections?: boolean
  last_seen?: string
}

export interface AccessDatabaseConnection {
  id: string
  name: string
  auth_type?: string
  status?: string
  discovered_accounts_count?: number
  health_issues?: unknown[]
  last_discovery_run_at?: string
}

export interface AccessSaasAppConnection {
  app_instance_id: string
  app_instance_name: string
  global_app_name?: string
  created_at?: string
  updated_at?: string
}

export interface AccessActiveDirectoryConnection {
  id: string
  domain: string
  okta_app_instance_id?: string
  status?: string
}

// A Client is an end user's local OPA client install (laptop/workstation
// running the desktop app or `sft`) -- confirmed live 2026-09-30 against
// the real opa-minimal.yaml spec AND a real tenant (10 real
// enrolled clients). Distinct from a Server/Gateway: this is what a
// HUMAN enrolls to be able to make SSH/RDP connections at all, not a
// managed resource being connected to.
export interface AccessClient {
  id: string
  user_name: string
  description?: string
  hostname: string
  os: string
  encrypted: boolean
  deleted_at?: string | null
  state: 'ACTIVE' | 'PENDING' | 'DELETED'
}

// Okta's own org-wide Device inventory (GET /api/v1/devices) -- confirmed
// live 2026-10-01, deliberately kept separate from AccessClient above (OPA
// client vs. Okta-managed device are genuinely different resources, see
// OktaClient.list_devices' docstring). Only populated when the active
// environment has Okta credentials configured (optional, see
// EnvironmentSetup) -- an empty array otherwise, not an error.
export interface AccessDevice {
  id: string
  status: string
  created?: string
  lastUpdated?: string
  profile: {
    displayName?: string
    platform?: string
    manufacturer?: string
    model?: string
    osVersion?: string
    serialNumber?: string
    registered?: boolean
    secureHardwarePresent?: boolean
    diskEncryptionType?: string
  }
  // GET /api/v1/devices/{id}/authenticator-enrollments -- confirmed live
  // 2026-10-01, only after the user enabled the underlying Okta feature;
  // empty (not missing) on orgs without it, see
  // OktaClient.get_device_authenticator_enrollments' docstring.
  authenticator_enrollments: { id: string; key: string; name: string; status: string }[]
  // GET /api/v1/devices/{id}/users ("List Users for Device") -- confirmed
  // live 2026-10-02 against a real tenant, a device can genuinely have
  // MULTIPLE associated users (shared/kiosk-style device), not just one;
  // see OktaClient.get_device_users' docstring. Flat list of display-ready
  // name strings (email preferred), already extracted server-side.
  users: string[]
}

// A relationship is a named grant type (e.g. "Example_Safe_Owners"); an
// assignment links one or more relationships to a principal (a real
// user_group, confirmed live) plus the specific resource(s) it grants.
// NOT a separate access-grant mechanism from security policies -- a
// policy with a non-empty `relationships` field on AccessPolicy (see
// above) uses this as an ALTERNATE way to specify both its principal and
// its resource target; that resolution already happens server-side in
// build_access_model, so these two lists exist here mainly for the
// Resources tab's own direct visibility into them, not because the
// frontend needs to re-derive the policy resolution itself.
export interface AccessRelationship {
  id: string
  name: string
  description?: string
}

export interface AccessRelationshipAssignment {
  relationship: NamedRef
  principal: NamedRef
}

export interface AccessAssignment {
  id: string
  name: string
  description?: string
  // Real shape varies by which resource kind was granted (confirmed live:
  // saas_app_account_assignments on a real tenant, secret_or_folder_assignments
  // on dev) -- kept open since more kinds are expected to appear as this
  // OPA feature matures (see create_secret_folders.py's
  // _RELATIONSHIP_ASSIGNMENT_ID_NAME_FIELDS comment).
  resource_assignments: Record<string, unknown> | null
  relationship_assignments: AccessRelationshipAssignment[]
  /** Pre-resolved by build_access_model (same helper used to splice
   * relationship-derived grants into ordinary policy rules) -- real
   * resource names/kinds for this assignment's resource_assignments,
   * ready to render directly (e.g. via the same Tag treatment
   * PolicyRuleCard uses) without the frontend re-deriving anything. */
  resolved_resources: ResolvedRow[]
}

export interface AccessModel {
  resource_groups: AccessResourceGroup[]
  projects: AccessProject[]
  groups: AccessGroup[]
  users: AccessUser[]
  policies: AccessPolicy[]
  servers: AccessServer[]
  saas_accounts: AccessSaasAccount[]
  okta_accounts: AccessOktaAccount[]
  active_directory_accounts: AccessActiveDirectoryAccount[]
  database_accounts: AccessDatabaseAccount[]
  workload_roles: AccessWorkloadRole[]
  workload_connections: AccessWorkloadConnection[]
  gateways: AccessGateway[]
  database_connections: AccessDatabaseConnection[]
  saas_app_connections: AccessSaasAppConnection[]
  active_directory_connections: AccessActiveDirectoryConnection[]
  assignments: AccessAssignment[]
  relationships: AccessRelationship[]
  clients: AccessClient[]
  devices: AccessDevice[]
  /** Sections the service key could not read (shown empty, not "none"). */
  warnings?: AccessModelWarning[]
  /** 5.66.0: every Active Directory connection's discovery rules, read during the scan (absent in a scan made before 5.66.0). */
  /** 5.68.0: each distinct set of servers a label rule reaches, keyed by a content hash (the rules hold only the key). */
  server_sets?: Record<string, string[]>
  /** 5.68.0: how many servers the team has, how many the project lists showed, how many were missing, and whether the team-wide list was read. */
  server_completeness?: { team_wide: number | null; in_projects: number; missing: number | null; read: boolean }
  naming_rules?: { version: number; facts: { id: string; statement: string; evidence: string; scope: string; checked: string }[]; open: { id: string; question: string; code: string }[] }
  environment_id?: string
  ad_connection_configs?: Record<string, { rules: AdConnectionRule[]; rule_settings: AdConnectionRuleSettings } | { unavailable: true; status: number | string }>
}

export interface AccessModelWarning {
  section: string
  status: number | string
  message: string
}

// ── Access Explorer: AD account-discovery configuration ──────────────────
// Read during the OPA scan (5.66.0) and served from it when an AD connection row is
// clicked in ResourcesTab -- explains WHY an individual AD account got discovered/
// matched to an Okta user at all. See create_secret_folders.py's
// stored_ad_connection_discovery_config.

export interface AdConnectionRule {
  id: string
  name: string
  rule_type: string
  organizational_units: string[]
  priority: number
  enable_initial_password_rotation: boolean
  enable_import_okta_users: boolean
  resource_group?: NamedRef
  project?: NamedRef
}

export interface AdConnectionRuleSettings {
  is_configured: boolean
  matching_criteria: Record<string, boolean>
  partial_matching_criteria: { operator: string; match_value: string }[]
  allow_partial_matches: boolean
}

/** The stored answer for one connection. `captured`: the rules the scan read; `unavailable`: the scan's key could not read them
 * (`status` is the HTTP status); `not_captured`: a scan made before 5.66.0 kept no rules. `scan_built_at` is that scan's time. */
export type AdConnectionDiscoveryConfig =
  | { state: 'captured'; rules: AdConnectionRule[]; rule_settings: AdConnectionRuleSettings; scan_built_at: string }
  | { state: 'unavailable'; status: number | string | null; scan_built_at: string }
  | { state: 'not_captured'; scan_built_at: string }

// ── Access Explorer: System Log last-accessed lookup ─────────────────────
// On-demand only (see UsersTab) -- querying this for every user/resource up
// front would be slow and could hit Okta rate limits for no benefit, since
// nobody looks at most of it.

export interface ResourceAccessEvent {
  published: string
  request_id: string | null
  outcome: string | null
  /** The System Log event type (5.45.0), e.g. pam.secret.reveal. */
  event_type?: string
  /** Only on database_account lookups: the account the event was about. */
  account_name?: string | null
  /** How the event was attributed when not by id: 'name' (exact account name,
   * database / Active Directory / server accounts), 'server_account' (server id
   * plus exact account name) or 'server' (server-level: some account on that
   * server). */
  matched_by?: 'name' | 'server_account' | 'server'
  /** Where the event came from: the synced archive, the live log, or both. */
  source?: 'archive' | 'live' | 'both'
}

export interface ResourceAccessInfo {
  resource_kind: string
  /** False for any resource_kind with no verified, ID-matchable System Log
   * event (see create_secret_folders.py's RESOURCE_ACCESS_EVENT_TYPES
   * comment) -- distinct from "supported but zero events found", which
   * means genuinely not accessed (or not within the window below). */
  supported: boolean
  events: ResourceAccessEvent[]
  /** False when the answer may be incomplete (a live walk hit its page cap,
   * the archive left a gap, or the live top-up failed): "no access" may then
   * just mean "not within what was read". */
  complete?: boolean
  /** True when no event matched by id, but events with this account's name
   * exist and another account shares that name: it cannot be told which
   * account was used. */
  ambiguous?: boolean
  // ── Access evidence (5.45.0) ──
  /** Matched events in the window (events[] holds only the newest few). */
  uses?: number
  /** The event types this answer counted. */
  event_types?: string[]
  /** 'none' (5.66.0): nothing could be read (see archive_note), so "no events" is not an answer. */
  source?: 'archive' | 'live' | 'archive+live' | 'none'
  /** False when the answer is the archive as of its last sync (the default); true after the "Check since last sync" button. */
  live_checked?: boolean
  coverage_from?: string | null
  coverage_to?: string | null
  window_days?: number | null
  last_synced_at?: string | null
  archive_oldest?: string | null
  /** A live event newer than the archive's last synced event was found. */
  newer_than_sync?: boolean
  /** Why the archive was not used (or only partly): no_archive, type_not_stored,
   * not_permitted, stale_gap. */
  archive_note?: 'no_archive' | 'type_not_stored' | 'not_permitted' | 'stale_gap' | 'no_snapshot' | 'not_in_snapshot' | null
  /** The live top-up failed: the newest events could not be checked. */
  live_error?: string
}

// ── Folder Builder: policy assignment ────────────────────────────────────
// Deliberately separate from the Access Explorer types above (NamedRef,
// PolicyPrincipals, PolicyRuleCondition are shared/reused) since this
// context already knows which project it's in and never needs project
// attribution — see create_secret_folders.py's summarize_security_policy.

export type FolderPolicyTarget = { kind: 'resolved'; id: string; name: string } | { kind: 'condition'; description: string }

export interface FolderPolicyRulePrivilege {
  privilege_type: string
  flags: string[]
}

export interface FolderPolicyRule {
  name: string
  resource_type: string
  resource_type_label: string
  privileges: FolderPolicyRulePrivilege[]
  conditions: PolicyRuleCondition[]
  targets: FolderPolicyTarget[]
}

export interface FolderSecurityPolicy {
  id: string
  name: string
  description: string
  active: boolean
  type?: string
  resource_group: NamedRef | null
  principals: PolicyPrincipals
  rules: FolderPolicyRule[]
}

export interface WorkloadRole {
  id: string
  name: string
}

export interface FolderAccessEntry {
  policyId: string
  policyName: string
  policyActive: boolean
  ruleName: string
  groups: NamedRef[]
  workloadRoles: NamedRef[]
  privileges: FolderPolicyRulePrivilege[]
  // UI-01 (external review, 2026-10-05): lets AssignAccessDialog prefill
  // from the rule it's about to replace instead of always starting
  // blank -- see that file's own comment for why a blank-start form was
  // a security regression (silently dropping an existing MFA condition).
  conditions: PolicyRuleCondition[]
  // How many resources (folders) the matched rule's own selector names,
  // not just this one -- > 1 means a "replace" from this single-folder
  // form would be destructive to the OTHERS; see
  // create_secret_folders.MultiTargetRuleError.
  targetCount: number
}

// ── Secrets Access Dashboard ──────────────────────────────────────────────
// Merges the live folder/secret walk ("what exists now") with a System Log
// query ("what happened, including to things since deleted") -- see
// create_secret_folders.py's build_secrets_access_report.

export interface AuditEntry {
  by: string | null
  at: string | null
  /** Okta's own transaction/request id for the event behind this entry --
   * lets an admin jump to the exact matching entry in Okta's own System
   * Log for follow-up investigation. Present on created/updated/deleted
   * entries too, not just reveals, as of Phase 8's report-enhancement pass. */
  request_id: string | null
  /** The event's own outcome.result / outcome.reason (5.40.0). Only the
   * Service Accounts report sets these -- a service-account create or
   * rotation genuinely ends DEFERRED / FAILURE on real tenants, so an
   * entry needs to say so. Absent on Secrets entries (undefined). */
  outcome?: string | null
  outcome_reason?: string | null
}

export interface RevealEntry extends AuditEntry {}

export type SecretsAccessStatus = 'active' | 'deleted' | 'unknown'

interface SecretsAccessRowBase {
  id: string
  name: string
  path: string
  /** "active" = present in the live walk right now. "deleted" = absent
   * live but a real delete event was found in the log. "unknown" = absent
   * live with no delete event either (e.g. older than the 90-day log
   * window) -- never inferred, only ever set from direct log evidence. */
  status: SecretsAccessStatus
  created: AuditEntry | null
  /** Most-recent-first. */
  updated: AuditEntry[]
  deleted: AuditEntry | null
}

export interface SecretAccessRow extends SecretsAccessRowBase {
  /** Most-recent-first, capped server-side (see reveal_limit). */
  reveals: RevealEntry[]
}

export type FolderAccessRow = SecretsAccessRowBase

// ── Service Accounts Dashboard (5.40.0) ──────────────────────────────────
// Every SaaS app account and Okta Universal Directory account across the
// tenant, merged with the compliance archive -- see
// create_secret_folders.py's build_service_accounts_report_from_archive
// for the status rules and the live-confirmed event facts behind it.

export type ServiceAccountKind = 'saas' | 'okta'

export interface ServiceAccountCheckoutEntry extends AuditEntry {
  /** debugData.checkoutExpiry on the checkout event, when present. */
  expires_at: string | null
}

export interface ServiceAccountRotationEntry extends AuditEntry {
  /** true = OPA's scheduled rotation, false = a person triggered it, null
   * = the event didn't say. From debugData's "system Initiated" marker. */
  system_initiated: boolean | null
}

export interface ServiceAccountRotations {
  /** Every password_rotation.end row for this account in the archive
   * (counted server-side; never bulk-loaded). */
  total: number
  by_outcome: Record<string, number>
  first_at: string | null
  last_at: string | null
  /** Newest first, capped at the route's rotation_limit (default 25). */
  recent: ServiceAccountRotationEntry[]
}

export interface ServiceAccountReportRow {
  /** The account's own OPA-internal id -- the same id every archived
   * event references it by (access_tracking_id in the Access Explorer). */
  id: string
  kind: ServiceAccountKind
  name: string
  username: string | null
  /** SaaS only: the Okta app instance the account belongs to. */
  app_name: string | null
  /** Okta only: the Okta user ("00u...") the account wraps. */
  okta_user_id: string | null
  /** SaaS only: the "opr..." id security-policy selectors use. */
  privileged_resource_id: string | null
  // All four are null for an account no longer in the live roster -- its
  // project is not knowable from the archive and is never guessed.
  resource_group_id: string | null
  resource_group_name: string | null
  project_id: string | null
  project_name: string | null
  /** Same rules as SecretsAccessStatus: active = in the live roster;
   * deleted = absent live with a SUCCESS delete event; unknown otherwise. */
  status: SecretsAccessStatus
  /** INFORMATIONAL, live-only: OPA's own sync state for the account. A
   * freshly registered SaaS account can legitimately sit NOT_SYNCED (see
   * docs/api-notes.md) -- shown as context, never as a finding. */
  sync_status: string | null
  last_password_change_at: string | null
  /** Most recent SUCCESS create, else the most recent attempt (with its
   * outcome). */
  created: AuditEntry | null
  updated: AuditEntry[]
  assigned: AuditEntry[]
  /** Only ever a SUCCESS delete. */
  deleted: AuditEntry | null
  reveals: RevealEntry[]
  checkouts: ServiceAccountCheckoutEntry[]
  rotations: ServiceAccountRotations
}

export interface ServiceAccountsReport {
  accounts: ServiceAccountReportRow[]
  summary: { total: number; saas: number; okta: number; active: number; deleted: number; unknown: number }
  /** What the stored OPA scan held (5.66.0; before that, what a live walk cost). */
  walked: { resource_groups: number; projects: number }
  /** 5.66.0: the roster is the stored OPA scan's; `built_at` is when that scan was read. */
  roster: { source: 'opa_scan'; built_at: string; modified_at: string | null; incomplete_projects?: number; incomplete_sections?: string[]; incomplete_project_names?: string[] }
  /** Account ids seen in the archive but deliberately left out: Database /
   * Active Directory accounts (same event types, different report) and ids
   * with no recognisable family marker (never guessed into a type). */
  excluded: { other_account_types: number; unclassified: number }
  /** Real evidence disagreeing with itself (e.g. a roster SaaS id whose
   * events say DATABASE_ACCOUNT) -- counted, never silently resolved. */
  warnings: { conflicting_family_markers: number }
  /** Lifecycle/reveal/checkout rows in the archive vs. the server-side
   * bulk-load cap -- see ComplianceReportResponse's total/truncated. */
  event_total: number
  truncated: boolean
  since_days: null
  local_retention_enabled: boolean
  oldest_captured_at: string | null
}

export interface SecretsAccessReport {
  secrets: SecretAccessRow[]
  folders: FolderAccessRow[]
  /** The System Log lookback window actually used -- surfaced so the UI
   * can be honest about "no record" possibly meaning "older than this,"
   * not "never happened." */
  since_days: number
  /** True if this report was sourced from the compliance-sync archive
   * (audit_store.py, unlimited history) rather than a live, 90-day-bounded
   * Okta System Log query -- surfaced so the UI can give an accurate
   * completeness caveat either way. */
  local_retention_enabled: boolean
  /** Earliest event timestamp actually available in whichever source
   * produced this report -- null if no history exists at all. */
  oldest_captured_at: string | null
  /** False when the live System Log walk hit its page cap (the oldest
   * events, e.g. creates, are missing). Absent on older servers. */
  complete?: boolean
}

// ── Okta Admins report, snapshots, cross-checks, overview (5.50.0) ─────────

export interface SnapshotSummary {
  snapshot_id: number
  captured_at: string
  status: 'ok' | 'refused' | 'error'
  item_count: number
  sha256: string
}

export interface OktaGrantEvent {
  type: 'grant' | 'revoke'
  published: string
  role: string | null
  by: string | null
}

export type OktaAdminRowStatus = 'active' | 'removed' | 'unknown'

export interface OktaAdminRow {
  okta_user_id: string | null
  login: string | null
  email: string | null
  name: string | null
  user_status: string | null
  role_assignment_id: string | null
  role_type: string | null
  role_label: string | null
  assignment_type: string | null
  role_status: string | null
  assigned_at: string | null
  custom_role: string | null
  custom_role_permissions: string[] | null
  resource_set: string | null
  target_groups: string[]
  target_apps: string[]
  /** "org-wide" | "groups" | "apps" | "unscoped" (null for removed / unknown rows). */
  scope: string | null
  time_bound: boolean
  expires: string | null
  /** event: a grant/revoke event is in the archive; predates_archive: assigned before the archive began; none_in_archive. */
  granted_evidence: 'event' | 'predates_archive' | 'none_in_archive'
  last_grant_event: OktaGrantEvent | null
  last_revoke_event?: OktaGrantEvent | null
  status: OktaAdminRowStatus
  removed_between?: [string, string]
}

export interface SodOverlap {
  okta_user_id: string | null
  login: string | null
  okta_roles: string[]
  opa_user_id: string | null
  opa_user_name: string | null
  opa_roles: string[]
  via_groups: Record<string, string[]>
}

export interface OktaAdminsReport {
  state: 'ok' | 'never_captured' | 'refused' | 'error' | 'no_snapshot_for_date'
  /** Present when Okta refused (the exact, honest sentence) or when the newest capture failed. */
  message: string | null
  as_of: string | null
  generated_at: string
  as_of_snapshot: SnapshotSummary | null
  previous_snapshot?: SnapshotSummary | null
  last_attempt: { snapshot_id: number; captured_at: string; status: string; error_code: string | null } | null
  admins: { okta_user_id: string | null; login: string | null; email: string | null; user_status: string | null; role_types: string[] }[]
  rows: OktaAdminRow[]
  custom_roles: { id: string; label: string | null; description: string | null; permissions: string[] | null }[]
  resource_sets: { id: string; label: string | null; description: string | null }[]
  summary: { admins?: number; assignments?: number; removed?: number; unknown?: number; time_bound?: number; by_role?: Record<string, number>; sod_overlaps?: number }
  separation_of_duties: { state: 'ok' | 'partial' | 'not_loaded'; overlaps: SodOverlap[]; checked: number }
  notes: string[]
  archive?: { oldest_event: string | null; scope: string | null }
  capture: CaptureJobState
}

export interface CaptureJobState {
  status: 'idle' | 'running' | 'done' | 'error'
  kind?: string
  error?: string | null
  started_at?: string | null
  finished_at?: string | null
}

export interface CrossCheckRow {
  source: 'opa_user' | 'okta_ud_account'
  opa_id: string | null
  name: string | null
  email: string | null
  project?: string | null
  okta_state: string | null
  okta_id: string | null
  okta_login: string | null
  flag: 'inactive' | 'absent' | 'unknown'
  /** For a 'not found' row: the keys the lookup tried ("no Okta user with login X or e-mail Y"). */
  absent_text?: string | null
  opa_roles: string[]
  opa_powerful_roles: string[]
}

export interface CrossCheckCard {
  id: string
  title: string
  statement: string
  state: 'ok' | 'never_run' | 'refused' | 'error'
  message: string | null
  inputs: { okta_snapshot: SnapshotSummary | null; opa_roster_loaded: boolean; okta_snapshot_stale?: boolean; skipped_service_users?: number }
  counts: { checked?: number; inactive_in_okta?: number; absent_in_okta?: number; unreadable?: number; active?: number }
  rows: CrossCheckRow[]
}

export interface CrossChecksResponse {
  cards: CrossCheckCard[]
  user_flags: { snapshot: SnapshotSummary | null; users: Record<string, { okta_state: string | null; flag: 'inactive' | 'absent' | 'unknown' | null }> }
  capture: CaptureJobState
}

export interface ConfigSnapshotListEntry extends SnapshotSummary {
  kind: string
  source_endpoint: string | null
  meta: Record<string, unknown> | null
}

export interface ConfigSnapshotDiff {
  kind: string
  older: SnapshotSummary
  newer: SnapshotSummary
  added: { key: string; object: Record<string, unknown> | null }[]
  removed: { key: string; object: Record<string, unknown> | null }[]
  changed: { key: string; fields: string[]; before: Record<string, unknown> | null; after: Record<string, unknown> | null }[]
  unchanged: number
  /** 5.68.0: the two access snapshots were counted by different naming rules; the note says what may differ. */
  counting_rules_changed?: boolean
  counting_rules_note?: string
}

export type OverviewBlockState = 'ok' | 'never_captured' | 'refused' | 'error' | 'no_snapshot_for_date' | 'not_loaded' | 'partial' | 'never_run'

export interface InventorySeries {
  key: string
  label: string
  side: 'opa' | 'okta'
  first_seen: string
  latest: number
  latest_at: string
  /** Change since the newest snapshot at least 7 / 30 days older than the latest; null when there is none that old (never inferred). */
  delta_7d: number | null
  delta_30d: number | null
  points: { t: string; count: number }[]
}

export interface MfaWeek {
  week: string
  signins: number
  mfa_success: number
  by_class: Record<string, number>
  unclassified: number
  phishing_resistant: number
  phishing_resistant_share: number | null
  sms_voice: number
  /** Derived (sign-ins minus multi-factor sign-ins), not observed. */
  password_only_derived: number
  mfa_failed: number
  mfa_failure_rate: number | null
}

export interface PrivilegedPerson {
  login: string | null
  name: string | null
  okta_user_id: string | null
  okta_roles: string[]
  okta_status: string | null
  opa_roles: string[]
  figures: { signins: number; mfa_success: number; phishing_resistant_share: number | null; sms_voice: number; mfa_failed: number; by_class: Record<string, number> } | null
}

export interface OverviewCrossCheck {
  id: string
  title: string
  statement: string
  state: OverviewBlockState
  message: string | null
  inputs: { okta_snapshot: SnapshotSummary | null; opa_roster_loaded: boolean; okta_snapshot_stale?: boolean }
  counts: Record<string, number | null | undefined>
  result: { state: OverviewBlockState; people: number | null; accounts?: number | null; unreadable?: number | null; checked?: number | null }
}

export interface Overview {
  environment_id: string
  as_of: string | null
  generated_at: string
  capture?: CaptureJobState
  paragraph: string
  viewing_as_of: string | null
  attention: { kind: 'sync' | 'sync_timeout' | 'snapshot' | 'chain' | 'scheduled_opa'; text: string }[]
  sources: {
    okta_snapshot: { captured_at: string | null; index: number | null; snapshots_total: number; first_at: string | null; state: string; newest_attempt_status: string | null; newest_attempt_at: string | null; newest_attempt_error_code?: string | null; days_old: number | null }
    archive: { has_archive: boolean; oldest: string | null; newest: string | null; days_held: number | null; events: number | null; last_sync_completed_at: string | null; last_sync_status: string | null; last_sync_error: string | null; sync_mode: string | null; scope: string | null; days_since_sync: number | null }
    chain: { valid: boolean | null; manifest_count: number | null; reason: string | null; head_hash: string | null } | null
    opa_model: {
      loaded: boolean; refreshed_at: string | null; principals_effective: number | null
      /** 5.51.0 */
      built_at?: string | null; age_seconds?: number | null; source?: 'memory' | 'cache' | 'none'; stale?: boolean; very_stale?: boolean
      counts?: Record<string, number>; warnings_count?: number; hidden_values?: number; modified_at?: string | null; last_scan_outcome?: RefreshPartState | null
    }
    refresh?: { schedule: { enabled: boolean; run_time: string; interval_hours?: number | null }; last_scheduled: RefreshRecord | null; last_manual: RefreshRecord | null }
    okta_org: { users: number | null; host?: string | null }
  }
  tiles: {
    okta_people: number
    okta_by_role: Record<string, number>
    opa_privileged: number | null
    opa_by_role: Record<string, number>
    both: number | null
    left_okta: { people: number | null; accounts: number | null; state: OverviewBlockState; effective_known: boolean }
    service: { saas: number | null; okta_ud: number | null; service_users: number | null; total: number | null }
    archive_days: number | null
  }
  trends: {
    admin_holders: { okta: { t: string; count: number }[]; opa: { t: string; count: number }[] }
    privilege_events: { week: string; granted: number; revoked: number }[]
    revokes_archived: boolean
    /** 5.71.0: when this server began to keep revocations (the upgrade to 5.71.0); null when the archive began with them. */
    revokes_kept_since?: string | null
    access_requests: { week: string; created: number; resolved: number; expired: number }[]
    /** 5.57.0: the last 30 refresh runs of this environment, oldest first (time, length, outcome, trigger; nothing else). Absent on an older server. */
    refresh_history?: RefreshHistoryRun[]
    /** 5.58.0: archived events by weekday and hour for the last 13 weeks. Absent on an older server. */
    heat_map?: HeatMapData
  }
  cross_checks: OverviewCrossCheck[]
  evidence_readiness: { group: string; reports: string[]; built_from: string; current_through: string | null }[]
  okta_admins: { state: OverviewBlockState; message: string | null; count: number | null; by_role: Record<string, number>; time_bound: number | null; snapshot: SnapshotSummary | null }
  opa_privileged_users: { state: OverviewBlockState; count: number | null; users_total: number | null }
  sod_overlaps: { state: OverviewBlockState; count: number | null }
  lifecycle_c1: { state: OverviewBlockState; message: string | null; inactive_in_okta: number | null; absent_in_okta: number | null; unreadable: number | null; checked: number | null; snapshot: SnapshotSummary | null }
  opa_service_accounts: { state: OverviewBlockState; count: number | null }
  archive: { has_archive: boolean; coverage_days: number | null; oldest_event: string | null; last_sync_completed_at: string | null; last_sync_status: string | null; ingestion_scope: string | null; chain: IntegrityResult | null }
  weekly_privilege_events: { grants: number; revokes: number; since: string; revokes_archived: boolean; revokes_kept_since?: string | null }
  snapshot_dates: { snapshot_id: number; captured_at: string; status: string }[]
  /** 5.64.0: Okta users created and deleted per UTC day, from the archive's System Log events (counts only). not_synced: no archive yet, so nothing is shown. Absent on an older server. */
  user_churn?: { state: 'not_synced' } | { state: 'ok'; today: string; created: number; deleted: number; days: { day: string; created: number; deleted: number }[] }
  inventory: { state: 'ok' | 'never_captured'; series: InventorySeries[]; snapshots: number; latest: string | null; problems: { series: string; state: string }[]; /** 5.68.0: the first date counted by the new naming rules (null: none yet). */ naming_rules_since?: string | null }
  signins_mfa:
    | { state: 'not_built'; message: string; weeks: [] }
    | {
        state: 'ok'; built_at: string | null; updated_at: string | null; events_used: number; weeks: string[]
        people: { everyone_sms_voice_30d: number; privileged_sms_voice_30d: number | null; privileged_non_pr: number | null; privileged_by_class: Record<string, number> | null; privileged_total: number | null }
        everyone: MfaWeek[]; privileged: MfaWeek[]; privileged_cohort: { okta_admins: number; opa_admin_logins: number } | null
        scope: string | null; notes: string[]; privileged_message?: string
      }
}

export interface NamedPeopleList {
  list: 'c1' | 'c5' | 'mfa_nonpr' | 'mfa_smsvoice'
  state: string
  message: string | null
  snapshot: SnapshotSummary | null
  note?: string
  people: (CrossCheckRow & { footprint?: { groups?: number; policies?: number; resources?: number } | null; okta_status_changed?: string | null; access_effective?: boolean | null })[] | SodOverlap[] | { actor_id: string; login: string | null; signins: number; mfa_success: number; phishing_resistant_share: number | null; sms_voice: number; mfa_failed: number; by_class: Record<string, number> }[]
}


// ── Evidence package (5.53.0) ────────────────────────────────────────────

/** UTC calendar dates, inclusive (YYYY-MM-DD). */
export interface EvidencePeriod {
  start: string
  end: string
}

export interface EvidenceControlRow {
  framework: string
  control_id: string
  /** 5.71.0: our own label of the item and the Relation words of its reports, in the order of `reports`. Absent on an older server. */
  label?: string
  relations?: string[]
  mapping_status: 'proposed' | 'auditor-reviewed'
  reports: string[]
  rows: number
  status: 'events_present' | 'zero_events_in_period'
}

/** The coverage check of a period: states as counts and date ranges, never colour alone. */
export interface EvidenceCoverage {
  period: EvidencePeriod
  days: number
  has_coverage: boolean
  coverage_pct: number
  covered_days: number
  counts: {
    covered_with_events: number
    covered_zero_events: number
    not_covered: number
    pruned_by_retention: number
    before_archive: number
    after_data_as_of: number
  }
  gap_days_total: number
  gap_ranges: [string, string][]
  gap_ranges_total: number
  zero_days_total: number
  zero_ranges: [string, string][]
  zero_ranges_total: number
  pruned_days_total: number
  pruned_ranges: [string, string][]
  pruned_ranges_total: number
  before_archive_days: number
  after_data_as_of_days: number
  needs_acknowledgement: boolean
  archive_start_date: string | null
  data_as_of: string | null
  pruned_basis: string
  limits: string[]
  events_in_period: number
  chain_head: string | null
  controls: EvidenceControlRow[]
  /** 5.71.0: the framework the check was made for and its groupings (the archive, Change history and the items OCW has no report for). */
  framework?: FrameworkId
  groupings?: FrameworkGroupings
}

export interface EvidenceJobResult {
  sha256: string
  bytes: number
  chain_head: string | null
  events: number
  report_rows: number
  coverage_pct: number
  gap_days: number
  zero_days: number
  pruned_days: number
  built_at: string
  seconds: number
  data_as_of: string | null
  verifier_sha256: string
  filename: string
}

export interface EvidenceJob {
  job_id: string
  status: 'running' | 'done' | 'error' | 'expired'
  stage: string
  progress: number
  environment: string
  period: EvidencePeriod
  gaps_acknowledged: boolean
  started_at: string
  finished_at: string | null
  expires_at: string | null
  seconds_left: number | null
  window_seconds: number
  error: string | null
  reason: string | null
  result?: EvidenceJobResult
}

/** The answer to starting a build in local mode, or after the approved save in hosted mode. */
export interface EvidenceJobStarted {
  job_id: string
  status: 'running'
  environment: string
  period: EvidencePeriod
}

// 5.55.0: Active Directory accounts OPA dropped, re-created or un-matched, derived from two stored snapshots of OPA's list.
export type AdChangeType = 'removed' | 'recreated' | 'added' | 'match_lost' | 'rotation_failing' | 'changed'
export interface AdAccountBrief {
  id: string | null; upn: string | null; sam_account_name: string | null; sid: string | null; distinguished_name: string | null
  match_status: string | null; account_status_detail: string | null; brought_under_management_at: string | null
  matched_user: { id?: string; name?: string; type?: string } | null
  project: { id?: string; name?: string } | null; domain: { id?: string; name?: string } | null
}
export interface AdSeenBetween { from: string; to: string; older_snapshot: number; newer_snapshot: number }
export interface AdAccountChange {
  type: AdChangeType; label: string; severity: 'high' | 'info'; account: string; detail: string
  old: AdAccountBrief | null; new: AdAccountBrief | null; fields?: string[]
  sid_changed?: boolean; match_lost?: boolean; seen_between: AdSeenBetween; removal_seen_between?: AdSeenBetween
}
export interface AdAccountChangesReport {
  state: 'ok' | 'never_captured'
  message: string | null
  snapshots: number; readable?: number
  unreadable?: { snapshot_id: number; captured_at: string; status: string; error_code: number | null }[]
  changes: AdAccountChange[]
  summary: Record<AdChangeType | 'total', number>
  coverage: { first: string; last: string; longest_gap_hours: number | null } | null
  latest: { snapshot_id: number; captured_at: string; accounts: number } | null
  still_missing?: string[]
  capture?: CaptureJobState
}

/** 5.58.2: GET /api/server_health (administrators): open handles and the latest unexpected server errors. No names, queries or messages. */
export interface ServerHealthError {
  kind: 'request' | 'resource' | 'job' | 'vendor' | 'audit' | 'other'; route: string; error_class: string; resource: string | null; count: number; last_at: string
  /** 5.59.0: why an archive failure happened (missing, permission_denied, locked ...), and the Reference of the latest one. */
  cause?: string | null; reference?: string | null
}
export interface ServerHealth {
  process: { open_database_handles: number; open_files: number | null; file_limit: number | null }
  errors: { last_hour: number; last_24h: number; request_errors_last_hour: number; resource_conditions: string[]; resource_causes?: Record<string, string>; warning: boolean; entries: ServerHealthError[] }
  messages: string[]
  /** 5.72.0: messages that have a kind and a time of their own (a failed backup: the time it failed) */
  notices?: { text: string; kind: string; since: string | null }[]
  severity: 'ok' | 'warning' | 'critical'
}

// ---- Okta apps, policies, groups, users and devices, and the links between them (5.61.0) ----
export type OktaEntity = 'user' | 'group' | 'app' | 'policy' | 'device'
export type OktaPolicyCategory = 'global_session' | 'app_sign_in' | 'account_management' | 'mfa_enrollment' | 'password' | 'profile_enrollment' | 'other'

export interface OktaSnapshotInfo { snapshot_id: number; captured_at: string; status: string; item_count: number; unreadable: number }
export interface OktaAttemptInfo { snapshot_id: number; captured_at: string; status: string; error_code?: string | null }
export interface OktaPolicyRef { id: string; name: string; role: 'include' | 'exclude'; where: string }
export interface OktaPolicyDeviceRule {
  rule_id: string; rule: string | null; status: string | null; registered: boolean | null; managed: boolean | null
  assurance: { id: string; name: string | null; platform: string | null }[]; matching_devices: number | null
}
export interface OktaPolicyRow {
  id: string; type: string | null; category: OktaPolicyCategory; category_label: string; name: string | null; status: string | null; priority: number | null
  system: boolean; description: string | null; created: string | null; last_updated: string | null
  rule_count: number; active_rule_count: number; rules_state: 'read' | 'unreadable'; mappings_state: string | null
  apps: { id: string; label: string; status: string | null }[]; groups: OktaPolicyRef[]; users: OktaPolicyRef[]
  device_rules: OktaPolicyDeviceRule[]; truncated: boolean
}
export interface OktaRuleSummary { access: string | null; factor: string | null; reauthenticate_in: string | null; session: { idle_minutes?: number | null; lifetime_minutes?: number | null; persistent_cookie?: boolean | null } | null }
export interface OktaRuleRow {
  id: string; name: string | null; status: string | null; priority: number | null; system: boolean | null; network: string | null
  summary: OktaRuleSummary
  who: { include_groups: string[]; exclude_groups: string[]; include_users: string[]; exclude_users: string[] }
  conditions: Record<string, unknown> | null; actions: Record<string, unknown> | null
}
export interface OktaPolicyDetail extends OktaPolicyRow { settings: Record<string, unknown> | null; conditions: Record<string, unknown> | null; rules: OktaRuleRow[] }
export interface OktaAppRow {
  id: string; name: string | null; label: string | null; status: string | null; sign_on_mode: string | null; sign_on_label?: string | null; created: string | null; last_updated: string | null; self_service: boolean | null
  policy: { id: string; name: string | null; category: OktaPolicyCategory; status: string | null } | null; policy_id_unreadable: boolean
  assignment_state: string; groups: { id: string; name: string; type: string | null; type_label?: string | null; members: number | null; members_state: string | null }[]
  direct_users_count: number; direct_users_without_names?: number; group_users_count: number; assignments_truncated: boolean
}
export interface OktaGroupRow {
  id: string; name: string; missing: boolean; type: string | null; type_label?: string | null; description: string | null; members_read: number | null; members_state: string | null; named?: boolean; truncated: boolean
  apps: { id: string; label: string }[]; policies: { id: string; name: string | null; category: OktaPolicyCategory; roles: string[] }[]
}
export interface OktaDeviceRow {
  id: string; display_name: string; platform: string | null; model: string | null; os_version: string | null; status: string | null; registered: boolean | null; managed: boolean
  disk_encryption: string | null; secure_hardware_present: boolean | null
  users_total?: number
  users: { id: string; name: string; login: string | null; management_status: string | null }[]
}
export interface OktaObservation { code: string; severity: 'high' | 'info'; title: string; detail: string; entity: OktaEntity; id: string; label: string }
export interface OktaAppsPoliciesReport {
  version: number; state: 'ok' | 'never_captured' | 'refused' | 'error' | 'no_snapshot_for_date'; message?: string; as_of: string | null; generated_at: string
  snapshots: Record<string, OktaSnapshotInfo | OktaAttemptInfo | null>
  summary: {
    apps?: { total: number; active: number; without_policy: number; with_direct_users: number }
    policies?: { total: number; by_category: Record<string, { policies: number; active: number; rules: number }>; rules: number }
    groups?: { referenced: number; named?: number; deleted: number }
    devices?: { total: number; managed: number; registered: number; by_platform: Record<string, number> }
    users?: { known: number }
    observations?: { total: number; high: number }
  }
  policies: OktaPolicyRow[]; apps: OktaAppRow[]; groups: OktaGroupRow[]; devices: OktaDeviceRow[]; devices_truncated?: boolean
  observations: OktaObservation[]; notes: string[]; category_labels: Record<string, string>; category_order: string[]
  capture?: { status: string; kind?: string; error?: string | null; finished_at?: string | null; started_at?: string | null }
  /** 5.61.0: false when this environment's capture is turned off in Sync settings (the stored snapshots are still shown). */
  capture_enabled?: boolean
  /** True when the token could not list groups: only the groups an app or policy names are shown. */
  groups_listing_failed?: boolean
  /** 5.61.0: when Okta was last read for this environment, changed or not (an unchanged read stores no snapshot). */
  last_read?: string | null
}
export interface OktaLinkItem { entity: OktaEntity; id: string; label: string; sub?: string; via?: string; status?: string | null }
export interface OktaLinkSection { key: string; title: string; total: number; items: OktaLinkItem[]; note?: string }
export interface OktaLinks { entity: OktaEntity; id: string; item: OktaLinkItem; sections: OktaLinkSection[] }

// ── Okta OIDC app (5.64.0) ───────────────────────────────────────────────
export type OktaAuthMethod = 'token' | 'oidc'

/** The public half of a key (what the admin pastes into Okta). The private key never leaves the server. */
export interface OktaPublicJwk { kty: string; alg: string; use: string; kid: string; e: string; n: string }
export interface OktaKeySlot { jwk: OktaPublicJwk | null; created: string; unreadable?: boolean }
export interface OktaKeyState { active: OktaKeySlot | null; pending: OktaKeySlot | null }

export type OktaTestResult = 'ok' | 'missing_scope' | 'forbidden' | 'needs_role' | 'not_available' | 'error'
export interface OktaTestFeature { id: string; label: string; needs: string | null; result: OktaTestResult; message: string }
export interface OktaTestReport {
  method: OktaAuthMethod
  key: 'active' | 'pending' | null
  ok: boolean
  sign_in: { result: 'ok' | 'error'; message: string; code?: string } | null
  scopes: { granted: string[]; missing: string[] } | null
  grants: { result: 'ok' | 'unchecked' | 'blocked'; message: string } | null
  features: OktaTestFeature[]
  warnings: string[]
}

/** The state of the updater's own units and the ocw-updater command, shown while a refresh failed or was skipped (null otherwise). */
export interface UpdaterFiles {
  state: 'failed' | 'skipped'
  /** A fixed sentence for the reason (never the raw text the root side wrote). */
  reason: string
  /** The refresh did not finish: some files may be half-replaced and a record waits; the repair is `--recover`. */
  unfinished: boolean
  /** The refresh result code (a fixed code, not raw text). */
  code?: string
  /** The record of an interrupted refresh was cleared without checking the files (they may be a mix of old and new). */
  unchecked?: boolean
  version: string | null
  at: number | null
  /** The one command that repairs it (`--recover` when it did not finish). */
  command: string
  /** The installer command for how this server was installed (what to run if the repair is refused). */
  installer_command: string
  /** The installer command(s) for how this server was installed, as plain commands for copyable boxes. */
  installer_options?: { when: string; command: string; where: string }[]
}
