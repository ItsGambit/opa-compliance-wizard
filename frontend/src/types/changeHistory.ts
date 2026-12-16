// Change history (5.65.0): the shapes of /api/environments/<name>/change_history*. Values in a diff come from re-hashed sealed items; the feed
// and the version list carry field names and counts only (the "summary").

export type HistoryObjectType = 'okta_policy' | 'okta_device_assurance' | 'okta_app'
export type HistoryChange = 'added' | 'changed' | 'removed' | 'became_unreadable'
export type HistoryTypeFilter = 'policy' | 'app'

export interface HistorySummary {
  fields?: string[]
  rules?: Partial<Record<'added' | 'changed' | 'removed' | 'moved', number>>
  app_ids?: Partial<Record<'added' | 'removed', number>>
  groups?: Partial<Record<'added' | 'removed' | 'changed', number>>
  direct_users?: Partial<Record<'added' | 'removed' | 'changed', number>>
  unknown?: string[]
  net?: string[]
  added?: boolean
  returned?: boolean
  removed?: boolean
}

export interface HistoryEvent {
  uuid: string
  event_type: string
  published: string
  actor: string | null
  actor_login: string | null
  outcome: string | null
  /** policy.lifecycle.update only: Okta's own from/to as clipped text, read from the archived event. */
  change_details?: { from: string; to: string }[]
  /** Where the event falls: inside the window, or up to 5 minutes before or after it (Okta's event time and OCW's read time can differ). */
  position?: 'in_window' | 'margin_before' | 'margin_after'
  /** A margin event that lies inside another change's window: it is counted for that change, not this one. */
  belongs_to?: { number: number; version_id: number }
}

/** Has OCW read the System Log for the window? "not_read" and "partial" mean an empty list says nothing about what happened. */
export interface HistoryCoverage { state: 'read' | 'partial' | 'not_read' | 'unknown'; read_until: string | null }

export interface HistoryNoEventReason { code: 'not_read' | 'partly_read' | 'unknown_coverage' | 'sync_gap' | 'scope' | 'before_curation' | 'before_archive' | 'none'; text: string }

export interface HistoryRow {
  version_id: number
  object_type: HistoryObjectType
  object_label: string
  object_id: string
  name: string | null
  change: HistoryChange
  seen_at: string
  window_from: string
  window_basis: 'read' | 'snapshot'
  sealed_window_from: string | null
  summary: HistorySummary
  what_changed: string
  partial: boolean
  events: HistoryEvent[]
  /** Events inside the window only. */
  events_total: number
  /** Events just outside the window (up to 5 minutes) that no other change claims, and ones another change's window holds. */
  events_margin_total?: number
  events_elsewhere_total?: number
  coverage?: HistoryCoverage
  events_capped: boolean
  events_reason: HistoryNoEventReason | null
}

export interface HistoryKindRead { last_snapshot_at: string | null; last_status: string | null; last_read_at: string | null }
export interface HistoryGap { kind: string; at: string; status: string; error_code: string | null }
export interface HistoryKindState { status: string; last_snapshot_id: number; newest_snapshot_id: number; last_error_code: string | null }
export interface HistoryStrip {
  kinds: Record<string, HistoryKindRead>
  gaps: HistoryGap[]
  longest_gap: { hours: number; from: string; to: string } | null
  history: { state: 'ready' | 'building' | 'failed'; updated_at: string | null; kinds: Record<string, HistoryKindState> }
  versions_kept: number
}
export interface HistoryCounts { objects: number; versions: number; pruned: number; items?: number; estimate_bytes?: number }

export interface HistoryFeed {
  rows: HistoryRow[]
  next_cursor: string | null
  total: number
  total_capped: boolean
  range: { from: string | null; to: string | null }
  strip: HistoryStrip
}

export interface HistoryStatus {
  state: 'ready' | 'building' | 'failed'
  kinds: Record<string, HistoryKindState & { retry_at: string | null }>
  counts?: HistoryCounts
  updated_at: string | null
  settings: { versions_kept: number; user_history: number; user_floor_snapshot_id: number; curated_since: string | null; prune_pending: number }
}

export interface HistorySealedRef {
  snapshot_id: number
  kind: string
  captured_at: string
  item_count: number
  snapshot_sha256: string
  manifest: { id: number; source: string; since: string; until: string; row_count: number; batch_hash: string | null; prev_manifest_hash: string | null; created_at: string; content_hash: string | null; entry_hash: string | null } | null
}

export interface HistoryVersionPart {
  part: string
  sections?: string[]
  item_key: string
  after_sha: string | null
  before_sha: string | null
  before_full?: Record<string, { snapshot_id: number; sha: string }>
  after: HistorySealedRef | null
  before: HistorySealedRef | null
}

export interface HistoryVersion extends Omit<HistoryRow, 'events_capped'> {
  marker: boolean
  number: number | null
  parts: HistoryVersionPart[]
  events_capped?: boolean
}

export interface HistoryObject {
  object_type: HistoryObjectType
  object_label: string
  object_id: string
  name: string | null
  state: 'present' | 'removed' | 'left_scope'
  first_seen_at: string
  first_is_baseline: boolean
  versions_pruned: number
  last_change_at: string | null
  versions_kept: number
  oldest_state_number: number | null
}

export interface HistoryObjectResponse { object: HistoryObject; versions: HistoryVersion[]; strip: HistoryStrip }

export interface HistoryOp {
  section: string
  op: 'added' | 'removed' | 'changed' | 'moved'
  field?: string
  id?: string
  name?: string | null
  position?: number
  before?: unknown
  after?: unknown
  fields?: { path: string; op: string; before: unknown; after: unknown; clipped?: boolean }[]
}

/** 5.69.0: what OCW's stored snapshots hold about an Okta user or group a diff shows by id. Name and login only (never the e-mail address). */
export interface HistoryPerson {
  kind: 'user' | 'group'
  /** The words to show without the id: "Display Name (login)", "login", or the group name; null when only a note applies. */
  label: string | null
  name: string | null
  login: string | null
  missing: boolean
  okta_status?: string | null
  /** "Deactivated in Okta (as of 10 December 2026)" or "No longer in Okta since …; details from …": only dates the snapshots show. */
  notation?: string | null
  details_as_of?: string | null
  missing_since?: string | null
  as_of?: string | null
  /** True when the snapshot the name came from is newer than the version: the screen says "Name as of <date>". */
  later_than_version?: boolean
}

export interface HistoryDiffPart {
  part: string
  /** Names for the user and group ids this part shows; an id with no entry has no stored name. */
  people?: Record<string, HistoryPerson>
  before: HistorySealedRef | null
  after: HistorySealedRef | null
  ops: HistoryOp[]
  unknown: string[]
  truncated: boolean
  /** 'before' or 'after' when the object was no longer listed at that side of the comparison. */
  removed?: 'before' | 'after' | null
  net_change?: string[]
  error: { code: string; message: string } | null
}

export interface HistoryDiff {
  object: { object_type: HistoryObjectType; object_id: string; name: string | null }
  title: { change: string; seen_at: string; window_from: string; window_basis: string }
  from: { version_id: number; side: 'before' | 'after' }
  to: { version_id: number; side: 'before' | 'after' }
  parts: HistoryDiffPart[]
  /** Names of the apps an app-mapping change names, where OCW tracks them (an app id otherwise stays an id). */
  names?: Record<string, string | null>
  /** 5.69.0: the same people map for the whole diff, and how many ids there were. */
  people?: Record<string, HistoryPerson>
  people_note?: { ids: number; named: number; unnamed: number; capped: boolean }
  evidence_mismatch: boolean
  message: string | null
}

export interface HistoryQuery {
  type?: HistoryTypeFilter
  change?: 'added' | 'changed' | 'removed'
  q?: string
  from?: string
  to?: string
  cursor?: string
  limit?: number
}
