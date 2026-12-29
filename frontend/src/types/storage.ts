// 5.69.0: storage encryption (server/storage_status.py). Hand-written because the route is not part of the observability contract files.
export type StorageStatus = 'encrypted' | 'not_encrypted' | 'cant_tell' | 'declared' | 'checking'
export type StorageMethodKind = 'host' | 'cloud' | 'sed' | 'network' | 'other'

export interface StoragePath {
  kind: 'archive' | 'data' | 'settings' | 'logs' | string
  required: boolean
  mount: string | null
  fstype: string | null
  chain: string[]
  status: Exclude<StorageStatus, 'declared' | 'checking'>
  method: string | null
  reason: string | null
  /** Why OCW can't tell, as a code the screens choose wording by. */
  reason_kind?: 'vm' | 'network' | 'container' | 'unfinished' | null
  cipher?: string[]
}

export interface StorageDeclaration {
  method_kind: StorageMethodKind
  method_label: string
  note: string
  declared_at: string
  review_by: string
  detected_status_at_declaration: string | null
  review: 'ok' | 'due' | 'detection_changed'
}

export interface StorageHealthItem { key: string; label: string; state: string; reading: string; what_to_do: string | null
  /** The same advice worded for the Settings > Storage page itself, where the form is on the page. */
  what_to_do_here?: string | null }

export interface StorageView {
  effective: StorageStatus
  label: string
  detected_status: StorageStatus
  detected_label: string
  method: string | null
  reason: string | null
  /** Why OCW can't tell, as a code the screens choose wording by. */
  reason_kind?: 'vm' | 'network' | 'container' | 'unfinished' | null
  mixed: boolean
  source: 'app' | 'root' | 'app+root' | 'disagree' | null
  /** Why a root reading that exists was not used: older than 30 hours or dated in the future, about other paths than this check, or a check that could not finish. */
  root_dropped?: 'stale_or_future' | 'other_place' | 'failed' | null
  stale: boolean
  last_checked: string | null
  checking: boolean
  platform: string | null
  paths: StoragePath[]
  declaration: StorageDeclaration | null
  require: { on: boolean; accept_declared: boolean; changed_at: string | null }
  methods: Record<StorageMethodKind, string>
  needs_acknowledgement: boolean
  health: StorageHealthItem[]
}

export type StorageChange =
  | { kind: 'declare'; method_kind: StorageMethodKind; note: string; review_by?: string; confirmed: boolean }
  | { kind: 'confirm' }
  | { kind: 'remove'; reason?: string }
  | { kind: 'require'; on?: boolean; accept_declared?: boolean; confirm_stop?: boolean }

/** What disk encryption covers: shown under the status wherever it is shown (spec 6.3). */
export const STORAGE_COVERS = 'Disk encryption protects data on a disk that is switched off, removed or copied. It does not protect data while the server is running: anyone who can sign in to the server, or to OCW, can read it. Pre-upgrade copies of the archive are kept on this server unencrypted, in a folder only root can read; the newest 3 are kept. The disk they are on is their only protection. Backups made by OCW are encrypted to the backup keys and readable only with one of them. The storage they are on can still delete or replace them.'
