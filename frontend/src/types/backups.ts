// 5.72.0: encrypted backups (server/backup.py, /api/backups/*). Hand-written: the routes are not part of the observability contract files.
export type BackupKeyState = 'waiting' | 'checked' | 'not_usable'

export interface BackupKey {
  label: string
  fingerprint: string
  fingerprint_groups: string
  added_at: string | null
  added_by: string | null
  add_serial: number | null
  state: BackupKeyState
  checked_at: string | null
  unusable_reason: string | null
  real_check: { at: string; backup_name: string | null; stated_by: string | null } | null
  challenge_open: boolean
}

export interface BackupEntry {
  name: string
  bytes: number
  sha256: string
  created: string
  fingerprints: string[]
  stanzas?: number
  readback_ok: boolean
  /** false when the file is no longer in the backup folder (moved off this server): it takes no keep slot and nothing is deleted for it */
  on_server?: boolean
  result?: string
}

export interface BackupsView {
  ok: boolean
  reason: string | null
  reason_text: string | null
  serial: number | null
  changed_at: string | null
  changed_by: string | null
  destination: string | null
  keep: number | null
  keys: BackupKey[]
  max_keys: number
  schedule: { on: boolean; time: string }
  schedule_off: { by: string; at: string } | null
  last_run: { at: string; ok: boolean; reason?: string; text?: string; name?: string; bytes?: number; trigger?: string } | null
  last_success: { at: string; name: string; bytes: number; sha256: string; keys_used: number; keys_listed: number } | null
  backups: BackupEntry[]
  restore_test: { at: string; by: string } | null
  running: boolean
  channels: string[]
  notice_off: string[]
  tampered: boolean
  real_check_due: boolean
  updater: 'ready' | 'old' | 'none'
  refresh_command: string
  version: string
  /** one source for Settings and System health: why backups are paused and the command that fixes it (design M1) */
  paused: { reading: string; todo: string; command: string | null } | null
  /** true while System health shows the grant-unchecked or folder-unknown warning about the backup folder (P4b L-h) */
  folder_health_warning: boolean
  /** R3 design M1: the one reason the controls are unavailable, with its hint; null when nothing blocks */
  blocked: { reason: 'updater_old' | 'no_updater' | 'key_file' | 'pq' | 'grant' | 'marker' | 'state'; hint: string } | null
  /** R3 design M3: the next scheduled run as an ISO time, formatted on the page */
  next_at: string | null
  /** the last attempt that did not make a backup: a failure, or a start that was deferred because something else was running (design M3) */
  last_run_info: { kind: 'failed' | 'skipped'; reading: string; todo: string | null; at?: string; why?: string; detail?: string; again?: string } | null
  /** key and folder changes made on the server in the last 7 days (R3 design M5) */
  recent_changes: { kind: 'added' | 'removed' | 'folder' | 'keep_lowered'; at: string; by: string; serial: number | null; fingerprint_groups: string | null; folder: string | null; from: number | null; to: number | null }[]
  /** a key is checked, the schedule is off and was never turned off by anyone: it was never turned on (design H1) */
  schedule_never_on: boolean
}

export type BackupChange =
  | { kind: 'schedule'; on: boolean; time?: string }
  | { kind: 'run_now' }
  | { kind: 'keep_raise'; keep: number }
  | { kind: 'restore_test'; date: string }
  | { kind: 'notice'; channel: 'webhook' | 'email'; on: boolean }

export const BACKUP_FIXED_LINE = "Backup keys, the backup folder, deleting backups and lowering how many are kept are changed on the server, not from this page, so a signed-in account can't change who can read backups or remove them."
export const BACKUP_COVERS = 'Backups made by OCW are encrypted to the backup keys and readable only with one of them. The storage they are on can still delete or replace them.'

export const MSG_X25519 = 'This is an older age key (X25519). OCW backups use post-quantum keys only. Make a new key with age 1.4 or newer, or with age 1.3 and the -pq option, and paste its public half (it starts with age1pq1).'
export const MSG_SSH = 'This is an SSH key. OCW backups use age post-quantum keys only (they start with age1pq1).'
export const MSG_MALFORMED = "This doesn't look like a complete age post-quantum public key. Copy the whole line that age-keygen -y prints."
export const MSG_TOO_MANY = 'The server holds the most backup keys it allows (8). Remove one on the server first.'

/** The checks the server makes on a pasted key, as far as a browser can (the form; the server decides whether the key is usable). */
export function checkPastedKey(raw: string, keyCount: number, max: number): string | null {
  const t = raw.trim()
  if (!t) return null
  if (/^ssh-/.test(t)) return MSG_SSH
  if (/^age1(?!pq1)/.test(t)) return MSG_X25519
  if (!/^age1pq1[023456789acdefghjklmnpqrstuvwxyz]{1950,1960}$/.test(t)) return MSG_MALFORMED
  if (keyCount >= max) return MSG_TOO_MANY
  return null
}

export const LABEL_RE = /^[A-Za-z0-9 \-_.,()]{1,60}$/

/** "cli:admin" is an internal actor id: the page says who, and where (design L5). */
export function actorText(by: string | null | undefined): string {
  if (!by) return 'an unknown account'
  return by.startsWith('cli:') ? `${by.slice(4) || 'an administrator'} (on the server)` : by
}

export function docsUrl(version: string | undefined): string {
  return `https://github.com/ItsGambit/opa-compliance-wizard/blob/${version && /^\d+\.\d+\.\d+$/.test(version) ? `v${version}` : 'main'}/docs/hosting.md`
}
