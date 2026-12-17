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
}

export type BackupChange =
  | { kind: 'schedule'; on: boolean; time?: string }
  | { kind: 'run_now' }
  | { kind: 'keep_raise'; keep: number }
  | { kind: 'restore_test'; date: string }
  | { kind: 'notice'; channel: 'webhook' | 'email'; on: boolean }

export const BACKUP_FIXED_LINE = "Backup keys, the backup folder, deleting backups and lowering how many are kept are changed on the server, not from this page, so a signed-in account can't change who can read backups or remove them."
export const BACKUP_COVERS = 'Backups made by OCW are encrypted to the backup keys and readable only with one of them. The storage they are on can still delete or replace them.'

export const MSG_X25519 = 'This is an older age key (X25519). OCW backups use post-quantum keys only. Make a new key with age 1.4 or newer (`age-keygen`), or age 1.3 with `age-keygen -pq`, and paste its public half (it starts with age1pq1).'
export const MSG_SSH = 'This is an SSH key. OCW backups use age post-quantum keys only (they start with age1pq1).'
export const MSG_MALFORMED = "This doesn't look like a complete age post-quantum public key. Copy the whole line that `age-keygen -y` prints."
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
