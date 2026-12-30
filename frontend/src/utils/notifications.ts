/** 5.57.0: the notifications panel's items, derived in the browser from audit entries an administrator can already read. Nothing is stored on the
 * server; the only thing kept here is a read marker (an ISO timestamp) in this browser's localStorage. */
import type { AuditLogEntry, ServerHealth } from '../types'

export type NotificationKind = 'server_error' | 'refresh_failed' | 'update_available' | 'settings_unlocked'
export type NotificationTone = 'bad' | 'info' | 'neutral'

export interface NotificationItem {
  /** Stable across polls: kind plus the entry's own timestamp. */
  id: string
  kind: NotificationKind
  tone: NotificationTone
  at: string
  title: string
  detail: string
  actionLabel: string
  /** A hash route for the action; only these fixed values are ever produced. */
  href: `#/${string}`
  /** For a refresh notification: the environment it names (the id when the entry recorded one), so Open can switch to it first. */
  environmentName?: string
  environmentId?: string
  /** 5.59.0: for an item that came from a server error (the error ring of 5.58.2): its Reference, so the bell can link to the Logs by it. */
  reference?: string
}

/** Which refresh part states count as a failed part. A part the person stopped ("cancelled") is not a failure. */
const FAILED = new Set(['refused', 'error', 'timed_out', 'partial', 'skipped'])
const PART_NAMES: Record<string, string> = { opa: 'OPA scan', okta: 'Okta scan', log: 'System Log sync' }
const STATE_WORDS: Record<string, string> = { refused: 'was refused', error: 'failed', timed_out: 'timed out', partial: 'stopped early', skipped: 'was skipped' }

const str = (v: unknown): string => (typeof v === 'string' ? v : '')

function failedParts(details: Record<string, unknown>): string[] {
  const outcome = details.outcome
  if (!outcome || typeof outcome !== 'object') return []
  return Object.entries(outcome as Record<string, unknown>)
    .filter(([, state]) => typeof state === 'string' && FAILED.has(state))
    .map(([part, state]) => `${PART_NAMES[part] ?? 'A part'} ${STATE_WORDS[state as string] ?? 'did not finish'}`)
}

/** The notifications for these entries (newest first, as the audit log returns them). `myEmail` is the signed-in administrator, so that
 * their own Settings unlock is not announced to them; with no e-mail (local mode) the unlock kind is left out. An update is announced only
 * while the newest update check says one is available, so it clears itself once the update is installed. */
export function deriveNotifications(entries: readonly AuditLogEntry[], myEmail: string | null | undefined): NotificationItem[] {
  const out: NotificationItem[] = []
  let sawUpdateCheck = false
  for (const e of entries) {
    if (!e || typeof e.timestamp !== 'string' || Number.isNaN(Date.parse(e.timestamp))) continue
    const d = (e.details && typeof e.details === 'object' ? e.details : {}) as Record<string, unknown>
    if (e.action === 'refresh.completed') {
      const failed = failedParts(d)
      if (failed.length === 0) continue
      out.push({
        id: `refresh_failed:${e.timestamp}`, kind: 'refresh_failed', tone: 'bad', at: e.timestamp,
        title: `Refresh on ${str(d.name) || 'an environment'} finished with a failed part`,
        detail: `${failed.join('; ')}.`, actionLabel: 'Open the Overview', href: '#/overview',
        environmentName: str(d.name) || undefined, environmentId: str(d.environment_id) || undefined,
      })
    } else if (e.action === 'upgrade.check' && !sawUpdateCheck) {
      sawUpdateCheck = true
      if (d.outcome !== 'update_available') continue
      const version = str(d.latest_version)
      out.push({
        id: `update_available:${e.timestamp}`, kind: 'update_available', tone: 'info', at: e.timestamp,
        title: version ? `Update available: ${version}` : 'Update available',
        detail: 'A newer version is ready to review.', actionLabel: 'Open Updates', href: '#/updates',
      })
    } else if (e.action === 'settings.unlocked') {
      const by = str(e.actor_email).toLowerCase()
      if (!by || !myEmail || by === myEmail.toLowerCase()) continue
      out.push({
        id: `settings_unlocked:${e.timestamp}`, kind: 'settings_unlocked', tone: 'neutral', at: e.timestamp,
        title: 'Settings opened with MFA by another administrator',
        detail: 'Check the Audit Log for what was changed.', actionLabel: 'Open the Audit Log', href: '#/audit_log',
      })
    }
  }
  return out
}

export const READ_MARKER_KEY = 'ocw-notifications-read'

/** The stored read marker, or null. Anything that is not a parseable timestamp is ignored. */
export function readMarker(): string | null {
  try {
    const v = localStorage.getItem(READ_MARKER_KEY)
    return v && !Number.isNaN(Date.parse(v)) ? v : null
  } catch { return null }
}

export function writeMarker(iso: string): void {
  try { localStorage.setItem(READ_MARKER_KEY, iso) } catch { /* storage unavailable: the panel still works, unread simply stays */ }
}

export function isUnread(item: NotificationItem, marker: string | null): boolean {
  return marker === null || Date.parse(item.at) > Date.parse(marker)
}

/** "9+" past nine, so the bell never grows. */
export function countText(n: number): string {
  return n > 9 ? '9+' : String(n)
}

/** Items grouped by the reader's local calendar day, newest first. */
export function groupByDay(items: readonly NotificationItem[], now: Date = new Date()): { label: string; items: NotificationItem[] }[] {
  const dayKey = (d: Date) => `${d.getFullYear()}-${d.getMonth()}-${d.getDate()}`
  const yesterday = new Date(now.getFullYear(), now.getMonth(), now.getDate() - 1)
  const groups: { key: string; label: string; items: NotificationItem[] }[] = []
  for (const item of items) {
    const d = new Date(item.at)
    const key = dayKey(d)
    let g = groups.find(x => x.key === key)
    if (!g) {
      g = { key, label: key === dayKey(now) ? 'Today' : key === dayKey(yesterday) ? 'Yesterday' : d.toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' }), items: [] }
      groups.push(g)
    }
    g.items.push(item)
  }
  return groups
}

/** When this browser first saw each server message. A message with no error entry behind it has no time of its own, so its time is the first poll that
 * showed it, held here: the same on every later poll, and "Mark all as read" holds until the message changes. */
const firstSeen = new Map<string, string>()

/** A command inside prose breaks at its own hyphens in a narrow drawer, so the bell names the place that shows it with a Copy button. */
export function withoutCommands(text: string): string {
  return text.replace(/sudo [A-Za-z0-9 <>_.\-]+?(?=,| then\b|\.(?:\s|$)|\)|$)/g, 'the command in Settings > Backups')
}

/** The bell's line starts with a capital: the reason after the stripped lead-in is a lower-case clause. */
function sentenceCase(t: string): string {
  return t ? t.charAt(0).toUpperCase() + t.slice(1) : t
}

/** 5.58.2: the server's own trouble as bell items: a resource condition (critical) or too many unexpected errors in an hour (warning).
 * Taken from GET /api/server_health, so it works while the archive cannot be read. The id changes with the message, so a new problem is unread.
 * 5.72.0: a failed backup (`notices`, kind backup_failed) has its own title, the time the backup failed (so the item stays read until the next good
 * backup) and an action that opens Settings > Backups. */
export function serverHealthNotifications(health: ServerHealth | undefined | null): NotificationItem[] {
  if (!health || health.severity === 'ok') return []
  const errorAt = health.errors.entries[0]?.last_at
  const reference = health.errors.entries.find(e => e.reference)?.reference ?? undefined   // the newest error that has one: the bell links to the Logs by it
  return health.messages.map((m, i) => {
    const notice = health.notices?.find(n => n.text === m)
    if (notice?.kind === 'backup_failed') {
      const at = notice.since && !Number.isNaN(Date.parse(notice.since)) ? notice.since : (firstSeen.get(m) ?? (firstSeen.set(m, new Date().toISOString()), firstSeen.get(m)!))
      return {
        id: `server_error:backup_failed:${at}`, kind: 'server_error' as const, tone: 'neutral' as const,
        at, title: 'The last backup failed', detail: sentenceCase(withoutCommands(m).replace(/^The last backup failed:\s*/, '')),
        actionLabel: 'Open Settings > Backups', href: '#/settings/backups' as const,
      }
    }
    if (!firstSeen.has(m)) firstSeen.set(m, new Date().toISOString())
    return {
      id: `server_error:${health.severity}:${i}:${m}`, kind: 'server_error' as const, tone: health.severity === 'critical' ? 'bad' as const : 'neutral' as const,
      at: errorAt ?? firstSeen.get(m)!, title: health.severity === 'critical' ? 'The server needs attention now' : 'The server is hitting unexpected errors', detail: m,
      actionLabel: 'See the server health', href: '#/health' as const, reference,
    }
  })
}
