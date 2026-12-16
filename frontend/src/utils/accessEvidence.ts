import type { ResourceAccessInfo } from '../types'
import { formatDateOnly, formatDateTime, formatDateTimeZone } from './format'
import { relativeTime } from './relativeTime'

/** Plain words for the System Log event types the last-used lookup counts. */
const EVENT_WORDS: Record<string, string> = {
  'pam.secret.reveal': 'Revealed secret',
  'pam.service_account.password.reveal': 'Revealed password',
  'pam.server_account.password.reveal': 'Revealed password',
  'pam.resource.checkout': 'Checked out',
  'pam.gateway_creds.issue': 'Issued gateway credentials',
  'pam.user_creds.issue': 'Issued server credentials',
}

export function eventWord(eventType: string | undefined): string {
  if (!eventType) return 'Accessed'
  return EVENT_WORDS[eventType] ?? eventType
}

/** "revealed a password, checked out ..." for a tooltip: the distinct plain
 * phrases of the event types an answer counted. */
export function describeEventTypes(types: string[] | undefined): string {
  const words = [...new Set((types ?? []).map(t => eventWord(t).toLowerCase()))]
  return words.join(', ')
}

/** What "last used" means, said once: shown as the title of the column. */
export const LAST_USED_MEANING =
  'Last used = the newest time this user revealed a password or secret, checked an account out, or was issued gateway or server credentials for it (per the System Log).'

export function windowLabel(days: number | null | undefined): string {
  return days == null ? 'the period read' : `the last ${days} days`
}

export function sourceLabel(source: ResourceAccessInfo['source']): string {
  if (source === 'archive+live') return 'archive + live'
  if (source === 'none') return 'nothing'
  return source ?? 'live'
}

const ARCHIVE_NOTES: Record<string, string> = {
  no_archive: 'This environment has no synced archive yet, so only the live 90-day System Log was read.',
  type_not_stored: 'The archive does not hold this event type: showing live 90-day data.',
  not_permitted: 'You do not have permission to read the archive here: showing live 90-day data.',
  stale_gap: 'The archive was last synced more than 90 days ago, so a stretch of time cannot be read by anyone.',
}
/** The notes when nothing at all could be read (source "none"): what is missing, and what the button below does about it. Sync now is the
 * footer's full refresh (OPA and Okta): this page's own refresh reads OPA only, so it is not offered here. */
const NOTHING_READ_NOTES: Record<string, string> = {
  no_snapshot: "No Okta lookup is stored yet, so this person's activity can't be matched in the archive. Select Sync now in the footer (it reads OPA and Okta), or check the live System Log once with the button below.",
  not_in_snapshot: 'The stored Okta lookup has no account for this person: the account was added after the lookup ran, or they have none. Select Sync now in the footer, or check the live System Log once with the button below.',
  no_archive: "This environment has no synced archive yet, so nothing was read. Select Sync now in the footer, or check the live 90-day System Log once with the button below.",
  not_permitted: "You don't have permission to read the archive here, so nothing was read. The button below reads the live 90-day System Log once.",
  type_not_stored: "The archive doesn't hold this event type, so nothing was read. The button below reads the live 90-day System Log once.",
}

export function archiveNote(info: ResourceAccessInfo): string | undefined {
  if (!info.archive_note) return undefined
  if (info.source === 'none') return NOTHING_READ_NOTES[info.archive_note] ?? ARCHIVE_NOTES[info.archive_note]
  return ARCHIVE_NOTES[info.archive_note]
}

function dateOnly(iso: string | null | undefined): string | undefined {
  return iso ? formatDateOnly(iso) : undefined
}

/** One line saying how the answer was reached:
 * "Source: archive + live · covers 2026-07-20 to now · last synced 3 hours ago". */
export function evidenceFooter(info: ResourceAccessInfo, now: number): string {
  const parts = [`Source: ${sourceLabel(info.source)}`]
  const from = dateOnly(info.coverage_from)
  const archiveOnly = info.live_checked === false
  if (from) parts.push(`covers ${from} to ${archiveOnly ? (dateOnly(info.coverage_to) ?? 'the last sync') : info.live_checked ? `${formatDateTimeZone(info.coverage_to)} (checked live)` : 'now'}`)
  else parts.push(`covers ${windowLabel(info.window_days)}`)
  if (info.source !== 'live') {
    parts.push(info.last_synced_at ? `${info.live_checked === false ? 'events read up to' : 'last synced'} ${relativeTime(info.last_synced_at, now) ?? formatDateTime(info.last_synced_at)}` : 'last sync time unknown')
  }
  return parts.join(' · ')
}

/** The Users-view header note: how far back "last used" can see and where it
 * reads from, summed up over every looked-up resource. Mixed answers (one
 * kind live-only, another from the archive) are said plainly, using the
 * narrowest window so "never" is never over-promised. */
export function coverageNote(infos: ResourceAccessInfo[], now: number): string | undefined {
  const seen = infos.filter(i => i.supported && i.coverage_from)
  if (seen.length === 0) {
    // Nothing was read (no stored Okta lookup, no archive, no permission): say what is missing, never "no access".
    const unread = infos.find(i => i.supported && i.source === 'none')
    return unread ? archiveNote(unread) : undefined
  }
  const narrowest = seen.map(i => i.coverage_from as string).sort().at(-1) as string
  const synced = seen.find(i => i.last_synced_at)?.last_synced_at
  const archiveOnly = seen.every(i => i.live_checked === false)
  const note = seen.map(archiveNote).find(Boolean)
  const counts = 'It counts reveals, checkouts and credentials issued.'
  if (archiveOnly) {
    // last_synced_at is the sync's watermark: the newest event time the sync has read (the footer's "Last sync" is when it ran).
    const upTo = synced ? ` (events read up to ${formatDateTimeZone(synced)}, ${relativeTime(synced, now) ?? 'earlier'})` : ''
    return `Last used comes from the archive, ${dateOnly(narrowest)} to the last sync${upTo}. Newer activity isn't included. ${counts}${note ? ` ${note}` : ''}`
  }
  const sources = [...new Set(seen.map(i => sourceLabel(i.source)))]
  const checked = seen.filter(i => i.live_checked).map(i => i.coverage_to).filter((t): t is string => !!t).sort().at(-1)
  const to = checked ? `${formatDateTimeZone(checked)} (checked live)` : 'now'
  const parts = [
    `Last used reads ${sources.length === 1 ? sources[0] : `a mix of ${sources.join(' and ')}`}`,
    `covers ${dateOnly(narrowest)} to ${to}`,
  ]
  if (synced && !checked) parts.push(`archive last synced ${relativeTime(synced, now) ?? formatDateTime(synced)}`)
  return `${parts.join(' · ')}. ${counts}${note ? ` ${note}` : ''}`
}

/** The short count chip: "12 uses · 90d". Nothing when there is no count or no use. */
export function usesChip(uses: number | undefined, windowDays: number | null | undefined): string | undefined {
  if (!uses) return undefined
  return `${uses} ${uses === 1 ? 'use' : 'uses'}${windowDays ? ` · ${windowDays}d` : ''}`
}

/** The one activity sentence of the strip. "Activity read to <time>. From the archive; newer activity is not included." The detail (source, range,
 * counts) is in "Sources and times"; a person who pressed "Check since last sync" gets the live time instead. */
export function activitySentence(infos: ResourceAccessInfo[], liveCheckedAt: string | null): string {
  if (liveCheckedAt) return `Activity read to ${formatDateTimeZone(liveCheckedAt)}. Includes a live check of the System Log.`
  const synced = infos.map(i => i.last_synced_at).filter((t): t is string => !!t).sort().at(-1)
  if (synced) return `Activity read to ${formatDateTimeZone(synced)}. From the archive; newer activity is not included.`
  if (infos.length > 0 && infos.every(i => i.source === 'live')) return 'Activity read from the live System Log, the last 90 days.'
  return 'Activity read from the archive and the live System Log.'
}
