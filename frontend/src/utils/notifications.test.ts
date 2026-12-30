import { beforeEach, describe, expect, it } from 'vitest'
import type { AuditLogEntry } from '../types'
import { READ_MARKER_KEY, countText, deriveNotifications, groupByDay, isUnread, readMarker, serverHealthNotifications, writeMarker } from './notifications'

const E = (action: string, timestamp: string, details: Record<string, unknown> = {}, actor_email: string | null = null): AuditLogEntry => ({ action, timestamp, details, actor_email, actor_sub: null })
const refresh = (ts: string, outcome: Record<string, string>, name = 'prod-example') => E('refresh.completed', ts, { name, outcome })

describe('deriveNotifications', () => {
  it('turns a refresh with a failed part into a notification that names the part and the environment', () => {
    const [n] = deriveNotifications([refresh('2026-12-01T10:00:00Z', { opa: 'ok', okta: 'refused', log: 'ok' })], 'me@example.com')
    expect(n.kind).toBe('refresh_failed')
    expect(n.title).toBe('Refresh on prod-example finished with a failed part')
    expect(n.detail).toBe('Okta scan was refused.')
    expect(n.href).toBe('#/overview')
  })
  it('ignores a clean or stopped refresh', () => {
    expect(deriveNotifications([refresh('2026-12-01T10:00:00Z', { opa: 'ok', okta: 'ok' }), refresh('2026-12-01T11:00:00Z', { opa: 'ok', okta: 'cancelled' })], 'me@example.com')).toEqual([])
  })
  it('announces an update only while the newest update check says one is available', () => {
    const avail = E('upgrade.check', '2026-12-01T09:00:00Z', { outcome: 'update_available', latest_version: '5.58.0' })
    const upToDate = E('upgrade.check', '2026-12-01T12:00:00Z', { outcome: 'up_to_date' })
    expect(deriveNotifications([avail], null).map(n => n.title)).toEqual(['Update available: 5.58.0'])
    expect(deriveNotifications([upToDate, avail], null)).toEqual([])
    expect(deriveNotifications([avail, E('upgrade.check', '2026-11-30T09:00:00Z', { outcome: 'update_available', latest_version: '5.57.0' })], null)).toHaveLength(1)
  })
  it('announces a Settings unlock only by another administrator, and never prints who', () => {
    const mine = E('settings.unlocked', '2026-12-01T09:00:00Z', {}, 'Me@Example.com')
    const theirs = E('settings.unlocked', '2026-12-01T08:00:00Z', {}, 'other.person@example.com')
    const out = deriveNotifications([mine, theirs], 'me@example.com')
    expect(out).toHaveLength(1)
    expect(JSON.stringify(out)).not.toContain('other.person')
    expect(deriveNotifications([theirs], null)).toEqual([])  // local mode: no identity to compare, so no unlock notice
  })
  it('skips entries with a bad timestamp or odd details without throwing', () => {
    const odd = [E('refresh.completed', 'not a date', { outcome: { opa: 'error' } }), { action: 'refresh.completed', timestamp: '2026-12-01T10:00:00Z', details: null } as never, null as never]
    expect(deriveNotifications(odd, 'me@example.com')).toEqual([])
  })
})

describe('read marker and counts', () => {
  beforeEach(() => localStorage.clear())
  const item = (at: string) => deriveNotifications([refresh(at, { opa: 'error' })], null)[0]
  it('everything is unread with no marker; only newer entries after one', () => {
    expect(isUnread(item('2026-12-01T10:00:00Z'), null)).toBe(true)
    expect(isUnread(item('2026-12-01T10:00:00Z'), '2026-12-01T10:00:00Z')).toBe(false)
    expect(isUnread(item('2026-12-01T10:00:01Z'), '2026-12-01T10:00:00Z')).toBe(true)
  })
  it('stores only an ISO timestamp and ignores a stored value that is not one', () => {
    writeMarker('2026-12-01T10:00:00Z')
    expect(readMarker()).toBe('2026-12-01T10:00:00Z')
    localStorage.setItem(READ_MARKER_KEY, '<img src=x onerror=alert(1)>')
    expect(readMarker()).toBeNull()
  })
  it('caps the count at 9+', () => {
    expect(countText(9)).toBe('9'); expect(countText(10)).toBe('9+')
  })
  it('groups by local day, newest first, with Today and Yesterday', () => {
    const now = new Date(2026, 11, 1, 15, 0, 0)
    const at = (d: Date) => d.toISOString()
    const items = [item(at(new Date(2026, 11, 1, 9))), item(at(new Date(2026, 10, 30, 9))), item(at(new Date(2026, 10, 20, 9)))]
    const g = groupByDay(items, now)
    expect(g.map(x => x.label).slice(0, 2)).toEqual(['Today', 'Yesterday'])
    expect(g).toHaveLength(3)
  })
})

describe('P4 (A2): the bell item for a failed backup', () => {
  const base = { process: { open_database_handles: 1, open_files: 1, file_limit: 100 }, errors: { last_hour: 0, last_24h: 0, request_errors_last_hour: 0, resource_conditions: [], warning: false, entries: [] }, severity: 'warning' as const }
  const text = 'The last backup failed: not enough free space. Free space in the backup folder or lower the number kept, then run sudo ocw-updater backup keep <N>.'
  it('has its own title, the failure time as its time, and the same id on every poll', () => {
    const health = { ...base, messages: [text], notices: [{ text, kind: 'backup_failed', since: '2026-12-29T02:00:05Z' }] }
    const a = serverHealthNotifications(health)
    const b = serverHealthNotifications({ ...health, messages: [...health.messages] })
    expect(a).toHaveLength(1)
    expect(a[0].title).toBe('The last backup failed')
    expect(a[0].at).toBe('2026-12-29T02:00:05Z')
    expect(a[0].id).toBe(b[0].id)
    expect(a[0].href).toBe('#/settings/backups')
    expect(a[0].detail).not.toContain('sudo ')
    expect(a[0].detail.startsWith('The last backup failed')).toBe(false)      // the title says it once
  })
  it('starts the line with a capital when the reason is a clause', () => {
    const t = "the archive's chain heads could not be read from its copy. Choose Back up now again."
    const out = serverHealthNotifications({ ...base, messages: [t], notices: [{ text: t, kind: 'backup_failed', since: '2026-12-29T02:00:05Z' }] })
    expect(out[0].detail.startsWith('The archive')).toBe(true)
  })
  it('a message with no time of its own keeps the time of the first poll that showed it', () => {
    const health = { ...base, messages: ['Okta has been failing to answer since 10:00 UTC.'] }
    const first = serverHealthNotifications(health)[0].at
    expect(serverHealthNotifications(health)[0].at).toBe(first)
  })
})
