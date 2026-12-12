import { describe, expect, it } from 'vitest'
import { describeOps, errorWords, estimateBytes, eventsText, eventWords, exactTime, formatBytes, groupFeed, marginText, noEventHead, noEventLines, noEventParts, plural, unreadLogNote, windowText, zoneLabel } from './changeHistory'
import { row } from '../test/changeHistoryFixtures'
import { pickHistoryRoute, historyQueryString, parseRoute, routeToHash, EMPTY_HISTORY_ROUTE } from './route'

describe('System Log coverage and the margin (5.67.0)', () => {
  it('says what a window with no event means', () => {
    expect(noEventHead(row({ coverage: { state: 'not_read', read_until: 'x' } }))).toBe('Not read yet')
    expect(noEventHead(row({ coverage: { state: 'partial', read_until: 'x' } }))).toBe('Partly read')
    expect(noEventHead(row({ coverage: { state: 'read', read_until: 'x' } }))).toBe('No event found in OCW’s archive')
    expect(noEventHead(row())).toBe('No event found in OCW’s archive')
  })
  it('says no event inside the window when events sit just outside it, and has a head for an unknown coverage', () => {
    expect(noEventHead(row({ events_margin_total: 1 }))).toBe('No event inside this window')
    expect(noEventHead(row({ coverage: { state: 'unknown', read_until: null } }))).toBe('No record of reading the System Log')
    const reason = { code: 'before_archive' as const, text: 'No event found in OCW’s archive. The archive starts after the start of this window.' }
    expect(noEventLines(row({ events_margin_total: 1, events_reason: reason }))).toEqual({ head: 'No event inside this window', reason: '' })
    expect(noEventLines(row({ events_reason: reason }))).toEqual({ head: "No event found in OCW’s archive", reason: 'The archive starts after the start of this window.' })
  })
  it('hedges a count as "so far" in a partly read window and names only the in-window people', () => {
    const e = (uuid: string, login: string, position: 'in_window' | 'margin_after') => ({ uuid, event_type: 'x', published: 'p', actor: null, actor_login: login, outcome: 'SUCCESS', position })
    const r = row({ events_total: 1, events: [e('a', 'a@example.com', 'in_window'), e('b', 'b@example.com', 'margin_after')], coverage: { state: 'partial', read_until: 'x' } })
    expect(eventsText(r)).toBe('a@example.com · 1 event so far')
  })
  it('hedges a count in every window that was not fully read, and keeps the "none" sentence for windows with no events', () => {
    for (const state of ['not_read', 'unknown'] as const) expect(eventsText(row({ events_total: 2, events: [], coverage: { state, read_until: null } }))).toBe('2 events so far')
    expect(eventsText(row({ events_total: 2, events: [], coverage: { state: 'read', read_until: 'x' } }))).toBe('2 events')
    expect(unreadLogNote([row({ events_total: 2, coverage: { state: 'not_read', read_until: 'r' } })])?.none).toBe(false)
  })
  it('notes unread windows only when there are some', () => {
    expect(unreadLogNote([row({ coverage: { state: 'read', read_until: 'x' } }), row({ coverage: { state: 'unknown', read_until: null } })])).toBeNull()
    expect(unreadLogNote([row({ events_total: 0, coverage: { state: 'not_read', read_until: 'r' } })])).toEqual({ readUntil: 'r', none: true })
    expect(unreadLogNote([row({ events_total: 0, coverage: { state: 'not_read', read_until: 'r' } }), row({ coverage: { state: 'partial', read_until: 'r' } })])?.none).toBe(false)
  })
  it('counts margin events apart', () => {
    expect(marginText(row())).toBeNull()
    expect(marginText(row({ events_margin_total: 1, events_elsewhere_total: 2 }))).toBe('1 event just outside this window; 2 events that probably belong to a neighbouring change')
    expect(marginText(row({ events_elsewhere_total: 1 }))).toBe('1 event that probably belongs to a neighbouring change')
  })
})

describe('words', () => {
  it('names the actor and counts the events, never claims a field', () => {
    expect(eventsText(row())).toBe('morgan.lee@example.com · 2 events')
    expect(eventsText(row({ events_total: 0, events: [] }))).toBeNull()
    const many = row({ events_total: 15, events: [{ uuid: 'a', event_type: 'x', published: 'p', actor: 'A', actor_login: 'a@example.com', outcome: 'SUCCESS' }, { uuid: 'b', event_type: 'x', published: 'p', actor: 'B', actor_login: 'b@example.com', outcome: 'SUCCESS' }, { uuid: 'c', event_type: 'x', published: 'p', actor: 'C', actor_login: 'c@example.com', outcome: 'SUCCESS' }] })
    expect(eventsText(many)).toBe('a@example.com and 2 others · 15 events')
  })
  it('splits the no-event sentence into the head and the reason', () => {
    expect(noEventParts("No event found in OCW's archive. The System Log sync did not finish.")).toEqual({ head: "No event found in OCW's archive", reason: 'The System Log sync did not finish.' })
    expect(noEventParts(null).head).toBe("No event found in OCW's archive")
  })
  it('puts event types in plain words and keeps the code for the rest', () => {
    expect(eventWords({ event_type: 'policy.rule.add' })).toBe('Rule added')
    expect(eventWords({ event_type: 'something.new' })).toBe('something.new')
  })
  it('describes a comparison from counts and field names', () => {
    const text = describeOps([{ section: 'rules', op: 'added' }, { section: 'rules', op: 'moved' }, { section: 'core', op: 'changed', field: 'status' }, { section: 'groups', op: 'added' }], ['direct_users'])
    expect(text).toBe('Status changed. Rules: 1 added. 1 other rule moved; moves are not counted as changes. Assigned groups: 1 added. Directly assigned users could not be compared.')
    expect(text).not.toMatch(/\+\d+ \/ -\d+/)                           // no "+1 / -0" notation, no zero counts
    expect(describeOps([{ section: 'rules', op: 'moved' }])).toBe('1 rule moved; moves are not counted as changes.')       // never "1 moved" and "not counted" in one breath
    expect(describeOps([])).toBe('No tracked setting differs between these two versions.')
  })
  it('puts read errors in words', () => {
    expect(errorWords('rate_limited')).toBe('Okta rate-limited it')
    expect(errorWords(null, 'refused')).toBe('Okta refused it')
    expect(errorWords('whatever')).toBe('it did not complete')
  })
  it('formats plurals, windows, offsets and zones', () => {
    expect(plural(1, 'event')).toBe('1 event')
    expect(plural(1500, 'event')).toBe('1,500 events')
    expect(windowText('2026-12-08T14:02:00.000Z', '2026-12-10T14:02:00.000Z')).toContain(' to ')
    expect(exactTime('2026-12-10T14:02:00.000Z')).toMatch(/^2026-12-\d\dT\d\d:02:00[+-]\d\d:\d\d$/)
    expect(zoneLabel()).toMatch(/UTC/)
  })
  it('estimates space from row counts and says it in words', () => {
    expect(estimateBytes(100, 150, 5)).toBe(100 * 150 + 150 * 150 + 100 * 4 * 400)
    expect(formatBytes(2048)).toBe('2 KB')
    expect(formatBytes(5 * 1024 * 1024)).toBe('5.0 MB')
  })
})

describe('the feed grouping', () => {
  it('groups by day, newest first, and adds a day for a read that did not finish', () => {
    const items = groupFeed([row({ version_id: 1, seen_at: '2026-12-10T14:02:00.000Z' }), row({ version_id: 2, seen_at: '2026-12-08T14:02:00.000Z' })], [{ kind: 'okta_policies', at: '2026-12-09T14:02:00.000Z', status: 'error', error_code: 'rate_limited' }])
    expect(items.map(i => i.kind)).toEqual(['rows', 'gap', 'rows'])
  })
})

describe('the Change history route', () => {
  it('reads only known values', () => {
    expect(pickHistoryRoute(new URLSearchParams('type=policy&change=changed&q=vpn&range=7d'))).toMatchObject({ type: 'policy', change: 'changed', q: 'vpn', range: '7d' })
    const hostile = pickHistoryRoute(new URLSearchParams('type=evil&change=drop&range=forever&object=okta_policy:../../etc&q=%00x'))
    expect(hostile).toMatchObject({ type: null, change: null, range: '30d', object: null })
    expect(pickHistoryRoute(new URLSearchParams('object=okta_app:0oaABC123')).object).toEqual({ type: 'okta_app', id: '0oaABC123' })
    expect(pickHistoryRoute(new URLSearchParams('object=evil_type:0oaABC123')).object).toBeNull()
    expect(pickHistoryRoute(new URLSearchParams('object=okta_app:0oaABC123&v=7')).version).toBe(7)
    for (const bad of ['0', '-1', '1.5', 'abc', '99999999999', '7;drop']) expect(pickHistoryRoute(new URLSearchParams(`object=okta_app:0oaABC123&v=${bad}`)).version).toBeNull()
    expect(pickHistoryRoute(new URLSearchParams('v=7')).version).toBeNull()                      // a version means nothing without an object
    expect(pickHistoryRoute(new URLSearchParams('range=custom&from=2026-02-31&to=2026-03-01')).range).toBe('30d')
    expect(pickHistoryRoute(new URLSearchParams('range=custom&from=2026-03-01&to=2026-03-09'))).toMatchObject({ range: 'custom', from: '2026-03-01', to: '2026-03-09' })
  })
  it('round-trips through the hash', () => {
    const vocab = { tabs: ['reports'], reportsSubTabs: ['browse', 'change_history'], accessSubTabs: ['users'] }
    const r = parseRoute('#/reports/change_history?type=app&q=wiki&range=24h', vocab)
    expect(r.reportsSubTab).toBe('change_history')
    expect(routeToHash(r, vocab)).toBe('#/reports/change_history?type=app&q=wiki&range=24h')
    expect(historyQueryString(EMPTY_HISTORY_ROUTE)).toBe('')
    expect(historyQueryString({ ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_app', id: 'abc' } })).toBe('?object=okta_app:abc')
    expect(historyQueryString({ ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_app', id: 'abc' }, version: 5 })).toBe('?object=okta_app:abc&v=5')
  })
})
