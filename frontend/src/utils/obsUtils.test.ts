import { describe, expect, it } from 'vitest'
import { LINES } from '../test/obsFixtures'
import { buildLogsQuery, countNewLines, formatMs } from './logsQuery'
import { approxDuration, worstState } from './obsLabels'
import { obsQueryString, pickObsQuery } from './obsRoute'
import { formatReference, logsHrefForReference, parseReference } from './reference'
import { defaultRoute, parseRoute, routeToHash, sameRoute } from './route'

const VOCAB = { tabs: ['overview', 'logs', 'activity', 'health', 'settings'], reportsSubTabs: ['browse'], accessSubTabs: ['users'] }

describe('references', () => {
  it('groups twelve hex digits and parses both forms from anywhere in a text', () => {
    expect(formatReference('3F9A1C2B77D0')).toBe('3f9a-1c2b-77d0')
    expect(formatReference('not-an-id')).toBe('not-an-id')
    expect(parseReference('ref 3f9a-1c2b-77d0 please')).toBe('3f9a1c2b77d0')
    expect(parseReference('3f9a1c2b77d0')).toBe('3f9a1c2b77d0')
    expect(parseReference('3f9a1c2b77d')).toBeNull()
    expect(parseReference('hello')).toBeNull()
  })
  it('only ever builds a Logs link from a valid reference', () => {
    expect(logsHrefForReference('3f9a-1c2b-77d0')).toBe('#/logs?ref=3f9a1c2b77d0')
    expect(logsHrefForReference('"><script>')).toBe('#/logs')
  })
})

describe('the Logs and Activity hash query', () => {
  it('keeps known values and drops everything else', () => {
    const q = pickObsQuery('logs', new URLSearchParams('ref=3f9a-1c2b-77d0&level=ERROR&component=http,nope,auth&range=2y&kind=bug&route=/etc/passwd&evil=1&env=prod%3Cx'))
    expect(q).toEqual({ ref: '3f9a1c2b77d0', level: 'ERROR', component: 'http,auth', kind: 'bug' })
  })
  it('the activity page accepts "failed" as its only outcome', () => {
    expect(pickObsQuery('activity', new URLSearchParams('outcome=failed&kind=job'))).toEqual({ kind: 'job', outcome: 'failed' })
    expect(pickObsQuery('activity', new URLSearchParams('outcome=ok'))).toEqual({})
    expect(pickObsQuery('overview', new URLSearchParams('level=ERROR'))).toEqual({})
  })
  it('round-trips through the route hash', () => {
    const route = parseRoute('#/logs?ref=3f9a1c2b77d0&level=ERROR&range=1h', VOCAB)
    expect(route.tab).toBe('logs')
    expect(route.obsQuery).toEqual({ ref: '3f9a1c2b77d0', level: 'ERROR', range: '1h' })
    expect(parseRoute(routeToHash(route, VOCAB), VOCAB).obsQuery).toEqual(route.obsQuery)
    expect(sameRoute(route, { ...route, obsQuery: {} })).toBe(false)
    expect(routeToHash({ ...defaultRoute(VOCAB), tab: 'health' }, VOCAB)).toBe('#/health')
    expect(obsQueryString('logs', { level: 'bogus' })).toBe('')
  })
})

describe('building the logs query', () => {
  const now = Date.parse('2026-12-02T22:00:00.000Z')
  it('uses the time range, or none at all for a reference (the whole retained log)', () => {
    expect(buildLogsQuery({ range: '15m' }, null, now).since).toBe('2026-12-02T21:45:00.000Z')
    expect(buildLogsQuery({}, null, now).since).toBe('2026-12-02T21:00:00.000Z')
    const withRef = buildLogsQuery({ ref: REF_X, range: '24h' }, null, now)
    expect(withRef.ref).toBe(REF_X)
    expect(withRef.since).toBeUndefined()
  })
  it('passes the fixed fields through', () => {
    const q = buildLogsQuery({ level: 'WARN', component: 'http,auth', kind: 'bug', q: 'timeout' }, null, now)
    expect(q).toMatchObject({ level: 'WARN', component: 'http,auth', kind: 'bug', q: 'timeout', limit: 100 })
  })
  it('counts the lines at the top that were not there before', () => {
    expect(countNewLines(LINES.slice(2), LINES)).toBe(2)
    expect(countNewLines(LINES, LINES)).toBe(0)
    expect(countNewLines([], LINES)).toBe(0)
  })
  it('writes durations in words', () => {
    expect(formatMs(48)).toBe('48 ms')
    expect(formatMs(130000)).toBe('130 s')
    expect(formatMs(undefined)).toBe('—')
    expect(approxDuration(1.5)).toBe('about 2 hours')
    expect(approxDuration(0.5)).toBe('about 30 minutes')
    expect(approxDuration(72)).toBe('about 3 days')
  })
})

describe('the overall state', () => {
  it('is the worst item and ignores Off', () => {
    expect(worstState(['ok', 'warning', 'off'])).toBe('warning')
    expect(worstState(['ok', 'critical', 'unknown'])).toBe('critical')
    expect(worstState(['off', 'off'])).toBe('off')
    expect(worstState(['ok', 'unknown'])).toBe('unknown')
  })
})
const REF_X = '3f9a1c2b77d0'
