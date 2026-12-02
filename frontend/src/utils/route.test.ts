/** Covers the hash-route parser/builder behind in-app Back/Forward
 * (5.40.1): round-trips, defaults for partial or unknown hashes, and the
 * validation that keeps anything derived from the URL to known values. */
import { describe, expect, it } from 'vitest'
import { SETTINGS_SECTIONS, defaultRoute, parseRoute, routeToHash, sameRoute, type RouteVocabulary } from './route'

const vocab: RouteVocabulary = {
  tabs: ['reports', 'access', 'builder', 'audit_log', 'settings'],
  reportsSubTabs: ['browse', 'secrets_access', 'service_accounts'],
  accessSubTabs: ['resource_groups', 'projects', 'resources'],
}

describe('parseRoute', () => {
  it('falls back to the default view for an empty, malformed or unknown hash', () => {
    const d = defaultRoute(vocab)
    for (const h of ['', '#', '#/', '#nothing', '#/nope', '#/reports/bogus/x', '#/%E0%A4%A']) {
      expect(parseRoute(h, vocab)).toEqual(d)
    }
  })

  it('parses every level of the reports tab', () => {
    expect(parseRoute('#/reports', vocab)).toEqual({ ...defaultRoute(vocab), tab: 'reports' })
    expect(parseRoute('#/reports/browse/mfa_enforcement', vocab).reportKey).toBe('mfa_enforcement')
    expect(parseRoute('#/reports/secrets_access', vocab).reportsSubTab).toBe('secrets_access')
    // A report key only belongs to the browse sub-tab; elsewhere it's ignored.
    expect(parseRoute('#/reports/service_accounts/mfa_enforcement', vocab).reportKey).toBeNull()
  })

  it('rejects a report key outside the allowed character set', () => {
    expect(parseRoute('#/reports/browse/<script>', vocab).reportKey).toBeNull()
    expect(parseRoute('#/reports/browse/a%20b', vocab).reportKey).toBeNull()
    expect(parseRoute(`#/reports/browse/${'x'.repeat(65)}`, vocab).reportKey).toBeNull()
  })

  it('parses access sub-tabs and plain tabs, ignoring unknown sub-tabs', () => {
    expect(parseRoute('#/access/projects', vocab).accessSubTab).toBe('projects')
    expect(parseRoute('#/access/bogus', vocab)).toEqual({ ...defaultRoute(vocab), tab: 'access' })
    expect(parseRoute('#/builder', vocab).tab).toBe('builder')
    expect(parseRoute('#/audit_log', vocab).tab).toBe('audit_log')
  })
})

describe('routeToHash', () => {
  it('round-trips every route shape', () => {
    const routes = [
      defaultRoute(vocab),
      { ...defaultRoute(vocab), reportKey: 'pam_secrets' },
      { ...defaultRoute(vocab), reportsSubTab: 'service_accounts' },
      { ...defaultRoute(vocab), tab: 'access', accessSubTab: 'resources' },
      { ...defaultRoute(vocab), tab: 'builder' },
      { ...defaultRoute(vocab), tab: 'settings' },
      { ...defaultRoute(vocab), tab: 'settings', settingsSection: 'banner' },
      { ...defaultRoute(vocab), tab: 'settings', settingsSection: 'environments', settingsEnv: 'env-1.a_b' },
    ]
    for (const r of routes) {
      const hash = routeToHash(r, vocab)
      expect(sameRoute(parseRoute(hash, vocab), r)).toBe(true)
    }
    expect(routeToHash({ ...defaultRoute(vocab), reportKey: 'pam_secrets' }, vocab)).toBe('#/reports/browse/pam_secrets')
  })

  it('drops a report key that does not belong to the browse sub-tab', () => {
    expect(routeToHash({ ...defaultRoute(vocab), reportsSubTab: 'secrets_access', reportKey: 'x' }, vocab)).toBe('#/reports/secrets_access')
  })
})

describe('Settings routes (5.56.0)', () => {
  const settings = (hash: string) => parseRoute(hash, vocab)

  it('#/settings opens the first section; every known section parses; an unknown one falls back to the first', () => {
    expect(settings('#/settings')).toEqual({ ...defaultRoute(vocab), tab: 'settings', settingsSection: 'environments' })
    for (const section of SETTINGS_SECTIONS) expect(settings(`#/settings/${section}`).settingsSection).toBe(section)
    expect(settings('#/settings/nope').settingsSection).toBe('environments')
  })

  it('reads an environment id only behind environments/sync/', () => {
    expect(settings('#/settings/environments/sync/abc-123').settingsEnv).toBe('abc-123')
    expect(settings('#/settings/banner/sync/abc-123').settingsEnv).toBeNull()
    expect(settings('#/settings/environments/other/abc-123').settingsEnv).toBeNull()
    expect(settings('#/settings/environments/abc-123').settingsEnv).toBeNull()
  })

  it('refuses hostile ids: traversal, encoded slashes, markup, over-long, dots only', () => {
    for (const bad of ['../x', '%2e%2e%2fetc', 'a%2Fb', '<img>', 'a b', 'x'.repeat(65), '..', '.']) {
      expect(settings(`#/settings/environments/sync/${bad}`).settingsEnv, bad).toBeNull()
    }
    expect(settings('#/settings/environments/sync/' + 'x'.repeat(64)).settingsEnv).toBe('x'.repeat(64))
  })

  it('an over-long or hostile section id is just an unknown section', () => {
    expect(settings(`#/settings/${'x'.repeat(500)}`).settingsSection).toBe('environments')
    expect(settings('#/settings/%3Cscript%3E').settingsSection).toBe('environments')
  })

  it('writes canonical hashes and drops the environment outside the environments section', () => {
    expect(routeToHash({ ...defaultRoute(vocab), tab: 'settings' }, vocab)).toBe('#/settings/environments')
    expect(routeToHash({ ...defaultRoute(vocab), tab: 'settings', settingsEnv: 'e1' }, vocab)).toBe('#/settings/environments/sync/e1')
    expect(routeToHash({ ...defaultRoute(vocab), tab: 'settings', settingsSection: 'about', settingsEnv: 'e1' }, vocab)).toBe('#/settings/about')
  })

  it('every older hash still parses to the same view', () => {
    for (const h of ['#/reports/browse/mfa_enforcement', '#/access/projects', '#/audit_log', '#/builder']) {
      expect(settings(h).tab).not.toBe('settings')
    }
    expect(settings('#/reports/browse/mfa_enforcement').reportKey).toBe('mfa_enforcement')
  })
})
