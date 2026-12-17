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

describe('the hash query (5.57.0)', () => {
  const access: RouteVocabulary = { ...vocab, accessSubTabs: ['users', 'groups'] }
  it('reads a criterion and status chips only against the enumerations, in a fixed order', () => {
    expect(parseRoute('#/reports/browse?criterion=CC6', vocab).criterion).toBe('CC6')
    expect(parseRoute('#/reports/browse/mfa_enforcement?criterion=CC8', vocab)).toMatchObject({ reportKey: 'mfa_enforcement', criterion: 'CC8' })
    expect(parseRoute('#/access/users?status=okta_inactive,privileged', access).statuses).toEqual(['privileged', 'okta_inactive'])
    for (const bad of ['criterion=CC9', 'criterion=<script>', 'criterion=', 'criterion=cc6', 'x=CC6', 'criterion=%E0%A4%A']) {
      expect(parseRoute(`#/reports/browse?${bad}`, vocab).criterion, bad).toBeNull()
    }
    expect(parseRoute('#/access/users?status=admin,privileged,privileged,__proto__', access).statuses).toEqual(['privileged'])
  })
  it('ignores the query where it has no meaning', () => {
    expect(parseRoute('#/reports/secrets_access?criterion=CC6', vocab).criterion).toBeNull()
    expect(parseRoute('#/access/groups?status=privileged', access).statuses).toEqual([])
    expect(parseRoute('#/builder?criterion=CC6', vocab)).toEqual({ ...defaultRoute(vocab), tab: 'builder' })
  })
  it('round-trips and writes only valid values', () => {
    for (const r of [
      { ...defaultRoute(access), tab: 'reports', criterion: 'CC7' },
      { ...defaultRoute(access), tab: 'reports', reportKey: 'k1', criterion: 'CC6' },
      { ...defaultRoute(access), tab: 'access', accessSubTab: 'users', statuses: ['privileged', 'service'] },
    ]) expect(parseRoute(routeToHash(r, access), access)).toEqual(r)
    expect(routeToHash({ ...defaultRoute(access), tab: 'reports', criterion: '<b>' }, access)).toBe('#/reports/browse')
    expect(routeToHash({ ...defaultRoute(access), tab: 'access', accessSubTab: 'users', statuses: ['nope'] }, access)).toBe('#/access/users')
    expect(sameRoute({ ...defaultRoute(access), criterion: 'CC6' }, { ...defaultRoute(access), criterion: null })).toBe(false)
  })
})

describe('report range (5.64.0)', () => {
  it('carries the days a report opens on, only for valid days and only on an opened report', () => {
    const r = parseRoute('#/reports/browse/provisioning?from=2026-12-10&to=2026-12-10', vocab)
    expect(r.reportKey).toBe('provisioning')
    expect(r.reportRange).toEqual({ from: '2026-12-10', to: '2026-12-10' })
    expect(routeToHash(r, vocab)).toBe('#/reports/browse/provisioning?from=2026-12-10&to=2026-12-10')
    expect(parseRoute('#/reports/browse/provisioning?from=bad&to=2026-12-10', vocab).reportRange).toBeUndefined()
    expect(parseRoute('#/reports/browse/provisioning?from=2026-12-11&to=2026-12-10', vocab).reportRange).toBeUndefined()
    expect(parseRoute('#/reports/browse?from=2026-12-10&to=2026-12-10', vocab).reportRange).toBeUndefined()
    expect(parseRoute('#/reports/browse/provisioning?from=2026-02-31&to=2026-03-01', vocab).reportRange).toBeUndefined()      // L7: impossible days
    expect(parseRoute('#/reports/browse/provisioning?from=2026-13-01&to=2026-13-02', vocab).reportRange).toBeUndefined()
    expect(sameRoute(r, { ...r, reportRange: { from: '2026-12-09', to: '2026-12-10' } })).toBe(false)
  })
})

describe('framework and groupings routes (5.71.0)', () => {
  const v = { tabs: ['overview', 'reports', 'access'], reportsSubTabs: ['browse', 'groupings', 'evidence_package'], accessSubTabs: ['users'] }
  it('reads a framework only against the three ids; SOC 2 is the default and is not written', () => {
    expect(parseRoute('#/reports/browse?framework=iso27001_2022&criterion=8', v)).toMatchObject({ framework: 'iso27001_2022', criterion: '8' })
    expect(parseRoute('#/reports/browse?framework=sox_itgc&criterion=APD', v)).toMatchObject({ framework: 'sox_itgc', criterion: 'APD' })
    for (const bad of ['framework=cobit', 'framework=', 'framework=ISO27001_2022', 'framework=<b>', 'framework=soc2']) expect(parseRoute(`#/reports/browse?${bad}`, v).framework ?? null, bad).toBeNull()
    const r = { ...defaultRoute(v), tab: 'reports', framework: 'iso27001_2022', criterion: '5' }
    expect(routeToHash(r, v)).toBe('#/reports/browse?framework=iso27001_2022&criterion=5')
    expect(parseRoute(routeToHash(r, v), v)).toEqual(r)
    expect(routeToHash({ ...defaultRoute(v), tab: 'reports', framework: 'soc2', criterion: 'CC6' }, v)).toBe('#/reports/browse?criterion=CC6')
    expect(routeToHash({ ...defaultRoute(v), tab: 'reports', criterion: '<b>' }, v)).toBe('#/reports/browse')
  })

  it('the groupings address carries the framework and the two days, each read against a pattern', () => {
    const r = parseRoute('#/reports/groupings?framework=sox_itgc&from=2026-10-01&to=2026-12-15', v)
    expect(r).toMatchObject({ reportsSubTab: 'groupings', framework: 'sox_itgc', reportRange: { from: '2026-10-01', to: '2026-12-15' } })
    expect(routeToHash(r, v)).toBe('#/reports/groupings?framework=sox_itgc&from=2026-10-01&to=2026-12-15')
    expect(parseRoute('#/reports/groupings?from=2026-02-31&to=2026-03-01', v).reportRange).toBeUndefined()
    expect(parseRoute('#/reports/groupings?from=2026-12-15&to=2026-10-01', v).reportRange).toBeUndefined()
    expect(routeToHash(parseRoute('#/reports/groupings', v), v)).toBe('#/reports/groupings')
    expect(sameRoute(r, { ...r, framework: 'iso27001_2022' })).toBe(false)
  })
})
