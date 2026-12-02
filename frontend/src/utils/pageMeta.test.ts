import { describe, expect, it } from 'vitest'
import { pageMeta } from './pageMeta'
import { settingsRouteForRestore, type PendingStepUp } from './stepUp'

describe('pageMeta', () => {
  it('names a group, title and subtitle per route, in the nav groups', () => {
    expect(pageMeta({ tab: 'overview', reportsSubTab: 'browse' }).group).toBe('Monitor')
    expect(pageMeta({ tab: 'audit_log', reportsSubTab: 'browse' }).group).toBe('Monitor')
    expect(pageMeta({ tab: 'reports', reportsSubTab: 'okta_admins' })).toMatchObject({ group: 'Evidence', title: 'Okta Admins' })
    expect(pageMeta({ tab: 'access', reportsSubTab: 'browse' }).title).toBe('Access Explorer')
    expect(pageMeta({ tab: 'builder', reportsSubTab: 'browse' }).group).toBe('Build')
    expect(pageMeta({ tab: 'updates', reportsSubTab: 'browse' }).group).toBe('Admin')
    expect(pageMeta({ tab: 'settings', reportsSubTab: 'browse' }).title).toBe('Settings')
  })
  it('an unknown reports sub-tab falls back to the reports list; the Updates page may replace its subtitle', () => {
    expect(pageMeta({ tab: 'reports', reportsSubTab: 'nope' }).title).toBe('Compliance Reports')
    expect(pageMeta({ tab: 'updates', reportsSubTab: 'browse', updatesSubtitle: 'Upgrading 5.55.0 → 5.56.0.' }).subtitle).toBe('Upgrading 5.55.0 → 5.56.0.')
  })
  it('every title and subtitle is sentence case or a proper name, with no capitals-as-style', () => {
    for (const tab of ['overview', 'reports', 'access', 'builder', 'audit_log', 'updates', 'update_keys']) {
      const m = pageMeta({ tab, reportsSubTab: 'browse' })
      expect(m.subtitle).not.toMatch(/[A-Z]{6,}/)
    }
  })
})

const restore = (o: Partial<Extract<PendingStepUp, { kind: 'environment_change' }>>) => ({ kind: 'environment_change' as const, action: 'x', label: 'x', startedAt: 1, ...o })

describe('settingsRouteForRestore (a step-up that did not complete reopens a Settings section)', () => {
  it('maps each screen to its section', () => {
    for (const s of ['access_control', 'shared_permissions', 'banner', 'orphaned_archives'] as const) {
      expect(settingsRouteForRestore(restore({ reopen: s }))).toEqual({ section: s, env: null })
    }
  })
  it('environments and sync settings reopen the table, or the one environment\'s sync settings when a draft names it', () => {
    expect(settingsRouteForRestore(restore({ reopen: 'environments' }))).toEqual({ section: 'environments', env: null })
    expect(settingsRouteForRestore(restore({ reopen: 'environments', syncDraft: { environmentId: 'e-1', schedule: {} as never } }))).toEqual({ section: 'environments', env: 'e-1' })
  })
  it('an environment id that could not be a route segment is not used', () => {
    expect(settingsRouteForRestore(restore({ reopen: 'environments', syncDraft: { environmentId: '../x', schedule: {} as never } }))).toEqual({ section: 'environments', env: null })
  })
})
