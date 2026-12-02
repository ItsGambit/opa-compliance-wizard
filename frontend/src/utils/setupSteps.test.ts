import { beforeEach, describe, expect, it } from 'vitest'
import type { Environment } from '../types'
import { dismissSetup, isSetupDismissed, progressOf, setupSteps } from './setupSteps'

const sched = (enabled: boolean) => ({ enabled, run_time: '02:00', interval_hours: null })
const row = (o: Partial<Environment> = {}) => ({ id: 'e1', name: 'prod-example', is_own: true, shared: false, addressable: true, ...o }) as Environment
const done = { finished_at: '2026-12-01T10:00:00Z' } as never

describe('setup steps read their completion from data', () => {
  it('nothing connected: no step is done', () => {
    expect(progressOf(setupSteps({ hasEnvironment: false })).done).toBe(0)
  })
  it('an environment alone is one of three', () => {
    const p = progressOf(setupSteps({ hasEnvironment: true, refresh: { schedule: sched(false), last_scheduled: null, last_manual: null }, row: row() }))
    expect(p).toMatchObject({ done: 1, total: 3 })
    expect(p.next?.id).toBe('refresh')
  })
  it('a finished manual or scheduled refresh completes step 2; an enabled schedule completes step 3', () => {
    for (const r of [{ last_manual: done, last_scheduled: null }, { last_manual: null, last_scheduled: done }]) {
      expect(setupSteps({ hasEnvironment: true, refresh: { schedule: sched(false), ...r }, row: row() })[1].done).toBe(true)
    }
    expect(setupSteps({ hasEnvironment: true, refresh: { schedule: sched(true), last_manual: null, last_scheduled: null }, row: row() })[2].done).toBe(true)
  })
  it('a refresh record without a finish time is not done', () => {
    expect(setupSteps({ hasEnvironment: true, refresh: { schedule: sched(false), last_manual: { finished_at: null } as never, last_scheduled: null }, row: row() })[1].done).toBe(false)
  })
})

describe('steps appear only for people who can act on them', () => {
  const refresh = { schedule: sched(false), last_manual: null, last_scheduled: null }
  const shared = (perm: Record<string, 'allow' | 'deny'>) => row({ is_own: false, shared: true, permissions: Object.fromEntries(Object.entries(perm).map(([k, v]) => [k, { value: v, source: 'default' }])) as never })
  it('an owner sees all three', () => { expect(progressOf(setupSteps({ hasEnvironment: true, refresh, row: row() })).total).toBe(3) })
  it('a shared user without Sync now or sync settings sees only step 1', () => {
    const p = progressOf(setupSteps({ hasEnvironment: true, refresh, row: shared({ sync_now: 'deny', live_read: 'allow', sync_settings: 'deny' }) }))
    expect(p.shown.map(s => s.id)).toEqual(['environment'])
    expect(p.next).toBeNull()
  })
  it('Sync now plus Live read shows the refresh step but not the schedule', () => {
    const p = progressOf(setupSteps({ hasEnvironment: true, refresh, row: shared({ sync_now: 'allow', live_read: 'allow', sync_settings: 'deny' }) }))
    expect(p.shown.map(s => s.id)).toEqual(['environment', 'refresh'])
  })
})

describe('dismissal', () => {
  beforeEach(() => localStorage.clear())
  it('is remembered per environment', () => {
    expect(isSetupDismissed('e1')).toBe(false)
    dismissSetup('e1')
    expect(isSetupDismissed('e1')).toBe(true)
    expect(isSetupDismissed('e2')).toBe(false)
  })
})
