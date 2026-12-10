import { beforeEach, describe, expect, it } from 'vitest'
import { PANE_WIDTHS, addRecent, clearAccessMapPrefs, clearRecent, readPane, readRecent, snapPane, writePane } from './accessMapPrefs'

describe('Access map browser preferences', () => {
  beforeEach(() => localStorage.clear())
  it('snaps a width to one of the three sizes and remembers it', () => {
    expect(snapPane(100)).toBe(PANE_WIDTHS[0])
    expect(snapPane(500)).toBe(PANE_WIDTHS[2])
    expect(readPane()).toBe(432)
    writePane(560)
    expect(readPane()).toBe(560)
  })
  it('keeps recent starts newest first, once each, capped, per environment', () => {
    for (let i = 0; i < 9; i++) addRecent('prod-example', { key: `user:u${i}`, dir: 'out', label: `Person ${i}`, kind: 'user' })
    addRecent('prod-example', { key: 'user:u5', dir: 'out', label: 'Person 5', kind: 'user' })
    const r = readRecent('prod-example')
    expect(r).toHaveLength(6)
    expect(r[0].key).toBe('user:u5')
    expect(r.filter(x => x.key === 'user:u5')).toHaveLength(1)
    expect(readRecent('stage-example')).toEqual([])
    clearRecent('prod-example')
    expect(readRecent('prod-example')).toEqual([])
  })
  it('never keeps a name or e-mail in a key, and Log out removes everything', () => {
    addRecent('prod-example', { key: 'user:u1', dir: 'out', label: 'Person 1', kind: 'user' })
    writePane(360)
    for (const k of Object.keys(localStorage)) expect(k).toMatch(/^ocw\.amap\.(id|[0-9a-f]{16}\.(pane|recent\.[a-z-]+))$/)
    clearAccessMapPrefs()
    expect(Object.keys(localStorage)).toEqual([])
    expect(readRecent('prod-example')).toEqual([])
  })
  it('ignores a stored list that was tampered with', () => {
    addRecent('prod-example', { key: 'user:u1', dir: 'out', label: 'Person 1', kind: 'user' })
    const id = Object.keys(localStorage).find(k => k.endsWith('.recent.prod-example'))!
    localStorage.setItem(id, JSON.stringify([{ key: 'javascript:alert(1)', dir: 'out', label: 'x', kind: 'user' }, { key: 'user:ok', dir: 'sideways', label: 'x', kind: 'user' }, 'text', null]))
    expect(readRecent('prod-example')).toEqual([])
    localStorage.setItem(id, '{not json')
    expect(readRecent('prod-example')).toEqual([])
  })
})
