import { beforeEach, describe, expect, it } from 'vitest'
import { PANE_WIDTHS, bindPrefsToPerson, clearAccessMapPrefs, readPane, snapPane, writePane } from './accessMapPrefs'

describe('Access map browser preferences', () => {
  beforeEach(() => localStorage.clear())
  it('snaps a width to one of the three sizes and remembers it', () => {
    expect(snapPane(100)).toBe(PANE_WIDTHS[0])
    expect(snapPane(500)).toBe(PANE_WIDTHS[2])
    expect(readPane()).toBe(432)
    writePane(560)
    expect(readPane()).toBe(560)
  })
  it('keeps nothing that names anyone, and Log out removes everything', () => {
    writePane(360)
    for (const k of Object.keys(localStorage)) expect(k).toMatch(/^ocw\.amap\.(id|[0-9a-f]{16}\.pane)$/)
    clearAccessMapPrefs()
    expect(Object.keys(localStorage)).toEqual([])
  })
  it('clears when a different person signs in on this browser, and stores a salted hash, never the subject', async () => {
    writePane(560)
    expect(await bindPrefsToPerson('first@example.com')).toBe(false)
    expect(readPane()).toBe(560)
    expect(await bindPrefsToPerson('first@example.com')).toBe(false)
    expect(Object.values(localStorage).join(' ')).not.toContain('first@example.com')
    expect(await bindPrefsToPerson('second@example.com')).toBe(true)
    expect(readPane()).toBe(432)
    expect(Object.values(localStorage).join(' ')).not.toContain('second@example.com')
  })
})
