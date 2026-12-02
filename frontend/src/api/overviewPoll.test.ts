import { describe, expect, it } from 'vitest'
import { overviewRefetchInterval } from './hooks'

describe('overviewRefetchInterval', () => {
  const heat = (state: string) => ({ trends: { heat_map: { state } } })
  it('polls every 10 s only while the heat map is being built', () => {
    expect(overviewRefetchInterval(heat('building'))).toBe(10_000)
    for (const state of ['none', 'failed', 'ready']) expect(overviewRefetchInterval(heat(state))).toBe(false)
  })
  it('polls fast while a capture runs, and never on an older server without the field', () => {
    expect(overviewRefetchInterval({ capture: { status: 'running' }, ...heat('building') })).toBe(2000)
    expect(overviewRefetchInterval({})).toBe(false)
    expect(overviewRefetchInterval(undefined)).toBe(false)
  })
})
