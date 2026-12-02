import { describe, expect, it } from 'vitest'
import type { HeatMapData } from '../types'
import { cellText, heatLevel, heatMapSentence, hourRange, moveCell } from './heatMap'

const base = (over: Partial<HeatMapData> = {}): HeatMapData => ({ state: 'ready', progress: 1, timezone: 'UTC', weeks: 13, from: '', to: '', days: ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'],
  cells: Array.from({ length: 7 }, () => Array(24).fill(0)), total: 0, max: 0, busiest: null, ...over })

describe('heat map helpers', () => {
  it('level 0 only for an empty cell, 1 to 4 otherwise, and the busiest cell is 4', () => {
    expect(heatLevel(0, 100)).toBe(0)
    expect(heatLevel(1, 100)).toBe(1)
    expect(heatLevel(100, 100)).toBe(4)
    expect(heatLevel(5, 0)).toBe(0)
    expect([1, 10, 30, 60, 100].map(v => heatLevel(v, 100))).toEqual([1, 2, 3, 4, 4])
  })
  it('names hours as a range, wrapping at midnight', () => { expect(hourRange(23)).toBe('23:00 to 00:00'); expect(hourRange(0)).toBe('00:00 to 01:00') })
  it('reads one cell in words', () => {
    expect(cellText(2, 14, 1234)).toBe('Wednesday 14:00 to 15:00: 1,234 events')
    expect(cellText(6, 3, 1)).toBe('Sunday 03:00 to 04:00: 1 event')
  })
  it('the sentence is empty while building, says so for no events, and names the busiest hour otherwise', () => {
    expect(heatMapSentence(base({ cells: null, state: 'building' }))).toBe('')
    expect(heatMapSentence(base())).toBe('No archived events in the last 13 weeks.')
    expect(heatMapSentence(base({ total: 9, max: 5, busiest: { day: 1, hour: 9, events: 5 } }))).toBe('9 archived events in the last 13 weeks, by weekday and hour. Busiest hour: Tuesday 09:00 to 10:00, 5 events.')
  })
  it('arrow keys move one cell and stop at the edges; the first key press lands on Monday 00:00; other keys are ignored', () => {
    expect(moveCell(null, 'ArrowDown')).toEqual({ d: 0, h: 0 })
    expect(moveCell({ d: 0, h: 0 }, 'ArrowLeft')).toEqual({ d: 0, h: 0 })
    expect(moveCell({ d: 6, h: 23 }, 'ArrowRight')).toEqual({ d: 6, h: 23 })
    expect(moveCell({ d: 3, h: 5 }, 'ArrowUp')).toEqual({ d: 2, h: 5 })
    expect(moveCell({ d: 3, h: 5 }, 'Home')).toEqual({ d: 3, h: 0 })
    expect(moveCell({ d: 3, h: 5 }, 'End')).toEqual({ d: 3, h: 23 })
    expect(moveCell({ d: 3, h: 5 }, 'a')).toBeNull()
  })
})
