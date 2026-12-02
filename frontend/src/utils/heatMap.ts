import type { HeatMapData } from '../types'

export const HEAT_LEVELS = 4
const DAY_LONG = ['Monday', 'Tuesday', 'Wednesday', 'Thursday', 'Friday', 'Saturday', 'Sunday']

/** 0 for an empty cell, else 1 to 4 on a square-root scale of the busiest cell (so a few busy hours do not flatten the quiet ones). */
export function heatLevel(value: number, max: number): 0 | 1 | 2 | 3 | 4 {
  if (!(value > 0) || !(max > 0)) return 0
  const r = Math.sqrt(Math.min(value, max) / max)
  return Math.max(1, Math.min(HEAT_LEVELS, Math.ceil(r * HEAT_LEVELS))) as 1 | 2 | 3 | 4
}

export function hourRange(hour: number): string {
  const h = (n: number) => `${String(n % 24).padStart(2, '0')}:00`
  return `${h(hour)} to ${h(hour + 1)}`
}

export function dayLong(day: number): string { return DAY_LONG[day] ?? '' }

export function cellText(day: number, hour: number, events: number): string {
  return `${dayLong(day)} ${hourRange(hour)}: ${events.toLocaleString('en-US')} ${events === 1 ? 'event' : 'events'}`
}

/** The sentence above the grid and in the label of the chart. */
export function heatMapSentence(m: HeatMapData): string {
  if (m.cells === null) return ''
  if (m.total === 0) return `No archived events in the last ${m.weeks} weeks.`
  const b = m.busiest
  const busiest = b ? ` Busiest hour: ${dayLong(b.day)} ${hourRange(b.hour)}, ${b.events.toLocaleString('en-US')} ${b.events === 1 ? 'event' : 'events'}.` : ''
  return `${m.total.toLocaleString('en-US')} archived ${m.total === 1 ? 'event' : 'events'} in the last ${m.weeks} weeks, by weekday and hour.${busiest}`
}

/** Moves the active cell for an arrow, Home or End key; null when the key is not a heat-map key. */
export function moveCell(active: { d: number; h: number } | null, key: string): { d: number; h: number } | null {
  const a = active ?? { d: 0, h: 0 }
  if (!['ArrowLeft', 'ArrowRight', 'ArrowUp', 'ArrowDown', 'Home', 'End'].includes(key)) return null
  if (active === null) return a
  switch (key) {
    case 'ArrowLeft': return { d: a.d, h: Math.max(0, a.h - 1) }
    case 'ArrowRight': return { d: a.d, h: Math.min(23, a.h + 1) }
    case 'ArrowUp': return { d: Math.max(0, a.d - 1), h: a.h }
    case 'ArrowDown': return { d: Math.min(6, a.d + 1), h: a.h }
    case 'Home': return { d: a.d, h: 0 }
    default: return { d: a.d, h: 23 }
  }
}
