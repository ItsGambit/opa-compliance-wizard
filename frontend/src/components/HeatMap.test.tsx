import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { HeatMapData } from '../types'
import { HeatMap, HEAT_CELL_MAX } from './HeatMap'

const DAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun']
function ready(over: Partial<HeatMapData> = {}): HeatMapData {
  const cells = Array.from({ length: 7 }, () => Array(24).fill(0))
  cells[2][14] = 40; cells[2][15] = 10; cells[0][9] = 1
  return { state: 'ready', progress: 1, timezone: 'Europe/Berlin', weeks: 13, from: '', to: '', days: DAYS, cells, total: 51, max: 40, busiest: { day: 2, hour: 14, events: 40 }, ...over }
}

describe('HeatMap', () => {
  it('draws 7 x 24 cells with levels from the counts, a legend, and a table of every cell for screen readers', () => {
    const { container } = render(<HeatMap map={ready()} />)
    const cells = [...container.querySelectorAll('.ocw-heat-cell')]
    expect(cells).toHaveLength(168)
    expect(cells[2 * 24 + 14].getAttribute('data-level')).toBe('4')
    expect(cells[2 * 24 + 15].getAttribute('data-level')).toBe('2')
    expect(cells[9].getAttribute('data-level')).toBe('1')
    expect(cells[0].getAttribute('data-level')).toBe('0')
    expect(screen.getByText('Fewer')).toBeTruthy(); expect(screen.getByText('More')).toBeTruthy()
    expect(screen.getAllByRole('row')).toHaveLength(8)
    expect(screen.getByRole('row', { name: /Wednesday/ }).textContent).toContain('40')
    expect(screen.getByText(/Archived events by weekday and hour, Europe\/Berlin/)).toBeTruthy()
  })

  it('the grid is keyboard reachable: arrows read a cell with its day, hour range and count; Esc clears; Tab away clears', () => {
    render(<HeatMap map={ready()} />)
    const grid = screen.getByRole('img', { name: /51 archived events in the last 13 weeks/ })
    expect(grid.getAttribute('tabindex')).toBe('0')
    expect(screen.getByText(/focus the grid and use the arrow keys/)).toBeTruthy()
    fireEvent.keyDown(grid, { key: 'ArrowRight' })
    expect(screen.getByText('Monday 00:00 to 01:00: 0 events', { selector: 'strong' })).toBeTruthy()
    for (let i = 0; i < 9; i++) fireEvent.keyDown(grid, { key: 'ArrowRight' })
    expect(screen.getByText('Monday 09:00 to 10:00: 1 event', { selector: 'strong' })).toBeTruthy()
    fireEvent.keyDown(grid, { key: 'ArrowDown' }); fireEvent.keyDown(grid, { key: 'ArrowDown' })
    for (let i = 0; i < 5; i++) fireEvent.keyDown(grid, { key: 'ArrowRight' })
    expect(screen.getByText('Wednesday 14:00 to 15:00: 40 events', { selector: 'strong' })).toBeTruthy()
    fireEvent.keyDown(grid, { key: 'Escape' })
    expect(screen.queryByText(/Wednesday 14:00/, { selector: 'strong' })).toBeNull()
    fireEvent.keyDown(grid, { key: 'End' }); fireEvent.blur(grid)
    expect(screen.queryByText(/00 to 00:00/, { selector: 'strong' })).toBeNull()
  })

  it('hovering or tapping a cell reads it too (a phone has no arrow keys)', () => {
    const { container } = render(<HeatMap map={ready()} />)
    fireEvent.click(container.querySelectorAll('.ocw-heat-cell')[2 * 24 + 14])
    expect(screen.getByText('Wednesday 14:00 to 15:00: 40 events', { selector: 'strong' })).toBeTruthy()
  })

  it('the cells are decorative to a screen reader: no cell is a tab stop or a button', () => {
    const { container } = render(<HeatMap map={ready()} />)
    expect(container.querySelectorAll('.ocw-heat-cell[tabindex], .ocw-heat-cell[role]')).toHaveLength(0)
    expect(container.querySelectorAll('button')).toHaveLength(0)
  })

  it('shows "Building history" with the progress while the archive is being counted, and no grid', () => {
    const { container } = render(<HeatMap map={ready({ state: 'building', progress: 0.42, cells: null, total: 0, max: 0, busiest: null })} />)
    expect(screen.getByRole('status').textContent).toContain('Building history… 42%')
    expect(screen.getByText(/in the background/)).toBeTruthy()
    expect(container.querySelectorAll('.ocw-heat-cell')).toHaveLength(0)
    expect(screen.queryByRole('img')).toBeNull()
  })

  it('an environment with no archived events says so, with no progress bar and no "building"', () => {
    const { container } = render(<HeatMap map={ready({ state: 'none', progress: 0, cells: null, total: 0, max: 0, busiest: null })} />)
    expect(screen.getByRole('status').textContent).toBe('No events archived yet. The heat map appears after the first sync.')
    expect(container.querySelectorAll('.ocw-heat-cell')).toHaveLength(0)
    expect(screen.queryByText(/Building/)).toBeNull()
  })

  it('a failed build says why and when it will retry, in the viewer local time', () => {
    const retry = '2026-12-01T20:35:00.000Z'
    render(<HeatMap map={ready({ state: 'failed', progress: 0.3, cells: null, total: 0, max: 0, busiest: null, error: { message: 'the disk could not be read', retry_at: retry } })} />)
    const expected = new Date(retry).toLocaleTimeString(undefined, { hour: '2-digit', minute: '2-digit' })
    expect(screen.getByRole('status').textContent).toContain(`History couldn't be built: the disk could not be read. It will retry at ${expected}.`)
    expect(screen.queryByText(/Building history/)).toBeNull()
  })

  it('a failed build with no retry time still says it will retry', () => {
    render(<HeatMap map={ready({ state: 'failed', cells: null, total: 0, max: 0, busiest: null, error: { message: 'an unexpected error occurred', retry_at: null } })} />)
    expect(screen.getByRole('status').textContent).toContain("History couldn't be built: an unexpected error occurred. It will retry.")
  })

  it('the grid carries the app focus ring colour when focused by keyboard', () => {
    render(<HeatMap map={ready()} />)
    expect(screen.getByRole('img', { name: /archived events/ }).className).toContain('focus-visible:outline-focus')
  })

  it('an archive with no events says so instead of an all-empty grid', () => {
    const { container } = render(<HeatMap map={ready({ total: 0, max: 0, busiest: null, cells: Array.from({ length: 7 }, () => Array(24).fill(0)) })} />)
    expect(screen.getByText('No archived events in the last 13 weeks.')).toBeTruthy()
    expect(container.querySelectorAll('.ocw-heat-cell')).toHaveLength(0)
  })

  it('5.58.1: cells have a width cap so the grid is not oversized on a wide screen', () => {
    render(<HeatMap map={ready()} />)
    const grid = screen.getByRole('img', { name: /51 archived events/ })
    expect(grid.getAttribute('style')).toContain(`minmax(0, ${HEAT_CELL_MAX})`)
    expect(HEAT_CELL_MAX).toBe('1.75rem')
    expect(screen.getByText(/Busiest cell: 40 events/)).toBeTruthy()
  })
})
