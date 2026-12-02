import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { HeatMapData } from '../types'
import { HeatMap } from './HeatMap'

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

  it('the not-started state also says it is building, without a percentage', () => {
    render(<HeatMap map={ready({ state: 'none', progress: 0, cells: null })} />)
    expect(screen.getByRole('status').textContent).toContain('Building history…')
    expect(screen.getByRole('status').textContent).not.toContain('%')
  })

  it('an archive with no events says so instead of an all-empty grid', () => {
    const { container } = render(<HeatMap map={ready({ total: 0, max: 0, busiest: null, cells: Array.from({ length: 7 }, () => Array(24).fill(0)) })} />)
    expect(screen.getByText('No archived events in the last 13 weeks.')).toBeTruthy()
    expect(container.querySelectorAll('.ocw-heat-cell')).toHaveLength(0)
  })
})
