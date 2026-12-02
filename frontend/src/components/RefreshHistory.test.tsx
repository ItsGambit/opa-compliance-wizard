import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { RefreshHistoryRun } from '../types'
import { RefreshHistory } from './RefreshHistory'

const R = (outcome: RefreshHistoryRun['outcome'], seconds: number | null, i: number): RefreshHistoryRun => ({ started_at: `2026-11-${String(i + 1).padStart(2, '0')}T02:00:00.000Z`, seconds, outcome, trigger: 'scheduled' })

describe('RefreshHistory', () => {
  const runs = [R('ok', 30, 0), R('failed_part', 90, 1), R('stopped', 10, 2)]
  it('says the sentence, draws one bar per run with height from zero, and has a table for screen readers', () => {
    const { container } = render(<RefreshHistory runs={runs} />)
    expect(screen.getByText('Last 3 refreshes: 1 completed, 1 with a failed part, 1 stopped')).toBeTruthy()
    const bars = [...container.querySelectorAll('svg rect')]
    expect(bars).toHaveLength(3)
    const h = bars.map(b => Number(b.getAttribute('height')))
    expect(h[1]).toBeGreaterThan(h[0]); expect(h[0]).toBeCloseTo(h[1] / 3, 0)
    expect(screen.getAllByRole('row')).toHaveLength(4)
  })
  it('the chart is keyboard reachable: arrows read a run with its outcome word, duration and trigger; Esc clears', () => {
    render(<RefreshHistory runs={runs} />)
    const chart = screen.getByRole('img', { name: /Last 3 refreshes/ })
    expect(chart.getAttribute('tabindex')).toBe('0')
    fireEvent.keyDown(chart, { key: 'ArrowRight' })
    expect(screen.getByText('Completed', { selector: 'strong' })).toBeTruthy()
    fireEvent.keyDown(chart, { key: 'ArrowRight' })
    const readout = screen.getByText('A part failed', { selector: 'strong' }).parentElement!
    expect(readout.textContent).toContain('1 min 30 s')
    expect(readout.textContent).toContain('scheduled')
    fireEvent.keyDown(chart, { key: 'Escape' })
    expect(screen.queryByText('A part failed', { selector: 'strong' })).toBeNull()
  })
  it('an empty history is a sentence and no chart', () => {
    render(<RefreshHistory runs={[]} />)
    expect(screen.getByText('No refresh has finished yet.')).toBeTruthy()
    expect(screen.queryByRole('img')).toBeNull()
  })
  it('5.58.1: one run is one slim bar in a chart no wider than it needs, never a slab that fills the card', () => {
    const { container } = render(<RefreshHistory runs={[R('ok', 40, 0)]} />)
    const svg = container.querySelector('svg')!
    expect(svg.style.maxWidth).toBe('100%')
    expect(parseInt(svg.style.width, 10)).toBeLessThanOrEqual(200)
    const bar = container.querySelector('svg rect')!
    expect(Number(bar.getAttribute('width'))).toBeLessThanOrEqual(12)
    expect(Number(svg.getAttribute('viewBox')!.split(' ')[3])).toBeLessThanOrEqual(80)
  })
  it('5.58.1: 30 runs get 14 px each and still shrink to a narrow card', () => {
    const many = Array.from({ length: 30 }, (_, i) => R('ok', 30 + i, i))
    const { container } = render(<RefreshHistory runs={many} />)
    const svg = container.querySelector('svg')!
    expect(svg.style.width).toBe('420px')
    expect(svg.style.maxWidth).toBe('100%')
  })
})
