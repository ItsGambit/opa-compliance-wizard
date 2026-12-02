import { render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { Ring } from './Ring'

const SEGS = [{ label: 'Days with events', value: 84, tone: 'ok' as const }, { label: 'Days with zero events', value: 3, tone: 'neutral' as const }, { label: 'Gap days', value: 3, tone: 'bad' as const }]

describe('Ring', () => {
  it('is one image with the sentence label, and a visible legend with every fraction', () => {
    render(<Ring segments={SEGS} total={90} label="Audit coverage: 84 of 90 days" center={<span>84</span>} />)
    expect(screen.getByRole('img', { name: 'Audit coverage: 84 of 90 days' })).toBeTruthy()
    const table = screen.getByRole('table')
    expect(within(table).getByRole('row', { name: /Days with events.*84 of 90/ })).toBeTruthy()
    expect(within(table).getByRole('row', { name: /Gap days.*3 of 90/ })).toBeTruthy()
  })
  it('draws one arc per non-empty segment, sized by its share', () => {
    const { container } = render(<Ring segments={[...SEGS, { label: 'None', value: 0, tone: 'warn' }]} total={90} label="x" center={null} />)
    const arcs = [...container.querySelectorAll('g circle')]
    expect(arcs).toHaveLength(3)
    const C = 2 * Math.PI * 42
    expect(Number(arcs[0].getAttribute('stroke-dasharray')!.split(' ')[0])).toBeCloseTo((84 / 90) * C, 1)
    expect(Number(arcs[1].getAttribute('stroke-dashoffset'))).toBeCloseTo(-(84 / 90) * C, 1)
  })
  it('draws no arc when the total is zero, and does not divide by it', () => {
    const { container } = render(<Ring segments={SEGS} total={0} label="x" center={null} />)
    expect(container.querySelectorAll('g circle')).toHaveLength(0)
  })
})
