import { afterEach, describe, expect, it, vi } from 'vitest'
import { act, render } from '@testing-library/react'
import { TimeChart } from './TimeChart'

const labels = ['a', 'b', 'c', 'd', 'e', 'f']
const series = [{ name: 'S', color: 'red', values: [1, 2, 3, 4, 5, 6] }]

let cb: ResizeObserverCallback | null = null
function mockRO() {
  vi.stubGlobal('ResizeObserver', class { constructor(c: ResizeObserverCallback) { cb = c } observe() {} disconnect() {} unobserve() {} })
}
const report = (w: number) => act(() => { cb!([{ contentRect: { width: w } } as ResizeObserverEntry], {} as ResizeObserver) })
afterEach(() => { vi.unstubAllGlobals(); cb = null })

describe('TimeChart draws at its real size', () => {
  it.each([320, 1050, 2400])('width %i: viewBox, svg size and text size', w => {
    mockRO()
    const { container } = render(<TimeChart title="t" kind="line" labels={labels} series={series} height={170} />)
    report(w)
    const svg = container.querySelector('svg')!
    expect(svg.getAttribute('viewBox')).toBe(`0 0 ${w} 170`)
    expect(svg.getAttribute('width')).toBe(String(w))
    expect(svg.getAttribute('height')).toBe('170')
    const texts = container.querySelectorAll('svg text')
    expect(texts.length).toBeGreaterThan(0)
    texts.forEach(t => expect(t.getAttribute('font-size')).toBe('12'))
  })
  it('keeps the height at every width and ignores sub-pixel changes', () => {
    mockRO()
    const { container } = render(<TimeChart title="t" kind="bar" labels={labels} series={series} height={190} />)
    const heights = [320, 1050, 2400].map(w => { report(w); return container.querySelector('svg')!.getAttribute('height') })
    expect(new Set(heights)).toEqual(new Set(['190']))
    report(1000.4)
    expect(container.querySelector('svg')!.getAttribute('width')).toBe('1000')
    report(1000.2)
    expect(container.querySelector('svg')!.getAttribute('width')).toBe('1000')
  })
  it('stays sensible in a very narrow container', () => {
    mockRO()
    const { container } = render(<TimeChart title="t" kind="line" labels={labels} series={series} />)
    report(120)
    const svg = container.querySelector('svg')!
    expect(Number(svg.getAttribute('width'))).toBeGreaterThanOrEqual(200)
    expect(container.innerHTML).not.toContain('NaN')
    expect(container.innerHTML).not.toMatch(/="-\d/)
  })
  it('renders without ResizeObserver, at the width prop or 440', () => {
    vi.stubGlobal('ResizeObserver', undefined)
    const a = render(<TimeChart title="t" kind="line" labels={labels} series={series} />)
    expect(a.container.querySelector('svg')!.getAttribute('viewBox')).toBe('0 0 440 170')
    const b = render(<TimeChart title="t" kind="line" labels={labels} series={series} width={600} />)
    expect(b.container.querySelector('svg')!.getAttribute('viewBox')).toBe('0 0 600 170')
  })
})
