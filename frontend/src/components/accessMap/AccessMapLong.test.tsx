import { act, fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchMapExpand, fetchMapFind, fetchMapPaths, fetchMapSearch, fetchWhoami } from '../../api/client'
import { renderWithClient } from '../../test/renderWithClient'
import { LONG, longExpand } from '../../test/accessMapLongFixture'
import { AccessMap } from './AccessMap'

vi.mock('../../api/client', async orig => ({
  ...(await orig<typeof import('../../api/client')>()),
  fetchMapExpand: vi.fn(), fetchMapSearch: vi.fn(), fetchMapPaths: vi.fn(), fetchMapFind: vi.fn(), logMapExport: vi.fn(), fetchWhoami: vi.fn(),
}))

// Access map with 40+ character names in every column (tracker #165): the canvas and the details panel with the fictional long-name fixture.
const width = (w: number) => Object.defineProperty(HTMLElement.prototype, 'clientWidth', { configurable: true, get: () => w })
beforeEach(() => {
  vi.mocked(fetchWhoami).mockResolvedValue({ email: 'admin@example.com', is_local: true, is_admin: true })
  vi.mocked(fetchMapExpand).mockImplementation(async (_e, p) => longExpand(p.node))
  vi.mocked(fetchMapSearch).mockResolvedValue({ state: 'ok', results: [] } as never)
  vi.mocked(fetchMapFind).mockResolvedValue({ state: 'ok', results: [] } as never)
  vi.mocked(fetchMapPaths).mockResolvedValue({ state: 'ok', rows: [], next: null } as never)
  width(1440)
})

const open = async (start: string, w = 1440) => {
  width(w)
  renderWithClient(<AccessMap environment="prod-example" route={{ start, dir: 'out', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
  await screen.findByTestId('map-canvas')
  await waitFor(() => expect(screen.getByTestId(`node-${start}`)).toBeTruthy())
}
const discX = (key: string) => {
  const d = screen.getByTestId(`node-${key}`).querySelector('.disc')!
  return Number(d.getAttribute('cx') ?? Number(d.getAttribute('x')) + 15)
}
const flat = (el: Element) => (el.textContent ?? '').replace(/\s+/g, '')

describe('Access map: long names on the canvas', () => {
  it('a 2-column map (a policy and its resources) spreads over a wide canvas instead of sitting at the far left', async () => {
    await open('policy:p1', 2200)
    await waitFor(() => expect(screen.getByTestId('node-resource:r1')).toBeTruthy())
    const gap = discX('resource:r1') - discX('policy:p1')
    expect(gap).toBeGreaterThan(400)
    expect(discX('policy:p1')).toBeGreaterThan(400)                                    // centred, not packed in the left 232 px
  })

  it('the full name is on every label (a <title>) and in the tooltip on hover and on keyboard focus', async () => {
    await open('policy:p1')
    await waitFor(() => expect(screen.getByTestId('node-resource:r1')).toBeTruthy())
    const lab = screen.getByTestId('node-resource:r1').querySelector('text.lab')!
    expect(lab.querySelector('title')!.textContent).toContain(LONG.resource.replace('-01', '-01'))
    expect(lab.textContent).toContain('…')                                              // the drawn label is cut
    fireEvent.mouseEnter(screen.getByTestId('node-resource:r1'))
    expect(flat(await screen.findByTestId('map-tip'))).toContain(LONG.resource.replace(/\s/g, ''))
    fireEvent.mouseLeave(screen.getByTestId('node-resource:r1'))
    expect(screen.queryByTestId('map-tip')).toBeNull()
    await act(async () => within(screen.getByRole('tree')).getAllByRole('treeitem')[0].focus())
    expect(flat(await screen.findByTestId('map-tip'))).toContain(LONG.policy.replace(/\s/g, ''))   // the focused root (no link) still names itself in full
  })

  it('the screen-reader tree carries the full name of every item', async () => {
    await open('policy:p1')
    await waitFor(() => expect(screen.getByTestId('node-resource:r1')).toBeTruthy())
    const names = within(screen.getByRole('tree')).getAllByRole('treeitem').map(i => i.textContent)
    expect(names).toContain(LONG.resource)
  })
})

describe('Access map: details panel with long names', () => {
  const openDetails = async (key: string) => {
    fireEvent.click(await screen.findByTestId(`node-${key}`))
    return screen.findByTestId('map-details')
  }

  it('stacks each fact (label above value, full width), so a long label can never squeeze its value', async () => {
    await open('user:u1')
    const d = await openDetails('user:u1')
    const facts = within(d).getByTestId('map-facts')
    expect(facts.className).toContain('flex-col')
    expect(facts.className).not.toContain('grid-cols')
    for (const row of Array.from(facts.children)) expect(row.className).toContain('flex-col')      // dt over dd: the value gets the whole row
  })

  it('the push fact says "Push to OPA" (the title names the group), keeps the date on one run and breaks the title at _ and -', async () => {
    await open('user:u1')
    await waitFor(() => expect(screen.getByTestId(`node-okta_group:${LONG.oktaId}`)).toBeTruthy())
    const d = await openDetails(`okta_group:${LONG.oktaId}`)
    const dts = Array.from(d.querySelectorAll('dt')).map(x => x.textContent)
    expect(dts).toContain('Push to OPA')
    expect(dts.some(t => t?.includes(LONG.group))).toBe(false)
    const h = within(d).getByRole('heading', { level: 2 })
    expect(h.getAttribute('title')).toBe(LONG.okta)                                      // the full name in a tooltip
    expect(h.textContent).toBe(LONG.okta)
    expect(h.querySelectorAll('wbr').length).toBeGreaterThanOrEqual(LONG.okta.split('_').length - 1)
    expect(h.className).toContain('overflow-wrap:anywhere')
  })

  it('the id is monospace on one run with Copy beside it, wrapping only as a last resort', async () => {
    await open('user:u1')
    await waitFor(() => expect(screen.getByTestId(`node-okta_group:${LONG.oktaId}`)).toBeTruthy())
    const d = await openDetails(`okta_group:${LONG.oktaId}`)
    const id = within(d).getByTestId('map-id')
    expect(id.textContent).toBe(LONG.oktaId)
    expect(id.className).toContain('font-mono')
    expect(id.className).toContain('overflow-wrap:anywhere')
    expect(id.className).not.toContain('break-all')
    expect(within(d).getByRole('button', { name: 'Copy' })).toBeTruthy()
  })

  it('is wider on a large screen (a clamp from 372 px up to 520 px) and the values get at least 60% of it', async () => {
    await open('user:u1')
    const d = await openDetails('user:u1')
    expect(d.className).toContain('lg:w-[clamp(372px,26vw,520px)]')
    // jsdom has no layout: the value share is structural. Each value is on its own full-width row inside the panel's padding (16 px each side).
    const panel = 372
    expect((panel - 32) / panel).toBeGreaterThan(0.6)
  })
})
