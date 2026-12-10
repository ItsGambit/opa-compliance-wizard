import { act, cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchMapExpand, fetchMapFind, fetchMapPaths, fetchMapSearch, fetchWhoami } from '../../api/client'
import { renderWithClient } from '../../test/renderWithClient'
import { LONG, longExpand, longPolicy } from '../../test/accessMapLongFixture'
import { AccessMap } from './AccessMap'

vi.mock('../../api/client', async orig => ({
  ...(await orig<typeof import('../../api/client')>()),
  fetchMapExpand: vi.fn(), fetchMapSearch: vi.fn(), fetchMapPaths: vi.fn(), fetchMapFind: vi.fn(), logMapExport: vi.fn(), fetchWhoami: vi.fn(),
}))

// Access map with 40+ character names in every column (tracker #165): the canvas and the details panel with the fictional long-name fixture.
const longPolicyNode = (id = 'p1') => ({ ...longPolicy(), id, key: `policy:${id}` })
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
  const g = screen.getByTestId(`node-${key}`)
  const d = g.querySelector('.disc') ?? g.querySelector('.rowbg')!      // a card has a disc, a row of a stack has its own background
  return Number(d.getAttribute('cx') ?? d.getAttribute('x'))
}
const flat = (el: Element) => (el.textContent ?? '').replace(/\s+/g, '')

describe('Access map: long names on the canvas', () => {
  it('a 2-column map (a policy and its resources) spreads over a wide canvas instead of sitting at the far left', async () => {
    await open('policy:p1', 2200)
    await waitFor(() => expect(screen.getByTestId('node-resource:r1')).toBeTruthy())
    const gap = discX('resource:r1') - discX('policy:p1')
    expect(gap).toBeGreaterThan(300)                                                   // lanes share the 2200 px: the gap grows past the minimum
    expect(discX('policy:p1')).toBeLessThan(60)                                        // the start is at the top left, in the first lane
  })

  it('the full name is on every label (a <title>) and in the tooltip on hover and on keyboard focus', async () => {
    await open('policy:p1')
    await waitFor(() => expect(screen.getByTestId('node-resource:r1')).toBeTruthy())
    const labs = Array.from(screen.getByTestId('node-resource:r1').querySelectorAll('text.lab'))
    expect(labs.length).toBeGreaterThan(1)                                              // the name wraps over lines instead of being cut
    expect(labs.length).toBeLessThanOrEqual(3)
    const drawn = labs.map(l => l.textContent).join('')
    expect(drawn.startsWith(LONG.resource.slice(0, 12))).toBe(true)
    expect(drawn.endsWith(LONG.resource.slice(-8))).toBe(true)                          // past three lines the middle is cut, the end is kept
    if (drawn.includes('…')) expect(labs[0].querySelector('title')!.textContent).toBe(LONG.resource)      // a cut name carries the whole name in its title
    else { expect(drawn.replace(/\s/g, '')).toBe(LONG.resource.replace(/\s/g, '')); expect(labs[0].querySelector('title')).toBeNull() }      // a name drawn whole needs no tooltip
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

  it('docks under the map at 1440 px (the map keeps its width) and sits beside it, resizable in three steps, at 2200 px', async () => {
    await open('user:u1')
    const dock = await openDetails('user:u1')
    expect(dock.getAttribute('data-mode')).toBe('dock')
    cleanup()
    localStorage.clear()
    await open('user:u1', 2200)
    const pane = await openDetails('user:u1')
    expect(pane.getAttribute('data-mode')).toBe('pane')
    const grip = within(pane).getByRole('separator', { name: 'Details width' })
    expect(grip.getAttribute('aria-valuenow')).toBe('432')
    expect(grip.getAttribute('aria-valuetext')).toBe('Details width, 432 pixels, default')
    fireEvent.keyDown(grip, { key: 'ArrowLeft' })                                      // wider: the next snap
    expect(within(screen.getByTestId('map-details')).getByRole('separator').getAttribute('aria-valuenow')).toBe('560')
    fireEvent.keyDown(within(screen.getByTestId('map-details')).getByRole('separator'), { key: 'Home' })
    expect(within(screen.getByTestId('map-details')).getByRole('separator').getAttribute('aria-valuenow')).toBe('360')
  })
})

// QA round for 5.62.2 (M1, M4, M6, M7, M8 and the tooltip)
describe('Access map: invalid directions, search states and keyboard', () => {
  it('M1: a person start asked for "Who can reach it" is drawn "What it can reach", and the counts say so when they fail', async () => {
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'user:u1', dir: 'in', asOf: null }} onRoute={vi.fn()} onOpenTab={vi.fn()} />)
    await screen.findByTestId('map-canvas')
    expect(vi.mocked(fetchMapExpand).mock.calls[0][1]).toMatchObject({ node: 'user:u1', dir: 'out' })
    expect(screen.queryByRole('button', { name: 'Who can reach it' })).toBeNull()
  })

  it('M1: the direction toggle follows the start item, not the picker choice (a policy start keeps it after Person is picked)', async () => {
    await open('policy:p1')
    expect(screen.getByRole('button', { name: 'Who can reach it' })).toBeTruthy()
    fireEvent.change(screen.getByLabelText('Start from'), { target: { value: 'user' } })
    expect(screen.getByRole('button', { name: 'Who can reach it' })).toBeTruthy()
  })

  it('M1: when the counts fail the page says so instead of "Counting…" for ever', async () => {
    vi.mocked(fetchMapPaths).mockRejectedValue(Object.assign(new Error('bad'), { status: 400 }))
    await open('policy:p1')
    await waitFor(() => expect(screen.getByTestId('map-summary').textContent).toContain('could not be loaded'))
  })

  it('M6: a failed start search says it failed, not "No match"', async () => {
    vi.mocked(fetchMapSearch).mockRejectedValue(Object.assign(new Error('boom'), { status: 403 }))
    await open('policy:p1')
    fireEvent.change(screen.getByRole('combobox', { name: 'Name to look for' }), { target: { value: 'abc' } })
    const list = await screen.findByRole('listbox', { name: 'Start items' }, { timeout: 2000 })
    expect(list.textContent).toContain('Search failed')
    expect(list.textContent).not.toContain('No match')
  })

  it('M7: Down and Enter choose a start result from the keyboard, Escape closes the list, and options are not buttons', async () => {
    vi.mocked(fetchMapSearch).mockResolvedValue({ state: 'ok', results: [longPolicyNode(), longPolicyNode('p2')] } as never)
    const onRoute = vi.fn()
    renderWithClient(<AccessMap environment="prod-example" route={{ start: 'policy:p1', dir: 'out', asOf: null }} onRoute={onRoute} onOpenTab={vi.fn()} />)
    await screen.findByTestId('map-canvas')
    const input = screen.getByRole('combobox', { name: 'Name to look for' })
    fireEvent.change(input, { target: { value: 'Pull' } })
    const list = await screen.findByRole('listbox', { name: 'Start items' }, { timeout: 2000 })
    expect(within(list).queryAllByRole('button')).toHaveLength(0)
    fireEvent.keyDown(input, { key: 'ArrowDown' })
    fireEvent.keyDown(input, { key: 'ArrowDown' })
    expect(input.getAttribute('aria-activedescendant')).toBe('amap-q-list-opt-1')
    fireEvent.keyDown(input, { key: 'Enter' })
    expect(onRoute).toHaveBeenCalledWith(expect.objectContaining({ start: 'policy:p2' }))
    fireEvent.change(input, { target: { value: 'Pul' } })
    await screen.findByRole('listbox', { name: 'Start items' }, { timeout: 2000 })
    fireEvent.keyDown(input, { key: 'Escape' })
    expect(screen.queryByRole('listbox', { name: 'Start items' })).toBeNull()
  })

  it('M7: Find results work the same way', async () => {
    vi.mocked(fetchMapFind).mockResolvedValue({ state: 'ok', results: [longPolicyNode()] } as never)
    await open('policy:p1')
    const input = screen.getByRole('combobox', { name: 'Find in this map' })
    fireEvent.change(input, { target: { value: 'pull' } })
    await screen.findByTestId('find-results', undefined, { timeout: 2000 })
    fireEvent.keyDown(input, { key: 'ArrowDown' })
    expect(input.getAttribute('aria-activedescendant')).toBe('amap-find-list-opt-0')
    fireEvent.keyDown(input, { key: 'Escape' })
    expect(screen.queryByTestId('find-results')).toBeNull()
  })

  it('Find suggestions mark the typed letters, show kind and where, and say the keys', async () => {
    vi.mocked(fetchMapFind).mockResolvedValue({ state: 'ok', results: [longPolicyNode()] } as never)
    await open('policy:p1')
    const input = screen.getByRole('combobox', { name: 'Find in this map' })
    const word = longPolicyNode().label.slice(0, 4)
    fireEvent.change(input, { target: { value: word } })
    const list = await screen.findByTestId('find-results', undefined, { timeout: 2000 })
    expect(list.querySelector('mark')!.textContent!.toLowerCase()).toBe(word.toLowerCase())
    expect(list.textContent).toContain('Policy')
    expect(list.textContent).toContain('Up and Down choose. Enter shows its paths. Escape closes.')
  })

  it('M6: a failed Find says "Search failed", not "No match"', async () => {
    vi.mocked(fetchMapFind).mockRejectedValue(Object.assign(new Error('boom'), { status: 500 }))
    await open('policy:p1')
    fireEvent.change(screen.getByRole('combobox', { name: 'Find in this map' }), { target: { value: 'pull' } })
    const list = await screen.findByTestId('find-results', undefined, { timeout: 2000 })
    expect(list.textContent).toContain('Search failed')
    expect(list.textContent).not.toContain('No match')
  })
})

describe('Access map: tooltip', () => {
  it('says the name, then one "Grants:" line, never the privileges twice and no filler sentence; Escape hides it', async () => {
    await open('policy:p1')
    await waitFor(() => expect(screen.getByTestId('node-resource:r1')).toBeTruthy())
    fireEvent.mouseEnter(screen.getByTestId('node-resource:r1'))
    const tip = await screen.findByTestId('map-tip')
    const text = Array.from(tip.querySelectorAll('text')).map(t => t.textContent).join(' ')
    expect(text).toContain('Grants: ' + LONG.caption)
    expect(text.split(LONG.caption).length - 1).toBe(1)
    expect(text).not.toContain('because the configuration')
    fireEvent.keyDown(document, { key: 'Escape' })
    expect(screen.queryByTestId('map-tip')).toBeNull()
  })
})
