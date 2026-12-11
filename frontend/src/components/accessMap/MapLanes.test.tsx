import { fireEvent, render, screen, within } from '@testing-library/react'
import { afterEach, describe, expect, it, vi } from 'vitest'
import type { MapExpandResponse, MapLink, MapNode } from '../../types/accessMap'
import { applyChildren, newTree, visibleItems, type MapTree } from '../../utils/accessMapTree'
import { moreFooter } from '../../utils/accessMapLanes'
import { MapCanvas } from './MapCanvas'

// 5.63.0 lanes: the pair card is two tree items, leaves that share a link are one stack, and below about 900 px the tree is an outline.
const link = (kind: MapLink['kind'], caption: string, review = false): MapLink => ({ kind, caption, reason: `${caption}.`, review })
const node = (kind: MapNode['kind'], id: string, label: string, side: MapNode['side'], l: MapLink | null, child_count = 0, sub = ''): MapNode => ({ key: `${kind}:${id}`, kind, id, side, label, sub: sub || kind, link: l, child_count })
const resp = (n: MapNode, children: MapNode[]) => ({ state: 'ok', node: n, children, total: children.length, next: null } as unknown as MapExpandResponse)

function personTree(): MapTree {
  const person = node('user', 'u1', 'alex.rivera@example.com', 'person', null, 2, 'Person')
  const og = node('okta_group', 'o1', 'PAM_Linux_Fleet_Sudo', 'okta', link('member', 'member'), 1, 'Okta group, 302 members')
  const g = node('group', 'g1', 'PAM_Linux_Fleet_Sudo', 'opa', link('pushed', 'pushed, active (by name)'), 1, 'OPA group, 302 members')
  const other = node('okta_group', 'o2', 'PAM_Data_Warehouse', 'okta', link('member', 'member'), 0, 'Okta group, 1 member')
  const pol = node('policy', 'p1', 'Linux fleet: sudo', 'opa', link('named', 'named in policy'), 3, 'Policy')
  const servers = [1, 2, 3].map(i => node('resource', `s${i}`, `prod-db-0${i}.us-west-2.example.com`, 'opa', link('grant', 'ssh: admin'), 0, 'Server'))
  let t = newTree(person, 'out')
  t = applyChildren(t, t.rootPath, resp(person, [og, other]), false)
  t = applyChildren(t, `${t.rootPath}>okta_group:o1`, resp(og, [g]), false)
  t = applyChildren(t, `${t.rootPath}>okta_group:o1>group:g1`, resp(g, [pol]), false)
  t = applyChildren(t, `${t.rootPath}>okta_group:o1>group:g1>policy:p1`, resp(pol, servers), false)
  return t
}
const noop = () => undefined
const draw = (t: MapTree, o: Partial<React.ComponentProps<typeof MapCanvas>> = {}) => render(
  <MapCanvas tree={t} items={visibleItems(t)} dir="out" hasOkta rootKind="user" selectedPath={null} focusPath={null} phone={false} onFocusPath={noop} onSelect={noop} onToggle={noop} onLoadMore={noop} onFindInGroup={noop} onAnnounce={noop} fitSignal={0} {...o} />)
const width = (w: number) => Object.defineProperty(HTMLElement.prototype, 'clientWidth', { configurable: true, get: () => w })
afterEach(() => width(0))

describe('Access map lanes', () => {
  it('an Okta group and the OPA group of the same name are one card with two targets; each half selects its own item', () => {
    width(1440)
    const onSelect = vi.fn()
    const { container } = draw(personTree(), { onSelect })
    expect(container.querySelectorAll('.amap-pair')).toHaveLength(1)
    const okta = screen.getByTestId('node-okta_group:o1')
    const opa = screen.getByTestId('node-group:g1')
    fireEvent.click(okta)
    fireEvent.click(opa)
    expect(onSelect.mock.calls.map(c => c[0])).toEqual(['user:u1>okta_group:o1', 'user:u1>okta_group:o1>group:g1'])
    const items = within(screen.getByRole('tree')).getAllByRole('treeitem')
    expect(items.filter(i => /same name/.test(i.getAttribute('aria-label') ?? ''))).toHaveLength(2)      // two tree items, each says it is half of the pair
    expect(container.textContent).toContain('pushed, active')
    expect(container.textContent).not.toContain('(by name)')                                              // the caption on the map is "pushed, active"
    expect(container.textContent).toContain('Okta: 302 members')
    expect(container.textContent).toContain('OPA: 302 members')
  })

  it('different names stay two cards', () => {
    width(1440)
    const t = personTree()
    const other = node('group', 'g2', 'Another_Name', 'opa', link('pushed', 'pushed, active (by name)'), 0, 'OPA group, 1 member')
    const t2 = applyChildren(t, `${t.rootPath}>okta_group:o2`, resp(t.nodes[`${t.rootPath}>okta_group:o2`].node, [other]), false)
    const { container } = draw(t2)
    expect(container.querySelectorAll('.amap-pair')).toHaveLength(1)
    expect(container.querySelectorAll('.amap-card.amap-nd, g.amap-card').length).toBeGreaterThan(2)
  })

  it('leaves that share a link are one stack with the grant in the Policies view words', () => {
    width(1440)
    const { container } = draw(personTree())
    expect(container.querySelectorAll('.amap-stack')).toHaveLength(1)
    expect(container.textContent).toContain('SSH, admin')
    expect(container.textContent).toContain('3 servers')
    expect(screen.getByTestId('node-resource:s2')).toBeTruthy()      // each row is still its own item
  })

  it('column headings are drawn once, pinned in their own strip, with the Okta and OPA bands', () => {
    width(1440)
    const { container } = draw(personTree())
    const heads = Array.from(container.querySelectorAll('.amap-heads text.amap-colh')).map(h => h.textContent)
    expect(heads).toEqual(['Person', 'Okta groups', 'OPA groups', 'Policies', 'Resources'])
    expect(Array.from(container.querySelectorAll('.amap-heads text.amap-band')).map(h => h.textContent)).toEqual(['In Okta', 'In OPA'])
  })

  it('draws at the measured width, nothing stretched (the chart-scale rule)', () => {
    width(1440)
    const { container } = draw(personTree())
    const svg = container.querySelector('svg.amap-svg')!
    expect(svg.getAttribute('width')).toBe('1440')
    expect(svg.getAttribute('viewBox')!.split(' ').slice(2, 3)[0]).toBe('1440')
  })

  it('below 900 px the same tree is an outline: no drawing, full names, one toggle per branch, indent capped at four levels', () => {
    width(390)
    const { container } = draw(personTree())
    expect(container.querySelector('svg.amap-svg')).toBeNull()
    const tree = screen.getByRole('tree')
    expect(tree.className).toContain('amap-outline')
    expect(within(tree).getAllByRole('treeitem').length).toBeGreaterThanOrEqual(7)
    expect(tree.textContent).toContain('prod-db-01.us-west-2.example.com')
    expect(container.querySelector('.amap-ind-4')).not.toBeNull()
    expect(container.querySelector('.amap-ind-5')).toBeNull()
    expect(within(tree).getAllByRole('button', { name: /^Close|^Open/ }).length).toBeGreaterThan(0)
  })
})

describe('Access map phone outline: pinned ancestors', () => {
  it('names the rows above the focused row, pinned at the top', () => {
    width(390)
    const t = personTree()
    const focus = `${t.rootPath}>okta_group:o1>group:g1>policy:p1`
    draw(t, { focusPath: focus })
    const pin = screen.getByTestId('map-pin')
    expect(pin.textContent).toContain('alex.rivera@example.com')
    expect(pin.textContent).toContain('PAM_Linux_Fleet_Sudo')
    expect(pin.textContent).not.toContain('Linux fleet: sudo')       // the row itself is not in its own ancestor line
  })
})

describe('Access map export (H-4)', () => {
  it('draws the headings once above the drawing: the drawing is offset by the strip height and every card is below it', () => {
    const { container } = draw(personTree(), { forExport: true })
    const pan = container.querySelector('[data-testid="map-pan"]')!
    const m = /translate\(0 (\d+)\)/.exec(pan.getAttribute('transform') ?? '')
    expect(m).not.toBeNull()
    expect(Number(m![1])).toBeGreaterThanOrEqual(50)                     // HEAD_H
    const svg = container.querySelector('svg.amap-svg')!
    expect(Number(svg.getAttribute('height'))).toBeGreaterThan(Number(m![1]))
    expect(container.querySelectorAll('.amap-heads').length).toBe(0)     // the sticky strip is for the page; the export draws its own inside the svg
    expect(Array.from(svg.querySelectorAll('text.amap-colh')).map(t => t.textContent)).toEqual(['Person', 'Okta groups', 'OPA groups', 'Policies', 'Resources'])
  })
})

describe('Access map: Okta groups fold into the OPA card for a resource group (decision 3, H-5)', () => {
  it('"Who can reach it" from a resource group has no Okta lane; the OPA card says it is pushed from Okta, active, and shows the push error', () => {
    width(1440)
    const rg: MapNode = { ...node('resource', 'rg1', 'Production Infrastructure', 'opa', null, 1, 'Resource group'), container: 'resource_group' }
    const pol = node('policy', 'p1', 'Linux fleet: sudo', 'opa', link('named', 'named in policy'), 1, 'Policy')
    const g = node('group', 'g1', 'PAM_Linux_Fleet_Sudo', 'opa', link('named', 'named in policy'), 1, 'OPA group, 3 members')
    const g2 = node('group', 'g2', 'PAM_Data_Warehouse', 'opa', link('named', 'named in policy'), 1, 'OPA group, 1 member')
    const og = node('okta_group', 'o1', 'PAM_Linux_Fleet_Sudo', 'okta', link('pushed', 'pushed, active (by name)'), 1, 'Okta group, 3 members')
    const og2 = node('okta_group', 'o2', 'PAM_Data_Warehouse', 'okta', link('push_error', 'push error', true), 0, 'Okta group, 1 member')
    const person = node('user', 'u1', 'avery.nair', 'person', link('member', 'member'), 0, 'Person')
    let t = newTree(rg, 'in')
    t = applyChildren(t, t.rootPath, resp(rg, [pol]), false)
    t = applyChildren(t, `${t.rootPath}>policy:p1`, resp(pol, [g, g2]), false)
    t = applyChildren(t, `${t.rootPath}>policy:p1>group:g1`, resp(g, [og]), false)
    t = applyChildren(t, `${t.rootPath}>policy:p1>group:g2`, resp(g2, [og2]), false)
    t = applyChildren(t, `${t.rootPath}>policy:p1>group:g1>okta_group:o1`, resp(og, [person]), false)
    const { container } = render(<MapCanvas tree={t} items={visibleItems(t)} dir="in" hasOkta rootKind="resource" selectedPath={null} focusPath={null} phone={false} onFocusPath={noop} onSelect={noop} onToggle={noop} onLoadMore={noop} onFindInGroup={noop} onAnnounce={noop} fitSignal={0} />)
    const heads = Array.from(container.querySelectorAll('.amap-heads text.amap-colh')).map(h => h.textContent)
    expect(heads).not.toContain('Okta groups')
    expect(container.querySelectorAll('.amap-pair')).toHaveLength(0)
    const text = container.textContent ?? ''
    expect(text).toContain('Pushed from Okta, active')
    expect(text).toContain('Okta push: push error')
    expect(screen.queryByTestId('node-okta_group:o1')).toBeNull()                     // no card of its own
    expect(screen.getByTestId('node-user:u1')).toBeTruthy()                           // the people hang from the OPA card
    expect(screen.getByTestId('node-group:g2').getAttribute('class')).toContain('is-review')      // the review flag moves to the OPA card
  })
})

describe('stack footer (NEW-1)', () => {
  it('"Show all N" says it once; a narrow lane drops "not drawn yet" rather than overlap it', () => {
    expect(moreFooter(240, 'Show all 5', 5).right).toBeNull()
    expect(moreFooter(150, 'Show 25 more', 184).right).toBeNull()
    expect(moreFooter(300, 'Show 25 more', 184).right).toBe('184 not drawn yet')
  })
})


describe('never sideways', () => {
  it('moving through the tree by keyboard never calls scrollIntoView (it can scroll the page sideways); the page is only scrolled up and down by hand', () => {
    width(1440)
    const scroll = vi.fn()
    ;(Element.prototype as unknown as { scrollIntoView: () => void }).scrollIntoView = scroll
    const t = personTree()
    const onFocusPath = vi.fn()
    draw(t, { focusPath: t.rootPath, onFocusPath })
    const tree = screen.getByRole('tree')
    const first = within(tree).getAllByRole('treeitem')[0]
    first.focus()
    fireEvent.keyDown(tree, { key: 'ArrowDown' })
    fireEvent.keyDown(tree, { key: 'ArrowRight' })
    expect(onFocusPath).toHaveBeenCalled()
    expect(scroll).not.toHaveBeenCalled()
  })
})
