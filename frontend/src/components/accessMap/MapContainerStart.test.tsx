import { render } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { MapExpandResponse, MapNode } from '../../types/accessMap'
import { applyChildren, newTree, visibleItems } from '../../utils/accessMapTree'
import { legendFor } from './mapLegend'
import { MapCanvas } from './MapCanvas'

// QA H1: a resource group started "What it can reach" is drawn in its own columns, left to right.
const mk = (id: string, label: string, container: MapNode['container'] | undefined, child_count = 0): MapNode => ({
  key: `resource:${id}`, kind: 'resource', id, side: 'opa', label, sub: container === 'resource_group' ? 'Resource group' : container === 'project' ? 'Project' : 'Server', link: { kind: 'contains', caption: 'contains', reason: 'Contains it.', review: false }, child_count, container,
})
const resp = (node: MapNode, children: MapNode[]) => ({ state: 'ok', node, children, total: children.length, next: null } as unknown as MapExpandResponse)

describe('Resource group start, What it can reach', () => {
  it('has Resource group, Projects and Resources columns, every link runs left to right, and the legend says Contains', () => {
    const rg = mk('rg', 'Production Infrastructure', 'resource_group', 2)
    const projects = [mk('p1', 'gateways', 'project', 2), mk('p2', 'prod-windows-ad', 'project', 1)]
    let t = newTree(rg, 'out')
    t = applyChildren(t, t.rootPath, resp(rg, projects), false)
    t = applyChildren(t, `${t.rootPath}>resource:p1`, resp(projects[0], [mk('s1', 'gw-us-east-04', undefined), mk('s2', 'gw-us-east-05', undefined)]), false)
    const { container, getByTestId } = render(<MapCanvas tree={t} items={visibleItems(t)} dir="out" hasOkta={false} rootKind="resource" selectedPath={null} focusPath={null} phone={false}
      onFocusPath={() => undefined} onSelect={() => undefined} onToggle={() => undefined} onLoadMore={() => undefined} onFindInGroup={() => undefined} onAnnounce={() => undefined} fitSignal={0} />)
    const heads = Array.from(container.querySelectorAll('text.amap-colh')).map(h => h.textContent)
    expect(heads).toEqual(['Resource group', 'Projects', 'Resources'])
    const x = (key: string) => { const g = getByTestId(`node-${key}`); const d = g.querySelector('.disc') ?? g.querySelector('.rowbg')!; return Number(d.getAttribute('cx') ?? d.getAttribute('x')) }
    expect(x('resource:rg')).toBeLessThan(x('resource:p1'))
    expect(x('resource:p1')).toBeLessThan(x('resource:s1'))
    expect(x('resource:p1')).toBe(x('resource:p2'))
    expect(legendFor(['contains']).map(l => l.label)).toEqual(['Contains'])
  })
})
