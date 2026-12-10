import { render } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { LONG, longPolicy, longResources } from '../../test/accessMapLongFixture'
import { newTree, applyChildren, visibleItems } from '../../utils/accessMapTree'
import { MapCanvas } from './MapCanvas'
import type { MapExpandResponse } from '../../types/accessMap'

// QA M8: an exported image cannot be hovered, so every name and edge label is written in full, wrapped, never cut with an ellipsis.
describe('exported map labels', () => {
  const resp = (node: ReturnType<typeof longPolicy>, children: MapExpandResponse['children']) => ({ state: 'ok', node, children, total: children.length, next: null } as unknown as MapExpandResponse)
  it('writes the whole name and caption of every node and edge', () => {
    let t = newTree(longPolicy(), 'out')
    t = applyChildren(t, t.rootPath, resp(longPolicy(), longResources()), false)
    const { container } = render(<MapCanvas tree={t} items={visibleItems(t)} dir="out" hasOkta={false} rootKind="policy" selectedPath={null} focusPath={null} phone={false} forExport
      onFocusPath={() => undefined} onSelect={() => undefined} onToggle={() => undefined} onLoadMore={() => undefined} onFindInGroup={() => undefined} onAnnounce={() => undefined} fitSignal={0} />)
    const svg = container.querySelector('svg.amap-svg')!
    expect(svg.textContent).not.toContain('…')
    const flat = (svg.textContent ?? '').replace(/\s+/g, '')
    expect(flat).toContain(LONG.policy.replace(/\s+/g, ''))
    expect(flat).toContain(LONG.resource.replace(/\s+/g, ''))
    expect(flat).toContain(LONG.caption.replace(/\s+/g, ''))
  })
})
