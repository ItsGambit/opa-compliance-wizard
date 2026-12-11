import { fireEvent, render, screen, within } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import type { MapNode } from '../../types/accessMap'
import type { VNode } from '../../utils/accessMapTree'
import { MapDetails } from './MapDetails'

// M-6: the phone details sheet is modal, so Tab never leaves it.
const node: MapNode = { key: 'user:u1', kind: 'user', id: 'u1', side: 'person', label: 'alex.rivera@example.com', sub: 'Person', link: null, child_count: 0 }
const v: VNode = { path: 'user:u1', node, parent: null, childPaths: [], open: false, loading: false, loaded: true, next: null, total: 0 }

describe('details sheet focus', () => {
  it('Tab from the last control goes to the first, Shift+Tab from the first goes to the last', () => {
    render(<MapDetails chain={[v]} dir="out" resp={undefined} loading={false} mode="sheet" onClose={vi.fn()} onStartFromHere={vi.fn()} onOpenIn={vi.fn()} />)
    const sheet = screen.getByTestId('map-details')
    const buttons = within(sheet).getAllByRole('button')
    const first = buttons[0]
    const last = buttons[buttons.length - 1]
    last.focus()
    fireEvent.keyDown(last, { key: 'Tab' })
    expect(document.activeElement).toBe(first)
    fireEvent.keyDown(first, { key: 'Tab', shiftKey: true })
    expect(document.activeElement).toBe(last)
    expect(sheet.getAttribute('aria-modal')).toBe('true')
  })
})
