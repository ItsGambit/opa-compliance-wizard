import { afterEach, describe, expect, it, vi } from 'vitest'
import { peekMapHandoff, setMapHandoff } from './mapHandoff'
import { pickMapRoute } from './route'

describe('map hand-off (Open in <tab>)', () => {
  afterEach(() => { vi.useRealTimers() })
  it('hands the item to a tab of its kind, and to no other kind', () => {
    setMapHandoff({ kind: 'policy', id: 'p1', name: 'Pull SaaS Apps' })
    expect(peekMapHandoff('policy')?.name).toBe('Pull SaaS Apps')
    expect(peekMapHandoff('user', 'group')).toBeNull()
  })
  it('expires, so visiting the tab by hand later is not filtered', () => {
    vi.useFakeTimers()
    setMapHandoff({ kind: 'resource', id: 'r1', name: 'web-01' })
    vi.advanceTimersByTime(5000)
    expect(peekMapHandoff('resource')).toBeNull()
  })
})

describe('pickMapRoute directions (QA M1)', () => {
  const q = (s: string) => pickMapRoute(new URLSearchParams(s))
  it('a person is only followed outwards and a resource is left to the page (a project can go both ways), whatever the URL says', () => {
    expect(q('start=user:u1&dir=in').dir).toBe('out')
    expect(q('start=resource:r1&dir=out').dir).toBe('out')      // the route cannot tell a project from a server; the page asks and corrects it
    expect(q('start=policy:p1&dir=in').dir).toBe('in')
    expect(q('start=group:g1').dir).toBe('out')
  })
})
