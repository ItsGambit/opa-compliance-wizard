import { beforeEach, describe, expect, it } from 'vitest'
import { MAX_NAME_LENGTH, MAX_VIEWS_PER_PAGE, VIEWS_KEY, canonicalQuery, checkName, loadViews, sanitizeViews, selectionOf, storeViews, type SavedView } from './savedViews'

beforeEach(() => localStorage.clear())
const doc = (views: unknown) => ({ v: 1, views })

describe('saved views storage (5.57.0)', () => {
  it('round-trips through storage, canonicalising the query', () => {
    const views: SavedView[] = [{ page: 'reports', name: 'Quarterly', query: 'criterion=CC6' }, { page: 'users', name: 'Risky', query: 'status=privileged,okta_inactive' }]
    expect(storeViews(views)).toBe(true)
    expect(JSON.parse(localStorage.getItem(VIEWS_KEY) as string)).toEqual({ v: 1, views })
    expect(loadViews()).toEqual(views)
    expect(selectionOf('users', 'status=okta_inactive,privileged')).toEqual(['privileged', 'okta_inactive'])
  })

  it('ignores a corrupted, wrong-version or oversized document without throwing', () => {
    for (const raw of ['{not json', 'null', '[]', '"x"', '123', JSON.stringify({ v: 2, views: [] }), JSON.stringify({ v: 1, views: 'x' }), JSON.stringify({ views: [] }), 'x'.repeat(30_000)]) {
      localStorage.setItem(VIEWS_KEY, raw)
      expect(loadViews(), raw.slice(0, 20)).toEqual([])
    }
  })

  it('drops hostile or malformed entries one by one and keeps the good ones', () => {
    const good = { page: 'reports', name: 'Good', query: 'criterion=CC7' }
    const got = sanitizeViews(doc([
      good,
      null, 5, 'str', [], { page: 'other', name: 'x', query: 'criterion=CC6' },
      { page: 'reports', name: '<img src=x onerror=alert(1)>', query: 'criterion=CC6' },   // stored as text; kept only if it is a legal name (it is), never as HTML
      { page: 'reports', name: 'Bad query', query: 'criterion=CC9' },
      { page: 'reports', name: 'Injected', query: 'criterion=CC6&q=secret' },
      { page: 'users', name: 'Bidi ‮txt', query: 'status=privileged' },
      { page: 'users', name: 'Ctrl\u0007', query: 'status=privileged' },
      { page: 'users', name: ' padded ', query: 'status=privileged' },
      { page: 'users', name: 'x'.repeat(MAX_NAME_LENGTH + 1), query: 'status=privileged' },
      { page: 'users', name: 42, query: 'status=privileged' },
      { page: 'users', name: 'No query', query: 5 },
      { page: 'users', name: 'good', query: 'status=privileged' },
      { page: 'users', name: 'GOOD', query: 'status=service' },     // a duplicate name (case-insensitive) on the page
      { __proto__: { polluted: true }, page: 'users', name: 'Proto', query: 'status=service' },
    ]))
    expect(got.map(v => v.name)).toEqual(['Good', '<img src=x onerror=alert(1)>', 'Injected', 'good', 'Proto'])
    expect(got.find(v => v.name === 'Injected')?.query).toBe('criterion=CC6')   // the extra parameter is cut, not kept
    expect(({} as Record<string, unknown>).polluted).toBeUndefined()
  })

  it('caps the views per page', () => {
    const many = Array.from({ length: 50 }, (_, i) => ({ page: 'reports', name: `View ${i}`, query: 'criterion=CC6' }))
    expect(sanitizeViews(doc(many))).toHaveLength(MAX_VIEWS_PER_PAGE)
  })

  it('checks names: 1 to 40 characters, unique on the page, not "All", no control characters', () => {
    const existing: SavedView[] = [{ page: 'reports', name: 'Quarterly', query: 'criterion=CC6' }]
    expect(checkName('  New   view ', 'reports', existing)).toEqual({ ok: true, name: 'New view' })
    expect(checkName('', 'reports', existing).ok).toBe(false)
    expect(checkName('   ', 'reports', existing).ok).toBe(false)
    expect(checkName('x'.repeat(40), 'reports', existing).ok).toBe(true)
    expect(checkName('x'.repeat(41), 'reports', existing).ok).toBe(false)
    expect(checkName('quarterly', 'reports', existing).ok).toBe(false)
    expect(checkName('quarterly', 'users', existing).ok).toBe(true)
    expect(checkName('All', 'users', existing).ok).toBe(false)
    expect(checkName('a\u0000b', 'users', existing).ok).toBe(false)
  })

  it('canonicalQuery keeps one criterion and only known status keys', () => {
    expect(canonicalQuery('reports', 'criterion=CC6,CC7')).toBe('criterion=CC6')
    expect(canonicalQuery('users', 'status=service,privileged,zzz')).toBe('status=privileged,service')
    expect(canonicalQuery('users', 'criterion=CC6')).toBeNull()
    expect(canonicalQuery('users', 'x'.repeat(300))).toBeNull()
  })

  it('does not throw when storage refuses (private mode or full)', () => {
    const orig = Storage.prototype.setItem
    Storage.prototype.setItem = () => { throw new Error('full') }
    try { expect(storeViews([{ page: 'reports', name: 'A', query: 'criterion=CC6' }])).toBe(false) } finally { Storage.prototype.setItem = orig }
  })
})
