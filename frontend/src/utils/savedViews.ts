// Saved views (5.57.0): personal, kept in this browser only (spec decision Q4). A view is a page, a name and the filters as a query
// string made only of enumerated values (criterion ids, status chip keys). No search text and no person's name is ever stored, so a
// view cannot keep a user's name on a shared machine.
//
// localStorage is outside the app's control (another tab, an older build, an extension, a person with dev tools), so everything read back
// is checked: the shape, the page, the name's length and characters, the query against the enumerations, and the counts. A bad entry is
// dropped on its own; a bad document is ignored whole. Names are only ever rendered as React text, never as HTML.

import { CRITERIA, USER_STATUSES, pickEnumerated } from './route'

export type ViewPage = 'reports' | 'users'
export interface SavedView { page: ViewPage; name: string; query: string }

export const VIEWS_KEY = 'ocw-views'
export const VIEWS_VERSION = 1
export const MAX_VIEWS_PER_PAGE = 20
export const MAX_NAME_LENGTH = 40
const MAX_STORED_BYTES = 20_000

/** The filter values each page may save, in canonical order. */
const ENUMS: Record<ViewPage, { param: string; values: readonly string[]; single: boolean }> = {
  reports: { param: 'criterion', values: CRITERIA, single: true },
  users: { param: 'status', values: USER_STATUSES, single: false },
}

/** Reduces any text to the canonical query of a page ("criterion=CC6", "status=privileged,okta_inactive"), or null when nothing valid is in it. */
export function canonicalQuery(page: ViewPage, raw: unknown): string | null {
  if (typeof raw !== 'string' || raw.length > 200) return null
  const { param, values, single } = ENUMS[page]
  const picked = pickEnumerated(new URLSearchParams(raw).get(param), values)
  const use = single ? picked.slice(0, 1) : picked
  return use.length ? `${param}=${use.join(',')}` : null
}

export function queryFor(page: ViewPage, selection: readonly string[]): string | null {
  return canonicalQuery(page, `${ENUMS[page].param}=${selection.join(',')}`)
}

/** The selection (criterion list or status list) a stored query stands for. */
export function selectionOf(page: ViewPage, query: string): string[] {
  const q = canonicalQuery(page, query)
  return q ? q.slice(q.indexOf('=') + 1).split(',') : []
}

/** A name as typed: trimmed, inner whitespace folded. Returns the clean name, or why it is not allowed. */
export function checkName(raw: string, page: ViewPage, existing: readonly SavedView[]): { ok: true; name: string } | { ok: false; reason: string } {
  const name = raw.replace(/\s+/g, ' ').trim()
  if (!name) return { ok: false, reason: 'Give the view a name.' }
  if (name.length > MAX_NAME_LENGTH) return { ok: false, reason: `Use ${MAX_NAME_LENGTH} characters or fewer.` }
  if (/[\p{Cc}\u202a-\u202e\u2066-\u2069]/u.test(name)) return { ok: false, reason: 'Use plain letters, numbers and punctuation only.' }
  if (name.toLowerCase() === 'all') return { ok: false, reason: '"All" is the unfiltered list. Choose another name.' }
  if (existing.some(v => v.page === page && v.name.toLowerCase() === name.toLowerCase())) return { ok: false, reason: 'A view with this name already exists on this page.' }
  return { ok: true, name }
}

/** Validates a parsed document. Anything that is not exactly the stored shape is dropped; counts are capped. */
export function sanitizeViews(doc: unknown): SavedView[] {
  if (!doc || typeof doc !== 'object' || Array.isArray(doc)) return []
  const d = doc as Record<string, unknown>
  if (d.v !== VIEWS_VERSION || !Array.isArray(d.views)) return []
  const out: SavedView[] = []
  const perPage: Record<ViewPage, number> = { reports: 0, users: 0 }
  for (const item of d.views.slice(0, MAX_VIEWS_PER_PAGE * 4)) {
    if (!item || typeof item !== 'object' || Array.isArray(item)) continue
    const { page, name, query } = item as Record<string, unknown>
    if (page !== 'reports' && page !== 'users') continue
    if (typeof name !== 'string') continue
    const q = canonicalQuery(page, query)
    if (!q) continue
    const checked = checkName(name, page, out)
    if (!checked.ok || checked.name !== name || perPage[page] >= MAX_VIEWS_PER_PAGE) continue
    perPage[page] += 1
    out.push({ page, name, query: q })
  }
  return out
}

function storage(): Storage | null {
  try { return window.localStorage } catch { return null }
}

export function loadViews(): SavedView[] {
  try {
    const raw = storage()?.getItem(VIEWS_KEY)
    if (!raw || raw.length > MAX_STORED_BYTES) return []
    return sanitizeViews(JSON.parse(raw))
  } catch {
    return []
  }
}

/** Writes the views; false when the browser refuses (private mode, full). The caller keeps the views in memory either way. */
export function storeViews(views: readonly SavedView[]): boolean {
  try {
    const clean = sanitizeViews({ v: VIEWS_VERSION, views })
    storage()?.setItem(VIEWS_KEY, JSON.stringify({ v: VIEWS_VERSION, views: clean }))
    return storage() !== null
  } catch {
    return false
  }
}
