import type { FolderNode } from '../../../types'

/** The folder tree the person is building, kept in this tab's session storage so that a fresh MFA (a full-page round trip to the sign-in)
 * does not throw it away. It holds only the tree and which resource group and project were picked: names, descriptions and ids, never a
 * credential. It is put back only when the page was left on purpose for the approval (see flagRestore), and is gone after one use. */
const KEY = 'ocw.fb.draft'
const FLAG = 'ocw.fb.restore'
const MAX_AGE_MS = 30 * 60 * 1000

export interface Draft {
  nodes: FolderNode[]
  resourceGroupId?: string
  projectId?: string
  at: number
}

export function saveDraft(d: Omit<Draft, 'at'>): void {
  try {
    if (d.nodes.length === 0) sessionStorage.removeItem(KEY)
    else sessionStorage.setItem(KEY, JSON.stringify({ ...d, at: Date.now() }))
  } catch {
    // storage unavailable: the approval still works, only the convenience is lost
  }
}

/** Called just before the page leaves for the approval. */
export function flagRestore(): void {
  try { sessionStorage.setItem(FLAG, '1') } catch { /* see above */ }
}

export function takeDraft(now = Date.now()): Draft | null {
  try {
    const flagged = sessionStorage.getItem(FLAG) === '1'
    sessionStorage.removeItem(FLAG)
    if (!flagged) return null
    const raw = sessionStorage.getItem(KEY)
    sessionStorage.removeItem(KEY)
    if (!raw) return null
    const d = JSON.parse(raw) as Draft
    if (!Array.isArray(d.nodes) || typeof d.at !== 'number' || now - d.at > MAX_AGE_MS) return null
    return d
  } catch {
    return null
  }
}
