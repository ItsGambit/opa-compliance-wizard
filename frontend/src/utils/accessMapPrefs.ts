// What the Access map keeps in this browser (5.63.0): the width of the details pane, and nothing that names anyone (no label, no e-mail, no start). Nothing
// here is sent to the server. The keys carry no name or e-mail: one random id per browser, a salted hash of who is signed in, and Log out removes all of it. Everything read back is checked, as localStorage is outside the app's control.

const PREFIX = 'ocw.amap.'
export const PANE_WIDTHS = [360, 432, 560] as const

const store = (): Storage | null => { try { return window.localStorage } catch { return null } }

function ownerKey(create: boolean): string | null {
  const s = store()
  if (!s) return null
  let id = s.getItem(`${PREFIX}id`)
  if (!id && create) {
    id = Array.from(crypto.getRandomValues(new Uint8Array(8)), b => b.toString(16).padStart(2, '0')).join('')
    s.setItem(`${PREFIX}id`, id)
  }
  return id && /^[0-9a-f]{16}$/.test(id) ? id : null
}

export const snapPane = (w: number): number => PANE_WIDTHS.reduce((best, x) => (Math.abs(x - w) < Math.abs(best - w) ? x : best), PANE_WIDTHS[1] as number)

export function readPane(): number {
  const id = ownerKey(false)
  const raw = id ? store()?.getItem(`${PREFIX}${id}.pane`) : null
  const n = raw ? Number(raw) : NaN
  return (PANE_WIDTHS as readonly number[]).includes(n) ? n : PANE_WIDTHS[1]
}
export function writePane(w: number): void {
  const id = ownerKey(true)
  if (id) try { store()?.setItem(`${PREFIX}${id}.pane`, String(snapPane(w))) } catch { /* a full or blocked store only loses the preference */ }
}

/** Ties what is kept here to the person signed in. `subject` is the gate's opaque subject (never an e-mail address: whoami's `sub`), hashed with a salt kept
 * only here; neither the subject nor the hash leaves the browser. Residual risk, accepted: the salt sits beside the hash, so someone who can read this browser's
 * storage AND holds a list of the organisation's subjects could confirm which one used the map last on it. It is pseudonymous, not a name, and it is all there is; when the hash differs from the one stored (another person signed in on this browser, or a session that ended without Log out), everything is
 * removed first. Without WebCrypto nothing is bound. Resolves to true when it cleared. */
export async function bindPrefsToPerson(subject: string | null | undefined): Promise<boolean> {
  const s = store()
  const subtle = typeof crypto !== 'undefined' ? crypto.subtle : undefined
  if (!s || !subtle || !subject) return false
  try {
    let salt = s.getItem(`${PREFIX}salt`)
    if (!salt || !/^[0-9a-f]{32}$/.test(salt)) { salt = Array.from(crypto.getRandomValues(new Uint8Array(16)), b => b.toString(16).padStart(2, '0')).join('') }
    const digest = await subtle.digest('SHA-256', new TextEncoder().encode(`${salt}|${subject}`))
    const hash = Array.from(new Uint8Array(digest), b => b.toString(16).padStart(2, '0')).join('')
    const seen = s.getItem(`${PREFIX}person`)
    const changed = seen !== null && seen !== hash
    if (changed) clearAccessMapPrefs()
    s.setItem(`${PREFIX}salt`, salt)
    s.setItem(`${PREFIX}person`, hash)
    return changed
  } catch { return false }
}
/** Log out: everything the map keeps here goes, the id included. */
export function clearAccessMapPrefs(): void {
  const s = store()
  if (!s) return
  try { for (const k of Object.keys(s)) if (k.startsWith(PREFIX)) s.removeItem(k) } catch { /* nothing to clear */ }
}
