// What the Access map keeps in this browser (5.63.0): the width of the details pane and the starts opened recently. Nothing here is sent to the
// server. The keys carry no name or e-mail: one random id per browser stands for "the person signed in here", and Log out removes all of it, so
// the next person to sign in on a shared browser starts clean. Everything read back is checked, as localStorage is outside the app's control.

const PREFIX = 'ocw.amap.'
export const PANE_WIDTHS = [360, 432, 560] as const
export const RECENT_MAX = 6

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

export interface RecentStart { key: string; dir: 'out' | 'in'; label: string; kind: string }
const isRecent = (x: unknown): x is RecentStart => {
  if (!x || typeof x !== 'object') return false
  const r = x as Record<string, unknown>
  return typeof r.key === 'string' && /^(user|okta_group|group|policy|resource):.{1,200}$/.test(r.key) && (r.dir === 'out' || r.dir === 'in') && typeof r.label === 'string' && r.label.length > 0 && r.label.length <= 200 && typeof r.kind === 'string'
}
/** Starts opened recently on this browser, newest first. Each is checked when read; the server still decides what the person may see when one is opened. */
export function readRecent(environment: string): RecentStart[] {
  const id = ownerKey(false)
  if (!id) return []
  try {
    const raw = JSON.parse(store()?.getItem(`${PREFIX}${id}.recent.${environment}`) ?? '[]') as unknown
    return Array.isArray(raw) ? raw.filter(isRecent).slice(0, RECENT_MAX) : []
  } catch { return [] }
}
export function addRecent(environment: string, r: RecentStart): void {
  const id = ownerKey(true)
  if (!id || !isRecent(r)) return
  const next = [r, ...readRecent(environment).filter(x => !(x.key === r.key && x.dir === r.dir))].slice(0, RECENT_MAX)
  try { store()?.setItem(`${PREFIX}${id}.recent.${environment}`, JSON.stringify(next)) } catch { /* see above */ }
}
export function clearRecent(environment: string): void {
  const id = ownerKey(false)
  if (id) try { store()?.removeItem(`${PREFIX}${id}.recent.${environment}`) } catch { /* nothing to clear */ }
}
/** Log out: everything the map keeps here goes, the id included. */
export function clearAccessMapPrefs(): void {
  const s = store()
  if (!s) return
  try { for (const k of Object.keys(s)) if (k.startsWith(PREFIX)) s.removeItem(k) } catch { /* nothing to clear */ }
}
