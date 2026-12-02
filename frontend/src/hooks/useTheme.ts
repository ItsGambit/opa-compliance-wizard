import { useCallback, useEffect, useState, useSyncExternalStore } from 'react'

export type ThemeChoice = 'light' | 'dark' | 'bold' | 'system'
/** What is on screen. 'Match system' resolves to light or dark only; Bold is never picked by the system. */
export type ResolvedTheme = 'light' | 'dark' | 'bold'

/** The key written when the person chooses. Never written on mount (5.55.0 wrote its key on every load, so its stored value
 * could not be told from the default). */
export const THEME_KEY = 'ocw-theme'
/** The 5.55.0 key. Read once as a fallback and never written or removed, so rolling back to 5.55.0 shows what the person had. */
export const LEGACY_THEME_KEY = 'opa-compliance-wizard-theme'
/** What a browser with no stored choice gets. Keep in step with public/theme-init.js. */
export const DEFAULT_CHOICE: ThemeChoice = 'light'

const DARK_QUERY = '(prefers-color-scheme: dark)'

function safeGet(key: string): string | null {
  try { return localStorage.getItem(key) } catch { return null }
}

/** The person's choice: the new key if it holds a valid value; else a legacy 'light' (kept); else the default. A legacy 'dark' is
 * treated as unset because 5.55.0 wrote it automatically. Anything else (garbage) is ignored. */
export function readChoice(): ThemeChoice {
  const stored = safeGet(THEME_KEY)
  if (stored === 'light' || stored === 'dark' || stored === 'bold' || stored === 'system') return stored
  return safeGet(LEGACY_THEME_KEY) === 'light' ? 'light' : DEFAULT_CHOICE
}

function systemPrefersDark(): boolean {
  try { return typeof window.matchMedia === 'function' && window.matchMedia(DARK_QUERY).matches } catch { return false }
}

export function resolveChoice(choice: ThemeChoice): ResolvedTheme {
  if (choice === 'system') return systemPrefersDark() ? 'dark' : 'light'
  return choice
}

// One shared choice for every component that uses the hook (the top bar button and the account menu stay in step).
let current: ThemeChoice | null = null
const listeners = new Set<() => void>()
function getChoice(): ThemeChoice {
  if (current === null) current = readChoice()
  return current
}
/** Test helper: forget the cached choice so the next read goes to storage again. */
export function resetThemeForTests(): void { current = null; listeners.forEach(l => l()) }

/** Light / Dark / Bold / Match system. `resolved` is what is on screen. It writes `ocw-theme` only from `setChoice`. */
export function useTheme(): { choice: ThemeChoice; resolved: ResolvedTheme; setChoice: (c: ThemeChoice) => void } {
  const choice = useSyncExternalStore(
    cb => { listeners.add(cb); return () => { listeners.delete(cb) } },
    getChoice,
    getChoice,
  )
  const [resolved, setResolved] = useState<ResolvedTheme>(() => resolveChoice(choice))

  useEffect(() => {
    setResolved(resolveChoice(choice))
    if (choice !== 'system' || typeof window.matchMedia !== 'function') return
    const mq = window.matchMedia(DARK_QUERY)
    const onChange = () => setResolved(mq.matches ? 'dark' : 'light')
    mq.addEventListener('change', onChange)
    return () => mq.removeEventListener('change', onChange)
  }, [choice])

  useEffect(() => {
    document.documentElement.setAttribute('data-theme', resolved)
  }, [resolved])

  const setChoice = useCallback((c: ThemeChoice) => {
    current = c
    try { localStorage.setItem(THEME_KEY, c) } catch { /* private mode: the choice lasts for this page only */ }
    listeners.forEach(l => l())
  }, [])

  return { choice, resolved, setChoice }
}
