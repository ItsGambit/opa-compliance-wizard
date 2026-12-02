import { lazy, Suspense, useCallback, useEffect, useState } from 'react'
import { isTypingTarget, OPEN_EVENT } from '../utils/commandMenuEvents'
import type { AppRoute } from '../utils/route'
import type { SettingsSectionId } from './settings/SettingsPage'

// Loaded on first use only (5.57.0): the menu itself is a separate chunk, this host is the few lines that listen for the shortcut.
const CommandMenu = lazy(() => import('./CommandMenu'))

/** What the menu needs from the app to go somewhere, and the person's roles (it lists only what they may open). */
export interface CommandMenuNav {
  navigate: (patch: Partial<AppRoute>) => void
  openSettings: (section: SettingsSectionId) => void
  canAdmin: boolean
  isAdmin: boolean
  canViewOverview: boolean
}

/** Opens the command menu on Ctrl+K or Cmd+K (not while typing in a field) and on the top-bar search button. */
export function CommandMenuHost(props: CommandMenuNav) {
  const [open, setOpen] = useState(false)
  const close = useCallback(() => setOpen(false), [])
  useEffect(() => {
    const onKey = (e: KeyboardEvent) => {
      if (e.key.toLowerCase() !== 'k' || !(e.metaKey || e.ctrlKey) || e.altKey || e.shiftKey || e.defaultPrevented) return
      if (isTypingTarget(e.target)) return
      e.preventDefault()
      setOpen(o => !o)
    }
    const onOpen = () => setOpen(true)
    window.addEventListener('keydown', onKey)
    window.addEventListener(OPEN_EVENT, onOpen)
    return () => { window.removeEventListener('keydown', onKey); window.removeEventListener(OPEN_EVENT, onOpen) }
  }, [])
  if (!open) return null
  return <Suspense fallback={null}><CommandMenu {...props} onClose={close} /></Suspense>
}
