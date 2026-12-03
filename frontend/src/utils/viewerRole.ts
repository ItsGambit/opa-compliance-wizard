import { useSyncExternalStore } from 'react'

// 5.59.0: whether the signed-in person is an administrator, as the app last read it from /api/whoami. A small store so a shared
// component (the error notice, used in dozens of places and in tests without a query client) can offer "View in Logs" to administrators
// and a plain, copyable reference to everyone else. It is a usability rule only: the server decides who may open the Logs page.
let admin = false
const listeners = new Set<() => void>()

export function setViewerIsAdmin(value: boolean): void {
  if (admin === value) return
  admin = value
  listeners.forEach(l => l())
}

export function useViewerIsAdmin(): boolean {
  return useSyncExternalStore(
    cb => { listeners.add(cb); return () => { listeners.delete(cb) } },
    () => admin,
    () => false,
  )
}
