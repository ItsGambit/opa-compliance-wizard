import { useCallback, useEffect, useState } from 'react'
import { MAX_VIEWS_PER_PAGE, VIEWS_KEY, checkName, loadViews, storeViews, type SavedView, type ViewPage } from '../utils/savedViews'

/** The saved views of one page (5.57.0), kept in this browser only. Another tab's change arrives through the `storage` event. */
export function useSavedViews(page: ViewPage) {
  const [all, setAll] = useState<SavedView[]>(() => loadViews())
  useEffect(() => {
    const onStorage = (e: StorageEvent) => { if (e.key === VIEWS_KEY || e.key === null) setAll(loadViews()) }
    window.addEventListener('storage', onStorage)
    return () => window.removeEventListener('storage', onStorage)
  }, [])

  const views = all.filter(v => v.page === page)

  const save = useCallback((rawName: string, query: string): { ok: true; name: string } | { ok: false; reason: string } => {
    const current = loadViews()
    if (current.filter(v => v.page === page).length >= MAX_VIEWS_PER_PAGE) return { ok: false, reason: `You can keep ${MAX_VIEWS_PER_PAGE} views on this page. Remove one first.` }
    const checked = checkName(rawName, page, current)
    if (!checked.ok) return checked
    const next = [...current, { page, name: checked.name, query }]
    storeViews(next)
    setAll(next)
    return checked
  }, [page])

  const remove = useCallback((name: string) => {
    const next = loadViews().filter(v => !(v.page === page && v.name === name))
    storeViews(next)
    setAll(next)
  }, [page])

  return { views, save, remove }
}
