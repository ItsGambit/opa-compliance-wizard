import { useEffect, useRef, useState } from 'react'

/** True while the element is narrower than `limit` px (and has a measurable width, so a test environment with no layout reads as wide).
 * The groupings tables use it to stack each row as a small list instead of scrolling sideways on a phone. */
export function useContainerNarrow<T extends HTMLElement>(limit: number) {
  const ref = useRef<T>(null)
  const [narrow, setNarrow] = useState(false)
  useEffect(() => {
    const el = ref.current
    if (!el) return
    const measure = () => { const w = el.clientWidth; setNarrow(w > 0 && w < limit) }
    measure()
    if (typeof ResizeObserver === 'undefined') return
    const ro = new ResizeObserver(measure)
    ro.observe(el)
    return () => ro.disconnect()
  }, [limit])
  return { ref, narrow }
}
