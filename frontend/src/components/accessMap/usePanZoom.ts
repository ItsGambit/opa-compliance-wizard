import { useCallback, useEffect, useRef, useState } from 'react'

// Pan and zoom for the Access map (5.62.0): pointer events (one pointer pans, two pinch), Ctrl or Command with the wheel (a trackpad pinch
// arrives as that), and buttons. It only holds three numbers; the component writes them to the `transform` ATTRIBUTE of one <g>, so no
// inline style is ever written and a strict style-src still holds. Under reduced motion nothing animates (nothing here animates at all).

export const MIN_ZOOM = 0.4
export const MAX_ZOOM = 2

export const clampZoom = (k: number, min = MIN_ZOOM, max = MAX_ZOOM): number => Math.min(max, Math.max(min, k))

export function usePanZoom({ min = MIN_ZOOM, max = MAX_ZOOM }: { min?: number; max?: number } = {}) {
  const [view, setView] = useState({ k: 1, tx: 0, ty: 0 })
  const [panning, setPanning] = useState(false)
  const svgRef = useRef<SVGSVGElement>(null)
  const pointers = useRef(new Map<number, { x: number; y: number }>())
  const last = useRef<{ dist: number; mid: { x: number; y: number } } | null>(null)
  const viewRef = useRef(view)
  viewRef.current = view

  const set = useCallback((k: number, tx: number, ty: number) => setView({ k: clampZoom(k, min, max), tx, ty }), [min, max])

  /** Zooms about a point of the screen (default: the middle of the canvas). */
  const zoomBy = useCallback((factor: number, at?: { x: number; y: number }) => {
    const rect = svgRef.current?.getBoundingClientRect()
    const cx = at ? at.x : (rect?.width ?? 0) / 2
    const cy = at ? at.y : (rect?.height ?? 0) / 2
    setView(v => {
      const k = clampZoom(v.k * factor, min, max)
      const f = k / v.k
      return { k, tx: cx - (cx - v.tx) * f, ty: cy - (cy - v.ty) * f }
    })
  }, [min, max])

  const local = (e: { clientX: number; clientY: number }) => {
    const r = svgRef.current?.getBoundingClientRect()
    return { x: e.clientX - (r?.left ?? 0), y: e.clientY - (r?.top ?? 0) }
  }

  const onPointerDown = useCallback((e: React.PointerEvent) => {
    // a node, a junction or a button handles its own click; only the background pans
    if ((e.target as Element).closest?.('.amap-nd, .amap-jn, .amap-more')) return
    ;(e.currentTarget as Element).setPointerCapture?.(e.pointerId)
    pointers.current.set(e.pointerId, local(e))
    last.current = null
    setPanning(true)
  }, [])

  const onPointerMove = useCallback((e: React.PointerEvent) => {
    const prev = pointers.current.get(e.pointerId)
    if (!prev) return
    const now = local(e)
    pointers.current.set(e.pointerId, now)
    if (pointers.current.size === 1) {
      setView(v => ({ ...v, tx: v.tx + now.x - prev.x, ty: v.ty + now.y - prev.y }))
    } else if (pointers.current.size === 2) {
      const [a, b] = Array.from(pointers.current.values())
      const dist = Math.hypot(a.x - b.x, a.y - b.y)
      const mid = { x: (a.x + b.x) / 2, y: (a.y + b.y) / 2 }
      if (last.current && last.current.dist > 0) {
        const factor = dist / last.current.dist
        setView(v => {
          const k = clampZoom(v.k * factor, min, max)
          const f = k / v.k
          return { k, tx: mid.x - (mid.x - v.tx) * f + (mid.x - last.current!.mid.x), ty: mid.y - (mid.y - v.ty) * f + (mid.y - last.current!.mid.y) }
        })
      }
      last.current = { dist, mid }
    }
  }, [min, max])

  const onPointerUp = useCallback((e: React.PointerEvent) => {
    pointers.current.delete(e.pointerId)
    last.current = null
    if (pointers.current.size === 0) setPanning(false)
  }, [])

  // Ctrl/Command + wheel zooms (a trackpad pinch is sent as that); a plain wheel still scrolls the page. Needs a non-passive listener.
  useEffect(() => {
    const el = svgRef.current
    if (!el) return
    const onWheel = (e: WheelEvent) => {
      if (!e.ctrlKey && !e.metaKey) return
      e.preventDefault()
      const r = el.getBoundingClientRect()
      zoomBy(Math.exp(-e.deltaY * 0.0025), { x: e.clientX - r.left, y: e.clientY - r.top })
    }
    el.addEventListener('wheel', onWheel, { passive: false })
    return () => el.removeEventListener('wheel', onWheel)
  }, [zoomBy])

  return { ...view, panning, svgRef, set, zoomBy, handlers: { onPointerDown, onPointerMove, onPointerUp, onPointerCancel: onPointerUp } }
}
