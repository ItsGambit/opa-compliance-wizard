import { useEffect, useState } from 'react'
import type { MapNode } from '../../types/accessMap'

// The keyboard behaviour of the Access map's two searches (5.62.2, QA M7): the input keeps the focus, Down and Up move an active option
// (named by aria-activedescendant), Enter picks it and Escape closes the list.

export function useComboNav(items: MapNode[] | null, onPick: (n: MapNode) => void, onClose: () => void) {
  const [active, setActive] = useState(-1)
  useEffect(() => { setActive(-1) }, [items])
  const count = items?.length ?? 0
  const onKeyDown = (e: React.KeyboardEvent) => {
    if (!items) return
    if (e.key === 'ArrowDown' && count) { e.preventDefault(); setActive(a => (a + 1) % count) }
    else if (e.key === 'ArrowUp' && count) { e.preventDefault(); setActive(a => (a <= 0 ? count - 1 : a - 1)) }
    else if (e.key === 'Enter' && active >= 0 && items[active]) { e.preventDefault(); onPick(items[active]) }
    else if (e.key === 'Escape') { e.preventDefault(); e.stopPropagation(); onClose() }
  }
  return { active, onKeyDown, activeId: (prefix: string) => (active >= 0 ? `${prefix}-opt-${active}` : undefined) }
}

