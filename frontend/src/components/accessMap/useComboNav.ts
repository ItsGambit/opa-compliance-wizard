import { useState } from 'react'
import type { MapNode } from '../../types/accessMap'

// The keyboard behaviour of the Access map's two searches (5.62.2, QA M7): the input keeps the focus, Down and Up move an active option
// (named by aria-activedescendant), Enter picks it and Escape closes the list.

export function useComboNav(items: MapNode[] | null, onPick: (n: MapNode) => void, onClose: () => void) {
  const [active, setActive] = useState(-1)
  // New results start with nothing active. This is done while rendering, not in an effect: an effect runs after the commit, so a key pressed
  // in the moment between the list appearing and the effect running was undone by it (the cause of the flaky "M7" test, 5.63.0).
  const [seen, setSeen] = useState(items)
  if (seen !== items) { setSeen(items); setActive(-1) }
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

