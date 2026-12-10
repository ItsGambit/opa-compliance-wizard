// "Open in <tab>" on the Access map (5.62.2): the tab it opens must show that item, not only switch. The map leaves the item here and the
// tab reads it when it mounts. It is read, not consumed (React may build a tab twice), and expires after a few seconds so a later visit
// to the tab by hand is not filtered.
import type { MapKind } from '../types/accessMap'

interface Handoff { kind: MapKind; id: string; name: string; at: number }
let current: Handoff | null = null
const TTL_MS = 4000

export function setMapHandoff(h: { kind: MapKind; id: string; name: string }): void { current = { ...h, at: Date.now() } }

/** The item the map handed over, when it is one of `kinds` and recent. */
export function peekMapHandoff(...kinds: MapKind[]): { kind: MapKind; id: string; name: string } | null {
  if (!current || Date.now() - current.at > TTL_MS || !kinds.includes(current.kind)) return null
  return current
}
