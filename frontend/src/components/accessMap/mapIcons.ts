import { Boxes, Box, Folder, KeyRound, Layers, Server, Shield, User, Users } from 'lucide-react'
import type { MapNode } from '../../types/accessMap'

export function resourceIcon(kind: string | null | undefined) {
  const k = (kind ?? '').toLowerCase()
  if (k.includes('server')) return Server
  if (k.includes('secret_folder') || k.includes('folder')) return Folder
  if (k.includes('secret')) return KeyRound
  if (k === 'project') return Layers
  if (k === 'resource_group') return Boxes
  return Box
}

export function iconFor(node: Pick<MapNode, 'kind' | 'resource_kind'>) {
  if (node.kind === 'user') return User
  if (node.kind === 'okta_group' || node.kind === 'group') return Users
  if (node.kind === 'policy') return Shield
  return resourceIcon(node.resource_kind)
}
