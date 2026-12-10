// The words of the Access map (5.62.0): one place, so the drawing, the tree names, the List and the export say the same thing.
// No claim words anywhere (tests/test_claims_wording.py watches the repo, and AccessMap.test.tsx the drawn text): the map shows configuration, never a verdict.
import type { MapDir, MapKind, MapNode } from '../types/accessMap'

export const CONFIG_SENTENCE = 'This map shows how access is configured in the stored OPA scan and Okta snapshots. It does not test whether a sign-in or a connection would succeed: approvals, conditions and session rules are shown, not evaluated.'
export const CONFIG_SHORT = 'Configured paths, not a test of access'
export const STAGE_A_NOTE_TITLE = 'Okta groups, group rules and group push are not collected yet.'
export const STAGE_A_NOTE = 'The map matches this person to an OPA user by their Okta login and starts from there. It cannot yet show which Okta group feeds an OPA group, or flag a push that failed.'

export const KIND_LABEL: Record<MapKind, string> = { user: 'Person', okta_group: 'Okta group', group: 'OPA group', policy: 'Policy', resource: 'Resource' }
export const KIND_PLURAL: Record<MapKind, string> = { user: 'people', okta_group: 'Okta groups', group: 'OPA groups', policy: 'policies', resource: 'resources' }

/** What the children of a node are called, in this direction ("214 servers" on a closed junction). */
export function childNoun(dir: MapDir, node: MapNode, hasOkta: boolean): string {
  if (dir === 'out') {
    if (node.kind === 'user') return hasOkta ? 'groups' : 'OPA groups'
    if (node.kind === 'okta_group') return 'OPA groups'
    if (node.kind === 'group') return 'policies'
    return 'resources'
  }
  if (node.kind === 'resource') return 'policies'
  if (node.kind === 'policy') return 'OPA groups'
  return 'people'
}

export const PUSH_WORDS: Record<string, string> = { pushed: 'pushed', push_error: 'push error' }

export function plural(n: number, one: string, many: string): string {
  return `${n.toLocaleString()} ${n === 1 ? one : many}`
}

/** The accessible name of a tree item: a sentence, with the link's meaning, the child count, the level and the position. */
export function nodeSentence(node: MapNode, o: { dir: MapDir; hasOkta: boolean; level: number; pos: number; size: number; dimmedFor?: string | null; open?: boolean }): string {
  const parts = [`${node.label}, ${node.sub}`]
  if (node.link) parts.push(node.link.caption ? `${node.link.caption}. ${node.link.reason}` : node.link.reason)
  if (node.partial) parts.push(node.partial)
  if (node.okta_status) parts.push(`Okta status ${node.okta_status.toLowerCase()}`)
  if (node.also_via) parts.push(`Also via ${plural(node.also_via, 'more path', 'more paths')}`)
  if (node.child_count > 0) parts.push(`${childCountText(o.dir, node, o.hasOkta)}${o.open ? ', open' : ', closed'}`)
  if (o.dimmedFor) parts.push(`Not on a path to ${o.dimmedFor}`)
  return `${parts.map(p => p.replace(/\.+$/, '')).join('. ')}. Level ${o.level}, ${o.pos} of ${o.size}.`
}

/** The sentence that answers "Find in this map" (spec 8): "prod-db-01 is reached by 4 paths through 3 policies: SSH, admin; SSH, sudo." */
export function findAnswer(label: string, total: number, policies: number, grants: string[]): string {
  if (total === 0) return `${label} is not reached from here by any configured path in the stored snapshots.`
  const through = policies > 0 ? ` through ${plural(policies, 'policy', 'policies')}` : ''
  const caps = grants.length ? `: ${grants.join('; ')}` : ''
  return `${label} is reached by ${plural(total, 'path', 'paths')}${through}${caps}.`
}

const SINGULAR: Record<string, string> = { groups: 'group', 'OPA groups': 'OPA group', policies: 'policy', resources: 'resource', people: 'person' }
/** "214 resources", "1 policy": the count on a closed junction. */
export function childCountText(dir: MapDir, node: MapNode, hasOkta: boolean): string {
  const many = childNoun(dir, node, hasOkta)
  return plural(node.child_count, SINGULAR[many] ?? many, many)
}

/** A person can only be followed outwards, a resource only inwards; the other kinds offer both. */
export function directionsFor(kind: MapKind): MapDir[] { return kind === 'user' ? ['out'] : kind === 'resource' ? ['in'] : ['out', 'in'] }
export const DIR_LABEL: Record<MapDir, string> = { out: 'What it can reach', in: 'Who can reach it' }
