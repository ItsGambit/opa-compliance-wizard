// The words of the Access map (5.62.0): one place, so the drawing, the tree names, the List and the export say the same thing.
// No claim words anywhere (tests/test_claims_wording.py watches the repo, and AccessMap.test.tsx the drawn text): the map shows configuration, never a verdict.
import { formatDateOnly, formatDateTimeZone } from './format'
import type { MapData, MapDir, MapKind, MapNode, MapTotals } from '../types/accessMap'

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
    if (node.container === 'resource_group') return 'projects'
    if (node.container === 'project') return 'items'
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
  if (node.link) parts.push(node.link.caption ? `${laneCaption(node.link)}. ${grantReason(node.link)}` : node.link.reason)
  if (node.partial) parts.push(node.partial)
  if (node.okta_status) parts.push(`Okta status ${node.okta_status.toLowerCase()}`)
  if (node.also_via) parts.push(`Also via ${plural(node.also_via, 'more path', 'more paths')}`)
  if (node.child_count > 0) parts.push(`${childCountText(o.dir, node, o.hasOkta)}${o.open ? ', open' : ', closed'}`)
  if (o.dimmedFor) parts.push(`Not on a path to ${o.dimmedFor}`)
  return `${parts.map(p => p.replace(/\.+$/, '')).join('. ')}. Level ${o.level}, ${o.pos} of ${o.size}.`
}

/** The sentence that answers "Find in this map" (spec 8): "prod-db-01 is reached by 4 paths through 3 policies: SSH, admin; SSH, sudo." */
export function findAnswer(label: string, total: number, policies: number, grants: string[], notCounted?: { reason: string; paths: number }): string {
  if (notCounted) return `${label} is shown to review (${notCounted.reason}): ${plural(notCounted.paths, 'path', 'paths')}, not counted.`
  if (total === 0) return `${label} is not reached from here by any configured path in the stored snapshots.`
  const through = policies > 0 ? ` through ${plural(policies, 'policy', 'policies')}` : ''
  const caps = grants.length ? `: ${grants.map(grantWords).join('; ')}` : ''
  return `${label} is reached by ${plural(total, 'path', 'paths')}${through}${caps}.`
}

const SINGULAR: Record<string, string> = { groups: 'group', 'OPA groups': 'OPA group', policies: 'policy', resources: 'resource', projects: 'project', items: 'item', people: 'person' }
/** "214 resources", "1 policy": the count on a closed junction. */
export function childCountText(dir: MapDir, node: MapNode, hasOkta: boolean): string {
  const many = childNoun(dir, node, hasOkta)
  return plural(node.child_count, SINGULAR[many] ?? many, many)
}

/** A person can only be followed outwards, a resource only inwards; the other kinds offer both. */
export function directionsFor(kind: MapKind, container?: MapNode['container']): MapDir[] { return kind === 'user' ? ['out'] : kind === 'resource' && !container ? ['in'] : ['out', 'in'] }

/** "in project data-platform, resource group Platform": where a resource sits, for search results and the details (empty when not known). */
export function whereText(n: Pick<MapNode, 'project' | 'resource_group'>): string {
  const parts = [n.project ? `project ${n.project}` : null, n.resource_group ? `resource group ${n.resource_group}` : null].filter(Boolean)
  return parts.length ? `in ${parts.join(', ')}` : ''
}

/** The line under a search result: what it is, where it sits, where its name comes from, and anything the reader should know before choosing it. */
export function resultSub(r: MapNode): string {
  return [r.sub, whereText({ project: r.project && r.sub.includes(r.project) ? null : r.project, resource_group: r.resource_group }), r.name_from ? 'name from the latest scan' : '', r.no_path ? 'no configured path' : '', r.unmatched_push ? `pushed, but no OPA group is named ${r.unmatched_push}` : ''].filter(Boolean).join(' · ')
}

export interface MapDataNoteText { headline: string; body: string }
/** The notice above the map when the saved snapshot was taken by a version before this one's map data (#164, #166). `when` formats a time. Null when nothing needs saying. */
/** The two-sided older-figures note: what was left out, and what was over-credited. `since` is the first date counted by the new rules (null: none yet). */
export function beforeNamingRulesBody(since: string | null | undefined): string {
  const day = since ? formatDateOnly(since) : null        // the timestamp the server sends, shown as a date in the reader's own zone
  const boundary = day ? `${day} (OCW 5.68.0)` : 'OCW 5.68.0'
  return `Before ${boundary}, OCW did not list the servers of a label rule that reached servers in more than one resource group, so these figures can show less access than OPA gave. It also showed each individual Active Directory account for every member of the granting group, not only its owner. ${day ? `Choose a date from ${day} on for full counts.` : 'The first scan after the upgrade gives full counts.'}`
}
export const BEFORE_NAMING_HEADLINE = 'Counts for this date use the earlier counting rules.'

export function mapDataNote(d: MapData | undefined, when: (iso: string) => string): MapDataNoteText | null {
  if (d && d.before_naming_rules && !d.older_snapshot) return { headline: BEFORE_NAMING_HEADLINE, body: beforeNamingRulesBody(d.naming_rules_since) }
  if (!d || !d.older_snapshot) return null
  const what = !d.names_sealed ? 'Resource names' : 'Resource groups'
  const read = !d.names_sealed ? 'names and resource groups' : 'resource groups'
  const lead = 'The current snapshot was saved by an older version, so'
  const body = d.names_from_scan ? `${lead} ${read} are read from the latest OPA scan${d.scan_at ? ` (${when(d.scan_at)})` : ''} until then.` : !d.names_sealed ? `${lead} resources show their ids until then.` : `${lead} items show no resource group until then.`
  const due = d.seal_on_next_scan ? 'The next complete scan saves a new snapshot.' : d.next_seal_at ? `The next daily snapshot is due after ${when(d.next_seal_at)}.` : 'The next complete scan saves a new snapshot.'
  return { headline: `${what} will show after the next daily snapshot.`, body: `${body} ${due}${d.before_naming_rules ? ` ${beforeNamingRulesBody(d.naming_rules_since)}` : ''}` }
}
export const DIR_LABEL: Record<MapDir, string> = { out: 'What it can reach', in: 'Who can reach it' }

/** The policies that grant: the server's distinct count less the inactive ones it reports (the same number for the sentence, the "Not counted" line and the export header). */
export const activePolicies = (t: MapTotals): number => t.on_path?.policy ?? Math.max(0, (t.distinct.policy ?? 0) - (t.not_counted?.inactive_policies ?? 0))
/** What the sentence and the export header count of a kind: only groups and policies on a counted path (the server's `on_path`), every item of any other kind. */
export const countedOf = (t: MapTotals, k: MapKind): number => (k === 'policy' ? activePolicies(t) : (k === 'group' || k === 'okta_group') && t.on_path ? t.on_path[k] : (t.distinct[k] ?? 0))

/** "3 policies and 4 OPA groups", "2 policies, 3 OPA groups and 1 Okta group". */
function joinWords(parts: string[]): string {
  return parts.length <= 1 ? parts.join('') : `${parts.slice(0, -1).join(', ')} and ${parts[parts.length - 1]}`
}

/**
 * The answer, in a sentence, once totals exist, for every start kind and direction: "alex.rivera has configured paths to 42 resources, through 3 policies
 * and 4 OPA groups." or "35 people have a configured path to prod-db-01, through 2 policies and 3 OPA groups." Each kind counted once. An inactive policy
 * grants nothing, so the inactive policies the server reports are taken off the policy count; the caller says them in its own "Not counted" line.
 */
export function summaryText(totals: MapTotals, rootNode: MapNode, dir: MapDir): string {
  const distinct = { ...totals.distinct, policy: activePolicies(totals), group: countedOf(totals, 'group'), okta_group: countedOf(totals, 'okta_group') }
  const rootKind = rootNode.kind
  if (rootNode.not_counted && totals.not_counted?.self && rootNode.not_counted.startsWith('inactive')) return `${rootNode.label} is ${rootNode.not_counted}, so it grants nothing. Its ${plural(totals.not_counted.paths ?? 0, 'configured path', 'configured paths')} ${(totals.not_counted.paths ?? 0) === 1 ? 'is' : 'are'} shown for review and not counted.`
  if (rootNode.not_counted && totals.not_counted?.self) return `${rootNode.label} is ${rootNode.not_counted}: ${plural(totals.not_counted.paths ?? 0, 'configured path', 'configured paths')} shown to review, not counted.`
  if (dir === 'out' && rootNode.container && totals.contained) {      // a resource group or project: what sits inside it, not a policy path
    const c = totals.contained
    return rootNode.container === 'resource_group' ? `${plural(c.items, 'item', 'items')} in ${plural(c.projects, 'project', 'projects')}.` : `${plural(c.items, 'item', 'items')} in ${rootNode.label}.`
  }
  const label: Record<MapKind, [string, string]> = { user: ['person', 'people'], okta_group: ['Okta group', 'Okta groups'], group: ['OPA group', 'OPA groups'], policy: ['policy', 'policies'], resource: ['resource', 'resources'] }
  const count = (k: MapKind) => `${distinct[k].toLocaleString()} ${distinct[k] === 1 ? label[k][0] : label[k][1]}`
  const skipped = totals.not_counted?.people ?? 0
  const extra = skipped > 0 ? ` ${plural(skipped, 'more person is', 'more people are')} disabled in OPA or suspended in Okta: shown to review, not counted.` : ''
  const target: MapKind = dir === 'out' ? 'resource' : 'user'
  const through = (dir === 'out' ? ['policy', 'group', 'okta_group'] : ['policy', 'group', 'okta_group'] as MapKind[]).filter(k => k !== rootKind && k !== target && (distinct[k as MapKind] ?? 0) > 0).map(k => count(k as MapKind))
  if (rootKind !== target && (distinct[target] ?? 0) > 0) {
    const via = through.length ? `, through ${joinWords(through)}` : ''
    const n = distinct[target]
    const head = dir === 'out' ? `${rootNode.label} has configured paths to ${count(target)}` : `${count(target)} ${n === 1 ? 'has' : 'have'} a configured path to ${rootNode.label}`
    return `${head}${via}. Each counted once.${extra}`
  }
  const order: MapKind[] = dir === 'out' ? ['okta_group', 'group', 'policy', 'resource'] : ['policy', 'group', 'okta_group', 'user']
  const parts = order.filter(k => k !== rootKind && (distinct[k] ?? 0) > 0).map(count)
  return parts.length ? `${parts.join(', ')}. Each counted once.${extra}` : `No configured path from here in the stored snapshots.${extra}`
}

/** "ssh: admin" is how the server words a grant; the map says it in the Policies view's words: "SSH, admin". Several grants stay separated by semicolons. */
/** The reason of a link, with a grant's privileges in the Policies view's words ("ssh: admin" is "SSH, admin"). */
export function grantReason(link: NonNullable<MapNode['link']>): string {
  if (link.kind === 'grant' && link.caption) return `The policy grants this on the resource: ${grantWords(link.caption)}.`
  // the server writes a time as "2026-12-08 18:52 UTC"; the facts beside it use the page's format, so the reason does too
  return link.reason.replace(/(\d{4}-\d{2}-\d{2}) (\d{2}:\d{2}) UTC/g, (m, d: string, t: string) => { const when = new Date(`${d}T${t}:00Z`); return Number.isNaN(when.getTime()) ? m : formatDateTimeZone(when.toISOString()) })
}

export function grantWords(caption: string): string {
  return caption.split(';').map(part => {
    const m = /^\s*([A-Za-z][\w ]{0,23}):\s*(.+)$/.exec(part)
    if (!m) return part.trim()
    const type = m[1].length <= 4 ? m[1].toUpperCase() : m[1].charAt(0).toUpperCase() + m[1].slice(1)
    return `${type}, ${m[2].trim()}`
  }).join('; ')
}

/** The words in the first line of a card: what the link into it is. "pushed, active (by name)" is "pushed, active" on the map; the by-name rule stays in the legend, the details and the List (owner decision, 5.63.0). */
export function laneCaption(link: MapNode['link']): string {
  if (!link) return ''
  if (link.kind === 'pushed') return link.caption.replace(/\s*\(by name\)\s*$/i, '')
  if (link.kind === 'grant') return grantWords(link.caption)
  return link.caption
}

/** One half of a pair card: "Okta group, 302 members" is "Okta: 302 members". */
export const halfSub = (sub: string): string => sub.replace(/^(Okta|OPA) group,\s*/, '$1: ')

/** The review chip. In the map the chip and the stepper count the same thing, the items drawn that are to review; the List has its own count (rows), said as such. */
export function reviewChipText(view: 'map' | 'list', drawn: number, listRows: number): string {
  if (view === 'list') return `${listRows.toLocaleString()} to review`
  if (drawn === 0) return `${listRows.toLocaleString()} to review in the List`
  return drawn === listRows ? `${drawn.toLocaleString()} to review` : `${drawn.toLocaleString()} to review on this map, ${listRows.toLocaleString()} rows in the List`
}
