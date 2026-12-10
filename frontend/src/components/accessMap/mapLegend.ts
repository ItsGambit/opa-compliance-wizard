import type { MapLinkKind } from '../../types/accessMap'

// The legend of the Access map: built from the link kinds that are drawn (so "To review" is always there when a review item is), each with
// its own dash pattern and a caption, so no meaning rests on colour. `token` is the CSS variable of the line, used by the exported image.
export interface LegendItem { id: string; label: string; token: string; dash?: string; width?: number; /** Drawn as a small dashed outline of a card, not a line: the outline of an inactive policy. */ box?: boolean }

const ALL: Record<string, LegendItem> = {
  member: { id: 'member', label: 'Member of', token: '--color-s1' },
  member_rule: { id: 'member_rule', label: 'Member, group has a rule', token: '--color-s1', dash: '9 3 2 3' },
  pushed: { id: 'pushed', label: 'Pushed to OPA (matched by name)', token: '--color-s3', dash: '5 4' },
  named: { id: 'named', label: 'Named in policy', token: '--map-link' },
  assignment: { id: 'assignment', label: 'Named by assignment', token: '--map-link', dash: '12 4' },
  contains: { id: 'contains', label: 'Contains', token: '--map-contain', dash: '10 4' },
  grant: { id: 'grant', label: 'Policy grants', token: '--map-grant' },
  unknown: { id: 'unknown', label: 'Member, Okta members not fully read', token: '--map-link', dash: '3 3' },
  inactive: { id: 'inactive', label: 'Policy inactive, grants nothing (grey dashed outline)', token: '--map-link', dash: '6 3', width: 1.5, box: true },
  review: { id: 'review', label: 'To review', token: '--map-warn', dash: '1.5 4', width: 2.25 },
}

const GROUP: Partial<Record<MapLinkKind, string>> = {
  member: 'member', opa_member: 'member', opa_unknown: 'unknown', member_rule: 'member_rule', pushed: 'pushed', push_error: 'review', opa_only: 'review', in_okta_only: 'review', policy_inactive: 'inactive', okta_inactive: 'review', opa_disabled: 'review', contains: 'contains',
  named: 'named', assignment: 'assignment', grant: 'grant',
}

export function legendFor(kinds: Iterable<MapLinkKind>): LegendItem[] {
  const want = new Set<string>()
  for (const k of kinds) { const g = GROUP[k]; if (g) want.add(g) }
  return Object.keys(ALL).filter(k => want.has(k)).map(k => ALL[k])
}
