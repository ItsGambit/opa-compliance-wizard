// A fictional Access map with names as long as a real organisation's (40+ characters in every column), for the layout and details-panel
// tests and the screenshot review (tracker #165). Everything here is made up: example.com, no real people, groups or servers.
import type { MapExpandResponse, MapKind, MapNode } from '../types/accessMap'

export const LONG = {
  user: 'alexandra.longname-example.person@example.com',
  okta: 'OPA_GWorkspace_ServiceAccount_Full_Administrators',
  group: 'OPA_GWorkspace_ServiceAccount_Full_Administrators',
  policy: 'Pull SaaS Apps Service Accounts Reveal And Rotate Password',
  resource: 'prod-datacenter-east-database-server-primary-01.example.com',
  caption: 'reveal_password, rotate_password, checkout_secret',
  oktaId: '00g1a2b3c4d5e6f7g8h9',
} as const

const link = (kind: NonNullable<MapNode['link']>['kind'], caption: string) => ({ kind, caption, reason: kind === 'grant' ? `Policy grants ${caption}.` : `${caption}.`, review: false })
const mk = (kind: MapKind, id: string, label: string, child_count: number, extra: Partial<MapNode> = {}): MapNode => ({
  key: `${kind}:${id}`, kind, id, side: kind === 'user' ? 'person' : kind === 'okta_group' ? 'okta' : 'opa', label,
  sub: kind === 'user' ? 'Person' : kind === 'okta_group' ? 'Okta group, 12 members' : kind === 'group' ? 'OPA group, 12 members' : kind === 'policy' ? 'Policy, active' : 'Server, data-platform-east',
  link: null, child_count, ...extra,
})

export const longUser = () => mk('user', 'u1', LONG.user, 1)
export const longOkta = () => mk('okta_group', LONG.oktaId, LONG.okta, 1, { link: link('member', 'member of the Okta group') })
export const longGroup = () => mk('group', 'g1', LONG.group, 1, { link: link('pushed', 'pushed to the OPA group') })
export const longPolicy = (n = 3) => mk('policy', 'p1', LONG.policy, n, { link: link('named', 'named in policy') })
export const longResources = (n = 3) => Array.from({ length: n }, (_, i) => mk('resource', `r${i + 1}`, LONG.resource.replace('-01', `-0${i + 1}`), 0, { link: link('grant', LONG.caption), resource_kind: 'individual_server' }))

const snaps = { snapshots: { opa_access_state: { snapshot_id: 7, captured_at: '2026-12-08T09:12:00.000Z', status: 'ok' }, okta_group_push: { snapshot_id: 3, captured_at: '2026-12-08T09:10:00.000Z', status: 'ok' } }, as_of: null, index: { built_seconds: 0, bytes_estimate: 0 } }
const okta = { push: { state: 'ok' as const }, rules: { state: 'never_captured' as const }, has_push: true, mappings: 1, unmatched_targets: 0, partial_groups: [] }

/** The expand route for the fixture. The Okta column is present when `withOkta`; a policy (or resource group) start gives a 2-column map. */
export function longExpand(nodeKey: string, withOkta = true): MapExpandResponse {
  const facts = (n: MapNode): MapNode => ({
    ...n,
    facts: n.kind === 'okta_group'
      ? { id: n.id, members_read: 12, pushes_to: [{ name: LONG.group, status: 'ACTIVE', last_push: '2026-12-08T18:52:00.000Z' }], rules: [] }
      : n.kind === 'group' ? { id: n.id, opa_members: 12, okta_members: 12, roles: ['Administrators'] }
      : n.kind === 'policy' ? { id: n.id, active: true, groups: 1, rules: [{ name: 'Reveal and rotate', privileges: LONG.caption, resources: 3 }] }
      : n.kind === 'user' ? { id: n.id, email: LONG.user, opa_groups: 1 } : { id: n.id, kind_label: 'Server', policies: 1 },
  })
  const by: Record<string, { node: MapNode; kids: MapNode[] }> = {
    'user:u1': { node: longUser(), kids: [withOkta ? longOkta() : longGroup()] },
    [`okta_group:${LONG.oktaId}`]: { node: longOkta(), kids: [longGroup()] },
    'group:g1': { node: longGroup(), kids: [longPolicy()] },
    'policy:p1': { node: longPolicy(), kids: longResources() },
  }
  const e = by[nodeKey] ?? by['policy:p1']
  return { state: 'ok', node: facts(e.node), children: e.kids, total: e.kids.length, next: null, ...snaps, okta }
}
