import { describe, expect, it } from 'vitest'
import { policy, resolved, rule } from '../test/accessFixtures'
import type { EnvironmentsResponse, ResolvedRow } from '../types'
import { aggregateResources } from './accessResources'
import { rulesGrantedToGroupIds } from './policy'
import { activeEnvironmentId, classifyModelFailure, environmentGate, modelMatchesLink, resolvePage } from './resourcePageState'

const ENV_A = '7c1b2e90-33aa-4f5d-8a61-0d2f9b7c4e11'
const ENV_B = '2d9f60aa-1b34-4c5e-9e77-8a0c3b5d6f22'
const envs = (over: Partial<EnvironmentsResponse> = {}): EnvironmentsResponse => ({
  environments: [{ id: ENV_A, name: 'Example A' }, { id: ENV_B, name: 'Example B' }] as EnvironmentsResponse['environments'],
  active: 'Example A', active_id: ENV_A, ...over,
})

describe('environmentGate', () => {
  it('asks nothing until the environment list is known', () => expect(environmentGate(ENV_A, undefined)).toEqual({ kind: 'wait' }))
  it('lets a link made in the active environment through', () => expect(environmentGate(ENV_A, envs())).toEqual({ kind: 'ok' }))
  it('reports another environment and names it only when it is in the caller\'s list', () => {
    expect(environmentGate(ENV_B, envs())).toEqual({ kind: 'other', name: 'Example B' })
    expect(environmentGate('11111111-2222-4333-8444-555555555555', envs())).toEqual({ kind: 'other', name: null })
  })
  it('reports no active environment', () => expect(environmentGate(ENV_A, envs({ active: null, active_id: null }))).toEqual({ kind: 'none' }))
  it('falls back to the row of the active name, and fails closed without an id', () => {
    expect(activeEnvironmentId(envs({ active_id: undefined }))).toBe(ENV_A)
    expect(environmentGate(ENV_A, envs({ active_id: undefined }))).toEqual({ kind: 'ok' })
    expect(environmentGate(ENV_A, envs({ active_id: undefined, active: 'Unlisted' })).kind).toBe('other')
  })
})

describe('the model answer', () => {
  it('classifies the failures', () => {
    expect(classifyModelFailure(409, 'no_active_environment')).toBe('no_environment')
    expect(classifyModelFailure(409, 'job_not_done')).toBe('error')
    expect(classifyModelFailure(409, undefined)).toBe('error')
    expect(classifyModelFailure(403, 'shared_permission_denied')).toBe('denied')
    expect(classifyModelFailure(403, undefined)).toBe('error')
    expect(classifyModelFailure(404, 'no_scan')).toBe('no_scan')
    expect(classifyModelFailure(500, undefined)).toBe('error')
  })
  it('compares the 200\'s environment with the link, failing closed when it is missing', () => {
    expect(modelMatchesLink({ environment_id: ENV_A }, ENV_A)).toBe(true)
    expect(modelMatchesLink({ environment_id: ENV_B }, ENV_A)).toBe(false)
    expect(modelMatchesLink({}, ENV_A)).toBe(false)
  })
})

describe('resolvePage', () => {
  const G = [{ id: 'g1', name: 'One' }]
  const mk = (gid: string, id: string) => policy(`p-${gid}`, `P ${gid}`, [{ id: gid, name: gid }], [rule('R', 'Servers', [resolved(id, `host ${id}`, 'individual_server') as ResolvedRow])])
  const policies = [mk('g1', 's1'), mk('g1', 's2'), mk('g2', 's9')]
  const mine = aggregateResources(rulesGrantedToGroupIds(policies, new Set(['g1'])))
  const all = () => aggregateResources(rulesGrantedToGroupIds(policies, new Set(['g1', 'g2'])))
  const model = { users: [{ id: 'u1' }] } as never

  it('finds the page and its position', () => {
    const r = resolvePage(model, 'u1', 'srv-s2', mine, all)
    expect(r.kind).toBe('page')
    if (r.kind === 'page') expect(r.resources[r.index].name).toBe('host s2')
    expect(G).toHaveLength(1)
  })
  it('tells person gone, resource gone and no access apart', () => {
    expect(resolvePage(model, 'u9', 'srv-s1', mine, all).kind).toBe('person_gone')
    expect(resolvePage(model, 'u1', 'srv-zzz', mine, all).kind).toBe('resource_gone')
    expect(resolvePage(model, 'u1', 'srv-s9', mine, all).kind).toBe('no_access')
  })
  it('asks for all resources only on a miss', () => {
    let calls = 0
    resolvePage(model, 'u1', 'srv-s1', mine, () => { calls += 1; return [] })
    expect(calls).toBe(0)
  })
  it('says ambiguous when two resources share the ref', () => {
    expect(resolvePage(model, 'u1', 'srv-s1', [...mine, ...mine], all).kind).toBe('ambiguous')
  })
})
