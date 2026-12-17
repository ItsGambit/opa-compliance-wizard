import { describe, expect, it } from 'vitest'
import { notNamed, policy, resolved, rule } from '../test/accessFixtures'
import { aggregateResources, fnvHex } from './accessResources'
import { rulesGrantedToGroupIds } from './policy'
import { findByRef, resourceRefOf, resourceUsesShortCode } from './resourceRef'
import type { ResolvedRow } from '../types'

const G = [{ id: 'g1', name: 'Group One' }]
function rows(res: unknown[]) {
  const p = policy('pol1', 'Policy', G, [rule('R', 'Servers', res as ResolvedRow[])])
  return aggregateResources(rulesGrantedToGroupIds([p], new Set(['g1'])))
}

describe('resourceRef', () => {
  it('uses a short code and the id, never a name', () => {
    const all = rows([resolved('s1', 'host-secret-name', 'individual_server'), resolved('k1', 'a secret', 'secret'), resolved('f1', 'a folder', 'secret_folder')])
    const refs = all.map(resourceRefOf)
    expect(refs).toEqual(expect.arrayContaining(['srv-s1', 'sec-k1', 'fld-f1']))
    for (const r of refs) expect(r).not.toMatch(/host|secret-name|folder/)
  })

  it('builds the server account ref from the server id and a hash of the account name', () => {
    const all = rows([{ ...resolved('s1-root', 'root on host', 'individual_server_account'), server_id: 's1', account_name: 'root' }])
    expect(resourceRefOf(all[0])).toBe(`sva-s1-${fnvHex('root')}`)
    expect(resourceUsesShortCode(all[0])).toBe(true)
    expect(resourceUsesShortCode(rows([resolved('s2', 'x', 'individual_server')])[0])).toBe(false)
  })

  it('gives a shared account without a plain id a code computed from its name, and relationship kinds an r prefix', () => {
    const shared = rows([{ ...resolved('not a plain id!', 'shared one', 'individual_active_directory_account'), account_name: 'svc-ops' }])
    expect(resourceRefOf(shared[0])).toBe(`ada-shared-${fnvHex('svc-ops')}`)
    expect(resourceRefOf(rows([resolved('k2', 'x', 'relationship_assignment:secret')])[0])).toBe('rsec-k2')
  })

  it('gives no ref to a Not-named row', () => {
    const p = policy('pol1', 'Policy', G, [rule('R', 'Servers', [notNamed('Servers labelled env = prod')])])
    const all = aggregateResources(rulesGrantedToGroupIds([p], new Set(['g1'])))
    expect(resourceRefOf(all[0])).toBeNull()
  })

  it('finds one resource, none, or says ambiguous', () => {
    const all = rows([resolved('s1', 'a', 'individual_server'), resolved('s2', 'b', 'individual_server')])
    expect(findByRef(all, 'srv-s2')).toMatchObject({ status: 'found' })
    expect(findByRef(all, 'srv-nope')).toEqual({ status: 'none' })
    expect(findByRef([...all, ...all], 'srv-s1')).toEqual({ status: 'ambiguous' })
  })
})
