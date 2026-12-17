import { describe, expect, it } from 'vitest'
import { parseRoute, routeToHash, sameRoute, type RouteVocabulary } from './route'

const vocab: RouteVocabulary = { tabs: ['reports', 'access'], reportsSubTabs: ['browse'], accessSubTabs: ['map', 'users', 'groups'] }
const U = '0f6d3c1e-5a7b-4c88-9d21-3b6a8e4f1c02'
const E = '7c1b2e90-33aa-4f5d-8a61-0d2f9b7c4e11'

describe('the person and resource routes', () => {
  it('round-trips a person and a resource link', () => {
    for (const h of [`#/access/users/${U}`, `#/access/users/${U}/resource/srv-abc123?env=${E}`]) {
      const r = parseRoute(h, vocab)
      expect(r.accessSubTab).toBe('users')
      expect(routeToHash(r, vocab)).toBe(h)
    }
    expect(parseRoute(`#/access/users/${U}/resource/sva-s1-0a1b2c3d?env=${E}`, vocab).usersRoute).toEqual({ userId: U, resourceRef: 'sva-s1-0a1b2c3d', env: E })
  })

  it('falls back to the person list when the link has no environment', () => {
    expect(parseRoute(`#/access/users/${U}/resource/srv-abc123`, vocab).usersRoute).toEqual({ userId: U, resourceRef: null, env: null })
    expect(parseRoute(`#/access/users/${U}/resource/srv-abc123?env=`, vocab).usersRoute?.resourceRef).toBeNull()
  })

  it('drops malformed ids and never lets them into the hash', () => {
    expect(parseRoute('#/access/users/%3Cscript%3E', vocab).usersRoute).toBeUndefined()
    expect(parseRoute(`#/access/users/${U}/resource/${'a'.repeat(161)}?env=${E}`, vocab).usersRoute?.resourceRef).toBeNull()
    expect(parseRoute(`#/access/users/${U}/resource/a%2Fb?env=${E}`, vocab).usersRoute?.resourceRef).toBeNull()
    expect(parseRoute(`#/access/users/${U}/resource/srv-1?env=a%20b`, vocab).usersRoute?.resourceRef).toBeNull()
    const hash = routeToHash(parseRoute(`#/access/users/${U}/resource/srv-1?env=${E}&name=Someone`, vocab), vocab)
    expect(hash).not.toMatch(/name|Someone/)
  })

  it('keeps the status chips with a person, in either order, and drops them from a resource page', () => {
    const h = `#/access/users/${U}?status=privileged,service`
    const r = parseRoute(h, vocab)
    expect(r.usersRoute?.userId).toBe(U)
    expect(r.statuses).toEqual(['privileged', 'service'])
    expect(routeToHash(r, vocab)).toBe(h)
    // chips chosen first, then a person (the way useHashRoute.navigate builds it)
    const a = { ...parseRoute('#/access/users?status=privileged', vocab) }
    a.usersRoute = { userId: U, resourceRef: null, env: null }
    expect(routeToHash(a, vocab)).toBe(`#/access/users/${U}?status=privileged`)
    // a person first, then a chip
    const b = { ...parseRoute(`#/access/users/${U}`, vocab), statuses: ['service'] }
    expect(routeToHash(b, vocab)).toBe(`#/access/users/${U}?status=service`)
    expect(parseRoute(routeToHash(b, vocab), vocab).statuses).toEqual(['service'])
    // the resource page holds no chips
    const page = { ...parseRoute(`#/access/users/${U}/resource/srv-1?env=${E}`, vocab), statuses: ['service'] }
    expect(routeToHash(page, vocab)).toBe(`#/access/users/${U}/resource/srv-1?env=${E}`)
  })

  it('treats the plain users list and the status chips as before', () => {
    expect(parseRoute('#/access/users?status=privileged', vocab).usersRoute).toBeUndefined()
    expect(routeToHash(parseRoute('#/access/users?status=privileged', vocab), vocab)).toBe('#/access/users?status=privileged')
  })

  it('compares routes by person, ref and environment', () => {
    const a = parseRoute(`#/access/users/${U}/resource/srv-1?env=${E}`, vocab)
    expect(sameRoute(a, parseRoute(`#/access/users/${U}/resource/srv-1?env=${E}`, vocab))).toBe(true)
    expect(sameRoute(a, parseRoute(`#/access/users/${U}`, vocab))).toBe(false)
  })
})
