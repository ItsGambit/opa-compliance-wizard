/** FE-07 / UI-05: query defaults and the environment-scope reset. */
import { describe, expect, it } from 'vitest'
import { ApiError, SessionExpiredError } from './client'
import { busyRetryDelay, createQueryClient, invalidateArchiveQueries, isBusy, removeEnvironmentScopedQueries, shouldRetry, shouldRetryBusy } from './queryClient'

describe('shouldRetry', () => {
  it('never retries a 4xx that cannot succeed', () => {
    for (const status of [400, 403, 404, 409]) expect(shouldRetry(0, new ApiError('x', status))).toBe(false)
  })
  it('retries 5xx and network failures at most twice', () => {
    expect(shouldRetry(0, new ApiError('x', 502))).toBe(true)
    expect(shouldRetry(1, new TypeError('Failed to fetch'))).toBe(true)
    expect(shouldRetry(2, new ApiError('x', 502))).toBe(false)
  })
  it('never retries an expired session or a 501', () => {
    expect(shouldRetry(0, new SessionExpiredError())).toBe(false)
    expect(shouldRetry(0, new ApiError('x', 501))).toBe(false)
  })
})

describe('shouldRetryBusy (5.71.0 review R2, N2)', () => {
  it('retries a 429 three times, after about 1, 2 and 4 seconds, and then stops', () => {
    const busy = new ApiError('busy', 429)
    expect(isBusy(busy)).toBe(true)
    expect([0, 1, 2, 3].map(n => shouldRetryBusy(n, busy))).toEqual([true, true, true, false])
    expect([0, 1, 2].map(busyRetryDelay)).toEqual([1000, 2000, 4000])
  })
  it('keeps the app default for everything else', () => {
    expect(shouldRetryBusy(0, new ApiError('x', 404))).toBe(false)
    expect(shouldRetryBusy(0, new ApiError('x', 502))).toBe(true)
    expect(shouldRetryBusy(2, new ApiError('x', 502))).toBe(false)
  })
})

describe('createQueryClient', () => {
  it('turns window-focus refetching off by default', () => {
    expect(createQueryClient().getDefaultOptions().queries?.refetchOnWindowFocus).toBe(false)
  })
})

describe('removeEnvironmentScopedQueries', () => {
  it('drops tenant data but keeps identity, version, banner and the environment list', () => {
    const qc = createQueryClient()
    for (const key of ['whoami', 'version', 'banner', 'environments', 'groups', 'report', 'secrets_access_report', 'user_resource_access']) {
      qc.setQueryData([key], { x: 1 })
    }
    removeEnvironmentScopedQueries(qc)
    const left = qc.getQueryCache().getAll().map(q => q.queryKey[0]).sort()
    expect(left).toEqual(['banner', 'environments', 'version', 'whoami'])
  })
})

describe('invalidateArchiveQueries (5.66.0)', () => {
  it('reloads the stored reads when a sync or refresh finishes: the service accounts report, last accessed and the AD rules', () => {
    const qc = createQueryClient()
    const keys: string[] = []
    qc.invalidateQueries = (async (filters: { queryKey?: unknown[] }) => { keys.push(String(filters.queryKey?.[0])) }) as never
    invalidateArchiveQueries(qc)
    expect(keys).toEqual(expect.arrayContaining(['service_accounts_report', 'user_resource_access', 'ad_connection_discovery_config']))
  })
})
