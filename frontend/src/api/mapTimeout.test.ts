import { afterEach, describe, expect, it, vi } from 'vitest'
import { MAP_TIMEOUT_MS, MAP_TIMEOUT_TEXT, fetchMapExpand } from './client'

describe('map requests have a time limit (5.64.0)', () => {
  afterEach(() => { vi.unstubAllGlobals(); vi.restoreAllMocks() })

  it('sends a signal that ends the request, so a hung request cannot keep "Opening the map…" up', async () => {
    const seen: number[] = []
    // the signal fires at once, as it would after MAP_TIMEOUT_MS
    vi.spyOn(AbortSignal, 'timeout').mockImplementation(ms => { seen.push(ms); const c = new AbortController(); c.abort(new DOMException('timed out', 'TimeoutError')); return c.signal })
    const fetchMock = vi.fn(async (_p: string, init?: RequestInit) => new Promise<Response>((_res, rej) => {
      init?.signal?.addEventListener('abort', () => rej(init.signal!.reason))
      if (init?.signal?.aborted) rej(init.signal.reason)
    }))
    vi.stubGlobal('fetch', fetchMock)
    await expect(fetchMapExpand('prod-example', { node: 'resource:r', dir: 'in' })).rejects.toThrow(MAP_TIMEOUT_TEXT)
    expect(seen).toEqual([MAP_TIMEOUT_MS])
    expect(fetchMock.mock.calls[0][1]?.signal).toBeTruthy()
  })

  it('leaves other errors as they are', async () => {
    vi.stubGlobal('fetch', vi.fn(async () => { throw new TypeError('network down') }))
    await expect(fetchMapExpand('prod-example', { node: 'resource:r', dir: 'in' })).rejects.toThrow('network down')
  })
})
