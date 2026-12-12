import { renderHook } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import type { ReactNode } from 'react'
import { describe, expect, it, vi } from 'vitest'
import { useChangeHistoryRefresh } from './useChangeHistoryRefresh'

let status = 'idle'
vi.mock('./useRefresh', () => ({ useRefreshStatus: () => ({ data: { status } }) }))

describe('useChangeHistoryRefresh', () => {
  it('asks the lists again when a read goes from running to finished, and not before', () => {
    const qc = new QueryClient()
    const spy = vi.spyOn(qc, 'invalidateQueries')
    const wrapper = ({ children }: { children: ReactNode }) => <QueryClientProvider client={qc}>{children}</QueryClientProvider>
    status = 'idle'
    const { rerender } = renderHook(() => useChangeHistoryRefresh('dev'), { wrapper })
    expect(spy).not.toHaveBeenCalled()
    status = 'running'; rerender()
    expect(spy).not.toHaveBeenCalled()                                         // started: nothing to reload yet
    status = 'done'; rerender()
    expect(spy.mock.calls.map(c => (c[0] as { queryKey: string[] }).queryKey[0]).sort()).toEqual(['change_history', 'change_history_object', 'change_history_status'])
  })
})
