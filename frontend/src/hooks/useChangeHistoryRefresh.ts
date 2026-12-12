import { useEffect, useRef } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { useRefreshStatus } from './useRefresh'

/** When a refresh (started here or anywhere) goes from running to finished, the Change history lists are asked again: "Read Okta now" must not leave the
 * page showing the state from before the read. */
export function useChangeHistoryRefresh(environment: string | undefined) {
  const status = useRefreshStatus(environment).data?.status
  const qc = useQueryClient()
  const prev = useRef<string | undefined>(undefined)
  useEffect(() => {
    if (prev.current === 'running' && status && status !== 'running') {
      for (const key of ['change_history', 'change_history_object', 'change_history_status']) void qc.invalidateQueries({ queryKey: [key] })
    }
    prev.current = status
  }, [status, qc])
}
