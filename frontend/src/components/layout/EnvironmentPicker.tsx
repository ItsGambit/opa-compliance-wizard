import { skipToken, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { activateEnvironment } from '../../api/client'
import { useEnvironments, useSyncStatus } from '../../api/hooks'
import { useRefreshStatus } from '../../hooks/useRefresh'
import { toast } from '../../hooks/useToast'
import { isActiveRow, isAddressable } from '../../utils/environmentRows'
import type { Overview } from '../../types'
import { latestRefresh, scanFreshness } from '../../utils/refresh'
import { ActionMenu, type ActionMenuItem } from '../ActionMenu'

type Health = 'ok' | 'warn' | 'none' | 'hidden'

const HEALTH_WORD: Record<Exclude<Health, 'hidden'>, string> = { ok: 'healthy', warn: 'needs attention', none: 'not refreshed yet' }
const HEALTH_DOT: Record<Exclude<Health, 'hidden'>, string> = { ok: 'bg-win', warn: 'bg-warn', none: 'bg-text-faint' }

/** The environment in use, with its health dot, as a menu in the top bar. It reads only the short environment list (no hosts, team names or
 * key ids: those stay behind the Settings unlock) and the refresh status; it never calls /api/settings/environments. */
export function EnvironmentPicker({ onManage }: { onManage: () => void }) {
  const { data } = useEnvironments()
  const queryClient = useQueryClient()
  const active = data?.active ?? undefined
  const refresh = useRefreshStatus(active)
  const sync = useSyncStatus(active)
  // The stored OPA scan's age, read from the Overview the page already loaded (this only watches the cache; it never makes a request).
  const cachedOverview = useQuery<Overview>({ queryKey: ['overview', active, null, null], queryFn: skipToken })

  const activate = useMutation({
    // By name plus the row id, so the server refuses instead of activating a different same-named environment (UI-07).
    mutationFn: (e: { name: string; id: string }) => activateEnvironment(e.name, e.id),
    onSuccess: resp => {
      toast({ title: `Switched to '${resp.active}'`, variant: 'success' })
      void queryClient.invalidateQueries({ queryKey: ['environments'] })
      void queryClient.invalidateQueries({ queryKey: ['settings_environments'] })
    },
    onError: (err: Error) => {
      toast({ title: 'Could not activate', description: err.message, variant: 'error' })
      void queryClient.invalidateQueries({ queryKey: ['environments'] })
    },
  })

  if (!data) return null

  // 403 or any refusal of the status route: no dot, just the name.
  let health: Health = 'hidden'
  if (!refresh.isError && refresh.data) {
    const latest = latestRefresh(refresh.data, sync.data?.sync_state?.last_refresh)
    const scan = scanFreshness(cachedOverview.data?.sources?.opa_model?.built_at, Date.now())
    health = !latest ? 'none' : latest.failing.length === 0 && scan !== 'stale' && scan !== 'very_stale' ? 'ok' : 'warn'
  }

  const items: ActionMenuItem[] = data.environments.filter(isAddressable).map(env => {
    const isActive = isActiveRow(env, data)
    return {
      key: env.id,
      label: isActive ? env.name : `Activate ${env.name}`,
      kind: 'radio' as const,
      checked: isActive,
      onSelect: () => { if (!isActive) activate.mutate({ name: env.name, id: env.id }) },
    }
  })
  items.push({ key: '__manage', label: 'Manage environments…', separated: items.length > 0, onSelect: onManage })

  const name = data.active ?? 'No environment'
  return (
    <ActionMenu
      label={name}
      menuLabel="Environments"
      align="left"
      buttonLabel={`Environment: ${name}${health === 'hidden' ? '' : `, ${HEALTH_WORD[health]}`}`}
      buttonClassName="btn-secondary max-w-[14rem]"
      buttonContent={
        <>
          {health !== 'hidden' && <span aria-hidden="true" className={`h-2 w-2 shrink-0 rounded-full ${HEALTH_DOT[health]}`} />}
          <span className="truncate">{name}</span>
          {health !== 'hidden' && <span className="sr-only">{HEALTH_WORD[health]}</span>}
        </>
      }
      items={items}
    />
  )
}
