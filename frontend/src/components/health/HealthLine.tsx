import { useSystemHealth } from '../../api/hooks'
import { StatusWord } from '../ui/StatusWord'

/** The one-line version of System health on the Overview, for administrators (spec 7.1): "System health: Warning (2 items). Open".
 * Quiet when everything is fine and when it cannot be read: the page itself says why. */
export function HealthLine() {
  const { data: health } = useSystemHealth()
  if (!health || health.overall === 'ok' || health.overall === 'off') return null
  const n = (health.warning_count ?? 0) + (health.critical_count ?? 0)
  return (
    <p className="m-0 flex flex-wrap items-center gap-2 text-sm text-text-dim">
      <span className="font-semibold text-text">System health:</span>
      <StatusWord state={health.overall} />
      {n > 0 && <span>({n} {n === 1 ? 'item' : 'items'})</span>}
      <a href="#/health" className="text-accent-text underline">Open</a>
    </p>
  )
}
