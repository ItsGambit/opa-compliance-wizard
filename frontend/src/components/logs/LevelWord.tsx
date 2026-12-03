import { Bug, CircleAlert, Info, OctagonAlert, TriangleAlert } from 'lucide-react'
import type { LogLevel } from '../../types/observability'
import { LEVEL_LABEL, labelFor } from '../../utils/obsLabels'

const ICON = { DEBUG: Bug, INFO: Info, WARN: TriangleAlert, ERROR: CircleAlert, CRITICAL: OctagonAlert } as const
const TONE = { DEBUG: 'text-text-faint', INFO: 'text-text-dim', WARN: 'text-warn', ERROR: 'text-loss', CRITICAL: 'text-loss' } as const

/** A log level as an icon plus its word (spec 6.3): colour is never the only signal. */
export function LevelWord({ level }: { level: LogLevel }) {
  const own = (m: Record<string, unknown>) => (Object.prototype.hasOwnProperty.call(m, level) ? m[level] : undefined)
  const Icon = (own(ICON) as typeof Info | undefined) ?? Info
  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap text-[0.8125rem] font-medium ${(own(TONE) as string | undefined) ?? 'text-text-dim'}`}>
      <Icon size={14} aria-hidden="true" className="shrink-0" />
      {labelFor(LEVEL_LABEL, level)}
    </span>
  )
}
