import { Bug, CircleAlert, Info, OctagonAlert, TriangleAlert } from 'lucide-react'
import type { LogLevel } from '../../types/observability'
import { LEVEL_LABEL } from '../../utils/obsLabels'

const ICON = { DEBUG: Bug, INFO: Info, WARN: TriangleAlert, ERROR: CircleAlert, CRITICAL: OctagonAlert } as const
const TONE = { DEBUG: 'text-text-faint', INFO: 'text-text-dim', WARN: 'text-warn', ERROR: 'text-loss', CRITICAL: 'text-loss' } as const

/** A log level as an icon plus its word (spec 6.3): colour is never the only signal. */
export function LevelWord({ level }: { level: LogLevel }) {
  const Icon = ICON[level] ?? Info
  return (
    <span className={`inline-flex items-center gap-1.5 whitespace-nowrap text-[0.8125rem] font-medium ${TONE[level] ?? 'text-text-dim'}`}>
      <Icon size={14} aria-hidden="true" className="shrink-0" />
      {LEVEL_LABEL[level] ?? level}
    </span>
  )
}
