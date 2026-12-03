import { CircleCheck, CircleQuestionMark, Minus, OctagonAlert, TriangleAlert } from 'lucide-react'
import type { HealthState } from '../../types/observability'
import { STATUS_WORDS } from '../../types/observability'
import { Badge } from './Badge'
import { STATE_TONE } from '../../utils/obsLabels'

const ICONS = { ok: CircleCheck, warning: TriangleAlert, critical: OctagonAlert, unknown: CircleQuestionMark, off: Minus } as const

/** One of the five System health words with its own icon (tick, triangle, octagon, question, dash). Never colour alone (spec 7.1): the
 * word is always text, and each state has its own shape. The icon is decorative; the word carries the meaning for assistive technology. */
export function StatusWord({ state }: { state: HealthState }) {
  const Icon = ICONS[state]
  return (
    <Badge tone={STATE_TONE[state]}>
      <Icon size={14} aria-hidden="true" className="shrink-0" />
      {STATUS_WORDS[state]}
    </Badge>
  )
}
