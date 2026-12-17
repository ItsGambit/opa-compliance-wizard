import { useId } from 'react'
import type { ConditionVerdict } from '../../utils/conditionVerdict'

/** The one sentence about a resource's conditions, then the chips that say more than the sentence: "Varies by way in" and the risk chip, each with its
 * explanation written out beside it (visible text, linked to the chip), not only in a tooltip. The conditions every active way in lists are in the
 * sentence, so they are not repeated as chips. */
export function VerdictLine({ verdict }: { verdict: ConditionVerdict }) {
  const id = useId()
  if (verdict.activeWays === 0) return <p className="xp-verdict xp-mute">No active way in: every policy behind this resource is inactive.</p>
  const flags = verdict.chips.filter(c => c.kind === 'varies' || c.kind === 'risk')
  return (
    <div className="xp-verdict">
      <p>{verdict.line}</p>
      {flags.length > 0 && (
        <div>{flags.map(c => <span key={c.kind} className={`xp-tag${c.kind === 'risk' ? ' xp-tag-warn' : ''}`} aria-describedby={`${id}-${c.kind}`}>{c.kind === 'risk' && <span aria-hidden="true">⚠ </span>}{c.text}</span>)}</div>
      )}
      {flags.map(c => <p key={c.kind} id={`${id}-${c.kind}`} className="xp-verdict-why">{c.title}</p>)}
      <p className="xp-mute">Shown as the policies list them. The scan does not say whether several conditions on one rule all apply.</p>
    </div>
  )
}
