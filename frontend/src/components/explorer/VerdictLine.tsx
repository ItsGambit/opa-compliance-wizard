import type { ConditionVerdict } from '../../utils/conditionVerdict'

/** The one sentence about a resource's conditions, then its chips. Only ways in through an active policy count; the caveat says what the scan
 * does not say. */
export function VerdictLine({ verdict }: { verdict: ConditionVerdict }) {
  if (verdict.activeWays === 0) return <p className="xp-verdict xp-mute">No active way in: every policy behind this resource is inactive.</p>
  return (
    <div className="xp-verdict">
      <p>{verdict.line}</p>
      {verdict.chips.length > 0 && (
        <div>{verdict.chips.map(c => <span key={c.kind + c.text} className={`xp-tag${c.kind === 'risk' ? ' xp-tag-warn' : ''}`} title={c.title}>{c.kind === 'risk' && <span aria-hidden="true">⚠ </span>}{c.text}</span>)}</div>
      )}
      <p className="xp-mute">Shown as the policies list them. The scan does not say whether several conditions on one rule all apply.</p>
    </div>
  )
}
