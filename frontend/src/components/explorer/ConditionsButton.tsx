import { useId, useState } from 'react'
import type { ConditionVerdict } from '../../utils/conditionVerdict'

/** A row's conditions as ONE button (one tab stop): dim text plus the warning chip, and a tooltip that stays while it is hovered or focused,
 * closes with Esc and is linked by aria-describedby. It explains; it never selects the row. */
export function ConditionsButton({ verdict, name }: { verdict: ConditionVerdict; name: string }) {
  const [open, setOpen] = useState(false)
  const tipId = useId()
  if (verdict.activeWays === 0) return null
  const chips = verdict.chips.filter(c => c.kind !== 'risk' && c.kind !== 'varies')
  const text = chips.map(c => c.text).join(' · ') || 'No condition listed'
  const risk = verdict.chips.find(c => c.kind === 'risk')
  const varies = verdict.chips.find(c => c.kind === 'varies')
  const tip = [verdict.line, ...verdict.chips.map(c => c.title)].filter(Boolean).join(' ')
  return (
    <span className="xp-cond" onMouseEnter={() => setOpen(true)} onMouseLeave={() => setOpen(false)}>
      <button type="button" className="xp-cond-btn" aria-describedby={open ? tipId : undefined} aria-label={`Conditions for ${name}: ${risk ? 'No MFA or approval. ' : ''}${verdict.line}`}
        onFocus={() => setOpen(true)} onBlur={() => setOpen(false)} onKeyDown={e => { if (e.key === 'Escape' && open) { e.stopPropagation(); setOpen(false) } }}>
        <span className="xp-cond-text">{text}</span>
        {varies && <span className="xp-tag">{varies.text}</span>}
        {risk && <span className="xp-tag xp-tag-warn"><span aria-hidden="true">⚠ </span>{risk.text}</span>}
      </button>
      {open && <span id={tipId} role="tooltip" className="xp-tip">{tip}</span>}
    </span>
  )
}
