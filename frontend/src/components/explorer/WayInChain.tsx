import type { ReactNode } from 'react'
import { describeCondition } from '../../utils/policy'
import type { Way } from '../../utils/accessResources'
import type { NamedRef } from '../../types'
import { StatusBadge } from '../StatusBadge'

interface Props {
  person: string
  way: Way
  /** An inline action per granting group (Remove from group, add-on only). */
  renderGroupAction?: (group: NamedRef) => ReactNode
  /** Resources the rule also covers that this view does not list. */
  othersCount?: number
  /** Heading level of "Conditions on this way in": one below the heading above it (4 in the details, 3 on the page). */
  headingLevel?: 3 | 4
}

/** One way in, as a chain: Person → Group → Policy (resource group) → Rule, then the label line and the conditions as the rule lists them. */
export function WayInChain({ person, way, renderGroupAction, othersCount = 0, headingLevel = 4 }: Props) {
  const H = headingLevel === 3 ? 'h3' : 'h4'
  const rg = way.policyResourceGroup ? `resource group ${way.policyResourceGroup}` : 'no resource group'
  return (
    <div className="xp-way" data-inactive={way.active ? undefined : 'true'}>
      <ol className="xp-chain" aria-label="How access comes about">
        <li><span className="xp-chain-k">Person</span> {person}</li>
        <li><span className="xp-chain-k">Group</span> {way.groups.length ? way.groups.map((g, i) => <span key={g.id}>{i > 0 && ', '}<strong>{g.name}</strong>{renderGroupAction && <span className="xp-way-act">{renderGroupAction(g)}</span>}</span>) : 'none'}</li>
        <li><span className="xp-chain-k">Policy</span> {way.policy.name} ({rg}){!way.active && <> <StatusBadge label="Not in effect" variant="neutral" /> the policy is inactive</>}</li>
        <li><span className="xp-chain-k">Rule</span> {way.rule.name}</li>
      </ol>
      {way.labelScope && <p className="xp-mute">This rule matches by label across every enrolled server in the team, not only this policy's resource group.</p>}
      <H className="xp-way-h">Conditions on this way in</H>
      {way.rule.conditions.length > 0 ? <ul>{way.rule.conditions.map((c, i) => <li key={i}>{describeCondition(c)}</li>)}</ul> : <p className="xp-mute">None listed.</p>}
      {othersCount > 0 && <p className="xp-mute">This rule also covers {othersCount} other resource{othersCount === 1 ? '' : 's'} not listed in this view.</p>}
    </div>
  )
}
