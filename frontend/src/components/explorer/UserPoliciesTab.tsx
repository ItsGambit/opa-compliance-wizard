import { useMemo, useState } from 'react'
import type { AccessModel, AccessUser } from '../../types'
import { aggregateResources, countLabel, sectionsByType, tally } from '../../utils/accessResources'
import { describeCondition, isPolicyActive, type GrantedRule } from '../../utils/policy'
import { countWithOthers } from '../../utils/ruleResources'
import { StatusBadge } from '../StatusBadge'

interface Props {
  user: AccessUser
  model: AccessModel
  grants: GrantedRule[]
  groupIds: Set<string>
}

/** "Gives access to" for one policy: counts by type after the person filter, e.g. "1 AD account, 7 servers (+1 not named)". */
function givesAccessTo(grants: GrantedRule[], groupIds: Set<string>, personId: string): string {
  const resources = aggregateResources(grants, { groupsFor: p => p.principals.user_groups.filter(g => groupIds.has(g.id)), personId })
  const parts = sectionsByType(resources).map(s => {
    const t = tally(s.resources)
    return countWithOthers(t.named, countLabel(s.title, t.named), t.notNamed, t.standing)
  })
  return parts.length ? parts.join(', ') : 'Nothing in the latest scan'
}

/** The Policies tab of one person: every policy that reaches them through their groups, with the group, the conditions on its rules and what it
 * gives access to. Policies that are switched off are hidden behind "Show <n> inactive" and marked Not in effect when shown. */
export function UserPoliciesTab({ user, grants, groupIds }: Props) {
  const [showInactive, setShowInactive] = useState(false)
  const rows = useMemo(() => {
    const byPolicy = new Map<string, { policy: GrantedRule['policy']; rules: GrantedRule[] }>()
    for (const g of grants) {
      const row = byPolicy.get(g.policy.id) ?? { policy: g.policy, rules: [] }
      row.rules.push(g)
      byPolicy.set(g.policy.id, row)
    }
    // "Gives access to" is worked out once per policy here, not on every render (a large policy set or a re-render would redo it for every row)
    return [...byPolicy.values()].map(r => ({ ...r, gives: givesAccessTo(r.rules, groupIds, user.id) }))
  }, [grants, groupIds, user.id])
  const active = rows.filter(r => isPolicyActive(r.policy))
  const inactive = rows.filter(r => !isPolicyActive(r.policy))
  const shown = showInactive ? [...active, ...inactive] : active
  return (
    <section aria-label="Policies">
      <p className="xp-note">{rows.length} polic{rows.length === 1 ? 'y' : 'ies'}, {active.length} in effect</p>
      {rows.length === 0 && <p className="xp-note">No policy in the stored scan grants access to this person's groups.</p>}
      {shown.length > 0 && (
        <div className="xp-ptable-wrap" role="region" aria-label="Policies table, scrolls sideways" tabIndex={0}><table className="xp-ptable">
          <thead><tr>{['Policy', 'Via group', 'Conditions', 'Gives access to'].map(h => <th key={h} scope="col">{h}</th>)}</tr></thead>
          <tbody>
            {shown.map(r => {
              const conditions = [...new Set(r.rules.flatMap(g => g.rule.conditions.map(describeCondition)))]
              const on = isPolicyActive(r.policy)
              return (
                <tr key={r.policy.id} data-hatched={on ? undefined : 'true'}>
                  <th scope="row">{r.policy.name}{!on && <> <StatusBadge label="Not in effect" variant="neutral" /></>}</th>
                  <td>{r.policy.principals.user_groups.filter(g => groupIds.has(g.id)).map(g => g.name).join(', ')}</td>
                  <td>{conditions.length ? conditions.join(' · ') : 'None listed'}</td>
                  <td>{r.gives}</td>
                </tr>
              )
            })}
          </tbody>
        </table></div>
      )}
      {inactive.length > 0 && <button type="button" className="btn-secondary" aria-expanded={showInactive} onClick={() => setShowInactive(v => !v)}>{showInactive ? 'Hide inactive' : `Show ${inactive.length} inactive`}</button>}
      <p className="xp-note">Counts come from the stored OPA scan.</p>
    </section>
  )
}
