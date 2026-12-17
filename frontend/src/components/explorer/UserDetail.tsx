import { useMemo, type ReactNode } from 'react'
import type { AccessModel, AccessUser } from '../../types'
import { isPolicyActive, type GrantedRule } from '../../utils/policy'
import { formatDateTime } from '../../utils/format'
import { StatusBadge } from '../StatusBadge'

interface Props {
  user: AccessUser
  model: AccessModel
  grants: GrantedRule[]
  groupIds: Set<string>
  /** The Okta lifecycle read (cross-check C1) for this person, if a lookup was run. */
  okta?: { state: string | null; flag: 'inactive' | 'absent' | 'unknown' | null; capturedAt: string | null }
  /** Named resources the person can reach (the same rows the list shows); null while they are not known. */
  namedResources: number | null
  /** One control per group in the Groups disclosure (Remove, add-on only). */
  renderGroupAction?: (group: { id: string; name: string }) => ReactNode
  /** The person-level export buttons. */
  actions?: ReactNode
}

/** The one-person header (5.70.0): name and badges, one counts line, and a Groups disclosure. The policy table moved to the Policies tab.
 * What could not be read is said in words ("Groups not read"), never as a 0. */
export function UserDetail({ user, model, grants, groupIds, okta, namedResources, renderGroupAction, actions }: Props) {
  const isService = user.user_type === 'service'
  const policies = useMemo(() => {
    const byId = new Map<string, boolean>()
    for (const { policy } of grants) byId.set(policy.id, isPolicyActive(policy))
    return { total: byId.size, inEffect: [...byId.values()].filter(Boolean).length }
  }, [grants])
  const powerful = useMemo(() => {
    const roles = new Set<string>()
    for (const g of model.groups) if (groupIds.has(g.id)) for (const r of g.roles ?? []) if (/admin$/.test(r)) roles.add(r)
    return [...roles][0]
  }, [model.groups, groupIds])
  const oktaBadge = okta && okta.state ? `Okta: ${okta.state.toLowerCase()}${okta.capturedAt ? ` · read ${formatDateTime(okta.capturedAt)}` : ''}` : null
  const groupsRead = !user.groups_error
  const n = user.groups.length
  const counts = !groupsRead
    ? ['Groups not read', 'Policies unknown', 'Resources unknown']
    : [`${n} group${n === 1 ? '' : 's'}`, `${policies.total} polic${policies.total === 1 ? 'y' : 'ies'} (${policies.inEffect} in effect)`,
      namedResources === null ? 'Resources unknown' : `${namedResources} named resource${namedResources === 1 ? '' : 's'}`]
  return (
    <section className="card p-4 flex flex-col gap-2" aria-label="Selected user">
      <div className="flex justify-between items-start gap-3 flex-wrap">
        <div className="min-w-0">
          <h2 className="text-base font-semibold text-text flex items-center gap-2 flex-wrap m-0">
            {user.details?.full_name || user.name}
            {powerful && <StatusBadge label={`${powerful} via group`} variant="exists" />}
            {isService && <StatusBadge label="Service account" variant="warn" />}
            {oktaBadge && <StatusBadge label={oktaBadge} variant={okta?.flag === 'inactive' || okta?.flag === 'absent' ? 'warn' : 'active'} />}
          </h2>
          <p className="text-xs text-muted mt-1 mb-0">{[user.details?.email, isService ? 'service user · API key' : user.user_type ?? 'human'].filter(Boolean).join(' · ')}</p>
        </div>
        {actions}
      </div>
      <p className="text-sm text-text m-0" data-testid="user-counts">{counts.join(', ')}</p>
      {groupsRead && n > 0 && (
        <details className="xp-more">
          <summary>Groups ({n})</summary>
          <ul className="xp-namelist">
            {user.groups.map(g => <li key={g.id}><span>{g.name}</span>{renderGroupAction?.(g)}</li>)}
          </ul>
        </details>
      )}
      {okta?.flag && okta.flag !== 'unknown' && (
        <p className="text-xs text-warn m-0" role="status">
          {okta.flag === 'inactive' ? "Okta: this person's Okta user is deprovisioned or suspended, yet they are still an OPA principal. A candidate for review." : 'Okta: no Okta user was found for this person, yet they are still an OPA principal. A candidate for review.'}
          {okta.capturedAt && <> Looked up {formatDateTime(okta.capturedAt)}.</>}
        </p>
      )}
      {okta?.flag === 'unknown' && <p className="text-xs text-muted m-0" role="status">Okta: the status could not be read in the last lookup.</p>}
      {isService && <p className="text-xs text-muted m-0">No Okta identity — API-key-only, so "last used" (System Log) doesn't apply to it.</p>}
      {user.groups_error && <p className="text-xs text-warn m-0">Groups could not be read for this user, so their access is unknown (not "none").</p>}
    </section>
  )
}
