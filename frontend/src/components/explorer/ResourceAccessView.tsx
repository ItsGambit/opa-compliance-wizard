import type { ReactNode } from 'react'
import type { NamedRef } from '../../types'
import { describePrivilegeRaw, trackingFor, type AccessLookup, type AccessResource } from '../../utils/accessResources'
import { LAST_USED_MEANING } from '../../utils/accessEvidence'
import { labelize } from '../../utils/format'
import { Chip, DetailGrid, DetailSection } from './DetailBlocks'
import { LastAccessed, NoTracking } from './LastAccessed'

const KIND_WORD: Record<string, string> = {
  secret: 'Secret',
  secret_folder: 'Secret folder',
  individual_server: 'Server',
  individual_server_account: 'Server account',
  individual_managed_saas_app_account: 'Managed SaaS app account',
  individual_unmanaged_saas_app_account: 'Unmanaged SaaS app account',
  individual_okta_account: 'Okta account',
  individual_database_account: 'Database account',
  individual_active_directory_account: 'Active Directory account',
}

/** What a reader can do about a Not-named row, by the kind of reason. */
export const NEXT_STEP: Record<string, string> = {
  list_not_read: "Next: select Refresh OPA scan. If this row is still here, open Settings › Environments and check that the service key can read every project's server and account lists.",
  rule_open: "Next: check this rule's reach in OPA before you sign off. OCW names this part once OPA's behaviour for it is confirmed.",
  rule_not_understood: 'Next: check this rule in OPA. OCW does not read this kind of selector yet.',
  owner_match_open: 'Next: in OPA, confirm which person these accounts belong to, then run Refresh OPA scan.',
}

function kindWord(kind: string): string {
  if (kind.startsWith('relationship_assignment:')) return `${KIND_WORD[kind.slice('relationship_assignment:'.length)] ?? labelize(kind.slice('relationship_assignment:'.length))} (granted through a relationship)`
  return KIND_WORD[kind] ?? labelize(kind)
}

interface Props {
  resource: AccessResource
  /** Present only where "last accessed" applies (a human user's view). */
  lookup?: AccessLookup
  now: number
  /** An inline action per granting group (the Users view passes Remove). */
  renderGroupAction?: (group: NamedRef) => ReactNode
}

/** The expanded view of one resource: what it is, what the subject can do
 * with it, the conditions, how they get it (every policy rule and group
 * behind it) and, where it applies, when it was last accessed. */
type BlockProps = Props

/** What it is: kind, project, operating system, owner, selector, label scope. */
export function AboutBlock({ resource }: Pick<BlockProps, 'resource'>) {
  const res = resource.resolution
  return (
    <>
        {res.kind === 'resolved' ? (
          <>
            <p>
              {kindWord(res.resource_kind)}
              {res.project_name
                ? ` in project ${res.project_name}`
                // relationship_assignment resolutions are team-wide grants with no
                // project by design -- "(project unknown)" would imply a data gap.
                : res.resource_kind.startsWith('relationship_assignment:') ? '' : ' (project unknown)'}
              .
            </p>
            {res.sub_label && (
              <p className="xp-mute">{res.resource_kind === 'individual_active_directory_account' ? 'Domain' : 'Connection'}: {res.sub_label}.</p>
            )}
            {resource.noAccess && <p className="xp-mute">{resource.noAccess}</p>}
            {resource.ownerText && !resource.uncounted && <p className="xp-mute">{`Individual account of ${resource.ownerText}`}</p>}
            {resource.selectors.length > 0 && (
              <p className="xp-mute">Matched by the rule selector: {resource.selectors.join('; ')}.</p>
            )}
            {resource.labelScope && (
              <p className="xp-mute">This rule matches by label across every enrolled server in the team, not only this policy's resource group.</p>
            )}
            {(res.server_os || res.server_os_type) && (
              <p className="xp-mute">Operating system: {[res.server_os, res.server_os_type].filter(Boolean).join(' · ')}.</p>
            )}
            {resource.scopes.map(scope => (
              <p key={scope} className="xp-mute">{scope}.</p>
            ))}
            {resource.scopeServers.length > 0 && (
              <p className="xp-mute">Those servers: {resource.scopeServers.slice(0, 20).join(', ')}{resource.scopeServers.length > 20 ? ` and ${resource.scopeServers.length - 20} more` : ''}.</p>
            )}
            {resource.scopeNotes.length > 0 && (
              <p className="xp-mute">{resource.scopeServers.length > 0 ? 'Some servers in that scope are not listed:' : 'The servers in that scope are not listed:'} {resource.scopeNotes.join(' ')}</p>
            )}
            {res.missing && (
              <p className="text-warn">Not found in any project in the last OPA scan. The name is the one the policy stored.</p>
            )}
            {res.resource_kind === 'individual_server_account' && res.account_name && (
              <p className="xp-mute">Account {res.account_name} on server {res.server_name ?? res.server_id}.</p>
            )}
            {res.relationship_name && res.assignment_name && (
              <p className="xp-mute">Granted through the relationship {res.relationship_name} → {res.assignment_name}.</p>
            )}
          </>
        ) : res.kind === 'standing_name' ? (
          <>
            <p>{res.name}</p>
            <p className="xp-mute">No account with this name in the latest scan.</p>
            <p className="xp-mute">Matches every shared account with this name, including ones added later.</p>
          </>
        ) : (
          <>
            <p>{res.heading}</p>
            {resource.unresolvedReasons.length > 0 && (
              <p>Not listed: {resource.unresolvedReasons.join(' ')}</p>
            )}
            <p className="xp-mute">{NEXT_STEP[res.reason.category === 'rule_open' && res.reason.code === 'owner_match_open' ? 'owner_match_open' : res.reason.category]}</p>
            {resource.scopes.map(scope => (
              <p key={scope} className="xp-mute">{scope}.</p>
            ))}
          </>
        )}
      </>
  )
}

/** What they can do: the actions, then the privileges as the policy states them. */
export function CanDoBlock({ resource }: Pick<BlockProps, 'resource'>) {
  const privileges = resource.lines.flatMap(l => l.rule.privileges.map(describePrivilegeRaw))
  const uniquePrivileges = [...new Set(privileges)]
  return (
    <>
        {resource.actions.length > 0 ? (
          <ul>{resource.actions.map(a => <li key={a}>{a}</li>)}</ul>
        ) : (
          <p className="xp-mute">None listed.</p>
        )}
        {uniquePrivileges.length > 0 && (
          <div aria-label="Privileges as the policy states them">{uniquePrivileges.map(p => <Chip key={p}>{p}</Chip>)}</div>
        )}
      </>
  )
}

/** The conditions as a flat list, the way the other views show them. */
export function ConditionsBlock({ resource }: Pick<BlockProps, 'resource'>) {
  return (
    <>
      {resource.conditions.length > 0 ? (
        <ul>{resource.conditions.map(c => <li key={c}>{c}</li>)}</ul>
      ) : (
        <p>None. No MFA, approval or gateway is required.</p>
      )}
    </>
  )
}

/** How they get it: every policy rule and group behind the resource. */
export function WaysInBlock({ resource, renderGroupAction }: Pick<BlockProps, 'resource' | 'renderGroupAction'>) {
  return (
    <>
        {resource.lines.map((line, i) => (
          <div key={`${line.policy.id}-${i}`} className="xp-grant">
            <div>
              Rule “{line.rule.name}” · policy {line.policy.name} ({line.policy.resource_group ? `resource group ${line.policy.resource_group.name}` : 'no resource group'})
              {line.inactive && <strong className="text-warn"> (inactive policy: gives no access right now)</strong>}
              {line.groups.length > 0 && (
                <>
                  , through{' '}
                  {line.groups.map((g, gi) => (
                    <span key={g.id}>{gi > 0 && ', '}<strong>{g.name}</strong></span>
                  ))}
                </>
              )}
            </div>
            {renderGroupAction && line.groups.map(g => (
              <div key={g.id} className="xp-grant-sub xp-grant-action">
                <span>{g.name}: </span><span className="xp-grant-ctl">{renderGroupAction(g)}</span>
              </div>
            ))}
            {line.othersCount > 0 && (
              <div className="xp-grant-sub">This rule also covers {line.othersCount} other resource{line.othersCount === 1 ? '' : 's'} not listed in this view.</div>
            )}
          </div>
        ))}
      </>
  )
}

/** Last used, where the view has a lookup. */
export function LastUsedBlock({ resource, lookup, now }: Pick<BlockProps, 'resource' | 'lookup' | 'now'>) {
  const res = resource.resolution
  const tracking = trackingFor(resource)
  const targets = tracking.targets
  if (!lookup) return null
  return targets.length > 0 ? (
    <LastAccessed lookup={lookup} targets={targets} folder={res.kind === 'resolved' && res.resource_kind.endsWith('secret_folder')} now={now} />
  ) : (
    <NoTracking gap={tracking.gap} />
  )
}

export const LAST_USED_TITLE = <>Last used <span className="font-normal" title={LAST_USED_MEANING}>· reveals, checkouts and credentials issued</span></>

export function ResourceAccessView({ resource, lookup, now, renderGroupAction }: Props) {
  return (
    <DetailGrid>
      <DetailSection title="What it is"><AboutBlock resource={resource} /></DetailSection>
      <DetailSection title="What they can do"><CanDoBlock resource={resource} /></DetailSection>
      <DetailSection title="Conditions"><ConditionsBlock resource={resource} /></DetailSection>
      <DetailSection title="How they get it"><WaysInBlock resource={resource} renderGroupAction={renderGroupAction} /></DetailSection>
      {lookup && (
        <DetailSection title={LAST_USED_TITLE} full>
          <LastUsedBlock resource={resource} lookup={lookup} now={now} />
        </DetailSection>
      )}
    </DetailGrid>
  )
}
