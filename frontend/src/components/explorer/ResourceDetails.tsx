import type { ReactNode } from 'react'
import type { NamedRef } from '../../types'
import type { AccessLookup, AccessResource } from '../../utils/accessResources'
import { AboutBlock, CanDoBlock, LAST_USED_TITLE, LastUsedBlock } from './ResourceAccessView'
import { kindWord } from './kindWord'
import { StatusBadge } from '../StatusBadge'
import { VerdictLine } from './VerdictLine'
import { WayInChain } from './WayInChain'

export interface DetailsProps {
  resource: AccessResource
  personName: string
  lookup?: AccessLookup
  now: number
  renderGroupAction?: (group: NamedRef) => ReactNode
  /** The page lists the ways in side by side in a card of their own. */
  omitWays?: boolean
  /** The page puts its own "About this access" heading above the blocks. */
  omitAboutHeading?: boolean
  /** The page shows the verdict under its title. */
  omitVerdict?: boolean
}

/** The blocks of one resource's details, the same in the inspector, the drawer and the full page: About, what they can do and the verdict,
 * the ways in (one chain each), and last used. A Not-named or standing row has no ways to chain: it says why it is not named. */
export function ResourceDetails({ resource, personName, lookup, now, renderGroupAction, omitWays, omitAboutHeading, omitVerdict }: DetailsProps) {
  return (
    <div className="xp-details">
      <section className="xp-dsec">
        {!omitAboutHeading && <h3>About this access</h3>}
        <AboutTable resource={resource} personName={personName} />
        <AboutBlock resource={resource} table />
      </section>
      <section className="xp-dsec">
        <h3>What they can do</h3>
        <CanDoBlock resource={resource} />
        {!omitVerdict && <VerdictLine verdict={resource.verdict} />}
      </section>
      {!omitWays && resource.ways.length > 0 && (
        <section className="xp-dsec">
          <h3>Ways in ({resource.ways.length})</h3>
          <div className="xp-ways">
            {resource.ways.map((w, i) => <WayInChain key={`${w.policy.id}-${i}`} person={personName} way={w} renderGroupAction={renderGroupAction} othersCount={resource.lines[i]?.othersCount ?? 0} />)}
          </div>
        </section>
      )}
      {lookup && (
        <section className="xp-dsec">
          <h3>{LAST_USED_TITLE}</h3>
          <LastUsedBlock resource={resource} lookup={lookup} now={now} />
        </section>
      )}
    </div>
  )
}

/** Person, Kind, Project, Operating system and Status as a table (spec A.5). The status carries a word, never only a colour. */
export function AboutTable({ resource, personName }: { resource: AccessResource; personName: string }) {
  const res = resource.resolution
  const named = res.kind === 'resolved'
  const status = resource.status === 'not_in_effect' ? 'Not in effect' : resource.status === 'not_named' ? (res.kind === 'standing_name' ? 'Standing grant' : 'Not named') : resource.status === 'not_found' ? 'Not found in any project' : 'In effect'
  const os = named ? [res.server_os, res.server_os_type].filter(Boolean).join(' · ') : ''
  const rows: [string, ReactNode][] = [
    ['Person', personName],
    ['Kind', named ? kindWord(res.resource_kind) : res.kind === 'standing_name' ? 'Shared Active Directory account (standing grant)' : 'A part of a rule the scan could not name'],
    ...(named ? [['Project', res.project_name ?? (res.resource_kind.startsWith('relationship_assignment:') ? 'None (a team-wide grant)' : 'Not found in any project')] as [string, ReactNode]] : []),
    ...(os ? [['Operating system', os] as [string, ReactNode]] : []),
    ['Status', <StatusBadge key="s" label={status} variant={resource.status === 'in_effect' ? 'active' : 'neutral'} />],
  ]
  return (
    <dl className="xp-about">
      {rows.map(([k, v]) => <div key={k}><dt>{k}</dt><dd>{v}</dd></div>)}
    </dl>
  )
}
