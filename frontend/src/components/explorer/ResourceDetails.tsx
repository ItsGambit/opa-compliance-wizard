import type { ReactNode } from 'react'
import type { NamedRef } from '../../types'
import type { AccessLookup, AccessResource } from '../../utils/accessResources'
import { AboutBlock, CanDoBlock, LAST_USED_TITLE, LastUsedBlock, NEXT_STEP } from './ResourceAccessView'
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
}

/** The blocks of one resource's details, the same in the inspector, the drawer and the full page: About, what they can do and the verdict,
 * the ways in (one chain each), and last used. A Not-named or standing row has no ways to chain: it says why it is not named. */
export function ResourceDetails({ resource, personName, lookup, now, renderGroupAction, omitWays, omitAboutHeading }: DetailsProps) {
  const res = resource.resolution
  return (
    <div className="xp-details">
      <section className="xp-dsec">
        {!omitAboutHeading && <h3>About this access</h3>}
        <p className="xp-mute">Person: {personName}</p>
        <AboutBlock resource={resource} />
        {res.kind === 'not_named' && <p className="xp-mute">{NEXT_STEP[res.reason.category === 'rule_open' && res.reason.code === 'owner_match_open' ? 'owner_match_open' : res.reason.category]}</p>}
      </section>
      <section className="xp-dsec">
        <h3>What they can do</h3>
        <CanDoBlock resource={resource} />
        <VerdictLine verdict={resource.verdict} />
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
