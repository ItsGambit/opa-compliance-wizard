import { useEffect, useRef, type ReactNode } from 'react'
import { ExternalLink } from 'lucide-react'
import { resourceRefOf } from '../../utils/resourceRef'
import { resourceHash } from '../../utils/resourceLink'
import { ResourceDetails, type DetailsProps } from './ResourceDetails'

interface Props extends Omit<DetailsProps, 'resource'> {
  resource: AccessResourceOrNull
  personId: string
  environmentId: string | null
  /** The selected row is hidden by a search or filter. */
  hidden?: boolean
  exportSlot?: ReactNode
  /** Focus moves to the heading when this changes (the "Go to details" action). */
  focusSignal?: number
}
type AccessResourceOrNull = DetailsProps['resource'] | null

/** The side pane of the Users view at inspector widths: shows the selected row. A polite status line announces the row; the heading takes
 * focus only on "Go to details", so the list keeps focus while a reviewer works down it. */
export function ResourceInspector({ resource, personId, environmentId, hidden, exportSlot, focusSignal, ...rest }: Props) {
  const heading = useRef<HTMLHeadingElement>(null)
  useEffect(() => { if (focusSignal) heading.current?.focus() }, [focusSignal])
  // one live region, always mounted, so the first "Showing ..." is announced like every later one
  const live = <p role="status" className="sr-only">{resource && !hidden ? `Showing ${resource.name}` : ''}</p>
  if (!resource) return <aside className="xp-inspector" aria-label="Details">{live}<p className="xp-mute">Select a row to see its details.</p></aside>
  if (hidden) return <aside className="xp-inspector" aria-label="Details">{live}<p className="xp-mute">The selected row is hidden by the filter.</p></aside>
  const ref = resourceRefOf(resource)
  const kindLine = [resource.typeLabel, resource.resolution.kind === 'resolved' ? resource.resolution.project_name : null].filter(Boolean).join(' · ')
  return (
    <aside className="xp-inspector" aria-label="Details">
      {live}
      <div className="xp-insp-head">
        <h2 ref={heading} tabIndex={-1}>{resource.name}</h2>
        <p className="xp-mute">{kindLine}</p>
        <div className="xp-insp-actions">
          {ref && environmentId && (
            <a className="btn-secondary no-underline" href={resourceHash(personId, ref, environmentId)} target="_blank" rel="noopener" aria-label={`Open ${resource.name} in a new tab`}>
              <ExternalLink size={13} aria-hidden="true" /> Open in new tab
            </a>
          )}
          {exportSlot}
        </div>
      </div>
      <ResourceDetails resource={resource} {...rest} />
    </aside>
  )
}
