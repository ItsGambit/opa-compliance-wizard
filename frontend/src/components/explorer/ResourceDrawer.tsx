import { useEffect, useRef, type ReactNode } from 'react'
import { createPortal } from 'react-dom'
import { ChevronLeft, ChevronRight, ExternalLink, X } from 'lucide-react'
import type { AccessResource } from '../../utils/accessResources'
import { resourceRefOf } from '../../utils/resourceRef'
import { resourceHash } from '../../utils/resourceLink'
import { ResourceDetails, type DetailsProps } from './ResourceDetails'
import { LiveCheckContext } from './liveCheckContext'

interface Props extends Omit<DetailsProps, 'resource'> {
  resource: AccessResource
  personId: string
  environmentId: string | null
  /** The visible rows in order (collapsed and filtered rows are not in it). */
  neighbours: { prev: AccessResource | null; next: AccessResource | null; index: number; total: number }
  onPrev: () => void
  onNext: () => void
  /** Esc, Back to list, Close and the scrim all call this; the opener gets focus back. */
  onClose: () => void
  exportSlot?: ReactNode
}

const FOCUSABLE = 'button:not([disabled]), a[href], input:not([disabled]), select:not([disabled]), textarea:not([disabled]), [tabindex]:not([tabindex="-1"])'

/** A modal drawer for the selected row below 900 px: min(720 px, container - 48 px) wide, full screen at 390. Focus goes to the heading on
 * open, Tab stays inside, the page behind is inert, and Esc, Back to list, Close and the scrim close it. Previous and Next move to the
 * neighbouring visible row; focus stays on the pressed button and a polite line says where you are. */
export function ResourceDrawer({ resource, personId, environmentId, neighbours, onPrev, onNext, onClose, exportSlot, ...rest }: Props) {
  const heading = useRef<HTMLHeadingElement>(null)
  const panel = useRef<HTMLElement>(null)
  const portalRoot = useRef<HTMLDivElement>(null)
  useEffect(() => { heading.current?.focus() }, [])
  // the page behind the drawer is inert while it is open
  useEffect(() => {
    const siblings = Array.from(document.body.children).filter(el => el !== portalRoot.current && !(el instanceof HTMLScriptElement) && !el.hasAttribute('inert'))
    siblings.forEach(el => el.setAttribute('inert', ''))
    return () => { siblings.forEach(el => el.removeAttribute('inert')) }
  }, [])
  const ref = resourceRefOf(resource)
  const first = neighbours.prev === null
  const last = neighbours.next === null
  return createPortal(
    <div ref={portalRoot} className="xp-wrap">
      <div className="xp-scrim" onClick={onClose} aria-hidden="true" />
      <section ref={panel} className="xp-drawer" role="dialog" aria-modal="true" aria-labelledby="xp-drawer-title" data-testid="resource-drawer"
        onKeyDown={e => {
          if (e.key === 'Escape') { e.stopPropagation(); onClose(); return }
          if (e.key !== 'Tab') return
          const f = Array.from(e.currentTarget.querySelectorAll<HTMLElement>(FOCUSABLE))
          if (!f.length) return
          const a = f[0], b = f[f.length - 1]
          if (e.shiftKey && (document.activeElement === a || document.activeElement === heading.current)) { e.preventDefault(); b.focus() }
          else if (!e.shiftKey && document.activeElement === b) { e.preventDefault(); a.focus() }
        }}>
        <div className="xp-drawer-head">
          <h2 id="xp-drawer-title" ref={heading} tabIndex={-1}>{resource.name}</h2>
          <p className="xp-mute">{[resource.typeLabel, resource.resolution.kind === 'resolved' ? resource.resolution.project_name : null].filter(Boolean).join(' · ')}</p>
          <div className="xp-drawer-nav">
            <button type="button" className="btn-secondary" onClick={onClose}>Back to list</button>
            <button type="button" className="btn-secondary" aria-disabled={first} aria-label={first ? 'Previous row: none, this is the first' : `Previous row: ${neighbours.prev!.name}`} onClick={() => { if (!first) onPrev() }}><ChevronLeft size={14} aria-hidden="true" /></button>
            <button type="button" className="btn-secondary" aria-disabled={last} aria-label={last ? 'Next row: none, this is the last' : `Next row: ${neighbours.next!.name}`} onClick={() => { if (!last) onNext() }}><ChevronRight size={14} aria-hidden="true" /></button>
            <button type="button" className="btn-secondary" aria-label="Close" onClick={onClose}><X size={14} aria-hidden="true" /></button>
            {ref && environmentId && (
              <a className="btn-secondary no-underline" href={resourceHash(personId, ref, environmentId)} target="_blank" rel="noopener" aria-label={`Open ${resource.name} in a new tab`}><ExternalLink size={13} aria-hidden="true" /> Open in new tab</a>
            )}
          </div>
          {exportSlot}
          <p role="status" className="sr-only">Showing {resource.name}, row {neighbours.index + 1} of {neighbours.total}</p>
        </div>
        <div className="xp-drawer-body"><LiveCheckContext.Provider value={false}><ResourceDetails resource={resource} {...rest} /></LiveCheckContext.Provider></div>
      </section>
    </div>,
    document.body,
  )
}
