import type { ReactNode } from 'react'
import { tally, type AccessResource } from '../../utils/accessResources'
import { countWithOthers } from '../../utils/ruleResources'
import { firstPlusMore } from '../../utils/format'
import { HighlightedText } from '../../utils/fuzzySearch'
import { lastUsedText } from './lastUsedText'
import type { ExplorerRowData, RowSelection } from './ExplorerRows'
import { NeedsALook } from './NeedsALook'
import { captionLead, collapsedSummary, sectionCaption, type CaptionRow } from '../../utils/sectionCaptions'
import { verbsFor } from '../../utils/verbs'
import { ExplorerToolbar, ResultsNote } from './ExplorerToolbar'
import { RowSections } from './RowSections'
import type { GrantsExplorer } from './useGrantsExplorer'

interface Props {
  ex: GrantsExplorer
  now: number
  searchLabel: string
  /** The muted third column: groups (Users, Projects) or policies (Groups). */
  viaOf?: (r: AccessResource) => string[]
  renderDetail: (r: AccessResource) => ReactNode
  /** Shown when the subject has no access resources at all. */
  emptyMessage: string
  /** A muted line above the rows (the Users view puts the last-used coverage here). */
  note?: ReactNode
  /** Extra sections after the resource types (e.g. a project's settings). */
  after?: ReactNode
  /** 5.70.0 (Users): rows are selected, not opened, and the "Needs a look" chips sit above the list. */
  selection?: RowSelection
}

/** The collapsed section's one line: the risk part as the amber chip (amber is for risk), the rest as plain text. */
function summaryNode(text: string): ReactNode {
  if (!text) return undefined
  return text.split(' · ').map((part, i) => (part === 'No MFA or approval'
    ? <span key={i}>{i ? ' · ' : ' '}<span className="xp-tag xp-tag-warn"><span aria-hidden="true">⚠ </span>{part}</span></span> : <span key={i}>{i ? ' · ' : ''}{part}</span>))
}

/** The main pane of the resource-centred views: search, Expand/Collapse all,
 * the "showing X of Y" line and one TypeSection per resource type. */
export function GrantsMain({ ex, now, searchLabel, viaOf = r => r.viaNames, renderDetail, emptyMessage, after, note, selection }: Props) {
  const shown = ex.visible.length
  return (
    <>
      {selection && <NeedsALook ex={ex} />}
      <ExplorerToolbar query={ex.query} onQueryChange={ex.setQuery} label={searchLabel} sections={ex.sections} />
      {note && <p className="xp-note" data-testid="evidence-note">{note}</p>}
      {ex.filtering && !selection && <ResultsNote shown={shown} total={ex.total} onClear={ex.clearFilters} />}
      {ex.total === 0 && <p className="xp-note">{emptyMessage}</p>}
      {ex.total > 0 && shown === 0 && <p className="xp-note">Nothing matches the current search and filters.</p>}
      <RowSections
        state={ex.sections}
        selection={selection}
        sections={ex.visibleSections.map(section => {
          const captionRows: CaptionRow[] = section.visible.map(({ resource, lastUsed }) => ({
            via: firstPlusMore(viaOf(resource)), lastUsed: lastUsedText(lastUsed, now).text, verbs: resource.actions, conditions: resource.verdict.line,
            named: !resource.notNamed, notInEffect: resource.inactiveOnly, lastUsedKind: lastUsed.state, risky: resource.risky && !resource.inactiveOnly,
          }))
          const named = captionRows.filter(r => r.named)
          const cap = selection ? sectionCaption(named) : {}
          const t0 = tally(section.visible.map(v => v.resource))
          // what the caption prints, a row leaves out; Not-named and standing rows were never part of the comparison, so they keep everything
          const captionParts = [cap.via && `via ${cap.via}`, cap.lastUsed, cap.verbs].filter(Boolean) as string[]
          return {
          id: section.id,
          title: section.title,
          caption: selection && named.length >= 2 && captionParts.length ? captionLead(named.length, captionParts.join(' · ')) : undefined,
          summary: selection ? summaryNode(collapsedSummary(captionRows, t0.notNamed + t0.standing)) : undefined,
          countText: selection ? `${t0.named} named${t0.notNamed ? ` · ${t0.notNamed} not named` : ''}${t0.standing ? ` · ${t0.standing} standing` : ''}`
            : t0.notNamed || t0.standing ? countWithOthers(t0.named, '', t0.notNamed, t0.standing).trim() : String(t0.named),
          rows: section.visible.map(({ resource, nameIndices, lastUsed }): ExplorerRowData => {
            const used = lastUsedText(lastUsed, now)
            return {
              id: `${section.id}:${resource.key}`,
              label: resource.name,
              name: <HighlightedText text={resource.name} indices={nameIndices} />,
              hint: selection ? resource.hint?.replace(/(^| · )inactive policy$/, '') || undefined : resource.hint,
              lead: resource.resolution.kind === 'not_named' ? 'Not named' : resource.resolution.kind === 'standing_name' ? 'Standing' : undefined,
              wrap: resource.resolution.kind !== 'resolved',
              verbs: selection && !(cap.verbs && !resource.notNamed) ? <>{verbsFor(resource.actions).map(v => <span key={v.full} title={v.full} aria-label={v.full}>{v.short}</span>).reduce<ReactNode[]>((a, e, i) => (i ? [...a, ', ', e] : [e]), [])}</> : undefined,
              verdict: selection ? resource.verdict : undefined,
              notInEffect: selection ? resource.inactiveOnly : undefined,
              note: resource.resolution.kind === 'not_named' ? `Not listed: ${resource.unresolvedReasons.join(' ')}`
                : resource.resolution.kind === 'standing_name' ? `${resource.unresolvedReasons.join(' ')}` : resource.noAccess,
              can: resource.inactiveOnly ? 'Not in effect: the policy is inactive' : resource.resolution.kind === 'resolved' ? resource.actions.join(', ') : '',
              via: selection && cap.via && !resource.notNamed ? undefined : firstPlusMore(viaOf(resource)),
              used: selection && cap.lastUsed && !resource.notNamed ? undefined : used.chip ? <>{used.text}<span className="xp-chip">{used.chip}</span></> : used.text,
              usedTitle: used.title,
              detail: () => renderDetail(resource),
            }
          }),
          }
        })}
      />
      {after && <div className="xp-after">{after}</div>}
    </>
  )
}
