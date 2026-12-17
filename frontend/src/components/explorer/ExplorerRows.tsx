import type { ReactNode } from 'react'
import { useExplorerLayout } from './explorerContext'
import { ConditionsButton } from './ConditionsButton'
import type { ConditionVerdict } from '../../utils/conditionVerdict'
import { stripeFor } from './layout'
import { rowButtonId } from './useSectionState'

export interface ExplorerRowData {
  /** Unique across the whole view (the one-open-at-a-time key). */
  id: string
  /** Plain text name: also the accessible name of the row's detail region. */
  label: string
  /** Small muted qualifier next to the name. */
  hint?: ReactNode
  /** Name cell content when it should differ from `label` (e.g. highlighted). */
  name?: ReactNode
  /** A small neutral label before the name ("Not named", "Standing"). */
  lead?: ReactNode
  /** A muted second line under the whole row, uncut (why a row gives no access, why a part is not named). */
  note?: ReactNode
  /** The name may wrap (a heading of a Not-named row). */
  wrap?: boolean
  /** Second column ("what they can do" / a summary). */
  can?: ReactNode
  /** Third column ("how they get it", muted). */
  via?: ReactNode
  /** Last column, right aligned ("last used" / a state). */
  used?: ReactNode
  usedTitle?: string
  /** Called only while the row is open (rows render their detail lazily). */
  detail: () => ReactNode
  /** 5.70.0, select rows only: the short verbs, the verdict behind the conditions button, and whether the row is not in effect. */
  verbs?: ReactNode
  verdict?: ConditionVerdict
  notInEffect?: boolean
  /** The row has no page or details of its own (a Not-named or standing row): it is still selectable, to read why. */
  selectable?: boolean
}

/** 5.70.0: the Users view selects a row (a detail pane shows it) instead of opening it in place. */
export interface RowSelection {
  selectedId: string | null
  onSelect: (id: string, opener: HTMLElement | null) => void
  /** Inspector widths: a "Go to details" button on the selected row moves focus to the inspector's heading. */
  onGoToDetails?: (id: string) => void
}

/** The rows of one section. Pass ONLY the rows that are visible (already
 * searched and filtered): the zebra stripe is the position in this list, so
 * hiding a row re-stripes the rest. One row of the whole view is open at a
 * time (state lives in ExplorerLayout); the open row is framed. */
export function ExplorerRows({ rows, selection }: { rows: ExplorerRowData[]; selection?: RowSelection }) {
  const { openRowId, setOpenRowId } = useExplorerLayout()
  if (selection) {
    return (
      <div role="list">
        {rows.map((row, i) => {
          const selected = selection.selectedId === row.id
          return (
            // two lines: the name with last used, then one wrapping line with the project/group on the left and the conditions on the right; a Not-named row adds its reason as a third
            <div key={row.id} role="listitem" className="xp-row xp-row-select" data-stripe={stripeFor(i)} data-selected={selected} data-hatched={row.notInEffect ? 'true' : undefined}>
              <button type="button" id={rowButtonId(row.id)} className="xp-select-btn" aria-current={selected ? 'true' : undefined} onClick={e => selection.onSelect(row.id, e.currentTarget)}>
                <span className="xp-name" title={row.label} data-wrap={row.wrap ? 'true' : undefined}>
                  {row.lead && <em className="xp-lead">{row.lead}</em>}
                  {row.name ?? row.label}
                  {row.notInEffect && <em className="xp-lead xp-lead-after">Not in effect</em>}
                </span>
              </button>
              {row.used && <span className="xp-used" title={row.usedTitle}>{row.used}</span>}
              {(row.verbs || row.via || row.hint || row.verdict) && <div className="xp-line2">
              {(row.verbs || row.via || row.hint) && <span className="xp-meta">{row.hint && <span className="xp-hint">{row.hint}</span>}{row.verbs && <span className="xp-can">{row.verbs}</span>}{row.via && <span className="xp-via" title={typeof row.via === 'string' ? row.via : undefined}>{row.via}</span>}</span>}
              {row.verdict && <ConditionsButton verdict={row.verdict} name={row.label} />}
              </div>}
              {row.note && <span className="xp-note-line">{row.note}</span>}
              {selected && selection.onGoToDetails && <button type="button" className="xp-goto" onClick={() => selection.onGoToDetails?.(row.id)}>Go to details</button>}
            </div>
          )
        })}
      </div>
    )
  }
  return (
    <div role="list">
      {rows.map((row, i) => {
        const open = openRowId === row.id
        const detailId = `xp-detail-${row.id}`
        return (
          <div key={row.id} role="listitem" className="xp-row" data-stripe={stripeFor(i)} data-open={open}>
            <button
              type="button"
              id={rowButtonId(row.id)}
              className="xp-sum"
              data-wrap={row.wrap ? 'true' : undefined}
              aria-expanded={open}
              aria-controls={open ? detailId : undefined}
              onClick={() => setOpenRowId(open ? null : row.id)}
            >
              <span className="xp-name" title={row.label} data-wrap={row.wrap ? 'true' : undefined}>
                {row.lead && <em className="xp-lead">{row.lead}</em>}
                {row.name ?? row.label}
                {row.hint && <small>{row.hint}</small>}
              </span>
              <span className="xp-can" title={typeof row.can === 'string' ? row.can : undefined}>{row.can}</span>
              <span className="xp-via" title={typeof row.via === 'string' ? row.via : undefined}>{row.via}</span>
              <span className="xp-used" title={row.usedTitle}>{row.used}</span>
              {row.note && <span className="xp-note-line">{row.note}</span>}
            </button>
            {open && (
              <div id={detailId} className="xp-detail" role="region" aria-label={`Details for ${row.label}`}>
                {row.detail()}
              </div>
            )}
          </div>
        )
      })}
    </div>
  )
}
