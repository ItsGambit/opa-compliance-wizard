import { useState } from 'react'
import { ExplorerRows, type ExplorerRowData, type RowSelection } from './ExplorerRows'
import type { ReactNode } from 'react'
import { TypeSection } from './TypeSection'
import type { SectionState } from './useSectionState'

export interface RowSectionData {
  id: string
  title: string
  /** The VISIBLE rows (already searched and filtered). */
  rows: ExplorerRowData[]
  /** The count shown beside the title ("38 (+2 not-named rows)"); the number of rows when not given. */
  countText?: string
  /** 5.70.0: what all rows share (a caption above the rows), and the one line a collapsed section shows. */
  caption?: ReactNode
  summary?: ReactNode
}

/** Rows drawn at a time in one section: display only (search, filters, counts and exports always use every row). */
export const PAGE_ROWS = 500

/** One TypeSection per entry, each holding its rows. Sections without
 * visible rows are left out so a filter never leaves empty headers. */
export function RowSections({ sections, state, selection }: { sections: RowSectionData[]; state: Pick<SectionState, 'isOpen' | 'toggle'>; selection?: RowSelection }) {
  const [limits, setLimits] = useState<Record<string, number>>({})
  return (
    <div>
      {sections.filter(s => s.rows.length > 0).map(section => {
        const limit = limits[section.id] ?? PAGE_ROWS
        return (
          <TypeSection
            key={section.id}
            id={section.id}
            title={section.title}
            count={section.countText ?? section.rows.length}
            open={state.isOpen(section.id)}
            onToggle={() => state.toggle(section.id)}
            summary={section.summary}
          >
            {section.caption && <p className="xp-caption">{section.caption}</p>}
            <ExplorerRows rows={section.rows.slice(0, limit)} selection={selection} />
            {section.rows.length > limit && (
              <p className="xp-note">
                Showing {limit} of {section.rows.length}.{' '}
                <button type="button" className="xp-linkbtn inline-flex min-h-9 items-center" onClick={() => setLimits(l => ({ ...l, [section.id]: limit + PAGE_ROWS }))}>Show {Math.min(PAGE_ROWS, section.rows.length - limit)} more</button>
              </p>
            )}
          </TypeSection>
        )
      })}
    </div>
  )
}
