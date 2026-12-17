/** Content-area widths (px) at which the Access Explorer changes shape. */
export const WIDE_MIN_WIDTH = 1100
export const COMPACT_MAX_WIDTH = 560

export type ExplorerLayoutMode = 'wide' | 'narrow' | 'compact'

/** The layout for the real width of the content container (NOT the window:
 * the SideNav takes width away). An unmeasurable width (0, e.g. before the
 * first layout or under jsdom) reads as the middle, stacked layout. */
export function layoutForWidth(width: number, wideMin: number = WIDE_MIN_WIDTH): ExplorerLayoutMode {
  if (!width || !Number.isFinite(width)) return 'narrow'
  if (width >= wideMin) return 'wide'
  if (width < COMPACT_MAX_WIDTH) return 'compact'
  return 'narrow'
}

/** Zebra stripe for the Nth VISIBLE row of a section. Computed in code from
 * the rendered (already filtered) list, never from CSS :nth-child, which
 * would also count rows a filter hides. The stripe's colours are theme
 * dependent and live in index.css (.xp-row[data-stripe]). */
export function stripeFor(visibleIndex: number): 'dark' | 'light' {
  return visibleIndex % 2 === 0 ? 'dark' : 'light'
}

/** 5.70.0, the Users view: where the person rail and the details go for the real width W of the Explorer container (px).
 * W >= 1120: the rail beside the list, details in an inspector. 900-1119: the rail collapses to a bar, details stay in the inspector.
 * Below 900: the bar, and a row opens a drawer. An unmeasurable width (0, before the first layout or under jsdom) reads as the widest layout. */
export const RAIL_W = 264
export const RAIL_GAP = 28
export const LIST_MIN = 470
export const INSPECTOR_MIN = 340
export const PANE_GAP = 16
export const DETAIL_MIN = 900
export const RAIL_BESIDE_MIN = 1120   // RAIL_W + RAIL_GAP + LIST_MIN + PANE_GAP + INSPECTOR_MIN = 1118: the owner approved the rail beside the list in a 1440 px window with the side menu open (a 1150 px container)

export type RailMode = 'beside' | 'bar'
export type DetailMode = 'inspector' | 'drawer'

export function usersModesFor(width: number): { rail: RailMode; detail: DetailMode } {
  if (!width || !Number.isFinite(width)) return { rail: 'beside', detail: 'inspector' }
  return { rail: width >= RAIL_BESIDE_MIN ? 'beside' : 'bar', detail: width >= DETAIL_MIN ? 'inspector' : 'drawer' }
}
