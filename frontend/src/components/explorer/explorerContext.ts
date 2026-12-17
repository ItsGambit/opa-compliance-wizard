import { createContext, useContext } from 'react'
import type { DetailMode, ExplorerLayoutMode, RailMode } from './layout'

export interface ExplorerContextValue {
  mode: ExplorerLayoutMode
  /** True in the two-pane layout (rail beside the main pane). */
  wide: boolean
  /** The one open row of the whole view (one at a time). */
  openRowId: string | null
  setOpenRowId: (id: string | null) => void
  /** 5.70.0, the Users view only: where the person rail and the details of a row go. */
  railMode: RailMode
  detailMode: DetailMode
}

export const ExplorerContext = createContext<ExplorerContextValue>({
  mode: 'narrow', wide: false, openRowId: null, setOpenRowId: () => undefined, railMode: 'beside', detailMode: 'inspector',
})

export function useExplorerLayout(): ExplorerContextValue {
  return useContext(ExplorerContext)
}
