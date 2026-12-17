import { createContext } from 'react'

/** True where the view has the "Check since last sync" button (the Users view). A page that makes no live call says nothing about one. */
export const LiveCheckContext = createContext(true)
