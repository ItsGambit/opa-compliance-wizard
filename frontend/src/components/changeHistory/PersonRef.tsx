import { createContext, useContext, type ReactNode } from 'react'
import type { HistoryPerson } from '../../types/changeHistory'
import { formatDateOnly } from '../../utils/format'

/** The Okta ids a screen can name: users (00u…) and groups (00g…). A longer string that merely contains one is not an id. */
export const OKTA_ID = /^00[ug][A-Za-z0-9]{15,30}$/
const OKTA_ID_INSIDE = /(?<![A-Za-z0-9])(00[ug][A-Za-z0-9]{17})(?![A-Za-z0-9])/g

export const NOT_STORED = "Name not in OCW's stored data"

/** The names OCW holds for the ids of the diff on screen (from the server, stored data only). Empty outside a diff. */
export const PeopleContext = createContext<Record<string, HistoryPerson>>({})

/** The words a screen reader and a sighted reader both get for one id: the name with the login, the id, then any note. The id is always shown,
 * so a name can be checked against Okta. Never a guess: an id with no stored name says so. */
export function personText(id: string, p: HistoryPerson | undefined): string {
  if (!p || !p.label) return `${id}. ${NOT_STORED}`
  const bits = [p.label, id]
  if (p.notation) bits.push(p.notation)
  else if (p.later_than_version && p.as_of) bits.push(`Name as of ${formatDateOnly(p.as_of)}`)
  return bits.join('. ')
}

/** One id on screen: "Display Name (login) · 00u…" with its note beneath, or "00u… · Name not in OCW's stored data". */
export function PersonRef({ id, block = false }: { id: string; block?: boolean }) {
  const p = useContext(PeopleContext)[id]
  const named = !!p?.label
  const note = p?.notation ?? (p?.later_than_version && p.as_of ? `Name as of ${formatDateOnly(p.as_of)}` : null)
  const idEl = <code className="break-all font-mono text-xs text-text-dim">{id}</code>
  return (
    <span className={block ? 'block' : 'inline'} data-person={named ? (p!.missing ? 'missing' : p!.okta_status === 'DEPROVISIONED' ? 'deactivated' : 'named') : 'unnamed'}>
      {named ? <><span className="font-semibold text-text">{p!.label}</span><span aria-hidden="true" className="text-text-faint"> · </span><span className="sr-only">, </span>{idEl}</>
        : <>{idEl}<span aria-hidden="true" className="text-text-faint"> · </span><span className="sr-only">, </span><span className="text-text-dim">{NOT_STORED}</span></>}
      {note && <span className="block text-xs text-text-dim">{note}</span>}
    </span>
  )
}

/** Text that may hold Okta ids ("people.users.include: 00uABC…, 00uDEF…"): each id becomes a PersonRef, the rest stays text. */
export function withPeople(text: string): ReactNode {
  const parts = text.split(OKTA_ID_INSIDE)
  if (parts.length === 1) return text
  return <>{parts.map((part, i) => (i % 2 === 1 ? <PersonRef key={i} id={part} /> : part))}</>
}
