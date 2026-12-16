import { createContext, useContext, type ReactNode } from 'react'
import type { HistoryPerson } from '../../types/changeHistory'
import { formatDateOnly } from '../../utils/format'

/** The Okta ids a screen can name: users (00u…) and groups (00g…). A longer string that merely contains one is not an id. */
export const OKTA_ID = /^00[ug][A-Za-z0-9]{15,30}$/
const OKTA_ID_INSIDE = /(?<![A-Za-z0-9])(00[ug][A-Za-z0-9]{17})(?![A-Za-z0-9])/g

const NOT_STORED_TAIL = "not in OCW's stored data"
export const LOOK_UP = 'Look up this id in the Okta Admin Console.'
/** "User not in OCW's stored data" / "Group not in OCW's stored data": what an id with no stored name says first. */
export function notStored(id: string): string { return `${id.startsWith('00g') ? 'Group' : 'User'} ${NOT_STORED_TAIL}` }

/** The names OCW holds for the ids of the diff on screen (from the server, stored data only). Empty outside a diff. */
export const PeopleContext = createContext<Record<string, HistoryPerson>>({})

/** The note beside a user Okta has deactivated or no longer has, built here from the ISO times the server sends so every date is in the viewer's own zone and
 * style (the server's `notation` is for the export). Only dates the snapshots show. */
export function notationOf(p: HistoryPerson | undefined): string | null {
  if (!p) return null
  if (p.missing && p.missing_since) {
    return p.details_as_of
      ? `Not in Okta on ${formatDateOnly(p.missing_since)} (last seen ${formatDateOnly(p.details_as_of)}). Details from ${formatDateOnly(p.details_as_of)}.`
      : `Not in Okta on ${formatDateOnly(p.missing_since)}.`
  }
  if (p.okta_status === 'DEPROVISIONED') return `Deactivated in Okta (as of ${formatDateOnly(p.details_as_of ?? p.as_of)}).`
  return null
}

function tagOf(p: HistoryPerson | undefined): string | null {
  if (!p?.label) return null
  return p.missing ? 'Not in Okta' : p.okta_status === 'DEPROVISIONED' ? 'Deactivated' : null
}

/** The words a screen reader and a sighted reader both get for one id, in the order the chip shows them: the name (or what is missing), the tag, the id, then any
 * note. The id is always shown, so a name can be checked against Okta. Never a guess: an id with no stored name says so and says where to look it up. */
export function personText(id: string, p: HistoryPerson | undefined): string {
  if (!p || !p.label) return `${notStored(id)}. ${id}. ${LOOK_UP}`
  const bits = [p.label]
  const tag = tagOf(p)
  if (tag) bits.push(tag)
  bits.push(id)
  const n = notationOf(p)
  if (n) bits.push(n)
  else if (p.later_than_version && p.as_of) bits.push(`Name as of ${formatDateOnly(p.as_of)}`)
  return bits.join('. ')
}

/** One id on screen: the name with its login (or "User not in OCW's stored data"), a neutral tag for a user Okta has deactivated or no longer has, the id on its
 * own line, and the note beneath. `mark` says the id is new ("+") or gone ("−") in a list. */
export function PersonRef({ id, block = false, mark }: { id: string; block?: boolean; mark?: 'added' | 'removed' }) {
  const p = useContext(PeopleContext)[id]
  const named = !!p?.label
  const note = notationOf(p) ?? (p?.later_than_version && p.as_of ? `Name as of ${formatDateOnly(p.as_of)}` : null)
  const tag = tagOf(p)
  return (
    <span className={block ? 'block' : 'inline-block align-top'} data-person={named ? (p!.missing ? 'missing' : p!.okta_status === 'DEPROVISIONED' ? 'deactivated' : 'named') : 'unnamed'}>
      {mark && <><span aria-hidden="true" className="mr-1 font-mono text-text-dim">{mark === 'added' ? '+' : '−'}</span><span className="sr-only">{mark === 'added' ? 'Added: ' : 'Removed: '}</span></>}
      <span className={`font-medium ${named ? 'text-text' : 'text-text-dim'}`}>{named ? p!.label : notStored(id)}</span>
      {tag && <span className="ml-1.5 whitespace-nowrap rounded border border-border px-1 py-px align-middle text-xs font-medium text-text-dim">{tag}</span>}
      <span className="sr-only">. </span>
      <code className="block whitespace-nowrap font-mono text-xs text-text-dim">{id}</code>
      {note && <span className="block text-xs text-text-dim">{note}</span>}
      {!named && <span className="block text-xs text-text-dim">{LOOK_UP}</span>}
    </span>
  )
}

/** Text that may hold Okta ids ("people.users.include: 00uABC…, 00uDEF…"): each id becomes a PersonRef, the rest stays text. */
export function withPeople(text: string): ReactNode {
  const parts = text.split(OKTA_ID_INSIDE)
  if (parts.length === 1) return text
  return <>{parts.map((part, i) => (i % 2 === 1 ? <PersonRef key={i} id={part} /> : part))}</>
}
