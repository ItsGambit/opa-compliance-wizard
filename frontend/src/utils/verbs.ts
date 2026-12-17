/** Short labels for what a person can do with a resource. The full phrase stays as the accessible name and in the opened row.
 * Fixed order: List, View, View secrets, Check out, Check out SSH/RDP, SSH, SSH as admin, RDP as admin, Rotate. */
const SHORT: [phrase: string, short: string][] = [
  ['List', 'List'],
  ['View the password', 'View'],
  ['View secrets', 'View secrets'],
  ['Check out the account', 'Check out'],
  ['Check out the password for SSH', 'Check out SSH'],
  ['Check out the password for RDP', 'Check out RDP'],
  ['SSH as a named user', 'SSH'],
  ['RDP as a named user', 'RDP'],
  ['SSH as admin', 'SSH as admin'],
  ['RDP as admin', 'RDP as admin'],
  ['Rotate the password', 'Rotate'],
]

export interface Verb { short: string; full: string }

/** The verbs of a row, short label plus full phrase, in the fixed order. A phrase this list does not know is kept whole and goes last, in the order given. */
export function verbsFor(actions: string[]): Verb[] {
  const wanted = new Set(actions)
  const known = SHORT.filter(([phrase]) => wanted.has(phrase)).map(([full, short]) => ({ short, full }))
  const knownPhrases = new Set(SHORT.map(([p]) => p))
  const other = [...wanted].filter(a => !knownPhrases.has(a)).map(a => ({ short: a, full: a }))
  return [...known, ...other]
}

/** The verbs as plain text for a row ("List, View, Check out SSH"). */
export function verbsText(actions: string[]): string {
  return verbsFor(actions).map(v => v.short).join(', ')
}
