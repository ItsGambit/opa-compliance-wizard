import { verbsText } from './verbs'

/** What one row contributes to its section's caption and summary. All fields are plain text, already worded. */
export interface CaptionRow {
  via: string
  lastUsed: string
  verbs: string[]
  conditions: string
  named: boolean
  notInEffect: boolean
  lastUsedKind: 'used' | 'never' | 'unknown' | 'ambiguous' | 'untracked' | 'loading' | 'error' | 'none'
  risky: boolean
}

export interface SectionCaption {
  via?: string
  lastUsed?: string
  verbs?: string
  conditions?: string
}

/** What all rows of a section share. Only a section of two or more rows has a caption (one row says it itself); a field that differs is left out
 * so each row shows it. Rows still loading or failed never share a last-used caption. */
export function sectionCaption(rows: CaptionRow[]): SectionCaption {
  if (rows.length < 2) return {}
  const same = (get: (r: CaptionRow) => string) => (rows.every(r => get(r) === get(rows[0])) && get(rows[0]) ? get(rows[0]) : undefined)
  const settled = rows.every(r => r.lastUsedKind !== 'loading' && r.lastUsedKind !== 'error' && r.lastUsedKind !== 'none')
  return {
    via: same(r => r.via),
    lastUsed: settled ? same(r => r.lastUsed) : undefined,
    verbs: same(r => verbsText(r.verbs)),
    conditions: same(r => r.conditions),
  }
}

/** "All 8 named: Not used up to last sync (163 days)" and similar: the caption's lead for the shared last-used text. */
export function captionLead(namedCount: number, text: string): string {
  return `All ${namedCount} named: ${text}`
}

/** The one line a collapsed section shows: "1 of 3: Not tracked", "No MFA or approval", "2 not named". Pieces that are zero are left out. */
export function collapsedSummary(rows: CaptionRow[], notNamed: number): string {
  const parts: string[] = []
  const namedRows = rows.filter(r => r.named)
  const untracked = namedRows.filter(r => r.lastUsedKind === 'untracked').length
  const named = namedRows.length
  if (untracked > 0 && named > 0) parts.push(`${untracked} of ${named}: Not tracked`)
  const risky = namedRows.filter(r => r.risky).length
  if (risky > 0) parts.push('No MFA or approval')
  if (notNamed > 0) parts.push(`${notNamed} not named`)
  return parts.join(' · ')
}
