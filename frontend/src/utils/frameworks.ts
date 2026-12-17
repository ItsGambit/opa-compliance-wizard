// 5.71.0: helpers for the three framework groupings (SOC 2, ISO/IEC 27001:2022, SOX ITGC). The items, notes and fixed texts come from the
// server (GET /api/frameworks); nothing here repeats them. Relation is shown as a word, never as a score.
import type { ComplianceControlMapping, ComplianceReportDef, FrameworkId, FrameworkInfo, FrameworksResponse, MappingConfidence } from '../types'
import { DEFAULT_FRAMEWORK, FRAMEWORK_IDS } from './route'

export const RELATION_WORD: Record<MappingConfidence, string> = {
  high: 'Closely related',
  medium: 'Partly related',
  low_medium: 'Loosely to partly related',
  low: 'Loosely related',
}

/** The word column header and the picker's options. The order is the picker's order. */
export const FRAMEWORK_OPTIONS: { id: FrameworkId; label: string }[] = [
  { id: 'soc2', label: 'SOC 2' },
  { id: 'iso27001_2022', label: 'ISO/IEC 27001:2022' },
  { id: 'sox_itgc', label: 'SOX ITGC' },
]

/** Column and tab wording per framework: what an item is called, and what the list's ids column says. */
export const FRAMEWORK_WORDS: Record<FrameworkId, { item: string; column: string; tab: string }> = {
  soc2: { item: 'criterion', column: 'Criteria', tab: 'Criterion' },
  iso27001_2022: { item: 'control', column: 'Annex A', tab: 'Annex A section' },
  sox_itgc: { item: 'objective', column: 'Objectives', tab: 'SOX area' },
}

export function asFramework(value: string | null | undefined): FrameworkId {
  return (FRAMEWORK_IDS as readonly string[]).includes(value ?? '') ? (value as FrameworkId) : (DEFAULT_FRAMEWORK as FrameworkId)
}

export function frameworkOf(data: FrameworksResponse | undefined, id: FrameworkId): FrameworkInfo | undefined {
  return data?.frameworks.find(f => f.id === id)
}

/** A report's mappings under one framework, in the framework's own item order when the framework's items are known (the order the groupings and the
 * package use), otherwise in the order the server sent them. */
export function mappingsOf(def: ComplianceReportDef, framework: string, info?: FrameworkInfo): ComplianceControlMapping[] {
  const own = (def.controls ?? []).filter(c => c.framework === framework)
  if (!info?.items.length) return own
  const index = new Map(info.items.map((i, n) => [i.id, n]))
  return [...own].sort((a, b) => (index.get(a.id) ?? 1e9) - (index.get(b.id) ?? 1e9))
}

/** The area ids (tabs) a report belongs to under one framework: the SOC 2 family of "CC6.1", an ISO Annex A section, a SOX area. */
export function areasOf(def: ComplianceReportDef, info: FrameworkInfo | undefined, framework: string): string[] {
  const byId = new Map((info?.items ?? []).map(i => [i.id, i.area]))
  const out = mappingsOf(def, framework).map(c => byId.get(c.id) ?? (framework === 'soc2' ? c.id.split('.')[0] : ''))
  return [...new Set(out.filter(Boolean))]
}

/** "SOC 2 CC6.1" or "ISO/IEC 27001:2022, Annex A, 5.15", from the framework's own cite form. */
export function citeOf(info: FrameworkInfo | undefined, framework: string, id: string): string {
  return info ? info.cite.replace('{id}', id) : `${framework} ${id}`
}

/** One id with its own relation in words: "5.15 Partly related". The word is text, never only an accessible name, so every reader gets it. */
export function relationLabel(m: ComplianceControlMapping): string {
  return m.confidence ? `${m.id} ${RELATION_WORD[m.confidence]}` : m.id
}
