// Access map exports (5.62.0): the image, the PDF and the CSV. Pure parts here (counts that reconcile, the CSV rows, the evidence text,
// the size caps, the light palette); the browser parts (canvas, print window) are in components/accessMap/mapExport.ts.
import { activePolicies } from './accessMapText'
import type { MapDir, MapKind, MapNode, MapPathRow, MapSnapshots, MapTotals } from '../types/accessMap'
import { CONFIG_SENTENCE, KIND_PLURAL, plural } from './accessMapText'
import { toCsv, type ExportSection } from './export'

/** Twice the drawn size, capped by area (16 million pixels, the limit of canvas on phone browsers) and by 8,000 px on the long side. */
export const PNG_MAX_AREA = 16_000_000
export const PNG_MAX_SIDE = 8_000

export function pngPlan(width: number, height: number): { scale: number } | null {
  for (const scale of [2, 1.5, 1]) {
    const w = Math.ceil(width * scale)
    const h = Math.ceil(height * scale)
    if (w * h <= PNG_MAX_AREA && Math.max(w, h) <= PNG_MAX_SIDE) return { scale }
  }
  return null
}

export const PNG_TOO_LARGE = 'This map is too large to export as an image. Export it as a PDF, or as a CSV, which lists every path.'

/** The always-light palette of the exports: copied from the Light block of index.css (a test compares them, so a change there is noticed). */
export const LIGHT_TOKENS: Record<string, string> = {
  '--color-bg': '#F5F6F8', '--color-bg-card': '#FFFFFF', '--color-bg-elevated': '#FFFFFF', '--color-bg-subtle': '#F0F2F5', '--color-bg-hover': '#E9ECF1',
  '--color-border': '#DCE0E6', '--color-border-sub': '#E8EBF0', '--color-border-input': '#80879A', '--color-text': '#16191F', '--color-text-dim': '#4A5261',
  '--color-text-faint': '#646A7C', '--color-accent': '#1662DD', '--color-accent-text': '#1458C6', '--color-accent-dim': '#E8F0FD', '--color-accent-border': '#B7CEF6',
  '--color-focus': '#1662DD', '--color-warn': '#8A5A00', '--color-warn-soft': '#FBF0D9', '--color-s1': '#2A78D6', '--color-s3': '#199E70',
  '--map-ground': '#FBFCFD', '--map-link': '#6B7385', '--map-warn': '#A86A00', '--map-grant': '#7A4FD0', '--map-push': '#15875F', '--map-contain': '#566070',
}

export interface KindCount { kind: MapKind; label: string; drawn: number; notDrawn: number; total: number }

/** Drawn plus not drawn equals the total for every kind (an acceptance test). `drawn` counts each item once. */
export function reconcileCounts(totals: MapTotals, drawn: Record<MapKind, number>): KindCount[] {
  const order: MapKind[] = ['user', 'okta_group', 'group', 'policy', 'resource']
  return order
    .filter(k => (k === 'policy' ? activePolicies(totals) : (totals.distinct[k] ?? 0)) > 0)
    .map(k => {
      const total = k === 'policy' ? activePolicies(totals) : (totals.distinct[k] ?? 0)       // an inactive policy grants nothing: not in the count, as on screen
      const d = Math.min(drawn[k] ?? 0, total)
      return { kind: k, label: KIND_PLURAL[k], drawn: d, notDrawn: total - d, total }
    })
}

export function drawnSentence(counts: KindCount[]): string {
  const drawn = counts.map(c => `${c.drawn.toLocaleString()} of ${c.total.toLocaleString()} ${c.label}`).join(', ')
  const rest = counts.filter(c => c.notDrawn > 0).map(c => `${c.notDrawn.toLocaleString()} ${c.label}`).join(', ')
  return `Drawn: ${drawn}.${rest ? ` Not drawn: ${rest}, in closed branches and "more" lists.` : ''} The CSV lists every path.`
}

export interface EvidenceHeader {
  title: string
  environment: string
  rootLabel: string
  dir: MapDir
  snapshots: MapSnapshots['snapshots']
  asOf: string | null
  exportedBy: string | null
  exportedAt: string
  counts: KindCount[]
  /** Set (the scan's time) when some names or resource groups come from the latest OPA scan, not from the sealed snapshot. */
  namesFromScan?: string | null
}

const fmt = (iso: string | null | undefined) => (iso ? new Date(iso).toISOString().replace('T', ' ').replace(/\.\d+Z$/, ' UTC') : 'not collected')

/** The lines an exported image or PDF carries: title, environment, each snapshot's time and id, who exported and when, what is not drawn. */
export function evidenceLines(h: EvidenceHeader): { label: string; value: string }[] {
  const snap = (k: string) => { const s = h.snapshots[k]; return s ? `${fmt(s.captured_at)} (snapshot ${s.snapshot_id})` : 'not collected' }
  return [
    { label: 'Environment', value: h.environment },
    { label: 'Direction', value: h.dir === 'out' ? 'What it can reach' : 'Who can reach it' },
    { label: 'OPA scan', value: snap('opa_access_state') },
    { label: 'Okta groups and push', value: snap('okta_group_push') },
    { label: 'Okta group rules', value: snap('okta_group_rules') },
    ...(h.namesFromScan ? [{ label: 'Names from', value: `Some names and resource groups come from the latest OPA scan${/^\d{4}-/.test(h.namesFromScan) ? ` (${fmt(h.namesFromScan)})` : ''}, not from the sealed snapshot above. See the Name source column.` }] : []),
    ...(h.asOf ? [{ label: 'As of', value: h.asOf }] : []),
    { label: 'Exported', value: `${fmt(h.exportedAt)}${h.exportedBy ? ` by ${h.exportedBy}` : ''}` },
    { label: 'Contents', value: drawnSentence(h.counts) },
  ]
}

export const EXPORT_PRIVACY = 'This export contains names and e-mail addresses from the map, and the e-mail address of the person exporting.'
export { CONFIG_SENTENCE }

// -- CSV -----------------------------------------------------------------------------------------------
export const CSV_COLUMNS = ['Start', 'Okta group', 'Rule that assigns to the Okta group', 'Push to the OPA group', 'OPA group', 'How the group is named', 'Policy', 'Grant', 'Resource', 'Resource kind', 'Person', 'Name source', 'To review'] as const

function pick(chain: MapPathRow['chain'], kind: MapKind) { return chain.find(n => n.kind === kind) }

/** One row per path (the CSV is never capped). Names are written through toCsv, which neutralises a leading =, +, -, @ (formula injection).
 * A link belongs to the node it leads INTO, in the direction the map was drawn: so "out" reads the rule on the Okta group, the push on the OPA
 * group, how it is named on the policy and the grant on the resource; "in" reads them the other way round. */
export function pathRowsToCsv(rows: MapPathRow[], rootLabel: string, dir: MapDir): Record<string, string>[] {
  return rows.map(r => {
    const og = pick(r.chain, 'okta_group')
    const g = pick(r.chain, 'group')
    const pol = pick(r.chain, 'policy')
    const res = pick(r.chain, 'resource')
    const person = pick(r.chain, 'user')
    const leaf = r.leaf ? `${r.leaf.count.toLocaleString()} ${r.leaf.kind === 'resource' ? 'resources' : 'people'}` : ''
    const push = dir === 'out' ? (og && g?.link && ['pushed', 'push_error', 'in_okta_only'].includes(g.link.kind) ? g.link : null) : (og?.link && ['pushed', 'push_error'].includes(og.link.kind) ? og.link : null)
    const named = dir === 'out' ? pol?.link : g?.link
    const grant = dir === 'out' ? res?.link : pol?.link
    return {
      Start: rootLabel,
      'Okta group': og?.label ?? '',
      'Rule that assigns to the Okta group': og ? (og.link?.rules?.length ? og.link.rules.join('; ') : 'No rule') : '',
      'Push to the OPA group': push ? (push.kind === 'in_okta_only' ? 'Not in the OPA group' : `${push.caption}${push.matched_by_name && !push.caption.includes('by name') ? ' (matched by name)' : ''}`) : '',
      'OPA group': g?.label ?? '',
      'How the group is named': named?.kind === 'assignment' ? 'By assignment' : named?.kind === 'named' ? 'Named in policy' : '',
      Policy: pol?.label ?? '',
      Grant: grant?.kind === 'grant' ? grant.caption : '',
      Resource: res ? res.label : r.leaf?.kind === 'resource' ? leaf : '',
      'Resource kind': res ? res.sub.split(',')[0] : '',
      Person: person ? person.label : r.leaf?.kind === 'user' ? leaf : '',
      'Name source': res ? (res.name_from === 'latest_scan' && res.hierarchy_from === 'latest_scan' ? 'Latest scan (name and resource group)' : res.name_from === 'latest_scan' ? 'Latest scan (name)' : res.hierarchy_from === 'latest_scan' ? 'Latest scan (resource group)' : 'Sealed snapshot') : '',
      'To review': r.review ? 'Yes' : '',
    }
  })
}

export function csvForPaths(rows: Record<string, string>[], title: string): string {
  const section: ExportSection = { title, rows }
  return toCsv([section])
}

export function nodeLabel(n: MapNode): string { return n.label }
export { plural }
