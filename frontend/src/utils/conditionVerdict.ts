import type { AccessPolicy, PolicyRule } from '../types'

/** What the conditions across a resource's ways in add up to. Only ways in through an ACTIVE policy count: an inactive policy gives no access, so
 * it neither adds a condition nor makes a resource risky. The scan lists conditions on each rule; it does not say whether several conditions
 * on one rule all apply, so the verdict only states what is listed. */
export interface VerdictLine { policy: AccessPolicy; rule: PolicyRule; inactive: boolean }

export type ConditionKind = 'mfa' | 'approval' | 'gateway' | 'recording'

export interface VerdictChip {
  kind: ConditionKind | 'varies' | 'risk'
  text: string
  /** The longer wording for the tooltip and the accessible name. */
  title: string
}

export interface ConditionVerdict {
  /** Ways in through an active policy, and through an inactive one. */
  activeWays: number
  inactiveWays: number
  /** Conditions listed on every active way in. */
  chips: VerdictChip[]
  /** True when the active ways in do not list the same conditions. */
  varies: boolean
  /** Some active way in lists neither MFA nor an approval. */
  risky: boolean
  /** "On every way in: …", "On this way in: …", "No condition is listed on every way in.", "No condition is listed.", or '' without an active way in. */
  line: string
}

const NUM = (v: unknown): number | null => (typeof v === 'number' && Number.isFinite(v) && v > 0 ? v : null)

/** The one place a duration from a policy is worded, so a list, a chip and an export never disagree and nothing is rounded:
 * 45 -> "45 s", 90 -> "1 min 30 s", 3600 -> "60 min", 5400 -> "90 min", 28800 -> "8 h" (whole hours from 2 h up). */
export function durationText(seconds: number): string {
  const s = Math.round(seconds)
  if (s < 60) return `${s} s`
  if (s >= 7200 && s % 3600 === 0) return `${s / 3600} h`
  const m = Math.floor(s / 60)
  return s % 60 === 0 ? `${m} min` : `${m} min ${s % 60} s`
}

/** "30–60 min" when both ends share a whole unit, else "90 s to 8 h". */
export function durationRange(low: number, high: number): string {
  const a = durationText(low), b = durationText(high)
  const ua = a.match(/^\d+ (min|h)$/), ub = b.match(/^\d+ (min|h)$/)
  return ua && ub && ua[1] === ub[1] ? `${a.replace(/ (min|h)$/, '')}–${b}` : `${a} to ${b}`
}

interface Way { kinds: Set<ConditionKind>; mfaSeconds: (number | null)[]; approvalSeconds: number[] }

function wayOf(rule: PolicyRule): Way {
  const way: Way = { kinds: new Set(), mfaSeconds: [], approvalSeconds: [] }
  for (const c of rule.conditions) {
    const v = c.condition_value ?? {}
    if (c.condition_type === 'mfa') { way.kinds.add('mfa'); way.mfaSeconds.push(NUM(v.re_auth_frequency_in_seconds)) }
    else if (c.condition_type === 'access_request') { way.kinds.add('approval'); const e = NUM(v.expires_after_seconds); if (e !== null) way.approvalSeconds.push(e) }
    else if (c.condition_type === 'gateway') { way.kinds.add('gateway'); if (v.session_recording) way.kinds.add('recording') }
  }
  return way
}

function mfaText(values: (number | null)[]): string {
  const nums = [...new Set(values.filter((n): n is number => n !== null))].sort((a, b) => a - b)
  const once = values.some(n => n === null)
  if (nums.length === 0) return 'once per session'
  const range = nums.length === 1 ? `every ${durationText(nums[0])}` : `every ${durationRange(nums[0], nums[nums.length - 1])}`
  return once ? `once per session, ${range}` : range
}

export function conditionVerdict(lines: VerdictLine[]): ConditionVerdict {
  const active = lines.filter(l => !l.inactive)
  const inactiveWays = lines.length - active.length
  if (active.length === 0) return { activeWays: 0, inactiveWays, chips: [], varies: false, risky: false, line: '' }
  const ways = active.map(l => wayOf(l.rule))
  const common = (['mfa', 'approval', 'gateway', 'recording'] as ConditionKind[]).filter(k => ways.every(w => w.kinds.has(k)))
  const varies = ways.some(w => w.kinds.size !== ways[0].kinds.size || [...w.kinds].some(k => !ways[0].kinds.has(k)))
  const risky = ways.some(w => !w.kinds.has('mfa') && !w.kinds.has('approval'))
  const chips: VerdictChip[] = []
  for (const kind of common) {
    if (kind === 'mfa') {
      const t = mfaText(ways.flatMap(w => w.mfaSeconds))
      chips.push({ kind, text: `MFA · ${t}`, title: `MFA ${t} (any second factor)` })
    } else if (kind === 'approval') {
      const all = [...new Set(ways.flatMap(w => w.approvalSeconds))].sort((a, b) => a - b)
      chips.push({ kind, text: all.length ? `Approval · ${all.map(durationText).join(', ')}` : 'Approval', title: all.length ? `Approval needed; each approval lasts ${all.map(durationText).join(', ')}` : 'Approval needed' })
    } else if (kind === 'gateway') chips.push({ kind, text: 'Gateway', title: 'The connection goes through a gateway' })
    else chips.push({ kind, text: 'Recording', title: 'The gateway records the session' })
  }
  if (varies) chips.push({ kind: 'varies', text: 'Varies by way in', title: 'The ways in do not all list the same conditions. Open the ways in to see each.' })
  if (risky) chips.push({ kind: 'risk', text: 'No MFA or approval', title: 'At least one active way in lists neither MFA nor an approval.' })
  const names = common.length ? chips.filter(c => c.kind !== 'varies' && c.kind !== 'risk').map(c => c.text).join(', ') : ''
  const line = active.length === 1
    ? (common.length ? `On this way in: ${names}` : 'No condition is listed.')
    : (common.length ? `On every way in: ${names}` : 'No condition is listed on every way in.')
  return { activeWays: active.length, inactiveWays, chips, varies, risky, line }
}
