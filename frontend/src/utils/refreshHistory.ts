import type { RefreshHistoryRun } from '../types'

export interface RefreshHistorySummary { total: number; ok: number; failed: number; stopped: number }

export function summarizeRefreshHistory(runs: readonly RefreshHistoryRun[]): RefreshHistorySummary {
  return { total: runs.length, ok: runs.filter(r => r.outcome === 'ok').length, failed: runs.filter(r => r.outcome === 'failed_part').length, stopped: runs.filter(r => r.outcome === 'stopped').length }
}

/** "Last 30 refreshes: 28 completed, 2 with a failed part". Counts of zero are left out. */
export function refreshHistorySentence(runs: readonly RefreshHistoryRun[]): string {
  const s = summarizeRefreshHistory(runs)
  if (s.total === 0) return 'No refresh has finished yet.'
  const parts = [`${s.ok} completed`]
  if (s.failed) parts.push(`${s.failed} with a failed part`)
  if (s.stopped) parts.push(`${s.stopped} stopped`)
  return `Last ${s.total} refresh${s.total === 1 ? '' : 'es'}: ${parts.join(', ')}`
}

/** "45 s", "3 min 20 s", "1 h 05 min". */
export function durationText(seconds: number | null): string {
  if (seconds === null) return 'length not recorded'
  const s = Math.round(seconds)
  if (s < 60) return `${s} s`
  if (s < 3600) return `${Math.floor(s / 60)} min ${String(s % 60).padStart(2, '0')} s`
  return `${Math.floor(s / 3600)} h ${String(Math.floor((s % 3600) / 60)).padStart(2, '0')} min`
}

export const OUTCOME_WORDS: Record<RefreshHistoryRun['outcome'], string> = { ok: 'Completed', failed_part: 'A part failed', stopped: 'Stopped' }
