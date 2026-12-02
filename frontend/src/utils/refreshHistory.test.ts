import { describe, expect, it } from 'vitest'
import type { RefreshHistoryRun } from '../types'
import { durationText, refreshHistorySentence } from './refreshHistory'

const R = (outcome: RefreshHistoryRun['outcome'], seconds: number | null = 10): RefreshHistoryRun => ({ started_at: '2026-12-01T00:00:00.000Z', seconds, outcome, trigger: 'manual' })

describe('refresh history wording', () => {
  it('prints the spec sentence', () => {
    const runs = [...Array.from({ length: 28 }, () => R('ok')), R('failed_part'), R('failed_part')]
    expect(refreshHistorySentence(runs)).toBe('Last 30 refreshes: 28 completed, 2 with a failed part')
  })
  it('adds stopped runs, says "refresh" for one, and handles none', () => {
    expect(refreshHistorySentence([R('ok'), R('stopped')])).toBe('Last 2 refreshes: 1 completed, 1 stopped')
    expect(refreshHistorySentence([R('ok')])).toBe('Last 1 refresh: 1 completed')
    expect(refreshHistorySentence([])).toBe('No refresh has finished yet.')
  })
  it('writes durations in words', () => {
    expect(durationText(45)).toBe('45 s'); expect(durationText(200)).toBe('3 min 20 s'); expect(durationText(3900)).toBe('1 h 05 min'); expect(durationText(null)).toBe('length not recorded')
  })
})
