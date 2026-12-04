/** 5.60.0: the Updates page keeps every step on screen while the application is paused, stopped and restarted by an upgrade. */
import { afterEach, describe, expect, it, vi } from 'vitest'
import { ApiError, fetchUpgradeStatus } from '../api/client'
import { makeRun } from '../test/upgradeFixtures'
import type { UpgradeRun } from '../types'
import { NO_WATCH, advanceWatch, overlayOutage, parseMaintenanceProgress, phaseNote, pollStreak, reportCommandText, restartingText, retryDelayMs, type MaintenanceProgress, type Watch } from './upgradeOutage'

const IDS = ['validated', 'downloaded', 'staged', 'preflight', 'backup', 'switching', 'restarting', 'health_check', 'completed']
const done = (n: number) => IDS.slice(0, n).map((step, i) => ({ step, at: `2026-10-21T02:30:${String(10 + i * 5).padStart(2, '0')}Z`, seconds: 3 + i }))
const REF = 'upg-7f3a9c2e'

/** The run as the application last reported it: on step `n` (1-based) with the steps before it done. */
const at = (n: number, over: Partial<UpgradeRun> = {}) => makeRun({ result: null, step: IDS[n - 1], seconds: null, steps_done: done(n - 1), step_started_at: '2026-10-21T02:30:30Z', health: [], ...over })

function progress(n: number, over: Partial<MaintenanceProgress> = {}): MaintenanceProgress {
  return { mode: 'upgrading', step: IDS[n - 1], step_no: n, step_total: 9, expected_seconds: 60, started_at: '2026-10-21T02:30:02Z', step_started_at: `2026-10-21T02:31:${String(n).padStart(2, '0')}Z`, reference: REF, steps_done: done(n - 1), ...over }
}

/** The maintenance page as nginx sends it: the data sits in a block no browser runs. */
function page(p: MaintenanceProgress | Record<string, unknown>): string {
  return `<!doctype html><html><head><meta http-equiv="refresh" content="5"><title>OPA Compliance Wizard</title></head><body><main><h1>Upgrading. Back shortly.</h1></main>`
    + `<script type="application/json" id="ocw-progress">${JSON.stringify({ v: 1, ...p }).replace(/</g, '\\u003c')}</script></body></html>`
}

const ids = (w: Watch) => (w.run?.steps_done ?? []).map(s => s.step)

describe('reading the maintenance page', () => {
  it('finds the steps, the current step, its start time and the estimate', () => {
    const p = parseMaintenanceProgress(page(progress(7, { mode: 'restoring', expected_seconds: 400 })))!
    expect(p).toMatchObject({ mode: 'restoring', step: 'restarting', step_no: 7, step_total: 9, expected_seconds: 400, reference: REF, step_started_at: '2026-10-21T02:31:07Z' })
    expect(p.steps_done.map(s => s.step)).toEqual(IDS.slice(0, 6))
  })

  it('is null for anything that is not that page', () => {
    for (const text of ['', null, undefined, '<html><body><h1>502 Bad Gateway</h1></body></html>', '{"error":"locked"}',
      '<script type="application/json" id="ocw-progress">not json</script>', page({ v: 2, mode: 'upgrading' }), page({ mode: 7 }), 'x'.repeat(200_001)]) {
      expect(parseMaintenanceProgress(text as string)).toBeNull()
    }
  })

  it('drops step names it does not know and values of the wrong type', () => {
    const p = parseMaintenanceProgress(page({ mode: 'upgrading', step: '<img onerror=x>', step_no: 'x', steps_done: [{ step: 'backup', at: 5, seconds: 'long' }, { step: 'rm -rf' }, null], step_started_at: 'yesterday' }))!
    expect(p.step).toBeNull()
    expect(p.step_no).toBe(0)
    expect(p.step_started_at).toBeNull()
    expect(p.steps_done).toEqual([{ step: 'backup', at: null, seconds: null }])
  })

  it('reaches the page through a failed request: a 503 with the page becomes an error that carries the progress', async () => {
    const answer = (status: number, body: string) => vi.fn(async () => ({ ok: false, status, type: 'basic', text: async () => body, headers: new Headers() }) as unknown as Response)
    vi.stubGlobal('fetch', answer(503, page(progress(6))))
    const err = await fetchUpgradeStatus().catch(e => e)
    expect(err).toBeInstanceOf(ApiError)
    expect(err.status).toBe(503)
    expect(err.maintenance.step).toBe('switching')

    vi.stubGlobal('fetch', answer(502, '<html><body>502 Bad Gateway</body></html>'))
    const bad = await fetchUpgradeStatus().catch(e => e)
    expect(bad.status).toBe(502)
    expect(bad.maintenance ?? null).toBeNull()

    vi.stubGlobal('fetch', answer(502, page(progress(6))))                     // only nginx's own 503 is trusted to be the page
    expect((await fetchUpgradeStatus().catch(e => e)).maintenance ?? null).toBeNull()

    vi.stubGlobal('fetch', answer(503, '{"error":"The archive is busy"}'))      // the application's own JSON error still reads as before
    const own = await fetchUpgradeStatus().catch(e => e)
    expect(own.message).toBe('The archive is busy')
    expect(own.maintenance ?? null).toBeNull()
  })
  afterEach(() => { vi.unstubAllGlobals() })
})

describe('putting the page over the last known run', () => {
  it('adds the steps finished while the server was away and moves the current step forward, with the server\'s start time', () => {
    const r = overlayOutage(at(5), progress(7))
    expect(r.step).toBe('restarting')
    expect(r.steps_done!.map(s => s.step)).toEqual(IDS.slice(0, 6))
    expect(r.step_started_at).toBe('2026-10-21T02:31:07Z')
  })

  it('never moves backwards and ignores another run\'s page', () => {
    const ahead = at(8)
    expect(overlayOutage(ahead, progress(6))).toBe(ahead)
    expect(overlayOutage(at(5), progress(7, { reference: 'upg-00000000' })).step).toBe('backup')
    expect(overlayOutage(at(5), null).step).toBe('backup')
  })

  it('falls back to the end of the step before when the page has no start time for the step', () => {
    expect(overlayOutage(at(5), progress(6, { step_started_at: null })).step_started_at).toBe('2026-10-21T02:30:30Z')
  })
})

describe('watching a run through the outage', () => {
  it('a completed upgrade: live, away at the backup, every step from the maintenance page, 502s in between, back with the result', () => {
    let w = advanceWatch(NO_WATCH, { kind: 'answer', run: at(4) })
    expect(w.phase).toBe('live')
    w = advanceWatch(w, { kind: 'answer', run: at(5) })
    const seen: string[] = [w.run!.step!]
    for (const r of [
      { kind: 'maintenance', progress: progress(5, { mode: 'backing_up', expected_seconds: 240 }) } as const,
      { kind: 'down' } as const,                                               // a bare 502 while nginx reloads
      { kind: 'maintenance', progress: progress(6) } as const,
      { kind: 'maintenance', progress: progress(7) } as const,
      { kind: 'down' } as const, { kind: 'down' } as const,
      { kind: 'maintenance', progress: progress(8) } as const,
    ]) {
      w = advanceWatch(w, r)
      expect(w.phase).toBe('away')
      seen.push(w.run!.step!)
    }
    expect(seen).toEqual(['backup', 'backup', 'backup', 'switching', 'restarting', 'restarting', 'restarting', 'health_check'])
    expect(ids(w)).toEqual(IDS.slice(0, 7))
    expect(w.outage!.step).toBe('health_check')                                // the last page is kept through the bare failures

    w = advanceWatch(w, { kind: 'answer', run: makeRun({ steps_done: done(9) }) })
    expect(w).toMatchObject({ phase: 'back', outage: null })
    expect(w.run!.result).toBe('completed')
    expect(ids(w)).toEqual(IDS)
  })

  it('the same result twice changes nothing (the page may work it out more than once)', () => {
    const live = advanceWatch(NO_WATCH, { kind: 'answer', run: at(5) })
    const away = advanceWatch(live, { kind: 'maintenance', progress: progress(7) })
    expect(advanceWatch(away, { kind: 'maintenance', progress: progress(7) })).toEqual(away)
    const down = advanceWatch(away, { kind: 'down' })
    expect(advanceWatch(down, { kind: 'down' })).toBe(down)
  })

  it('the new version answers while the run is still checking it: the run stays live, nothing is called finished', () => {
    let w = advanceWatch(NO_WATCH, { kind: 'answer', run: at(5) })
    w = advanceWatch(w, { kind: 'maintenance', progress: progress(7) })
    w = advanceWatch(w, { kind: 'answer', run: at(8) })                        // the new code is up; health checks are running
    expect(w).toMatchObject({ phase: 'live', outage: null })
    expect(w.run!.step).toBe('health_check')
    w = advanceWatch(w, { kind: 'maintenance', progress: progress(8) })        // the page is still up for everyone else
    expect(w.phase).toBe('away')
    expect(w.run!.step).toBe('health_check')
  })

  it('a failed run: the page says the previous version is coming back, then the application answers with the rollback', () => {
    let w = advanceWatch(NO_WATCH, { kind: 'answer', run: at(5) })
    w = advanceWatch(w, { kind: 'maintenance', progress: progress(8) })
    w = advanceWatch(w, { kind: 'maintenance', progress: progress(7, { mode: 'rolling_back' }) })
    expect(w.run!.step).toBe('health_check')                                   // the list does not jump back
    expect(w.outage!.mode).toBe('rolling_back')
    expect(restartingText(w.run!, w.outage)).toMatch(/did not pass its checks\. The server is restarting on the previous version/)
    w = advanceWatch(w, { kind: 'answer', run: makeRun({ result: 'rolled_back', step: 'rolled_back', failed_step: 'health_check', reason_code: 'health_healthz', steps_done: done(7) }) })
    expect(w.phase).toBe('back')
    expect(w.run!.result).toBe('rolled_back')
  })

  it('a restored run: the page says the backup is being put back, with its estimate, and the result comes from the application', () => {
    let w = advanceWatch(NO_WATCH, { kind: 'answer', run: at(5) })
    w = advanceWatch(w, { kind: 'maintenance', progress: progress(7, { mode: 'restoring', expected_seconds: 700 }) })
    expect(restartingText(w.run!, w.outage)).toBe('The updater is putting back the backup it made at the start of the upgrade: step 7 of 9, restarting.')
    expect(phaseNote(w.run!.step, w.outage, 65)).toBe('Estimated from the archive\'s size: about 12 minutes. It has run for 1 min 5 s.')
    w = advanceWatch(w, { kind: 'answer', run: makeRun({ result: 'rolled_back', step: 'rolled_back', failed_step: 'restarting', reason_code: 'archive_damaged', steps_done: done(6) }) })
    expect(w.phase).toBe('back')
  })

  it('a run that needs an operator: the page stays up, the steps stay, and the text says who has to act', () => {
    let w = advanceWatch(NO_WATCH, { kind: 'answer', run: at(7) })
    w = advanceWatch(w, { kind: 'maintenance', progress: progress(7, { mode: 'needs_operator' }) })
    expect(w.phase).toBe('away')
    expect(restartingText(w.run!, w.outage)).toBe('The upgrade stopped and the service is stopped. An administrator needs to act on the server. To read what happened, run this on the server: sudo ocw-updater status --report upg-7f3a9c2e')
    expect(reportCommandText('x; rm -rf /')).toMatch(/--report <reference>$/)   // only a plain reference is ever put in a command
  })

  it('a page opened on a stopped server starts from the last answer it still has', () => {
    const w = advanceWatch(NO_WATCH, { kind: 'maintenance', progress: progress(7), last: at(5) })
    expect(w.phase).toBe('away')
    expect(w.run!.step).toBe('restarting')
    expect(advanceWatch(NO_WATCH, { kind: 'down', last: at(5) })).toMatchObject({ phase: 'away' })
    expect(advanceWatch(NO_WATCH, { kind: 'down' })).toBe(NO_WATCH)            // nothing known: nothing invented
    expect(advanceWatch(NO_WATCH, { kind: 'maintenance', progress: progress(7) })).toMatchObject({ phase: 'idle', run: null })
  })

  it('a locked answer means the application is up: the steps come from the notice and it is never shown as away', () => {
    let w = advanceWatch(NO_WATCH, { kind: 'answer', run: at(5) })
    w = advanceWatch(w, { kind: 'maintenance', progress: progress(7) })
    w = advanceWatch(w, { kind: 'refused', run: at(8) })
    expect(w).toMatchObject({ phase: 'live', outage: null })
    w = advanceWatch(w, { kind: 'refused', run: makeRun({ steps_done: done(9) }) })
    expect(w.phase).toBe('back')
  })

  it('with no run at all it stays idle', () => {
    expect(advanceWatch(NO_WATCH, { kind: 'answer', run: null })).toMatchObject({ phase: 'idle', run: null })
    expect(advanceWatch(NO_WATCH, { kind: 'answer', run: makeRun() }).phase).toBe('idle')   // an old finished run is history, not a result to announce
  })
})

describe('asking again', () => {
  it('every 1 s while the server answers, slower while it does not, never slower than 8 s', () => {
    expect([0, 1, 2, 3, 4, 7, 8, 50].map(retryDelayMs)).toEqual([1000, 1000, 2000, 3000, 4000, 7000, 8000, 8000])
  })
  it('counts failures in a row and starts again at the first answer', () => {
    pollStreak.ok()
    pollStreak.fail(); pollStreak.fail(); pollStreak.fail()
    expect(retryDelayMs(pollStreak.get())).toBe(3000)
    pollStreak.ok()
    expect(retryDelayMs(pollStreak.get())).toBe(1000)
  })
})

describe('how long a step takes', () => {
  it('quotes an estimate only for the backup and for putting a backup back, and says so when it is passed', () => {
    const backup = progress(5, { mode: 'backing_up', expected_seconds: 240 })
    expect(phaseNote('backup', backup, 30)).toBe('Estimated from the archive\'s size: about 4 minutes. It has run for 30 s.')
    expect(phaseNote('backup', backup, 400)).toBe('Estimated from the archive\'s size: about 4 minutes. It has run for 6 min 40 s. It is taking longer than estimated and is still working.')
    expect(phaseNote('backup', progress(5, { mode: 'backing_up', expected_seconds: 40 }), null)).toBe('Estimated from the archive\'s size: about 40 seconds.')
  })
  it('gives the elapsed time and no estimate for the restart and the health checks', () => {
    expect(phaseNote('restarting', progress(7), 12)).toBe('It has run for 12 s.')
    expect(phaseNote('health_check', null, 75)).toBe('It has run for 1 min 15 s.')
    expect(phaseNote('backup', progress(7, { mode: 'backing_up', expected_seconds: 240 }), 5)).toBe('It has run for 5 s.')   // an estimate for another step is not this step's
  })
  it('says nothing for the quick steps or without a time', () => {
    expect(phaseNote('staged', progress(3), 4)).toBe('')
    expect(phaseNote('restarting', null, null)).toBe('')
    expect(phaseNote(null, null, 3)).toBe('')
  })
})

describe('progress inside a long step', () => {
  it('says "Backup: copying 62 % · about 1 min left" from measured numbers, and no time before a rate was measured', async () => {
    const { progressText } = await import('./upgradeOutage')
    expect(progressText({ phase: 'backup', pct: 62, rate_bps: 9e6, eta_s: 70 })).toBe('Backup: copying 62 % · about 1 min left')
    expect(progressText({ phase: 'backup', stage: 'copy', pct: 62, rate_bps: 9e6, eta_s: 18 })).toBe('Backup: copying 62 % · about 20 s left')
    expect(progressText({ phase: 'backup', pct: 3, rate_bps: 0, eta_s: null })).toBe('Backup: copying 3 %')
    expect(progressText({ phase: 'restore', pct: 99, eta_s: 10 })).toBe('Putting the backup back: copying 99 % · about 10 s left')
  })
  it('shows the check of the copy with its elapsed time, and never 100 % while the step is working', async () => {
    const { progressText } = await import('./upgradeOutage')
    expect(progressText({ phase: 'backup', stage: 'check', pct: null, eta_s: null, elapsed_s: 14 })).toBe('Backup: checking the copy · elapsed 0:14')
    expect(progressText({ phase: 'restore', stage: 'check', pct: null, elapsed_s: 75 })).toBe('Putting the backup back: checking the copy · elapsed 1:15')
    expect(progressText({ phase: 'backup', stage: 'check', pct: null })).toBe('Backup: checking the copy')
    expect(progressText({ phase: 'backup', pct: 100, eta_s: 0 })).not.toContain('100 %')
    const page = `<html><script type="application/json" id="ocw-progress">${JSON.stringify({ v: 1, mode: 'backing_up', step: 'backup', step_no: 5, step_total: 9, expected_seconds: 0, started_at: null, step_started_at: null, reference: REF, steps_done: done(4), progress: { phase: 'backup', stage: 'check', pct: null, rate_bps: null, eta_s: null, elapsed_s: 9 } })}</script></html>`
    const mp = parseMaintenanceProgress(page)!
    expect(mp.progress).toEqual({ phase: 'backup', stage: 'check', pct: null, rate_bps: null, eta_s: null, elapsed_s: 9 })
    expect(phaseNote('backup', mp, 40)).toContain('Backup: checking the copy · elapsed 0:09')
    expect(progressText({ phase: 'weird', pct: 5 })).toBe('')
    expect(progressText(null)).toBe('')
  })
  it('reads the numbers from the maintenance page and puts them over the run, never inventing a time', () => {
    const page = `<html><script type="application/json" id="ocw-progress">${JSON.stringify({ v: 1, mode: 'backing_up', step: 'backup', step_no: 5, step_total: 9, expected_seconds: 0, started_at: null, step_started_at: null, reference: REF, steps_done: done(4), progress: { phase: 'backup', pct: 40, rate_bps: 0, eta_s: null } })}</script></html>`
    const mp = parseMaintenanceProgress(page)!
    expect(mp.progress).toEqual({ phase: 'backup', stage: 'copy', pct: 40, rate_bps: 0, eta_s: null, elapsed_s: null })
    const run = overlayOutage({ correlation_id: REF, step: 'backup', result: null, steps_done: [] } as unknown as UpgradeRun, mp)
    expect(run.progress?.pct).toBe(40)
    expect(phaseNote('backup', mp, 20)).toBe('Backup: copying 40 %. It has run for 20 s.')
  })
})

describe('a measured progress belongs to its own step (lab finding)', () => {
  it("does not print the backup's last progress under a later step", () => {
    const stale = { phase: 'backup', stage: 'check', pct: null, elapsed_s: 58 }
    expect(phaseNote('health_check', null, 6, stale)).not.toMatch(/Backup/)
    expect(phaseNote('backup', null, 6, stale)).toMatch(/Backup: checking the copy/)
  })
})
