import type { UpgradeRun } from '../types'
import { UPGRADE_STEPS } from './upgradeFlow'

/** What the maintenance answer carries while the application is down: the run's step and the steps done so far (5.60.0).
 * nginx answers every request with the maintenance page (status 503) from the "switching" step until the upgrade is over; the updater
 * writes this data into that page at every step. Reading it keeps the step list moving through the restart. */
export interface MaintenanceProgress {
  /** Format version of the facts block the maintenance page carries (1 today). */
  v?: number
  mode: string
  step: string | null
  step_no: number
  step_total: number
  expected_seconds: number
  started_at: string | null
  /** When the current step began (server clock), or null. */
  step_started_at: string | null
  reference: string | null
  steps_done: { step: string; at: string | null; seconds: number | null }[]
  /** How far a long step is, measured by the updater (the backup, putting a backup back), or null. */
  progress?: StepProgress | null
}

export interface StepProgress { phase: string | null; stage?: string | null; pct: number | null; rate_bps?: number | null; eta_s?: number | null; elapsed_s?: number | null }

const PHASE_LABEL: Record<string, string> = { backup: 'Backup', restore: 'Putting the backup back' }

/** "Backup: copying 62 % · about 20 s left" while the copy is measured, then "Backup: checking the copy · elapsed 0:14": a check has
 * no measurable end, so it shows no percent and no time left. Never "100 %" while the step is still working. No time is shown until
 * a rate was measured. The same words as the maintenance page. */
export function progressText(p: StepProgress | null | undefined): string {
  if (!p || !p.phase || !PHASE_LABEL[p.phase]) return ''
  if (p.stage === 'check') {
    if (typeof p.elapsed_s !== 'number') return `${PHASE_LABEL[p.phase]}: checking the copy`
    const s = Math.max(0, Math.floor(p.elapsed_s))
    return `${PHASE_LABEL[p.phase]}: checking the copy · elapsed ${Math.floor(s / 60)}:${String(s % 60).padStart(2, '0')}`
  }
  if (typeof p.pct !== 'number') return ''
  const head = `${PHASE_LABEL[p.phase]}: copying ${Math.min(99, Math.round(p.pct))} %`
  if (typeof p.eta_s !== 'number') return head
  const eta = Math.max(0, Math.floor(p.eta_s))
  return `${head} · ${eta < 60 ? `about ${Math.max(5, 5 * Math.ceil(eta / 5))} s left` : `about ${Math.max(1, Math.round(eta / 60))} min left`}`
}

function readProgress(d: any): StepProgress | null {
  if (!d || typeof d !== 'object' || typeof d.phase !== 'string') return null
  const stage = d.stage === 'check' ? 'check' : 'copy'
  if (stage === 'copy' && typeof d.pct !== 'number') return null
  return { phase: d.phase, stage, pct: typeof d.pct === 'number' ? d.pct : null, rate_bps: typeof d.rate_bps === 'number' ? d.rate_bps : null,
    eta_s: typeof d.eta_s === 'number' ? d.eta_s : null, elapsed_s: typeof d.elapsed_s === 'number' ? d.elapsed_s : null }
}

const BLOCK = /<script type="application\/json" id="ocw-progress">([\s\S]*?)<\/script>/

/** The progress data inside a maintenance page, or null for anything else (a proxy error page, JSON, an empty body). */
export function parseMaintenanceProgress(text: string | null | undefined): MaintenanceProgress | null {
  if (!text || text.length > 200_000) return null
  const m = BLOCK.exec(text)
  if (!m) return null
  try {
    const d = JSON.parse(m[1])
    if (!d || d.v !== 1 || typeof d.mode !== 'string') return null
    const ids = new Set(UPGRADE_STEPS.map(s => s.id))
    const done = Array.isArray(d.steps_done)
      ? d.steps_done.filter((s: any) => s && typeof s.step === 'string' && ids.has(s.step)).map((s: any) => ({
        step: s.step as string, at: typeof s.at === 'string' ? s.at : null, seconds: typeof s.seconds === 'number' ? s.seconds : null,
      }))
      : []
    return {
      mode: d.mode, step: typeof d.step === 'string' && ids.has(d.step) ? d.step : null,
      step_no: Number(d.step_no) || 0, step_total: Number(d.step_total) || UPGRADE_STEPS.length,
      expected_seconds: Number(d.expected_seconds) || 0, started_at: typeof d.started_at === 'string' ? d.started_at : null,
      step_started_at: typeof d.step_started_at === 'string' && !Number.isNaN(Date.parse(d.step_started_at)) ? d.step_started_at : null,
      reference: typeof d.reference === 'string' ? d.reference : null, steps_done: done, progress: readProgress(d.progress),
    }
  } catch { return null }
}

/** Put what the maintenance page says over the last run this page knew. Never goes backwards: a step already done stays done, and
 * the current step only moves forward. Returns the run unchanged when the page is for a different run. */
export function overlayOutage(run: UpgradeRun, mp: MaintenanceProgress | null): UpgradeRun {
  if (!mp) return run
  if (mp.reference && run.correlation_id && mp.reference !== run.correlation_id) return run
  const known = new Set((run.steps_done ?? []).map(s => s.step))
  const extra = mp.steps_done.filter(s => !known.has(s.step)).map(s => ({
    step: s.step, at: s.at ?? run.updated_at ?? new Date(0).toISOString(), seconds: s.seconds ?? 0, detail: {},
  }))
  const order = (id: string | null | undefined) => UPGRADE_STEPS.findIndex(s => s.id === id)
  const step = mp.step && order(mp.step) > order(run.step) ? mp.step : run.step
  const all = [...(run.steps_done ?? []), ...extra] as NonNullable<UpgradeRun['steps_done']>
  const prog = mp.progress ? { progress: mp.progress } : {}
  if (step === run.step) return extra.length || mp.progress ? { ...run, steps_done: all, ...prog } : run
  // a step that began during the outage: the server's own time for it, else the time the step before it finished
  const began = mp.step_started_at ?? all.map(s => s.at).filter(Boolean).sort().pop()
  return { ...run, step, steps_done: all, ...prog, ...(began ? { step_started_at: began } : {}) }
}

/** What one ask of the server came back with. */
export type PollResult =
  | { kind: 'answer'; run: UpgradeRun | null }              // the application answered (the run it knows, or none)
  // `last` is the run from the last answer still in the page's cache (used when this page has only just opened on a stopped server)
  | { kind: 'maintenance'; progress: MaintenanceProgress; last?: UpgradeRun | null }  // nginx answered with the maintenance page
  | { kind: 'down'; last?: UpgradeRun | null }              // nothing usable: 502, 504, a bare 503, no connection
  | { kind: 'refused'; run: UpgradeRun | null }             // the application answered but not with the status (locked): it is up

/** What the Updates page knows about the run it is watching.
 * - idle: no run in progress. - live: the application answers and the run is going. - away: the application does not answer
 * (stopped for the backup, the switch or the restart); the last known steps stay, moved on by the maintenance page.
 * - back: the application answers again and the run is over. */
export interface Watch {
  phase: 'idle' | 'live' | 'away' | 'back'
  run: UpgradeRun | null
  /** The latest maintenance data for this run (kept while a single ask fails without it). */
  outage: MaintenanceProgress | null
}

export const NO_WATCH: Watch = { phase: 'idle', run: null, outage: null }

const running = (r: UpgradeRun | null | undefined) => !!r && r.result === null && !!r.step

/** The next state after one ask. Feeding the same result twice changes nothing, and a run never moves backwards while the server is away. */
export function advanceWatch(w: Watch, r: PollResult): Watch {
  if (r.kind === 'answer' || r.kind === 'refused') {
    const run = r.run ?? (r.kind === 'refused' ? w.run : null)
    if (running(run)) return { phase: 'live', run, outage: null }
    const watched = w.phase === 'live' || w.phase === 'away' || w.phase === 'back'
    // the application is up but could not say how the run ended (locked): keep the last steps on screen as "back", never as "away"
    return { phase: watched && run ? 'back' : 'idle', run, outage: null }
  }
  const base = running(w.run) ? w.run! : running(r.last) ? r.last! : null
  // no run in progress that this page knows of: remember what the maintenance page says, nothing else
  if (!base) return r.kind === 'maintenance' && w.outage !== r.progress ? { ...w, outage: r.progress } : w
  if (r.kind === 'maintenance') {
    const same = !r.progress.reference || !base.correlation_id || r.progress.reference === base.correlation_id
    return { phase: 'away', run: overlayOutage(base, r.progress), outage: same ? r.progress : w.outage }
  }
  return w.phase === 'away' && w.run === base ? w : { ...w, run: base, phase: 'away' }
}

/** Seconds to wait before asking again after `failures` failed asks in a row: 1 s while it answers (every step of a fast upgrade is
 * seen), then slower, never more than 8 s. */
export function retryDelayMs(failures: number): number {
  if (failures <= 1) return 1000
  return Math.min(8000, 1000 + (failures - 1) * 1000)
}

let streak = 0
/** The page's poll counts its failures here so the interval can back off; any answer resets it. */
export const pollStreak = { fail: () => { streak += 1 }, ok: () => { streak = 0 }, get: () => streak }

const SIZED = new Set(['backing_up', 'restoring'])
const SLOW_STEPS = new Set(['backup', 'restarting', 'health_check'])

function spent(seconds: number): string {
  const e = Math.max(0, Math.round(seconds))
  return e >= 60 ? `${Math.floor(e / 60)} min ${e % 60} s` : `${e} s`
}

/** One sentence about how long the current step has taken and, for the two phases whose length follows the archive's size (the
 * backup and putting a backup back), the updater's estimate. No estimate is shown for any other step: there is none to quote. */
export function phaseNote(step: string | null | undefined, mp: MaintenanceProgress | null, elapsedSeconds: number | null, progress?: StepProgress | null): string {
  if (!step || !SLOW_STEPS.has(step)) return ''
  // A measured progress belongs to the step that produced it. The backup's last progress stays in the run state after the step
  // ends, and must not be printed under a later step (the lab saw "Backup: checking the copy" under the health checks).
  const raw = progress ?? mp?.progress
  const mine = raw && (raw.phase === 'backup' ? step === 'backup' : true) ? raw : null
  const measured = progressText(mine)
  if (measured) return `${measured}. ${elapsedSeconds == null ? '' : `It has run for ${spent(elapsedSeconds)}.`}`.trim()
  const ran = elapsedSeconds == null ? '' : `It has run for ${spent(elapsedSeconds)}.`
  const expected = mp && SIZED.has(mp.mode) && mp.step === step ? mp.expected_seconds : 0
  if (!expected) return ran
  const est = expected < 90 ? `about ${Math.max(10, Math.round(expected / 10) * 10)} seconds` : `about ${Math.ceil(expected / 60)} minutes`
  const lead = `Estimated from the archive's size: ${est}.`
  if (elapsedSeconds == null) return lead
  return elapsedSeconds > expected * 1.25 ? `${lead} ${ran} It is taking longer than estimated and is still working.` : `${lead} ${ran}`
}

/** What the server is doing while it does not answer, from the maintenance page's own state. */
const AWAY_TEXT: Record<string, string> = {
  backing_up: 'The server is paused while the updater makes a safety copy of the stored data',
  upgrading: 'The server is restarting',
  rolling_back: 'The upgrade did not pass its checks. The server is restarting on the previous version',
  restoring: 'The updater is putting back the backup it made at the start of the upgrade',
  rolled_back: 'The previous version has been put back and is starting',
  restored: 'The backup from the start of the upgrade has been put back. The previous version is starting',
  needs_operator: 'The upgrade stopped and the service is stopped. An administrator needs to act on the server',
}

/** Where an administrator reads what happened, on the server itself (the application is not there to show it). */
export function reportCommandText(reference: string | null | undefined): string {
  return `To read what happened, run this on the server: sudo ocw-updater status --report ${reference && /^[A-Za-z0-9._-]{1,64}$/.test(reference) ? reference : '<reference>'}`
}

/** "The server is restarting: step 7 of 9, restarting." for the banner and the live region, from the last known state. */
export function restartingText(run: UpgradeRun, mp: MaintenanceProgress | null = null): string {
  const idx = UPGRADE_STEPS.findIndex(s => s.id === run.step)
  const n = idx >= 0 ? idx + 1 : Math.max(1, run.steps_done?.length ?? 1)
  const lead = (mp && AWAY_TEXT[mp.mode]) || 'The server is not answering'
  if (mp?.mode === 'needs_operator') return `${lead}. ${reportCommandText(mp.reference ?? run.correlation_id)}`
  return `${lead}: step ${n} of ${UPGRADE_STEPS.length}, ${(UPGRADE_STEPS[Math.max(idx, 0)]?.title ?? '').toLowerCase()}.`
}
