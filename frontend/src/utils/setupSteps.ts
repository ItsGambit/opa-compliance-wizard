// The first-run checklist's steps (5.57.0). Completion is read from data the app already has; nothing is stored about progress except
// that a person closed the card (per environment, in this browser).
import type { Environment, Overview } from '../types'
import { can } from './environmentRows'

export type SetupStepId = 'environment' | 'refresh' | 'schedule'

export interface SetupStep {
  id: SetupStepId
  title: string
  text: string
  done: boolean
  /** Shown only to someone who can act on it: a step the person cannot do is left out, and so is its share of the progress line. */
  visible: boolean
}

export interface SetupInput {
  /** The active environment exists. */
  hasEnvironment: boolean
  /** The Overview's refresh block (undefined: a server that does not send it, or the Overview is not loaded yet). */
  refresh?: NonNullable<Overview['sources']['refresh']> | null
  /** The active row (the viewer's permissions on it). */
  row?: Environment
}

export function setupSteps({ hasEnvironment, refresh, row }: SetupInput): SetupStep[] {
  const refreshDone = !!(refresh?.last_manual?.finished_at || refresh?.last_scheduled?.finished_at)
  return [
    {
      id: 'environment', title: 'Connect an environment', done: hasEnvironment, visible: true,
      text: 'One OPA team and one Okta org. The Okta URL and API token are required for the System Log archive and every Okta report.',
    },
    {
      id: 'refresh', title: 'Run the first refresh', done: refreshDone, visible: !hasEnvironment || !row || (can(row, 'sync_now') && can(row, 'live_read')),
      text: 'Reads OPA, Okta and the System Log. A full refresh can take up to 45 minutes on a large team.',
    },
    {
      id: 'schedule', title: 'Set the refresh schedule', done: !!refresh?.schedule.enabled, visible: !hasEnvironment || (!!row && can(row, 'sync_settings')),   // nothing is connected yet: show the whole path
      text: 'Every N hours, or once a day at a time you choose. Hourly makes the AD account changes report see changes within the hour.',
    },
  ]
}

/** The steps this person can act on, with how many are done. */
export function progressOf(steps: SetupStep[]): { shown: SetupStep[]; done: number; total: number; next: SetupStep | null } {
  const shown = steps.filter(s => s.visible)
  const done = shown.filter(s => s.done).length
  return { shown, done, total: shown.length, next: shown.find(s => !s.done) ?? null }
}

const DISMISS_PREFIX = 'opa-setup-dismissed:'
export function isSetupDismissed(environmentId: string): boolean {
  try { return localStorage.getItem(DISMISS_PREFIX + environmentId) === '1' } catch { return false }
}
export function dismissSetup(environmentId: string): void {
  try { localStorage.setItem(DISMISS_PREFIX + environmentId, '1') } catch { /* storage blocked: the card shows again next time */ }
}
