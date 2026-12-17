import type { AccessModel, EnvironmentsResponse } from '../types'
import type { AccessResource } from './accessResources'
import { findByRef } from './resourceRef'

/** The order of checks for the full resource page (5.70.0). Every function here is pure: the page asks them in this order, and nothing is rendered
 * or requested before the answer of the one before it.
 *   1. the environment in the link against the active one (no model request until they match)
 *   2. the model request: 409 no_active_environment, 403 denied, 404 no_scan (never starts a scan), 200
 *   3. the 200's own environment_id against the link's (a race)
 *   4. the person, the resource ref, and whether anyone has access */

export type EnvironmentGate =
  | { kind: 'wait' }                         // the environment list has not arrived yet: ask nothing
  | { kind: 'none' }                         // no environment is active
  | { kind: 'ok' }
  | { kind: 'other'; name: string | null }   // the link was made in another environment; named only if it is in the caller's own list

/** The id of the active environment from the list the app already holds: `active_id`, else the id of the row carrying the active name. */
export function activeEnvironmentId(envs: EnvironmentsResponse | undefined): string | null {
  if (!envs) return null
  if (envs.active_id) return envs.active_id
  if (!envs.active) return null
  return envs.environments.find(e => e.name === envs.active)?.id ?? null
}

export function environmentGate(routeEnv: string, envs: EnvironmentsResponse | undefined): EnvironmentGate {
  if (!envs) return { kind: 'wait' }
  if (!envs.active && !envs.active_id) return { kind: 'none' }
  const activeId = activeEnvironmentId(envs)
  if (activeId !== null && activeId === routeEnv) return { kind: 'ok' }
  // Fail closed: an active environment whose id cannot be read is treated as another one.
  return { kind: 'other', name: envs.environments.find(e => e.id === routeEnv)?.name ?? null }
}

export type ModelFailure = 'no_environment' | 'denied' | 'no_scan' | 'error'

/** What an error of the model request means for the page. A 409 without the reason is an ordinary error, not "no environment". */
export function classifyModelFailure(status: number | undefined, reason: string | undefined): ModelFailure {
  if (status === 409 && reason === 'no_active_environment') return 'no_environment'
  if (status === 403 && reason === 'shared_permission_denied') return 'denied'
  if (status === 404 && reason === 'no_scan') return 'no_scan'
  return 'error'
}

/** A 200 whose environment is not the link's (or does not say which it is) is the other-environment state: nothing from it is shown. */
export function modelMatchesLink(model: Pick<AccessModel, 'environment_id'>, routeEnv: string): boolean {
  return !!model.environment_id && model.environment_id === routeEnv
}

export type PageResolution =
  | { kind: 'person_gone' }
  | { kind: 'ambiguous' }
  | { kind: 'resource_gone' }
  | { kind: 'no_access' }
  | { kind: 'page'; resource: AccessResource; index: number; resources: AccessResource[] }

/** Looks up the person and the resource ref. `personResources` is the person's own list (the same rows as the list view); `allResources` is only
 * called on a miss, to tell "this resource exists but gives the person no way in" from "this resource is not in the scan". */
export function resolvePage(model: Pick<AccessModel, 'users'>, userId: string, ref: string, personResources: AccessResource[], allResources: () => AccessResource[]): PageResolution {
  if (!model.users.some(u => u.id === userId)) return { kind: 'person_gone' }
  const named = personResources.filter(r => r.resolution.kind === 'resolved' && !r.uncounted)
  const mine = findByRef(named, ref)
  if (mine.status === 'ambiguous') return { kind: 'ambiguous' }
  if (mine.status === 'found') return { kind: 'page', resource: mine.resource, index: named.indexOf(mine.resource), resources: named }
  const anywhere = findByRef(allResources(), ref)
  if (anywhere.status === 'ambiguous') return { kind: 'ambiguous' }
  return anywhere.status === 'found' ? { kind: 'no_access' } : { kind: 'resource_gone' }
}
