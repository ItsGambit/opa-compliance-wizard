// 5.69.0: the storage encryption endpoints (server/serve.py: /api/storage/*). Administrators only.
import type { StepUpRequired } from '../types'
import type { StorageChange, StorageView } from '../types/storage'
import { apiFetch } from './client'

export function fetchStorageStatus(): Promise<StorageView> { return apiFetch('/api/storage/status') }
export function checkStorageNow(): Promise<{ started: boolean; message: string }> { return apiFetch('/api/storage/check', { method: 'POST', body: JSON.stringify({}) }) }
export function acknowledgeStorage(): Promise<StorageView> { return apiFetch('/api/storage/acknowledge', { method: 'POST', body: JSON.stringify({}) }) }
/** Needs the Settings unlock; in hosted mode the answer is a step-up request (202) and the browser finishes it, like every settings save. */
export function saveStorageChange(change: StorageChange): Promise<StorageView | StepUpRequired> {
  return apiFetch('/api/storage/settings', { method: 'POST', body: JSON.stringify(change) })
}
