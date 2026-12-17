// 5.72.0: the encrypted-backup endpoints (server/serve.py: /api/backups/*). Administrators only. Nothing here adds a key, sets the folder,
// lowers how many backups are kept or deletes a backup: those are commands on the server.
import type { StepUpRequired } from '../types'
import type { BackupChange, BackupsView } from '../types/backups'
import { apiFetch } from './client'

export function fetchBackups(): Promise<BackupsView> { return apiFetch('/api/backups/status') }
/** A check file for a waiting key: a code encrypted to that key alone, as base64. Needs the Settings unlock. */
export function requestKeyCheck(fingerprint: string): Promise<{ file_name: string; data_base64: string }> {
  return apiFetch('/api/backups/challenge', { method: 'POST', body: JSON.stringify({ fingerprint }) })
}
export function confirmKeyCheck(fingerprint: string, code: string): Promise<{ message: string }> {
  return apiFetch('/api/backups/confirm_key', { method: 'POST', body: JSON.stringify({ fingerprint, code }) })
}
export function recordBackupCheck(body: { name: string; fingerprint: string; code: string; variant: 'full' | 'quick' }): Promise<{ message: string }> {
  return apiFetch('/api/backups/real_check', { method: 'POST', body: JSON.stringify(body) })
}
/** Schedule, Back up now, raise how many are kept, restore-test record. In hosted mode the answer is a step-up request (202). */
export function saveBackupChange(change: BackupChange): Promise<BackupsView | StepUpRequired> {
  return apiFetch('/api/backups/settings', { method: 'POST', body: JSON.stringify(change) })
}
