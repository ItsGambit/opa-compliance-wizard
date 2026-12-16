/** 5.53.0: plain-language labels for audit actions whose raw name is not self-explanatory. The raw action stays the entry's
 * title (it is what the search and the exports use); the label is shown beside it. */
import { upgradeActionLabel } from './auditUpgrade'

const LABELS: Record<string, string> = {
  'settings.unlocked': 'Settings and Updates opened with MFA',
  'settings.locked': 'Settings and Updates locked again',
  'settings.access_without_mfa_local': 'Opened without MFA (local mode)',
  'evidence_package.build': 'Evidence package build started',
  'evidence_package.build_finished': 'Evidence package built (compare its sha256 and chain head)',
  'evidence_package.build_failed': 'Evidence package build failed or refused',
  'evidence_package.downloaded': 'Evidence package downloaded',
  'addon.installed': 'Add-on installed on the server',
  'addon.uninstalled': 'Add-on removed from the server',
  'addon.enabled': 'Add-on turned on (MFA approved)',
  'addon.disabled': 'Add-on turned off (MFA approved)',
  'addon.refused': 'Add-on refused: it was not loaded',
  'addon.credentials_saved': 'Folder Builder write credential saved (names only, never values)',
  'addon.credentials_removed': 'Folder Builder write credential removed',
  'storage.status_changed': 'Storage encryption status changed',
  'storage.acknowledged': 'Storage encryption status acknowledged by an administrator',
  'storage.declared': 'Storage declared encrypted by the platform (MFA approved)',
  'storage.declaration_confirmed': 'Storage declaration confirmed',
  'storage.declaration_removed': 'Storage declaration removed',
  'storage.requirement_changed': 'Requirement for encrypted storage changed',
  'storage.blocked': 'Work not started: encrypted storage is required',
  'folder_builder.unlocked': 'Folder Builder unlocked for 10 minutes (MFA approved)',
}

export function auditActionLabel(action: string, details?: Record<string, unknown> | null): string | null {
  return LABELS[action] ?? upgradeActionLabel(action, details)
}
