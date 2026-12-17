import { labelize } from '../../utils/format'

const KIND_WORD: Record<string, string> = {
  secret: 'Secret',
  secret_folder: 'Secret folder',
  individual_server: 'Server',
  individual_server_account: 'Server account',
  individual_managed_saas_app_account: 'Managed SaaS app account',
  individual_unmanaged_saas_app_account: 'Unmanaged SaaS app account',
  individual_okta_account: 'Okta account',
  individual_database_account: 'Database account',
  individual_active_directory_account: 'Active Directory account',
}

export function kindWord(kind: string): string {
  if (kind.startsWith('relationship_assignment:')) return `${KIND_WORD[kind.slice('relationship_assignment:'.length)] ?? labelize(kind.slice('relationship_assignment:'.length))} (granted through a relationship)`
  return KIND_WORD[kind] ?? labelize(kind)
}
