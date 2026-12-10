import { apiFetch } from '../../api/client'
import type {
  CreateGroupResponse,
  CsvRow,
  ExecuteResponse,
  FolderSecurityPolicy,
  NamedRef,
  PreviewResponse,
  Project,
  ResourceGroup,
} from '../../types'

// Every call here goes to the add-on's own prefix; the server answers 404 for all of them while the add-on is off.
const P = '/api/addons/folder-builder'

/** Which credential Folder Builder writes with for the active environment (never a value). */
export interface WriteCredentialStatus {
  environment: string
  write_credential: { opa: boolean; okta: boolean; okta_needed: boolean; mode: 'separate' | 'shared' | 'missing' }
}

export function fetchFolderBuilderStatus(): Promise<WriteCredentialStatus> {
  return apiFetch(`${P}/status`)
}

export function saveWriteCredential(values: { key_id?: string; key_secret?: string; okta_api_token?: string }): Promise<WriteCredentialStatus & { saved: string[] }> {
  return apiFetch(`${P}/credentials`, { method: 'POST', body: JSON.stringify(values) })
}

export function removeWriteCredential(): Promise<{ removed: boolean }> {
  return apiFetch(`${P}/credentials`, { method: 'DELETE' })
}

export function createResourceGroup(name: string, description: string, groupIds: string[]): Promise<{ resource_group: ResourceGroup }> {
  return apiFetch(`${P}/resource_groups`, {
    method: 'POST',
    body: JSON.stringify({ name, description, group_ids: groupIds }),
  })
}

export function createProject(resourceGroupId: string, name: string): Promise<{ project: Project }> {
  return apiFetch(`${P}/resource_groups/${encodeURIComponent(resourceGroupId)}/projects`, {
    method: 'POST',
    body: JSON.stringify({ name }),
  })
}

export function deleteFolder(resourceGroupId: string, projectId: string, folderId: string): Promise<{ deleted: string }> {
  return apiFetch(
    `${P}/resource_groups/${encodeURIComponent(resourceGroupId)}/projects/${encodeURIComponent(projectId)}/folders/${encodeURIComponent(folderId)}`,
    { method: 'DELETE' }
  )
}

export function createGroup(name: string, description: string): Promise<CreateGroupResponse> {
  return apiFetch(`${P}/groups`, { method: 'POST', body: JSON.stringify({ name, description }) })
}

export function addServiceAccountToGroup(groupId: string): Promise<{ added: boolean; group_id: string }> {
  return apiFetch(`${P}/service_account/groups`, { method: 'POST', body: JSON.stringify({ group_id: groupId }) })
}

export function removeUserFromGroup(groupId: string, userName: string): Promise<{ removed: boolean; group_id: string; user_name: string }> {
  return apiFetch(`${P}/groups/${encodeURIComponent(groupId)}/members/${encodeURIComponent(userName)}`, { method: 'DELETE' })
}

export function saveCsv(file: string, rows: CsvRow[]): Promise<{ saved: boolean; file: string; row_count: number }> {
  return apiFetch(`${P}/csv`, { method: 'POST', body: JSON.stringify({ file, rows }) })
}

export function preview(resourceGroupId: string, projectId: string, rows: CsvRow[]): Promise<PreviewResponse> {
  return apiFetch(`${P}/preview`, {
    method: 'POST',
    body: JSON.stringify({ resource_group_id: resourceGroupId, project_id: projectId, rows }),
  })
}

export function execute(resourceGroupId: string, projectId: string, rows: CsvRow[]): Promise<ExecuteResponse> {
  return apiFetch(`${P}/execute`, {
    method: 'POST',
    body: JSON.stringify({ resource_group_id: resourceGroupId, project_id: projectId, rows }),
  })
}

export interface AssignFolderPolicyPayload {
  mode: 'new' | 'existing'
  policy_id?: string
  name?: string
  description?: string
  folder_name: string
  rule_name?: string
  group_refs: NamedRef[]
  workload_role_refs: NamedRef[]
  privileges: Record<string, boolean>
  mfa: { reauth_seconds: number; acr_values: string } | null
}

export function assignFolderPolicy(
  resourceGroupId: string,
  projectId: string,
  folderId: string,
  payload: AssignFolderPolicyPayload
): Promise<{ policy: FolderSecurityPolicy }> {
  return apiFetch(
    `${P}/resource_groups/${encodeURIComponent(resourceGroupId)}/projects/${encodeURIComponent(projectId)}/folders/${encodeURIComponent(folderId)}/policy`,
    { method: 'POST', body: JSON.stringify(payload) }
  )
}
