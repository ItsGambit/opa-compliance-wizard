import { useCallback } from 'react'
import { useEnvironments } from '../api/hooks'
import { logAccessExplorerExport } from '../api/client'

export type ExportView = 'all' | 'users' | 'groups' | 'projects' | 'resource_groups' | 'policies'

/** The file name of an Access Explorer export: the view and the subject's id (never a name), `-filtered` when search or filters narrowed it. */
export function exportFileBase(view: string, subjectId: string | null, filtered: boolean): string {
  return `opa-${view.replace(/_/g, '-')}${subjectId ? `-${subjectId.replace(/[^A-Za-z0-9_-]/g, '')}` : ''}${filtered ? '-filtered' : ''}`
}

/** Records an Access Explorer export in the audit log, by ids and counts only (a failed record never stops the export). */
export function useAccessExportLog(view: ExportView) {
  const { data: environments } = useEnvironments()
  const environment = environments?.active ?? undefined
  return useCallback((o: { format: 'csv' | 'md'; subjectId: string | null; resourceRef?: string; filtered: boolean; rows: number }) => {
    if (environment) void logAccessExplorerExport(environment, { view, format: o.format, subject_id: o.subjectId, ...(o.resourceRef ? { resource_ref: o.resourceRef } : {}), filtered: o.filtered, rows: o.rows }).catch(() => undefined)
  }, [environment, view])
}
