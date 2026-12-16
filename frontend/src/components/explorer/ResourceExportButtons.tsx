import { useMemo } from 'react'
import type { AccessModel, AccessUser } from '../../types'
import type { AccessResource } from '../../utils/accessResources'
import { personAccessSections, personExportBase } from '../../utils/personAccessExport'
import { resourceRefOf } from '../../utils/resourceRef'
import { useAccessExportLog } from '../../hooks/useAccessExportLog'
import { ExportButtons } from '../ExportButtons'

/** "Export this resource's ways in": the 12-column per-way-in export, for one resource of one person. Audited by ids and the row count. */
export function ResourceExportButtons({ person, model, resource, envId, envName, builtAt }: {
  person: AccessUser; model: AccessModel; resource: AccessResource; envId: string | null; envName: string | null; builtAt?: string | null
}) {
  const log = useAccessExportLog('users')
  const ref = resourceRefOf(resource)
  const sections = useMemo(() => personAccessSections({ person, model, resources: [resource], environmentName: envName, builtAt: builtAt ?? null }), [person, model, resource, envName, builtAt])
  if (!ref) return null
  return (
    <div role="group" aria-label="Export this resource's ways in" className="flex items-center gap-2 flex-wrap" data-env={envId ?? undefined}>
      <span className="text-xs text-text-dim">Export this resource's ways in</span>
      <ExportButtons sections={sections} filenameBase={personExportBase(person.id, builtAt ?? null, false, ref)}
        onExport={format => log({ format, subjectId: person.id, resourceRef: ref, filtered: false, rows: sections[1].rows.length })} />
    </div>
  )
}
