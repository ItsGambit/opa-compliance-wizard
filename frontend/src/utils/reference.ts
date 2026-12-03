// 5.59.0: the "Reference" every error and log line carries (spec 6.1 and 11.1). The id on the wire is 12 hex digits; people see it
// grouped, `3f9a-1c2b-77d0`. The word "correlation id" never appears in the UI.

/** '3f9a1c2b77d0' -> '3f9a-1c2b-77d0'. Anything that is not 12 hex digits comes back unchanged. */
export function formatReference(id: string | null | undefined): string {
  const c = (id ?? '').trim().toLowerCase()
  return /^[0-9a-f]{12}$/.test(c) ? `${c.slice(0, 4)}-${c.slice(4, 8)}-${c.slice(8, 12)}` : (id ?? '')
}

/** Finds a reference anywhere in a text (grouped or not) and returns the 12-hex id, or null. */
export function parseReference(text: string | null | undefined): string | null {
  const m = /\b([0-9a-fA-F]{4})-?([0-9a-fA-F]{4})-?([0-9a-fA-F]{4})\b/.exec(text ?? '')
  return m ? (m[1] + m[2] + m[3]).toLowerCase() : null
}

/** The hash that opens the Logs page on one reference (administrators). */
export function logsHrefForReference(id: string): string {
  const ref = parseReference(id)
  return ref ? `#/logs?ref=${ref}` : '#/logs'
}

/** The hash that opens the Logs page on an error kind in the last hour: what the bell item and the critical banner link to. */
export function logsHrefForErrors(): string {
  return '#/logs?level=ERROR&range=1h'
}

/** The hash that opens the Audit Log. The Audit Log page takes its search from `takeAuditSearch`, so a caller stores the reference first. */
export const AUDIT_LOG_HASH = '#/audit_log'
