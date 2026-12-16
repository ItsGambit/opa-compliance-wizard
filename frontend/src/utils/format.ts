export function labelize(key: string): string {
  return key.replace(/_/g, ' ').replace(/\b\w/g, c => c.toUpperCase())
}

/** Renders an ISO timestamp (e.g. a System Log `published` field) in the
 * viewer's local timezone, falling back to the raw string for anything
 * that doesn't parse as a date rather than showing "Invalid Date". */
export function formatDateTime(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleString(undefined, { dateStyle: 'medium', timeStyle: 'short' })
}

/** formatDateTime plus the time zone ("21 Oct 2026, 02:20 UTC"): used where the server's and the reader's zones can differ (5.51.0). */
export function formatDateTimeZone(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  // (dateStyle/timeStyle cannot be combined with timeZoneName: that throws in browsers, so the fields are spelled out)
  return d.toLocaleString(undefined, { day: 'numeric', month: 'short', year: 'numeric', hour: 'numeric', minute: '2-digit', timeZoneName: 'short' })
}

/** A calendar date ("2026-12-10", a day with no time of day) in the same style as formatDateOnly, with NO zone conversion: a day is a day, not a UTC midnight
 * that reads as the day before west of Greenwich (5.69.0 design review H1). */
export function formatCalendarDate(day: string | null | undefined): string {
  const m = /^(\d{4})-(\d{2})-(\d{2})/.exec(day ?? '')
  if (!m) return day || '—'
  return new Date(Number(m[1]), Number(m[2]) - 1, Number(m[3])).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })
}

/** Today plus `offsetDays` as "YYYY-MM-DD" in the viewer's own calendar (not UTC). */
export function localIsoDay(offsetDays = 0): string {
  const d = new Date()
  d.setDate(d.getDate() + offsetDays)
  return `${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`
}

/** "Oct 12, 2026": a date without a time, in the viewer's zone (5.66.0: one date style beside formatDateTimeZone). */
export function formatDateOnly(iso: string | null | undefined): string {
  if (!iso) return '—'
  const d = new Date(iso)
  if (Number.isNaN(d.getTime())) return iso
  return d.toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' })
}

/** Renders a value for on-screen display — empty/null/undefined become an
 * em dash so a field reads as "known to be empty" rather than looking
 * broken. Use `cellValue` instead for exports, where a plain empty string
 * is more useful for downstream processing. */
export function displayValue(value: unknown): string {
  if (value === null || value === undefined || value === '') return '—'
  if (Array.isArray(value) && value.length === 0) return '—'
  return cellValue(value)
}

/** Renders a value as plain text with no placeholder for empty — the
 * export-friendly counterpart to displayValue. */
export function cellValue(value: unknown): string {
  if (value === null || value === undefined) return ''
  if (typeof value === 'boolean') return value ? 'Yes' : 'No'
  if (Array.isArray(value)) return value.map(v => cellValue(v)).join(', ')
  if (typeof value === 'object') return JSON.stringify(value)
  return String(value)
}

/** "Example-All-Users +2": the first name and how many more there are. */
export function firstPlusMore(names: string[]): string {
  if (names.length === 0) return ''
  return names.length === 1 ? names[0] : `${names[0]} +${names.length - 1}`
}
