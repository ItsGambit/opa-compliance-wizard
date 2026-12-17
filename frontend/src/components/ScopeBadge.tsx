import { Badge } from './ui/Badge'

/** 5.71.0: what the archive keeps, as a neutral badge ("Archive keeps: curated events" / "Archive keeps: every event") with its description. The words
 * match Settings ("Curated events only", "Everything") and the sheets the server writes (report_sheet.SCOPE_WORDS; a test compares them). Neutral on
 * purpose: neither scope is a warning. */
export const SCOPE_TEXT = {
  curated: 'Archive keeps: curated events',
  every: 'Archive keeps: every event',
} as const

export const SCOPE_DESCRIPTION = {
  curated: "The event types OCW's reports and Change history use, sealed and never pruned. Other Okta events, such as sign-on to individual apps and account lockouts, are not kept.",
  every: 'Every Okta System Log event is kept. Events outside the curated set are not sealed and can be pruned by retention.',
} as const

/** The server says "all" (Settings), "everything" (the sheets) or "curated"; anything else (older server, no archive yet) draws nothing. */
export function scopeKind(scope: string | null | undefined): 'curated' | 'every' | null {
  if (scope === 'all' || scope === 'everything') return 'every'
  if (scope === 'curated') return 'curated'
  return null
}

export function ScopeBadge({ scope, onChange, id }: { scope: string | null | undefined; onChange?: () => void; id: string }) {
  const kind = scopeKind(scope)
  if (!kind) return null
  return (
    <span className="inline-flex flex-wrap items-center gap-x-2 gap-y-0.5" data-testid="scope-badge">
      <Badge tone="neutral">{SCOPE_TEXT[kind]}</Badge>
      <span id={`${id}-desc`} className="text-xs text-text-faint max-w-xl">{SCOPE_DESCRIPTION[kind]}</span>
      {onChange && <button type="button" className="btn-link text-xs max-[759px]:inline-flex max-[759px]:min-h-11 max-[759px]:items-center" onClick={onChange}>Change in Settings</button>}
    </span>
  )
}
