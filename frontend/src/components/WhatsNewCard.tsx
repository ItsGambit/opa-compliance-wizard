import { useState } from 'react'
import { X } from 'lucide-react'
import { useWhatsNew, useWhoami } from '../api/hooks'
import { WHATS_NEW_COPY } from '../types/observability'
import { canAdminFrom } from '../utils/whoami'

const DISMISS_KEY = 'ocw.whatsnew.dismissed'

function dayOf(iso: string | null | undefined): string {
  if (!iso) return ''
  const d = new Date(iso)
  return Number.isNaN(d.getTime()) ? '' : d.toLocaleDateString(undefined, { day: 'numeric', month: 'short' })
}

function dismissedVersion(): string | null {
  try { return window.localStorage.getItem(DISMISS_KEY) } catch { return null }
}

/** After an upgrade (spec 8.2): administrators see, on the Overview, what the new version changed: the headline, the three most
 * important lines, the result of the 30-minute check, "Read all changes" (Updates page) and "Dismiss" (remembered for this version, per
 * browser). Shown only for an upgrade (there is a version it came from); never for a first install. The text is plain text from the
 * changelog that shipped with the release. */
export function WhatsNewCard() {
  const { data: whoami } = useWhoami()
  const canAdmin = canAdminFrom(whoami)
  const { data } = useWhatsNew(canAdmin)
  const [hidden, setHidden] = useState(false)
  if (!canAdmin || !data || hidden || !data.from_version || !data.entries?.length) return null
  if (dismissedVersion() === data.to_version) return null
  const headline = data.entries[0].headline
  const lines = (data.highlights ?? []).slice(0, 3)
  const date = dayOf(data.installed_at)
  const title = WHATS_NEW_COPY.card_title.replace('{version}', data.to_version).replace(' on {date}', date ? ` on ${date}` : '')
  return (
    <section aria-labelledby="whats-new-title" data-testid="whats-new-card" className="card flex flex-col gap-2 p-4">
      <div className="flex items-start gap-3">
        <div className="min-w-0 flex-1">
          <h2 id="whats-new-title" className="m-0 text-[0.9375rem] font-semibold text-text">
            {title} <span className="font-normal text-text-dim">{WHATS_NEW_COPY.card_link}</span>
          </h2>
          <p className="m-0 mt-1 text-sm font-medium text-text">{headline}</p>
        </div>
        <button type="button" className="btn-secondary btn-sm shrink-0" onClick={() => {
          try { window.localStorage.setItem(DISMISS_KEY, data.to_version) } catch { /* private mode: dismissed for this view only */ }
          setHidden(true)
        }}>
          <X size={14} aria-hidden="true" />{WHATS_NEW_COPY.dismiss}
        </button>
      </div>
      {lines.length > 0 && (
        <ul className="m-0 flex list-disc flex-col gap-0.5 pl-5 text-sm text-text-dim">
          {lines.map(l => <li key={l}>{l}</li>)}
        </ul>
      )}
      <div className="flex flex-wrap items-center gap-x-4 gap-y-1 text-sm">
        <a href="#/updates" className="text-accent-text underline">{WHATS_NEW_COPY.read_all}</a>
        {data.settle_passed === true && <span className="text-text-dim">{WHATS_NEW_COPY.passed}</span>}
      </div>
    </section>
  )
}
