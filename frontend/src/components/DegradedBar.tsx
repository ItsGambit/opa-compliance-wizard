import { useEffect, useRef, useState } from 'react'
import { CircleCheck, TriangleAlert } from 'lucide-react'
import { useAppStatus, useServerHealth, useWhoami } from '../api/hooks'
import { ServerHealthBanner } from './ServerHealthBanner'
import { DEGRADED_BAR, ERROR_TABLE, type StatusPart, type StatusResponse } from '../types/observability'
import { canAdminFrom } from '../utils/whoami'
import { formatDateTimeZone } from '../utils/format'

type PartKey = StatusPart['key']

/** Fills `{name}` slots. A slot with no value takes its whole sentence or bracket with it, so the bar never shows "{free}" or "as of undefined". */
export function fillCopy(text: string, values: Record<string, string | null | undefined>): string {
  let out = text
  for (const [k, v] of Object.entries(values)) {
    if (v) out = out.split(`{${k}}`).join(v)
  }
  out = out.replace(/ \([^()]*\{[a-z_]+\}[^()]*\)/g, '')
  out = out.replace(/ You are seeing data as of \{as_of\}\./g, '')
  return out
}

/** The sentences the bar shows for this state, per role (spec 11.2). Empty when this person has nothing to be told yet (a viewer on a full disk). */
export function degradedMessages(status: StatusResponse, canAdmin: boolean): { key: string; text: string; action?: string; href?: string }[] {
  if (status.state === 'maintenance') {
    return [{ key: 'maintenance', text: `${ERROR_TABLE.maintenance.error} ${ERROR_TABLE.maintenance.what_to_do}` }]
  }
  const extra = status as StatusResponse & { as_of?: string | null; disk_free?: string | null; vendor?: string | null }
  const out: { key: string; text: string; action?: string; href?: string }[] = []
  for (const part of status.parts ?? []) {
    if (part.state !== 'degraded') continue
    const key = part.key as PartKey
    if (key === 'database') {
      const c = DEGRADED_BAR.database
      out.push(canAdmin
        ? { key, text: c.admin, action: c.admin_action }
        : { key, text: `${c.viewer} ${status.alerting_on ? c.viewer_alerting_on : c.viewer_alerting_off}` })
    } else if (key === 'disk') {
      if (canAdmin) out.push({ key, text: fillCopy(DEGRADED_BAR.disk.admin, { free: extra.disk_free }), action: DEGRADED_BAR.disk.admin_action })
    } else if (key === 'okta' || key === 'opa') {
      const c = DEGRADED_BAR.vendor
      out.push({ key, text: fillCopy(canAdmin ? c.admin : c.viewer, { vendor: key === 'okta' ? 'Okta' : 'OPA', as_of: extra.as_of ? formatDateTimeZone(extra.as_of) : null }), action: canAdmin ? c.admin_action : undefined })
    } else if (key === 'errors') {
      // a storm of unexpected errors puts a banner on the site, so it stands out
      if (canAdmin) out.push({ key, text: DEGRADED_BAR.errors.admin, action: DEGRADED_BAR.errors.admin_action, href: '#/logs?level=ERROR' })
    } else if (key === 'scheduler') {
      if (canAdmin) out.push({ key, text: DEGRADED_BAR.scheduler.admin, action: DEGRADED_BAR.scheduler.admin_action })
    }
  }
  return out
}

/** The notice bar under the top bar, for everyone (spec 11.2). Not dismissible while the state lasts. Entering is announced assertively
 * (a new role="alert" element), leaving politely ("Everything is working again.", for 10 seconds). It never takes focus. The 5.58.2
 * critical banner for administrators merges into this bar: one bar, never two. */
export function DegradedBar() {
  const { data: status } = useAppStatus()
  const { data: whoami } = useWhoami()
  const canAdmin = canAdminFrom(whoami)
  const { data: serverHealth } = useServerHealth(canAdmin)
  const [recovered, setRecovered] = useState(false)
  const wasBad = useRef(false)

  const messages = status ? degradedMessages(status, canAdmin) : []
  const bad = messages.length > 0
  useEffect(() => {
    if (!status) return
    if (bad) { wasBad.current = true; setRecovered(false); return }
    if (wasBad.current) {
      wasBad.current = false
      setRecovered(true)
      const id = setTimeout(() => setRecovered(false), DEGRADED_BAR.recovered.seconds * 1000)
      return () => clearTimeout(id)
    }
  }, [status, bad])

  // 5.59.0: the 5.58.2 critical banner for administrators is this bar's critical form: while the server reports a critical condition the
  // administrator sees the one red bar (with the diagnostics button), not a second bar beneath it.
  //
  // The two live regions below are ALWAYS in the page and only their content comes and goes: screen readers announce a change inside a
  // region they already know, and often miss one that appears together with its text. The alert region is assertive (entering a bad
  // state), the status region polite (leaving it). Nothing here takes focus.
  const critical = canAdmin && serverHealth?.severity === 'critical'
  return (
    <>
      {critical && <ServerHealthBanner canAdmin onOpenHealth={() => { window.location.hash = '#/health' }} />}
      <div role="alert" data-testid="degraded-bar-alert">
        {bad && !critical && (
          <div data-testid="degraded-bar" className="w-full border-b border-warn bg-warn-soft px-4 py-2 text-[0.8125rem] text-text">
            <ul className="m-0 flex list-none flex-col gap-1 p-0">
              {messages.map(m => (
                <li key={m.key} className="flex items-start gap-2">
                  <TriangleAlert size={16} aria-hidden="true" className="mt-px shrink-0 text-warn" />
                  <span className="min-w-0 flex-1">
                    {m.text}
                    {m.action && <> <a href={m.href ?? '#/health'} className="font-semibold text-accent-text underline">{m.action}</a></>}
                  </span>
                </li>
              ))}
            </ul>
          </div>
        )}
      </div>
      <div role="status" aria-live="polite" data-testid="degraded-bar-status">
        {recovered && !bad && !critical && (
          <div data-testid="degraded-bar-recovered" className="flex w-full items-center gap-2 border-b border-win bg-win-soft px-4 py-2 text-[0.8125rem] text-text">
            <CircleCheck size={16} aria-hidden="true" className="shrink-0 text-win" />
            {DEGRADED_BAR.recovered.viewer}
          </div>
        )}
      </div>
    </>
  )
}
