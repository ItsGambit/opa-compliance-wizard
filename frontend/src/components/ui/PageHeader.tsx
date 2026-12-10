import { useEffect, useState, type ReactNode } from 'react'
import { ActionMenu, type ActionMenuItem } from '../ActionMenu'

const NARROW_QUERY = '(max-width: 759px)'

/** True under 760 px. Read from the viewport, as the page's own padding and the top bar are. */
export function useNarrow(): boolean {
  const get = () => typeof window.matchMedia === 'function' && window.matchMedia(NARROW_QUERY).matches
  const [narrow, setNarrow] = useState(get)
  useEffect(() => {
    if (typeof window.matchMedia !== 'function') return
    const mq = window.matchMedia(NARROW_QUERY)
    const on = () => setNarrow(mq.matches)
    on()
    mq.addEventListener('change', on)
    return () => mq.removeEventListener('change', on)
  }, [])
  return narrow
}

/** The head of every page: a group label above a 28 px title, an optional count, a subtitle, and the page's actions. Under 760 px the
 * `primary` action stays visible and the rest move into a "More actions" menu (`moreActions`); when a page gives no menu items they
 * simply wrap, so nothing is ever hidden. */
export function PageHeader({ group, title, count, subtitle, actions, moreActions, primary, status, actionsBelow, inlineSubtitle }: {
  group?: string
  title: ReactNode
  count?: ReactNode
  subtitle?: ReactNode
  actions?: ReactNode
  /** The same actions as menu items, used instead of `actions` on a narrow screen. */
  moreActions?: ActionMenuItem[]
  primary?: ReactNode
  status?: ReactNode
  /** Put the actions on their own row under the subtitle, so a long subtitle keeps its full width (the Overview has five). */
  actionsBelow?: boolean
  /** A one-line subtitle sits beside the title instead of under it (the Access Explorer, so its map starts higher). */
  inlineSubtitle?: boolean
}) {
  const narrow = useNarrow()
  const folded = narrow && !!moreActions?.length
  return (
    <header className="flex flex-col gap-1.5">
      <div className="flex flex-wrap items-start justify-between gap-x-6 gap-y-3">
        <div className="min-w-0">
          {group && <div className="text-xs font-medium text-text-faint">{group}</div>}
          <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
            <h1 className="text-2xl font-semibold leading-tight text-text min-[760px]:text-[1.75rem]">{title}</h1>
            {count && <span className="text-sm text-text-faint tabular-nums">{count}</span>}
            {status}
            {inlineSubtitle && subtitle && <p className="m-0 text-sm leading-normal text-text-dim">{subtitle}</p>}
          </div>
        </div>
        {(actions || primary || folded) && !actionsBelow && (
          <div className="flex flex-wrap items-center gap-2">
            {folded ? <ActionMenu label="More actions" items={moreActions!} /> : actions}
            {primary}
          </div>
        )}
      </div>
      {subtitle && !inlineSubtitle && <p className="max-w-[78ch] text-sm leading-normal text-text-dim">{subtitle}</p>}
      {(actions || primary || folded) && actionsBelow && (
        <div className="mt-1.5 flex flex-wrap items-center gap-2">
          {folded ? <ActionMenu label="More actions" items={moreActions!} /> : actions}
          {primary}
        </div>
      )}
    </header>
  )
}
