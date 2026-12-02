import { useId, type ReactNode } from 'react'

/** One setting: title and description on the left, the control on the right; one column under 760 px. The title is a label when
 * htmlFor is given, else a heading. The description's id is `${id}-desc` (id defaults to a generated one) so the control can use it
 * in aria-describedby. */
export function SettingsRow({ title, description, htmlFor, children, id }: {
  title: string
  description?: ReactNode
  htmlFor?: string
  children: ReactNode
  id?: string
}) {
  const generated = useId()
  const base = id ?? generated
  return (
    <div id={id} className="grid grid-cols-1 gap-x-8 gap-y-2 border-b border-border-sub py-[18px] last:border-b-0 min-[760px]:grid-cols-[minmax(200px,280px)_minmax(0,1fr)]">
      <div className="min-w-0">
        {htmlFor
          ? <label htmlFor={htmlFor} className="block text-sm font-semibold text-text">{title}</label>
          : <h3 className="text-sm font-semibold text-text">{title}</h3>}
        {description && <p id={`${base}-desc`} className="mt-1 text-[0.8125rem] leading-snug text-text-dim">{description}</p>}
      </div>
      <div className="min-w-0">{children}</div>
    </div>
  )
}
