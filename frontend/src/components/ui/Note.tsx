import type { ReactNode } from 'react'
import { CircleAlert, Info, TriangleAlert } from 'lucide-react'

/** An inline notice. status for neutral, info and warn; alert only for a "bad" note that needs action (pass role="alert"). */
type NoteTone = 'neutral' | 'info' | 'warn' | 'bad'

const TONE: Record<NoteTone, string> = {
  neutral: 'bg-bg-subtle border-border text-text-dim',
  info: 'bg-accent-dim border-accent-border text-text',
  warn: 'bg-warn-soft border-warn text-text',
  bad: 'bg-loss-soft border-loss text-text',
}
const ICON_TONE: Record<NoteTone, string> = { neutral: 'text-text-faint', info: 'text-accent-text', warn: 'text-warn', bad: 'text-loss' }

/** role: status (default), alert, or none when the note sits inside a live region that already announces it. */
export function Note({ tone, children, role }: { tone: NoteTone; children: ReactNode; role?: 'status' | 'alert' | 'none' }) {
  const Icon = tone === 'bad' ? CircleAlert : tone === 'warn' ? TriangleAlert : Info
  return (
    <div role={role === 'none' ? undefined : (role ?? 'status')} className={`flex items-start gap-2.5 rounded-[var(--radius)] border px-3.5 py-2.5 text-[0.8125rem] leading-snug ${TONE[tone]}`}>
      <Icon size={16} aria-hidden="true" className={`mt-px shrink-0 ${ICON_TONE[tone]}`} />
      <div className="min-w-0">{children}</div>
    </div>
  )
}
