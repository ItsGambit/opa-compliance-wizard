import type { ReactNode } from 'react'

/** Icon-and-word status chip: the word is always there, colour is never the only signal. 12 px, the type floor. */
export type Tone = 'ok' | 'warn' | 'bad' | 'info' | 'neutral' | 'outline'

const TONE_CLASSES: Record<Tone, string> = {
  ok: 'bg-win-soft text-win',
  warn: 'bg-warn-soft text-warn',
  bad: 'bg-loss-soft text-loss',
  info: 'bg-accent-dim text-accent-text',
  neutral: 'bg-neutral-soft text-neutral',
  outline: 'bg-transparent text-text-dim border border-border-input',
}

export function Badge({ tone, children, dot, title }: { tone: Tone; children: ReactNode; dot?: boolean; title?: string }) {
  return (
    <span
      title={title}
      className={`inline-flex items-center gap-1.5 rounded-full px-2 py-0.5 text-xs font-semibold leading-5 whitespace-nowrap ${TONE_CLASSES[tone]}`}
    >
      {dot && <span aria-hidden="true" className="h-2 w-2 shrink-0 rounded-full bg-current" />}
      {children}
    </span>
  )
}
