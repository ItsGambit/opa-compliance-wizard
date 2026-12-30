import { useState } from 'react'
import { ClipboardCopy } from 'lucide-react'
import { toast } from '../../hooks/useToast'

/** A command or value the person copies: text in a code block with a Copy button, so nothing has to be selected by hand. */
export function CopyBlock({ label, text, breakAll = false }: { label: string; text: string; breakAll?: boolean }) {
  const [copied, setCopied] = useState(false)
  return (
    <div className="mt-2">
      <div className="flex flex-wrap items-start gap-2">
        <pre role="group" aria-label={label} tabIndex={0} className={`min-w-[11rem] flex-1 overflow-x-auto whitespace-pre-wrap ${breakAll ? 'break-all' : '[overflow-wrap:anywhere]'} rounded-[var(--radius-sm)] border border-border-input bg-bg-subtle p-2.5 text-[0.8125rem] text-text`}>{text}</pre>
        <button type="button" className="btn-secondary btn-sm shrink-0 max-sm:min-h-11" aria-label={`Copy: ${label}`}
          onClick={() => { void navigator.clipboard.writeText(text).then(() => { setCopied(true); window.setTimeout(() => setCopied(false), 2000) }, () => toast({ title: 'Could not copy', description: 'Select the text and copy it by hand.', variant: 'error' })) }}>
          <ClipboardCopy size={14} aria-hidden="true" /> <span aria-live="polite">{copied ? 'Copied' : 'Copy'}</span>
        </button>
      </div>
    </div>
  )
}

/** Text with commands in it: a line that starts with "sudo " is shown as copyable code with its own Copy button (R3 design M6 and H2), every other line as
 * text. One component for Settings and System health, so a command is never prose that wraps at its own hyphens. */
export function TextWithCommands({ text, label = 'Command' }: { text: string; label?: string }) {
  const lines = text.split('\n').filter(l => l.length > 0)
  let n = 0
  return (
    <>
      {lines.map((l, i) => l.startsWith('sudo ')
        ? <CopyBlock key={i} label={`${label} ${++n}`} text={l} />
        : <span key={i} className="block">{l}</span>)}
    </>
  )
}
