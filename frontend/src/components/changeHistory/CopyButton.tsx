import { useState } from 'react'
import { Check, Copy } from 'lucide-react'

/** A small copy button with its own accessible name ("Copy item hash"). The copied text is announced politely. */
export function CopyButton({ text, label }: { text: string; label: string }) {
  const [done, setDone] = useState(false)
  const copy = async () => {
    try { await navigator.clipboard.writeText(text); setDone(true); setTimeout(() => setDone(false), 2000) } catch { /* the text stays visible to select by hand */ }
  }
  return (
    <>
      <button type="button" onClick={() => void copy()} aria-label={label}
        className="inline-flex h-7 items-center gap-1 rounded-[var(--radius-sm)] border border-border-input bg-bg-card px-2 text-xs font-medium text-text hover:bg-bg-hover max-sm:h-11">
        {done ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />} {done ? 'Copied' : 'Copy'}
      </button>
      <span className="sr-only" role="status">{done ? `${label}: copied` : ''}</span>
    </>
  )
}
