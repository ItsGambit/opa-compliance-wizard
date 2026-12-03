import { useState } from 'react'
import { Download } from 'lucide-react'
import { downloadDiagnostics } from '../api/client'
import { toast } from '../hooks/useToast'

/** 5.58.2: one click downloads the redacted diagnostics file for support (administrators). The help line is part of the control so it is
 * read wherever the button appears. */
export function DiagnosticsButton({ className = 'btn-secondary btn-sm', showHelp = true }: { className?: string; showHelp?: boolean }) {
  const [busy, setBusy] = useState(false)
  const click = async () => {
    setBusy(true)
    try {
      await downloadDiagnostics()
    } catch (err) {
      toast({ title: 'Could not download diagnostics', description: err instanceof Error ? err.message : 'Try again in a minute.', variant: 'error' })
    } finally {
      setBusy(false)
    }
  }
  return (
    <span className="inline-flex flex-col items-start gap-0.5">
      <button type="button" className={`${className} inline-flex items-center gap-1`} disabled={busy} onClick={() => void click()}>
        <Download size={13} aria-hidden="true" />Download diagnostics
      </button>
      {showHelp && <span className="text-xs text-text-dim">Send this file to support. It has no passwords, tokens or personal data.</span>}
    </span>
  )
}
