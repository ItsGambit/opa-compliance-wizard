import { AlertTriangle } from 'lucide-react'
import { useServerHealth } from '../api/hooks'
import { DiagnosticsButton } from './DiagnosticsButton'

/** 5.58.2: the critical server banner across the top of every page, for administrators, while a resource condition is active (running out of
 * open files, the archive database not opening, a full disk, low memory). It cannot be dismissed; it clears by itself when the condition
 * ends. Its state lives in the server's memory (never in the archive), so it still shows when the archive cannot be opened. */
export function ServerHealthBanner({ canAdmin, onOpenHealth }: { canAdmin: boolean; onOpenHealth: () => void }) {
  const { data } = useServerHealth(canAdmin)
  if (!canAdmin || !data || data.severity !== 'critical') return null
  const text = data.messages[0] ?? 'The server is in trouble. Restart it.'
  return (
    <div role="alert" data-testid="server-health-banner" className="w-full border-b border-loss/40 bg-loss/15 px-4 py-2 flex items-center gap-2 text-xs text-text">
      <AlertTriangle size={14} className="shrink-0 text-loss" aria-hidden="true" />
      <span className="flex-1">
        {text}{' '}
        <button type="button" className="underline bg-transparent border-0 p-0 cursor-pointer text-inherit" onClick={onOpenHealth}>See the server health</button>. Send the diagnostics file to support: it has no passwords, tokens or personal data.
      </span>
      <DiagnosticsButton className="btn-secondary btn-sm shrink-0" showHelp={false} />
    </div>
  )
}
