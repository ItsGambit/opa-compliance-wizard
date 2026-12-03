import { AlertTriangle } from 'lucide-react'
import { useServerHealth } from '../api/hooks'
import { DiagnosticsButton } from './DiagnosticsButton'

/** Splits a message after its first sentence, so the banner can set that sentence in bold. A message with one sentence stays whole. */
function splitFirstSentence(text: string): [string, string] {
  const m = /^(.+?[.!?])\s+(.*)$/s.exec(text)
  return m ? [m[1], m[2]] : [text, '']
}

/** 5.58.2: the critical server banner across the top of every page, for administrators, while a resource condition is active (running out of
 * open files, the archive database not opening, a full disk, low memory). It cannot be dismissed; it clears by itself when the condition
 * ends. Its state lives in the server's memory (never in the archive), so it still shows when the archive cannot be opened.
 * It is a solid critical-red bar in every theme (white text on #B8242A, 6.3:1; `.critical-banner` in index.css), so it cannot be missed. */
export function ServerHealthBanner({ canAdmin, onOpenHealth }: { canAdmin: boolean; onOpenHealth: () => void }) {
  const { data } = useServerHealth(canAdmin)
  if (!canAdmin || !data || data.severity !== 'critical') return null
  const text = data.messages[0] ?? 'The server is in trouble. Restart it.'
  const [first, rest] = splitFirstSentence(text)
  return (
    <div role="alert" data-testid="server-health-banner"
      className="critical-banner w-full px-4 py-3 min-h-14 flex flex-wrap sm:flex-nowrap items-center gap-x-3 gap-y-2 text-sm leading-snug">
      <AlertTriangle size={20} strokeWidth={2.25} className="shrink-0" aria-hidden="true" />
      <span className="flex-1 min-w-0 basis-[calc(100%-2rem)] sm:basis-auto">
        <strong className="font-semibold">{first}</strong>{rest ? ` ${rest}` : ''}{' '}
        <span className="whitespace-nowrap"><button type="button" className="critical-banner-link" onClick={onOpenHealth}>See the server health</button>.</span> Send the diagnostics file to support: it has no passwords, tokens or personal data.
      </span>
      <DiagnosticsButton className="critical-banner-button btn-sm shrink-0 ml-8 sm:ml-0" showHelp={false} />
    </div>
  )
}
