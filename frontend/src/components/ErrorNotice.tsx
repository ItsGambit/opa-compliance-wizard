import { useState } from 'react'
import { AlertTriangle, Check, Copy } from 'lucide-react'
import type { ApiErrorBody } from '../types'
import { ERROR_NOTICE_COPY, PANEL_ARCHIVE_UNAVAILABLE } from '../types/observability'
import { formatReference, logsHrefForReference } from '../utils/reference'
import { useViewerIsAdmin } from '../utils/viewerRole'

/** UI-04 (external review, 2026-10-05): a failed load must never look like
 * an empty result -- a compliance report that says "No events found" when
 * the query actually failed points an auditor the wrong way. Shared error
 * card with an optional Retry.
 *
 * 5.59.0 (spec 11.1): the same three parts everywhere -- what happened, whether it is temporary, what to do -- with the Reference
 * last. The sentences come from the server's one error shape (`error`, `what_to_do`, `correlation_id`); an older server sends only
 * `error`, which is shown as before. Administrators get "View in Logs" and "Open System health"; everyone else gets the reference as
 * text with a Copy button. When the archive is unavailable the card says so in the panel's own words instead of a raw message. */
export function ErrorNotice({ title, error, onRetry, retrying }: {
  title: string
  error: unknown
  onRetry?: () => void
  retrying?: boolean
}) {
  const isAdmin = useViewerIsAdmin()
  const [copied, setCopied] = useState(false)
  // Read the body without importing ApiError: component tests mock the client module.
  const body = (error && typeof error === 'object' ? (error as { body?: ApiErrorBody }).body : undefined) ?? undefined
  const archiveDown = body?.code === 'database_unavailable'
  const message = archiveDown ? PANEL_ARCHIVE_UNAVAILABLE : error instanceof Error ? error.message : error ? String(error) : 'Unknown error'
  const todo = archiveDown ? null : body?.what_to_do
  const reference = body?.correlation_id ? formatReference(body.correlation_id) : null
  const copy = async () => {
    if (!reference) return
    try { await navigator.clipboard.writeText(reference); setCopied(true); setTimeout(() => setCopied(false), 2000) } catch { /* the reference stays selectable text */ }
  }
  return (
    <div className="card p-3 text-sm text-loss flex items-start gap-2" role="alert">
      <AlertTriangle size={14} className="shrink-0 mt-0.5" aria-hidden="true" />
      <div className="flex-1 min-w-0">
        <div className="font-medium">{title}</div>
        <div className="text-xs text-text-dim mt-0.5 break-words">{message}</div>
        {todo && <div className="text-xs text-text-dim mt-0.5 break-words">{todo}</div>}
        {reference && (
          <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-xs text-text-dim">
            <span>{ERROR_NOTICE_COPY.reference_label} <span className="font-mono text-text select-all">{reference}</span></span>
            {isAdmin ? (
              <>
                <a href={logsHrefForReference(body!.correlation_id!)} className="text-accent-text underline">{ERROR_NOTICE_COPY.view_in_logs}</a>
                <a href="#/health" className="text-accent-text underline">{ERROR_NOTICE_COPY.open_system_health}</a>
              </>
            ) : (
              <button type="button" onClick={() => void copy()} className="inline-flex items-center gap-1 text-accent-text underline">
                {copied ? <Check size={12} aria-hidden="true" /> : <Copy size={12} aria-hidden="true" />}
                {copied ? 'Copied' : ERROR_NOTICE_COPY.copy_reference}
              </button>
            )}
          </div>
        )}
      </div>
      {onRetry && (
        <button type="button" className="btn-secondary text-xs shrink-0" onClick={onRetry} disabled={retrying}>
          {retrying ? 'Retrying…' : ERROR_NOTICE_COPY.try_again}
        </button>
      )}
    </div>
  )
}
