import { Component, type ErrorInfo, type ReactNode } from 'react'
import { AlertTriangle } from 'lucide-react'
import { formatReference } from '../utils/reference'
import { DiagnosticsButton } from './DiagnosticsButton'

/** 5.59.1: a page that fails while it draws shows this card instead of a blank screen. Each observability page (Logs, Activity,
 * System health) sits in its own boundary, so a bad line or reading never takes the whole app with it. The card says what happened
 * in plain words, gives a Reference (also written to the browser console with the error, to quote to support) and offers the
 * redacted diagnostics file. It resets when the page's key changes (another filter or another page). */
function newReference(): string {
  const bytes = new Uint8Array(6)
  try { crypto.getRandomValues(bytes) } catch { for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256) }
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')
}

interface Props { page: string; resetKey?: string; children: ReactNode }
interface State { failed: boolean; reference: string }

export class ObsErrorBoundary extends Component<Props, State> {
  state: State = { failed: false, reference: '' }

  static getDerivedStateFromError(): Partial<State> { return { failed: true, reference: newReference() } }

  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error(`[ocw] The ${this.props.page} page failed to draw (reference ${formatReference(this.state.reference)}):`, error, info.componentStack)
  }

  componentDidUpdate(prev: Props) {
    if (this.state.failed && prev.resetKey !== this.props.resetKey) this.setState({ failed: false, reference: '' })
  }

  render() {
    if (!this.state.failed) return this.props.children
    return (
      <div className="card flex items-start gap-3 p-4 text-sm" role="alert">
        <AlertTriangle size={16} aria-hidden="true" className="mt-0.5 shrink-0 text-loss" />
        <div className="flex min-w-0 flex-col gap-2">
          <div className="font-semibold text-text">The {this.props.page} page could not be shown</div>
          <p className="m-0 max-w-[70ch] text-text-dim">Something in the data for this page was not what it expected. Nothing was changed. Reload the page; if it happens again, download the diagnostics file and send it to support with this reference.</p>
          <div className="text-xs text-text-dim">Reference <span className="select-all font-mono text-text">{formatReference(this.state.reference)}</span></div>
          <div><DiagnosticsButton className="btn-secondary" /></div>
        </div>
      </div>
    )
  }
}
