import { Component, type ErrorInfo, type ReactNode } from 'react'
import { AlertTriangle } from 'lucide-react'
import { formatReference } from '../utils/reference'
import { DiagnosticsButton } from './DiagnosticsButton'
import { newReference } from './ErrorBoundaries'

/** 5.59.1: a page that fails while it draws shows this card instead of a blank screen. Each observability page (Logs, Activity,
 * System health) sits in its own boundary, so a bad line or reading never takes the whole app with it. The card says what happened
 * in plain words, gives a Reference (also written to the browser console with the error, to quote to support) and offers the
 * redacted diagnostics file. It resets when the page's key changes (another filter or another page) or when the person follows the
 * "without filters" link. System health has no key: it clears when the person leaves the page. */
interface Props { page: string; resetKey?: string; /** Where "open without filters" goes (the bare page, or the Overview) and what the link says. */ bareHref: string; bareLabel: string; children: ReactNode }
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
          <p className="m-0 max-w-[70ch] text-text-dim">Some of the data for this page could not be displayed. Nothing was changed. Try the page without filters, or reload. If it happens again, download the diagnostics file and send it to support with the reference below. Also copy the message in your browser&apos;s console (F12).</p>
          <div className="text-xs text-text-dim">Reference <span className="select-all font-mono text-text">{formatReference(this.state.reference)}</span></div>
          <div className="flex flex-wrap items-center gap-2">
            <a className="btn-secondary" href={this.props.bareHref} onClick={() => this.setState({ failed: false, reference: '' })}>{this.props.bareLabel}</a>
            <button type="button" className="btn-secondary" onClick={() => window.location.reload()}>Reload the page</button>
            <DiagnosticsButton className="btn-secondary" />
          </div>
        </div>
      </div>
    )
  }
}
