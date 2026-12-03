import { Component, type ErrorInfo, type ReactNode } from 'react'
import { AlertTriangle } from 'lucide-react'
import { formatReference } from '../utils/reference'

/** 5.59.1: a random Reference for one crash. It is written to the browser console with the error, never shown with the error text. */
export function newReference(): string {
  const bytes = new Uint8Array(6)
  try { crypto.getRandomValues(bytes) } catch { for (let i = 0; i < bytes.length; i++) bytes[i] = Math.floor(Math.random() * 256) }
  return Array.from(bytes, b => b.toString(16).padStart(2, '0')).join('')
}

interface RegionProps { region: string; fallback?: ReactNode; children: ReactNode }
interface RegionState { failed: boolean }

/** A small boundary around one widget of the app shell (the bell, the degraded bar, a notice, a top bar control): when it fails to draw,
 * that widget is replaced by `fallback` (nothing by default) and the rest of the page keeps working. The error goes to the console only. */
export class RegionBoundary extends Component<RegionProps, RegionState> {
  state: RegionState = { failed: false }
  static getDerivedStateFromError(): RegionState { return { failed: true } }
  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error(`[ocw] The ${this.props.region} failed to draw and was hidden:`, error, info.componentStack)
  }
  render() { return this.state.failed ? (this.props.fallback ?? null) : this.props.children }
}

interface RootState { failed: boolean; reference: string }

/** The last line of defence, around the whole app: a crash anywhere that no smaller boundary caught shows a plain full-page message
 * with a Reference and a reload link instead of a blank page. Fixed text only: no error text is shown. */
export class AppErrorBoundary extends Component<{ children: ReactNode }, RootState> {
  state: RootState = { failed: false, reference: '' }
  static getDerivedStateFromError(): RootState { return { failed: true, reference: newReference() } }
  componentDidCatch(error: Error, info: ErrorInfo) {
    console.error(`[ocw] The app failed to draw (reference ${formatReference(this.state.reference)}):`, error, info.componentStack)
  }
  render() {
    if (!this.state.failed) return this.props.children
    return (
      <div className="flex min-h-dvh items-center justify-center px-6 py-10">
        <div className="card flex max-w-[560px] items-start gap-3 p-6 text-sm" role="alert">
          <AlertTriangle size={18} aria-hidden="true" className="mt-0.5 shrink-0 text-loss" />
          <div className="flex min-w-0 flex-col gap-3">
            <div className="text-base font-semibold text-text">This page could not be shown</div>
            <p className="m-0 text-text-dim">Something went wrong while drawing the page. Nothing was changed. Reload the page to try again. If it keeps happening, send the reference below to support and copy the message in your browser&apos;s console (F12).</p>
            <div className="text-xs text-text-dim">Reference <span className="select-all font-mono text-text">{formatReference(this.state.reference)}</span></div>
            <div><button type="button" className="btn-secondary" onClick={() => window.location.reload()}>Reload the page</button></div>
          </div>
        </div>
      </div>
    )
  }
}
