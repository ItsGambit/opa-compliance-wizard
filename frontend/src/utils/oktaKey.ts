import { REPO_URL } from './links'
import type { OktaTestReport } from '../types'
/** 5.64.0: the age of an Okta sign-in key, and when the tool reminds the owner to rotate it. */
export const KEY_REMINDER_DAYS = 365

export function keyAgeDays(created: string | undefined, now = Date.now()): number | null {
  const t = created ? Date.parse(created) : NaN
  return Number.isFinite(t) ? Math.max(0, Math.floor((now - t) / 86_400_000)) : null
}

export const OKTA_SETUP_URL = `${REPO_URL}/blob/main/docs/what-you-need.md#the-okta-oidc-app-read-only-by-scope`

/** One answer for a whole test: ready or not, and why. The Read-only Administrator result (two features need the Super Administrator role) is the expected one, so it reads as ready. */
export function testSummary(report: OktaTestReport): { ready: boolean; text: string } {
  if (report.sign_in && report.sign_in.result !== 'ok') return { ready: false, text: 'Not ready: the tool could not sign in to Okta. See the reason below.' }
  if (report.grants?.result === 'blocked') return { ready: false, text: 'Not ready: the app has been granted a scope that can change things. Remove it from the app in Okta (Okta API Scopes), then test again.' }
  const total = report.features.length
  const works = report.features.filter(f => f.result === 'ok' || f.result === 'not_available').length
  const role = report.features.filter(f => f.result === 'needs_role').length
  const other = total - works - role
  if (other === 0 && role === 0) return { ready: true, text: `Ready: all ${total} features work.` }
  if (other === 0) return { ready: true, text: `Ready: ${works} of ${total} features work. ${role} need${role === 1 ? 's' : ''} the Super Administrator role (optional: see the setup guide).` }
  return { ready: false, text: `Not ready: ${works} of ${total} features work. ${other} need${other === 1 ? 's' : ''} attention (see Result below).` }
}

/** A vendor's error text for a toast: markup removed, spaces folded, cut at 200 characters (a remote HTML error page must not be printed whole). */
export function plainErrorText(text: string, max = 200): string {
  const plain = text.replace(/<[^>]*>/g, ' ').replace(/\s+/g, ' ').trim()
  return plain.length > max ? `${plain.slice(0, max).trimEnd()}…` : plain
}
