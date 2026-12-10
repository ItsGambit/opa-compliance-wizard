import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createOktaKey, fetchOktaKeyState, isStepUpRequired, promoteOktaKey, testOktaConnection } from '../api/client'
import { toast } from '../hooks/useToast'
import type { OktaAuthMethod, OktaKeySlot, OktaTestReport } from '../types'
import { beginStepUp } from '../utils/stepUp'

/** 5.64.0: the Okta sign-in choice of an environment: the API token (the default and the simpler way) or an OIDC app that is read-only by
 * scope. Shown inside the environment form; the key panel needs the environment to exist (the key belongs to it). */

export const KEY_REMINDER_DAYS = 365

export function keyAgeDays(created: string | undefined, now = Date.now()): number | null {
  const t = created ? Date.parse(created) : NaN
  return Number.isFinite(t) ? Math.max(0, Math.floor((now - t) / 86_400_000)) : null
}

const RESULT_TEXT: Record<string, string> = {
  ok: 'Works', missing_scope: 'Missing scope', forbidden: 'Okta refused', not_available: 'Not offered here', error: 'Error',
}

export function OktaTestTable({ report }: { report: OktaTestReport }) {
  return (
    <div className="flex flex-col gap-2" aria-label="Okta connection test result" role="group">
      {report.sign_in && (
        <p className={`text-xs ${report.sign_in.result === 'ok' ? 'text-text' : 'text-loss'}`} role={report.sign_in.result === 'ok' ? 'status' : 'alert'}>
          <strong>Sign-in: {report.sign_in.result === 'ok' ? 'worked' : 'failed'}.</strong> {report.sign_in.message}
        </p>
      )}
      {report.scopes && report.scopes.missing.length > 0 && (
        <p className="text-xs text-warn">Scopes the app has not been granted: {report.scopes.missing.join(', ')}. The features that need them show "Missing scope" below.</p>
      )}
      {report.grants?.result === 'blocked' && <p className="text-xs text-loss" role="alert">{report.grants.message}</p>}
      {report.warnings.map(w => <p key={w} className="text-xs text-warn">{w}</p>)}
      {report.features.length > 0 && (
        <table className="w-full text-xs text-left border-collapse">
          <caption className="sr-only">One read for each feature the tool uses</caption>
          <thead><tr><th scope="col" className="py-1 pr-2">Feature</th>{report.method === 'oidc' && <th scope="col" className="py-1 pr-2">Needs</th>}<th scope="col" className="py-1 pr-2">Result</th></tr></thead>
          <tbody>
            {report.features.map(f => (
              <tr key={f.id} className="border-t border-border-sub align-top">
                <th scope="row" className="py-1 pr-2 font-normal">{f.label}</th>
                {report.method === 'oidc' && <td className="py-1 pr-2 font-mono">{f.needs}</td>}
                <td className={`py-1 pr-2 ${f.result === 'ok' ? 'text-text' : f.result === 'not_available' ? 'text-text-dim' : 'text-warn'}`}>
                  <strong>{RESULT_TEXT[f.result] ?? f.result}</strong>{f.message ? <> {f.message}</> : null}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      )}
    </div>
  )
}

function KeyBlock({ title, slot, hint }: { title: string; slot: OktaKeySlot; hint?: string }) {
  const [copied, setCopied] = useState(false)
  const text = slot.jwk ? JSON.stringify(slot.jwk) : ''
  const age = keyAgeDays(slot.created)
  return (
    <div className="flex flex-col gap-1">
      <span className="section-label">{title}{slot.jwk ? <> · key id <code className="font-mono">{slot.jwk.kid}</code></> : null}{age != null ? ` · made ${age} day${age === 1 ? '' : 's'} ago` : ''}</span>
      {slot.unreadable && <p className="text-xs text-loss" role="alert">This key cannot be read. Create a new key.</p>}
      {text && (
        <>
          <textarea readOnly rows={4} aria-label={`${title} (public key to paste into Okta)`} className="text-input font-mono text-xs" value={text} onFocus={e => e.currentTarget.select()} />
          <button type="button" className="btn-secondary self-start" onClick={() => { void navigator.clipboard?.writeText(text); setCopied(true) }}>{copied ? 'Copied' : 'Copy public key'}</button>
        </>
      )}
      {hint && <p className="text-xs text-text-faint">{hint}</p>}
      {age != null && age >= KEY_REMINDER_DAYS && <p className="text-xs text-warn">This key is over a year old. Create a new one and promote it.</p>}
    </div>
  )
}

interface PanelProps { name: string }

/** The key panel: create a key, add its public half in Okta, test it, then promote it. Signing always uses the active key. */
export function OktaKeyPanel({ name }: PanelProps) {
  const queryClient = useQueryClient()
  const [report, setReport] = useState<OktaTestReport | null>(null)
  const state = useQuery({ queryKey: ['okta_key', name], queryFn: () => fetchOktaKeyState(name), retry: false })
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['okta_key', name] })

  const create = useMutation({
    mutationFn: () => createOktaKey(name),
    onSuccess: resp => {
      if (isStepUpRequired(resp)) {
        beginStepUp(resp.action_id, { kind: 'environment_change', action: resp.action, label: `New Okta sign-in key for '${name}'`, startedAt: Date.now(), reopen: 'environments' })
        return
      }
      toast({ title: 'New key created', description: 'Add its public key to the app in Okta, then test it.', variant: 'success' })
      refresh()
    },
    onError: (err: Error) => toast({ title: 'Could not create a key', description: err.message, variant: 'error' }),
  })
  const test = useMutation({
    mutationFn: (key: 'active' | 'pending') => testOktaConnection(name, { key, method: 'oidc' }),
    onSuccess: setReport,
    onError: (err: Error) => toast({ title: 'The test did not run', description: err.message, variant: 'error' }),
  })
  const promote = useMutation({
    mutationFn: () => promoteOktaKey(name),
    onSuccess: resp => {
      if (isStepUpRequired(resp)) {
        beginStepUp(resp.action_id, { kind: 'environment_change', action: resp.action, label: `Use the new Okta sign-in key for '${name}'`, startedAt: Date.now(), reopen: 'environments' })
        return
      }
      setReport(resp.test)
      toast({ title: 'The new key is in use', description: 'Now delete the old public key in Okta.', variant: 'success' })
      refresh()
    },
    onError: (err: Error) => toast({ title: 'The key was not promoted', description: err.message, variant: 'error' }),
  })

  if (state.isLoading) return <div className="text-xs text-text-dim">Loading the key…</div>
  if (state.isError) return <p className="text-xs text-loss" role="alert">Could not read the key state: {(state.error as Error).message}</p>
  const { active, pending } = state.data!.state
  return (
    <div className="flex flex-col gap-3 border border-border-sub rounded p-3" role="group" aria-label="Okta app key">
      <p className="text-xs text-text-dim">
        The tool makes the key itself and keeps the private half in this server's credential store; it is never shown or sent anywhere.
        You paste the public half into the app in Okta (Client Credentials, Public keys, Add key).
      </p>
      {active ? <KeyBlock title="Key in use" slot={active} /> : <p className="text-xs text-text-dim">No key is in use yet.</p>}
      {pending && <KeyBlock title="New key (not in use yet)" slot={pending} hint="Add this public key in Okta first. Then test it: only a key that gets a token can be promoted." />}
      <div className="flex flex-wrap gap-2">
        <button type="button" className="btn-secondary" disabled={create.isPending} onClick={() => create.mutate()}>{pending || active ? 'Create a new key' : 'Create a key'}</button>
        {pending && <button type="button" className="btn-secondary" disabled={test.isPending} onClick={() => test.mutate('pending')}>Test the new key</button>}
        {pending && <button type="button" className="btn-primary" disabled={promote.isPending} onClick={() => promote.mutate()}>Use the new key</button>}
        {active && <button type="button" className="btn-secondary" disabled={test.isPending} onClick={() => test.mutate('active')}>Test the connection</button>}
      </div>
      {report && <OktaTestTable report={report} />}
    </div>
  )
}

interface ChoiceProps {
  method: OktaAuthMethod
  clientId: string
  environmentName?: string
  oktaUrl: string
  onMethod: (m: OktaAuthMethod) => void
  onClientId: (v: string) => void
}

const KNOWN_OKTA = /\.(okta|oktapreview|okta-emea)\.com$/i

export function OktaSignInChoice({ method, clientId, environmentName, oktaUrl, onMethod, onClientId }: ChoiceProps) {
  let host = ''
  try { host = new URL(oktaUrl).hostname } catch { host = '' }
  const custom = oktaUrl.trim() !== '' && host !== '' && !KNOWN_OKTA.test(host)
  return (
    <fieldset className="flex flex-col gap-1.5">
      <legend className="section-label">How the tool signs in to Okta</legend>
      <label className="flex items-center gap-2 text-sm text-text">
        <input type="radio" name="okta_auth" value="token" checked={method === 'token'} onChange={() => onMethod('token')} />
        API token (the simpler way)
      </label>
      <label className="flex items-center gap-2 text-sm text-text">
        <input type="radio" name="okta_auth" value="oidc" checked={method === 'oidc'} onChange={() => onMethod('oidc')} />
        OIDC app (read-only by scope)
      </label>
      {custom && <p className="text-xs text-warn">This is not an Okta address (okta.com, oktapreview.com). A custom domain is fine; check it is your own.</p>}
      {method === 'oidc' && (
        <div className="flex flex-col gap-2 mt-1">
          <label className="section-label" htmlFor="okta-client-id">Client ID of the app</label>
          <input id="okta-client-id" className="text-input" value={clientId} onChange={e => onClientId(e.target.value)} placeholder="the app's Client ID in Okta" autoComplete="off" />
          <p className="text-xs text-text-faint">
            An API Services app signed in with a key the tool makes, granted read scopes only. The tool never asks for a scope that changes anything, and it
            refuses to run if the app itself has been granted one. The app's role in Okta decides which reports can read: Read-only Administrator reads
            most; the group push and admin role reports need the app to hold the Super Administrator role (its read scopes still stop any change).
            {' '}Save the environment, then create the key here. A stored API token is kept but not used while this is chosen.
          </p>
          {environmentName ? <OktaKeyPanel name={environmentName} /> : <p className="text-xs text-text-dim">Save the environment first; then you can create the key here.</p>}
        </div>
      )}
    </fieldset>
  )
}
