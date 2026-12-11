import { useState } from 'react'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { createOktaKey, fetchOktaKeyState, isStepUpRequired, promoteOktaKey, testOktaConnection } from '../api/client'
import { toast } from '../hooks/useToast'
import type { OktaAuthMethod, OktaKeySlot, OktaTestReport } from '../types'
import { beginStepUp } from '../utils/stepUp'
import { KEY_REMINDER_DAYS, OKTA_SETUP_URL, keyAgeDays, testSummary } from '../utils/oktaKey'

/** 5.64.0: the Okta sign-in choice of an environment: the API token (the default and the simpler way) or an OIDC app that is read-only by
 * scope. Shown inside the environment form; the key panel needs the environment to exist (the key belongs to it). */

const RESULT_TEXT: Record<string, string> = {
  ok: 'Works', missing_scope: 'Missing scope', forbidden: 'Okta refused', needs_role: 'Needs Super Administrator', not_available: 'Not offered here', error: 'Error',
}

export function OktaTestTable({ report }: { report: OktaTestReport }) {
  const summary = testSummary(report)
  return (
    <div className="flex flex-col gap-2" aria-label="Okta connection test result" role="group">
      <p className={`text-sm font-semibold ${summary.ready ? 'text-text' : 'text-loss'}`} data-testid="okta-test-summary">{summary.text}</p>
      {report.sign_in && (
        <p className={`text-xs ${report.sign_in.result === 'ok' ? 'text-text-dim' : 'text-loss'}`}>
          {report.method === 'token' && report.sign_in.result === 'ok' ? '' : `Sign-in ${report.sign_in.result === 'ok' ? 'worked' : 'failed'}. `}{report.sign_in.message}
        </p>
      )}
      {report.scopes && report.scopes.missing.length > 0 && (
        <p className="text-xs text-warn">Scopes the app has not been granted: {report.scopes.missing.join(', ')}. The features that need them show "Missing scope" below.</p>
      )}
      {report.grants?.result === 'blocked' && <p className="text-xs text-loss">{report.grants.message}</p>}
      {report.warnings.map(w => <p key={w} className="text-xs text-warn">{w}</p>)}
      {report.features.length > 0 && (
        <table role="table" className="w-full text-xs text-left border-collapse max-[600px]:block">
          <caption className="sr-only">One read for each feature the tool uses</caption>
          <thead role="rowgroup" className="max-[600px]:sr-only"><tr role="row"><th role="columnheader" scope="col" className="py-1 pr-2">Feature</th>{report.method === 'oidc' && <th role="columnheader" scope="col" className="py-1 pr-2">Needs</th>}<th role="columnheader" scope="col" className="py-1 pr-2">Result</th></tr></thead>
          <tbody role="rowgroup" className="max-[600px]:block">
            {report.features.map(f => (
              <tr role="row" key={f.id} className="border-t border-border-sub align-top max-[600px]:block max-[600px]:py-1.5">
                <th role="rowheader" scope="row" className="py-1 pr-2 font-normal max-[600px]:block max-[600px]:py-0">{f.label}</th>
                {report.method === 'oidc' && <td role="cell" className="py-1 pr-2 font-mono whitespace-nowrap max-[600px]:block max-[600px]:py-0 max-[600px]:whitespace-normal max-[600px]:break-all">{f.needs}</td>}
                <td role="cell" className={`py-1 pr-2 max-[600px]:block max-[600px]:py-0 ${f.result === 'ok' ? 'text-text' : f.result === 'not_available' ? 'text-text-dim' : 'text-warn'}`}>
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

const PHONE_BTN = 'max-[600px]:min-h-[44px]'

function KeyBlock({ title, slot, hint }: { title: string; slot: OktaKeySlot; hint?: string }) {
  const [copied, setCopied] = useState(false)
  const text = slot.jwk ? JSON.stringify(slot.jwk) : ''
  const age = keyAgeDays(slot.created)
  return (
    <div className="flex flex-col gap-1">
      <span className="section-label">{title}{slot.jwk ? <> · key id <code className="font-mono break-all">{slot.jwk.kid}</code></> : null}{age != null ? (age === 0 ? ' · made today' : ` · made ${age} day${age === 1 ? '' : 's'} ago`) : ''}</span>
      {slot.unreadable && <p className="text-xs text-loss" role="alert">This key cannot be read. Create a new key.</p>}
      {text && (
        <>
          <textarea readOnly rows={4} aria-label={`${title} (public key to paste into Okta)`} className="text-input font-mono text-xs" value={text} onFocus={e => e.currentTarget.select()} />
          <button type="button" className={`btn-secondary self-start ${PHONE_BTN}`} onClick={() => { void navigator.clipboard?.writeText(text); setCopied(true) }}>{copied ? 'Copied' : 'Copy public key'}</button>
          <span className="sr-only" aria-live="polite">{copied ? 'Public key copied' : ''}</span>
        </>
      )}
      {hint && <p className="text-xs text-text-dim">{hint}</p>}
      {age != null && age >= KEY_REMINDER_DAYS && <p className="text-xs text-warn">This key is over a year old. Create a new one and promote it.</p>}
    </div>
  )
}

/** The connection test with its answer. Works for both ways of signing in; `unsaved` (the form holds Okta changes that are not saved) switches it off, because the server tests what is saved. */
export function OktaTestRunner({ name, method, unsaved, label = 'Test the connection', keyToTest = 'active', onResult }: {
  name: string; method: OktaAuthMethod; unsaved: boolean; label?: string; keyToTest?: 'active' | 'pending'; onResult?: (r: OktaTestReport) => void
}) {
  const [report, setReport] = useState<OktaTestReport | null>(null)
  const [said, setSaid] = useState('')
  const test = useMutation({
    mutationFn: () => testOktaConnection(name, { key: keyToTest, method }),
    onSuccess: r => { setReport(r); setSaid(`Test finished. ${testSummary(r).text}`); onResult?.(r) },
    onError: (err: Error) => toast({ title: 'The test did not run', description: err.message, variant: 'error' }),
  })
  return (
    <div className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" className={`btn-secondary ${PHONE_BTN}`} disabled={test.isPending || unsaved} onClick={() => { setSaid(''); test.mutate() }}>{test.isPending ? 'Testing…' : label}</button>
        {unsaved && <span className="text-xs text-text-dim">Save the environment first: the test uses what is saved.</span>}
      </div>
      <span className="sr-only" role="status" aria-live="polite">{said}</span>
      {report && <OktaTestTable report={report} />}
    </div>
  )
}

interface PanelProps { name: string; unsaved?: boolean }

/** The key panel: create a key, add its public half in Okta, test it, then promote it. Signing always uses the active key. */
export function OktaKeyPanel({ name, unsaved = false }: PanelProps) {
  const queryClient = useQueryClient()
  const [report, setReport] = useState<OktaTestReport | null>(null)
  const [pendingPassed, setPendingPassed] = useState<string | null>(null)       // the kid of the new key that last got a token
  const [said, setSaid] = useState('')
  const state = useQuery({ queryKey: ['okta_key', name], queryFn: () => fetchOktaKeyState(name), retry: false })
  const refresh = () => queryClient.invalidateQueries({ queryKey: ['okta_key', name] })
  const pendingKid = state.data?.state.pending?.jwk?.kid ?? null

  const create = useMutation({
    mutationFn: () => createOktaKey(name),
    onSuccess: resp => {
      if (isStepUpRequired(resp)) {
        beginStepUp(resp.action_id, { kind: 'environment_change', action: resp.action, label: `New Okta sign-in key for '${name}'`, startedAt: Date.now(), reopen: 'environments' })
        return
      }
      setPendingPassed(null); setReport(null)
      toast({ title: 'New key created', description: 'Add its public key to the app in Okta, then test it.', variant: 'success' })
      refresh()
    },
    onError: (err: Error) => toast({ title: 'Could not create a key', description: err.message, variant: 'error' }),
  })
  const test = useMutation({
    mutationFn: (key: 'active' | 'pending') => testOktaConnection(name, { key, method: 'oidc' }).then(r => ({ r, key })),
    onSuccess: ({ r, key }) => {
      setReport(r); setSaid(`Test finished. ${testSummary(r).text}`)
      if (key === 'pending') setPendingPassed(r.sign_in?.result === 'ok' && r.grants?.result !== 'blocked' ? pendingKid : null)
    },
    onError: (err: Error) => toast({ title: 'The test did not run', description: err.message, variant: 'error' }),
  })
  const promote = useMutation({
    mutationFn: () => promoteOktaKey(name),
    onSuccess: resp => {
      if (isStepUpRequired(resp)) {
        beginStepUp(resp.action_id, { kind: 'environment_change', action: resp.action, label: `Use the new Okta sign-in key for '${name}'`, startedAt: Date.now(), reopen: 'environments' })
        return
      }
      setReport(resp.test); setPendingPassed(null)
      toast({ title: 'The new key is in use', description: 'Now delete the old public key in Okta.', variant: 'success' })
      refresh()
    },
    onError: (err: Error) => toast({ title: 'The key was not promoted', description: err.message, variant: 'error' }),
  })

  if (state.isLoading) return <div className="text-xs text-text-dim">Loading the key…</div>
  if (state.isError) return <p className="text-xs text-loss" role="alert">Could not read the key state: {(state.error as Error).message}</p>
  const { active, pending } = state.data!.state
  const canPromote = !!pending && pendingPassed != null && pendingPassed === pendingKid && !unsaved
  return (
    <div className="flex flex-col gap-3 border border-border-sub rounded p-3 min-w-0" role="group" aria-label="Okta app key">
      <p className="text-xs text-text-dim">
        The tool makes the key and keeps its private half in this server's credential store: it is never shown or sent anywhere. You paste the public half into
        the app in Okta (Client Credentials, Public keys, Add key).
      </p>
      {active ? <KeyBlock title="Key in use" slot={active} /> : <p className="text-xs text-text-dim">No key is in use yet.</p>}
      {pending && <KeyBlock title="New key (not in use yet)" slot={pending} hint="Add this public key in Okta first, then test it. Only a key that gets a token can be used." />}
      {unsaved && <p className="text-xs text-warn" role="status">Save the environment first: the Okta URL, method or Client ID changed, and these buttons use what is saved.</p>}
      <div className="flex flex-wrap gap-2">
        <button type="button" className={`btn-secondary ${PHONE_BTN}`} disabled={create.isPending || unsaved} onClick={() => create.mutate()}>{pending ? 'Replace the new key' : active ? 'Create a new key' : 'Create a key'}</button>
        {pending && <button type="button" className={`btn-secondary ${PHONE_BTN}`} disabled={test.isPending || unsaved} onClick={() => test.mutate('pending')}>Test the new key</button>}
        {pending && <button type="button" className={`btn-primary ${PHONE_BTN}`} disabled={promote.isPending || !canPromote} onClick={() => promote.mutate()}>Use the new key</button>}
        {active && <button type="button" className={`btn-secondary ${PHONE_BTN}`} disabled={test.isPending || unsaved} onClick={() => test.mutate('active')}>Test the connection</button>}
      </div>
      {pending && !canPromote && !unsaved && <p className="text-xs text-text-dim">Test the new key first. You can use it once Okta has issued it a token.</p>}
      {pending && <p className="text-xs text-text-dim">Replacing it makes a different key: a public key you already pasted into Okta will no longer match.</p>}
      <span className="sr-only" role="status" aria-live="polite">{said}</span>
      {report && <OktaTestTable report={report} />}
    </div>
  )
}

interface ChoiceProps {
  method: OktaAuthMethod
  clientId: string
  environmentName?: string
  oktaUrl: string
  /** The form holds an Okta URL, method or Client ID that is not saved yet. */
  unsaved?: boolean
  onMethod: (m: OktaAuthMethod) => void
  onClientId: (v: string) => void
}

const KNOWN_OKTA = /\.(okta|oktapreview|okta-emea)\.com$/i

export function OktaSignInChoice({ method, clientId, environmentName, oktaUrl, unsaved = false, onMethod, onClientId }: ChoiceProps) {
  let host = ''
  try { host = new URL(oktaUrl).hostname } catch { host = '' }
  const custom = oktaUrl.trim() !== '' && host !== '' && !KNOWN_OKTA.test(host)
  return (
    <fieldset className="flex flex-col gap-1.5 min-w-0">
      <legend className="section-label">How the tool signs in to Okta</legend>
      <label className="flex items-center gap-2 text-sm text-text max-[600px]:min-h-[44px]">
        <input type="radio" name="okta_auth" value="token" checked={method === 'token'} onChange={() => onMethod('token')} />
        API token (simplest)
      </label>
      <label className="flex items-center gap-2 text-sm text-text max-[600px]:min-h-[44px]">
        <input type="radio" name="okta_auth" value="oidc" checked={method === 'oidc'} onChange={() => onMethod('oidc')} />
        OIDC app (read-only by scope, more setup)
      </label>
      {custom && <p className="text-xs text-warn">This is not an Okta address (okta.com, oktapreview.com). A custom domain is fine; check it is your own.</p>}
      {method === 'token' && environmentName && <div className="mt-1"><OktaTestRunner name={environmentName} method="token" unsaved={unsaved} label="Test the Okta connection" /></div>}
      {method === 'oidc' && (
        <div className="flex flex-col gap-2 mt-1 min-w-0">
          <label className="section-label" htmlFor="okta-client-id">Client ID of the app</label>
          <input id="okta-client-id" className="text-input" value={clientId} onChange={e => onClientId(e.target.value)} placeholder="the app's Client ID in Okta" autoComplete="off" />
          <p className="text-xs text-text-dim">
            An Okta API Services app, signed in with a key the tool makes and granted read scopes only.{' '}
            <a className="text-accent-text underline underline-offset-2" href={OKTA_SETUP_URL} target="_blank" rel="noreferrer">How to set up the app in Okta</a>
          </p>
          <p className="text-xs text-text-dim">
            Super Administrator lets the tool read everything its scopes cover (Read-only Administrator reads most). Anyone who got the key could read the same, and could use any other scope granted to the app, so grant read scopes only.
            A stored API token is kept but not used while this is chosen.
          </p>
          {environmentName ? <OktaKeyPanel name={environmentName} unsaved={unsaved} /> : <p className="text-xs text-text-dim">Save the environment first; then you can create the key here.</p>}
        </div>
      )}
    </fieldset>
  )
}
