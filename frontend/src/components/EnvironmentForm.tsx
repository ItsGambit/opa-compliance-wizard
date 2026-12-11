import { useEffect, useState, type ChangeEvent } from 'react'
import type { EnvironmentFormValues, SettingsEnvironment } from '../types'
import { Field } from './Field'
import { OktaSignInChoice } from './OktaSignIn'

interface Props {
  initial?: SettingsEnvironment
  /** 5.42.0: input restored after an MFA approval that didn't complete --
   * never secrets, which the user re-enters. */
  draft?: Partial<EnvironmentFormValues>
  submitLabel: string
  onSubmit: (values: EnvironmentFormValues) => void
  isSubmitting: boolean
  errorMessage?: string
  /** Called with the current input (secrets included: the caller must not store them). */
  onValuesChange?: (values: EnvironmentFormValues) => void
}

const EMPTY: EnvironmentFormValues = {
  name: '', base_domain: '', team_name: '', key_id: '', key_secret: '', okta_url: '', okta_api_token: '', evidence_builders: 'owner', okta_auth: 'token', okta_client_id: '',
}

/** Callers key this form by the environment being edited, so switching rows
 * (or "Add environment") always starts from that row's values. */
export function EnvironmentForm({ initial, draft, submitLabel, onSubmit, isSubmitting, errorMessage, onValuesChange }: Props) {
  const [values, setValues] = useState<EnvironmentFormValues>(
    { ...EMPTY, ...(initial ?? {}), ...(draft ?? {}), key_secret: '', okta_api_token: '' }
  )

  useEffect(() => { onValuesChange?.(values) }, [values, onValuesChange])

  const isEditing = !!initial
  // the key panel and the test use what is SAVED: say so when the form holds a different Okta URL, method or Client ID
  const oktaUnsaved = isEditing && ((values.okta_url ?? '') !== (initial?.okta_url ?? '') || (values.okta_auth ?? 'token') !== (initial?.okta_auth ?? 'token') || (values.okta_client_id ?? '') !== (initial?.okta_client_id ?? '') || values.okta_api_token !== '')
  const set = (field: keyof EnvironmentFormValues) => (e: ChangeEvent<HTMLInputElement>) =>
    setValues(v => ({ ...v, [field]: e.target.value }))

  const canSubmit = values.name.trim() && values.base_domain.trim() && values.team_name.trim() && values.key_id.trim()
    && (isEditing || values.key_secret.trim())

  return (
    <form
      className="flex flex-col gap-3"
      onSubmit={e => { e.preventDefault(); onSubmit(values) }}
    >
      <Field label="Label">
        {id => (
          <input
            id={id}
            value={values.name}
            onChange={set('name')}
            disabled={isEditing}
            placeholder="dev / uat / prod"
            className="text-input disabled:opacity-60"
          />
        )}
      </Field>
      <Field label="Base Domain">
        {id => <input id={id} value={values.base_domain} onChange={set('base_domain')} placeholder="yourorg.pam.okta.com" className="text-input" />}
      </Field>
      <Field label="Team Name">
        {id => <input id={id} value={values.team_name} onChange={set('team_name')} placeholder="yourteam-pam" className="text-input" />}
      </Field>
      <Field label="Key ID">
        {id => <input id={id} value={values.key_id} onChange={set('key_id')} placeholder="service user API key ID" className="text-input" />}
      </Field>
      <Field label="Key Secret">
        {id => (
          <input
            id={id}
            type="password"
            autoComplete="off"
            value={values.key_secret}
            onChange={set('key_secret')}
            placeholder={isEditing ? 'leave blank to keep existing' : 'service user API key secret'}
            className="text-input"
          />
        )}
      </Field>

      <div className="border-t border-border-sub pt-3 mt-1">
        <span className="section-label">Okta (needed for the Okta reports and the archive's System Log)</span>
      </div>
      <Field label="Okta URL">
        {id => <input id={id} value={values.okta_url} onChange={set('okta_url')} placeholder="https://yourorg.okta.com" className="text-input" />}
      </Field>
      <OktaSignInChoice method={values.okta_auth ?? 'token'} clientId={values.okta_client_id ?? ''} environmentName={isEditing ? values.name : undefined} unsaved={oktaUnsaved}
        oktaUrl={values.okta_url} onMethod={m => setValues(v => ({ ...v, okta_auth: m }))} onClientId={c => setValues(v => ({ ...v, okta_client_id: c }))} />
      {(values.okta_auth ?? 'token') === 'token' && <Field label="Okta API Token">
        {id => (
          <input
            id={id}
            type="password"
            autoComplete="off"
            value={values.okta_api_token}
            onChange={set('okta_api_token')}
            placeholder={isEditing ? 'leave blank to keep existing' : 'Okta API token'}
            className="text-input"
          />
        )}
      </Field>}

      <fieldset className="border-t border-border-sub pt-3 mt-1 flex flex-col gap-1.5">
        <legend className="section-label">Who can build evidence packages</legend>
        <label className="flex items-center gap-2 text-sm text-text">
          <input type="radio" name="evidence_builders" value="owner" checked={values.evidence_builders !== 'shared'}
            onChange={() => setValues(v => ({ ...v, evidence_builders: 'owner' }))} />
          Environment owner only
        </label>
        <label className="flex items-center gap-2 text-sm text-text">
          <input type="radio" name="evidence_builders" value="shared" checked={values.evidence_builders === 'shared'}
            onChange={() => setValues(v => ({ ...v, evidence_builders: 'shared' }))} />
          Owner and people this environment is shared with
        </label>
        <p className="text-xs text-text-faint">
          An evidence package holds people's names and activity from this environment's archive. It is not encrypted and not signed.
          People you allow here also need permission to view archived reports. Changing this later needs MFA, like any other change here.
        </p>
      </fieldset>

      {draft && (
        <div className="text-xs text-warn" role="status">
          Your earlier input is restored. Secrets are never kept in the browser: enter the key secret and Okta API
          token again if you were changing them.
        </div>
      )}
      {errorMessage && <div className="text-xs text-loss" role="alert">{errorMessage}</div>}

      <button type="submit" className="btn-primary self-start" disabled={!canSubmit || isSubmitting}>
        {isSubmitting ? 'Connecting…' : submitLabel}
      </button>
    </form>
  )
}
