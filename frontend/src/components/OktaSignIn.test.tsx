import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { OktaTestReport, SettingsEnvironment } from '../types'
import { EnvironmentForm } from './EnvironmentForm'
import { OktaKeyPanel, OktaTestTable } from './OktaSignIn'
import { KEY_REMINDER_DAYS, keyAgeDays } from '../utils/oktaKey'

vi.mock('../api/client', async () => {
  const actual = await vi.importActual<typeof import('../api/client')>('../api/client')
  return { ...actual, fetchOktaKeyState: vi.fn(), createOktaKey: vi.fn(), promoteOktaKey: vi.fn(), testOktaConnection: vi.fn() }
})
vi.mock('../utils/stepUp', async () => ({ ...(await vi.importActual<typeof import('../utils/stepUp')>('../utils/stepUp')), beginStepUp: vi.fn() }))
import { createOktaKey, fetchOktaKeyState, promoteOktaKey, testOktaConnection } from '../api/client'
import { beginStepUp } from '../utils/stepUp'

const JWK = { kty: 'RSA', alg: 'RS256', use: 'sig', kid: 'abcKID123', e: 'AQAB', n: 'xyz' }
const wrap = (ui: React.ReactElement) => render(<QueryClientProvider client={new QueryClient({ defaultOptions: { queries: { retry: false } } })}>{ui}</QueryClientProvider>)
const initial = { id: 'e1', name: 'dev', base_domain: 'x.example', team_name: 't', key_id: 'k', okta_url: 'https://x.okta.com', has_okta_token: false } as SettingsEnvironment

beforeEach(() => vi.clearAllMocks())

describe('the Okta sign-in choice in the environment form', () => {
  it('defaults to the API token, and an existing environment is submitted unchanged', () => {
    const onSubmit = vi.fn()
    render(<EnvironmentForm initial={initial} submitLabel="Save" onSubmit={onSubmit} isSubmitting={false} />)
    expect((screen.getByRole('radio', { name: 'API token (the simpler way)' }) as HTMLInputElement).checked).toBe(true)
    expect(screen.queryByLabelText('Client ID of the app')).toBeNull()
    fireEvent.submit(screen.getByRole('button', { name: 'Save' }).closest('form') as HTMLFormElement)
    expect(onSubmit).toHaveBeenLastCalledWith(expect.objectContaining({ okta_auth: 'token' }))
  })

  it('choosing the OIDC app asks for the client id, says what it can and cannot do, and submits both', () => {
    const onSubmit = vi.fn()
    wrap(<EnvironmentForm initial={{ ...initial, okta_auth: 'oidc', okta_client_id: '0oaEXAMPLE1' } as SettingsEnvironment} submitLabel="Save" onSubmit={onSubmit} isSubmitting={false} />)
    vi.mocked(fetchOktaKeyState).mockResolvedValue({ state: { active: null, pending: null }, okta_auth: 'oidc', client_id: '0oaEXAMPLE1' })
    expect((screen.getByLabelText('Client ID of the app') as HTMLInputElement).value).toBe('0oaEXAMPLE1')
    expect(document.body.textContent).toMatch(/never asks for a scope that changes anything/)
    expect(document.body.textContent).toMatch(/Super Administrator role/)
    fireEvent.submit(screen.getByRole('button', { name: 'Save' }).closest('form') as HTMLFormElement)
    expect(onSubmit).toHaveBeenLastCalledWith(expect.objectContaining({ okta_auth: 'oidc', okta_client_id: '0oaEXAMPLE1' }))
  })

  it('a new environment must be saved before the key can be made', () => {
    render(<EnvironmentForm submitLabel="Save" onSubmit={() => {}} isSubmitting={false} draft={{ okta_auth: 'oidc' }} />)
    expect(screen.getByText(/Save the environment first/)).toBeTruthy()
  })

  it('warns when the Okta address is not an Okta domain, and not for okta.com', () => {
    const { rerender } = render(<EnvironmentForm initial={{ ...initial, okta_url: 'https://sso.corp.example' }} submitLabel="Save" onSubmit={() => {}} isSubmitting={false} />)
    expect(screen.getByText(/not an Okta address/)).toBeTruthy()
    rerender(<EnvironmentForm key="b" initial={{ ...initial, okta_url: 'https://x.okta.com' }} submitLabel="Save" onSubmit={() => {}} isSubmitting={false} />)
    expect(screen.queryByText(/not an Okta address/)).toBeNull()
  })
})

describe('the key panel', () => {
  it('shows only the public key, makes a new key through the MFA step, and promotes only a pending key', async () => {
    vi.mocked(fetchOktaKeyState).mockResolvedValue({ state: { active: null, pending: null }, okta_auth: 'oidc', client_id: 'c' })
    wrap(<OktaKeyPanel name="dev" />)
    await screen.findByText('No key is in use yet.')
    expect(screen.queryByRole('button', { name: 'Use the new key' })).toBeNull()
    vi.mocked(createOktaKey).mockResolvedValue({ step_up_required: true, action_id: 'a1', action: 'okta_oidc.key_create' } as never)
    fireEvent.click(screen.getByRole('button', { name: 'Create a key' }))
    await waitFor(() => expect(beginStepUp).toHaveBeenCalledWith('a1', expect.objectContaining({ kind: 'environment_change', action: 'okta_oidc.key_create' })))
  })

  it('a pending key shows its public JWK to copy, can be tested, and is promoted with the test shown', async () => {
    vi.mocked(fetchOktaKeyState).mockResolvedValue({ state: { active: null, pending: { jwk: JWK, created: new Date().toISOString() } }, okta_auth: 'oidc', client_id: 'c' })
    const report: OktaTestReport = { method: 'oidc', key: 'pending', ok: true, sign_in: { result: 'ok', message: 'Okta issued a token with read scopes only.' }, scopes: { granted: [], missing: [] }, grants: null, features: [], warnings: [] }
    vi.mocked(testOktaConnection).mockResolvedValue(report)
    wrap(<OktaKeyPanel name="dev" />)
    const box = await screen.findByLabelText('New key (not in use yet) (public key to paste into Okta)') as HTMLTextAreaElement
    expect(box.value).toContain('"kid":"abcKID123"')
    expect(box.value).not.toMatch(/"d"|PRIVATE/)
    fireEvent.click(screen.getByRole('button', { name: 'Test the new key' }))
    await screen.findByText(/Sign-in: worked/)
    expect(testOktaConnection).toHaveBeenCalledWith('dev', { key: 'pending', method: 'oidc' })
    vi.mocked(promoteOktaKey).mockResolvedValue({ promoted: true, kid: 'abcKID123', test: report, state: { active: { jwk: JWK, created: '' }, pending: null } })
    fireEvent.click(screen.getByRole('button', { name: 'Use the new key' }))
    await waitFor(() => expect(promoteOktaKey).toHaveBeenCalledWith('dev'))
  })
})

describe('the test table', () => {
  const base: OktaTestReport = { method: 'oidc', key: 'active', ok: false, sign_in: { result: 'ok', message: 'Okta issued a token with read scopes only.' }, scopes: { granted: [], missing: ['okta.devices.read'] }, grants: { result: 'unchecked', message: 'x' }, warnings: ["Could not check this app's granted scopes (its role cannot read them). Make sure it has only read scopes."], features: [
    { id: 'users', label: 'Users', needs: 'okta.users.read', result: 'ok', message: '' },
    { id: 'devices', label: 'Devices', needs: 'okta.devices.read', result: 'missing_scope', message: 'The app has not been granted the scope okta.devices.read.' },
    { id: 'iam_roles', label: 'Admin roles and resource sets (the Okta admins report)', needs: 'okta.roles.read', result: 'forbidden', message: 'Okta refused this read (E0000006). The OIDC app needs the Super Administrator role assigned to it for this. Its read-only scopes still prevent any change.' },
  ] }

  it('names missing scopes, the role sentence, and the grants warning; results are words, not only colour', () => {
    render(<OktaTestTable report={base} />)
    expect(screen.getByText(/Scopes the app has not been granted: okta.devices.read/)).toBeTruthy()
    expect(screen.getByText('Missing scope')).toBeTruthy()
    expect(screen.getByText('Okta refused')).toBeTruthy()
    expect(document.body.textContent).toMatch(/Super Administrator role assigned to it/)
    expect(document.body.textContent).toMatch(/Could not check this app's granted scopes/)
    expect(screen.getByRole('table')).toBeTruthy()
  })

  it('shows a blocking write grant as an alert', () => {
    render(<OktaTestTable report={{ ...base, features: [], grants: { result: 'blocked', message: 'The Okta app has been granted scopes the tool does not use (okta.groups.manage).' } }} />)
    expect(screen.getByRole('alert').textContent).toMatch(/okta.groups.manage/)
  })
})

describe('key age', () => {
  it('counts days and the reminder is a year', () => {
    expect(keyAgeDays('2026-01-01T00:00:00Z', Date.parse('2026-01-11T00:00:00Z'))).toBe(10)
    expect(keyAgeDays('', 0)).toBeNull()
    expect(KEY_REMINDER_DAYS).toBe(365)
  })
})
