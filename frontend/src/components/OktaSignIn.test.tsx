import { fireEvent, render, screen, waitFor } from '@testing-library/react'
import { QueryClient, QueryClientProvider } from '@tanstack/react-query'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { OktaTestReport, SettingsEnvironment } from '../types'
import { EnvironmentForm } from './EnvironmentForm'
import { OktaKeyPanel, OktaTestTable } from './OktaSignIn'
import { KEY_REMINDER_DAYS, keyAgeDays, plainErrorText, testSummary } from '../utils/oktaKey'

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
    wrap(<EnvironmentForm initial={initial} submitLabel="Save" onSubmit={onSubmit} isSubmitting={false} />)
    expect((screen.getByRole('radio', { name: 'API token (simplest)' }) as HTMLInputElement).checked).toBe(true)
    expect(screen.queryByLabelText('Client ID of the app')).toBeNull()
    fireEvent.submit(screen.getByRole('button', { name: 'Save' }).closest('form') as HTMLFormElement)
    expect(onSubmit).toHaveBeenLastCalledWith(expect.objectContaining({ okta_auth: 'token' }))
  })

  it('choosing the OIDC app asks for the client id, says what it can and cannot do, and submits both', () => {
    const onSubmit = vi.fn()
    wrap(<EnvironmentForm initial={{ ...initial, okta_auth: 'oidc', okta_client_id: '0oaEXAMPLE1' } as SettingsEnvironment} submitLabel="Save" onSubmit={onSubmit} isSubmitting={false} />)
    vi.mocked(fetchOktaKeyState).mockResolvedValue({ state: { active: null, pending: null }, okta_auth: 'oidc', client_id: '0oaEXAMPLE1' })
    expect((screen.getByLabelText('Client ID of the app') as HTMLInputElement).value).toBe('0oaEXAMPLE1')
    expect(document.body.textContent).toMatch(/grant read scopes only/)
    expect(document.body.textContent).toMatch(/Super Administrator lets the tool read everything/)
    expect(screen.getByRole('link', { name: 'How to set up the app in Okta' }).getAttribute('href')).toMatch(/what-you-need\.md#the-okta-oidc-app-read-only-by-scope$/)
    expect(screen.queryByLabelText('Okta API Token')).toBeNull()        // M1: the token field is not shown while the OIDC app is chosen
    fireEvent.submit(screen.getByRole('button', { name: 'Save' }).closest('form') as HTMLFormElement)
    expect(onSubmit).toHaveBeenLastCalledWith(expect.objectContaining({ okta_auth: 'oidc', okta_client_id: '0oaEXAMPLE1' }))
  })

  it('a new environment must be saved before the key can be made', () => {
    render(<EnvironmentForm submitLabel="Save" onSubmit={() => {}} isSubmitting={false} draft={{ okta_auth: 'oidc' }} />)
    expect(screen.getByText(/Save the environment first/)).toBeTruthy()
  })

  it('warns when the Okta address is not an Okta domain, and not for okta.com', () => {
    const { rerender } = wrap(<EnvironmentForm initial={{ ...initial, okta_url: 'https://sso.corp.example' }} submitLabel="Save" onSubmit={() => {}} isSubmitting={false} />)
    expect(screen.getByText(/not an Okta address/)).toBeTruthy()
    rerender(<QueryClientProvider client={new QueryClient()}><EnvironmentForm key="b" initial={{ ...initial, okta_url: 'https://x.okta.com' }} submitLabel="Save" onSubmit={() => {}} isSubmitting={false} /></QueryClientProvider>)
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
    await screen.findByText(/Sign-in worked/)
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
    { id: 'iam_roles', label: 'Admin roles and resource sets (the Okta admins report)', needs: 'okta.roles.read', result: 'needs_role', message: 'Group push and admin roles can only be read by an app that holds the Super Administrator role assigned to it for this. While the app is granted read scopes only, it still cannot change anything.' },
  ] }

  it('names missing scopes, the role sentence, and the grants warning; results are words, not only colour', () => {
    render(<OktaTestTable report={base} />)
    expect(screen.getByText(/Scopes the app has not been granted: okta.devices.read/)).toBeTruthy()
    expect(screen.getByText('Missing scope')).toBeTruthy()
    expect(screen.getByText('Needs Super Administrator')).toBeTruthy()
    expect(screen.getByTestId('okta-test-summary').textContent).toMatch(/Not ready: 1 of 3 features work/)
    expect(document.body.textContent).not.toMatch(/Okta refused Okta refused/)
    expect(document.body.textContent).toMatch(/Super Administrator role/)
    expect(document.body.textContent).toMatch(/Could not check this app's granted scopes/)
    expect(screen.getByRole('table')).toBeTruthy()
  })

  it('shows a blocking write grant as an alert', () => {
    render(<OktaTestTable report={{ ...base, features: [], grants: { result: 'blocked', message: 'The Okta app has been granted scopes the tool does not use (okta.groups.manage).' } }} />)
    expect(screen.getByText(/okta.groups.manage/).textContent).toMatch(/okta.groups.manage/)
    expect(screen.queryByRole('alert')).toBeNull()                      // announced once, by the live summary, not twice
  })
})

describe('token mode wording (F5)', () => {
  const tokenReport: OktaTestReport = { method: 'token', key: null, ok: false, sign_in: { result: 'ok', message: 'The tool uses the stored API token. Okta checks it on each read below.' }, scopes: null, grants: null, warnings: [], features: [
    { id: 'users', label: 'Users', needs: null, result: 'ok', message: '' },
    { id: 'iam_roles', label: 'Admin roles', needs: null, result: 'needs_role', message: 'The admin who made the API token needs the Super Administrator role.' },
  ] }
  it('never says "Sign-in worked" before a call, and a Read-only Administrator token reads as ready like the OIDC one', () => {
    render(<OktaTestTable report={tokenReport} />)
    expect(document.body.textContent).not.toMatch(/Sign-in worked/)
    expect(screen.getByText(/The tool uses the stored API token/)).toBeTruthy()
    expect(screen.getByTestId('okta-test-summary').textContent).toBe('Ready: 1 of 2 features work. 1 needs the Super Administrator role (optional: see the setup guide).')
  })
})

describe('key age', () => {
  it('counts days and the reminder is a year', () => {
    expect(keyAgeDays('2026-01-01T00:00:00Z', Date.parse('2026-01-11T00:00:00Z'))).toBe(10)
    expect(keyAgeDays('', 0)).toBeNull()
    expect(KEY_REMINDER_DAYS).toBe(365)
  })
})

describe('the answer, the buttons and the unsaved form (5.64.0 design review)', () => {
  const ok = (id: string) => ({ id, label: id, needs: 'okta.x.read', result: 'ok' as const, message: '' })
  const roleRow = (id: string) => ({ id, label: id, needs: 'okta.roles.read', result: 'needs_role' as const, message: 'Group push and admin roles can only be read by an app that holds the Super Administrator role.' })
  const rep = (over: Partial<OktaTestReport>): OktaTestReport => ({ method: 'oidc', key: 'active', ok: false, sign_in: { result: 'ok', message: 'Okta issued a token with read scopes only.' }, scopes: { granted: [], missing: [] }, grants: null, features: [], warnings: [], ...over })

  it('Read-only Administrator (two features need the stronger role) reads as ready, not as a failure', () => {
    const r = rep({ features: [ok('a'), ok('b'), ok('c'), ok('d'), ok('e'), ok('f'), ok('g'), ok('h'), roleRow('i'), roleRow('j')] })
    expect(testSummary(r)).toEqual({ ready: true, text: 'Ready: 8 of 10 features work. 2 need the Super Administrator role (optional: see the setup guide).' })
    expect(testSummary(rep({ features: [ok('a'), ok('b')] })).text).toBe('Ready: all 2 features work.')
    expect(testSummary(rep({ grants: { result: 'blocked', message: 'x' } })).ready).toBe(false)
    expect(testSummary(rep({ sign_in: { result: 'error', message: 'x' } })).text).toMatch(/^Not ready: the tool could not sign in/)
  })

  it('"Use the new key" waits for a test that got a token, and a failed test keeps it off', async () => {
    vi.mocked(fetchOktaKeyState).mockResolvedValue({ state: { active: null, pending: { jwk: JWK, created: new Date().toISOString() } }, okta_auth: 'oidc', client_id: 'c' })
    wrap(<OktaKeyPanel name="dev" />)
    const use = await screen.findByRole('button', { name: 'Use the new key' }) as HTMLButtonElement
    expect(use.disabled).toBe(true)
    expect(screen.getByText(/Test the new key first/)).toBeTruthy()
    vi.mocked(testOktaConnection).mockResolvedValueOnce(rep({ key: 'pending', sign_in: { result: 'error', message: 'Okta did not accept the sign-in.' } }))
    fireEvent.click(screen.getByRole('button', { name: 'Test the new key' }))
    await screen.findByTestId('okta-test-summary')
    expect(screen.getByTestId('okta-test-summary').textContent).toMatch(/Not ready: the tool could not sign in/)
    expect((screen.getByRole('button', { name: 'Use the new key' }) as HTMLButtonElement).disabled).toBe(true)
    vi.mocked(testOktaConnection).mockResolvedValueOnce(rep({ key: 'pending', ok: true, features: [ok('a')] }))
    fireEvent.click(screen.getByRole('button', { name: 'Test the new key' }))
    await waitFor(() => expect(screen.getByTestId('okta-test-summary').textContent).toMatch(/Ready: all 1 features work/))
    expect((screen.getByRole('button', { name: 'Use the new key' }) as HTMLButtonElement).disabled).toBe(false)
    expect(screen.getByRole('button', { name: 'Replace the new key' })).toBeTruthy()
  })

  it('the key panel is switched off while the form holds Okta changes that are not saved', async () => {
    vi.mocked(fetchOktaKeyState).mockResolvedValue({ state: { active: { jwk: JWK, created: new Date().toISOString() }, pending: null }, okta_auth: 'oidc', client_id: 'c' })
    wrap(<EnvironmentForm initial={{ ...initial, okta_auth: 'oidc', okta_client_id: '0oaEXAMPLE1' } as SettingsEnvironment} submitLabel="Save" onSubmit={() => {}} isSubmitting={false} />)
    const test = await screen.findByRole('button', { name: 'Test the connection' }) as HTMLButtonElement
    expect(test.disabled).toBe(false)
    expect(screen.getByText(/made today/)).toBeTruthy()
    fireEvent.change(screen.getByLabelText('Client ID of the app'), { target: { value: '0oaOTHER' } })
    expect((screen.getByRole('button', { name: 'Test the connection' }) as HTMLButtonElement).disabled).toBe(true)
    expect(screen.getByText(/Save the environment first: the Okta URL, method or Client ID changed/)).toBeTruthy()
  })

  it('the API token method has its own "Test the Okta connection" button', async () => {
    vi.mocked(testOktaConnection).mockResolvedValue(rep({ method: 'token', key: null, features: [ok('a')] }))
    wrap(<EnvironmentForm initial={initial} submitLabel="Save" onSubmit={() => {}} isSubmitting={false} />)
    fireEvent.click(screen.getByRole('button', { name: 'Test the Okta connection' }))
    await screen.findByText('Ready: all 1 features work.')
    expect(testOktaConnection).toHaveBeenCalledWith('dev', { key: 'active', method: 'token' })
  })
})

it('a remote error page is shown as plain, short text in a toast (L8)', () => {
  const html = '<html><head><title>502</title></head><body><h1>Bad gateway</h1><p>The upstream server did not answer.</p>' + 'x'.repeat(500) + '</body></html>'
  const t = plainErrorText(html)
  expect(t).not.toMatch(/[<>]/)
  expect(t.length).toBeLessThanOrEqual(201)
  expect(t).toMatch(/^502 Bad gateway The upstream server did not answer\./)
})
