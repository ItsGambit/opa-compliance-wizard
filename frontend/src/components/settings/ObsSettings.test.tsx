/** Settings > Logging and Settings > Alerting (5.59.0): ranges, write-only secrets, tests, and the step-up hand-off. */
import { cleanup, fireEvent, screen, waitFor, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchAlertSettings, fetchLogSettings, saveAlertSettings, saveLogSettings, testAlertChannel } from '../../api/observability'
import { fetchSettingsStatus } from '../../api/client'
import { ALERT_SETTINGS, LOG_SETTINGS } from '../../test/obsFixtures'
import { renderWithClient } from '../../test/renderWithClient'
import { AlertingSection, parseRecipients } from './AlertingSection'
import { limitError, LoggingSection } from './LoggingSection'

const beginStepUp = vi.fn()
vi.mock('../../utils/stepUp', async importOriginal => ({ ...(await importOriginal<typeof import('../../utils/stepUp')>()), beginStepUp: (...a: unknown[]) => beginStepUp(...a) }))
vi.mock('../../api/client', async importOriginal => ({ ...(await importOriginal<typeof import('../../api/client')>()), fetchSettingsStatus: vi.fn() }))
vi.mock('../../api/observability', async importOriginal => ({
  ...(await importOriginal<typeof import('../../api/observability')>()),
  fetchLogSettings: vi.fn(), saveLogSettings: vi.fn(), fetchAlertSettings: vi.fn(), saveAlertSettings: vi.fn(), testAlertChannel: vi.fn(),
}))
vi.mock('../../hooks/useToast', () => ({ toast: vi.fn() }))

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(fetchSettingsStatus).mockResolvedValue({ mode: 'hosted', mfa: true, unlocked: true, unlocked_until: null, seconds_left: 300, local_notice: null })
  vi.mocked(fetchLogSettings).mockResolvedValue(LOG_SETTINGS)
  vi.mocked(fetchAlertSettings).mockResolvedValue(ALERT_SETTINGS)
})
afterEach(cleanup)

describe('Logging', () => {
  it('checks the ranges from the spec', () => {
    expect(limitError('rotate_mb', '10')).toBeNull()
    expect(limitError('rotate_mb', '0')).toMatch(/1 to 100/)
    expect(limitError('rotate_mb', '101')).not.toBeNull()
    expect(limitError('keep_total_mb', '19')).not.toBeNull()
    expect(limitError('keep_days', '366')).not.toBeNull()
    expect(limitError('keep_days', '3.5')).not.toBeNull()
    expect(limitError('keep_days', '')).not.toBeNull()
  })
  it('shows the stored values, refuses an out-of-range one, and a hosted save hands off to the MFA step', async () => {
    vi.mocked(saveLogSettings).mockResolvedValue({ step_up_required: true, action_id: 'a1', action: 'logs.settings_update' } as never)
    renderWithClient(<LoggingSection />)
    const days = await screen.findByLabelText('Keep for (days)') as HTMLInputElement
    expect(days.value).toBe('30')
    fireEvent.change(days, { target: { value: '400' } })
    expect(await screen.findByRole('alert')).toBeTruthy()
    expect((screen.getByRole('button', { name: 'Verify and save' }) as HTMLButtonElement).disabled).toBe(true)
    fireEvent.change(days, { target: { value: '45' } })
    fireEvent.click(screen.getByRole('button', { name: 'Verify and save' }))
    await waitFor(() => expect(saveLogSettings).toHaveBeenCalledWith(expect.objectContaining({ keep_days: 45, level: 'INFO', rotate_mb: 10 })))
    await waitFor(() => expect(beginStepUp).toHaveBeenCalledWith('a1', expect.objectContaining({ reopen: 'logging', label: 'Logging settings' })))
  })
  it('says when detailed logging is on, and until when', async () => {
    vi.mocked(fetchLogSettings).mockResolvedValue({ ...LOG_SETTINGS, level: 'DEBUG', debug_until: '2026-12-02T23:42:00.000Z' })
    renderWithClient(<LoggingSection />)
    expect(await screen.findByText(/Detailed logging is on until .*It switches itself off\./)).toBeTruthy()
  })
})

describe('Alerting', () => {
  it('parses at most five e-mail recipients', () => {
    expect(parseRecipients('a@example.com\nb@example.com, a@example.com').list).toEqual(['a@example.com', 'b@example.com'])
    expect(parseRecipients('nope').error).toMatch(/e-mail address/)
    expect(parseRecipients('a1@example.com a2@example.com a3@example.com a4@example.com a5@example.com a6@example.com').error).toMatch(/Up to 5/)
  })
  it('never shows the webhook address, only its host, and offers Replace', async () => {
    renderWithClient(<AlertingSection />)
    expect(await screen.findByText('chat.example.com')).toBeTruthy()
    expect(screen.queryByPlaceholderText('https://')).toBeNull()
    fireEvent.click(screen.getAllByRole('button', { name: 'Replace' })[0])
    expect((screen.getByLabelText('Webhook address') as HTMLInputElement).type).toBe('password')
  })
  it('says alerting is off until a channel is set up', async () => {
    vi.mocked(fetchAlertSettings).mockResolvedValue({ ...ALERT_SETTINGS, webhook: { configured: false } })
    renderWithClient(<AlertingSection />)
    expect(await screen.findByText(/Alerting is off until a channel is set up/)).toBeTruthy()
    const test = screen.getAllByRole('button', { name: 'Send a test' })
    expect(test.every(b => (b as HTMLButtonElement).disabled)).toBe(true)
  })
  it('a test shows the result in words and the button then rests', async () => {
    vi.mocked(testAlertChannel).mockResolvedValue({ ok: false, message: 'The server answered 403. Check the address.' })
    renderWithClient(<AlertingSection />)
    const btn = (await screen.findAllByRole('button', { name: 'Send a test' }))[0] as HTMLButtonElement
    fireEvent.click(btn)
    expect(await screen.findByText('The server answered 403. Check the address.')).toBeTruthy()
    expect(testAlertChannel).toHaveBeenCalledWith({ channel: 'webhook' })
    await waitFor(() => expect(btn.disabled).toBe(true))
  })
  it('refuses a plain-http webhook and sends only a replaced secret, never the stored one', async () => {
    vi.mocked(saveAlertSettings).mockResolvedValue(ALERT_SETTINGS)
    renderWithClient(<AlertingSection />)
    await screen.findByText('chat.example.com')
    fireEvent.click(screen.getAllByRole('button', { name: 'Replace' })[0])
    fireEvent.change(screen.getByLabelText('Webhook address'), { target: { value: 'http://chat.example.com/x' } })
    expect(await screen.findByText(/must start with https/)).toBeTruthy()
    fireEvent.change(screen.getByLabelText('Webhook address'), { target: { value: 'https://chat.example.com/new' } })
    fireEvent.click(screen.getByRole('button', { name: 'Verify and save' }))
    await waitFor(() => expect(saveAlertSettings).toHaveBeenCalled())
    const body = vi.mocked(saveAlertSettings).mock.calls[0][0]
    expect(body.webhook_url).toBe('https://chat.example.com/new')
    expect(body.email_password).toBeNull()
    expect(JSON.stringify(body)).not.toMatch(/password":"[^"]/)
  })
  it('keeps the instance label to 40 characters and warns it is sent to the destination', async () => {
    renderWithClient(<AlertingSection />)
    const input = await screen.findByLabelText('Instance label') as HTMLInputElement
    expect(input.maxLength).toBe(40)
    expect(within(input.closest('div')!.parentElement!).getByText(/sent to the alert destination/)).toBeTruthy()
  })
})

describe('Alerting: channel heading', () => {
  it('U2: the email channel heading reads Email, not E-mail', async () => {
    renderWithClient(<AlertingSection />)
    expect(await screen.findByRole('heading', { name: 'Email' })).toBeTruthy()
    expect(screen.queryByText('E-mail')).toBeNull()
  })
})

describe('Alerting: the site address for links (5.59.0)', () => {
  it('shows the saved site address, refuses a plain-http one and sends the address with the save', async () => {
    vi.mocked(saveAlertSettings).mockResolvedValue(ALERT_SETTINGS)
    renderWithClient(<AlertingSection />)
    const field = (await screen.findByLabelText('Site address')) as HTMLInputElement
    expect(field.value).toBe('https://ocw.example.com')
    fireEvent.change(field, { target: { value: 'http://ocw.example.com' } })
    expect(await screen.findByText(/site address must start with https/)).toBeTruthy()
    fireEvent.change(field, { target: { value: 'https://wizard.example.com/' } })
    fireEvent.click(screen.getByRole('button', { name: 'Verify and save' }))
    await waitFor(() => expect(saveAlertSettings).toHaveBeenCalled())
    expect(vi.mocked(saveAlertSettings).mock.calls[0][0].settings?.site_address).toBe('https://wizard.example.com/')
  })
})
