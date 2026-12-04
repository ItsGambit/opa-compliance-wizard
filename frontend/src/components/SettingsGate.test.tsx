/** 5.53.0: the Settings/Updates unlock gate. The server decides everything; these tests cover what the screen says in each state. */
import { act, fireEvent, screen, waitFor } from '@testing-library/react'
import { useState } from 'react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError, fetchSettingsStatus, lockSettings, startSettingsUnlock } from '../api/client'
import { renderWithClient } from '../test/renderWithClient'
import type { SettingsStatus } from '../types'
import { beginStepUp } from '../utils/stepUp'
import { SettingsGate } from './SettingsGate'

vi.mock('../api/client', async importOriginal => {
  const actual = await importOriginal<typeof import('../api/client')>()
  return { ...actual, fetchSettingsStatus: vi.fn(), startSettingsUnlock: vi.fn(), lockSettings: vi.fn() }
})
vi.mock('../utils/stepUp', async importOriginal => {
  const actual = await importOriginal<typeof import('../utils/stepUp')>()
  return { ...actual, beginStepUp: vi.fn() }
})
vi.mock('../hooks/useToast', () => ({ toast: vi.fn() }))

const hosted = (o: Partial<SettingsStatus> = {}): SettingsStatus => ({
  mode: 'hosted', mfa: true, unlocked: false, unlocked_until: null, seconds_left: 0, local_notice: null, ...o,
})
const LOCAL: SettingsStatus = { mode: 'local', mfa: false, unlocked: true, unlocked_until: null, seconds_left: 0, local_notice: 'No MFA in local mode. This is the server wording.' }

function Body() {
  const [text, setText] = useState('')
  return <input aria-label="draft" value={text} onChange={e => setText(e.target.value)} />
}

function renderGate(onNotNow = vi.fn(), area: 'settings' | 'updates' = 'settings') {
  return { onNotNow, ...renderWithClient(<SettingsGate area={area} reopen={area === 'updates' ? 'updates' : 'access_control'} what="Access control" onNotNow={onNotNow}><Body /></SettingsGate>) }
}

beforeEach(() => { vi.clearAllMocks() })

/** nginx's answer while an upgrade runs: 503 with the maintenance page, whose progress block the client reads. */
function maintenance503(): ApiError {
  const e = new ApiError('Request failed with status 503', 503)
  e.maintenance = { v: 1, mode: 'backing_up', step: 'backup', step_no: 5, step_total: 9, expected_seconds: 0, started_at: null, step_started_at: null, reference: 'upg-1a2b3c4d', steps_done: [], progress: null }
  return e
}
const recheck = (client: { refetchQueries: (f: { queryKey: string[] }) => Promise<void> }) => act(async () => { await client.refetchQueries({ queryKey: ['settings_status'] }) })

describe('SettingsGate during an upgrade or a restart (5.60.0)', () => {
  it('keeps the page mounted and unlocked through the maintenance 503, however often the check fails, and follows the server again after', async () => {
    vi.mocked(fetchSettingsStatus).mockResolvedValue(hosted({ unlocked: true, seconds_left: 545, unlocked_until: '2099-01-01T00:00:00Z' }))
    const { client } = renderGate(vi.fn(), 'updates')
    fireEvent.change(await screen.findByLabelText('draft'), { target: { value: 'kept' } })
    vi.mocked(fetchSettingsStatus).mockRejectedValue(maintenance503())
    for (let n = 0; n < 4; n++) await recheck(client)                 // the lab: the page was replaced after the third failure
    expect(fetchSettingsStatus).toHaveBeenCalledTimes(5)
    expect(screen.queryByText('Could not check whether Settings is unlocked')).toBeNull()
    expect(screen.queryByText(/Request failed with status 503/)).toBeNull()
    expect((screen.getByLabelText('draft') as HTMLInputElement).value).toBe('kept')     // never unmounted
    expect(screen.getByText(/Unlocked · \d+ min left/)).toBeTruthy()                       // the last known state
    // the application answers again: the gate shows what the server says now
    vi.mocked(fetchSettingsStatus).mockResolvedValue(hosted({ unlocked: true, seconds_left: 125, unlocked_until: '2099-01-01T00:00:00Z' }))
    await recheck(client)
    expect(await screen.findByText('Unlocked · 2 min left')).toBeTruthy()
    expect((screen.getByLabelText('draft') as HTMLInputElement).value).toBe('kept')
  })

  it.each([
    ['a proxy that cannot reach the application (502)', () => new ApiError('Request failed with status 502', 502)],
    ['a plain 503 without the page', () => new ApiError('Request failed with status 503', 503)],
    ['no answer at all (network)', () => new TypeError('Failed to fetch')],
  ])('keeps the page through %s', async (_name, make) => {
    vi.mocked(fetchSettingsStatus).mockResolvedValue(hosted({ unlocked: true, seconds_left: 545, unlocked_until: '2099-01-01T00:00:00Z' }))
    const { client } = renderGate(vi.fn(), 'updates')
    await screen.findByLabelText('draft')
    vi.mocked(fetchSettingsStatus).mockRejectedValue(make())
    for (let n = 0; n < 3; n++) await recheck(client)
    expect(screen.getByLabelText('draft')).toBeTruthy()
    expect(screen.queryByText('Could not check whether Settings is unlocked')).toBeNull()
  })

  it('a real refusal (403) still locks: the prompt comes back and nothing behind it stays mounted', async () => {
    vi.mocked(fetchSettingsStatus).mockResolvedValue(hosted({ unlocked: true, seconds_left: 545, unlocked_until: '2099-01-01T00:00:00Z' }))
    const { client } = renderGate(vi.fn(), 'updates')
    await screen.findByLabelText('draft')
    vi.mocked(fetchSettingsStatus).mockRejectedValue(new ApiError('Forbidden', 403, { error: 'Forbidden' }))
    await recheck(client)
    expect(await screen.findByText('Unlock Access control with MFA')).toBeTruthy()
    expect(screen.queryByLabelText('draft')).toBeNull()
  })

  it('the server saying "locked" after the outage is shown as locked again, with the input kept', async () => {
    vi.mocked(fetchSettingsStatus).mockResolvedValue(hosted({ unlocked: true, seconds_left: 545, unlocked_until: '2099-01-01T00:00:00Z' }))
    const { client } = renderGate(vi.fn(), 'updates')
    await screen.findByLabelText('draft')
    vi.mocked(fetchSettingsStatus).mockRejectedValue(maintenance503())
    await recheck(client)
    vi.mocked(fetchSettingsStatus).mockResolvedValue(hosted())
    await recheck(client)
    expect(await screen.findByText(/Settings locked again/)).toBeTruthy()
    expect(screen.getByLabelText('draft')).toBeTruthy()
  })

  it('an error that is neither an outage nor a refusal is still shown, and the first load during an outage waits instead of failing', async () => {
    vi.mocked(fetchSettingsStatus).mockRejectedValue(new ApiError('Request failed with status 500', 500))
    const first = renderGate(vi.fn(), 'updates')
    expect(await screen.findByText('Could not check whether Settings is unlocked')).toBeTruthy()
    first.unmount()
    vi.mocked(fetchSettingsStatus).mockRejectedValue(maintenance503())
    renderGate(vi.fn(), 'updates')
    expect(await screen.findByText(/The application is not answering right now/)).toBeTruthy()
    expect(screen.queryByText('Could not check whether Settings is unlocked')).toBeNull()
    expect(screen.queryByLabelText('draft')).toBeNull()               // nothing opens without an answer from the server
  })
})

describe('SettingsGate', () => {
  it('locked: a prompt with Continue and Not now, and nothing behind it is mounted', async () => {
    vi.mocked(fetchSettingsStatus).mockResolvedValue(hosted())
    const { onNotNow } = renderGate()
    expect(await screen.findByText('Unlock Access control with MFA')).toBeTruthy()
    expect(screen.getByText(/The unlock lasts 10 minutes, and every save still asks again/)).toBeTruthy()
    expect(screen.queryByLabelText('draft')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Not now' }))
    expect(onNotNow).toHaveBeenCalled()
    expect(startSettingsUnlock).not.toHaveBeenCalled()
  })

  it('unlocking: the button is disabled while the request is prepared, then the page goes to the gate for settings_unlock', async () => {
    vi.mocked(fetchSettingsStatus).mockResolvedValue(hosted())
    let resolve!: (v: { step_up_required: true; action_id: string; action: string }) => void
    vi.mocked(startSettingsUnlock).mockReturnValue(new Promise(r => { resolve = r }))
    renderGate(vi.fn(), 'updates')
    fireEvent.click(await screen.findByRole('button', { name: 'Continue with Okta' }))
    const busy = (await screen.findByRole('button', { name: 'Preparing…' })) as HTMLButtonElement
    expect(busy.disabled).toBe(true)
    expect((screen.getByRole('button', { name: 'Not now' }) as HTMLButtonElement).disabled).toBe(true)
    await act(async () => { resolve({ step_up_required: true, action_id: 'act-1', action: 'settings.unlock' }) })
    await waitFor(() => expect(beginStepUp).toHaveBeenCalled())
    const [actionId, pending] = vi.mocked(beginStepUp).mock.calls[0]
    expect(actionId).toBe('act-1')
    expect(pending).toMatchObject({ kind: 'settings_unlock', reopen: 'updates' })
    expect(typeof (pending as { startedAt: number }).startedAt).toBe('number')
  })

  it('unlocked: shows the time left from the server and lets the user lock now (back to the prompt)', async () => {
    vi.mocked(fetchSettingsStatus).mockResolvedValue(hosted({ unlocked: true, seconds_left: 545, unlocked_until: '2099-01-01T00:00:00Z' }))
    vi.mocked(lockSettings).mockResolvedValue({ locked: true })
    renderGate()
    expect(await screen.findByText('Unlocked · 9 min left')).toBeTruthy()
    expect(screen.getByLabelText('draft')).toBeTruthy()
    vi.mocked(fetchSettingsStatus).mockResolvedValue(hosted())
    fireEvent.click(screen.getByRole('button', { name: 'Lock now' }))
    await waitFor(() => expect(lockSettings).toHaveBeenCalled())
    expect(await screen.findByText('Unlock Access control with MFA')).toBeTruthy()
    expect(screen.queryByLabelText('draft')).toBeNull()
  })

  it('the last minute turns the pill to a short warning and moves nothing else', async () => {
    vi.mocked(fetchSettingsStatus).mockResolvedValue(hosted({ unlocked: true, seconds_left: 45 }))
    renderGate()
    const pill = await screen.findByText(/Expires in \d+ s/)
    expect(pill.className).toContain('text-warn')
    expect(screen.getByLabelText('draft')).toBeTruthy()
    expect(screen.getByText('Settings unlock expires in under a minute.')).toBeTruthy()
    expect(beginStepUp).not.toHaveBeenCalled()    // no auto-redirect
  })

  it('locked again mid-edit: the form stays mounted with what was typed, and Unlock is offered', async () => {
    vi.mocked(fetchSettingsStatus).mockResolvedValue(hosted({ unlocked: true, seconds_left: 300 }))
    const { client } = renderGate()
    const box = (await screen.findByLabelText('draft')) as HTMLInputElement
    fireEvent.change(box, { target: { value: 'half-typed group id' } })
    vi.mocked(fetchSettingsStatus).mockResolvedValue(hosted())      // the window ran out (or was ended elsewhere)
    await act(async () => { await client.refetchQueries({ queryKey: ['settings_status'] }) })
    const alert = await screen.findByRole('alert')
    expect(alert.textContent).toContain('Settings locked again')
    expect(alert.textContent).toContain('a save asks for its own MFA anyway')
    expect((screen.getByLabelText('draft') as HTMLInputElement).value).toBe('half-typed group id')
    expect(screen.queryByText('Unlock Access control with MFA')).toBeNull()
    vi.mocked(startSettingsUnlock).mockResolvedValue({ step_up_required: true, action_id: 'act-2', action: 'settings.unlock' })
    fireEvent.click(screen.getByRole('button', { name: 'Verify with Okta' }))
    await waitFor(() => expect(beginStepUp).toHaveBeenCalledWith('act-2', expect.objectContaining({ kind: 'settings_unlock', reopen: 'access_control' })))
  })

  it('a save elsewhere that renewed the window brings the pill back', async () => {
    vi.mocked(fetchSettingsStatus).mockResolvedValue(hosted({ unlocked: true, seconds_left: 300 }))
    const { client } = renderGate()
    await screen.findByLabelText('draft')
    vi.mocked(fetchSettingsStatus).mockResolvedValue(hosted())
    await act(async () => { await client.refetchQueries({ queryKey: ['settings_status'] }) })
    await screen.findByText(/Settings locked again/)
    vi.mocked(fetchSettingsStatus).mockResolvedValue(hosted({ unlocked: true, seconds_left: 600 }))
    await act(async () => { await client.refetchQueries({ queryKey: ['settings_status'] }) })
    expect(await screen.findByText('Unlocked · 10 min left')).toBeTruthy()
    expect(screen.queryByText(/Settings locked again/)).toBeNull()
  })

  it('local mode: no prompt, no pill, the server’s notice above the content', async () => {
    vi.mocked(fetchSettingsStatus).mockResolvedValue(LOCAL)
    renderGate()
    expect(await screen.findByLabelText('draft')).toBeTruthy()
    expect(screen.getByRole('note').textContent).toContain('No MFA in local mode. This is the server wording.')
    expect(screen.queryByRole('button', { name: 'Continue with Okta' })).toBeNull()
    expect(screen.queryByRole('button', { name: 'Lock now' })).toBeNull()
    expect(fetchSettingsStatus).toHaveBeenCalledWith('settings')
  })

  it('asks the server about the right area', async () => {
    vi.mocked(fetchSettingsStatus).mockResolvedValue(LOCAL)
    renderGate(vi.fn(), 'updates')
    await screen.findByLabelText('draft')
    expect(fetchSettingsStatus).toHaveBeenCalledWith('updates')
  })

  it('says so when it cannot tell, with a Retry (never a silent open)', async () => {
    vi.mocked(fetchSettingsStatus).mockRejectedValue(new ApiError('boom', 500, { error: 'boom' }))
    renderGate()
    expect(await screen.findByText('Could not check whether Settings is unlocked')).toBeTruthy()
    expect(screen.queryByLabelText('draft')).toBeNull()
  })
})
