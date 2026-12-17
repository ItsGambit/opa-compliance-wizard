import { fireEvent, screen, waitFor } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { confirmKeyCheck, fetchBackups, recordBackupCheck, requestKeyCheck, saveBackupChange } from '../api/backups'
import { renderWithClient } from '../test/renderWithClient'
import { checkPastedKey, MSG_MALFORMED, MSG_SSH, MSG_X25519, type BackupsView } from '../types/backups'
import { beginStepUp } from '../utils/stepUp'
import { BackupsSection, shellQuote, sizeText } from './settings/BackupsSection'

vi.mock('../api/backups', () => ({ fetchBackups: vi.fn(), requestKeyCheck: vi.fn(), confirmKeyCheck: vi.fn(), recordBackupCheck: vi.fn(), saveBackupChange: vi.fn() }))
vi.mock('../api/client', () => ({ isStepUpRequired: (v: unknown) => typeof v === 'object' && v !== null && (v as { step_up_required?: boolean }).step_up_required === true }))
vi.mock('../utils/stepUp', () => ({ beginStepUp: vi.fn() }))

const FP1 = 'a'.repeat(64)
const FP2 = 'b'.repeat(64)
function view(over: Partial<BackupsView> = {}): BackupsView {
  return {
    ok: true, reason: null, reason_text: null, serial: 3, changed_at: '2026-12-01T10:00:00Z', changed_by: 'cli:admin', destination: '/var/backups/ocw', keep: 14,
    keys: [
      { label: 'Cabinet', fingerprint: FP1, fingerprint_groups: '', added_at: '2026-12-01T10:00:00Z', added_by: 'cli:admin', add_serial: 1, state: 'checked', checked_at: '2026-12-02T10:00:00Z', unusable_reason: null, real_check: null, challenge_open: false },
      { label: 'Offsite', fingerprint: FP2, fingerprint_groups: '', added_at: '2026-12-01T10:00:00Z', added_by: 'cli:admin', add_serial: 2, state: 'waiting', checked_at: null, unusable_reason: null, real_check: null, challenge_open: false },
    ],
    max_keys: 8, schedule: { on: false, time: '02:00' }, schedule_off: null, last_run: null, last_success: null, backups: [], restore_test: null, running: false,
    channels: ['webhook'], notice_off: [], tampered: false, real_check_due: false, updater: 'ready', refresh_command: 'sudo bash get-ocw.sh --refresh-updater --version 5.72.0', ...over,
  }
}
beforeEach(() => { vi.clearAllMocks(); vi.mocked(fetchBackups).mockResolvedValue(view()) })

describe('pasted key checks (same messages as the server)', () => {
  it('names an X25519 key, an SSH key and a malformed one; accepts a complete form', () => {
    expect(checkPastedKey('age1qqqqqqqq', 0, 8)).toBe(MSG_X25519)
    expect(checkPastedKey('ssh-ed25519 AAAA', 0, 8)).toBe(MSG_SSH)
    expect(checkPastedKey('age1pq1abc', 0, 8)).toBe(MSG_MALFORMED)
    const good = 'age1pq1' + 'q'.repeat(1952)
    expect(checkPastedKey(good, 0, 8)).toBeNull()
    expect(checkPastedKey(good, 8, 8)).toMatch(/most backup keys it allows \(8\)/)
  })
  it('quotes values for a shell and writes sizes', () => {
    expect(shellQuote("it's")).toBe(`'it'\\''s'`)
    expect(sizeText(1500000)).toBe('1.5 MB')
  })
})

describe('Settings > Backups', () => {
  it('shows the fixed line, the setup notice, full fingerprints and the server commands; never a key or delete control', async () => {
    renderWithClient(<BackupsSection />)
    expect(await screen.findByText(/are changed on the server, not from this page/)).toBeTruthy()
    expect(screen.getByText(/A backup key opens everything in the backup/)).toBeTruthy()
    expect(screen.getByText(/Fingerprint of Cabinet/).parentElement?.textContent).toContain('aaaa aaaa')
    expect(screen.getByText('Waiting for its check')).toBeTruthy()
    expect(screen.queryByRole('button', { name: /add key|delete backup|lower/i })).toBeNull()
    fireEvent.click(screen.getAllByRole('button', { name: 'Remove…' })[0])
    expect(await screen.findByLabelText('Command to remove this key')).toBeTruthy()
    expect(screen.getByLabelText('Command to remove this key').textContent).toBe(`sudo ocw-updater backup-key remove ${FP1}`)
  })

  it('walks a waiting key through its check: download, code, wrong code message, success', async () => {
    vi.mocked(requestKeyCheck).mockResolvedValue({ file_name: 'ocw-key-check-bbbbbbbb.age', data_base64: 'AA==' })
    vi.mocked(confirmKeyCheck).mockRejectedValueOnce(new Error("That code doesn't match. Check that you opened the file with the private key for Offsite. 4 tries left.")).mockResolvedValueOnce({ message: 'Checked. Backups from now on are encrypted to this key too.' })
    URL.createObjectURL = vi.fn(() => 'blob:x'); URL.revokeObjectURL = vi.fn()
    renderWithClient(<BackupsSection />)
    fireEvent.click(await screen.findByRole('button', { name: 'Download check file' }))
    await waitFor(() => expect(requestKeyCheck).toHaveBeenCalledWith(FP2))
    expect(screen.getByLabelText('Command to open the check file').textContent).toBe('age -d -i backup-key.txt ocw-key-check-bbbbbbbb.age')
    fireEvent.change(screen.getByLabelText('Code'), { target: { value: 'AAAAA-AAAAA' } })
    fireEvent.click(screen.getByRole('button', { name: 'Confirm key' }))
    expect((await screen.findByRole('alert')).textContent).toMatch(/4 tries left/)
    fireEvent.click(screen.getByRole('button', { name: 'Confirm key' }))
    await waitFor(() => expect(confirmKeyCheck).toHaveBeenCalledTimes(2))
  })

  it('builds the two commands from a pasted key and label, and nothing is sent', async () => {
    renderWithClient(<BackupsSection />)
    const good = 'age1pq1' + 'q'.repeat(1952)
    fireEvent.change(await screen.findByLabelText(/Public key/), { target: { value: good } })
    fireEvent.change(screen.getByLabelText('Label'), { target: { value: 'Security team cabinet' } })
    expect((await screen.findByLabelText('Command that reads the key from a file')).textContent).toBe("sudo ocw-updater backup-key add --file key.pub --label 'Security team cabinet'")
    expect(screen.getByLabelText('Command that takes the key in the command line').textContent).toContain(good)
    expect(saveBackupChange).not.toHaveBeenCalled()
  })

  it('turning the schedule on needs a checked key and asks for MFA; turning it off asks first', async () => {
    vi.mocked(saveBackupChange).mockResolvedValue({ step_up_required: true, action_id: 'act-b', action: 'backup.update' })
    renderWithClient(<BackupsSection />)
    fireEvent.click(await screen.findByRole('button', { name: 'Turn on' }))
    await waitFor(() => expect(saveBackupChange).toHaveBeenCalledWith({ kind: 'schedule', on: true, time: '02:00' }))
    await waitFor(() => expect(beginStepUp).toHaveBeenCalledWith('act-b', expect.objectContaining({ action: 'backup.update', reopen: 'backups' })))
  })

  it('turn off shows the warning text before anything is sent', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ schedule: { on: true, time: '02:00' } }))
    renderWithClient(<BackupsSection />)
    fireEvent.click(await screen.findByRole('button', { name: 'Turn off…' }))
    expect(await screen.findByText(/No new backups will be made until it is turned on again/)).toBeTruthy()
    expect(saveBackupChange).not.toHaveBeenCalled()
  })

  it('raise only: a number at or below the current one is not sent; lowering is a command', async () => {
    renderWithClient(<BackupsSection />)
    fireEvent.click(await screen.findByRole('button', { name: 'Raise…' }))
    fireEvent.change(screen.getByLabelText('Days of backups to keep'), { target: { value: '10' } })
    expect(screen.getByText('Enter a whole number above 14, at most 365.')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Raise to this number' }))
    expect(saveBackupChange).not.toHaveBeenCalled()
    expect(screen.getByLabelText('Command to keep fewer backups').textContent).toBe('sudo ocw-updater backup keep <N>')
  })

  it('lists backups with the whole sha256 and a delete command, and records a real-backup check', async () => {
    vi.mocked(recordBackupCheck).mockResolvedValue({ message: 'Checked on 2026-12-17: the whole backup of 2026-12-16 opened with Cabinet (as you stated).' })
    vi.mocked(fetchBackups).mockResolvedValue(view({ backups: [{ name: 'ocw-backup-20261216T020000Z.tar.gz.age', bytes: 2500000, sha256: 'c'.repeat(64), created: '2026-12-16T02:00:00Z', fingerprints: [FP1], readback_ok: true }] }))
    renderWithClient(<BackupsSection />)
    expect((await screen.findAllByText('c'.repeat(64))).length).toBeGreaterThan(0)
    fireEvent.click(screen.getAllByRole('button', { name: /Delete ocw-backup-20261216T020000Z/ })[0])
    expect((await screen.findByLabelText('Command to delete this backup')).textContent).toBe('sudo ocw-updater backup delete ocw-backup-20261216T020000Z.tar.gz.age')
    fireEvent.click(screen.getByRole('button', { name: 'Close' }))
    fireEvent.change(screen.getAllByLabelText('Code').at(-1)!, { target: { value: 'ABCDE-FGHJK' } })
    fireEvent.click(screen.getByRole('button', { name: 'Record check' }))
    await waitFor(() => expect(recordBackupCheck).toHaveBeenCalledWith({ name: 'ocw-backup-20261216T020000Z.tar.gz.age', fingerprint: FP1, code: 'ABCDE-FGHJK', variant: 'full' }))
  })

  it('shows the paused state when root\'s file is refused, and the refresh command when the updater is old', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ ok: false, reason: 'writable', reason_text: 'The backup key file can be changed by accounts other than root.', keys: [], updater: 'old' }))
    renderWithClient(<BackupsSection />)
    expect((await screen.findAllByRole('alert'))[0].textContent).toMatch(/Backups are paused/)
    expect(screen.getByText(/updater can't manage backup keys yet/)).toBeTruthy()
    expect(screen.getByText(/get-ocw.sh --refresh-updater --version 5.72.0/)).toBeTruthy()
  })
})

describe('notice switch and health rows (5.72.0)', () => {
  it('turns the Backup made notice off only after the warning and a second click', async () => {
    vi.mocked(saveBackupChange).mockResolvedValue(view({ notice_off: ['webhook'] }))
    renderWithClient(<BackupsSection />)
    fireEvent.click(await screen.findByRole('button', { name: 'Turn off the Backup made notice for Webhook' }))
    expect(screen.getByText(/Webhook will no longer get a record of each backup's sha256/)).toBeTruthy()
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Turn off for Webhook' }))        // focus moves to the confirmation
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByText(/Webhook will no longer get/)).toBeNull()
    expect(saveBackupChange).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Turn off the Backup made notice for Webhook' }))
    expect(saveBackupChange).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Turn off for Webhook' }))
    await waitFor(() => expect(saveBackupChange).toHaveBeenCalledWith({ kind: 'notice', channel: 'webhook', on: false }))
  })
  it('shows a channel whose notice is off with a way to turn it on', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ notice_off: ['webhook'] }))
    vi.mocked(saveBackupChange).mockResolvedValue(view())
    renderWithClient(<BackupsSection />)
    fireEvent.click(await screen.findByRole('button', { name: 'Turn on the Backup made notice for Webhook' }))
    await waitFor(() => expect(saveBackupChange).toHaveBeenCalledWith({ kind: 'notice', channel: 'webhook', on: true }))
  })
  it('says so when no channel is set up', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ channels: [] }))
    renderWithClient(<BackupsSection />)
    expect(await screen.findByText(/No alert channel is set up, so no notice is sent/)).toBeTruthy()
  })
})
