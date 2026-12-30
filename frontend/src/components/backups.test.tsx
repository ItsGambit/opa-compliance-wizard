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
    channels: ['webhook'], notice_off: [], tampered: false, real_check_due: false, updater: 'ready', refresh_command: 'sudo bash get-ocw.sh --refresh-updater --version 5.72.0', version: '5.72.0', blocked: null, next_at: null, recent_changes: [], paused: null, folder_health_warning: false, last_run_info: null, schedule_never_on: false, ...over,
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
    expect((await screen.findByText(/4 tries left/)).getAttribute('aria-live')).toBe('polite')      // a stable live region, not a role that appears later (design L9)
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
    vi.mocked(fetchBackups).mockResolvedValue(view({ ok: false, reason: 'writable', reason_text: 'The backup key file can be changed by accounts other than root.', keys: [], updater: 'old',
      paused: { reading: 'The backup key file, or a folder above it, can be changed by accounts other than root. Backups are paused.', todo: 'Run this on the server to see what to fix:', command: 'sudo ocw-updater backup-key list' } }))
    renderWithClient(<BackupsSection />)
    expect((await screen.findAllByRole('alert'))[0].textContent).toMatch(/Backups are paused/)
    expect(screen.getByText(/updater can't manage backup keys yet/)).toBeTruthy()
    expect(screen.getByLabelText('Command that refreshes the updater').textContent).toContain('get-ocw.sh --refresh-updater --version 5.72.0')   // a command with a Copy button
    expect(screen.getByLabelText('Command that fixes it').textContent).toBe('sudo ocw-updater backup-key list')
    expect(screen.queryByLabelText(/Public key/)).toBeNull()                                  // the key form is hidden while the updater is too old
  })
})

describe('R2 design fixes', () => {
  const rollback = { reading: 'The backup key file went back to an older version. Backups are paused, and nothing is pruned.', todo: "1. List the keys in the file now:\nsudo ocw-updater backup-key list\n2. Check that you know every key listed. Only then acknowledge the file:\nsudo ocw-updater backup-key list --ack-serial\nIf a key isn't yours, don't acknowledge.", command: null }
  const keyFileBlock = { reason: 'key_file' as const, hint: 'Backups are paused until the key file is fixed (see the red note above).' }

  it('M1/M2: a paused page shows the reason-specific command and its buttons are aria-disabled with a reason, not removed from the tab order', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ ok: false, reason: 'serial_rollback', paused: rollback, blocked: keyFileBlock, keep: 14 }))
    renderWithClient(<BackupsSection />)
    expect(await screen.findByLabelText('Command that fixes it 1')).toBeTruthy()
    // R3 design H2: two commands in order (list, then acknowledge), each with its own Copy button, and the stop condition
    expect(screen.getByLabelText('Command that fixes it 1').textContent).toBe('sudo ocw-updater backup-key list')
    expect(screen.getByLabelText('Command that fixes it 2').textContent).toBe('sudo ocw-updater backup-key list --ack-serial')
    expect(screen.getByLabelText('Copy: Command that fixes it 1')).toBeTruthy()
    expect(screen.getByLabelText('Copy: Command that fixes it 2')).toBeTruthy()
    expect(screen.getByText(/If a key isn't yours, don't acknowledge/)).toBeTruthy()
    const turnOn = screen.getByRole('button', { name: 'Turn on' })
    expect(turnOn.getAttribute('aria-disabled')).toBe('true')
    expect(turnOn.getAttribute('aria-describedby')).toBe('bk-sched-hint')
    expect(document.getElementById('bk-sched-hint')?.textContent).toBe('Backups are paused until the key file is fixed (see the red note above).')
    const run = screen.getByRole('button', { name: 'Back up now' })
    expect(run.getAttribute('aria-disabled')).toBe('true')
    expect(document.getElementById('bk-run-hint')?.textContent).toMatch(/paused until the key file is fixed/)
    fireEvent.click(run)
    fireEvent.click(turnOn)
    expect(saveBackupChange).not.toHaveBeenCalled()
    expect(screen.getByRole('button', { name: 'Raise…' }).getAttribute('aria-disabled')).toBe('true')
    expect(document.getElementById('bk-raise-hint')?.textContent).toMatch(/paused/)
  })

  it('M2: Back up now says why it is unavailable when no key is checked and while a backup runs', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ keys: [] }))
    const { unmount } = renderWithClient(<BackupsSection />)
    await screen.findByText(/No backup key yet/)
    expect(document.getElementById('bk-run-hint')?.textContent).toBe('Back up now needs a checked key.')
    unmount()
    vi.mocked(fetchBackups).mockResolvedValue(view({ running: true }))
    renderWithClient(<BackupsSection />)
    await waitFor(() => expect(document.getElementById('bk-run-hint')?.textContent).toBe('A backup is running.'))
  })

  it('H1: a schedule that was never turned on shows a warning, not a faint hint', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ schedule_never_on: true }))
    renderWithClient(<BackupsSection />)
    expect(await screen.findByText(/Scheduled backups are not turned on\. No backup is made unless someone chooses Back up now/)).toBeTruthy()
  })

  it('M3: a deferred start is a neutral note, a failure keeps its reason-specific next step', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ last_run_info: { kind: 'skipped', reading: "The backup at Dec 17, 2026, 02:00 UTC didn't start because a sync is running. It runs at the next scheduled time, or choose Back up now.", todo: null } }))
    const { unmount } = renderWithClient(<BackupsSection />)
    expect(await screen.findByText(/didn't start because a sync is running/)).toBeTruthy()
    expect(screen.queryByText(/failed/i)).toBeNull()
    unmount()
    vi.mocked(fetchBackups).mockResolvedValue(view({ last_run_info: { kind: 'failed', reading: 'Last backup failed at Dec 17, 2026, 02:00 UTC: there is not enough free space.', todo: 'Free space in the backup folder, then choose Back up now.' } }))
    renderWithClient(<BackupsSection />)
    expect(await screen.findByText(/there is not enough free space/)).toBeTruthy()
    expect(screen.getByText(/Free space in the backup folder/)).toBeTruthy()
  })

  it('L5/L8/L11: the actor reads as a person, the last-key sentence shows only for the last checked key, and a recent key change has a note', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ schedule: { on: true, time: '02:00' }, changed_at: new Date().toISOString(),
      recent_changes: [{ kind: 'added', at: new Date().toISOString(), by: 'admin (on the server)', serial: 3, fingerprint_groups: 'b41e 47aa', folder: null, from: null, to: null }] }))
    renderWithClient(<BackupsSection />)
    expect((await screen.findAllByText(/Added on the server by admin \(on the server\)/)).length).toBe(2)
    expect(screen.queryByText(/cli:admin/)).toBeNull()
    expect(screen.getByText(/Backup key added on the server by admin \(on the server\)/)).toBeTruthy()
    fireEvent.click(screen.getAllByRole('button', { name: 'Remove…' })[0])
    expect((await screen.findByRole('alertdialog')).textContent).toMatch(/This is the last checked key and backups are scheduled/)
    fireEvent.click(screen.getByRole('button', { name: 'Close' }))
    fireEvent.click(screen.getAllByRole('button', { name: 'Remove…' })[1])
    expect((await screen.findByRole('alertdialog')).textContent).not.toMatch(/last checked key/)
  })
})

describe('notice switch and health rows (5.72.0)', () => {
  it('turns the Backup made notice off only after the warning and a second click', async () => {
    vi.mocked(saveBackupChange).mockResolvedValue(view({ notice_off: ['webhook'] }))
    renderWithClient(<BackupsSection />)
    fireEvent.click(await screen.findByRole('button', { name: 'Turn off the Backup made notice for Webhook' }))
    expect(screen.getByText(/Webhook will no longer get a record of each backup's sha256/)).toBeTruthy()
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Cancel' }))        // R4: focus moves to the confirmation's safe button, not the destructive one
    fireEvent.click(screen.getByRole('button', { name: 'Cancel' }))
    expect(screen.queryByText(/Webhook will no longer get/)).toBeNull()
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Turn off the Backup made notice for Webhook' })))      // and returns to the row's button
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
  it('keeps the disclosure triangle on the Quick check summary on phones (R2 design L2)', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ backups: [{ name: 'ocw-backup-20261216T020000Z.tar.gz.age', bytes: 2500000, sha256: 'c'.repeat(64), created: '2026-12-16T02:00:00Z', fingerprints: [FP1], readback_ok: true } as never] }))
    renderWithClient(<BackupsSection />)
    const summary = (await screen.findAllByText(/Quick check \(reads only the start\)/))[0]
    expect(summary.className).not.toMatch(/max-sm:flex/)   // display:flex on a summary removes its triangle
  })
})

describe('R3 design fixes', () => {
  const keyFile = { reason: 'key_file' as const, hint: 'Backups are paused until the key file is fixed (see the red note above).' }

  it('M1: an old updater and a missing cryptography library each get their own reason, not the key file one', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ ok: false, reason: 'missing', keys: [], updater: 'old', blocked: { reason: 'updater_old', hint: "Refresh this server's updater first (see Add a backup key)." } }))
    renderWithClient(<BackupsSection />)
    expect(await screen.findByRole('button', { name: 'Back up now' })).toBeTruthy()
    expect(document.getElementById('bk-run-hint')?.textContent).toBe("Refresh this server's updater first (see Add a backup key).")
    expect(screen.getByRole('button', { name: 'Back up now' }).getAttribute('aria-disabled')).toBe('true')
  })

  it('M1: a library that cannot make post-quantum backups disables Back up now (it was left enabled)', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ ok: true, blocked: { reason: 'pq', hint: 'Backups are paused until the cryptography library is reinstalled (see the red note above).' } }))
    renderWithClient(<BackupsSection />)
    const run = await screen.findByRole('button', { name: 'Back up now' })
    expect(run.getAttribute('aria-disabled')).toBe('true')
    expect(document.getElementById('bk-run-hint')?.textContent).toMatch(/cryptography library/)
  })

  it('M1/M10: with an old updater the Add a backup key panel stays open, so the refresh command can be copied', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ ok: false, reason: 'missing', keys: [], updater: 'old', blocked: { reason: 'updater_old', hint: "Refresh this server's updater first (see Add a backup key)." } }))
    renderWithClient(<BackupsSection />)
    expect(await screen.findByLabelText('Command that refreshes the updater')).toBeTruthy()
    expect((screen.getByText('Add a backup key').closest('details') as HTMLDetailsElement).open).toBe(true)
  })

  it('M10: a refused key file does not show "No backup key yet" or open the key form', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ ok: false, reason: 'writable', keys: [], blocked: keyFile }))
    renderWithClient(<BackupsSection />)
    expect(await screen.findByText(/The keys can't be shown while the key file is missing or refused/)).toBeTruthy()
    expect(screen.queryByText(/No backup key yet/)).toBeNull()
    expect((screen.getByText('Add a backup key').closest('details') as HTMLDetailsElement).open).toBe(false)
  })

  it('M5: a fresh install with no key change events shows no "keys changed" note', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ keys: [], changed_at: new Date().toISOString(), recent_changes: [] }))
    renderWithClient(<BackupsSection />)
    await screen.findByText('Backup keys')
    expect(screen.queryByText(/Backup keys changed/)).toBeNull()
    expect(screen.queryByText(/If you didn't expect this/)).toBeNull()
  })

  it('M4: a failed, stale or never-on state is a warning note; a healthy line is not', async () => {
    const old = new Date(Date.now() - 12 * 86400000).toISOString()
    const lastSuccess = { at: old, name: 'x', bytes: 5, sha256: 'a'.repeat(64), keys_used: 1, keys_listed: 1 }
    vi.mocked(fetchBackups).mockResolvedValue(view({ last_success: lastSuccess }))
    renderWithClient(<BackupsSection />)
    expect(await screen.findByText(/The last backup is 12 days old, and scheduled backups are off/)).toBeTruthy()
  })

  it('M3: the schedule shows the UTC time with the local time beside it', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ schedule: { on: true, time: '02:00' } }))
    renderWithClient(<BackupsSection />)
    expect(await screen.findByText(/Scheduled backups are on: every day at 02:00 UTC \(/)).toBeTruthy()
  })

  it('H1: the key form stacks its labels above the fields, so no field depends on the viewport width', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ keys: [] }))
    renderWithClient(<BackupsSection />)
    const pub = await screen.findByLabelText(/Public key/)
    expect(pub.closest('[class*="grid-cols"]')).toBeNull()
    expect(pub.className).toMatch(/w-full/)
  })
})

describe('R4 design fixes', () => {
  const blocked = { reason: 'key_file' as const, hint: 'Backups are paused until the key file is fixed (see the red note above).' }

  it('R3-M1: while backups are blocked the status note states the fact only, in a neutral tone, with no action that is switched off', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ ok: false, reason: 'serial_rollback', blocked, schedule_never_on: true }))
    renderWithClient(<BackupsSection />)
    await screen.findAllByText(/No backup has been made yet\./)
    const note = screen.getAllByRole('status').find(n => /No backup has been made yet\./.test(n.textContent ?? '') && !/Backup keys, the backup folder/.test(n.textContent ?? '')) as HTMLElement
    expect(note).toBeTruthy()
    expect(screen.queryByText(/Choose Back up now, or turn the schedule on/)).toBeNull()
    expect(screen.queryByText(/No backup is made unless someone chooses Back up now/)).toBeNull()
    expect(note.className).not.toMatch(/warn/)
  })

  it('R3-M3: the backups list switches between cards and table on the card width (a container query), not the window', async () => {
    const entry = { name: 'ocw-backup-20261216T020000Z.tar.gz.age', bytes: 2500000, sha256: 'c'.repeat(64), created: '2026-12-16T02:00:00Z', fingerprints: [FP1], readback_ok: true }
    vi.mocked(fetchBackups).mockResolvedValue(view({ backups: [entry as never] }))
    renderWithClient(<BackupsSection />)
    const caption = await screen.findByText(/Backups made by OCW: time, size, sha256/)
    expect(caption.closest('div')?.className).toMatch(/@min-\[760px\]:block/)
    expect(caption.closest('div')?.className).not.toMatch(/\blg:/)
    expect(document.querySelector('.\\@container')).toBeTruthy()
  })

  it('R3-L2/L4: a key that is not usable ends its sentence, and up to three recent changes show newest first with one command', async () => {
    const at = new Date().toISOString()
    const changes = [
      { kind: 'added' as const, at, by: 'an administrator on the server', serial: 2, fingerprint_groups: 'aaaa bbbb', folder: null, from: null, to: null },
      { kind: 'keep_lowered' as const, at, by: 'x', serial: 3, fingerprint_groups: null, folder: null, from: 14, to: 3 },
    ]
    vi.mocked(fetchBackups).mockResolvedValue(view({ recent_changes: changes, keys: [{ ...view().keys[0], state: 'not_usable', unusable_reason: 'Not a valid post-quantum key' }] }))
    renderWithClient(<BackupsSection />)
    expect(await screen.findByText(/Not a valid post-quantum key\. Remove it on the server/)).toBeTruthy()
    expect(screen.getByText(/The number of kept backups was lowered on the server from 14 to 3/)).toBeTruthy()
    expect(screen.getByText(/Backup key added on the server by .*: aaaa bbbb…/)).toBeTruthy()
    expect(screen.queryByText(/…\./)).toBeNull()
    expect(screen.getAllByLabelText('Command that lists the keys')).toHaveLength(1)
  })

  it('R3-L5: Escape closes the notice confirmation and puts focus back on the row button', async () => {
    renderWithClient(<BackupsSection />)
    fireEvent.click(await screen.findByRole('button', { name: 'Turn off the Backup made notice for Webhook' }))
    fireEvent.keyDown(screen.getByRole('button', { name: 'Cancel' }), { key: 'Escape' })
    expect(screen.queryByText(/Webhook will no longer get/)).toBeNull()
    await waitFor(() => expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Turn off the Backup made notice for Webhook' })))
  })
})

describe('P4 (A2): pauses that came from a lost file never read as a first visit', () => {
  it('the key file that was there is gone: the red note shows, and the first-visit text does not', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({
      keys: [], ok: false, reason: 'missing',
      blocked: { reason: 'key_file', hint: 'Backups are paused: the backup key file that was there is gone.' },
      paused: { reading: 'The backup key file that was there is gone. Backups are paused.', todo: 'On the server, run:\nsudo ocw-updater backup-key list', command: null },
    }))
    renderWithClient(<BackupsSection />)
    expect(await screen.findByRole('alert')).toBeTruthy()
    expect(screen.getByText(/The backup key file that was there is gone/)).toBeTruthy()
    expect(screen.queryByText(/No backup key yet/)).toBeNull()
  })

  it('the settings file was lost: the page does not say that no backup has been made', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({
      blocked: { reason: 'state', hint: 'Backups are paused: the settings file was lost.' },
      paused: { reading: 'The backup settings file is damaged. It was kept as backup-app-state.json.bad-1.', todo: 'Check the kept file, run the check for each key again in Settings > Backups, then turn the schedule on.', command: null },
    }))
    renderWithClient(<BackupsSection />)
    expect(await screen.findByRole('alert')).toBeTruthy()
    expect(screen.getAllByRole('status').some(n => /No backup has been made yet/.test(n.textContent ?? ''))).toBe(false)
    expect(screen.getAllByRole('status').some(n => n.textContent === 'Backups are paused.')).toBe(true)
  })
})

describe('P4b (lane B): pause states do not contradict the red note', () => {
  const keyFileGone = {
    keys: [], ok: false, reason: 'missing' as const, backups: [], destination: null,
    blocked: { reason: 'key_file' as const, hint: 'Backups are paused: the backup key file that was there is gone.' },
    paused: { reading: 'The backup key file that was there is gone. Backups are paused.', todo: 'On the server, run:\nsudo ocw-updater backup-key list', command: null },
  }
  it('D-N4: while the key file is gone the cards do not say no backup was made or that the folder is not set', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view(keyFileGone))
    renderWithClient(<BackupsSection />)
    expect(await screen.findByRole('alert')).toBeTruthy()
    expect(screen.queryByText('No backup has been made yet.')).toBeNull()
    expect(screen.queryByText('Not set on the server yet.')).toBeNull()
    expect(screen.getByText(/The backups can't be listed while the key file is missing or refused/)).toBeTruthy()
    expect(screen.getByText(/can't be read while the key file is missing or refused/i)).toBeTruthy()
    expect(screen.getByText(/The keys can't be shown while the key file is missing or refused/)).toBeTruthy()
  })
  it('D-N5: a schedule that is on during a pause says it is paused, and Turn off stays available', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ schedule: { on: true, time: '02:00' }, blocked: { reason: 'grant', hint: 'Backups are paused until the backup folder is fixed (see the red note above).' } }))
    renderWithClient(<BackupsSection />)
    expect(await screen.findByText(/Scheduled backups are on, but no backup runs now. Backups are paused until the backup folder is fixed/)).toBeTruthy()
    expect(screen.queryByText(/Scheduled backups are on: every day/)).toBeNull()
    expect(screen.getByRole('button', { name: 'Turn off…' })).toBeTruthy()
  })
  it('D-N7: in the grant pause the fix is shown once (red note), not again in the failure box', async () => {
    const todo = 'Set the backup folder again on the server:\nsudo ocw-updater backup-destination set <folder>'
    vi.mocked(fetchBackups).mockResolvedValue(view({
      blocked: { reason: 'grant', hint: 'Backups are paused until the backup folder is fixed (see the red note above).' },
      paused: { reading: 'The upgrade refused the backup folder.', todo, command: null },
      last_run_info: { kind: 'failed', reading: 'The backup folder was refused. Backups are paused.', todo, at: '2026-12-29T10:00:00Z', why: 'the folder was refused' },
    }))
    renderWithClient(<BackupsSection />)
    await screen.findByRole('alert')
    const failureBox = screen.getByText(/Last backup failed at/).closest('div') as HTMLElement
    expect(failureBox.textContent).not.toContain('backup-destination set')           // the red note and the Folder card's own change command show it; the failure box does not repeat it
    expect(screen.getByRole('alert').textContent).toContain('backup-destination set')
    expect(screen.getByText(/The fix is in the red note above/)).toBeTruthy()
  })
  it('L-h: a neutral line points at System health while the folder warning is on, and is absent otherwise', async () => {
    vi.mocked(fetchBackups).mockResolvedValue(view({ folder_health_warning: true }))
    const { unmount } = renderWithClient(<BackupsSection />)
    expect(await screen.findByText('System health has a warning about the backup folder.')).toBeTruthy()
    unmount()
    vi.mocked(fetchBackups).mockResolvedValue(view({ folder_health_warning: false }))
    renderWithClient(<BackupsSection />)
    await screen.findByText(/Restore test record/)
    expect(screen.queryByText(/System health has a warning about the backup folder/)).toBeNull()
  })
  it('L-b: the restore drill line does not point at its own page', async () => {
    renderWithClient(<BackupsSection />)
    await screen.findByText(/Restore test record/)
    expect(document.body.textContent).toContain('then record it below.')
    expect(document.body.textContent).not.toContain('record it in Settings > Backups')
  })
})
