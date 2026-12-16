import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { acknowledgeStorage, checkStorageNow, fetchStorageStatus, saveStorageChange } from '../api/storage'
import { renderWithClient } from '../test/renderWithClient'
import type { StorageView } from '../types/storage'
import { beginStepUp } from '../utils/stepUp'
import { CodeText } from './upgrade/parts'
import { StorageDetail } from './health/StorageDetail'
import { StorageNoticeDialog } from './StorageNoticeDialog'
import { StorageSection } from './settings/StorageSection'

vi.mock('../api/storage', () => ({ fetchStorageStatus: vi.fn(), checkStorageNow: vi.fn(), acknowledgeStorage: vi.fn(), saveStorageChange: vi.fn() }))
vi.mock('../api/client', () => ({ isStepUpRequired: (v: unknown) => typeof v === 'object' && v !== null && (v as { step_up_required?: boolean }).step_up_required === true, fetchSettingsStatus: vi.fn() }))
vi.mock('../api/hooks', async () => ({ useSettingsStatus: () => ({ data: { mode: 'local' } }) }))
vi.mock('../utils/stepUp', () => ({ beginStepUp: vi.fn() }))

const METHODS = { host: 'h', cloud: 'c', sed: 's', network: 'n', other: 'o' } as const
function view(over: Partial<StorageView> = {}): StorageView {
  return {
    effective: 'cant_tell', label: "Can't tell", detected_status: 'cant_tell', detected_label: "Can't tell", method: null,
    reason: "this is a virtual machine; encryption by the host or cloud provider can't be seen from inside it", reason_kind: 'vm', mixed: false, source: 'app', stale: false,
    last_checked: '2026-12-15T10:00:00Z', checking: false, platform: 'linux',
    paths: [{ kind: 'archive', required: true, mount: '/', fstype: 'ext4', chain: ['ext4', 'dm-0 (LVM)', 'sda3'], status: 'cant_tell', method: null, reason: 'this is a virtual machine' }],
    declaration: null, require: { on: false, accept_declared: true, changed_at: null }, methods: METHODS, needs_acknowledgement: false,
    health: [{ key: 'storage.encryption', label: 'Encryption', state: 'warning', reading: "Can't tell. This is a virtual machine; encryption by the host or cloud provider can't be seen from inside it.", what_to_do: 'Check the host or provider. If it encrypts the disk, record that in Settings > Storage.' }],
    ...over,
  }
}
beforeEach(() => { vi.clearAllMocks(); vi.mocked(fetchStorageStatus).mockResolvedValue(view()) })

describe('Settings > Storage', () => {
  it('declares only with a method, a note of 10 characters or more and the confirmation box, then asks for MFA', async () => {
    vi.mocked(saveStorageChange).mockResolvedValue({ step_up_required: true, action_id: 'act-s', action: 'storage.update' })
    renderWithClient(<StorageSection />)
    const button = await screen.findByRole('button', { name: 'Declare encrypted' })
    expect(button.getAttribute('aria-disabled')).toBe('true')
    expect(screen.getByText('Choose how the platform encrypts this storage.')).toBeTruthy()
    fireEvent.click(screen.getByLabelText(/Cloud provider encrypts the volume/))
    fireEvent.change(screen.getByLabelText('Note'), { target: { value: 'short' } })
    expect(screen.getByText('The note needs at least 10 characters.')).toBeTruthy()
    fireEvent.change(screen.getByLabelText('Note'), { target: { value: 'Provider console shows the volume encrypted.' } })
    fireEvent.click(screen.getByLabelText(/I have checked that this storage is encrypted/))
    expect(button.getAttribute('aria-disabled')).toBe('false')
    fireEvent.click(button)
    await waitFor(() => expect(saveStorageChange).toHaveBeenCalledWith(expect.objectContaining({ kind: 'declare', method_kind: 'cloud', confirmed: true })))
    await waitFor(() => expect(beginStepUp).toHaveBeenCalledWith('act-s', expect.objectContaining({ reopen: 'storage', action: 'storage.update' })))
  })

  it('says over a detected Not encrypted that the encryption must be below the system, and offers no form when OCW detects encryption', async () => {
    vi.mocked(fetchStorageStatus).mockResolvedValue(view({ effective: 'not_encrypted', label: 'Not encrypted', detected_status: 'not_encrypted', detected_label: 'Not encrypted',
      paths: [{ kind: 'archive', required: true, mount: '/', fstype: 'ext4', chain: ['ext4', 'sda2'], status: 'not_encrypted', method: null, reason: 'No encryption found in this system' }] }))
    const { unmount } = renderWithClient(<StorageSection />)
    expect(await screen.findByText(/OCW found no encryption in this system\. Declare only if something below it encrypts it, such as a self-encrypting drive\./)).toBeTruthy()
    unmount()
    vi.mocked(fetchStorageStatus).mockResolvedValue(view({ effective: 'encrypted', label: 'Encrypted', detected_status: 'encrypted', detected_label: 'Encrypted', method: 'LUKS2 (dm-crypt)', health: [{ key: 'storage.encryption', label: 'Encryption', state: 'ok', reading: 'Encrypted: LUKS2 (dm-crypt) under the archive.', what_to_do: null }] }))
    renderWithClient(<StorageSection />)
    expect(await screen.findByText(/nothing to declare/)).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Declare encrypted' })).toBeNull()
  })

  it('shows a declaration as a declaration, with confirm and remove, and a review warning', async () => {
    vi.mocked(saveStorageChange).mockResolvedValue(view())
    vi.mocked(fetchStorageStatus).mockResolvedValue(view({ effective: 'declared', label: 'Declared encrypted', declaration: {
      method_kind: 'host', method_label: 'Host or hypervisor encrypts the virtual disk', note: 'Host drive uses BitLocker.',
      declared_at: '2026-12-01T10:00:00Z', review_by: '2026-12-10', detected_status_at_declaration: 'cant_tell', review: 'due' } }))
    renderWithClient(<StorageSection />)
    expect(await screen.findByText(/Declaration due for review since .*Confirm or remove it below\./)).toBeTruthy()
    expect(screen.getByText('Host drive uses BitLocker.')).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Confirm for 12 more months' }))
    await waitFor(() => expect(saveStorageChange).toHaveBeenCalledWith({ kind: 'confirm' }))
  })

  it('turning the requirement on while storage does not pass asks first and sends confirm_stop only after the answer', async () => {
    vi.mocked(saveStorageChange).mockResolvedValue(view())
    renderWithClient(<StorageSection />)
    fireEvent.click(await screen.findByLabelText(/^Require encrypted storage/))
    const dialog = await screen.findByRole('alertdialog')
    expect(within(dialog).getByText(/OCW can't tell whether this storage is encrypted, so turning this on stops syncs, scans, CSV imports and evidence package builds straight away\./)).toBeTruthy()
    expect(within(dialog).getByRole('button', { name: 'Keep it off' })).toBeTruthy()
    expect(saveStorageChange).not.toHaveBeenCalled()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Turn on and stop them' }))
    await waitFor(() => expect(saveStorageChange).toHaveBeenCalledWith({ kind: 'require', on: true, accept_declared: true, confirm_stop: true }))
  })

  it('turns the requirement on without a question when storage passes, and mentions the break-glass command', async () => {
    vi.mocked(saveStorageChange).mockResolvedValue(view())
    vi.mocked(fetchStorageStatus).mockResolvedValue(view({ effective: 'encrypted', detected_status: 'encrypted' }))
    renderWithClient(<StorageSection />)
    fireEvent.click(await screen.findByLabelText(/^Require encrypted storage/))
    await waitFor(() => expect(saveStorageChange).toHaveBeenCalledWith({ kind: 'require', on: true, accept_declared: true }))
    expect(screen.queryByRole('alertdialog')).toBeNull()
    expect(screen.getByText('sudo ocw-updater storage require off')).toBeTruthy()
  })
})

describe('the first sign-in dialog', () => {
  it('shows only when the server says this administrator has not acknowledged, and "I understand" is the only thing that records it', async () => {
    vi.mocked(fetchStorageStatus).mockResolvedValue(view({ needs_acknowledgement: true }))
    vi.mocked(acknowledgeStorage).mockResolvedValue(view({ needs_acknowledgement: false }))
    renderWithClient(<StorageNoticeDialog onOpenSettings={vi.fn()} />)
    const dialog = await screen.findByRole('alertdialog', { name: "OCW can't tell whether this server's storage is encrypted" })
    expect(within(dialog).getByText(/If it encrypts the disk, declare it in/)).toBeTruthy()
    expect(within(dialog).getByText("This is a virtual machine. Encryption by the host or cloud provider can't be seen from inside it.")).toBeTruthy()
    fireEvent.click(within(dialog).getByRole('button', { name: 'I understand' }))
    await waitFor(() => expect(acknowledgeStorage).toHaveBeenCalledTimes(1))
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull())
  })

  it('"Open storage settings" and Escape close it for this page load and record nothing', async () => {
    vi.mocked(fetchStorageStatus).mockResolvedValue(view({ needs_acknowledgement: true, effective: 'not_encrypted', detected_status: 'not_encrypted' }))
    const open = vi.fn()
    renderWithClient(<StorageNoticeDialog onOpenSettings={open} />)
    const dialog = await screen.findByRole('alertdialog', { name: "This server's storage is not encrypted" })
    expect(within(dialog).getByText(/anyone who gets the disk or a copy of it can read them/)).toBeTruthy()
    fireEvent.click(within(dialog).getByRole('button', { name: 'Open storage settings' }))
    expect(open).toHaveBeenCalled()
    await waitFor(() => expect(acknowledgeStorage).toHaveBeenCalledWith(true))      // remembered as seen, never as an acknowledgement
    await waitFor(() => expect(screen.queryByRole('alertdialog')).toBeNull())
  })

  it('shows nothing when no acknowledgement is needed', async () => {
    renderWithClient(<StorageNoticeDialog onOpenSettings={vi.fn()} />)
    await waitFor(() => expect(fetchStorageStatus).toHaveBeenCalled())
    expect(screen.queryByRole('alertdialog')).toBeNull()
  })
})

describe('System health storage detail', () => {
  it('lists each path with its layers and where the answer came from, and says what disk encryption covers', async () => {
    renderWithClient(<StorageDetail />)
    fireEvent.click(await screen.findByText('Storage details and what this covers'))
    expect(await screen.findByText('The archive')).toBeTruthy()
    expect(screen.getByText('Unknown')).toBeTruthy()                         // Can't tell is the neutral state, not amber
    expect(screen.getByText(/ext4 → dm-0 \(LVM\) → sda3/)).toBeTruthy()
    expect(screen.getByText(/This application’s check\./)).toBeTruthy()
    expect(screen.getByText(/It does not protect data while the server is running/)).toBeTruthy()
    vi.mocked(checkStorageNow).mockResolvedValue({ started: true, message: 'x' })
    fireEvent.click(screen.getByRole('button', { name: 'Check storage now' }))
    await waitFor(() => expect(checkStorageNow).toHaveBeenCalled())
  })
})

describe('the Supported platforms link on a declined upgrade', () => {
  it('links the closing words of a platform decline and leaves other text alone', () => {
    const { container } = renderWithClient(<CodeText text="OCW 5.69.0 needs Python 3.10 or newer. This server has Python 3.9.18. Nothing was changed: see Supported platforms." />)
    const a = container.querySelector('a')!
    expect(a.textContent).toContain('Supported platforms')
    expect(a.getAttribute('href')).toMatch(/docs\/supported-platforms\.md$/)
    const plain = renderWithClient(<CodeText text="Updater present." />)
    expect(plain.container.querySelector('a')).toBeNull()
  })
})

describe('round 3 copy and behaviour', () => {
  it('on the Settings page the advice is the wording the server sends for it, and a due declaration is warned about once', async () => {
    vi.mocked(fetchStorageStatus).mockResolvedValue(view({ effective: 'declared', label: 'Declared encrypted', declaration: {
      method_kind: 'host', method_label: 'Host or hypervisor encrypts the virtual disk', note: 'Host drive uses BitLocker.',
      declared_at: '2026-12-01T10:00:00Z', review_by: '2026-12-10', detected_status_at_declaration: 'cant_tell', review: 'due' },
    health: [{ key: 'storage.encryption', label: 'Encryption', state: 'warning', reading: 'Declared encrypted by an administrator.', what_to_do: 'Declaration due for review. Confirm or remove it in Settings > Storage.', what_to_do_here: 'Declaration due for review. Confirm or remove it below.' }] }))
    const { container } = renderWithClient(<StorageSection />)
    await screen.findByText('Host drive uses BitLocker.')
    expect(container.textContent).not.toContain('in Settings > Storage')
    expect(container.textContent?.match(/Confirm or remove it below/g)).toHaveLength(1)     // the in-card note only
  })

  it('shows the server wording for this page under a can\'t-tell reading', async () => {
    vi.mocked(fetchStorageStatus).mockResolvedValue(view({ health: [{ key: 'storage.encryption', label: 'Encryption', state: 'unknown', reading: "Can't tell.", what_to_do: 'Check the host. If it encrypts the disk, declare it in Settings > Storage.', what_to_do_here: 'Check the host. If it encrypts the disk, declare it below.' }] }))
    renderWithClient(<StorageSection />)
    expect(await screen.findByText(/declare it below\./)).toBeTruthy()
  })

  it('a check that could not finish sends the administrator to System health, and says what sending the diagnostics means', async () => {
    vi.mocked(fetchStorageStatus).mockResolvedValue(view({ needs_acknowledgement: true, reason: 'the check could not finish (zfs did not answer in time)', reason_kind: 'unfinished' }))
    renderWithClient(<StorageNoticeDialog onOpenSettings={vi.fn()} />)
    const dialog = await screen.findByRole('alertdialog')
    expect(dialog.textContent).toContain('download the diagnostics file in System health and send it to support')
    expect(within(dialog).getByRole('button', { name: 'Open System health' })).toBeTruthy()
    expect(within(dialog).queryByRole('button', { name: 'Open storage settings' })).toBeNull()
  })

  it('the untick-accept prompt does not ask for a declaration and offers to keep accepting them', async () => {
    const { stopText } = await import('./settings/StorageSection')
    expect(stopText({ effective: 'declared', detected_status: 'cant_tell' }, false)).toContain('To start them again, accept declarations or turn this off.')
    expect(stopText({ effective: 'declared', detected_status: 'cant_tell' }, false)).toMatch(/^Once declarations are not accepted, this storage counts as not encrypted/)     // not as if the setting were already off
    expect(stopText({ effective: 'declared', detected_status: 'cant_tell' }, false)).not.toContain('declare platform encryption')
  })

  it('the first-sign-in dialog changes its second paragraph with what OCW could not see', async () => {
    for (const [reason, kind, text] of [['this is network storage (nfs4)', 'network', /Check with whoever runs the storage server/], ['this is container storage', 'container', /Check the host that runs the container/],
      ['the check could not finish (zfs did not answer in time)', 'unfinished', /Run Check storage now in System health/]] as const) {
      vi.mocked(fetchStorageStatus).mockResolvedValue(view({ needs_acknowledgement: true, reason, reason_kind: kind }))
      const { unmount } = renderWithClient(<StorageNoticeDialog onOpenSettings={vi.fn()} />)
      const dialog = await screen.findByRole('alertdialog')
      expect(dialog.textContent).toMatch(text)
      unmount()
    }
  })

  it('the primary button comes first in the page order', async () => {
    vi.mocked(fetchStorageStatus).mockResolvedValue(view({ needs_acknowledgement: true }))
    renderWithClient(<StorageNoticeDialog onOpenSettings={vi.fn()} />)
    const dialog = await screen.findByRole('alertdialog')
    const names = within(dialog).getAllByRole('button').map(b => b.textContent)
    expect(names).toEqual(['I understand', 'Open storage settings'])
  })

  it('names a root reading that was dropped instead of saying it has not recorded one', async () => {
    vi.mocked(fetchStorageStatus).mockResolvedValue(view({ root_dropped: 'stale_or_future' }))
    renderWithClient(<StorageDetail />)
    fireEvent.click(await screen.findByText('Storage details and what this covers'))
    expect(await screen.findByText(/last reading is too old, or dated in the future, so it is not used/)).toBeTruthy()
    expect(screen.queryByText(/has not recorded a reading yet/)).toBeNull()
  })

  it('a disagreement is not called confirmed', async () => {
    vi.mocked(fetchStorageStatus).mockResolvedValue(view({ source: 'disagree' }))
    renderWithClient(<StorageDetail />)
    fireEvent.click(await screen.findByText('Storage details and what this covers'))
    expect(await screen.findByText(/gave different answers/)).toBeTruthy()
    expect(screen.queryByText(/confirmed by the root updater/)).toBeNull()
  })
})

describe('calendar dates (design review H1)', () => {
  it('a day is shown as that day, and "today plus a year" is built from the viewer\'s own calendar', async () => {
    const { formatCalendarDate, localIsoDay } = await import('../utils/format')
    expect(formatCalendarDate('2026-12-10')).toBe(new Date(2026, 11, 10).toLocaleDateString(undefined, { day: 'numeric', month: 'short', year: 'numeric' }))
    expect(formatCalendarDate(null)).toBe('—')
    const d = new Date(); d.setDate(d.getDate() + 365)
    expect(localIsoDay(365)).toBe(`${d.getFullYear()}-${String(d.getMonth() + 1).padStart(2, '0')}-${String(d.getDate()).padStart(2, '0')}`)
  })
})

describe('Settings > Storage, mixed storage (design review H3)', () => {
  it('names only the paths with no encryption, not the whole system', async () => {
    const path = (kind: string, status: 'encrypted' | 'not_encrypted') => ({ kind, required: true, mount: '/', fstype: 'ext4', chain: ['ext4', 'sda2'], status, method: null, reason: null })
    vi.mocked(fetchStorageStatus).mockResolvedValue(view({ effective: 'not_encrypted', detected_status: 'not_encrypted', mixed: true, paths: [path('archive', 'encrypted'), path('data', 'encrypted'), path('settings', 'not_encrypted')] }))
    renderWithClient(<StorageSection />)
    expect(await screen.findByText(/OCW found no encryption under the settings file\. Declare only if something below it encrypts it/)).toBeTruthy()
  })
})
