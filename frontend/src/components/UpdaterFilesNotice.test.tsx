/** Updater self-refresh: the Updates page shows a failed or skipped refresh of the updater's own files with the one command; the approval screen says
 * whether the updater will refresh them itself or the installer is needed (the exact command for the install method). */
import { CodeText } from './upgrade/parts'
import { beforeAll, beforeEach, describe, expect, it, vi } from 'vitest'
import { screen } from '@testing-library/react'
import { fetchAuditLog, fetchUpgradeNotice, fetchUpgradeStatus, fetchVersion, fetchWhoami } from '../api/client'
import { renderWithClient } from '../test/renderWithClient'
import { makePreview, makeStatus, makeUpgrade, NEWER } from '../test/upgradeFixtures'
import type { UpdaterFiles } from '../types'
import { UpdatesPage } from './UpdatesPage'

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  fetchUpgradeStatus: vi.fn(), saveUpgradeSettings: vi.fn(), checkUpgradeNow: vi.fn(), fetchAuditLog: vi.fn(), backfillMfaLogEvents: vi.fn(),
  fetchWhoami: vi.fn(), fetchVersion: vi.fn(), reviewUpgrade: vi.fn(), requestUpgrade: vi.fn(), fetchUpgradeNotice: vi.fn(),
  isStepUpRequired: () => false,
}))
vi.mock('../hooks/useToast', () => ({ toast: vi.fn() }))
vi.mock('../utils/stepUp', () => ({ beginStepUp: vi.fn() }))

beforeAll(() => {
  window.matchMedia = ((query: string) => ({
    matches: true, media: query, onchange: null, addEventListener: () => {}, removeEventListener: () => {},
    addListener: () => {}, removeListener: () => {}, dispatchEvent: () => false,
  })) as unknown as typeof window.matchMedia
})

beforeEach(() => {
  sessionStorage.clear()
  localStorage.clear()
  vi.clearAllMocks()
  vi.mocked(fetchWhoami).mockResolvedValue({ email: 'admin@example.com', is_local: false, is_admin: true, can_admin: true })
  vi.mocked(fetchVersion).mockResolvedValue({ version: '5.46.0' })
  vi.mocked(fetchAuditLog).mockResolvedValue({ entries: [] } as never)
  vi.mocked(fetchUpgradeNotice).mockResolvedValue({ run: null } as never)
})

const files = (over: Partial<UpdaterFiles> = {}): UpdaterFiles => ({
  state: 'failed', reason: 'a unit did not load after the change', unfinished: false, version: '5.48.0', at: 1_800_000_000,
  command: 'sudo ocw-updater refresh-updater', installer_command: '`sudo bash get-ocw.sh --refresh-updater --version 5.48.0`',
  installer_options: [{ when: 'installed with get-ocw.sh', command: 'sudo bash get-ocw.sh --refresh-updater --version 5.48.0', where: '' }], ...over,
})

describe('the Updates page and a refresh of the updater\'s own files', () => {
  it('says nothing when there is nothing to say', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER, upgrade: makeUpgrade({ preview: makePreview() }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    await screen.findByRole('button', { name: /Upgrade now/ })
    expect(screen.queryByText(/The updater's own files are older/)).toBeNull()
  })

  it('shows a failed refresh in plain words with the one repair command and the installer as the fallback', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER, upgrade: makeUpgrade({ preview: makePreview(), updater_files: files() }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    const title = await screen.findByText("The updater's own files are older than this release needs")
    const card = title.closest('section') as HTMLElement
    expect(card.textContent).toMatch(/could not refresh its own files \(a unit did not load after the change\)\. Everything it tried was put back, so its files are as they were before the upgrade/)
    expect(screen.getByLabelText("Repair the updater's own files").textContent).toBe('sudo ocw-updater refresh-updater')
    expect(card.textContent).toMatch(/If that is refused, or says its record cannot be used, run the installer instead\. It touches no data/)
    expect(screen.getByLabelText('Installer command, use it if the server was installed with get-ocw.sh').textContent).toBe('sudo bash get-ocw.sh --refresh-updater --version 5.48.0')   // a copyable box
    expect(card.textContent).not.toContain('`')                                          // no literal backticks
    expect(card.textContent).not.toMatch(/sudo server\/install\.sh\b(?! --refresh)/)    // never the bare, full reinstall
  })

  it('a cleared record says the files were not checked; an undone refresh does not repeat itself', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER, upgrade: makeUpgrade({ preview: makePreview(), updater_files: files({ code: 'record_cleared', unchecked: true, reason: 'x' }) }) }))
    const r = renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    const card = (await screen.findByText("The updater's own files are older than this release needs")).closest('section') as HTMLElement
    expect(card.textContent).toMatch(/cleared without checking the updater's own files, so some may be a mix of old and new\. Run the command below to check and refresh them/)
    expect(card.textContent).not.toMatch(/Everything it tried was put back/)
    r.unmount()
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER, upgrade: makeUpgrade({ preview: makePreview(), updater_files: files({ code: 'undone_after_interrupt', reason: 'the refresh was interrupted, and its changes were put back' }) }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    const c2 = (await screen.findByText("The updater's own files are older than this release needs")).closest('section') as HTMLElement
    expect(c2.textContent).toMatch(/was interrupted\. Its changes were put back, so its files are as they were/)
    expect(c2.textContent).not.toMatch(/Everything it tried was put back/)
  })

  it('inline code wraps between words only and never scrolls sideways', () => {
    const { container } = renderWithClient(<CodeText text="Run `sudo ocw-updater refresh-updater --recover` now" />)
    const code = container.querySelector('code') as HTMLElement
    expect(code.className).not.toMatch(/inline-block|overflow-x-auto|whitespace-nowrap/)
    expect(code.querySelectorAll('span.whitespace-nowrap').length).toBe(4)
    expect(code.textContent).toBe('sudo ocw-updater refresh-updater --recover')
  })

  it('a skipped refresh says it did not refresh, not that it failed', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER, upgrade: makeUpgrade({ preview: makePreview(), updater_files: files({ state: 'skipped', reason: 'this upgrade did not refresh them' }) }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    const card = (await screen.findByText("The updater's own files are older than this release needs")).closest('section') as HTMLElement
    expect(card.textContent).toMatch(/did not refresh its own files \(this upgrade did not refresh them\)\. Its files were not changed/)
    expect(card.textContent).not.toMatch(/could not refresh/)
  })
})

describe('a refresh that did not finish', () => {
  it.each(['undo_failed', 'helper_failed', 'no_result'])('says some files may be half-replaced, never "nothing has changed", and gives the recover command (%s)', async code => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER, upgrade: makeUpgrade({ preview: makePreview(), updater_files: files({ unfinished: true, reason: code, command: 'sudo ocw-updater refresh-updater --recover' }) }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    const card = (await screen.findByText("The refresh of the updater's own files did not finish")).closest('section') as HTMLElement
    expect(card.textContent).toMatch(/stopped part-way\. Some of them may be half-replaced\. The updater kept a record so it can put them back\. Upgrades are paused until you run the command below\./)
    expect(card.textContent).not.toMatch(/nothing has changed|Nothing is broken|put back, so|helper_failed|undo_failed|no_result/)
    expect(screen.getByLabelText("Repair the updater's own files").textContent).toBe('sudo ocw-updater refresh-updater --recover')
    expect(card.textContent).toMatch(/says its record cannot be used/)
  })
})

describe('the approval screen: will the updater refresh its own files, or is the installer needed', () => {
  const will = { id: 'installer', ok: true, text: "This release also updates the updater's own files (the systemd units and the ocw-updater command). The updater does this itself after the upgrade passes its health checks. If the refresh fails, it puts the old files back; if it cannot, it says so and pauses upgrades. If it is interrupted, this page says how to finish it. You should not need to run the installer." }
  const needs = { id: 'installer', ok: false, text: '5.48.0 needs installer version 5.48.0 or newer; this server\'s installer is 5.46.0. This release also changes something only the installer does. Run `sudo bash get-ocw.sh --refresh-updater --version 5.48.0` on the server first (it touches no data), then check again.' }

  it('says the refresh will happen by itself', async () => {
    const p = makePreview(); p.preflight = [...p.preflight, will]
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER, upgrade: makeUpgrade({ preview: p }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText(/The updater does this itself after the upgrade passes its health checks/)).toBeTruthy()
    expect(screen.getAllByLabelText('passed').length).toBeGreaterThan(0)
  })

  it('says a manual refresh is needed, why, and the exact command', async () => {
    const p = makePreview({ preflight_ok: false }); p.preflight = [...p.preflight, needs]
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER, upgrade: makeUpgrade({ preview: p }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect((await screen.findAllByText(/needs installer version 5\.48\.0 or newer; this server's installer is 5\.46\.0/)).length).toBeGreaterThan(0)
    expect(screen.getAllByText((_, el) => el?.tagName === 'CODE' && /sudo bash get-ocw\.sh --refresh-updater --version 5\.48\.0/.test(el.textContent ?? '')).length).toBeGreaterThan(0)
    expect(screen.getByText('Needs attention')).toBeTruthy()
  })
})

describe('commands in the preflight and the approval', () => {
  const paused = { id: 'updater_files_refresh', ok: false, text: "A refresh of the updater's own files did not finish. Upgrades are paused until you run `sudo ocw-updater refresh-updater --recover` on the server." }

  it('puts the notice above the available card, disables Upgrade now and Schedule with that reason, and shows the command as code (no backticks)', async () => {
    const p = makePreview({ preflight_ok: false }); p.preflight = [...p.preflight, paused]
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER, upgrade: makeUpgrade({ preview: p, updater_files: files({ unfinished: true, command: 'sudo ocw-updater refresh-updater --recover' }) }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    const notice = await screen.findByText("The refresh of the updater's own files did not finish")
    const available = document.getElementById('t-avail') as HTMLElement
    expect(notice.compareDocumentPosition(available) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()      // the notice comes first
    expect((screen.getByRole('button', { name: /Upgrade now/ }) as HTMLButtonElement).disabled).toBe(true)
    expect((screen.getByRole('button', { name: /Schedule/ }) as HTMLButtonElement).disabled).toBe(true)
    const block = document.getElementById('upgrade-block') as HTMLElement
    expect(block.textContent).toContain('A refresh of the updater\'s own files did not finish. Upgrades are paused until you run sudo ocw-updater refresh-updater --recover on the server.')
    expect(block.querySelector('code')?.textContent).toBe('sudo ocw-updater refresh-updater --recover')
    expect(document.body.textContent).not.toContain('`')
  })

  it('shows the older-updater advice with an information icon, not a green check', async () => {
    const p = makePreview(); p.preflight = [...p.preflight, { id: 'updater_recovery_rule', ok: true, kind: 'advice', text: 'Optional: this server\'s updater is older than 5.65.1. To avoid that, run `sudo bash get-ocw.sh --refresh-updater --version 5.67.0` on the server first.' }]
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER, upgrade: makeUpgrade({ preview: p }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    const line = (await screen.findByText(/Optional: this server's updater is older than 5\.65\.1/)).closest('li') as HTMLElement
    expect(line.querySelector('[aria-label="advice"]')).toBeTruthy()
    expect(line.querySelector('[aria-label="passed"]')).toBeNull()
    expect(line.querySelector('code')?.textContent).toBe('sudo bash get-ocw.sh --refresh-updater --version 5.67.0')
  })
})
