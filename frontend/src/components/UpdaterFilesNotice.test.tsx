/** Updater self-refresh: the Updates page shows a failed or skipped refresh of the updater's own files with the one command; the approval screen says
 * whether the updater will refresh them itself or the installer is needed (the exact command for the install method). */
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
  command: 'sudo ocw-updater refresh-updater', installer_command: '`sudo bash get-ocw.sh --refresh-updater --version 5.48.0`', ...over,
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
    expect(card.textContent).toMatch(/could not refresh its own files \(a unit did not load after the change\)\. Everything it tried was put back, so nothing has changed/)
    expect(screen.getByLabelText("Repair the updater's own files").textContent).toBe('sudo ocw-updater refresh-updater')
    expect(card.textContent).toMatch(/If that is refused, or says its record cannot be used, run `sudo bash get-ocw.sh --refresh-updater --version 5.48.0`\. It touches no data/)
    expect(card.textContent).not.toMatch(/sudo server\/install\.sh`\./)               // never the bare, full reinstall
  })

  it('a skipped refresh says it did not refresh, not that it failed', async () => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER, upgrade: makeUpgrade({ preview: makePreview(), updater_files: files({ state: 'skipped', reason: 'this upgrade did not refresh them' }) }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    const card = (await screen.findByText("The updater's own files are older than this release needs")).closest('section') as HTMLElement
    expect(card.textContent).toMatch(/did not refresh its own files \(this upgrade did not refresh them\)\. Nothing has changed/)
    expect(card.textContent).not.toMatch(/could not refresh/)
  })
})

describe('a refresh that did not finish', () => {
  it.each(['undo_failed', 'helper_failed', 'no_result'])('says some files may be half-replaced, never "nothing has changed", and gives the recover command (%s)', async code => {
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER, upgrade: makeUpgrade({ preview: makePreview(), updater_files: files({ unfinished: true, reason: code, command: 'sudo ocw-updater refresh-updater --recover' }) }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    const card = (await screen.findByText("The refresh of the updater's own files did not finish")).closest('section') as HTMLElement
    expect(card.textContent).toMatch(/may be half-replaced/)
    expect(card.textContent).not.toMatch(/nothing has changed|Nothing is broken|put back, so/)
    expect(screen.getByLabelText("Repair the updater's own files").textContent).toBe('sudo ocw-updater refresh-updater --recover')
    expect(card.textContent).toMatch(/says its record cannot be used/)
  })
})

describe('the approval screen: will the updater refresh its own files, or is the installer needed', () => {
  const will = { id: 'installer', ok: true, text: "This release also updates the updater's own files (the systemd units and the ocw-updater command). The updater does it itself after the upgrade has passed its health checks, and undoes it if anything fails. You do not need to run the installer." }
  const needs = { id: 'installer', ok: false, text: '5.48.0 needs installer version 5.48.0 or newer; this server\'s installer is 5.46.0. This release also changes something only the installer does. Run `sudo bash get-ocw.sh --refresh-updater --version 5.48.0` on the server first (it touches no data), then check again.' }

  it('says the refresh will happen by itself', async () => {
    const p = makePreview(); p.preflight = [...p.preflight, will]
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER, upgrade: makeUpgrade({ preview: p }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect(await screen.findByText(/The updater does it itself after the upgrade has passed its health checks/)).toBeTruthy()
    expect(screen.getAllByLabelText('passed').length).toBeGreaterThan(0)
  })

  it('says a manual refresh is needed, why, and the exact command', async () => {
    const p = makePreview({ preflight_ok: false }); p.preflight = [...p.preflight, needs]
    vi.mocked(fetchUpgradeStatus).mockResolvedValue(makeStatus({ ...NEWER, upgrade: makeUpgrade({ preview: p }) }))
    renderWithClient(<UpdatesPage onOpenKeys={() => {}} />)
    expect((await screen.findAllByText(/needs installer version 5\.48\.0 or newer; this server's installer is 5\.46\.0/)).length).toBeGreaterThan(0)
    expect(screen.getAllByText(/sudo bash get-ocw\.sh --refresh-updater --version 5\.48\.0/).length).toBeGreaterThan(0)
    expect(screen.getByText('Needs attention')).toBeTruthy()
  })
})
