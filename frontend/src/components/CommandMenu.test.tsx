import { act, fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { activateEnvironment, fetchEnvironments, fetchRefreshStatus, fetchReportDefs, fetchSyncStatus, fetchWhoami, startOktaCapture, startRefresh } from '../api/client'
import { toast } from '../hooks/useToast'
import { resetThemeForTests } from '../hooks/useTheme'
import { renderWithClient } from '../test/renderWithClient'
import { CommandMenuHost } from './CommandMenuHost'
import { TopBar } from './layout/TopBar'

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()),
  activateEnvironment: vi.fn(), fetchEnvironments: vi.fn(), fetchRefreshStatus: vi.fn(), fetchReportDefs: vi.fn(), fetchSyncStatus: vi.fn(), fetchWhoami: vi.fn(), startOktaCapture: vi.fn(), startRefresh: vi.fn(),
}))
vi.mock('../hooks/useToast', () => ({ toast: vi.fn() }))

const E = (id: string, name: string, o = {}) => ({ id, name, is_own: true, shared: false, addressable: true, ...o })
const navigate = vi.fn()
const openSettings = vi.fn()
const nav = { navigate, openSettings, canAdmin: false, isAdmin: false, canViewOverview: false }

function Harness(props: Partial<typeof nav>) {
  return <><button type="button">before</button><input aria-label="Notes" /><CommandMenuHost {...nav} {...props} /></>
}
// The highlight splits a label into pieces, so options are found by their text rather than by computed accessible name.
const option = async (re: RegExp) => await waitFor(() => { const o = screen.queryAllByRole('option').find(x => re.test(x.textContent ?? '')); if (!o) throw new Error(`no option ${re}`); return o })
const press = (key = 'k', o: KeyboardEventInit = { ctrlKey: true }, target: Element | Window = window) => fireEvent.keyDown(target, { key, ...o })

beforeEach(() => {
  vi.clearAllMocks()
  localStorage.clear(); resetThemeForTests()
  window.matchMedia = vi.fn().mockImplementation((q: string) => ({ matches: false, media: q, addEventListener: () => {}, removeEventListener: () => {} })) as unknown as typeof window.matchMedia
  vi.mocked(fetchEnvironments).mockResolvedValue({ environments: [E('e1', 'prod-example'), E('e2', 'dev-example')] as never, active: 'prod-example', active_id: 'e1' })
  vi.mocked(fetchReportDefs).mockResolvedValue({ reports: [{ key: 'admin_grants', label: 'Admin privilege grants', description: 'Who got admin', event_types: [], control: 'CC6.1' as never }] as never })
  vi.mocked(fetchRefreshStatus).mockResolvedValue({ status: 'idle' } as never)
  vi.mocked(fetchSyncStatus).mockResolvedValue({ status: 'idle', steps: [], error: null, sync_state: null, is_first_sync: false })
  vi.mocked(fetchWhoami).mockResolvedValue({ email: 'jo@example.com', is_local: false, is_admin: false, can_admin: false })
  vi.mocked(startRefresh).mockResolvedValue({ job_id: 'j', already_running: false } as never)
})

async function openMenu() {
  press()
  return await screen.findByRole('combobox', { name: /search pages/i }, { timeout: 5000 })
}

describe('opening', () => {
  it('Ctrl+K and Cmd+K open it (lazy), and the same key closes it again from outside a field', async () => {
    renderWithClient(<Harness />)
    expect(screen.queryByRole('dialog')).toBeNull()
    await openMenu()
    expect(screen.getByRole('dialog', { name: 'Command menu' })).toBeTruthy()
    fireEvent.keyDown(screen.getByRole('button', { name: 'before', hidden: true }), { key: 'k', ctrlKey: true })   // focus left the field
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    press('k', { metaKey: true })
    expect(await screen.findByRole('dialog', {}, { timeout: 5000 })).toBeTruthy()
  })
  it('does not fire while typing in a field', () => {
    renderWithClient(<Harness />)
    press('k', { ctrlKey: true }, screen.getByLabelText('Notes'))
    expect(screen.queryByRole('dialog')).toBeNull()
  })
  it('ignores K without the modifier or with Shift', () => {
    renderWithClient(<Harness />)
    press('k', {}); press('k', { ctrlKey: true, shiftKey: true })
    expect(screen.queryByRole('dialog')).toBeNull()
  })
  it('the top-bar search button opens it', async () => {
    renderWithClient(<><TopBar onMenu={() => {}} onManageEnvironments={() => {}} /><Harness /></>)
    fireEvent.click(screen.getAllByRole('button', { name: /^search/i })[0])
    expect(await screen.findByRole('combobox', {}, { timeout: 5000 })).toBeTruthy()
  })
})

describe('keyboard and ARIA', () => {
  it('is a combobox over a listbox with options, and Escape closes it and returns focus', async () => {
    renderWithClient(<Harness />)
    const opener = screen.getByRole('button', { name: 'before', hidden: true })
    opener.focus()
    const input = await openMenu()
    expect(input.getAttribute('aria-controls')).toBe('cmd-listbox')
    const list = screen.getByRole('listbox')
    expect(within(list).getAllByRole('option').length).toBeGreaterThan(0)
    expect(input.getAttribute('aria-activedescendant')).toBe(within(list).getAllByRole('option')[0].id)
    expect(document.activeElement).toBe(input)
    fireEvent.keyDown(input, { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
    await waitFor(() => expect(document.activeElement).toBe(opener))
  })
  it('arrow keys move the active option (and wrap); Enter goes there', async () => {
    renderWithClient(<Harness />)
    const input = await openMenu()
    const opts = () => within(screen.getByRole('listbox')).getAllByRole('option')
    fireEvent.keyDown(input, { key: 'ArrowDown' })
    expect(input.getAttribute('aria-activedescendant')).toBe(opts()[1].id)
    fireEvent.keyDown(input, { key: 'ArrowUp' }); fireEvent.keyDown(input, { key: 'ArrowUp' })
    expect(input.getAttribute('aria-activedescendant')).toBe(opts()[opts().length - 1].id)
    fireEvent.change(input, { target: { value: 'secrets' } })
    fireEvent.keyDown(input, { key: 'Enter' })
    expect(navigate).toHaveBeenCalledWith(expect.objectContaining({ tab: 'reports', reportsSubTab: 'secrets_access' }))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })
  it('traps Tab inside the dialog', async () => {
    renderWithClient(<Harness />)
    const input = await openMenu()
    const dialog = screen.getByRole('dialog')
    fireEvent.keyDown(input, { key: 'Tab' })
    expect(dialog.contains(document.activeElement)).toBe(true)
  })
})

describe('results', () => {
  it('names the context, highlights with <mark> elements, and never turns text into markup', async () => {
    vi.mocked(fetchReportDefs).mockResolvedValue({ reports: [{ key: 'x', label: 'Admin <img src=x onerror=alert(1)> grants', description: '', event_types: [], control: 'CC6.1' as never }] as never })
    renderWithClient(<Harness />)
    const input = await openMenu()
    fireEvent.change(input, { target: { value: 'admin' } })
    const opt = await option(/grants/)
    expect(opt.querySelector('mark')).not.toBeNull()
    expect(opt.textContent).toContain('prod-example · Compliance Reports')
    expect(opt.querySelector('img')).toBeNull()
    expect(opt.textContent).toContain('<img src=x onerror=alert(1)>')
  })
  it('says so when nothing matches', async () => {
    renderWithClient(<Harness />)
    const input = await openMenu()
    fireEvent.change(input, { target: { value: 'zzzzqqqq' } })
    expect(await screen.findByText(/Nothing matches/)).toBeTruthy()
  })
  it('lists only what the role may open', async () => {
    const { unmount } = renderWithClient(<Harness />)
    let input = await openMenu()
    fireEvent.change(input, { target: { value: 'audit log' } })
    expect(screen.queryAllByRole('option').some(o => /^Audit Log/.test(o.textContent ?? ''))).toBe(false)
    unmount()
    renderWithClient(<Harness canAdmin canViewOverview />)
    input = await openMenu()
    fireEvent.change(input, { target: { value: 'audit log' } })
    expect(await option(/^Audit Log/)).toBeTruthy()
  })
})

describe('actions and environments', () => {
  // 5.57.0 review: the Ctrl/Cmd+1 to 4 shortcuts were removed (browsers reserve them for tab switching).
  it('Ctrl+1 does nothing and no shortcut hints are shown; Enter on Refresh still runs it', async () => {
    renderWithClient(<Harness />)
    const input = await openMenu()
    await option(/Refresh everything/)
    fireEvent.keyDown(input, { key: '1', ctrlKey: true })
    expect(startRefresh).not.toHaveBeenCalled()
    expect(screen.getByRole('dialog').textContent).not.toMatch(/(Ctrl|⌘)\s*1/)
    fireEvent.change(input, { target: { value: 'refresh everything' } })
    await option(/Refresh everything/)
    fireEvent.keyDown(input, { key: 'Enter' })
    await waitFor(() => expect(startRefresh).toHaveBeenCalledWith('prod-example', undefined))
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })
  it.each([[false, 'Recording started'], [true, 'A recording is already running']])('Record now (already running: %s) says %s', async (already, title) => {
    vi.mocked(startOktaCapture).mockResolvedValue({ started: !already, already_running: already } as never)
    renderWithClient(<Harness />)
    fireEvent.click(await (async () => { await openMenu(); return await option(/Record now/) })())
    await waitFor(() => expect(toast).toHaveBeenCalledWith(expect.objectContaining({ title })))
  })
  it('switching environment asks first, and Escape goes back before closing', async () => {
    vi.mocked(activateEnvironment).mockResolvedValue({ activated: true, active: 'dev-example' })
    renderWithClient(<Harness />)
    const input = await openMenu()
    fireEvent.change(input, { target: { value: 'dev-example' } })
    fireEvent.click(await option(/Switch to dev-example/))
    expect(activateEnvironment).not.toHaveBeenCalled()
    expect(screen.getByText(/Every page then shows that environment's data/)).toBeTruthy()
    fireEvent.keyDown(input, { key: 'Escape' })
    await waitFor(() => expect(screen.getByRole('listbox')).toBeTruthy())
    fireEvent.click(await option(/Switch to dev-example/))
    await act(async () => { fireEvent.click(screen.getByRole('button', { name: /^Switch/ })) })
    await waitFor(() => expect(activateEnvironment).toHaveBeenCalledWith('dev-example', 'e2'))
  })
  it('sends no request for the typed text', async () => {
    renderWithClient(<Harness />)
    const input = await openMenu()
    await waitFor(() => expect(fetchReportDefs).toHaveBeenCalled())
    const before = vi.mocked(fetchReportDefs).mock.calls.length
    fireEvent.change(input, { target: { value: 'secret query text' } })
    await screen.findByText(/Nothing matches/)
    expect(vi.mocked(fetchReportDefs).mock.calls.length).toBe(before)
    for (const fn of [fetchReportDefs, fetchEnvironments, fetchRefreshStatus, fetchSyncStatus, fetchWhoami, startRefresh, activateEnvironment]) expect(JSON.stringify(vi.mocked(fn).mock.calls)).not.toContain('secret query text')
  })
})
