/** The Users view of 5.70.0: where the rail and the details go for each container width, "Needs a look", and the drawer. */
import { act, fireEvent, screen, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { useAddons, useLiveAccessCheck, useUserResourceAccess } from '../../api/hooks'
import { exampleModel } from '../../test/accessFixtures'
import { renderWithClient } from '../../test/renderWithClient'
import type { AccessModel } from '../../types'
import { UsersTab } from '../UsersTab'
import { RAIL_BESIDE_MIN, usersModesFor } from './layout'
import { rowButtonId, sectionHeaderId } from './useSectionState'

vi.mock('../../api/hooks', () => ({ useEnvironments: vi.fn(() => ({ data: undefined })), useUserResourceAccess: vi.fn(), useAddons: vi.fn(), useLiveAccessCheck: vi.fn(() => ({ mutate: vi.fn(), isPending: false })) }))
vi.mock('../ExportButtons', () => ({ ExportButtons: () => null }))

let width = 1300
const realRect = Element.prototype.getBoundingClientRect
const lookup = (over: object = {}) => ({ data: undefined, isError: false, error: null, refetch: vi.fn(), isFetching: false, dataUpdatedAt: 0, ...over })

beforeEach(() => {
  vi.clearAllMocks()
  Element.prototype.getBoundingClientRect = function () { return { width: this.classList?.contains('xp-wrap') ? width : 0, height: 0, top: 0, left: 0, right: 0, bottom: 0, x: 0, y: 0, toJSON: () => ({}) } as DOMRect }
  vi.mocked(useUserResourceAccess).mockReturnValue(lookup({ data: { results: {}, live: false } }) as never)
  vi.mocked(useAddons).mockReturnValue({ data: { addons: { 'folder-builder': { active: false } } } } as never)
  vi.mocked(useLiveAccessCheck).mockReturnValue({ mutate: vi.fn(), isPending: false } as never)
})
afterEach(() => { Element.prototype.getBoundingClientRect = realRect })

function open(model: AccessModel = exampleModel as unknown as AccessModel) {
  const view = renderWithClient(<UsersTab model={model} onUserGroupRemoved={vi.fn()} />)
  if (screen.queryAllByRole('option').length === 0) fireEvent.click(screen.getByRole('button', { name: /change person/ }))   // the rail is collapsed to a bar
  const options = screen.getAllByRole('option')
  fireEvent.click(options.find(o => o.textContent?.includes('Example Admin')) ?? options[0])
  return view
}
const rowA = () => screen.getByRole('button', { name: /^lab-linux-example-01/ })

describe('the container width decides where the rail and the details go', () => {
  it('maps widths to modes', () => {
    expect(usersModesFor(RAIL_BESIDE_MIN)).toEqual({ rail: 'beside', detail: 'inspector' })
    expect(usersModesFor(RAIL_BESIDE_MIN - 1)).toEqual({ rail: 'bar', detail: 'inspector' })
    expect(usersModesFor(900)).toEqual({ rail: 'bar', detail: 'inspector' })
    expect(usersModesFor(899)).toEqual({ rail: 'bar', detail: 'drawer' })
    expect(usersModesFor(0)).toEqual({ rail: 'beside', detail: 'inspector' })   // not measured yet
  })

  it('1300 px: the rail beside the list and an inspector', () => {
    width = 1300
    open()
    expect(screen.getByRole('complementary', { name: 'Choose a person and filter the list' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: /change person/ })).toBeNull()
    expect(screen.getByRole('complementary', { name: 'Details' }).textContent).toContain('Select a row to see its details.')
  })

  it('1000 px: the rail is a bar "<Person> · change person (<n> users)", the inspector stays', () => {
    width = 1000
    open()
    expect(screen.queryByRole('complementary', { name: 'Choose a person and filter the list' })).toBeNull()
    const bar = screen.getByRole('button', { name: /change person/ })
    expect(bar.textContent).toContain('Example Admin · change person (1 user)')
    expect(screen.getByRole('complementary', { name: 'Details' })).toBeTruthy()
    fireEvent.click(bar)
    expect(bar.getAttribute('aria-expanded')).toBe('true')
    expect(screen.getByRole('listbox', { name: 'Users' })).toBeTruthy()
    fireEvent.keyDown(screen.getByRole('region', { name: 'Choose a person' }), { key: 'Escape' })
    expect(screen.queryByRole('listbox', { name: 'Users' })).toBeNull()
    expect(document.activeElement).toBe(bar)
  })

  it('700 px: no inspector; a row opens a drawer', () => {
    width = 700
    open()
    expect(screen.queryByRole('complementary', { name: 'Details' })).toBeNull()
    fireEvent.click(rowA())
    expect(screen.getByRole('dialog')).toBeTruthy()
  })
})

describe('Needs a look', () => {
  beforeEach(() => { width = 1300 })

  it('puts the count in each chip name; a chip with nothing behind it is a static, dimmed span that is not a button', () => {
    open()
    const group = screen.getByRole('group', { name: 'Needs a look' })
    const risk = within(group).getByRole('button', { name: /^No MFA or approval \d+$/ })
    expect(risk).toBeTruthy()
    const zero = within(group).getByText(/^Rows not in effect 0$/)
    expect(zero.tagName).toBe('SPAN')
    expect(zero.getAttribute('aria-disabled')).toBe('true')
    expect(within(group).queryByRole('button', { name: /Rows not in effect/ })).toBeNull()
  })

  it('a filter narrows the list, updates a polite status line, and keeps focus on the chip', () => {
    open()
    const chip = screen.getByRole('button', { name: /^No MFA or approval \d+$/ })
    chip.focus()
    fireEvent.click(chip)
    expect(chip.getAttribute('aria-pressed')).toBe('true')
    expect(screen.getAllByRole('status').map(s => s.textContent).join(' ')).toMatch(/Showing \d+ of \d+ rows \(\d+ named, \d+ not named\)/)
    expect(document.activeElement).toBe(chip)
  })

  it('the last-used chip never shows 0 while the data loads, and says why', () => {
    vi.mocked(useUserResourceAccess).mockReturnValue(lookup() as never)   // nothing yet
    open()
    const chip = screen.getByText(/^Not used up to last sync$/)
    expect(chip.tagName).toBe('SPAN')
    // the reason is written next to the chip (visible text, not a tooltip) and linked to it
    const why = screen.getByText('Loading last-used data…')
    expect(chip.getAttribute('aria-describedby')).toBe(why.id)
    expect(chip.textContent).not.toMatch(/\b0\b/)
  })

  it('says when last-used data could not be read, and still not 0', () => {
    vi.mocked(useUserResourceAccess).mockReturnValue(lookup({ isError: true, error: new Error('x') }) as never)
    open()
    const chip = screen.getByText(/^Not used up to last sync$/)
    expect(screen.getByText('Last-used data could not be read').id).toBe(chip.getAttribute('aria-describedby'))
  })
})

describe('the last-sync sentence follows the button (R1-N3)', () => {
  const archive = { s1: { resource_kind: 'individual_server_account', supported: true, complete: true, source: 'archive', live_checked: false, uses: 0, events: [], last_synced_at: '2026-12-15T10:00:00Z', coverage_from: '2026-06-20T00:00:00.000Z', event_types: ['pam.gateway_creds.issue'], window_days: 120 } }
  const sentence = /Use the button above to check since the last sync/
  it('the inspector (the button is above it) says it; the drawer (the button is on the inert page behind) does not', () => {
    vi.mocked(useUserResourceAccess).mockReturnValue(lookup({ data: { results: archive, live: false } }) as never)
    width = 1300
    const first = open()
    fireEvent.click(rowA())
    expect(screen.getByRole('complementary', { name: 'Details' }).textContent).toMatch(sentence)
    first.unmount()
    width = 700
    open()
    fireEvent.click(rowA())
    expect(screen.getByRole('dialog').textContent).not.toMatch(sentence)
  })
})

describe('the drawer', () => {
  beforeEach(() => { width = 700 })
  const openDrawer = () => { open(); fireEvent.click(rowA()); return screen.getByRole('dialog') }

  it('is a labelled modal, focuses its heading, makes the page behind inert and holds Tab inside', () => {
    const dialog = openDrawer()
    expect(dialog.getAttribute('aria-modal')).toBe('true')
    const heading = within(dialog).getByRole('heading', { level: 2, name: 'lab-linux-example-01' })
    expect(dialog.getAttribute('aria-labelledby')).toBe(heading.id)
    expect(document.activeElement).toBe(heading)
    const outside = Array.from(document.body.children).filter(el => !el.contains(dialog))
    expect(outside.length).toBeGreaterThan(0)
    for (const el of outside) expect(el.hasAttribute('inert')).toBe(true)
    const back = within(dialog).getByRole('button', { name: 'Back to list' })
    const focusables = Array.from(dialog.querySelectorAll<HTMLElement>('button:not([disabled]), a[href], [tabindex]:not([tabindex="-1"])'))
    back.focus()
    fireEvent.keyDown(dialog, { key: 'Tab', shiftKey: true })
    expect(document.activeElement).toBe(focusables[focusables.length - 1])
    fireEvent.keyDown(dialog, { key: 'Tab' })
    expect(document.activeElement).toBe(focusables[0])
  })

  it('orders the header: Back to list, Previous, Next, Close, Open in new tab', () => {
    const dialog = openDrawer()
    const names = Array.from(dialog.querySelectorAll('.xp-drawer-nav > *')).map(el => el.getAttribute('aria-label') ?? el.textContent)
    expect(names[0]).toBe('Back to list')
    expect(names[1]).toMatch(/^Previous row/)
    expect(names[2]).toMatch(/^Next row/)
    expect(names[3]).toBe('Close')
    // M5: the heading takes focus on open, so it comes first in the DOM; Tab then goes on to Back to list, Previous, Next and Close
    const heading = dialog.querySelector('h2')!
    expect(heading.compareDocumentPosition(dialog.querySelector('.xp-drawer-nav')!) & Node.DOCUMENT_POSITION_FOLLOWING).toBeTruthy()
  })

  it('Escape closes it, lifts the inert and returns focus to the row that opened it', async () => {
    const dialog = openDrawer()
    fireEvent.keyDown(dialog, { key: 'Escape' })
    expect(screen.queryByRole('dialog')).toBeNull()
    await act(async () => { await new Promise(r => setTimeout(r, 5)) })
    expect(document.activeElement).toBe(rowA())
    expect(Array.from(document.body.children).some(el => el.hasAttribute('inert'))).toBe(false)
  })

  it('Close, Back to list and the scrim all close it', () => {
    for (const how of ['Close', 'Back to list']) {
      const dialog = openDrawer()
      fireEvent.click(within(dialog).getByRole('button', { name: how }))
      expect(screen.queryByRole('dialog')).toBeNull()
      document.body.innerHTML = ''
    }
    openDrawer()
    fireEvent.click(document.querySelector('.xp-scrim')!)
    expect(screen.queryByRole('dialog')).toBeNull()
  })

  it('falls back to the section heading when the opener row is gone', async () => {
    const dialog = openDrawer()
    document.getElementById(rowButtonId(rowA().id.replace('xp-row-btn-', '')))?.remove()
    fireEvent.keyDown(dialog, { key: 'Escape' })
    await act(async () => { await new Promise(r => setTimeout(r, 5)) })
    expect(document.activeElement?.id).toMatch(new RegExp(`^${sectionHeaderId('')}`))
  })

  it('Previous and Next move through the visible rows, focus stays on the pressed button, the status says where you are, and the ends are aria-disabled', () => {
    const dialog = openDrawer()
    const status = () => within(dialog).getAllByRole('status').map(s => s.textContent).join(' ')
    expect(status()).toMatch(/Showing lab-linux-example-01, row 1 of \d+/)
    const prev = within(dialog).getByRole('button', { name: 'Previous row: none, this is the first' })
    expect(prev.getAttribute('aria-disabled')).toBe('true')
    const next = within(dialog).getByRole('button', { name: /^Next row: / })
    next.focus()
    fireEvent.click(next)
    expect(document.activeElement).toBe(next)
    expect(screen.getByRole('dialog').querySelector('h2')?.textContent).not.toBe('lab-linux-example-01')
    expect(status()).toMatch(/row 2 of \d+/)
    expect(within(screen.getByRole('dialog')).getByRole('button', { name: /^Previous row: lab-linux-example-01$/ })).toBeTruthy()
  })
})
