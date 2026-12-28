import { fireEvent, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchAdAccountChanges, fetchEnvironments, startOktaCapture } from '../api/client'
import { renderWithClient } from '../test/renderWithClient'
import type { AdAccountBrief, AdAccountChange, AdAccountChangesReport as Report } from '../types'
import { AdAccountChangesReport } from './AdAccountChangesReport'

vi.mock('../api/client', () => ({ fetchEnvironments: vi.fn(), fetchAdAccountChanges: vi.fn(), startOktaCapture: vi.fn() }))
vi.mock('./Select', async () => ({ Select: (await import('../test/MockSelect')).MockSelect }))
vi.mock('../utils/export', async orig => ({ ...(await orig<typeof import('../utils/export')>()), exportSections: vi.fn(), downloadTextFile: vi.fn() }))

const brief = (over: Partial<AdAccountBrief> = {}): AdAccountBrief => ({
  id: 'aaaaaaaa-0001', upn: 'a1jane.doe@corp.example.com', sam_account_name: 'a1jane.doe', sid: 'S-1-5-21-1-2-3-1138',
  distinguished_name: 'CN=A1Jane Doe,OU=Indiv,DC=example', match_status: 'MANUAL MATCH', account_status_detail: 'ROTATED',
  brought_under_management_at: '2026-08-05T23:54:44Z', matched_user: { id: 'u1', name: 'jane.smith', type: 'user' },
  project: { id: 'p', name: 'Lab-WindowsServers' }, domain: { id: 'd', name: 'corp.example.com' }, ...over,
})
const window = { from: '2026-11-24T22:00:00.000Z', to: '2026-11-24T23:10:00.000Z', older_snapshot: 1, newer_snapshot: 2 }
const recreated: AdAccountChange = {
  type: 'recreated', label: 'Re-created as a new object', severity: 'high', account: 'a1jane.doe@corp.example.com', detail: 'The old object is not carried over.',
  old: brief(), new: brief({ id: 'bbbbbbbb-0002', match_status: 'NO MATCH', matched_user: null }), sid_changed: false, match_lost: true, seen_between: window,
}
const removed: AdAccountChange = { ...recreated, type: 'removed', label: 'Removed from OPA', new: null, sid_changed: undefined, match_lost: undefined }
const report = (over: Partial<Report> = {}): Report => ({
  state: 'ok', message: null, snapshots: 3, readable: 3, unreadable: [], changes: [recreated, removed],
  summary: { removed: 1, recreated: 1, added: 0, match_lost: 0, rotation_failing: 0, changed: 0, total: 2 },
  coverage: { first: '2026-11-24T22:00:00.000Z', last: '2026-11-24T23:10:00.000Z', longest_gap_hours: 1.2 },
  latest: { snapshot_id: 3, captured_at: '2026-11-24T23:10:00.000Z', accounts: 11 }, still_missing: [], ...over,
})

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(fetchEnvironments).mockResolvedValue({ environments: [], active: 'dev' } as never)
  vi.mocked(fetchAdAccountChanges).mockResolvedValue(report())
})

describe('AdAccountChangesReport', () => {
  it('says what the evidence is and is not before showing any row', async () => {
    renderWithClient(<AdAccountChangesReport />)
    expect(await screen.findByText(/Okta's System Log records nothing/)).toBeTruthy()
    expect(screen.getByText(/does not show who did it or why/)).toBeTruthy()
    expect(screen.getByText(/changed and changed back between two recordings is not seen/)).toBeTruthy()
  })

  it('shows a re-creation with the old and new id, the SID reading and the lost manual match, and the window it was seen in', async () => {
    renderWithClient(<AdAccountChangesReport />)
    expect(await screen.findAllByText('a1jane.doe@corp.example.com')).toBeTruthy()
    expect(screen.getAllByText(/Seen between/).length).toBe(2)
    expect(screen.getByText(/but OPA still made a new object/)).toBeTruthy()  // SID unchanged: disabled/moved, not deleted
    expect(screen.getByText(/manual match to jane.smith was lost/)).toBeTruthy()
    expect(screen.getByText(/longest gap between readable recordings: 1.2 hours/)).toBeTruthy()
  })

  it('5.55.1: a re-creation seen in two different windows says when it left and when it came back; the same window says so too', async () => {
    const earlier = { from: '2026-11-24T21:00:00.000Z', to: '2026-11-24T22:00:00.000Z', older_snapshot: 0, newer_snapshot: 1 }
    vi.mocked(fetchAdAccountChanges).mockResolvedValue(report({ changes: [{ ...recreated, removal_seen_between: earlier }], summary: { removed: 0, recreated: 1, added: 0, match_lost: 0, rotation_failing: 0, changed: 0, total: 1 } }))
    const first = renderWithClient(<AdAccountChangesReport />)
    expect(await screen.findByText(/^Removed between .*; returned between /)).toBeTruthy()
    expect(screen.queryByText(/^Seen between/)).toBeNull()
    first.unmount()
    vi.mocked(fetchAdAccountChanges).mockResolvedValue(report({ changes: [{ ...recreated, removal_seen_between: window }] }))
    renderWithClient(<AdAccountChangesReport />)
    expect(await screen.findByText(/^Removed and returned between /)).toBeTruthy()
  })

  it('5.55.1: the table scrolls sideways inside a labelled, focusable region with a minimum width', async () => {
    renderWithClient(<AdAccountChangesReport />)
    const region = await screen.findByRole('region', { name: 'Changes, scrolls sideways' })
    expect(region.getAttribute('tabindex')).toBe('0')
    expect(region.querySelector('table')!.className).toContain('min-w-[640px]')
  })

  it('5.55.1: the CSV and Markdown rows carry when a re-created account left (Removed from / to), and are empty for other rows', async () => {
    const earlier = { from: '2026-11-24T21:00:00.000Z', to: '2026-11-24T22:00:00.000Z', older_snapshot: 0, newer_snapshot: 1 }
    vi.mocked(fetchAdAccountChanges).mockResolvedValue(report({ changes: [{ ...recreated, removal_seen_between: earlier }, removed] }))
    renderWithClient(<AdAccountChangesReport />)
    await screen.findByRole('region', { name: 'Changes, scrolls sideways' })
    fireEvent.click(screen.getAllByRole('button', { name: /CSV/ })[0])
    const { exportSections: exp } = await import('../utils/export')
    const sections = vi.mocked(exp).mock.calls.at(-1)![0]
    const rows = sections[0].rows as Record<string, string>[]
    expect(Object.keys(rows[0]).slice(0, 6)).toEqual(['Change', 'Account', 'Removed from', 'Removed to', 'Seen from', 'Seen to'])
    expect(rows[0]['Removed from']).toBe(earlier.from)
    expect(rows[0]['Removed to']).toBe(earlier.to)
    expect(rows[0]['Seen from']).toBe(window.from)
    expect(rows[1]['Removed from']).toBe('')
    expect(rows[1]['Removed to']).toBe('')
  })

  it('5.57.0: "Accounts now" leads the strip, so the six change counts fill an even grid', async () => {
    renderWithClient(<AdAccountChangesReport />)
    const strip = await screen.findByRole('region', { name: 'Changes seen between recordings' })
    const cells = Array.from((strip.firstElementChild as HTMLElement).children) as HTMLElement[]
    expect(cells).toHaveLength(7)
    expect(cells[0].textContent).toContain('Accounts now')
    expect(cells[0].className).toContain('col-span-2')
    expect(cells.slice(1).every(c => !c.className.includes('col-span-2'))).toBe(true)
  })

  it('says a deleted-and-recreated account has a new SID', async () => {
    vi.mocked(fetchAdAccountChanges).mockResolvedValue(report({ changes: [{ ...recreated, sid_changed: true, new: brief({ sid: 'S-1-5-21-1-2-3-1142' }) }] }))
    renderWithClient(<AdAccountChangesReport />)
    expect(await screen.findByText(/the account was deleted and created again/)).toBeTruthy()
  })

  it('warns about an account that is still missing and about readings OPA refused', async () => {
    vi.mocked(fetchAdAccountChanges).mockResolvedValue(report({
      still_missing: ['a1jane.doe@corp.example.com'],
      unreadable: [{ snapshot_id: 2, captured_at: '2026-11-24T23:00:00.000Z', status: 'refused', error_code: 403 }],
    }))
    renderWithClient(<AdAccountChangesReport />)
    expect(await screen.findByText(/Not in OPA's list as of the latest recording/)).toBeTruthy()
    expect(screen.getByText(/could not read OPA's list/)).toBeTruthy()
    expect(screen.getByText(/not compared as if the list had been empty/)).toBeTruthy()
  })

  it('shows "never recorded" with the explanation, not an empty table, and does not claim no changes', async () => {
    vi.mocked(fetchAdAccountChanges).mockResolvedValue(report({ state: 'never_captured', message: 'No snapshot has been recorded yet.', snapshots: 0, changes: [], coverage: null, latest: null }))
    renderWithClient(<AdAccountChangesReport />)
    expect(await screen.findByText('No snapshot has been recorded yet.')).toBeTruthy()
    expect(screen.queryByRole('table')).toBeNull()
    expect(screen.queryByText(/No change has been seen/)).toBeNull()
  })

  it('"Record now" starts a capture of kind ad_accounts', async () => {
    vi.mocked(startOktaCapture).mockResolvedValue({ started: true, already_running: false })
    renderWithClient(<AdAccountChangesReport />)
    fireEvent.click(await screen.findByRole('button', { name: /Record now/ }))
    expect(startOktaCapture).toHaveBeenCalledWith('dev', 'ad_accounts')
  })
})
