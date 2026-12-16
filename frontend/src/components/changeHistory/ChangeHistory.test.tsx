import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { downloadChangeHistory, fetchChangeHistory, fetchChangeHistoryDiff, fetchChangeHistoryObject, fetchChangeHistoryStatus, fetchEnvironments, rebuildChangeHistory } from '../../api/client'
import { useRefreshActions } from '../../hooks/useRefresh'
import { renderWithClient } from '../../test/renderWithClient'
import { diff, feed, objectResponse, row, strip, version } from '../../test/changeHistoryFixtures'
import { shortTime } from '../../utils/changeHistory'
import { EMPTY_HISTORY_ROUTE } from '../../utils/route'
import { ChangeHistoryPage } from './ChangeHistoryPage'
import { DiffGrid } from './DiffGrid'
import { VersionRail } from './VersionRail'
import { ChangeHistoryPanel, VersionsKeptField } from '../settings/ChangeHistorySettings'

vi.mock('../../api/client', () => ({
  fetchEnvironments: vi.fn(), fetchChangeHistory: vi.fn(), fetchChangeHistoryObject: vi.fn(), fetchChangeHistoryDiff: vi.fn(), fetchChangeHistoryStatus: vi.fn(),
  downloadChangeHistory: vi.fn(), rebuildChangeHistory: vi.fn(),
}))
vi.mock('../../hooks/useRefresh', () => ({ useRefreshActions: vi.fn(() => ({ start: vi.fn().mockResolvedValue(null), stop: vi.fn() })), useRefreshStatus: () => ({ data: { status: 'idle' } }) }))
vi.mock('../Select', async () => ({ Select: (await import('../../test/MockSelect')).MockSelect }))

const mocked = <T extends (...a: never[]) => unknown>(f: T) => f as unknown as ReturnType<typeof vi.fn>

beforeEach(() => {
  vi.clearAllMocks()
  mocked(fetchEnvironments).mockResolvedValue({ active: 'dev', environments: {} })
  mocked(fetchChangeHistory).mockResolvedValue(feed([row(), row({ version_id: 2, object_type: 'okta_app', object_label: 'Okta app', object_id: '0oaWIKI000000001', name: 'Wiki', change: 'removed', what_changed: 'No longer in Okta’s list', events: [], events_total: 0, events_reason: { code: 'none', text: "No event found in OCW's archive. The System Log sync had a gap." } })], { strip: strip({ gaps: [{ kind: 'okta_policies', at: '2026-12-09T14:02:00.000Z', status: 'error', error_code: 'rate_limited' }] }) }))
  mocked(fetchChangeHistoryStatus).mockResolvedValue({ state: 'ready', kinds: {}, counts: { objects: 12, versions: 9, pruned: 0, items: 14 }, updated_at: '2026-12-10T14:03:00.000Z', settings: { versions_kept: 5, user_history: 1, user_floor_snapshot_id: 0, curated_since: null, prune_pending: 0 } })
})

describe('the System Log coverage and the event margin (5.67.0)', () => {
  const READ_UNTIL = '2026-12-10T10:44:00.000Z'
  it('says not read yet instead of no event found, and offers to sync the System Log only', async () => {
    const start = vi.fn().mockResolvedValue(null)
    vi.mocked(useRefreshActions).mockReturnValue({ start, stop: vi.fn() })
    mocked(fetchChangeHistory).mockResolvedValue(feed([row({ events: [], events_total: 0, coverage: { state: 'not_read', read_until: READ_UNTIL },
      events_reason: { code: 'not_read', text: 'Not read yet: the System Log has been read up to 2026-12-10 10:44 UTC, before this window starts. Sync the System Log to look for events in it.' } })]))
    renderWithClient(<ChangeHistoryPage history={EMPTY_HISTORY_ROUTE} navigate={vi.fn()} />)
    // the row says it in the viewer's own time; the UTC value is only in the hover
    expect(await screen.findByText('Not read yet')).toBeTruthy()
    expect(screen.getByText(`System Log read up to ${shortTime(READ_UNTIL)}`)).toBeTruthy()
    expect(screen.queryByText(/2026-12-10 10:44 UTC/)).toBeNull()
    expect(screen.getByTitle('2026-12-10 10:44 UTC').textContent).toBe(shortTime(READ_UNTIL))
    expect(screen.queryByText("No event found in OCW's archive")).toBeNull()
    expect(document.body.textContent).not.toMatch(/\([^()]*\([^()]*\)[^()]*\)/)      // no nested "(PST (UTC-8))"
    expect(screen.getByText(/The changes after that time show/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Sync the System Log now' }))
    expect(start).toHaveBeenCalledWith(['log'])
  })

  it('hedges a partly read window: "so far", and says where the log was read to and where the window ends', async () => {
    mocked(fetchChangeHistoryObject).mockResolvedValue(objectResponse({ versions: [version({ version_id: 3, number: 3, events_total: 2, coverage: { state: 'partial', read_until: READ_UNTIL },
      events: [{ uuid: 'a', event_type: 'policy.rule.add', published: '2026-12-10T10:00:00.000Z', actor: null, actor_login: 'a@example.com', outcome: 'SUCCESS', position: 'in_window' },
               { uuid: 'b', event_type: 'policy.rule.add', published: '2026-12-10T10:10:00.000Z', actor: null, actor_login: 'b@example.com', outcome: 'SUCCESS', position: 'in_window' }] })] }))
    renderWithClient(<ChangeHistoryPage history={{ ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_policy', id: 'rstVPN0000000000001' } }} navigate={vi.fn()} />)
    expect(await screen.findByText('So far, 2 events name this policy in this window, by 2 people.')).toBeTruthy()
    expect(screen.getByText(/Partly read: the System Log has been read up to .*; this window ends at .*\. Sync the System Log to look for the rest\./)).toBeTruthy()
    expect(screen.getByText('2 System Log events so far')).toBeTruthy()          // in the version list
  })

  it('hedges a window with no record of a read but with events', async () => {
    mocked(fetchChangeHistory).mockResolvedValue(feed([row({ events_total: 1, coverage: { state: 'unknown', read_until: null },
      events: [{ uuid: 'a', event_type: 'policy.rule.add', published: '2026-12-10T10:00:00.000Z', actor: null, actor_login: 'a@example.com', outcome: 'SUCCESS', position: 'in_window' }] })]))
    renderWithClient(<ChangeHistoryPage history={EMPTY_HISTORY_ROUTE} navigate={vi.fn()} />)
    expect(await screen.findByText('a@example.com · 1 event so far')).toBeTruthy()
    expect(screen.getByText('No record of reading the System Log for this window.')).toBeTruthy()
  })

  it('names no one from a margin event and says there is no event inside the window, without the "before Change history" reason', async () => {
    mocked(fetchChangeHistory).mockResolvedValue(feed([row({ events_total: 0, events_margin_total: 1, coverage: { state: 'read', read_until: READ_UNTIL },
      events: [{ uuid: 'm', event_type: 'policy.rule.add', published: '2026-12-10T14:04:00.000Z', actor: null, actor_login: 'margin.person@example.com', outcome: 'SUCCESS', position: 'margin_after' }],
      events_reason: { code: 'before_curation', text: 'No event found in OCW’s archive. OCW did not keep these events before Change history was added (5.65.0).' } })]))
    renderWithClient(<ChangeHistoryPage history={EMPTY_HISTORY_ROUTE} navigate={vi.fn()} />)
    expect(await screen.findByText('No event inside this window')).toBeTruthy()
    expect(screen.queryByText(/margin\.person/)).toBeNull()
    expect(screen.queryByText(/before Change history was added/)).toBeNull()
  })

  it('says OCW has no record of reading the System Log when the coverage is unknown', async () => {
    mocked(fetchChangeHistory).mockResolvedValue(feed([row({ events_total: 0, events: [], coverage: { state: 'unknown', read_until: null },
      events_reason: { code: 'unknown_coverage', text: 'OCW has no record of reading the System Log for this window.' } })]))
    renderWithClient(<ChangeHistoryPage history={EMPTY_HISTORY_ROUTE} navigate={vi.fn()} />)
    expect(await screen.findByText('OCW has no record of reading the System Log for this window')).toBeTruthy()
  })

  it('shows no note when every window was read', async () => {
    mocked(fetchChangeHistory).mockResolvedValue(feed([row({ coverage: { state: 'read', read_until: READ_UNTIL } })]))
    renderWithClient(<ChangeHistoryPage history={EMPTY_HISTORY_ROUTE} navigate={vi.fn()} />)
    await screen.findByText('Rules: 1 added, 1 changed')
    expect(screen.queryByRole('button', { name: 'Sync the System Log now' })).toBeNull()
  })

  it('labels margin events and the one inside another change’s window, and counts only the window', async () => {
    mocked(fetchChangeHistoryObject).mockResolvedValue(objectResponse({ versions: [version({ version_id: 3, number: 3, events_total: 1, events_margin_total: 1, events_elsewhere_total: 1, events: [
      { uuid: 'in', event_type: 'policy.rule.add', published: '2026-12-09T17:14:00.000Z', actor: 'Morgan Lee', actor_login: 'morgan.lee@example.com', outcome: 'SUCCESS', position: 'in_window' },
      { uuid: 'after', event_type: 'policy.rule.update', published: '2026-12-10T14:04:00.000Z', actor: null, actor_login: 'a@example.com', outcome: 'SUCCESS', position: 'margin_after' },
      { uuid: 'prev', event_type: 'policy.rule.deactivate', published: '2026-12-08T14:00:00.000Z', actor: null, actor_login: 'b@example.com', outcome: 'SUCCESS', position: 'margin_before', belongs_to: { number: 2, version_id: 2 } },
    ] })] }))
    renderWithClient(<ChangeHistoryPage history={{ ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_policy', id: 'rstVPN0000000000001' } }} navigate={vi.fn()} />)
    expect(await screen.findByText('1 event names this policy in this window, by one person.')).toBeTruthy()
    expect(screen.getByText('Just after this window')).toBeTruthy()
    expect(screen.getByText('Inside v2’s window')).toBeTruthy()
    expect(screen.getByText(/Events up to 5 minutes outside the window are listed too/)).toBeTruthy()
  })
})

describe('the feed', () => {
  it('lists changes by day with words from the summary, the events cell and a gap note', async () => {
    const navigate = vi.fn()
    renderWithClient(<ChangeHistoryPage history={EMPTY_HISTORY_ROUTE} navigate={navigate} />)
    expect(await screen.findByText('Rules: 1 added, 1 changed')).toBeTruthy()
    expect(screen.getByText('morgan.lee@example.com · 2 events')).toBeTruthy()
    expect(screen.getByText("No event found in OCW's archive")).toBeTruthy()
    expect(screen.getByText(/The System Log sync had a gap/)).toBeTruthy()
    expect(screen.getByText(/Deleted in Okta|Not in the complete read of/)).toBeTruthy()
    expect(screen.getByText(/did not finish: Okta rate-limited it/)).toBeTruthy()
    expect(screen.queryByText(/Changed by/i)).toBeNull()                       // no actor filter or "changed by" claim
    fireEvent.click(screen.getByRole('button', { name: /View changes to VPN access/ }))
    expect(navigate).toHaveBeenCalledWith(expect.objectContaining({ object: { type: 'okta_policy', id: 'rstVPN0000000000001' }, version: 1 }))   // the row's own version, not the newest
  })

  it('opens the details disclosure with the figures behind the page', async () => {
    renderWithClient(<ChangeHistoryPage history={EMPTY_HISTORY_ROUTE} navigate={vi.fn()} />)
    const details = await screen.findByRole('button', { name: /Details/ })
    expect(details.getAttribute('aria-expanded')).toBe('false')
    fireEvent.click(details)
    expect(details.getAttribute('aria-expanded')).toBe('true')
    expect(screen.getByText('Objects tracked')).toBeTruthy()
  })

  it('filters through the route and shows removable chips', async () => {
    const navigate = vi.fn()
    renderWithClient(<ChangeHistoryPage history={{ ...EMPTY_HISTORY_ROUTE, type: 'app', q: 'wiki' }} navigate={navigate} />)
    expect(await screen.findByText('Type: Apps')).toBeTruthy()
    expect(mocked(fetchChangeHistory)).toHaveBeenCalledWith('dev', expect.objectContaining({ type: 'app', q: 'wiki' }))
    fireEvent.click(screen.getByRole('button', { name: 'Remove filter Type: Apps' }))
    expect(navigate).toHaveBeenCalledWith(expect.objectContaining({ type: null }))
    fireEvent.click(screen.getByText('Clear all filters'))
    expect(navigate).toHaveBeenLastCalledWith(expect.objectContaining({ q: '', type: null, change: null }))
  })

  it('says what is empty and what to do, with and without filters', async () => {
    mocked(fetchChangeHistory).mockResolvedValue(feed([]))
    renderWithClient(<ChangeHistoryPage history={{ ...EMPTY_HISTORY_ROUTE, q: 'nothing' }} navigate={vi.fn()} />)
    expect(await screen.findByText('No changes match these filters')).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Search the last 90 days' })).toBeTruthy()
  })

  it('shows the never-read state with one next action', async () => {
    mocked(fetchChangeHistory).mockResolvedValue(feed([], { strip: strip({ kinds: { okta_policies: { last_snapshot_at: null, last_status: null, last_read_at: null }, okta_apps: { last_snapshot_at: null, last_status: null, last_read_at: null } } }) }))
    renderWithClient(<ChangeHistoryPage history={EMPTY_HISTORY_ROUTE} navigate={vi.fn()} />)
    expect(await screen.findByText('No reads yet, so there is nothing to compare')).toBeTruthy()
    expect(screen.getAllByRole('button', { name: /Read Okta now/ }).length).toBeGreaterThan(0)
  })

  it('says the history is being built, and that it failed, in words', async () => {
    mocked(fetchChangeHistory).mockResolvedValue(feed([row()], { strip: strip({ history: { state: 'building', updated_at: null, kinds: {} } }) }))
    const { unmount } = renderWithClient(<ChangeHistoryPage history={EMPTY_HISTORY_ROUTE} navigate={vi.fn()} />)
    expect(await screen.findByText(/History is being built from the earlier reads/)).toBeTruthy()
    unmount()
    mocked(fetchChangeHistory).mockResolvedValue(feed([row()], { strip: strip({ history: { state: 'failed', updated_at: null, kinds: {} } }) }))
    renderWithClient(<ChangeHistoryPage history={EMPTY_HISTORY_ROUTE} navigate={vi.fn()} />)
    expect(await screen.findByText(/History could not be updated after the last read/)).toBeTruthy()
  })

  it('exports the CSV through the menu; Escape returns focus to the button; the info dialog opens and closes', async () => {
    renderWithClient(<ChangeHistoryPage history={EMPTY_HISTORY_ROUTE} navigate={vi.fn()} />)
    const button = await screen.findByRole('button', { name: /^Export/ })
    fireEvent.click(button)
    const items = await screen.findAllByRole('menuitem')
    expect(items.map(i => i.textContent)).toEqual([expect.stringContaining('Download CSV'), 'What is in an export'])
    fireEvent.keyDown(items[0], { key: 'Escape' })
    await waitFor(() => expect(document.activeElement).toBe(button))
    fireEvent.click(button)
    fireEvent.click(await screen.findByRole('menuitem', { name: /Download CSV/ }))
    await waitFor(() => expect(downloadChangeHistory).toHaveBeenCalledWith('dev', 'csv', expect.any(Object)))
    fireEvent.click(button)
    fireEvent.click(await screen.findByRole('menuitem', { name: 'What is in an export' }))
    const dialog = await screen.findByRole('dialog', { name: 'What is in an export' })
    expect(within(dialog).getByText(/Files are not encrypted, and the JSON file holds people's names and logins/)).toBeTruthy()
    fireEvent.keyDown(dialog, { key: 'Escape' })
    await waitFor(() => expect(screen.queryByRole('dialog')).toBeNull())
  })
})

describe('one object', () => {
  beforeEach(() => {
    mocked(fetchChangeHistoryObject).mockResolvedValue(objectResponse())
    mocked(fetchChangeHistoryDiff).mockResolvedValue(diff())
  })

  it('shows the versions, the diff with words and groups, the events and the evidence', async () => {
    renderWithClient(<ChangeHistoryPage history={{ ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_policy', id: 'rstVPN0000000000001' } }} navigate={vi.fn()} />)
    expect(await screen.findByRole('heading', { name: 'VPN access', level: 1 })).toBeTruthy()
    expect(await screen.findByRole('group', { name: 'Rule <img src=x onerror=alert(1)> Contractors, added' })).toBeTruthy()
    expect(screen.getByRole('group', { name: 'Rule Default, changed' })).toBeTruthy()
    expect(screen.getByRole('group', { name: 'App 0oaWIKI000000001, added' })).toBeTruthy()
    expect(screen.getByText('Wiki')).toBeTruthy()                                      // the app's name, with its id beside it
    expect(document.querySelector('img')).toBeNull()                                          // a hostile name is text, never markup
    expect(screen.getByText('Added at position 2')).toBeTruthy()
    expect(screen.getByRole('button', { name: /1 rule moved, not counted/ }).getAttribute('aria-expanded')).toBe('false')
    expect(mocked(fetchChangeHistoryDiff)).toHaveBeenCalledWith('dev', 'okta_policy', 'rstVPN0000000000001', { version: 3 })
    expect(screen.getByText('2 events name this policy in this window, by one person.')).toBeTruthy()
    expect(screen.getAllByText('Evidence for v3').length).toBeGreaterThan(0)
    expect(screen.getAllByRole('button', { name: 'Copy item hash' }).length).toBeGreaterThan(0)
    expect(screen.queryByText(/Verify/)).toBeNull()                                           // Verify is not part of this release
  })

  it('opens the version the link named as After and the one before it as Before; a pruned version falls back to the newest', async () => {
    mocked(fetchChangeHistoryObject).mockResolvedValue(objectResponse({ versions: [version({ version_id: 4, number: 4 }), version({ version_id: 3, number: 3 }), version({ version_id: 2, number: 2 })] }))
    const h = { ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_policy', id: 'rstVPN0000000000001' } }
    const { unmount } = renderWithClient(<ChangeHistoryPage history={{ ...h, version: 3 }} navigate={vi.fn()} />)
    expect(await screen.findByRole('button', { name: /^v3, seen .*shown as After$/ })).toBeTruthy()
    expect(screen.getByRole('button', { name: /^v2, seen .*shown as Before$/ })).toBeTruthy()
    await waitFor(() => expect(mocked(fetchChangeHistoryDiff)).toHaveBeenCalledWith('dev', 'okta_policy', 'rstVPN0000000000001', { version: 3 }))
    expect(window.location.hash).toContain('v=3')                                  // a copied link shows the same comparison
    unmount()
    renderWithClient(<ChangeHistoryPage history={{ ...h, version: 99 }} navigate={vi.fn()} />)
    expect(await screen.findByRole('button', { name: /^v4, current, seen .*shown as After$/ })).toBeTruthy()
  })

  it('names each version button with its number, current, time and side, and moves with the arrow keys', async () => {
    renderWithClient(<ChangeHistoryPage history={{ ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_policy', id: 'rstVPN0000000000001' } }} navigate={vi.fn()} />)
    const v3 = await screen.findByRole('button', { name: /^v3, current, seen .*shown as After$/ })
    expect(v3.getAttribute('aria-current')).toBe('true')
    expect(v3.getAttribute('tabindex')).toBe('0')                                           // one tab stop in the list; the arrows move within it
    expect(screen.getByRole('button', { name: /^v2,/ }).getAttribute('tabindex')).toBe('-1')
    expect(screen.getByRole('button', { name: /^v2, seen .*shown as Before$/ })).toBeTruthy()
    v3.focus()
    fireEvent.keyDown(v3, { key: 'ArrowDown' })
    expect(document.activeElement).toBe(screen.getByRole('button', { name: /^v2,/ }))
    fireEvent.keyDown(document.activeElement as Element, { key: 'ArrowUp' })
    expect(document.activeElement).toBe(v3)
  })

  it('shows the mismatch message and no values when the sealed item does not match', async () => {
    mocked(fetchChangeHistoryDiff).mockResolvedValue(diff({ evidence_mismatch: true, message: 'This evidence does not match its sealed hash.', parts: [{ part: 'main', before: null, after: null, ops: [], unknown: [], truncated: false, error: { code: 'mismatch', message: 'This evidence does not match its sealed hash.' } }] }))
    renderWithClient(<ChangeHistoryPage history={{ ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_policy', id: 'rstVPN0000000000001' } }} navigate={vi.fn()} />)
    expect(await screen.findByText('This evidence does not match its sealed hash.')).toBeTruthy()
    expect(screen.queryByText('Added at position 2')).toBeNull()
  })

  it('starts from the oldest kept state when a compare spans several changes', async () => {
    mocked(fetchChangeHistoryObject).mockResolvedValue(objectResponse({ versions: [version({ version_id: 3, number: 3 }), version({ version_id: 2, number: 2 })] }))
    renderWithClient(<ChangeHistoryPage history={{ ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_policy', id: 'rstVPN0000000000001' } }} navigate={vi.fn()} />)
    fireEvent.click(await screen.findByRole('button', { name: /^v3, current/ }))
    // the Before picker offers the oldest state (v1) because the oldest change is v2
    const before = await screen.findByLabelText('Before version')
    fireEvent.change(before, { target: { value: 'base' } })
    await waitFor(() => expect(mocked(fetchChangeHistoryDiff)).toHaveBeenCalledWith('dev', 'okta_policy', 'rstVPN0000000000001', { from: 'base', to: 3 }))
  })

  it('says history starts here for an object with one read, and offers one next action', async () => {
    mocked(fetchChangeHistoryObject).mockResolvedValue(objectResponse({ versions: [] }))
    renderWithClient(<ChangeHistoryPage history={{ ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_policy', id: 'rstVPN0000000000001' } }} navigate={vi.fn()} />)
    expect(await screen.findByText('History starts here')).toBeTruthy()
    expect(screen.getByText(/There is no earlier version to compare with/)).toBeTruthy()
  })

  it('says an unknown object is not in the history', async () => {
    mocked(fetchChangeHistoryObject).mockRejectedValue(Object.assign(new Error('That object is not in the change history.'), { status: 404 }))
    renderWithClient(<ChangeHistoryPage history={{ ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_policy', id: 'rstNOSUCH' } }} navigate={vi.fn()} />)
    const text = (await screen.findByRole('alert')).textContent
    expect(text).toContain('That object is not in the change history.')
    expect(text).toContain('It is older than the history OCW keeps, or in another environment.')     // a not-found answer only
  })

  it('does not state that cause for a server or network error', async () => {
    mocked(fetchChangeHistoryObject).mockRejectedValue(Object.assign(new Error('The server could not answer.'), { status: 500 }))
    renderWithClient(<ChangeHistoryPage history={{ ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_policy', id: 'rstNOSUCH' } }} navigate={vi.fn()} />)
    const text = (await screen.findByRole('alert')).textContent
    expect(text).toContain('The server could not answer.')
    expect(text).not.toContain('older than the history OCW keeps')
  })
})

describe('review fixes', () => {
  const hostile = '<img src=x onerror=alert(1)> Payroll'
  it('renders a hostile name as text in the feed row, the object heading, the breadcrumb and the rail', async () => {
    mocked(fetchChangeHistory).mockResolvedValue(feed([row({ name: hostile })]))
    const { unmount } = renderWithClient(<ChangeHistoryPage history={EMPTY_HISTORY_ROUTE} navigate={vi.fn()} />)
    expect(await screen.findByText(hostile)).toBeTruthy()
    expect(document.querySelector('img')).toBeNull()
    unmount()
    mocked(fetchChangeHistoryObject).mockResolvedValue(objectResponse({ object: { ...objectResponse().object, name: hostile }, versions: [version({ version_id: 3, number: 3, name: hostile })] }))
    mocked(fetchChangeHistoryDiff).mockResolvedValue(diff())
    renderWithClient(<ChangeHistoryPage history={{ ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_policy', id: 'rstVPN0000000000001' } }} navigate={vi.fn()} />)
    expect((await screen.findByRole('heading', { level: 1 })).textContent).toBe(hostile)
    expect(document.querySelector('img')).toBeNull()
    expect(screen.getAllByText(hostile).length).toBeGreaterThan(1)             // the heading and the breadcrumb
  })

  it('keeps one live region mounted while the pair changes, so a new summary is announced', async () => {
    mocked(fetchChangeHistoryObject).mockResolvedValue(objectResponse({ versions: [version({ version_id: 4, number: 4 }), version({ version_id: 3, number: 3 }), version({ version_id: 2, number: 2 })] }))
    mocked(fetchChangeHistoryDiff).mockResolvedValue(diff())
    renderWithClient(<ChangeHistoryPage history={{ ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_policy', id: 'rstVPN0000000000001' } }} navigate={vi.fn()} />)
    await screen.findByText(/Rules: 1 added, 1 changed\. 1 other rule moved/)
    const region = document.querySelector('[aria-live="polite"][aria-atomic="true"]')!
    mocked(fetchChangeHistoryDiff).mockResolvedValue(diff({ parts: [{ part: 'main', before: null, after: null, unknown: [], truncated: false, error: null, ops: [{ section: 'core', op: 'changed', field: 'status', before: 'A', after: 'B' }] }] }))
    fireEvent.click(screen.getByRole('button', { name: /^v3,/ }))
    await waitFor(() => expect(region.textContent).toContain('Status changed.'))
    expect(document.querySelector('[aria-live="polite"][aria-atomic="true"]')).toBe(region)   // the same node, never removed and re-inserted
  })

  it('says the comparison is complete, or that a part could not be compared', async () => {
    mocked(fetchChangeHistoryObject).mockResolvedValue(objectResponse())
    mocked(fetchChangeHistoryDiff).mockResolvedValue(diff())
    const { unmount } = renderWithClient(<ChangeHistoryPage history={{ ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_policy', id: 'rstVPN0000000000001' } }} navigate={vi.fn()} />)
    expect(await screen.findByText('No other tracked setting changed between these versions.')).toBeTruthy()
    unmount()
    mocked(fetchChangeHistoryDiff).mockResolvedValue(diff({ parts: [{ part: 'main', before: null, after: null, unknown: ['rules'], truncated: false, error: null, ops: [] }] }))
    renderWithClient(<ChangeHistoryPage history={{ ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_policy', id: 'rstVPN0000000000001' } }} navigate={vi.fn()} />)
    await screen.findByText(/Rules could not be compared/)
    expect(screen.queryByText('No other tracked setting changed between these versions.')).toBeNull()
  })

  it('moves focus to the object heading on arrival, and back to the row button on return; the info dialog returns to Export', async () => {
    mocked(fetchChangeHistoryObject).mockResolvedValue(objectResponse())
    mocked(fetchChangeHistoryDiff).mockResolvedValue(diff())
    const { unmount } = renderWithClient(<ChangeHistoryPage history={{ ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_policy', id: 'rstVPN0000000000001' } }} navigate={vi.fn()} />)
    const h1 = await screen.findByRole('heading', { level: 1 })
    await waitFor(() => expect(document.activeElement).toBe(h1))
    // the dialog opened from the object page's menu hands focus back to its own Export button
    const exportBtn = screen.getByRole('button', { name: /Export this object/ })
    fireEvent.click(exportBtn)
    fireEvent.click(await screen.findByRole('menuitem', { name: 'What is in an export' }))
    const dialog = await screen.findByRole('dialog')
    fireEvent.keyDown(dialog, { key: 'Escape' })
    await waitFor(() => expect(document.activeElement).toBe(exportBtn))
    unmount()
    const navigate = vi.fn()
    const first = renderWithClient(<ChangeHistoryPage history={EMPTY_HISTORY_ROUTE} navigate={navigate} />)
    fireEvent.click(await screen.findByRole('button', { name: /View changes to VPN access/ }))
    first.unmount()
    renderWithClient(<ChangeHistoryPage history={EMPTY_HISTORY_ROUTE} navigate={navigate} />)
    await waitFor(() => expect((document.activeElement as HTMLElement).getAttribute('data-version-id')).toBe('1'))
  })

  it('keeps the version the person chose when a finished read loads the object again', async () => {
    const three = () => objectResponse({ versions: [version({ version_id: 4, number: 4 }), version({ version_id: 3, number: 3 }), version({ version_id: 2, number: 2 })] })
    mocked(fetchChangeHistoryObject).mockResolvedValue(three())
    mocked(fetchChangeHistoryDiff).mockResolvedValue(diff())
    const { client } = renderWithClient(<ChangeHistoryPage history={{ ...EMPTY_HISTORY_ROUTE, object: { type: 'okta_policy', id: 'rstVPN0000000000001' }, version: 4 }} navigate={vi.fn()} />)
    fireEvent.click(await screen.findByRole('button', { name: /^v3,/ }))
    expect(screen.getByRole('button', { name: /^v3, seen .*shown as After$/ })).toBeTruthy()
    mocked(fetchChangeHistoryObject).mockResolvedValue(three())                      // a new array of the same versions, as a refetch gives
    await client.invalidateQueries({ queryKey: ['change_history_object'] })
    await waitFor(() => expect(mocked(fetchChangeHistoryObject).mock.calls.length).toBeGreaterThan(1))
    expect(screen.getByRole('button', { name: /^v3, seen .*shown as After$/ })).toBeTruthy()   // not back to v4
  })

  it('names each time-range button with its full words, not the short label', async () => {
    renderWithClient(<ChangeHistoryPage history={EMPTY_HISTORY_ROUTE} navigate={vi.fn()} />)
    await screen.findByRole('button', { name: /Details/ })
    for (const name of ['Last 24 hours', 'Last 7 days', 'Last 30 days', 'Last 90 days', 'Custom range']) expect(screen.getByRole('button', { name })).toBeTruthy()
    expect(screen.getByRole('button', { name: 'Last 30 days' }).getAttribute('aria-pressed')).toBe('true')
  })

  it('shows the counts only when Details is opened', async () => {
    renderWithClient(<ChangeHistoryPage history={EMPTY_HISTORY_ROUTE} navigate={vi.fn()} />)
    await screen.findByRole('button', { name: /Details/ })
    expect(mocked(fetchChangeHistoryStatus)).not.toHaveBeenCalled()            // no whole-index count on a page view
    fireEvent.click(screen.getByRole('button', { name: /Details/ }))
    await waitFor(() => expect(mocked(fetchChangeHistoryStatus)).toHaveBeenCalled())
    expect(await screen.findByText('12')).toBeTruthy()
  })
})

describe('the diff grid and the version rail on their own', () => {
  it('labels unknown parts, never as a removal', () => {
    renderWithClient(<DiffGrid parts={[{ part: 'main', before: null, after: null, ops: [], unknown: ['rules'], truncated: false, error: null, net_change: ['rules'] }]} beforeLabel="v2" afterLabel="v3" inline={false} />)
    expect(screen.getByRole('group', { name: 'Rules, unknown' })).toBeTruthy()
    expect(screen.getByText(/net change since the last full read/)).toBeTruthy()
  })
  it('lists a partial read as a marker that is not a version', () => {
    const o = objectResponse().object
    renderWithClient(<VersionRail object={o} states={[{ key: '3', number: 3, version: version() }, { key: 'base', number: 2, version: null }]}
      markers={[version({ version_id: 9, marker: true, number: null, what_changed: 'Rules not fully read', seen_at: '2026-12-09T14:02:00.000Z' })]} beforeKey="base" afterKey="3" onPick={vi.fn()} onCompare={vi.fn()} />)
    expect(screen.getByText('Partial read')).toBeTruthy()
    expect(screen.getByText(/Not a version, and not counted/)).toBeTruthy()
  })
})

describe('the settings', () => {
  it('validates Versions kept, says what lowering does, and shows the worst-case space', async () => {
    const onChange = vi.fn()
    const { rerender } = renderWithClient(<VersionsKeptField id="vk" value="5" saved={5} onChange={onChange} environment="dev" />)
    expect(await screen.findByText(/at most for the 12 objects tracked now/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Keep one version more' }))
    expect(onChange).toHaveBeenCalledWith('6')
    rerender(<VersionsKeptField id="vk" value="3" saved={5} onChange={onChange} environment="dev" />)
    expect(await screen.findByText(/Saving 3 hides the oldest versions now/)).toBeTruthy()
    rerender(<VersionsKeptField id="vk" value="1" saved={5} onChange={onChange} environment="dev" />)
    expect((await screen.findByRole('alert')).textContent).toContain('from 2 to 100')
    expect(screen.getByLabelText('Versions kept per object').getAttribute('aria-invalid')).toBe('true')
  })
  it('rebuilds through the maintenance button and lists what is tracked as a table and a list', async () => {
    mocked(rebuildChangeHistory).mockResolvedValue({ started: true, derive_started: true })
    renderWithClient(<ChangeHistoryPanel environment="dev" canEdit />)
    expect(await screen.findByText('Up to date')).toBeTruthy()
    expect(screen.getByRole('table', { name: /What is tracked/ })).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: /Rebuild history/ }))
    await waitFor(() => expect(rebuildChangeHistory).toHaveBeenCalledWith('dev'))
  })
})
