/** Users view: the reference Access Explorer layout (rail + sections + rows). */
import { fireEvent, screen, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { useAddons, useLiveAccessCheck, useUserResourceAccess } from '../api/hooks'
import { exampleModel, exampleUser, notNamed, policy, resolved, rule } from '../test/accessFixtures'
import { setRuleModel } from '../utils/ruleResources'
import { renderWithClient } from '../test/renderWithClient'
import { formatDateOnly } from '../utils/format'
import type { AccessModel } from '../types'
import { UsersTab } from './UsersTab'

vi.mock('../api/hooks', () => ({ useEnvironments: vi.fn(() => ({ data: undefined })), useUserResourceAccess: vi.fn(), useAddons: vi.fn(), useLiveAccessCheck: vi.fn(() => ({ mutate: vi.fn(), isPending: false })) }))
vi.mock('./ExportButtons', () => ({ ExportButtons: ({ filenameBase }: { filenameBase: string }) => <div>export {filenameBase}</div> }))

// The hook answers with the server's whole response (5.66.0): the per-resource results, and whether it was a live check.
const lookupResult = (results: unknown) => ({ data: results === undefined ? undefined : { results, live: false }, isError: false, error: null, refetch: vi.fn(), isFetching: false, dataUpdatedAt: 0 })

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(useUserResourceAccess).mockReturnValue(lookupResult(undefined) as never)
  // the Folder Builder add-on is off here: the Remove controls come from the add-on (see GroupRemoveSlot; its tests are in the add-on's folder)
  vi.mocked(useAddons).mockReturnValue({ data: { addons: { 'folder-builder': { active: false } } } } as never)
})

function open(model: AccessModel = exampleModel, onRemoved = vi.fn()) {
  renderWithClient(<UsersTab model={model} onUserGroupRemoved={onRemoved} />)
  const options = screen.getAllByRole('option')
  fireEvent.click(options.find(o => o.textContent?.includes('Example Admin') || o.textContent?.includes('admin@example.test')) ?? options[0])
  return onRemoved
}

/** Selects a row of the list and returns the inspector that shows it (the Users view selects rows; it does not open them in place). */
/** The whole row (the name button and the cells beside it). */
const rowEl = (button: HTMLElement) => button.closest('.xp-row') as HTMLElement

function pick(name: RegExp) {
  fireEvent.click(screen.getByRole('button', { name }))
  return screen.getByRole('complementary', { name: 'Details' })
}

describe('UsersTab', () => {
  it('asks for a user first', () => {
    renderWithClient(<UsersTab model={exampleModel} onUserGroupRemoved={vi.fn()} />)
    expect(screen.getByText(/Select a user to see everything/)).toBeTruthy()
  })

  it('shows the identity and one counts line beside the rail, with the Policies tab and the sections', () => {
    open()
    const rail = screen.getByRole('complementary', { name: 'Choose a person and filter the list' })
    const detail = screen.getByRole('region', { name: 'Selected user' })
    expect(within(detail).getAllByText('Example Admin').length).toBeGreaterThan(0)
    expect(within(detail).getByText(/admin@example\.test · human/)).toBeTruthy()
    expect(within(detail).getByTestId('user-counts').textContent).toMatch(/^3 groups, \d+ polic(y|ies) \(\d+ in effect\), 5 named resources$/)
    expect(within(detail).queryByRole('table')).toBeNull()   // the policy table moved to the Policies tab
    expect(within(rail).getByRole('listbox', { name: 'Users' })).toBeTruthy()
    fireEvent.click(screen.getByRole('tab', { name: /^Policies/ }))
    expect(screen.getAllByRole('columnheader').map(h => h.textContent)).toEqual(['Policy', 'Via group', 'Conditions', 'Gives access to'])
    expect(screen.getByText(/Counts come from the stored OPA scan/)).toBeTruthy()
    fireEvent.click(screen.getByRole('tab', { name: /^Access by resource/ }))
    expect(screen.getByText('lab-linux-example-01')).toBeTruthy()
  })

  it('selecting a row shows what they can do, how they get it and last used in the inspector, and keeps focus on the list', () => {
    vi.mocked(useUserResourceAccess).mockReturnValue(lookupResult({
      s1: { resource_kind: 'x', supported: true, events: [] },
    }) as never)
    open()
    const row = screen.getByRole('button', { name: /^lab-linux-example-01/ })
    expect(screen.getByText(/^All 2 named: via Example-All-Users · View/)).toBeTruthy()   // what all rows share is said once, in the section's caption
    expect(row.getAttribute('aria-current')).toBeNull()
    const detail = pick(/^lab-linux-example-01/)
    expect(row.getAttribute('aria-current')).toBe('true')
    expect(within(detail).getByRole('status').textContent).toBe('Showing lab-linux-example-01')
    expect(within(detail).getByText(/^Ways in/)).toBeTruthy()
    expect(within(detail).getAllByText(/MFA required/).length).toBeGreaterThan(0)
    expect(within(detail).getByText(/Never used/)).toBeTruthy()
    expect(document.body.contains(row)).toBe(true)   // the list keeps its row, and focus does not jump to the inspector
    expect(document.activeElement).not.toBe(within(detail).getByRole('heading', { level: 2 }))
  })

  it('offers no Remove control at all while the Folder Builder add-on is off', async () => {
    open()
    const detail = pick(/^lab-linux-example-01/)
    await new Promise(r => setTimeout(r, 20))
    expect(within(detail).queryByRole('button', { name: /^Remove/ })).toBeNull()
  })

  it('a service account has no last-accessed lookup and says why', () => {
    const model = { ...exampleModel, users: [{ ...exampleUser, user_type: 'service' as const }] } as AccessModel
    open(model)
    expect(screen.getByText(/No Okta identity/)).toBeTruthy()
    expect(vi.mocked(useUserResourceAccess).mock.calls.at(-1)?.[2]).toBe(false)
    expect(screen.queryByRole('checkbox', { name: /Used in the period read/ })).toBeNull()
  })

  it('says so when no policy grants anything', () => {
    const model = { ...exampleModel, policies: [] } as unknown as AccessModel
    open(model)
    expect(screen.getByText("No policy grants access via this user's groups.")).toBeTruthy()
  })

  it('C4: a user whose groups could not be read is not shown as having no access', () => {
    const model = { ...exampleModel, users: [{ ...exampleUser, groups: [], groups_error: true }] } as unknown as AccessModel
    open(model)
    expect(screen.getByText(/Groups could not be read for this user, so it is not known what they can access/)).toBeTruthy()
    expect(screen.getByText(/so their access is unknown/)).toBeTruthy()
    expect(screen.queryByText("No policy grants access via this user's groups.")).toBeNull()
  })

  it('the person header carries the person-level export, and there are no count tiles or Filter menu', () => {
    open()
    expect(screen.queryByRole('button', { name: /Filter/ })).toBeNull()
    expect(screen.getByText(/^export opa-user-access-u1-undated$/)).toBeTruthy()   // ids only in the file name; the scan date is added when the scan time is known
  })

  it('shows the coverage note, the count chip and the evidence in the opened row', () => {
    vi.mocked(useUserResourceAccess).mockReturnValue(lookupResult({
      s1: {
        resource_kind: 'individual_server_account', supported: true, complete: true, source: 'archive+live', uses: 12, window_days: 120,
        coverage_from: '2026-06-20T00:00:00.000Z', last_synced_at: '2026-10-18T06:00:00.000Z', event_types: ['pam.gateway_creds.issue'],
        events: [{ published: '2026-10-17T00:00:00Z', request_id: 'req-1', outcome: 'SUCCESS', event_type: 'pam.gateway_creds.issue', matched_by: 'server' }],
      },
    }) as never)
    open()
    expect(screen.getByTestId('evidence-note').textContent).toContain('Last used reads archive + live')
    expect(screen.getByTestId('evidence-note').textContent).toContain(`covers ${formatDateOnly('2026-06-20T00:00:00.000Z')} to now`)
    const row = screen.getByRole('button', { name: /^lab-linux-example-01/ })
    expect(rowEl(row).textContent).toContain('12 uses · 120d')
    const detail = pick(/^lab-linux-example-01/)
    expect(within(detail).getByRole('table', { name: 'Recent activity' })).toBeTruthy()
    expect(within(detail).getByText(/^Source: archive \+ live/)).toBeTruthy()
  })

  it('the Privileged chip counts people in a group that carries an OPA admin role, and narrows the rail (5.57.0)', () => {
    const model = { ...exampleModel, resource_groups: [], groups: [{ id: 'g1', name: 'Group A', roles: ['pam_admin'] }, { id: 'g2', name: 'Group B', roles: [] }, { id: 'g3', name: 'Group C', roles: ['resource_admin'], deleted_at: '2026-01-01T00:00:00Z' }],
      users: [
        { ...exampleUser, id: 'p1', name: 'one@example.test', details: { full_name: 'Person One' }, groups: [{ id: 'g1', name: 'Group A' }] },
        { ...exampleUser, id: 'p2', name: 'two@example.test', details: { full_name: 'Person Two' }, groups: [{ id: 'g2', name: 'Group B' }] },
        { ...exampleUser, id: 'p3', name: 'three@example.test', details: { full_name: 'Person Three' }, groups: [{ id: 'g3', name: 'Group C' }] },   // a deleted group grants nothing
      ] } as unknown as AccessModel
    renderWithClient(<UsersTab model={model} onUserGroupRemoved={vi.fn()} />)
    const chip = screen.getByRole('button', { name: /^Privileged/ })
    expect(chip.textContent).toBe('Privileged 1')
    fireEvent.click(chip)
    expect(screen.getAllByRole('option')).toHaveLength(1)
    expect(screen.getAllByRole('option')[0].textContent).toContain('Person One')
  })

  it('the Privileged chip matches the server rule: upper-case roles, and members of delegated resource admin groups (5.57.0)', () => {
    const model = { ...exampleModel,
      groups: [{ id: 'g1', name: 'Group A', roles: ['PAM_Admin'] }, { id: 'g2', name: 'Group B', roles: ['viewer'] }, { id: 'g3', name: 'Group C', roles: [] }],
      resource_groups: [{ id: 'r1', name: 'RG', delegated_resource_admin_groups: [{ id: 'g3', name: 'Group C' }] }],
      users: [
        { ...exampleUser, id: 'p1', name: 'one@example.test', groups: [{ id: 'g1', name: 'Group A' }] },
        { ...exampleUser, id: 'p2', name: 'two@example.test', groups: [{ id: 'g2', name: 'Group B' }] },
        { ...exampleUser, id: 'p3', name: 'three@example.test', groups: [{ id: 'g3', name: 'Group C' }] },
      ] } as unknown as AccessModel
    renderWithClient(<UsersTab model={model} onUserGroupRemoved={vi.fn()} />)
    expect(screen.getByRole('button', { name: /^Privileged/ }).textContent).toBe('Privileged 2')
  })
})

describe('UsersTab: stored answer and the Check since last sync button (5.66.0)', () => {
  const archiveOnly = {
    s1: {
      resource_kind: 'individual_server_account', supported: true, complete: true, source: 'archive', live_checked: false, uses: 3, window_days: 120,
      coverage_from: '2026-06-20T00:00:00.000Z', coverage_to: '2026-12-10T08:00:00.000Z', last_synced_at: '2026-12-10T08:00:00.000Z', event_types: ['pam.gateway_creds.issue'],
      events: [{ published: '2026-12-09T00:00:00Z', request_id: 'req-1', outcome: 'SUCCESS', event_type: 'pam.gateway_creds.issue', matched_by: 'server' }],
    },
  }
  const mutate = vi.fn()

  beforeEach(() => {
    mutate.mockReset()
    vi.mocked(useLiveAccessCheck).mockReturnValue({ mutate, isPending: false } as never)
  })

  it('says the answer includes activity up to the last sync, and offers the explicit button', () => {
    vi.mocked(useUserResourceAccess).mockReturnValue(lookupResult(archiveOnly) as never)
    open()
    const note = screen.getByTestId('evidence-note').textContent ?? ''
    expect(note).toContain(`Last used comes from the archive, ${formatDateOnly('2026-06-20T00:00:00.000Z')} to the last sync (events read up to`)
    expect(note).toContain("Newer activity isn't included.")
    expect(within(screen.getByTestId('evidence-note')).getByRole('button', { name: 'Check since last sync' })).toBeTruthy()
    expect(screen.getByText(/Reads the Okta System Log once for this person, from the last sync onward/)).toBeTruthy()
    // opening the row says the same, and where newer activity is
    const detail = pick(/^lab-linux-example-01/)
    expect(within(detail).getByText(/^Includes activity up to the last sync \(events read up to/)).toBeTruthy()
    expect(within(detail).getByText(/^Source: archive · covers /)).toBeTruthy()
  })

  it('opening and switching make no live request: only the button does, once per click, with this person and these resources', () => {
    vi.mocked(useUserResourceAccess).mockReturnValue(lookupResult(archiveOnly) as never)
    open()
    expect(mutate).not.toHaveBeenCalled()
    fireEvent.click(screen.getByRole('button', { name: 'Check since last sync' }))
    expect(mutate).toHaveBeenCalledTimes(1)
    const [vars] = mutate.mock.calls[0]
    expect(vars.userId).toBe('u1')
    expect(vars.resources.length).toBeGreaterThan(0)
  })

  it('shows the live answer after a check and says when it was checked', () => {
    vi.mocked(useUserResourceAccess).mockReturnValue(lookupResult(archiveOnly) as never)
    mutate.mockImplementation((_vars, handlers) => handlers.onSuccess({ live: true, results: { s1: { ...archiveOnly.s1, source: 'archive+live', live_checked: true, newer_than_sync: true, uses: 4, coverage_to: '2026-12-10T10:00:00.000Z' } } }))
    open()
    fireEvent.click(screen.getByRole('button', { name: 'Check since last sync' }))
    expect(screen.getByText(/Checked live .*: includes activity since the last sync/)).toBeTruthy()
    expect(screen.getByTestId('evidence-note').textContent).toContain('Last used reads archive + live')
    expect(screen.getByTestId('evidence-note').textContent).not.toContain("Newer activity isn't included")
    expect(screen.getByTestId('evidence-note').textContent).toContain('(checked live)')
    expect(screen.getByRole('button', { name: 'Check again' })).toBeTruthy()
  })

  it('a failed check says why and keeps the stored answer', () => {
    vi.mocked(useUserResourceAccess).mockReturnValue(lookupResult(archiveOnly) as never)
    mutate.mockImplementation((_vars, handlers) => handlers.onError(new Error('This environment has no Okta connection.')))
    open()
    fireEvent.click(screen.getByRole('button', { name: 'Check since last sync' }))
    expect(screen.getByRole('alert').textContent).toContain('Could not check the live System Log: This environment has no Okta connection. The stored answer above still applies. Try again in a minute.')
    expect(screen.getByTestId('evidence-note').textContent).toContain("Newer activity isn't included")
  })

  it('while the check runs the button says so and does not send a second request', () => {
    vi.mocked(useUserResourceAccess).mockReturnValue(lookupResult(archiveOnly) as never)
    vi.mocked(useLiveAccessCheck).mockReturnValue({ mutate, isPending: true } as never)
    open()
    const button = screen.getByRole('button', { name: 'Checking…' })
    fireEvent.click(button)
    expect(mutate).not.toHaveBeenCalled()
    expect(button.getAttribute('aria-disabled')).toBe('true')
  })

  it.each([
    ['no_snapshot', /No Okta lookup is stored yet, so this person's activity can't be matched in the archive\. Select Sync now in the footer \(it reads OPA and Okta\), or check the live System Log once with the button below\./],
    ['not_in_snapshot', /The stored Okta lookup has no account for this person: the account was added after the lookup ran, or they have none\. Select Sync now in the footer, or check the live System Log once with the button below\./],
    ['no_archive', /no synced archive yet, so nothing was read\. Select Sync now in the footer, or check the live 90-day System Log once with the button below/],
    ['not_permitted', /You don't have permission to read the archive here, so nothing was read\. The button below reads the live 90-day System Log once\./],
  ])('when nothing could be read (%s) it says what is missing, never "never used", and offers the full live check', (note, text) => {
    vi.mocked(useUserResourceAccess).mockReturnValue(lookupResult({
      s1: { resource_kind: 'individual_server_account', supported: true, complete: false, source: 'none', live_checked: false, archive_note: note, events: [], uses: 0, coverage_from: null, coverage_to: null, window_days: null },
    }) as never)
    open()
    expect(screen.getByTestId('evidence-note').textContent).toMatch(text)
    // nothing was read, so there is no "last sync" to check from: the button reads the last 90 days
    expect(screen.getByRole('button', { name: 'Check the live System Log' })).toBeTruthy()
    expect(screen.getByText('Reads the last 90 days of the Okta System Log once for this person.')).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Check since last sync' })).toBeNull()
    const row = screen.getByRole('button', { name: /^lab-linux-example-01/ })
    expect(screen.getByText(/^All 2 named: .*Unknown/)).toBeTruthy()   // every row says the same, so the section's caption says it once
    expect(rowEl(row).textContent).not.toContain('Never used')
    expect(document.body.textContent).not.toContain('Never used')
    fireEvent.click(row)
    expect(within(screen.getByRole('complementary', { name: 'Details' })).getByText(/^Unknown: not read\./)).toBeTruthy()
  })

  it('an archive-only answer with nothing found says "Not used up to last sync", not "Never used"', () => {
    vi.mocked(useUserResourceAccess).mockReturnValue(lookupResult({
      s1: { ...archiveOnly.s1, events: [], uses: 0 },
    }) as never)
    open()
    const row = screen.getByRole('button', { name: /^lab-linux-example-01/ })
    expect(rowEl(row).textContent).toContain('Not used up to last sync (120 days)')
    expect(rowEl(row).textContent).not.toContain('Never used')
  })

  it('a service account makes no lookup and shows no button', () => {
    const model = { ...exampleModel, users: [{ ...exampleUser, user_type: 'service' as const }] } as AccessModel
    open(model)
    expect(screen.queryByRole('button', { name: /Check since last sync/ })).toBeNull()
  })
})

describe('UsersTab after the naming rules of 5.68.0', () => {
  const person = (id: string, name: string, owner: string | null, extra = {}) => ({
    ...resolved(id, name, 'individual_active_directory_account'), account_type: 'INDIVIDUAL' as const, owner, owner_name: owner ? 'Example Admin' : null,
    owner_in_scan: owner ? true : null, owner_is_principal: owner ? true : null, ...extra,
  })
  const model = () => {
    const base = exampleModel as unknown as AccessModel
    const servers = [{ id: 'sv1', hostname: 'lab-label-01', os: 'x', os_type: 'linux', project_id: 'p1', project_name: 'Example Project', resource_group_id: 'rg2' }, { id: 'sv2', hostname: 'lab-label-02', os: 'x', os_type: 'linux', project_id: 'p2', project_name: 'Second Project', resource_group_id: 'rg2' }]
    const labelRule = rule('By label', 'Servers', [{ kind: 'server_set', set_id: 'one', labels_matched: [['env', 'prod']], label_scope: 'team', matched_by: 'label', via_selector: 'Servers labeled env=prod' }, notNamed('Servers labelled tier = gold', { code: 'server_not_active', count: 1 })])
    const accounts = rule('Accounts', 'Active Directory accounts', [person('ad1', 'mine', exampleUser.id), person('ad2', 'theirs', 'someone-else'), person('ad3', 'nobody', null)], { resource_type: 'active_directory_based_resource' })
    const m = { ...base, servers, server_sets: { one: ['sv1', 'sv2'] }, policies: [policy('pl', 'Label policy', [{ id: 'g1', name: 'Example-All-Users' }], [labelRule, accounts])] } as unknown as AccessModel
    setRuleModel(m)
    return m
  }

  it('names the servers a label rule reaches in other resource groups, counts honestly, and shows only the person\'s own individual accounts', () => {
    open(model())
    const detail = screen.getByRole('region', { name: 'Selected user' })
    expect(within(detail).getByTestId('user-counts').textContent).toMatch(/1 polic.* \(1 in effect\), 3 named resources$/)
    expect(screen.getByRole('heading', { name: /Servers/ }).textContent).toContain('1 not named')
    expect(screen.getByRole('button', { name: /^lab-label-01/ })).toBeTruthy()
    expect(screen.getByRole('button', { name: /^lab-label-02/ })).toBeTruthy()
    expect(screen.queryByRole('button', { name: /^theirs/ })).toBeNull()
    expect(screen.queryByRole('button', { name: /^nobody/ })).toBeNull()
    expect(document.body.textContent).not.toMatch(/possibly|probably|candidate|inferred|\(deleted\)/i)
  })
})
