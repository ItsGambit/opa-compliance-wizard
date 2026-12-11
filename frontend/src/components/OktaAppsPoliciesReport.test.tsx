import { fireEvent, screen, waitFor, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchEnvironments, fetchOktaAppsPolicies, fetchOktaLinks, fetchOktaPolicyDetail, searchOktaEntities, startOktaCapture } from '../api/client'
import { renderWithClient } from '../test/renderWithClient'
import type { OktaAppsPoliciesReport as Report, OktaLinks, OktaPolicyDetail } from '../types'
import { OktaAppsPoliciesReport } from './OktaAppsPoliciesReport'

vi.mock('../api/client', () => ({
  fetchEnvironments: vi.fn(), fetchOktaAppsPolicies: vi.fn(), fetchOktaLinks: vi.fn(), fetchOktaPolicyDetail: vi.fn(), searchOktaEntities: vi.fn(), startOktaCapture: vi.fn(),
}))
vi.mock('./Select', async () => ({ Select: (await import('../test/MockSelect')).MockSelect }))
vi.mock('../utils/export', async orig => ({ ...(await orig<typeof import('../utils/export')>()), exportSections: vi.fn(), downloadTextFile: vi.fn() }))

const policy = (over: Record<string, unknown> = {}) => ({
  id: 'p1', type: 'ACCESS_POLICY', category: 'app_sign_in', category_label: 'App sign-in policy', name: 'CRM sign-in', status: 'ACTIVE', priority: 1, system: false, description: null,
  created: null, last_updated: null, rule_count: 2, active_rule_count: 2, rules_state: 'read', mappings_state: 'read', apps: [{ id: 'a1', label: 'CRM', status: 'ACTIVE' }],
  groups: [{ id: 'g1', name: 'Staff', role: 'include', where: 'rule: Managed devices only' }], users: [], truncated: false,
  device_rules: [{ rule_id: 'r1', rule: 'Managed devices only', status: 'ACTIVE', registered: true, managed: true, assurance: [{ id: 'd1', name: 'Mac baseline', platform: 'MACOS' }], matching_devices: 1 }], ...over,
})

const report = (over: Partial<Report> = {}): Report => ({
  version: 1, state: 'ok', as_of: null, generated_at: '2026-12-09T10:00:00.000Z',
  snapshots: { okta_policies: { snapshot_id: 1, captured_at: '2026-12-09T09:00:00.000Z', status: 'ok', item_count: 5, unreadable: 0 } },
  summary: {
    apps: { total: 2, active: 2, without_policy: 1, with_direct_users: 1 },
    policies: { total: 3, rules: 5, by_category: { global_session: { policies: 1, active: 1, rules: 1 }, app_sign_in: { policies: 1, active: 1, rules: 2 }, account_management: { policies: 1, active: 1, rules: 2 } } },
    groups: { referenced: 2, named: 2, deleted: 1 }, devices: { total: 2, managed: 1, registered: 2, by_platform: { MACOS: 1, IOS: 1 } }, users: { known: 3 }, observations: { total: 2, high: 1 },
  },
  policies: [
    policy(),
    policy({ id: 'p0', type: 'OKTA_SIGN_ON', category: 'global_session', category_label: 'Global session policy', name: 'Global default', apps: [], device_rules: [], mappings_state: 'not_applicable',
      groups: [{ id: 'g2', name: 'Everyone', role: 'include', where: 'policy' }], rule_count: 1, active_rule_count: 1 }),
    policy({ id: 'p2', category: 'account_management', category_label: 'Okta account management policy', name: 'Okta Account Management Policy', apps: [], device_rules: [], mappings_state: 'not_supported_by_okta', groups: [] }),
  ] as never,
  apps: [
    { id: 'a1', name: 'salesforce', label: 'CRM', status: 'ACTIVE', sign_on_mode: 'SAML_2_0', created: null, last_updated: null, self_service: false, policy: { id: 'p1', name: 'CRM sign-in', category: 'app_sign_in', status: 'ACTIVE' },
      policy_id_unreadable: false, assignment_state: 'read', groups: [{ id: 'g1', name: 'Staff', type: 'OKTA_GROUP', members: 2, members_state: 'read' }], direct_users_count: 1, group_users_count: 2, assignments_truncated: false },
    { id: 'a2', name: 'bookmark', label: 'Orphan app', status: 'ACTIVE', sign_on_mode: 'BOOKMARK', created: null, last_updated: null, self_service: null, policy: null, policy_id_unreadable: false,
      assignment_state: 'read', groups: [], direct_users_count: 0, group_users_count: 0, assignments_truncated: false },
  ],
  groups: [
    { id: 'g1', name: 'Staff', missing: false, type: 'OKTA_GROUP', description: null, members_read: 2, members_state: 'read', truncated: false, apps: [{ id: 'a1', label: 'CRM' }], policies: [{ id: 'p1', name: 'CRM sign-in', category: 'app_sign_in', roles: ['include'] }] },
    { id: 'g3', name: 'g3 (deleted)', missing: true, type: null, description: null, members_read: null, members_state: null, truncated: false, apps: [], policies: [] },
  ],
  devices: [
    { id: 'd1', display_name: 'alex-mac', platform: 'MACOS', model: 'Mac', os_version: '26.1', status: 'ACTIVE', registered: true, managed: true, disk_encryption: null, secure_hardware_present: true, users: [{ id: 'u1', name: 'Alex Example', login: 'alex@example.com', management_status: 'MANAGED' }] },
    { id: 'd2', display_name: 'kim-phone', platform: 'IOS', model: null, os_version: null, status: 'ACTIVE', registered: true, managed: false, disk_encryption: null, secure_hardware_present: null, users: [] },
  ],
  observations: [
    { code: 'app_no_sign_in_policy', severity: 'high', title: 'Active app without a sign-in policy', detail: 'No app sign-in policy is linked to this app in the stored data.', entity: 'app', id: 'a2', label: 'Orphan app' },
    { code: 'app_direct_assignments', severity: 'info', title: 'Users assigned directly, not through a group', detail: '1 user(s) are assigned straight to the app.', entity: 'app', id: 'a1', label: 'CRM' },
  ],
  notes: ['Not offered by this org: device signal collection. This is normal, not an error.'], category_labels: { global_session: 'Global session policy', app_sign_in: 'App sign-in policy', account_management: 'Okta account management policy' },
  category_order: ['global_session', 'app_sign_in', 'account_management'], capture: { status: 'idle' }, ...over,
})

const links: OktaLinks = {
  entity: 'app', id: 'a1', item: { entity: 'app', id: 'a1', label: 'CRM', sub: 'SAML 2.0', status: 'ACTIVE' },
  sections: [
    { key: 'policy', title: 'Sign-in policy', total: 1, items: [{ entity: 'policy', id: 'p1', label: 'CRM sign-in', sub: 'App sign-in policy', status: 'ACTIVE' }] },
    { key: 'groups', title: 'Groups assigned', total: 1, items: [{ entity: 'group', id: 'g1', label: 'Staff', sub: 'Okta group' }], note: 'Members of the groups are assigned through them.' },
    { key: 'devices', title: 'Devices of the assigned users', total: 0, items: [] },
  ],
}

const detail = {
  ...policy(), settings: null, conditions: null,
  rules: [{ id: 'r1', name: 'Managed devices only', status: 'ACTIVE', priority: 1, system: false, network: 'ANYWHERE', summary: { access: 'ALLOW', factor: '2FA', reauthenticate_in: 'PT12H', session: null },
    who: { include_groups: ['Staff'], exclude_groups: ['Contractors'], include_users: [], exclude_users: [] }, conditions: null, actions: null }],
} as unknown as OktaPolicyDetail

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(fetchEnvironments).mockResolvedValue({ environments: [], active: 'dev' } as never)
  vi.mocked(fetchOktaAppsPolicies).mockResolvedValue(report())
  vi.mocked(fetchOktaLinks).mockResolvedValue(links)
  vi.mocked(fetchOktaPolicyDetail).mockResolvedValue(detail)
  vi.mocked(searchOktaEntities).mockResolvedValue({ results: [{ entity: 'user', id: 'u1', label: 'Alex Example', sub: 'alex@example.com' }] })
})

describe('OktaAppsPoliciesReport', () => {
  it('says what the evidence is, and that the links are not a simulation of Okta', async () => {
    renderWithClient(<OktaAppsPoliciesReport />)
    expect(await screen.findByText(/stores them as sealed snapshots/)).toBeTruthy()
    expect(screen.getByText(/not/, { selector: 'strong' })).toBeTruthy()
    expect(screen.getByText(/network zones, device state, risk and time are not evaluated/i)).toBeTruthy()
  })

  it('lists the policies by kind, including the account management policy that Okta does not map to an app', async () => {
    renderWithClient(<OktaAppsPoliciesReport />)
    expect(await screen.findByText('Okta Account Management Policy')).toBeTruthy()
    expect(screen.getByText("Every user's own account actions")).toBeTruthy()
    expect(screen.getByText('Global default')).toBeTruthy()
    expect(screen.getByText(/Managed devices only: registered \+ managed \+ assurance \(Mac baseline\) - 1 device/)).toBeTruthy()
    expect(screen.getByText('Groups: Everyone')).toBeTruthy()  // a global session policy applies to the groups it includes
  })

  it('5.65.0: each policy and app row links to its Change history, named for assistive technology', async () => {
    renderWithClient(<OktaAppsPoliciesReport />)
    const link = await screen.findByRole('link', { name: 'History of CRM sign-in' })
    expect(link.getAttribute('href')).toBe('#/reports/change_history?object=okta_policy:p1')
    // the name is an aria-label like the Links button's, not hidden text: an sr-only span inside a scrolling table escapes it and widens the page (390 px regression)
    expect(link.querySelector('.sr-only')).toBeNull()
    expect(link.textContent).toBe('History')
    expect(document.querySelector('[role="region"][aria-label$="scrolls sideways"]')!.className).toContain('relative')
  })

  it('shows the figures and the notes the capture left', async () => {
    renderWithClient(<OktaAppsPoliciesReport />)
    expect(await screen.findByText(/Not offered by this org: device signal collection/)).toBeTruthy()
    expect(screen.getByText('Apps without a sign-in policy')).toBeTruthy()
    expect(screen.getByText('1 no longer exist')).toBeTruthy()
  })

  it('shows an app with its sign-in policy, or says none is linked', async () => {
    renderWithClient(<OktaAppsPoliciesReport />)
    fireEvent.click(await screen.findByRole('tab', { name: /Apps/ }))
    expect(await screen.findByText('Orphan app')).toBeTruthy()
    expect(screen.getByText('None linked')).toBeTruthy()
    expect(screen.getByText('1 direct, 2 through groups')).toBeTruthy()
  })

  it('narrows the policy list by kind and by search text', async () => {
    renderWithClient(<OktaAppsPoliciesReport />)
    await screen.findByText('Global default')
    fireEvent.change(screen.getByLabelText('Kind of policy'), { target: { value: 'global_session' } })
    await waitFor(() => expect(screen.queryByText('CRM sign-in')).toBeNull())
    expect(screen.getByText('Global default')).toBeTruthy()
    fireEvent.change(screen.getByLabelText('Kind of policy'), { target: { value: '__all__' } })
    fireEvent.change(screen.getByLabelText('Search this list'), { target: { value: 'account management' } })
    await waitFor(() => expect(screen.queryByText('Global default')).toBeNull())
    expect(screen.getByText('Okta Account Management Policy')).toBeTruthy()
  })

  it('shows a deleted group as no longer in Okta, and the devices with their management status', async () => {
    renderWithClient(<OktaAppsPoliciesReport />)
    fireEvent.click(await screen.findByRole('tab', { name: /Groups/ }))
    expect(await screen.findByText(/no longer in Okta/)).toBeTruthy()
    fireEvent.click(screen.getByRole('tab', { name: /Devices/ }))
    expect(await screen.findByText('alex-mac')).toBeTruthy()
    const row = screen.getByText('kim-phone').closest('tr')!
    expect(within(row).getByText('No user')).toBeTruthy()
  })

  it('lists the review candidates as candidates, not findings, and opens the thing they are about', async () => {
    renderWithClient(<OktaAppsPoliciesReport />)
    fireEvent.click(await screen.findByRole('tab', { name: /Review/ }))
    expect(await screen.findByText(/candidates for review, not findings/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Show links for Orphan app' }))
    await waitFor(() => expect(fetchOktaLinks).toHaveBeenCalledWith('dev', 'app', 'a2', undefined))
  })

  it('follows a link from an app to its policy, and shows that policy\'s rules with who they name', async () => {
    renderWithClient(<OktaAppsPoliciesReport />)
    fireEvent.click(await screen.findByRole('tab', { name: /Apps/ }))
    fireEvent.click((await screen.findAllByRole('button', { name: 'Show links for CRM' }))[0])
    expect(await screen.findByText('Groups assigned')).toBeTruthy()
    expect(screen.getByText('Members of the groups are assigned through them.')).toBeTruthy()
    expect(screen.getByText('None in the stored data.')).toBeTruthy()  // the devices section is empty and says so
    vi.mocked(fetchOktaLinks).mockResolvedValue({ ...links, entity: 'policy', id: 'p1', item: { entity: 'policy', id: 'p1', label: 'CRM sign-in' } })
    fireEvent.click(screen.getByRole('button', { name: 'Open policy CRM sign-in' }))
    expect(await screen.findByText('Managed devices only')).toBeTruthy()
    expect(screen.getByText(/Groups: Staff; except groups Contractors/)).toBeTruthy()
    expect(screen.getByText(/ALLOW · 2FA · re-authenticate PT12H/)).toBeTruthy()
    expect(fetchOktaPolicyDetail).toHaveBeenCalledWith('dev', 'p1', undefined)
  })

  it('finds a user by name and shows what that user is linked to', async () => {
    renderWithClient(<OktaAppsPoliciesReport />)
    fireEvent.click(await screen.findByRole('tab', { name: /Links/ }))
    fireEvent.change(screen.getByPlaceholderText(/Find a user by name/), { target: { value: 'alex' } })
    fireEvent.click(await screen.findByRole('button', { name: 'Open user Alex Example' }))
    await waitFor(() => expect(fetchOktaLinks).toHaveBeenCalledWith('dev', 'user', 'u1', undefined))
  })

  it('says plainly when nothing has been captured, and offers to read Okta', async () => {
    vi.mocked(fetchOktaAppsPolicies).mockResolvedValue(report({ state: 'never_captured', message: 'Okta apps and policies have not been captured for this environment yet.' }))
    vi.mocked(startOktaCapture).mockResolvedValue({ started: true, already_running: false } as never)
    renderWithClient(<OktaAppsPoliciesReport />)
    expect(await screen.findByText(/have not been captured/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: /Read Okta now/ }))
    await waitFor(() => expect(startOktaCapture).toHaveBeenCalledWith('dev', 'okta_apps_policies'))
  })

  it('shows a refusal as an alert, not as an empty list', async () => {
    vi.mocked(fetchOktaAppsPolicies).mockResolvedValue(report({ state: 'refused', message: 'Your Okta token cannot read policies; this report needs a token whose admin can view policies and applications.' }))
    renderWithClient(<OktaAppsPoliciesReport />)
    expect((await screen.findByRole('alert')).textContent).toMatch(/cannot read policies/)
  })

  it('passes the chosen date to the report so an earlier snapshot can be read', async () => {
    renderWithClient(<OktaAppsPoliciesReport />)
    await screen.findByText('Global default')
    fireEvent.change(screen.getByLabelText('As of'), { target: { value: '2026-11-01' } })
    await waitFor(() => expect(fetchOktaAppsPolicies).toHaveBeenCalledWith('dev', '2026-11-01'))
  })

  it('says when the capture is turned off, keeps showing what is stored, and does not offer to read Okta', async () => {
    vi.mocked(fetchOktaAppsPolicies).mockResolvedValue(report({ capture_enabled: false }))
    renderWithClient(<OktaAppsPoliciesReport />)
    expect(await screen.findByText(/turned off for this environment, so nothing new is captured/)).toBeTruthy()
    expect(screen.getByText(/tick "Okta apps, policies and groups capture"/)).toBeTruthy()
    expect(screen.getByText('Global default')).toBeTruthy()
    expect((screen.getByRole('button', { name: /Read Okta now/ }) as HTMLButtonElement).disabled).toBe(true)
  })

  it('shows when each part was captured, so a link across parts is read with its times', async () => {
    vi.mocked(fetchOktaAppsPolicies).mockResolvedValue(report({ snapshots: {
      okta_policies: { snapshot_id: 1, captured_at: '2026-12-01T09:00:00.000Z', status: 'ok', item_count: 5, unreadable: 0 },
      okta_devices: { snapshot_id: 4, captured_at: '2026-12-08T09:00:00.000Z', status: 'ok', item_count: 2, unreadable: 0 },
    }, notes: ['The parts of this page were captured at different times: policies 2026-12-01 09:00 UTC, devices 2026-12-08 09:00 UTC.'] }))
    renderWithClient(<OktaAppsPoliciesReport />)
    const strip = await screen.findByLabelText('When each part was captured')
    expect(strip.textContent).toMatch(/Policies .*·.* Devices /)
    expect(screen.getByText(/captured at different times/)).toBeTruthy()
  })

  it('marks assignments that are not named, and plain words for the sign-on mode and group type', async () => {
    const r = report()
    r.apps[0] = { ...r.apps[0], sign_on_label: 'SAML 2.0', direct_users_count: 1000, direct_users_without_names: 900, group_users_count: 3, assignments_truncated: true }
    r.groups[0] = { ...r.groups[0], type_label: 'Okta group' }
    vi.mocked(fetchOktaAppsPolicies).mockResolvedValue(r)
    renderWithClient(<OktaAppsPoliciesReport />)
    fireEvent.click(await screen.findByRole('tab', { name: /Apps/ }))
    expect(await screen.findByText(/1000 direct \(900 more not shown by name\), 3\+ through groups/)).toBeTruthy()
    expect(screen.getByText(/salesforce · SAML 2.0/)).toBeTruthy()
    fireEvent.click(screen.getByRole('tab', { name: /Groups/ }))
    expect(await screen.findByText(/Okta group/)).toBeTruthy()
  })

  it('shows managed as unknown for a device with no associated user, and says when the device list was cut', async () => {
    const r = report({ devices_truncated: true })
    r.devices[1] = { ...r.devices[1], users_total: 0 }
    vi.mocked(fetchOktaAppsPolicies).mockResolvedValue(r)
    renderWithClient(<OktaAppsPoliciesReport />)
    fireEvent.click(await screen.findByRole('tab', { name: /Devices/ }))
    const row = (await screen.findByText('kim-phone')).closest('tr')!
    expect(within(row).getAllByText('—').length).toBeGreaterThan(0)
    expect(screen.getByText(/first 2 of 2 devices|first 2 of/)).toBeTruthy()
  })

  it('moves focus to the item heading when a Links button is pressed, and back to the search box on Clear', async () => {
    renderWithClient(<OktaAppsPoliciesReport />)
    fireEvent.click(await screen.findByRole('tab', { name: /Apps/ }))
    fireEvent.click((await screen.findAllByRole('button', { name: 'Show links for CRM' }))[0])
    const heading = await screen.findByRole('heading', { level: 2, name: /App:\s*CRM/ })
    await waitFor(() => expect(document.activeElement).toBe(heading))
    expect(heading.getAttribute('tabindex')).toBe('-1')
    // following a link item moves focus to the new item's heading too
    vi.mocked(fetchOktaLinks).mockResolvedValue({ ...links, entity: 'policy', id: 'p1', item: { entity: 'policy', id: 'p1', label: 'CRM sign-in' } })
    fireEvent.click(screen.getByRole('button', { name: 'Open policy CRM sign-in' }))
    const next = await screen.findByRole('heading', { level: 2, name: /Policy:\s*CRM sign-in/ })
    await waitFor(() => expect(document.activeElement).toBe(next))
    fireEvent.click(screen.getByRole('button', { name: 'Clear' }))
    await waitFor(() => expect(document.activeElement).toBe(screen.getByPlaceholderText(/Find a /)))
  })

  it('has no result count on the Links tab, and searches once the person pauses', async () => {
    vi.useFakeTimers({ shouldAdvanceTime: true })
    try {
      renderWithClient(<OktaAppsPoliciesReport />)
      const tab = await screen.findByRole('tab', { name: 'Links' })
      expect(tab.textContent).toBe('Links')
      fireEvent.click(tab)
      const box = screen.getByPlaceholderText(/Find a user by name/)
      fireEvent.change(box, { target: { value: 'al' } })
      fireEvent.change(box, { target: { value: 'ale' } })
      fireEvent.change(box, { target: { value: 'alex' } })
      expect(searchOktaEntities).not.toHaveBeenCalled()
      await vi.advanceTimersByTimeAsync(300)
      await waitFor(() => expect(searchOktaEntities).toHaveBeenCalledTimes(1))
      expect(searchOktaEntities).toHaveBeenCalledWith('dev', 'user', 'alex', undefined)
      expect((await screen.findAllByRole('status')).some(n => /1 result/.test(n.textContent ?? ''))).toBe(true)
    } finally {
      vi.useRealTimers()
    }
  })

  it('does not take focus from the tab list when the Links tab is reached with the arrow keys', async () => {
    renderWithClient(<OktaAppsPoliciesReport />)
    fireEvent.click(await screen.findByRole('tab', { name: /Apps/ }))
    fireEvent.click((await screen.findAllByRole('button', { name: 'Show links for CRM' }))[0])
    await screen.findByRole('heading', { level: 2, name: /App:\s*CRM/ })
    fireEvent.click(screen.getByRole('tab', { name: /Policies/ }))
    const links = screen.getByRole('tab', { name: 'Links' })
    links.focus()
    fireEvent.keyDown(screen.getByRole('tab', { name: /Policies/ }), { key: 'End' })
    await screen.findByRole('heading', { level: 2, name: /App:\s*CRM/ })
    expect(document.activeElement).toBe(screen.getByRole('tab', { name: 'Links' }))
  })

  it('says when Okta was last read, and keeps the device-limit note when a search finds nothing', async () => {
    const r = report({ devices_truncated: true, last_read: '2026-12-09T09:00:00.000Z' })
    vi.mocked(fetchOktaAppsPolicies).mockResolvedValue(r)
    renderWithClient(<OktaAppsPoliciesReport />)
    expect((await screen.findByLabelText('When each part was captured')).textContent).toMatch(/Okta last read/)
    fireEvent.click(screen.getByRole('tab', { name: /Devices/ }))
    fireEvent.change(await screen.findByLabelText('Search this list'), { target: { value: 'nothing-like-this' } })
    expect(await screen.findByText(/No device in the first rows matches/)).toBeTruthy()
    expect(screen.getByText(/carries the first 2 of/)).toBeTruthy()
  })

  it('lists every group, says which have no members read, and keeps the wording about all groups', async () => {
    const r = report()
    r.groups.push({ id: 'g9', name: 'Unreferenced group', missing: false, type: 'OKTA_GROUP', description: null, members_read: 0, members_state: 'not_read', named: false, truncated: false, apps: [], policies: [] })
    vi.mocked(fetchOktaAppsPolicies).mockResolvedValue(r)
    renderWithClient(<OktaAppsPoliciesReport />)
    fireEvent.click(await screen.findByRole('tab', { name: /Groups/ }))
    expect(await screen.findByText(/Every group in the org/)).toBeTruthy()
    const row = (await screen.findByText('Unreferenced group')).closest('tr')!
    expect(within(row).getByText('not read')).toBeTruthy()
  })

  it('writes "not read" in the Groups export for a group whose members were not read, never 0, and marks named groups', async () => {
    const { exportSections } = await import('../utils/export')
    const r = report({ groups_listing_failed: true })
    r.groups.push({ id: 'g9', name: 'Unreferenced group', missing: false, type: 'OKTA_GROUP', description: null, members_read: 0, members_state: 'not_read', named: false, truncated: false, apps: [], policies: [] })
    r.groups[0] = { ...r.groups[0], named: true }
    vi.mocked(fetchOktaAppsPolicies).mockResolvedValue(r)
    renderWithClient(<OktaAppsPoliciesReport />)
    fireEvent.click(await screen.findByRole('tab', { name: /Groups/ }))
    expect(await screen.findByText(/Only the groups an app or policy names could be listed/)).toBeTruthy()
    expect(screen.getAllByText(/named by an app or policy/).length).toBeGreaterThan(0)
    fireEvent.click(screen.getAllByTitle(/Export as CSV/i)[0])
    const sections = vi.mocked(exportSections).mock.calls.at(-1)?.[0] as { title: string; rows: Record<string, string>[] }[] | undefined
    const groups = sections?.find(x => x.title === 'Groups')
    expect(groups?.rows.find(x => x.Group === 'Unreferenced group')?.Members).toBe('not read')
  })
})
