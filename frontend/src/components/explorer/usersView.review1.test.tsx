/** 5.70.0 review round 1: the Users view against the approved boards (H3, H4, H6, H7, M2, M3, M5, M14) with a resource that has several ways in. */
import { fireEvent, screen, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { useAddons, useLiveAccessCheck, useUserResourceAccess } from '../../api/hooks'
import { notNamed, policy, resolved, rule } from '../../test/accessFixtures'
import { renderWithClient } from '../../test/renderWithClient'
import type { AccessModel, ResolvedRow } from '../../types'
import { setRuleModel } from '../../utils/ruleResources'
import { UsersTab } from '../UsersTab'

vi.mock('../../api/hooks', () => ({ useEnvironments: vi.fn(() => ({ data: undefined })), useUserResourceAccess: vi.fn(), useAddons: vi.fn(), useLiveAccessCheck: vi.fn(() => ({ mutate: vi.fn(), isPending: false })) }))
vi.mock('../ExportButtons', () => ({ ExportButtons: ({ filenameBase }: { filenameBase: string }) => <div>export {filenameBase}</div> }))

const G1 = { id: 'g1', name: 'Example-All-Users' }
const G2 = { id: 'g2', name: 'Example-Linux-Admins' }
const mfa = (s: number) => ({ condition_type: 'mfa', condition_value: { re_auth_frequency_in_seconds: s } })
const GATEWAY = { condition_type: 'gateway', condition_value: { session_recording: true } }
const srv = (id: string, name: string) => resolved(id, name, 'individual_server') as ResolvedRow
const labelRef = ({ kind: 'server_set' as const, set_id: 'one', labels_matched: [['env', 'prod']] as string[][], label_scope: 'team' as const, matched_by: 'label', via_selector: 'Servers labeled env=prod' }) as never

function model(): AccessModel {
  const m = {
    servers: [{ id: 's3', hostname: 'host-three', os: 'x', os_type: 'linux', project_id: 'p1', project_name: 'Example Project', resource_group_id: 'rg2' }, { id: 's4', hostname: 'host-four', os: 'x', os_type: 'linux', project_id: 'p1', project_name: 'Example Project', resource_group_id: 'rg2' }],
    server_sets: { one: ['s3', 's4'] },
    resource_groups: [], projects: [], groups: [], relationships: [], assignments: [],
    users: [{ id: 'u1', name: 'admin@example.test', status: 'ACTIVE', user_type: 'human', details: { email: 'admin@example.test', full_name: 'Example Admin' }, groups: [G1, G2] }],
    policies: [
      policy('p1', 'Label policy', [G1], [rule('By label', 'Servers', [labelRef, notNamed('Servers labelled tier = gold')], { conditions: [mfa(3600)] })], { resource_group: { id: 'rg2', name: 'Second Group' } }),
      policy('p2', 'Break-glass servers', [G1], [rule('Emergency', 'Servers', [srv('s3', 'host-three')], { conditions: [mfa(1800), GATEWAY] })]),
      policy('p4', 'Secrets policy', [G1], [rule('Secrets', 'Secrets', [resolved('k1', 'a-secret', 'secret') as ResolvedRow], { conditions: [mfa(3600)] })]),
      policy('p5', 'Only retired', [G1], [rule('Gone', 'Servers', [srv('s9', 'host-nine')])], { active: false }),
      policy('p3', 'Retired policy', [G1], [rule('Old', 'Servers', [srv('s3', 'host-three')])], { active: false }),
    ],
  } as unknown as AccessModel
  setRuleModel(m)
  return m
}

beforeEach(() => {
  vi.clearAllMocks()
  vi.mocked(useUserResourceAccess).mockReturnValue({ data: { results: {}, live: false }, isError: false, error: null, refetch: vi.fn(), isFetching: false, dataUpdatedAt: 0 } as never)
  vi.mocked(useAddons).mockReturnValue({ data: { addons: { 'folder-builder': { active: false } } } } as never)
  vi.mocked(useLiveAccessCheck).mockReturnValue({ mutate: vi.fn(), isPending: false } as never)
})

function open() {
  renderWithClient(<UsersTab model={model()} onUserGroupRemoved={vi.fn()} builtAt="2026-12-16T10:00:00Z" />)
  fireEvent.click(screen.getAllByRole('option')[0])
}

describe('a resource with several ways in (H7)', () => {
  it('shows the ways in as chains, the label-rule sentence, an inactive way, "Varies by way in" and the common condition', () => {
    open()
    fireEvent.click(screen.getByRole('button', { name: /^host-three/ }))
    const insp = screen.getByRole('complementary', { name: 'Details' })
    expect(within(insp).getByRole('heading', { name: 'Ways in (3)' })).toBeTruthy()
    expect(within(insp).getAllByText(/This rule matches by label across every enrolled server in the team, not only this policy's resource group\./)).toHaveLength(1)
    expect(within(insp).getByText('Not in effect')).toBeTruthy()
    expect(within(insp).getByText('Varies by way in')).toBeTruthy()
    expect(within(insp).getByText(/^On every way in: MFA · every 30–60 min$/)).toBeTruthy()
    // amber is for risk: the inactive way is not amber
    expect(insp.querySelector('.text-warn')).toBeNull()
  })
})

describe('the list (H3, H4, H14)', () => {
  it('is two lines on a grid: the name button holds only the name, and last used, verbs and conditions are cells of the row', () => {
    open()
    const button = screen.getByRole('button', { name: /^host-three/ })
    const row = button.closest('.xp-row') as HTMLElement
    expect(button.textContent).toContain('host-three')
    expect(button.textContent).not.toMatch(/View|MFA|Not used/)   // the verbs, last used and conditions are not inside the name button
    expect(button.querySelector('.xp-meta, .xp-used, .xp-cond')).toBeNull()
    expect(row.querySelector('.xp-cond')).toBeTruthy()
    expect(button.getAttribute('aria-current')).toBeNull()
  })

  it('says the group once in the caption when every named row shares it, and keeps it on a Not-named row', () => {
    open()
    expect(screen.getByText(/^All 3 named: via Example-All-Users/)).toBeTruthy()
    const row = (n: RegExp) => screen.getByRole('button', { name: n }).closest('.xp-row') as HTMLElement
    expect(row(/^host-four/).textContent).not.toContain('Example-All-Users')
    const nn = row(/^Not named\s*Servers labelled tier = gold/)
    expect(nn.querySelector('.xp-via')?.textContent).toContain('Example-All-Users')
  })

  it('gives a Not-named row its conditions button, so the "No MFA or approval" count and the rows agree', () => {
    open()
    const nn = screen.getByRole('button', { name: /^Not named\s*Servers labelled tier = gold/ }).closest('.xp-row') as HTMLElement
    expect(nn.querySelector('.xp-cond')).toBeTruthy()
  })

  it('writes the section count as "n named · m not named" and has a visible "Needs a look" label and tab counts', () => {
    open()
    expect(screen.getByRole('heading', { name: /Servers/ }).textContent).toContain('3 named · 1 not named')
    expect(screen.getByText('Needs a look')).toBeTruthy()
    expect(screen.getByRole('tab', { name: /^Access by resource\s*4 named/ })).toBeTruthy()
    expect(screen.getByRole('tab', { name: /^Policies\s*5 · 3 in effect/ })).toBeTruthy()
  })

  it('has one scan line, not two: the strip does not draw the scan when the page above says it', () => {
    open()
    const strip = screen.getByTestId('freshness-strip')
    expect(strip.textContent).not.toMatch(/Access from the OPA scan/)
  })
})

describe('review round 2', () => {
  it('R1-N4: a row that only an inactive policy gives carries the neutral words "Not in effect", not only hatching', () => {
    open()
    const row = screen.getByRole('button', { name: /^host-nine/ }).closest('.xp-row') as HTMLElement
    expect(row.dataset.hatched).toBe('true')
    expect(within(row).getByText('Not in effect')).toBeTruthy()
  })

  it('M12: "Varies by way in" and the risk chip say what they mean in visible text linked to the chip, and the conditions are not repeated as chips', () => {
    open()
    fireEvent.click(screen.getByRole('button', { name: /^host-three/ }))
    const insp = screen.getByRole('complementary', { name: 'Details' })
    const chip = within(insp).getByText('Varies by way in')
    const why = document.getElementById(chip.getAttribute('aria-describedby') ?? '')
    expect(why?.textContent).toMatch(/do not all list the same conditions/)
    expect(within(insp).queryByText('MFA · every 30–60 min')).toBeNull()
  })

  it('L9: the Clear button is not inside the live status line', () => {
    open()
    fireEvent.click(screen.getByRole('button', { name: /^Not named \d/ }))
    const clear = screen.getByRole('button', { name: 'Clear' })
    expect(clear.closest('[role="status"]')).toBeNull()
  })
})

describe('review round 3', () => {
  it('R2-M1: project/group and the conditions share one line element, so a row is two or three lines, not four', () => {
    open()
    const row = screen.getByRole('button', { name: /^host-three/ }).closest('.xp-row') as HTMLElement
    const line = row.querySelector('.xp-line2') as HTMLElement
    expect(line.querySelector('.xp-meta')).toBeTruthy()
    expect(line.querySelector('.xp-cond')).toBeTruthy()
  })

  it('R2-L1: the collapsed summary joins its parts with a separator and says not named in lower case', () => {
    open()
    fireEvent.click(screen.getAllByRole('button').find(b => b.getAttribute('aria-expanded') === 'true' && /^Servers/.test(b.textContent ?? '')) as HTMLElement)
    const summary = document.querySelector('.xp-section-summary') as HTMLElement
    expect(summary.textContent).toMatch(/Not tracked · 1 not named/)   // lower-case, same as the header; the amber chip gets the same ' · ' (seen in the boards)
  })

  it('R2-L6: the Policies table scroll region can take the keyboard and has a name', () => {
    open()
    fireEvent.click(screen.getByRole('tab', { name: /^Policies/ }))
    const region = screen.getByRole('region', { name: /Policies table/ })
    expect(region.getAttribute('tabindex')).toBe('0')
  })
})

describe('the strip and the details (H5, H6, M2)', () => {
  it('says the activity in the agreed sentence and keeps the detail under "Sources and times"', () => {
    vi.mocked(useUserResourceAccess).mockReturnValue({ data: { results: { k1: { resource_kind: 'secret', supported: true, complete: true, source: 'archive', live_checked: false, uses: 12, events: [], last_synced_at: '2026-12-15T10:00:00Z', coverage_from: '2026-06-20T00:00:00.000Z', event_types: ['pam.secret.reveal'], window_days: 120 } }, live: false }, isError: false, error: null, refetch: vi.fn(), isFetching: false, dataUpdatedAt: 0 } as never)
    open()
    expect(screen.getByText(/^Activity read to .*\. From the archive; newer activity is not included\./)).toBeTruthy()
    expect(screen.getByText('Sources and times')).toBeTruthy()
  })

  it('shows About as a table (Person, Kind, Project, Status) with the status in words', () => {
    open()
    fireEvent.click(screen.getByRole('button', { name: /^host-three/ }))
    const insp = screen.getByRole('complementary', { name: 'Details' })
    for (const term of ['Person', 'Kind', 'Project', 'Status']) expect(within(insp).getAllByText(term).some(el => el.tagName === 'DT')).toBe(true)
    expect(within(insp).getByText('In effect')).toBeTruthy()
  })

  it('says what a Not-named row needs once, not twice', () => {
    open()
    fireEvent.click(screen.getByRole('button', { name: /^Not named\s*Servers labelled tier = gold/ }))
    const insp = screen.getByRole('complementary', { name: 'Details' })
    expect(within(insp).getAllByText(/^Next: check this rule's reach in OPA/)).toHaveLength(1)
  })
})
