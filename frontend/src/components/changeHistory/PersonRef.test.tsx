import { render, screen, within } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import type { HistoryDiffPart, HistoryPerson } from '../../types/changeHistory'
import { DiffGrid } from './DiffGrid'
import { formatDateOnly } from '../../utils/format'
import { LOOK_UP, notStored, personText } from './PersonRef'

const D = (iso: string) => formatDateOnly(iso)
const GONE_NOTE = `Not in Okta on ${D('2026-12-08T06:00:00.000Z')} (last seen ${D('2026-12-02T06:00:00.000Z')}). Details from ${D('2026-12-02T06:00:00.000Z')}.`

const KIM = '00uKIMKIMKIMKIMKIM01', OLD = '00uOLDOLDOLDOLDOLD02', GONE = '00uGONEGONEGONEGON03', UNKNOWN = '00uUNKNOWNUNKNOWN005', STAFF = '00gSTAFFSTAFFSTAFFS01'

const people: Record<string, HistoryPerson> = {
  [KIM]: { kind: 'user', label: 'Kim Lee (kim@example.com)', name: 'Kim Lee', login: 'kim@example.com', missing: false, okta_status: 'ACTIVE' },
  [OLD]: { kind: 'user', label: 'Old Hand (old@example.com)', name: 'Old Hand', login: 'old@example.com', missing: false, okta_status: 'DEPROVISIONED', details_as_of: '2026-12-10T06:00:00.000Z' },
  [GONE]: { kind: 'user', label: 'Gone Away (gone@example.com)', name: 'Gone Away', login: 'gone@example.com', missing: true, missing_since: '2026-12-08T06:00:00.000Z', details_as_of: '2026-12-02T06:00:00.000Z' },
  [STAFF]: { kind: 'group', label: 'Staff', name: 'Staff', login: null, missing: false, later_than_version: true, as_of: '2026-12-20T06:00:00.000Z' },
}

function part(ops: HistoryDiffPart['ops']): HistoryDiffPart {
  return { part: 'main', before: null, after: null, ops, unknown: [], truncated: false, error: null, people }
}

describe('names for Okta ids in a diff (5.69.0)', () => {
  it('shows name, login and id for a user, the group name for a group, and says when an id has no stored name', () => {
    render(<DiffGrid beforeLabel="v1" afterLabel="v2" inline={false}
      parts={[part([{ section: 'direct_users', op: 'added', id: KIM, before: null, after: 'ACTIVE' }, { section: 'groups', op: 'added', id: STAFF, before: null, after: 1 },
        { section: 'direct_users', op: 'added', id: UNKNOWN, before: null, after: 'ACTIVE' }] as HistoryDiffPart['ops'])]} />)
    const kim = screen.getByRole('group', { name: /Kim Lee \(kim@example.com\)/ })
    expect(within(kim).getByText('Kim Lee (kim@example.com)')).toBeTruthy()
    expect(within(kim).getByText(KIM)).toBeTruthy()
    const staff = screen.getByRole('group', { name: /^Group Staff/ })
    expect(within(staff).getByText(/Name as of/)).toBeTruthy()
    const unknown = screen.getByRole('group', { name: new RegExp(`${notStored(UNKNOWN)}. ${UNKNOWN}`) })
    expect(within(unknown).getByText(notStored(UNKNOWN))).toBeTruthy()
    expect(within(unknown).getByText(UNKNOWN)).toBeTruthy()
  })

  it('shows a deactivated and a deleted user with their details and the notation, never a bare id', () => {
    render(<DiffGrid beforeLabel="v1" afterLabel="v2" inline={false}
      parts={[part([{ section: 'direct_users', op: 'removed', id: OLD, before: 'ACTIVE', after: null }, { section: 'direct_users', op: 'removed', id: GONE, before: 'ACTIVE', after: null }] as HistoryDiffPart['ops'])]} />)
    expect(screen.getByText('Old Hand (old@example.com)')).toBeTruthy()
    expect(screen.getByText(`Deactivated in Okta (as of ${D('2026-12-10T06:00:00.000Z')}).`)).toBeTruthy()
    expect(screen.getByText('Gone Away (gone@example.com)')).toBeTruthy()
    expect(screen.getByText(GONE_NOTE)).toBeTruthy()
    expect(screen.queryByText(notStored(UNKNOWN))).toBeNull()
    expect(screen.getByText('Deactivated')).toBeTruthy()
    expect(screen.getByText('Not in Okta')).toBeTruthy()
  })

  it('names the users inside a rule condition and keeps the raw JSON exactly as stored', () => {
    const cond = { people: { users: { include: [KIM, UNKNOWN], exclude: [] } } }
    render(<DiffGrid beforeLabel="v1" afterLabel="v2" inline={false}
      parts={[part([{ section: 'rules', op: 'added', id: 'r1', name: 'Staff', position: 1, before: null, after: { status: 'ACTIVE', conditions: cond } }] as HistoryDiffPart['ops'])]} />)
    expect(screen.getByText('Kim Lee (kim@example.com)')).toBeTruthy()
    expect(screen.getByText(notStored(UNKNOWN))).toBeTruthy()
    expect(screen.getByText(LOOK_UP)).toBeTruthy()
    const raw = screen.getAllByText(/"people"/, { selector: 'pre' })[0]
    expect(raw.textContent).toContain(KIM)
    expect(raw.textContent).not.toContain('Kim Lee')
  })

  it('leaves text that only contains an id-like run alone, and escapes everything', () => {
    render(<DiffGrid beforeLabel="v1" afterLabel="v2" inline={false}
      parts={[part([{ section: 'core', field: 'description', op: 'changed', before: 'x00uKIMKIMKIMKIMKIM01y', after: '<img src=x onerror=alert(1)> ' + KIM } as HistoryDiffPart['ops'][number]])]} />)
    expect(screen.getByText('x00uKIMKIMKIMKIMKIM01y')).toBeTruthy()
    expect(document.querySelector('img')).toBeNull()
    expect(screen.getByText('Kim Lee (kim@example.com)')).toBeTruthy()
  })

  it('personText is what a screen reader hears: the name, the id, then the note', () => {
    expect(personText(GONE, people[GONE])).toBe(`Gone Away (gone@example.com). Not in Okta. ${GONE}. ${GONE_NOTE}`)
    expect(personText(UNKNOWN, undefined)).toBe(`User not in OCW's stored data. ${UNKNOWN}. ${LOOK_UP}`)
  })

  it('handles a diff with hundreds of ids without losing any row', () => {
    const many = Array.from({ length: 300 }, (_, i) => ({ section: 'direct_users', op: 'added', id: `00u${String(i).padStart(17, '0')}`, before: null, after: 'ACTIVE' }))
    render(<DiffGrid beforeLabel="v1" afterLabel="v2" inline={false} parts={[part(many as HistoryDiffPart['ops'])]} />)
    expect(screen.getAllByText(/^User not in OCW's stored data$/).length).toBe(300)
  })
})
