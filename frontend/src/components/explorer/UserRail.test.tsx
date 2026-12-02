import { useState } from 'react'
import { fireEvent, render, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import type { AccessModel } from '../../types'
import { UserRail } from './UserRail'

const user = (id: string, name: string, extra: Record<string, unknown> = {}) => ({ id, name, user_type: 'human', status: 'ACTIVE', groups: [], details: { email: `${name}@example.com`, full_name: name }, ...extra })
const users = [user('u1', 'Avery Example'), user('u2', 'Blake Example'), user('u3', 'Casey Example', { groups_error: true }), user('u4', 'svc-reporting', { user_type: 'service', details: {} })] as unknown as AccessModel['users']

describe('UserRail (the Users view list, P4)', () => {
  it('lists people with their e-mail, a service user as such, and says in words when groups could not be read', () => {
    render(<UserRail users={users} onSelect={vi.fn()} />)
    expect(screen.getAllByRole('option')).toHaveLength(4)
    expect(screen.getByText('Avery Example@example.com')).toBeTruthy()
    expect(screen.getByText('service user · API key')).toBeTruthy()
    expect(screen.getByText('Groups could not be read')).toBeTruthy()
    expect(screen.getByPlaceholderText('Search 4 users')).toBeTruthy()
  })

  it('searching narrows the list by name or e-mail and says when nothing matches', () => {
    render(<UserRail users={users} onSelect={vi.fn()} />)
    fireEvent.change(screen.getByLabelText('Search users'), { target: { value: 'casey' } })
    expect(screen.getAllByRole('option').map(o => o.textContent)).toEqual([expect.stringContaining('Casey Example')])
    fireEvent.change(screen.getByLabelText('Search users'), { target: { value: 'zzzzqq' } })
    expect(screen.queryAllByRole('option')).toHaveLength(0)
    expect(screen.getByRole('status').textContent).toMatch(/No user matches/)
  })

  it('is one tab stop; arrows, Home and End move, Enter and Space pick; the picked person is aria-selected', () => {
    const onSelect = vi.fn()
    const { rerender } = render(<UserRail users={users} onSelect={onSelect} />)
    const list = screen.getByRole('listbox', { name: 'Users' })
    const opts = screen.getAllByRole('option')
    expect(opts.filter(o => o.tabIndex === 0)).toHaveLength(1)
    opts[0].focus()
    fireEvent.keyDown(list, { key: 'ArrowDown' })
    expect(document.activeElement).toBe(opts[1])
    fireEvent.keyDown(list, { key: 'End' })
    expect(document.activeElement).toBe(opts[3])
    fireEvent.keyDown(list, { key: 'ArrowDown' })  // stays on the last
    expect(document.activeElement).toBe(opts[3])
    fireEvent.keyDown(list, { key: 'Home' })
    expect(document.activeElement).toBe(opts[0])
    fireEvent.keyDown(list, { key: 'ArrowDown' })
    fireEvent.keyDown(list, { key: 'Enter' })
    expect(onSelect).toHaveBeenLastCalledWith('u2')
    fireEvent.keyDown(list, { key: ' ' })
    expect(onSelect).toHaveBeenCalledTimes(2)
    rerender(<UserRail users={users} selectedId="u2" onSelect={onSelect} />)
    expect(screen.getAllByRole('option').map(o => o.getAttribute('aria-selected'))).toEqual(['false', 'true', 'false', 'false'])
    expect(screen.getAllByRole('option').find(o => o.tabIndex === 0)).toBe(screen.getAllByRole('option')[1])  // the tab stop follows the selection
  })

  it('shows at most 50 people and says how many more there are', () => {
    const many = Array.from({ length: 80 }, (_, i) => user(`u${i}`, `Person ${i}`)) as unknown as AccessModel['users']
    render(<UserRail users={many} onSelect={vi.fn()} />)
    expect(screen.getAllByRole('option')).toHaveLength(50)
    expect(screen.getByText(/… 30 more: search to narrow the list/)).toBeTruthy()
  })
})


describe('UserRail status chips (5.57.0)', () => {
  beforeEach(() => localStorage.clear())
  const flags = { u1: null, u2: 'inactive', u3: null, u4: null } as const
  const privilegedIds = new Set(['u1', 'u2'])
  function Harness({ initial = [] as string[], withOkta = true }) {
    const [st, setSt] = useState(initial)
    return <UserRail users={users} flags={withOkta ? flags : undefined} privilegedIds={privilegedIds} statuses={st} onStatusesChange={setSt} onSelect={vi.fn()} />
  }
  const names = () => screen.getAllByRole('option').map(o => o.textContent)

  it('shows Privileged, Okta inactive and Service accounts with their counts as toggle buttons, and narrows the list', () => {
    render(<Harness />)
    const group = screen.getByRole('group', { name: 'Status' })
    const chips = Array.from(group.querySelectorAll('button'))
    expect(chips.map(c => c.textContent)).toEqual(['Privileged 2', 'Okta inactive 1', 'Service accounts 1'])
    expect(chips.map(c => c.getAttribute('aria-pressed'))).toEqual(['false', 'false', 'false'])
    expect(screen.getByRole('status').textContent).toBe('4 users')
    fireEvent.click(chips[0])
    expect(chips[0].getAttribute('aria-pressed')).toBe('true')
    expect(names()).toHaveLength(2)
    expect(screen.getByRole('status').textContent).toBe('2 of 4 users')
    fireEvent.click(chips[1])                                        // both must hold
    expect(names()).toEqual([expect.stringContaining('Blake Example')])
    fireEvent.click(chips[2])                                        // no service account is privileged and Okta-inactive
    expect(screen.queryAllByRole('option')).toHaveLength(0)
    expect(screen.getByText('No user has all of these statuses.')).toBeTruthy()
    fireEvent.click(chips[2]); fireEvent.click(chips[1]); fireEvent.click(chips[0])
    expect(names()).toHaveLength(4)
  })

  it('a status from the URL narrows on load; the Okta chip is absent, and its status ignored, until a lookup exists', () => {
    render(<Harness initial={['okta_inactive', 'service']} withOkta={false} />)
    expect(Array.from(screen.getByRole('group', { name: 'Status' }).querySelectorAll('button')).map(c => c.textContent)).toEqual(['Privileged 2', 'Service accounts 1'])
    expect(names()).toEqual([expect.stringContaining('svc-reporting')])
  })

  it('works from the keyboard: Space and Enter press a chip', () => {
    render(<Harness />)
    const chip = screen.getByRole('button', { name: /^Service accounts/ })
    chip.focus()
    expect(document.activeElement).toBe(chip)
    fireEvent.click(chip)                                            // the browser turns Enter and Space on a button into this click
    expect(chip.getAttribute('aria-pressed')).toBe('true')
  })

  it('saves the chips as a named view that outlives a remount, applies it, and keeps no names or search text', () => {
    const first = render(<Harness />)
    fireEvent.click(screen.getByRole('button', { name: /^Privileged/ }))
    fireEvent.change(screen.getByLabelText('Search users'), { target: { value: 'avery' } })
    fireEvent.click(screen.getByRole('button', { name: /Save view/ }))
    fireEvent.change(screen.getByLabelText(/^Name/), { target: { value: 'Admins' } })
    fireEvent.click(screen.getByRole('button', { name: 'Save view' }))
    const stored = localStorage.getItem('ocw-views') as string
    expect(JSON.parse(stored).views).toEqual([{ page: 'users', name: 'Admins', query: 'status=privileged' }])
    expect(stored).not.toMatch(/avery|Avery/)
    first.unmount()
    render(<Harness />)
    expect(names()).toHaveLength(4)
    fireEvent.click(screen.getByRole('button', { name: 'Admins' }))
    expect(screen.getByRole('button', { name: /^Privileged/ }).getAttribute('aria-pressed')).toBe('true')
    expect(names()).toHaveLength(2)
  })
})
