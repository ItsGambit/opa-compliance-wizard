import { fireEvent, render, screen } from '@testing-library/react'
import { useState } from 'react'
import { describe, expect, it, vi } from 'vitest'
import { GroupRemoveControl } from './GroupRemoveControl'

describe('GroupRemoveControl', () => {
  function Wrap({ others, onConfirm }: { others: number; onConfirm: () => void }) {
    const [pending] = useState(false)
    return <GroupRemoveControl groupName="Example-All-Users" userName="admin@example.test" otherPolicyCount={others} pending={pending} onConfirm={onConfirm} />
  }

  it('needs a confirm step, warns about other policies, and cancels', () => {
    const onConfirm = vi.fn()
    render(<Wrap others={6} onConfirm={onConfirm} />)
    fireEvent.click(screen.getByRole('button', { name: 'Remove admin@example.test from Example-All-Users' }))
    expect(onConfirm).not.toHaveBeenCalled()
    expect(screen.getByText(/also backs 6 other policies/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Keep' }))
    expect(screen.queryByText(/Remove 'admin@example.test'/)).toBeNull()
    expect(onConfirm).not.toHaveBeenCalled()
  })

  it('gives focus back to the Remove button when the confirm is dismissed with Keep', () => {
    render(<Wrap others={0} onConfirm={vi.fn()} />)
    const trigger = screen.getByRole('button', { name: 'Remove admin@example.test from Example-All-Users' })
    fireEvent.click(trigger)
    fireEvent.click(screen.getByRole('button', { name: 'Keep' }))
    expect(document.activeElement).toBe(trigger)
  })

  it('removes only after "Remove" and has no warning when no other policy uses the group', () => {
    const onConfirm = vi.fn()
    render(<Wrap others={0} onConfirm={onConfirm} />)
    fireEvent.click(screen.getByRole('button', { name: /^Remove admin@example.test/ }))
    expect(screen.queryByText(/also backs/)).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Remove' }))
    expect(onConfirm).toHaveBeenCalledTimes(1)
  })
})
