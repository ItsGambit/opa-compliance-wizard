import { fireEvent, render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { examplePolicies } from '../../test/accessFixtures'

vi.mock('../../utils/export', async () => ({ ...(await vi.importActual<object>('../../utils/export')), exportSections: vi.fn() }))
vi.mock('../../api/hooks', () => ({ useResourceHistory: () => ({ data: { rows: [] }, isLoading: false, isError: false }) }))

import { PolicyDetail } from './PolicyDetail'

describe('the single-policy export is reported to the caller, so it can be audited like every other export (5.68.0)', () => {
  it('calls onExport with the format after each button', () => {
    const onExport = vi.fn()
    render(<PolicyDetail policy={examplePolicies[0]} exportSections={[{ title: 'Rules', rows: [{ A: '1' }] }]} exportName="opa-policy-pol1" onExport={onExport} />)
    fireEvent.click(screen.getByRole('button', { name: /CSV/ }))
    fireEvent.click(screen.getByRole('button', { name: /MD/ }))
    expect(onExport.mock.calls).toEqual([['csv'], ['md']])
  })
})
