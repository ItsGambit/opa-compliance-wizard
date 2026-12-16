/** axe on the Users view at the three layouts (rail beside, collapsed bar, drawer) and on the open drawer (5.70.0). */
import { fireEvent, screen } from '@testing-library/react'
import { afterEach, beforeEach, describe, it, vi } from 'vitest'
import { useAddons, useLiveAccessCheck, useUserResourceAccess } from '../../api/hooks'
import { exampleModel } from '../../test/accessFixtures'
import { expectNoAxeViolations } from '../../test/axe'
import { renderWithClient } from '../../test/renderWithClient'
import type { AccessModel } from '../../types'
import { UsersTab } from '../UsersTab'

vi.mock('../../api/hooks', () => ({ useEnvironments: vi.fn(() => ({ data: undefined })), useUserResourceAccess: vi.fn(), useAddons: vi.fn(), useLiveAccessCheck: vi.fn(() => ({ mutate: vi.fn(), isPending: false })) }))

let width = 1300
const realRect = Element.prototype.getBoundingClientRect

beforeEach(() => {
  vi.clearAllMocks()
  Element.prototype.getBoundingClientRect = function () { return { width: this.classList?.contains('xp-wrap') ? width : 0, height: 0, top: 0, left: 0, right: 0, bottom: 0, x: 0, y: 0, toJSON: () => ({}) } as DOMRect }
  vi.mocked(useUserResourceAccess).mockReturnValue({ data: { results: {}, live: false }, isError: false, error: null, refetch: vi.fn(), isFetching: false, dataUpdatedAt: 0 } as never)
  vi.mocked(useAddons).mockReturnValue({ data: { addons: { 'folder-builder': { active: false } } } } as never)
  vi.mocked(useLiveAccessCheck).mockReturnValue({ mutate: vi.fn(), isPending: false } as never)
})
afterEach(() => { Element.prototype.getBoundingClientRect = realRect })

function open() {
  renderWithClient(<UsersTab model={exampleModel as unknown as AccessModel} onUserGroupRemoved={vi.fn()} />)
  if (screen.queryAllByRole('option').length === 0) fireEvent.click(screen.getByRole('button', { name: /change person/ }))
  const options = screen.getAllByRole('option')
  fireEvent.click(options.find(o => o.textContent?.includes('Example Admin')) ?? options[0])
}

describe('accessibility (axe) of the Users view', () => {
  it('with the rail beside the list and the inspector open on a row', async () => {
    width = 1300
    open()
    fireEvent.click(screen.getByRole('button', { name: /^lab-linux-example-01/ }))
    await expectNoAxeViolations()
  })
  it('with the rail collapsed to a bar, and with the person panel open', async () => {
    width = 1000
    open()
    await expectNoAxeViolations()
    fireEvent.click(screen.getByRole('button', { name: /change person/ }))
    await expectNoAxeViolations()
  })
  it('at drawer width, and with the drawer open', async () => {
    width = 700
    open()
    await expectNoAxeViolations()
    fireEvent.click(screen.getByRole('button', { name: /^lab-linux-example-01/ }))
    await expectNoAxeViolations()
  })
  it('on the Policies tab', async () => {
    width = 1300
    open()
    fireEvent.click(screen.getByRole('tab', { name: /^Policies/ }))
    await expectNoAxeViolations()
  })
})
