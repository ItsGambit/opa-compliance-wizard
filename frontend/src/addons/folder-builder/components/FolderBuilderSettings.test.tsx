/** 5.62.0: the write credential form saves the typed values, clears them afterwards, never shows a stored value, and says what is missing. */
import { fireEvent, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { renderWithClient } from '../../../test/renderWithClient'
import { fetchAddons } from '../../../api/client'
import { fetchFolderBuilderStatus, saveWriteCredential, removeWriteCredential } from '../api'
import FolderBuilderSettings from './FolderBuilderSettings'

vi.mock('../../../api/client', () => ({ fetchAddons: vi.fn(), isStepUpRequired: () => false }))
vi.mock('../api', () => ({ fetchFolderBuilderStatus: vi.fn(), saveWriteCredential: vi.fn(), removeWriteCredential: vi.fn() }))
vi.mock('./UnlockBar', () => ({ UnlockBar: () => <div>unlock bar</div> }))

const status = (mode: 'separate' | 'shared' | 'missing', opa = mode !== 'missing', okta = false) =>
  vi.mocked(fetchFolderBuilderStatus).mockResolvedValue({ environment: 'prod-example', write_credential: { opa, okta, okta_needed: true, mode } })
beforeEach(() => { vi.clearAllMocks(); vi.mocked(fetchAddons).mockRejectedValue(new Error('none')) })

describe('FolderBuilderSettings', () => {
  it('no credential yet: says Folder Builder cannot change anything here, and saving sends the typed values then clears the boxes', async () => {
    status('missing')
    vi.mocked(saveWriteCredential).mockResolvedValue({ saved: ['key_id', 'key_secret'] } as never)
    renderWithClient(<FolderBuilderSettings />)
    expect(await screen.findByText(/has no credential for this environment yet, so it cannot change anything here/)).toBeTruthy()
    expect(screen.getByText(/OPA service-user key: not set/)).toBeTruthy()
    const save = screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement
    expect(save.disabled).toBe(true)
    fireEvent.change(screen.getByLabelText('OPA write key id'), { target: { value: 'wk' } })
    fireEvent.change(screen.getByLabelText('OPA write key secret'), { target: { value: 'shh' } })
    expect(save.disabled).toBe(false)
    fireEvent.click(save)
    await vi.waitFor(() => expect(saveWriteCredential).toHaveBeenCalledWith({ key_id: 'wk', key_secret: 'shh', okta_api_token: '' }))
    await vi.waitFor(() => expect((screen.getByLabelText('OPA write key secret') as HTMLInputElement).value).toBe(''))
  })

  it('shared with reporting: says so and warns it never goes back', async () => {
    status('shared')
    renderWithClient(<FolderBuilderSettings />)
    expect(await screen.findByText(/still writes with the same credential it reads with/)).toBeTruthy()
    expect(screen.getByText(/never goes back to sharing/)).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Remove' })).toBeNull()
  })

  it('its own credential: shows only that it is saved, and can be removed', async () => {
    status('separate', true, true)
    vi.mocked(removeWriteCredential).mockResolvedValue({ removed: true })
    renderWithClient(<FolderBuilderSettings />)
    expect(await screen.findByText(/OPA service-user key: saved/)).toBeTruthy()
    expect(screen.getByText(/Okta API token: saved/)).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: 'Remove' }))
    await vi.waitFor(() => expect(removeWriteCredential).toHaveBeenCalled())
  })

  it('no active environment: says to connect to one first instead of loading for ever', async () => {
    vi.mocked(fetchFolderBuilderStatus).mockRejectedValue(Object.assign(new Error('No active environment configured.'), { status: 409 }))
    renderWithClient(<FolderBuilderSettings />)
    expect(await screen.findByText(/belongs to an environment\. Connect to one first/)).toBeTruthy()
  })

  it('on a server the boxes stay shut until the fresh MFA is done, and say why', async () => {
    status('missing')
    vi.mocked(fetchAddons).mockResolvedValue({ mode: 'hosted', addons: { 'folder-builder': { name: 'folder-builder', title: 'Folder Builder', active: true, enabled: true, unlock: { required: true, seconds_left: 0 } } } })
    renderWithClient(<FolderBuilderSettings />)
    await screen.findByText(/Confirm with MFA above first; the boxes open afterwards/)
    expect((screen.getByLabelText('OPA write key id') as HTMLInputElement).disabled).toBe(true)
    expect((screen.getByLabelText('OPA write key secret') as HTMLInputElement).disabled).toBe(true)
    expect((screen.getByRole('button', { name: 'Save' }) as HTMLButtonElement).disabled).toBe(true)
  })
})
