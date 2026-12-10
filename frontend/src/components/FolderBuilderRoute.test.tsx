/** 5.62.0: #/builder shows the page only while the add-on is on, and where Folder Builder went otherwise. */
import { screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchAddons } from '../api/client'
import { renderWithClient } from '../test/renderWithClient'
import { FolderBuilderRoute } from './FolderBuilderRoute'

vi.mock('../api/client', () => ({ fetchAddons: vi.fn() }))
vi.mock('../addons/folder-builder/components/FolderBuilderPage', () => ({ default: () => <div>the Folder Builder page</div> }))

const serve = (active: boolean) => vi.mocked(fetchAddons).mockResolvedValue({ mode: 'local', addons: { 'folder-builder': { name: 'folder-builder', title: 'Folder Builder', active, enabled: active } } })
beforeEach(() => { vi.clearAllMocks() })

describe('FolderBuilderRoute', () => {
  it('loads the page while the add-on is on', async () => {
    serve(true)
    renderWithClient(<FolderBuilderRoute canAdmin />)
    expect(await screen.findByText('the Folder Builder page')).toBeTruthy()
  })

  it('off or not installed: says it is an add-on, points an administrator at Settings and everyone else at an administrator, and loads nothing', async () => {
    serve(false)
    const { unmount } = renderWithClient(<FolderBuilderRoute canAdmin />)
    expect(await screen.findByRole('heading', { name: 'Folder Builder is an add-on and is not turned on here' })).toBeTruthy()
    expect(screen.getByText(/Administrators can see its state under Settings > Add-ons/)).toBeTruthy()
    expect(screen.queryByText('the Folder Builder page')).toBeNull()
    unmount()
    renderWithClient(<FolderBuilderRoute canAdmin={false} />)
    expect(await screen.findByText(/Ask an administrator if you need it/)).toBeTruthy()
  })

  it('does not claim it is off when it could not find out', async () => {
    vi.mocked(fetchAddons).mockRejectedValue(new Error('network'))
    renderWithClient(<FolderBuilderRoute canAdmin />)
    expect(await screen.findByText(/could not check whether the Folder Builder add-on is on/)).toBeTruthy()
  })
})
