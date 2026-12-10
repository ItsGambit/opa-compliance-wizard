/** 5.62.0: the permission to write to the OPA tenant / Okta org is listed only where the Folder Builder add-on is installed. */
import { render, screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { useAddons } from '../api/hooks'
import type { SharedCapability } from '../types'
import { PermissionSettingsList } from './PermissionSettingsList'

vi.mock('../api/hooks', () => ({ useAddons: vi.fn() }))

const caps = [
  { key: 'live_read', label: 'Live read queries', builtin: 'allow', description: 'Reads.' },
  { key: 'tenant_write', label: 'Write to the OPA tenant / Okta org', builtin: 'deny', description: 'Writes.' },
] as SharedCapability[]
const show = () => render(<PermissionSettingsList capabilities={caps} settings={{}} onChange={() => {}} inherited={() => ({ value: 'deny', from: 'built-in default' })}
  current={() => ({ value: 'deny', from: 'built-in default' })} />)

describe('PermissionSettingsList and the Folder Builder add-on', () => {
  it('hides the write permission while the add-on is not installed', () => {
    vi.mocked(useAddons).mockReturnValue({ data: { addons: { 'folder-builder': { installed: false } } } } as never)
    show()
    expect(screen.getByText('Live read queries')).toBeTruthy()
    expect(screen.queryByText('Write to the OPA tenant / Okta org')).toBeNull()
  })

  it('lists it once the add-on is installed, and while that is not known yet', () => {
    vi.mocked(useAddons).mockReturnValue({ data: { addons: { 'folder-builder': { installed: true } } } } as never)
    const { unmount } = show()
    expect(screen.getByText('Write to the OPA tenant / Okta org')).toBeTruthy()
    unmount()
    vi.mocked(useAddons).mockReturnValue({ data: undefined } as never)
    show()
    expect(screen.getByText('Write to the OPA tenant / Okta org')).toBeTruthy()
  })
})
