import { screen } from '@testing-library/react'
import { describe, expect, it, vi } from 'vitest'
import { renderWithClient } from '../../test/renderWithClient'
import { StorageDetail } from './StorageDetail'

vi.mock('../../api/storage', () => ({ fetchStorageStatus: vi.fn(), checkStorageNow: vi.fn() }))
import * as api from '../../api/storage'

describe('storage detail: the backup folder line', () => {
  it('names the backup folder as its own row', async () => {
    const base = { kind: 'archive', required: true, mount: '/', fstype: 'ext4', chain: [], status: 'not_encrypted', method: null, reason: null }
    vi.mocked(api.fetchStorageStatus).mockResolvedValue({ paths: [base, { ...base, kind: 'backups', required: false, mount: '/mnt/backups', status: 'encrypted', method: 'LUKS2' }], overall: 'not_encrypted' } as never)
    renderWithClient(<StorageDetail />)
    expect(await screen.findByText(/The backup folder/)).toBeTruthy()
  })
})
