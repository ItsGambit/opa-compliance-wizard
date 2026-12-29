import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { TextWithCommands } from './CopyBlock'

describe('TextWithCommands (R3 design M6 and H2)', () => {
  it('shows each sudo line as its own copyable block and the other lines as text', () => {
    render(<TextWithCommands label="Command" text={"If the restore is finished, remove it on the server:\nsudo rm -rf '/var/lib/ocw/restore-staging-20261217T181500Z'\nThen run:\nsudo ocw-updater backup-key list"} />)
    expect(screen.getByLabelText('Command 1').textContent).toBe("sudo rm -rf '/var/lib/ocw/restore-staging-20261217T181500Z'")
    expect(screen.getByLabelText('Command 2').textContent).toBe('sudo ocw-updater backup-key list')
    expect(screen.getAllByRole('button', { name: /^Copy:/ })).toHaveLength(2)
    expect(screen.getByText('Then run:')).toBeTruthy()
  })
})
