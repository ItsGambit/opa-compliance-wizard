import { render, screen } from '@testing-library/react'
import { describe, expect, it } from 'vitest'
import { CopyBlock, TextWithCommands } from './CopyBlock'

describe('TextWithCommands (R3 design M6 and H2)', () => {
  it('shows each sudo line as its own copyable block and the other lines as text', () => {
    render(<TextWithCommands label="Command" text={"If the restore is finished, remove it on the server:\nsudo rm -rf '/var/lib/ocw/restore-staging-20261217T181500Z'\nThen run:\nsudo ocw-updater backup-key list"} />)
    expect(screen.getByLabelText('Command 1').textContent).toBe("sudo rm -rf '/var/lib/ocw/restore-staging-20261217T181500Z'")
    expect(screen.getByLabelText('Command 2').textContent).toBe('sudo ocw-updater backup-key list')
    expect(screen.getAllByRole('button', { name: /^Copy:/ })).toHaveLength(2)
    expect(screen.getByText('Then run:')).toBeTruthy()
  })
})

describe('CopyBlock layout (approved screens, 5.72.0 P4b)', () => {
  it('the code box and the Copy button stay on one row: the approved layout, no wrapping', () => {
    render(<CopyBlock label="Command" text="sudo ocw-updater status" />)
    const pre = document.querySelector('pre')!
    expect(pre.className).toContain('min-w-0')
    expect(pre.className).not.toContain('min-w-[')
    expect(pre.parentElement?.className).not.toContain('flex-wrap')
  })
})
