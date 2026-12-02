/** 5.48.0, artboard 11: upgrade events in the audit log, and the support-bundle download on the failed one. */
import { fireEvent, screen, within } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { fetchAuditLog } from '../api/client'
import { renderWithClient } from '../test/renderWithClient'
import type { AuditLogEntry } from '../types'
import { AuditLogPage } from './AuditLogPage'

vi.mock('../api/client', async importOriginal => ({
  ...(await importOriginal<typeof import('../api/client')>()), fetchAuditLog: vi.fn(), backfillMfaLogEvents: vi.fn(),
}))

const NAME = 'ocw-support-5.46.0-to-5.48.0-20261021T023158Z-k4q9.tar.gz'
const E = (action: string, details: Record<string, unknown>, actor: string | null = null, ts = '2026-10-21T02:31:00Z'): AuditLogEntry =>
  ({ timestamp: ts, action, actor_email: actor, actor_sub: null, details, client_ip: null, user_agent: null } as AuditLogEntry)

beforeEach(() => vi.clearAllMocks())

describe('upgrade events', () => {
  it('a failed upgrade offers the bundle as a download; other rows do not', async () => {
    vi.mocked(fetchAuditLog).mockResolvedValue({ entries: [
      E('upgrade.failed', { trigger: 'ocw-updater', correlation_id: 'upg-7f3a9c2e', reason_code: 'health_healthz', bundle: { name: NAME, size: 1_800_000, sha256: 'ab' } }),
      E('upgrade.rolled_back', { trigger: 'ocw-updater', correlation_id: 'upg-7f3a9c2e', bundle: null }),
      E('upgrade.requested', { correlation_id: 'upg-7f3a9c2e', step_up_verified: true }, 'admin@example.com'),
    ] })
    renderWithClient(<AuditLogPage />)
    await screen.findByText('upgrade.failed')
    // 5.56.0: the entry is one line; the bundle is in the details that open under it, and only the open row has one.
    expect(screen.queryByRole('link', { name: /Download support bundle/ })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Show details: upgrade.failed' }))
    fireEvent.click(screen.getByRole('button', { name: 'Show details: upgrade.rolled_back' }))
    fireEvent.click(screen.getByRole('button', { name: 'Show details: upgrade.requested' }))
    const links = screen.getAllByRole('link', { name: /Download support bundle/ }) as HTMLAnchorElement[]
    expect(links).toHaveLength(1)
    expect(links[0].getAttribute('href')).toBe(`/api/upgrade/bundle?name=${NAME}`)
    expect(links[0].textContent).toContain('1.7 MB')
    expect(screen.getByText(/Redacted · e-mails, subjects, hosts, env names, secrets/)).toBeTruthy()
    expect(screen.getByText(/Nothing is sent automatically/)).toBeTruthy()
    expect(screen.getAllByText('ocw-updater (server)')).toHaveLength(4)   // the Actor column of both rows, and the Actor line of each opened row
    expect(screen.getAllByText('admin@example.com').length).toBeGreaterThan(0)
  })

  it('a bundle name that is not a bundle file name gets no link', async () => {
    vi.mocked(fetchAuditLog).mockResolvedValue({ entries: [E('upgrade.failed', { trigger: 'ocw-updater', bundle: { name: '../../etc/passwd', size: 1 } })] })
    renderWithClient(<AuditLogPage />)
    await screen.findByText('upgrade.failed')
    fireEvent.click(screen.getByRole('button', { name: 'Show details: upgrade.failed' }))
    expect(screen.queryByRole('link', { name: /Download support bundle/ })).toBeNull()
  })

  it('the scheduler\'s own rows are labelled as the scheduler', async () => {
    vi.mocked(fetchAuditLog).mockResolvedValue({ entries: [E('upgrade.missed', { correlation_id: 'upg-1', reason_code: 'app_not_running' })] })
    renderWithClient(<AuditLogPage />)
    await screen.findByText('upgrade.missed')
    expect(screen.getByText('scheduler (server)')).toBeTruthy()
  })
})

describe('upgrade event styling (5.53.0)', () => {
  const row = (action: string) => screen.getByText(action).closest('tr') as HTMLElement

  it('upgrade.check is marked "Update" like the other upgrade rows, with or without an admin behind it', async () => {
    vi.mocked(fetchAuditLog).mockResolvedValue({ entries: [
      E('upgrade.check', { outcome: 'up_to_date' }, 'admin@example.com', '2026-10-21T02:34:00Z'),
      E('upgrade.completed', { trigger: 'ocw-updater' }, null, '2026-10-21T02:33:00Z'),
      E('upgrade.settings', { frequency: 'daily' }, 'admin@example.com', '2026-10-21T02:32:00Z'),
    ] })
    renderWithClient(<AuditLogPage />)
    await screen.findByText('upgrade.check')
    for (const a of ['upgrade.check', 'upgrade.completed', 'upgrade.settings']) {
      expect(within(row(a)).getByText('Update')).toBeTruthy()
      expect(within(row(a)).queryByText('Failed')).toBeNull()
    }
    expect(screen.getByText(/update check$/)).toBeTruthy()                 // the label carries the meaning
    expect(screen.getAllByText('admin@example.com').length).toBe(2)         // an admin's row still names the admin
  })

  it('a failed check and a failed upgrade carry a "Failed" badge and say so in words', async () => {
    vi.mocked(fetchAuditLog).mockResolvedValue({ entries: [
      E('upgrade.check', { outcome: 'failed' }, 'admin@example.com', '2026-10-21T02:34:00Z'),
      E('upgrade.local_failed', {}, null, '2026-10-21T02:33:00Z'),
    ] })
    renderWithClient(<AuditLogPage />)
    await screen.findByText('upgrade.check')
    expect(within(row('upgrade.check')).getByText('Failed')).toBeTruthy()
    expect(within(row('upgrade.local_failed')).getByText('Failed')).toBeTruthy()
    expect(screen.getByText(/update check failed/)).toBeTruthy()
    expect(screen.getByText(/local upgrade failed/)).toBeTruthy()
  })
})
