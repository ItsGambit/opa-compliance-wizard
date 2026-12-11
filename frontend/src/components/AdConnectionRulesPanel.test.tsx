/** 5.66.0: the AD connection rules panel reads the copy the OPA scan stored. */
import { fireEvent, screen } from '@testing-library/react'
import { beforeEach, describe, expect, it, vi } from 'vitest'
import { ApiError } from '../api/client'
import { useAdConnectionDiscoveryConfig } from '../api/hooks'
import { AccessModelContext, type AccessModelContextValue } from '../hooks/useAccessModel'
import { renderWithClient } from '../test/renderWithClient'
import { AdConnectionRulesPanel } from './AdConnectionRulesPanel'

vi.mock('../api/hooks', () => ({ useAdConnectionDiscoveryConfig: vi.fn() }))
vi.mock('./ExportButtons', () => ({ ExportButtons: ({ sections }: { sections: { title: string }[] }) => <div data-testid="export-title">{sections[0]?.title}</div> }))

const SETTINGS = { is_configured: true, matching_criteria: { username: true }, partial_matching_criteria: [], allow_partial_matches: false }
const RULE = { id: 'r1', name: 'Rule one', rule_type: 'SHARED', organizational_units: ['OU=Example,DC=example,DC=com'], priority: 1, enable_initial_password_rotation: false, enable_import_okta_users: false }
const BUILT = '2026-12-10T08:00:00.000Z'

function mockConfig(over: Record<string, unknown>) {
  vi.mocked(useAdConnectionDiscoveryConfig).mockReturnValue({ data: undefined, isLoading: false, error: null, ...over } as never)
}
const open = (ctx?: Partial<AccessModelContextValue>) => renderWithClient(
  ctx
    ? <AccessModelContext.Provider value={ctx as AccessModelContextValue}><AdConnectionRulesPanel connectionId="adc-1" connectionLabel="Example AD" onClose={vi.fn()} /></AccessModelContext.Provider>
    : <AdConnectionRulesPanel connectionId="adc-1" connectionLabel="Example AD" onClose={vi.fn()} />,
)

beforeEach(() => { vi.clearAllMocks() })

describe('AdConnectionRulesPanel (stored copy)', () => {
  it('shows the stored rules and the scan they came from', () => {
    mockConfig({ data: { state: 'captured', rules: [RULE], rule_settings: SETTINGS, scan_built_at: BUILT } })
    open()
    expect(screen.getByText(/From the OPA scan of/)).toBeTruthy()
    expect(screen.getByText('Rule one')).toBeTruthy()
    expect(screen.getByText('Matches by username')).toBeTruthy()
  })

  it('a captured connection with no rules says so', () => {
    mockConfig({ data: { state: 'captured', rules: [], rule_settings: SETTINGS, scan_built_at: BUILT } })
    open()
    expect(screen.getByText('No discovery rules configured for this connection.')).toBeTruthy()
  })

  it('a scan made before 5.66.0 says "not captured yet", not "no rules", and offers the scan when it can', () => {
    mockConfig({ data: { state: 'not_captured', scan_built_at: BUILT } })
    const refresh = vi.fn()
    open({ job: { phase: 'idle' } as never, refresh })
    expect(screen.getByText(/^Not captured yet\. Scans made before version 5\.66\.0 don't include discovery rules\. Refresh the OPA scan to capture them\./)).toBeTruthy()
    expect(screen.queryByText('No discovery rules configured for this connection.')).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'Refresh OPA scan' }))
    expect(refresh).toHaveBeenCalledTimes(1)
  })

  it('outside the Access Explorer there is no scan button, only the words', () => {
    mockConfig({ data: { state: 'not_captured', scan_built_at: BUILT } })
    open()
    expect(screen.getByText(/Not captured yet/)).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Refresh OPA scan' })).toBeNull()
  })

  it('a connection the scan could not read is "not available", with the status, not "no rules"', () => {
    mockConfig({ data: { state: 'unavailable', status: 403, scan_built_at: BUILT } })
    open()
    expect(screen.getByText(/Not available\. The OPA scan's service key isn't allowed to read this connection's rules \(HTTP 403\), so it's unknown whether any exist\. Give the key read access to Active Directory connections, then refresh the OPA scan\./)).toBeTruthy()
    expect(screen.queryByText('No discovery rules configured for this connection.')).toBeNull()
  })

  it('with no stored scan it says to run one', () => {
    mockConfig({ error: new ApiError('No stored OPA scan', 404, { error: 'No stored OPA scan', reason: 'no_scan' } as never) })
    open()
    expect(screen.getByText(/^No OPA scan yet, so there are no discovery rules to show\. Run a scan to capture them\./)).toBeTruthy()
  })

  it('with no stored scan but a scan on the page, it says the scan did not include the rules (the scan was removed after the page loaded)', () => {
    mockConfig({ error: new ApiError('x', 404, { error: 'x', reason: 'no_scan' } as never) })
    open({ job: { phase: 'idle' } as never, meta: { built_at: BUILT, source: 'cache', modified_at: null }, refresh: vi.fn() })
    expect(screen.getByText("This scan didn't include discovery rules for this connection. Refresh the OPA scan to capture them.")).toBeTruthy()
  })

  it('an unknown connection and a static state carry no live-region role (only changes are announced)', () => {
    mockConfig({ error: new ApiError('x', 404, { error: 'x', reason: 'unknown_connection' } as never) })
    const { unmount } = open()
    expect(screen.getByText(/This connection is not in the stored OPA scan/)).toBeTruthy()
    unmount()
    mockConfig({ data: { state: 'not_captured', scan_built_at: BUILT } })
    open()
    expect(screen.queryByRole('status')).toBeNull()
  })

  it('the close button names its connection, and the export names the scan', () => {
    mockConfig({ data: { state: 'captured', rules: [RULE], rule_settings: SETTINGS, scan_built_at: BUILT } })
    open()
    expect(screen.getByRole('button', { name: 'Close discovery config for Example AD' })).toBeTruthy()
    expect(screen.getByTestId('export-title').textContent).toMatch(/^Discovery config: Example AD \(from the OPA scan of .+\)$/)
  })
})
