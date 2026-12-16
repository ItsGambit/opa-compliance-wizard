/** Honest wording (5.70.0): user-facing text never hedges with "may", "might", "probably", "possibly" or "dormant". The test reads every source
 * file under src (not tests, not comments) and fails on a hit that is not in ALLOWED. Each allowed hit carries the reason it stays; the list is
 * reported in the release notes so the rest can be reworded one screen at a time. */
import { describe, expect, it } from 'vitest'

const files = import.meta.glob('/src/**/*.{ts,tsx}', { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const WORDS = /\b(may|might|probably|possibly|dormant)\b/i

/** Permission sense ("is permitted to"), not a hedge about what is true. */
const PERMISSION = 'permission sense ("is permitted to"), not a hedge about what is true'
/** A statement about the software or the host, not about access, outside the Access Explorer; reworded in a later release. */
const OPERATIONAL = 'a hedge about the server or a job, outside Access Explorer; not part of 5.70.0'
/** A hedge about a data source other than the stored scan, outside Access Explorer. */
const DATA_SOURCE = 'a hedge about a report outside Access Explorer; not part of 5.70.0'

const ALLOWED: { file: string; snippet: string; reason: string }[] = [
  { file: 'types/observability.ts', snippet: 'it may be older than that', reason: OPERATIONAL },
  { file: 'types/observability.ts', snippet: 'Reports and history may not load', reason: OPERATIONAL },
  { file: 'types/observability.ts', snippet: 'Some pages may fail until the cause is fixed', reason: OPERATIONAL },
  { file: 'addons/folder-builder/components/FolderBuilderSettings.tsx', snippet: 'OIDC app the tool may use for reading', reason: PERMISSION },
  { file: 'addons/folder-builder/components/ResultsPanel.tsx', snippet: 'OPA may treat them as the same name', reason: 'Folder Builder warning about a vendor behaviour; outside Access Explorer' },
  { file: 'utils/evidencePackage.ts', snippet: 'events from those days may be missing', reason: DATA_SOURCE },
  { file: 'utils/upgradeFlow.ts', snippet: 'a key that may not sign releases', reason: PERMISSION },
  { file: 'components/SetupChecklist.tsx', snippet: 'shared users may do', reason: PERMISSION },
  { file: 'components/SecretsAccessDashboard.tsx', snippet: 'may simply', reason: DATA_SOURCE },
  { file: 'components/EnvironmentPermissionsEditor.tsx', snippet: 'What other users may do with', reason: PERMISSION },
  { file: 'components/CrossChecks.tsx', snippet: 'These people may still', reason: DATA_SOURCE },
  { file: 'components/ServiceAccountsDashboard.tsx', snippet: 'may be missing', reason: DATA_SOURCE },
  { file: 'components/ServiceAccountsDashboard.tsx', snippet: 'may really be older history', reason: DATA_SOURCE },
  { file: 'components/ServiceAccountsDashboard.tsx', snippet: 'may show as deleted or unknown', reason: DATA_SOURCE },
  { file: 'components/ServiceAccountsDashboard.tsx', snippet: 'may simply predate', reason: DATA_SOURCE },
  { file: 'components/AuditLogPage.tsx', snippet: 'may be stale', reason: OPERATIONAL },
  { file: 'components/OktaAppsPoliciesReport.tsx', snippet: 'counts may be low', reason: DATA_SOURCE },
  { file: 'components/SettingsGate.tsx', snippet: 'it may be restarting or upgrading', reason: OPERATIONAL },
  { file: 'components/UpdatesPage.tsx', snippet: 'it may be restarting', reason: OPERATIONAL },
  { file: 'components/EvidencePackage.tsx', snippet: 'You may not build evidence packages', reason: PERMISSION },
  { file: 'components/settings/LoggingSection.tsx', snippet: 'the Activity file may use', reason: PERMISSION },
  { file: 'components/settings/AccessControlSection.tsx', snippet: 'people who may sign in', reason: PERMISSION },
  { file: 'components/settings/EnvironmentsSection.tsx', snippet: 'What other users may do', reason: PERMISSION },
  { file: 'components/settings/OrphanedArchivesSection.tsx', snippet: 'if you may need them', reason: OPERATIONAL },
  { file: 'components/settings/SharedPermissionsSection.tsx', snippet: 'What a user may do', reason: PERMISSION },
  { file: 'components/upgrade/UpdaterFilesNotice.tsx', snippet: 'may be half-replaced', reason: OPERATIONAL },
  { file: 'components/upgrade/UpdaterFilesNotice.tsx', snippet: 'may be a mix of old', reason: OPERATIONAL },
  { file: 'hooks/pollLoop.ts', snippet: 'it may have restarted', reason: OPERATIONAL },
  { file: 'api/client.ts', snippet: 'The server may be busy', reason: OPERATIONAL },
]

const isSource = (path: string) => !/\.(test|d)\.(ts|tsx)$/.test(path) && !path.startsWith('/src/test/')

/** The code with block comments and line comments removed (a `//` inside a URL or a string is kept). */
function withoutComments(text: string): string {
  return text.replace(/\/\*[\s\S]*?\*\//g, '').replace(/(^|[^:"'`])\/\/[^\n]*/g, '$1')
}

describe('user-facing wording', () => {
  it('has no hedging word outside the reasoned allow-list', () => {
    const hits: string[] = []
    for (const [path, text] of Object.entries(files)) {
      if (!isSource(path)) continue
      const rel = path.replace('/src/', '')
      for (const line of withoutComments(text).split('\n')) {
        if (!WORDS.test(line)) continue
        if (ALLOWED.some(a => a.file === rel && line.includes(a.snippet))) continue
        hits.push(`${rel}: ${line.trim().slice(0, 140)}`)
      }
    }
    expect(hits).toEqual([])
  })

  it('keeps every allow-list entry honest: it still matches something, and has a reason', () => {
    for (const a of ALLOWED) {
      expect(a.reason.length).toBeGreaterThan(10)
      const text = withoutComments(files[`/src/${a.file}`] ?? '')
      expect(text.includes(a.snippet), `${a.file}: ${a.snippet}`).toBe(true)
    }
  })

  it('catches a planted violation (self-test)', () => {
    expect(WORDS.test('The scan may have missed this')).toBe(true)
    expect(WORDS.test('Gives access to everyone')).toBe(false)
  })
})
