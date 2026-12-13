import { describe, expect, it } from 'vitest'

/** 5.68.0: every reader of what a rule resolved to goes through utils/ruleResources.ts, because a label rule's servers are not in the rule's
 * `resolutions` but in a shared server set. This fails on a direct read anywhere else; a planted violation proves it can fail. */
const files = import.meta.glob('/src/**/*.{ts,tsx}', { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const ALLOWED = ['/src/utils/ruleResources.ts', '/src/types/index.ts']
const DIRECT = /\.resolutions\b|\.resolved_resources\b|\bresolutions:|\bresolved_resources:/

export function violations(sources: Record<string, string>): string[] {
  const out: string[] = []
  for (const [path, text] of Object.entries(sources)) {
    if (ALLOWED.includes(path) || /\.test\.tsx?$/.test(path) || path.startsWith('/src/test/')) continue
    text.split('\n').forEach((line, i) => { if (DIRECT.test(line.split('//')[0])) out.push(`${path}:${i + 1}`) })
  }
  return out
}

describe('the rule-row expander guard', () => {
  it('no module reads a rule\'s resolutions directly outside the expander', () => {
    expect(violations(files)).toEqual([])
  })

  it('fails on a planted violation', () => {
    expect(violations({ '/src/components/Planted.tsx': 'const x = rule.resolutions.length\nconst y = a.resolved_resources', '/src/utils/ok.ts': '// rule.resolutions is mentioned here\nconst z = 1' }))
      .toEqual(['/src/components/Planted.tsx:1', '/src/components/Planted.tsx:2'])
  })
})
