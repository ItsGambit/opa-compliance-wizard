import { describe, expect, it } from 'vitest'
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

const css = readFileSync(resolve(__dirname, '../index.css'), 'utf8')

// UI v3 spec 6.3 / 13.2: nothing below 12 px and no capitals-as-style anywhere in the app source.
const sources = import.meta.glob(['../**/*.tsx', '../**/*.ts'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>
const files: [string, string][] = [['index.css', css], ...Object.entries(sources)
  .filter(([p]) => !p.includes('.test.') && !p.includes('/test/'))]

const BANNED: [string, RegExp][] = [
  ['text-[0.6875rem]', /text-\[0\.6875rem\]/],
  ['text-[0.625rem]', /text-\[0\.625rem\]/],
  ['text-[11px]', /text-\[11px\]/],
  ['text-[10px]', /text-\[10px\]/],
  ['font-size 0.6x rem', /font-size:\s*0\.6/],
  ['font-size 0.625rem', /font-size:\s*0\.625rem/],
  ['uppercase', /\buppercase\b/],
  ['text-transform: uppercase', /text-transform:\s*uppercase/],
]
const ALLOWLIST: string[] = []   // must stay empty

describe('type floor', () => {
  it('scans the source', () => { expect(files.length).toBeGreaterThan(50) })
  it('the allowlist stays empty', () => { expect(ALLOWLIST).toEqual([]) })
  for (const [label, re] of BANNED) {
    it(`no ${label}`, () => {
      const hits = files.filter(([p, src]) => !ALLOWLIST.includes(p) && re.test(src)).map(([p]) => p)
      expect(hits).toEqual([])
    })
  }
})
