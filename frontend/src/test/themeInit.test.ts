/// <reference types="node" />
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'
import { beforeEach, describe, expect, it, vi } from 'vitest'

// public/theme-init.js runs before first paint (external file, no inline script). It must agree with hooks/useTheme.ts.
const script = readFileSync(resolve(__dirname, '../../public/theme-init.js'), 'utf8')
const run = () => { new Function(script)() }

describe('theme-init.js', () => {
  beforeEach(() => {
    localStorage.clear()
    document.documentElement.removeAttribute('data-theme')
    window.matchMedia = vi.fn().mockReturnValue({ matches: true }) as unknown as typeof window.matchMedia
  })
  it('defaults to light', () => { run(); expect(document.documentElement.dataset.theme).toBe('light') })
  it('applies a stored dark choice', () => { localStorage.setItem('ocw-theme', 'dark'); run(); expect(document.documentElement.dataset.theme).toBe('dark') })
  it('applies a stored Bold choice, and "system" never picks Bold', () => {
    localStorage.setItem('ocw-theme', 'bold'); run(); expect(document.documentElement.dataset.theme).toBe('bold')
    localStorage.setItem('ocw-theme', 'system'); run(); expect(document.documentElement.dataset.theme).toBe('dark')
  })
  it('an unknown stored value (a future or tampered theme name) falls back to light', () => {
    localStorage.setItem('ocw-theme', 'neon'); run(); expect(document.documentElement.dataset.theme).toBe('light')
  })
  it('"system" uses the operating system setting', () => { localStorage.setItem('ocw-theme', 'system'); run(); expect(document.documentElement.dataset.theme).toBe('dark') })
  it('treats the 5.55.0 automatic "dark" as unset and keeps its "light"', () => {
    localStorage.setItem('opa-compliance-wizard-theme', 'dark'); run()
    expect(document.documentElement.dataset.theme).toBe('light')
    localStorage.setItem('opa-compliance-wizard-theme', 'light'); run()
    expect(document.documentElement.dataset.theme).toBe('light')
  })
  it('ignores garbage and never writes storage', () => {
    localStorage.setItem('ocw-theme', '<img>'); run()
    expect(document.documentElement.dataset.theme).toBe('light')
    expect(localStorage.getItem('ocw-theme')).toBe('<img>')
    expect(localStorage.length).toBe(1)
  })
  it('falls back to light when storage throws', () => {
    vi.spyOn(Storage.prototype, 'getItem').mockImplementation(() => { throw new Error('denied') })
    run()
    expect(document.documentElement.dataset.theme).toBe('light')
    vi.restoreAllMocks()
  })
  it('index.html loads it as the first element of head and loads no external font', () => {
    const html = readFileSync(resolve(__dirname, '../../index.html'), 'utf8')
    expect(html).toMatch(/<head>\s*<script src="\/theme-init\.js"><\/script>/)
    expect(html).not.toMatch(/fonts\.(googleapis|gstatic)/)
    expect(html).not.toMatch(/<script>(?!<)/)   // no inline script
  })
})
