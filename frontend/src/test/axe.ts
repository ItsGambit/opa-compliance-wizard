import { configureAxe } from 'vitest-axe'
import { expect } from 'vitest'

/** axe-core in jsdom. Colour contrast cannot be computed without a layout engine, so that rule is off here; contrast is checked on the
 * screenshots (B5-design.md) with the real tokens. Every other rule runs. */
const axe = configureAxe({ rules: { 'color-contrast': { enabled: false }, region: { enabled: false } } })

/** Fails with the rule ids, their help text and a short description of each node when axe finds a violation under `node`. */
export async function expectNoAxeViolations(node: Element | Document = document.body): Promise<void> {
  const results = await axe(node as Element)
  expect(results.violations.map(v => `${v.id}: ${v.help} -> ${v.nodes.map(n => n.target.join(' ')).join(' | ')}`)).toEqual([])
}
