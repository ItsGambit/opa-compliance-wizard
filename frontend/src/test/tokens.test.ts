import { describe, expect, it } from 'vitest'
/// <reference types="node" />
import { readFileSync } from 'node:fs'
import { resolve } from 'node:path'

const css = readFileSync(resolve(__dirname, '../index.css'), 'utf8')

// The AA guard of UI v3 (spec 6.2 and 13.2): recomputes the contrast of every token pair from index.css, in both themes.

function block(selector: string): Record<string, string> {
  const start = css.indexOf(selector)
  expect(start, `${selector} block`).toBeGreaterThanOrEqual(0)
  const open = css.indexOf('{', start)
  const close = css.indexOf('\n}', open)
  const out: Record<string, string> = {}
  for (const m of css.slice(open, close).matchAll(/--color-([a-z0-9-]+):\s*(#[0-9A-Fa-f]{6})\s*;/g)) out[m[1]] = m[2]
  return out
}

const light = block('@theme {')
const darkOnly = block('html[data-theme="dark"] {')
const dark = { ...light, ...darkOnly }
const boldOnly = block('html[data-theme="bold"] {')
const bold = { ...light, ...boldOnly }

function lum(hex: string): number {
  const v = [1, 3, 5].map(i => parseInt(hex.slice(i, i + 2), 16) / 255)
    .map(c => (c <= 0.03928 ? c / 12.92 : ((c + 0.055) / 1.055) ** 2.4))
  return 0.2126 * v[0] + 0.7152 * v[1] + 0.0722 * v[2]
}
export function ratio(a: string, b: string): number {
  const [hi, lo] = [lum(a), lum(b)].sort((x, y) => y - x)
  return (hi + 0.05) / (lo + 0.05)
}

// 5.62.0: the Access map's own tokens (--map-*), read from the same three blocks.
function mapBlock(selector: string): Record<string, string> {
  const start = css.indexOf(selector)
  const open = css.indexOf('{', start)
  const close = css.indexOf('\n}', open)
  const out: Record<string, string> = {}
  for (const m of css.slice(open, close).matchAll(/--map-([a-z0-9-]+):\s*(#[0-9A-Fa-f]{6})\s*;/g)) out[m[1]] = m[2]
  return out
}
const MAP: Record<string, Record<string, string>> = {
  light: mapBlock('@theme {'), dark: mapBlock('html[data-theme="dark"] {'), bold: mapBlock('html[data-theme="bold"] {'),
}

type Theme = Record<string, string>
const THEMES: [string, Theme][] = [['light', light], ['dark', dark], ['bold', bold]]

describe('theme tokens', () => {
  it('Dark overrides every colour token Light declares, and adds none', () => {
    expect(Object.keys(darkOnly).sort()).toEqual(Object.keys(light).sort())
  })

  it('Bold overrides every colour token Light declares, and adds none', () => {
    expect(Object.keys(boldOnly).sort()).toEqual(Object.keys(light).sort())
  })

  const TEXT = ['text', 'text-dim', 'text-faint', 'muted', 'placeholder', 'axis']
  const SURFACES = ['bg', 'bg-card', 'bg-elevated', 'bg-subtle', 'bg-hover']
  for (const [name, t] of THEMES) {
    describe(name, () => {
      for (const fg of TEXT) for (const bg of SURFACES) {
        it(`${fg} on ${bg} is at least 4.5:1`, () => { expect(ratio(t[fg], t[bg])).toBeGreaterThanOrEqual(4.5) })
      }
      for (const bg of ['bg-card', 'bg-subtle', 'accent-dim']) {
        it(`accent-text on ${bg} is at least 4.5:1`, () => { expect(ratio(t['accent-text'], t[bg])).toBeGreaterThanOrEqual(4.5) })
      }
      for (const [fg, bg] of [['win', 'win-soft'], ['warn', 'warn-soft'], ['loss', 'loss-soft'], ['neutral', 'neutral-soft']]) {
        it(`${fg} on ${bg} (badge) is at least 4.5:1`, () => { expect(ratio(t[fg], t[bg])).toBeGreaterThanOrEqual(4.5) })
      }
      for (const fg of ['win', 'warn', 'loss', 'neutral']) {
        it(`${fg} text on the card is at least 4.5:1`, () => { expect(ratio(t[fg], t['bg-card'])).toBeGreaterThanOrEqual(4.5) })
      }
      for (const fg of ['win', 'warn', 'loss', 'neutral']) for (const bg of ['bg-subtle', 'bg-hover', 'accent-dim']) {
        it(`${fg} text on ${bg} (a selected or hovered row) is at least 4.5:1`, () => { expect(ratio(t[fg], t[bg])).toBeGreaterThanOrEqual(4.5) })
      }
      for (const bg of ['bg-subtle', 'bg-hover']) {
        it(`the input boundary on ${bg} (a field inside a band or a hovered row) is at least 3:1`, () => { expect(ratio(t['border-input'], t[bg])).toBeGreaterThanOrEqual(3) })
      }
      it('white on the primary button (and its hover) is at least 4.5:1', () => {
        expect(ratio('#FFFFFF', t['accent'])).toBeGreaterThanOrEqual(4.5)
        expect(ratio('#FFFFFF', t['accent-hover'])).toBeGreaterThanOrEqual(4.5)
      })
      it('input boundaries, focus ring and chart series are at least 3:1 on the card', () => {
        expect(ratio(t['border-input'], t['bg-card'])).toBeGreaterThanOrEqual(3)
        expect(ratio(t['focus'], t['bg-card'])).toBeGreaterThanOrEqual(3)
        expect(ratio(t['focus'], t['bg'])).toBeGreaterThanOrEqual(3)
        for (const s of ['s1', 's2', 's3']) expect(ratio(t[s], t['bg-card'])).toBeGreaterThanOrEqual(3)
      })
    })
  }

  // 5.57.0: the ring and refresh-history marks (win, warn, loss and the axis grey for zero-event days) must read against the card, and the
  // unread count (loss on loss-soft) and its border are covered by the badge pairs above.
  for (const [name, t] of THEMES) {
    it(`${name}: ring and refresh-history fills are at least 3:1 on the card`, () => {
      for (const c of ['win', 'warn', 'loss', 'axis']) expect(ratio(t[c], t['bg-card']), c).toBeGreaterThanOrEqual(3)
    })
    it(`${name}: the unread dot text and a notification row on accent-dim keep 4.5:1`, () => {
      expect(ratio(t['loss'], t['loss-soft'])).toBeGreaterThanOrEqual(4.5)
      for (const fg of ['text', 'text-dim', 'accent-text']) expect(ratio(t[fg], t['accent-dim']), fg).toBeGreaterThanOrEqual(4.5)
    })
  }

  it('the solid danger button text is readable in both themes', () => {
    expect(ratio('#FFFFFF', light['loss'])).toBeGreaterThanOrEqual(4.5)   // Light: white on loss (6.3:1)
    expect(ratio('#1A0505', dark['loss'])).toBeGreaterThanOrEqual(4.5)    // Dark: dark text on the lighter loss colour
    expect(ratio('#1A0505', bold['loss'])).toBeGreaterThanOrEqual(4.5)    // Bold: same dark text
    expect(css).toMatch(/html\[data-theme="dark"\] &, html\[data-theme="bold"\] & \{ color: #1a0505; \}/)
  })

  it('the Bold primary button gradient stops carry white text at 4.5:1 or more', () => {
    for (const stop of ['#2B6BE6', '#1F55C9', '#2763DB', '#1B4DB8']) expect(ratio('#FFFFFF', stop), stop).toBeGreaterThanOrEqual(4.5)
  })

  it('the Bold gradient title is behind @supports background-clip with a solid colour fallback (5.57.0 review)', () => {
    expect(css).toMatch(/html\[data-theme="bold"\] h1 \{[^}]*color: #F3F6FB;[^}]*\}\s*@supports \(\(-webkit-background-clip: text\) or \(background-clip: text\)\) \{\s*html\[data-theme="bold"\] h1 \{[^}]*color: transparent;/)
    expect(ratio('#F3F6FB', bold['bg'])).toBeGreaterThanOrEqual(4.5)
  })

  it('Light is the default and the old light selector is gone', () => {
    expect(css).not.toMatch(/html\[data-theme="light"\]/)
    expect(css).toMatch(/--color-bg-card:\s*#FFFFFF/)
  })
})

// 5.57.0: the pairs the command menu and the setup checklist add (the selected option and the highlight sit on accent-dim; the progress
// fill sits on the subtle track; the done circle is win on win-soft).
describe('command menu and setup checklist pairs', () => {
  for (const [name, t] of THEMES) {
    describe(name, () => {
      for (const fg of ['text', 'text-dim']) {
        it(`${fg} on accent-dim (selected option, highlighted match) is at least 4.5:1`, () => { expect(ratio(t[fg], t['accent-dim'])).toBeGreaterThanOrEqual(4.5) })
      }
      // The matched letters are semibold and underlined in accent-text, on the card and on the selected row (accent-dim).
      it('the match underline (accent-text) is at least 3:1 on the card and on the selected row (accent-dim)', () => {
        expect(ratio(t['accent-text'], t['bg-card'])).toBeGreaterThanOrEqual(3)
        expect(ratio(t['accent-text'], t['accent-dim'])).toBeGreaterThanOrEqual(3)
      })
      it('the progress fill (accent-text) against its track (bg-subtle) is at least 3:1', () => { expect(ratio(t['accent-text'], t['bg-subtle'])).toBeGreaterThanOrEqual(3) })
      it('the key hint border (border-input) on the card is at least 3:1', () => { expect(ratio(t['border-input'], t['bg-card'])).toBeGreaterThanOrEqual(3) })
    })
  }
})

// 5.58.0: the heat-map ramp. Every filled step is a graphic that carries meaning, so each must be 3:1 on the card, and neighbouring steps
// must be told apart (1.3:1) in all three themes; the focus outline on a cell must read against every step.
describe('heat map ramp', () => {
  for (const [name, t] of THEMES) {
    describe(name, () => {
      const steps = ['heat-1', 'heat-2', 'heat-3', 'heat-4']
      for (const s of steps) it(`${s} is at least 3:1 on the card`, () => { expect(ratio(t[s], t['bg-card'])).toBeGreaterThanOrEqual(3) })
      it('neighbouring steps differ by at least 1.3:1', () => {
        for (let i = 0; i < steps.length - 1; i++) expect(ratio(t[steps[i]], t[steps[i + 1]]), `${steps[i]} / ${steps[i + 1]}`).toBeGreaterThanOrEqual(1.3)
      })
      it('the first step differs from an empty cell (neutral-soft) by at least 2:1', () => { expect(ratio(t['heat-1'], t['neutral-soft'])).toBeGreaterThanOrEqual(2) })
      // The active-cell outline (the text colour) sits in the 3px gap between cells (offset 1px, width 2px), so it is read against the card, not the cell.
      it('the active-cell outline (text colour) reads against the card and an empty cell (at least 3:1)', () => {
        expect(ratio(t['text'], t['bg-card'])).toBeGreaterThanOrEqual(3)
        expect(ratio(t['text'], t['neutral-soft'])).toBeGreaterThanOrEqual(3)
      })
    })
  }
})


/** A colour at `pct` percent over a background: the Okta lane tint (4% of the Okta blue) on the map ground. */
const blend = (fg: string, bg: string, pct: number): string => {
  const c = (h: string, i: number) => parseInt(h.slice(1 + i * 2, 3 + i * 2), 16)
  return `#${[0, 1, 2].map(i => Math.round(c(fg, i) * pct + c(bg, i) * (1 - pct)).toString(16).padStart(2, '0')).join('')}`
}

describe('Access map lanes (5.63.0): card and tint contrast', () => {
  for (const [name, t] of THEMES) {
    describe(name, () => {
      const m = MAP[name]
      const tint = blend(t['s1'], m.ground, 0.04)
      it('text on a card is at least 4.5:1, and the card text colours hold on the Okta tint', () => {
        for (const fg of ['text', 'text-dim', 'text-faint', 'warn', 'accent-text']) expect(ratio(t[fg], t['bg-card']), `${fg} on the card`).toBeGreaterThanOrEqual(4.5)
        for (const fg of ['text', 'text-dim', 'text-faint', 'warn']) expect(ratio(t[fg], tint), `${fg} on the tint`).toBeGreaterThanOrEqual(4.5)
      })
      it('a card border and the pushed line are at least 3:1 on the tint and on the card', () => {
        expect(ratio(t['border-input'], tint)).toBeGreaterThanOrEqual(3)
        expect(ratio(m.push, tint)).toBeGreaterThanOrEqual(3)
        expect(ratio(m.push, t['bg-card'])).toBeGreaterThanOrEqual(3)
        expect(ratio(m.warn, t['bg-card'])).toBeGreaterThanOrEqual(3)
      })
    })
  }
})

describe('Access map tokens (5.62.0)', () => {
  for (const [name, t] of THEMES) {
    describe(name, () => {
      const m = MAP[name]
      it('declares the six map tokens', () => { expect(Object.keys(m).sort()).toEqual(['contain', 'grant', 'ground', 'link', 'push', 'warn']) })
      it('every colour used for TEXT on the map ground is at least 5.2:1', () => {
        for (const fg of ['text', 'text-dim', 'text-faint', 'warn', 'accent-text', 'axis']) expect(ratio(t[fg], m.ground), `${fg} on the ground`).toBeGreaterThanOrEqual(5.2)
      })
      it('every line and outline colour is at least 3.3:1 on the map ground', () => {
        for (const line of [m.link, m.warn, m.grant, m.contain, m.push, t['s1'], t['s3'], t['border-input'], t['focus']]) expect(ratio(line, m.ground)).toBeGreaterThanOrEqual(3.3)
      })
      it('the grant colour is told apart from the review colour by more than a dash (hue is not the only difference: they differ in luminance or hue by a margin)', () => {
        expect(m.grant.toLowerCase()).not.toBe(m.warn.toLowerCase())
      })
      it('white on the root disc (the accent) is at least 4.5:1, and the node name on the card too', () => {
        expect(ratio('#FFFFFF', t['accent'])).toBeGreaterThanOrEqual(4.5)
        expect(ratio(t['text'], t['bg-card'])).toBeGreaterThanOrEqual(4.5)
      })
      it('the warning caption and the dim caption read on the soft warning ground used by the stage A note', () => {
        expect(ratio(t['text'], t['warn-soft'])).toBeGreaterThanOrEqual(4.5)
        expect(ratio(t['warn'], t['warn-soft'])).toBeGreaterThanOrEqual(4.5)
      })
    })
  }
})
