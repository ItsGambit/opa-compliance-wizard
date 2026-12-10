import { describe, expect, it } from 'vitest'

// Charts draw at their real size; text never scales with the card (5.62.0). A fixed-viewBox <svg> stretched to its
// container (w-full + h-auto, or width="100%" with no fixed height) scales every label with the card: on a wide window
// the Overview's axis text was 29 px and each chart 400 px tall. Draw from the measured width instead (see TimeChart).
const sources = import.meta.glob(['../**/*.tsx'], { query: '?raw', import: 'default', eager: true }) as Record<string, string>

/** Files allowed to stretch a fixed viewBox, each with its reason. */
const ALLOW: Record<string, string> = {
  // (none yet: icons and logos have no w-full + h-auto)
}

export function findStretchedSvgs(src: string): string[] {
  const out: string[] = []
  for (const m of src.matchAll(/<svg\b[^>]*?>/gs)) {
    const tag = m[0]
    if (!/viewBox=/.test(tag)) continue
    const stretchedClass = /\bw-full\b/.test(tag) && /\bh-auto\b/.test(tag)
    const stretchedAttr = /\swidth=["']100%["']/.test(tag) && !/\sheight=/.test(tag) && !/\bh-\d|\bh-\[|\bh-full\b/.test(tag)
    if (stretchedClass || stretchedAttr) out.push(tag.replace(/\s+/g, ' ').slice(0, 90))
  }
  return out
}

describe('charts draw at their real size', () => {
  it('flags a stretched fixed-viewBox svg (the guard works)', () => {
    expect(findStretchedSvgs('<svg viewBox="0 0 440 170" className="block w-full h-auto">')).toHaveLength(1)
    expect(findStretchedSvgs('<svg viewBox="0 0 4 4" width="100%">')).toHaveLength(1)
    expect(findStretchedSvgs('<svg viewBox="0 0 4 4" width={W} height={H} className="block max-w-none">')).toHaveLength(0)
  })
  it('no component stretches a fixed-viewBox svg to its container', () => {
    const bad: string[] = []
    for (const [path, src] of Object.entries(sources)) {
      if (path.includes('.test.') || ALLOW[path]) continue
      for (const tag of findStretchedSvgs(src)) bad.push(`${path}: ${tag}`)
    }
    expect(bad, `Charts draw at their real size; text never scales with the card. Do not stretch a fixed-viewBox <svg> with w-full + h-auto or width="100%": measure the container (see TimeChart's ResizeObserver) and draw at that width, or add the file to ALLOW with a one-line reason if it is an icon or illustration.\n${bad.join('\n')}`).toEqual([])
  })
})
