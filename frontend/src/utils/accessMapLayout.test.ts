import { describe, expect, it } from 'vitest'
import { CAP_CHAR_W, COL_W, HEADER_H, LABEL_CHARS, LABEL_CHAR_W, LABEL_HALF, MAX_COL_W, PAD_LEFT, PAD_RIGHT, PAD_TOP, ROW_H, captionChars, columnsFor, gapFor, layoutTree, linkPath, offsetFor, containerColumns, type LayoutItem } from './accessMapLayout'

describe('layoutTree', () => {
  const items = [
    { path: 'r', parent: null, column: 0 },
    { path: 'r/a', parent: 'r', column: 1 },
    { path: 'r/a/x', parent: 'r/a', column: 2 },
    { path: 'r/a/y', parent: 'r/a', column: 2 },
    { path: 'r/b', parent: 'r', column: 1 },
  ]

  it('gives leaves successive rows, centres a parent on its children and takes x from the column', () => {
    const { pos } = layoutTree(items)
    const row = (n: number) => PAD_TOP + HEADER_H + n * ROW_H
    expect(pos['r/a/x']).toEqual({ x: PAD_LEFT + 2 * COL_W, y: row(0), column: 2 })
    expect(pos['r/a/y'].y).toBe(row(1))
    expect(pos['r/a'].y).toBe(row(0.5))
    expect(pos['r/b'].y).toBe(row(2))
    expect(pos.r.y).toBe((row(0.5) + row(2)) / 2)
  })

  it('is deterministic: the same items give the same drawing', () => {
    expect(layoutTree(items)).toEqual(layoutTree([...items]))
  })

  it('a column can be skipped (a person linked straight to an OPA group) and a closed branch is one row', () => {
    const r = layoutTree([{ path: 'p', parent: null, column: 0 }, { path: 'p/g', parent: 'p', column: 2 }])
    expect(r.pos['p/g'].x).toBe(PAD_LEFT + 2 * COL_W)
    expect(r.pos.p.y).toBe(r.pos['p/g'].y)
    expect(r.links).toEqual([{ from: 'p', to: 'p/g' }])
  })

  it('a "more" row is just another leaf at the end of its group', () => {
    const r = layoutTree([{ path: 'r', parent: null, column: 0 }, { path: 'r/a', parent: 'r', column: 1 }, { path: 'r/more', parent: 'r', column: 1 }])
    expect(r.pos['r/more'].y - r.pos['r/a'].y).toBe(ROW_H)
  })

  it('an empty list still has a height', () => {
    expect(layoutTree([]).height).toBeGreaterThan(0)
  })
})

describe('columnsFor', () => {
  it('puts the root in column 0 in either direction and drops the Okta column when no Okta data was read', () => {
    expect(columnsFor('out', 'user', true).kinds).toEqual(['user', 'okta_group', 'group', 'policy', 'resource'])
    expect(columnsFor('out', 'user', false).kinds).toEqual(['user', 'group', 'policy', 'resource'])
    expect(columnsFor('out', 'group', false).index.group).toBe(0)
    expect(columnsFor('in', 'resource', true).kinds).toEqual(['resource', 'policy', 'group', 'okta_group', 'user'])
    expect(columnsFor('in', 'policy', true).index.policy).toBe(0)
  })
})

describe('linkPath', () => {
  it('is a rounded elbow that ends level, so the caption sits above a straight run', () => {
    const d = linkPath(10, 20, 110, 80)
    expect(d.startsWith('M10,20')).toBe(true)
    expect(d.endsWith('L110,80')).toBe(true)
    expect(d).toContain('Q')
    expect(linkPath(10, 20, 110, 20)).toBe('M10,20 L110,20')
  })
})

// Long-name layouts (tracker #165): a map with 40+ character names and captions in every column, at the widths of a laptop and a wide
// monitor. The text is not measured in a test, so the boxes use the same per-character widths the layout reserves (rounded up).
interface Box { what: string; x1: number; x2: number; y1: number; y2: number }
const hit = (a: Box, b: Box) => a.x1 < b.x2 && b.x1 < a.x2 && a.y1 < b.y2 && b.y1 < a.y2

function longItems(columns: number): LayoutItem[] {
  // a root, two children per node down to the last column, three rows at the end: wide enough to have every neighbour
  const items: LayoutItem[] = [{ path: 'r', parent: null, column: 0 }]
  const grow = (parent: string, col: number) => {
    if (col >= columns) return
    for (let i = 0; i < (col === columns - 1 ? 3 : 2); i++) {
      const path = `${parent}/n${col}${i}`
      items.push({ path, parent, column: col })
      grow(path, col + 1)
    }
  }
  grow('r', 1)
  return items
}

function boxesFor(items: LayoutItem[], width: number, columns: number) {
  const gap = gapFor(columns, width)
  const lay = layoutTree(items, columns, 0, gap, offsetFor(columns, width, gap))
  const boxes: Box[] = []
  const nameW = LABEL_CHARS * LABEL_CHAR_W
  const capW = captionChars(gap) * CAP_CHAR_W
  for (const it of items) {
    const at = lay.pos[it.path]
    boxes.push({ what: `label ${it.path}`, x1: at.x - nameW / 2, x2: at.x + nameW / 2, y1: at.y + 17, y2: at.y + 31 })
    boxes.push({ what: `sub ${it.path}`, x1: at.x - 34 * CAP_CHAR_W / 2, x2: at.x + 34 * CAP_CHAR_W / 2, y1: at.y + 34, y2: at.y + 47 })
    if (it.parent) boxes.push({ what: `edge ${it.path}`, x1: at.x - 21 - capW, x2: at.x - 21, y1: at.y - 35, y2: at.y - 9 })
  }
  return { lay, boxes, gap }
}

describe.each([2, 3, 5])('long names in %i columns', columns => {
  describe.each([1280, 2200])('on a %i px canvas', width => {
    const items = longItems(columns)
    const { lay, boxes, gap } = boxesFor(items, width, columns)

    it('no label box overlaps another (node names, captions under them, edge labels)', () => {
      const clashes: string[] = []
      for (let i = 0; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++) if (hit(boxes[i], boxes[j])) clashes.push(`${boxes[i].what} x ${boxes[j].what}`)
      expect(clashes).toEqual([])
    })

    it('the columns use the width the canvas has, up to the widest gap', () => {
      expect(gap).toBeGreaterThanOrEqual(COL_W)
      expect(gap).toBeLessThanOrEqual(MAX_COL_W)
      const last = lay.columnX[lay.columnX.length - 1]
      if ((width - PAD_LEFT - PAD_RIGHT) / (columns - 1) >= COL_W) {
        // it fits: it fills the canvas (or is at the widest gap, never cramped on the left)
        expect(gap === MAX_COL_W || last + PAD_RIGHT >= width - 2).toBe(true)
        // and when the widest gap still leaves room, the map is centred, not packed at the left
        expect(lay.columnX[0]).toBeGreaterThanOrEqual(PAD_LEFT)
        const used = last + PAD_RIGHT - lay.left
        expect(Math.abs(lay.left - (width - used - lay.left)) ).toBeLessThanOrEqual(2 + PAD_LEFT)
      } else expect(gap).toBe(COL_W)      // too narrow to fit: the minimum, and the canvas pans
    })
  })
})

describe('gapFor and captionChars', () => {
  it('two columns on a wide canvas spread to the widest gap, not the old fixed 232', () => {
    expect(gapFor(2, 2200)).toBe(MAX_COL_W)
    expect(gapFor(2, 1280)).toBeGreaterThan(COL_W)
    expect(gapFor(5, 1280)).toBeGreaterThanOrEqual(COL_W)
    expect(gapFor(5, 900)).toBe(COL_W)
    expect(gapFor(1, 2200)).toBe(COL_W)
  })
  it('an edge label is shortened to what fits between the parent name and the child disc', () => {
    expect(captionChars(COL_W)).toBeLessThan(LABEL_CHARS)
    expect(captionChars(MAX_COL_W)).toBeGreaterThan(captionChars(COL_W))
    expect(captionChars(COL_W) * CAP_CHAR_W + LABEL_HALF + 21).toBeLessThanOrEqual(COL_W)
  })
})

// A resource group or project started "What it can reach": its own columns, so the start, its projects and their servers never share one.
describe('container starts (QA H1)', () => {
  const rgItems = (projects: number, servers: number): LayoutItem[] => {
    const it: LayoutItem[] = [{ path: 'rg', parent: null, column: containerColumns('resource_group').of({ container: 'resource_group' }) }]
    for (let p = 0; p < projects; p++) {
      it.push({ path: `rg/p${p}`, parent: 'rg', column: containerColumns('resource_group').of({ container: 'project' }) })
      for (let s = 0; s < servers; s++) it.push({ path: `rg/p${p}/s${s}`, parent: `rg/p${p}`, column: containerColumns('resource_group').of({}) })
    }
    return it
  }
  it('a resource group is column 0, its projects column 1 and everything else column 2; a project is column 0 and its resources column 1', () => {
    const rg = containerColumns('resource_group')
    expect(rg.heads).toEqual(['Resource group', 'Projects', 'Resources'])
    expect([rg.of({ container: 'resource_group' }), rg.of({ container: 'project' }), rg.of({})]).toEqual([0, 1, 2])
    const pr = containerColumns('project')
    expect(pr.heads).toEqual(['Project', 'Resources'])
    expect([pr.of({ container: 'project' }), pr.of({})]).toEqual([0, 1])
  })
  describe.each([1440, 2200])('on a %i px canvas', width => {
    it.each([['resource group', rgItems(4, 3), 3], ['project', rgItems(1, 8).slice(1).map((x, i) => ({ ...x, parent: i === 0 ? null : 'rg/p0', column: i === 0 ? 0 : 1 })), 2]] as [string, LayoutItem[], number][])('%s: no two node, caption or edge label boxes overlap and no node shares a column with its parent', (_n, items, columns) => {
      const { lay, boxes } = boxesFor(items, width, columns)
      const clashes: string[] = []
      for (let i = 0; i < boxes.length; i++) for (let j = i + 1; j < boxes.length; j++) if (hit(boxes[i], boxes[j])) clashes.push(`${boxes[i].what} x ${boxes[j].what}`)
      expect(clashes).toEqual([])
      for (const it of items) if (it.parent) expect(lay.pos[it.path].x).toBeGreaterThan(lay.pos[it.parent].x)      // links run left to right, never backwards
    })
  })
})

describe('a tall start sits at the top (spec opening state)', () => {
  it('a resource group with 206 leaves has its root at the first row, inside the first 900 px at 1440', () => {
    const items: LayoutItem[] = [{ path: 'rg', parent: null, column: 0 }]
    for (let p = 0; p < 4; p++) { items.push({ path: `rg/p${p}`, parent: 'rg', column: 1 }); for (let s = 0; s < 50; s++) items.push({ path: `rg/p${p}/s${s}`, parent: `rg/p${p}`, column: 2 }) }
    const gap = gapFor(3, 1440)
    const lay = layoutTree(items, 3, 0, gap, offsetFor(3, 1440, gap), undefined, true)
    expect(lay.pos.rg.y).toBe(PAD_TOP + HEADER_H)
    expect(lay.pos.rg.y).toBeLessThan(900)
    expect(lay.pos['rg/p0'].y).toBeGreaterThan(lay.pos.rg.y - 1)
    expect(layoutTree(items, 3, 0, gap, 0).pos.rg.y).toBeGreaterThan(900)       // without it the root is half way down the tall column
  })
})
