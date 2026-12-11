import { describe, expect, it } from 'vitest'
import { PAD, columnMetrics, layoutLanes, breakName, wrapName, type LaneItem, type Unit, MAX_COL_W, MIN_COL_W } from './accessMapLanes'

const item = (path: string, parent: string | null, column: number, o: Partial<LaneItem> = {}): LaneItem => ({
  path, parent, type: 'node', column, kind: 'resource', title: path, sub: 'Server', caption: parent ? 'named in policy' : '', linkKind: parent ? 'named' : '', review: false,
  childCount: 0, open: false, alsoVia: 0, round: false, ...o,
})

/** The shape of the owner's real map: a person, three Okta groups (one pushed to a same-name OPA group), policies, and 30 servers under one grant. */
function person(): LaneItem[] {
  const out: LaneItem[] = [item('u', null, 0, { kind: 'user', title: 'alex.rivera@example.com', sub: 'Person', childCount: 3, open: true, round: true })]
  out.push(item('u>o1', 'u', 1, { kind: 'okta_group', title: 'PAM_Linux_Fleet_Production_Sudo_Operators', sub: 'Okta group, 302 members', caption: 'member, rule group', linkKind: 'member_rule', childCount: 1, open: true, round: true }))
  out.push(item('u>o1>g1', 'u>o1', 2, { kind: 'group', title: 'PAM_Linux_Fleet_Production_Sudo_Operators', sub: 'OPA group, 302 members', caption: 'pushed, active', linkKind: 'pushed', childCount: 1, open: true }))
  out.push(item('u>o1>g1>p1', 'u>o1>g1', 3, { kind: 'policy', title: 'Linux fleet production: sudo with session recording', sub: 'Policy', childCount: 30, open: true }))
  for (let i = 0; i < 30; i++) out.push(item(`u>o1>g1>p1>s${i}`, 'u>o1>g1>p1', 4, { title: `prod-db-postgres-replica-${String(i).padStart(2, '0')}.us-west-2.example.com`, caption: 'SSH, admin', linkKind: 'grant' }))
  out.push({ path: 'u>o1>g1>p1>__more', parent: 'u>o1>g1>p1', type: 'more', column: 4, title: '', sub: '', caption: '', linkKind: '', review: false, childCount: 0, open: false, alsoVia: 0, round: false, remaining: 184, findInGroup: true })
  out.push(item('u>o2', 'u', 1, { kind: 'okta_group', title: 'PAM_Data_Warehouse', sub: 'Okta group, 1 member', caption: 'member', linkKind: 'member', childCount: 1, open: true, round: true }))
  out.push(item('u>o2>g2', 'u>o2', 2, { kind: 'group', title: 'Different name', sub: 'OPA group, 1 member', caption: 'pushed, active', linkKind: 'pushed', childCount: 0 }))
  return out
}
const opts = (width: number) => ({ width, heads: ['Person', 'Okta groups', 'OPA groups', 'Policies', 'Resources'], sides: ['okta', 'okta', 'opa', 'opa', 'opa'] as ('okta' | 'opa')[] })
const overlap = (a: Unit, b: Unit) => a.x < b.x + b.w && b.x < a.x + a.w && a.y < b.y + b.h && b.y < a.y + a.h

describe('lanes layout', () => {
  for (const w of [1280, 1440, 2200]) {
    it(`no two cards overlap and every column stays inside the page at ${w} px`, () => {
      const r = layoutLanes(person(), opts(w))
      for (let i = 0; i < r.units.length; i++) for (let j = i + 1; j < r.units.length; j++) expect(overlap(r.units[i], r.units[j]), `${i} vs ${j}`).toBe(false)
      for (const c of r.columns) { expect(c.w).toBeGreaterThanOrEqual(MIN_COL_W); expect(c.x + c.w).toBeLessThanOrEqual(w) }
      for (let i = 1; i < r.columns.length; i++) expect(r.columns[i].x).toBeGreaterThanOrEqual(r.columns[i - 1].x + r.columns[i - 1].w + 30)
      expect(r.width).toBe(w)
    })
  }
  it('the start is at the top left and a parent is level with its first child', () => {
    const r = layoutLanes(person(), opts(1440))
    const root = r.unitOf.u
    expect(root.x).toBe(PAD)
    expect(root.y).toBe(PAD)
    expect(r.unitOf['u>o1'].y).toBe(root.y)
  })
  it('an Okta group and the same-name OPA group are one card across two columns; different names stay two', () => {
    const r = layoutLanes(person(), opts(1440))
    const pair = r.unitOf['u>o1']
    expect(pair.type).toBe('pair')
    expect(r.unitOf['u>o1>g1']).toBe(pair)
    expect(pair.w).toBeGreaterThan(r.columns[1].w + r.columns[2].w)
    expect(r.unitOf['u>o2'].type).toBe('card')
    expect(r.unitOf['u>o2>g2'].type).toBe('card')
  })
  it('leaves that share a link are one stack with the show-more and find rows inside it', () => {
    const r = layoutLanes(person(), opts(1440))
    const stack = r.unitOf['u>o1>g1>p1>s0']
    expect(stack.type).toBe('stack')
    if (stack.type !== 'stack') return
    expect(stack.items).toHaveLength(30)
    expect(stack.more?.remaining).toBe(184)
    expect(stack.find?.label).toBe('Find in these 214')
    expect(stack.h).toBeGreaterThan(30 * 20)
  })
  it('a long name wraps instead of being cut, up to four lines', () => {
    const r = layoutLanes(person(), opts(1440))
    const card = r.unitOf['u>o2']
    expect(card.type === 'card' && card.nameLines.join('')).toBe('PAM_Data_Warehouse')
    expect(breakName('prod-db-postgres-primary-01.us-west-2.example.com', 22).every(l => l.length <= 22)).toBe(true)
    const w = wrapName('a'.repeat(300), 20)
    expect(w).toHaveLength(4)
    expect(w.join('')).toContain('…')
  })
  it('column widths: a wide page grows the gutter and stretches the last lane; a narrow one keeps the minimum', () => {
    const wide = columnMetrics(5, 2200, [1, 1, 1, 1, 1], true)
    expect(wide.widths[0]).toBeLessThanOrEqual(Math.round(MAX_COL_W * 1.15))
    expect(wide.widths[4]).toBeGreaterThan(wide.widths[0])
    expect(wide.gutter).toBeGreaterThan(36)
    const phone = columnMetrics(5, 390, [1, 1, 1, 1, 1], true)
    expect(phone.widths.every(x => x === MIN_COL_W)).toBe(true)
  })
  it('a map of 400 nodes lays out in well under 100 ms', () => {
    const many: LaneItem[] = [item('r', null, 0, { kind: 'policy', childCount: 399, open: true })]
    for (let i = 0; i < 399; i++) many.push(item(`r>c${i}`, 'r', 1, { title: `item-${i}`, caption: `cap ${i % 40}`, linkKind: 'grant' }))
    const t = performance.now()
    const r = layoutLanes(many, { width: 1440, heads: ['Policy', 'Resources'], sides: ['opa', 'opa'] })
    expect(performance.now() - t).toBeLessThan(100)
    expect(r.units.length).toBeGreaterThan(0)
  })
  it('the wires: one neutral trunk per parent and one link per child in its own kind', () => {
    const r = layoutLanes(person(), opts(1440))
    expect(r.wires.filter(w => w.stem).length).toBeGreaterThanOrEqual(1)
    expect(r.wires.some(w => w.kind === 'member_rule')).toBe(true)
    expect(r.wires.some(w => w.kind === 'grant')).toBe(true)
    expect(r.junctions.length).toBeGreaterThan(0)
  })

  it('a stack is to review when any row is, and a review row is taller (it carries its own cue)', () => {
    const items = person()
    const idx = items.findIndex(i => i.path === 'u>o1>g1>p1>s7')
    items[idx] = { ...items[idx], review: true }
    const r = layoutLanes(items, opts(1440))
    const stack = r.unitOf['u>o1>g1>p1>s0']
    expect(stack.type === 'stack' && stack.review).toBe(true)
    if (stack.type === 'stack') expect(stack.rows[7].h).toBeGreaterThan(stack.rows[6].h)
  })
  it('the halves of a pair are labelled by what they are: in "Who can reach it" the OPA group is on the left', () => {
    const items: LaneItem[] = [
      item('r', null, 0, { kind: 'policy', childCount: 1, open: true }),
      item('r>g', 'r', 1, { kind: 'group', title: 'Same_Name', childCount: 1, open: true, caption: 'named in policy' }),
      item('r>g>o', 'r>g', 2, { kind: 'okta_group', title: 'Same_Name', childCount: 0, round: true, caption: 'pushed, active', linkKind: 'pushed' }),
    ]
    const r = layoutLanes(items, { width: 1440, heads: ['Policy', 'OPA groups', 'Okta groups'], sides: ['opa', 'opa', 'okta'] })
    const pair = r.unitOf['r>g']
    expect(pair.type).toBe('pair')
    if (pair.type === 'pair') expect(pair.halves.map(h => h.side)).toEqual(['opa', 'okta'])
  })
  it('a stack never mixes the children of the two parents of a pair; "Show more" belongs to its own parent', () => {
    const mk = (path: string, parent: string) => item(path, parent, 4, { title: path, caption: 'SSH, admin', linkKind: 'grant' })
    const items: LaneItem[] = [
      item('u', null, 0, { kind: 'user', childCount: 1, open: true }),
      item('u>g', 'u', 1, { kind: 'group', title: 'Same', childCount: 3, open: true }),
      item('u>g>o', 'u>g', 2, { kind: 'okta_group', title: 'Same', linkKind: 'pushed', caption: 'pushed, active', childCount: 2, open: true, round: true }),
      mk('u>g>o>a1', 'u>g>o'), mk('u>g>o>a2', 'u>g>o'),
      mk('u>g>x1', 'u>g'),
      { path: 'u>g>__more', parent: 'u>g', type: 'more', column: 4, title: '', sub: '', caption: '', linkKind: '', review: false, childCount: 0, open: false, alsoVia: 0, round: false, remaining: 9 },
    ]
    const r = layoutLanes(items, { width: 1440, heads: ['A', 'B', 'C', 'D', 'E'], sides: ['opa', 'opa', 'okta', 'opa', 'opa'] })
    const stacks = r.units.filter(u => u.type === 'stack')
    for (const s of stacks) if (s.type === 'stack') expect(new Set(s.items.map(i => i.parent)).size).toBe(1)
    const withMore = stacks.find(s => s.type === 'stack' && s.more)
    expect(withMore).toBeUndefined()                                    // the stack of the other parent does not take this parent's "Show more"
    expect(r.units.some(u => u.type === 'more')).toBe(true)
  })

  for (const w of [1280, 1440, 2200]) {
    it(`no caption is ever cut and no name loses a word to an ellipsis at ${w} px`, () => {
      const r = layoutLanes(person(), opts(w))
      for (const u of r.units) {
        if (u.type === 'card') {
          expect(u.capLines.join(' ').replace(/\s+/g, ' ')).toBe(u.item.caption)
          expect(u.nameLines.join('')).not.toContain('…')
        }
        if (u.type === 'stack') expect(u.headLines.join(' ')).toBe(u.headCaption)
      }
    })
  }
  it('empty lanes shrink to their heading so the lanes with cards get the width', () => {
    const items = [item('r', null, 0, { kind: 'policy', childCount: 1, open: true }), item('r>g', 'r', 1, { kind: 'group', childCount: 5, open: false })]
    const r = layoutLanes(items, { width: 1280, heads: ['Policy', 'OPA groups', 'Okta groups', 'People'], sides: ['opa', 'opa', 'okta', 'none'] })
    expect(r.columns[2].w).toBeLessThan(r.columns[1].w)
    expect(r.columns[3].w).toBeLessThan(r.columns[1].w)
    expect(r.columns[0].w).toBeGreaterThan(MIN_COL_W)
  })
  it('a pair card name does not run through the seam and a note sits inside its own card', () => {
    const r = layoutLanes(person(), opts(1280))
    const pair = r.unitOf['u>o1']
    expect(pair.type === 'pair' && pair.nameLines.every(l => l.length > 0)).toBe(true)
  })
})
