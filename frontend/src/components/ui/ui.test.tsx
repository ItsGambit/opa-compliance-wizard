import { useState } from 'react'
import { act, fireEvent, render, screen, within } from '@testing-library/react'
import { afterEach, beforeEach, describe, expect, it, vi } from 'vitest'
import { Badge } from './Badge'
import { EvidenceStrip } from './EvidenceStrip'
import { ExpandableRow, GroupRow, TD, TH, TR, Table } from './DataTable'
import { Note } from './Note'
import { PageHeader } from './PageHeader'
import { Segmented } from './Segmented'
import { SettingsRow } from './SettingsRow'
import { Sparkline } from './Sparkline'
import { StatusBadge } from '../StatusBadge'

function mockMedia(narrow: boolean) {
  window.matchMedia = vi.fn().mockImplementation((q: string) => ({
    matches: narrow && q.includes('max-width'), media: q, addEventListener: () => {}, removeEventListener: () => {},
  })) as unknown as typeof window.matchMedia
}

describe('Badge', () => {
  it('shows its word, with the dot hidden from assistive technology', () => {
    const { container } = render(<Badge tone="ok" dot>Completed</Badge>)
    expect(screen.getByText('Completed')).toBeTruthy()
    expect(container.querySelector('[aria-hidden="true"]')).toBeTruthy()
  })
  it('passes its title through', () => {
    render(<Badge tone="outline" title="Why">CC6.1</Badge>)
    expect(screen.getByTitle('Why').textContent).toBe('CC6.1')
  })
  it('StatusBadge keeps its labels', () => {
    render(<><StatusBadge label="Created" variant="created" /><StatusBadge label="Gone" variant="deleted" /></>)
    expect(screen.getByText('Created')).toBeTruthy()
    expect(screen.getByText('Gone')).toBeTruthy()
  })
})

describe('Note', () => {
  it('is a status unless it is told to be an alert', () => {
    render(<><Note tone="info">Info</Note><Note tone="bad" role="alert">Bad</Note></>)
    expect(screen.getByRole('status').textContent).toContain('Info')
    expect(screen.getByRole('alert').textContent).toContain('Bad')
  })
})

describe('Sparkline', () => {
  it('describes itself in one sentence', () => {
    render(<Sparkline values={[4, 6, null, 9]} label="People with Okta admin roles" />)
    expect(screen.getByRole('img').getAttribute('aria-label')).toBe('People with Okta admin roles. First 4, last 9, lowest 4, highest 9 over 3 snapshots.')
  })
  it('breaks the line at a null', () => {
    const { container } = render(<Sparkline values={[1, 2, null, 3, 4]} label="x" />)
    expect(container.querySelectorAll('path')).toHaveLength(2)
  })
  it('renders nothing with fewer than two numbers', () => {
    const { container } = render(<Sparkline values={[5, null]} label="x" />)
    expect(container.firstChild).toBeNull()
  })
})

describe('EvidenceStrip', () => {
  it('is a labelled region with an intro and cells; a cell with onOpen is a named button', () => {
    const onOpen = vi.fn()
    render(<EvidenceStrip aria-label="Privileged people" intro={{ title: 'Privileged people', body: 'From the sealed snapshot.', when: 'As of today' }}
      cells={[
        { key: 'a', label: 'Hold both', value: 3, tone: 'flag', onOpen, openLabel: 'Open the 3 people who hold both', evidence: 'Okta and OPA' },
        { key: 'b', label: 'Admins', value: 7, unit: 'people', spark: [1, 2, 3], sparkLabel: 'Admins' },
        { key: 'c', label: 'Zero', value: 0 },
      ]} />)
    expect(screen.getByRole('region', { name: 'Privileged people' })).toBeTruthy()
    fireEvent.click(screen.getByRole('button', { name: '3: Open the 3 people who hold both' }))
    expect(onOpen).toHaveBeenCalled()
    expect(screen.getAllByRole('img')).toHaveLength(1)           // only the cell with a series gets a line
    expect(screen.getByText('As of today')).toBeTruthy()
    expect(screen.queryByRole('button', { name: /Zero/ })).toBeNull()
  })
})

describe('EvidenceStrip layout (5.57.0)', () => {
  it('is one band at 1040 px of its own width and up: one column per cell, no row rule, and a wider intro column', () => {
    render(<EvidenceStrip aria-label="Band" intro={{ title: 'T', body: 'b' }} cells={[1, 2, 3, 4, 5, 6].map(n => ({ key: `k${n}`, label: `L${n}`, value: n }))} />)
    const grid = screen.getByRole('region', { name: 'Band' }).firstElementChild as HTMLElement
    expect(grid.className).toContain('@min-[1040px]:grid-cols-[var(--strip-cols)]')
    expect((screen.getByRole('region', { name: 'Band' }) as HTMLElement).style.getPropertyValue('--strip-cols')).toBe('minmax(0,1.25fr) repeat(6,minmax(0,1fr))')
    for (const cell of Array.from(grid.children)) expect((cell as HTMLElement).className).toContain('@min-[1040px]:border-b-0')
  })
  it('a lead cell takes a whole row below the band width, so the rest lay out evenly and none is left alone', () => {
    render(<EvidenceStrip aria-label="Lead" cells={[{ key: 'now', label: 'Now', value: 9, lead: true }, ...[1, 2, 3, 4, 5, 6].map(n => ({ key: `k${n}`, label: `L${n}`, value: n }))]} />)
    const cells = Array.from((screen.getByRole('region', { name: 'Lead' }).firstElementChild as HTMLElement).children) as HTMLElement[]
    expect(cells[0].className).toContain('col-span-2')
    expect(cells.slice(1).some(c => c.className.includes('col-span-2') || c.className.includes('@min-[760px]:col-span-3'))).toBe(false)
  })
})

describe('Table', () => {
  afterEach(() => vi.restoreAllMocks())
  it('names the table and gives header cells their scope', () => {
    render(<Table caption="Reports"><thead><tr><TH>Report</TH><TH align="right">Events</TH></tr></thead><tbody><TR><TD>A</TD><TD num>1,000</TD></TR></tbody></Table>)
    expect(screen.getByRole('table', { name: 'Reports' })).toBeTruthy()
    expect(screen.getAllByRole('columnheader')).toHaveLength(2)
  })
  it('is not a scroll region until it actually overflows, then it is a named, focusable region', () => {
    vi.spyOn(HTMLElement.prototype, 'scrollWidth', 'get').mockReturnValue(900)
    vi.spyOn(HTMLElement.prototype, 'clientWidth', 'get').mockReturnValue(390)
    render(<Table aria-label="Changes" compact="scroll" minWidth={640}><tbody><TR><TD>x</TD></TR></tbody></Table>)
    const region = screen.getByRole('region', { name: 'Changes, scrolls sideways' })
    expect(region.getAttribute('tabindex')).toBe('0')
    expect(screen.getByRole('table', { name: 'Changes' })).toBeTruthy()
  })
  it('has no region role when it fits', () => {
    render(<Table aria-label="Changes" compact="scroll"><tbody><TR><TD>x</TD></TR></tbody></Table>)
    expect(screen.queryByRole('region')).toBeNull()
  })
  it('a group row spans the table', () => {
    render(<Table aria-label="t"><tbody><GroupRow colSpan={4}>Access controls, CC6</GroupRow></tbody></Table>)
    expect(screen.getByText('Access controls, CC6').getAttribute('colspan')).toBe('4')
  })
})

describe('ExpandableRow', () => {
  function Demo() {
    const [open, setOpen] = useState(false)
    return (
      <Table aria-label="Audit"><tbody>
        <ExpandableRow id="row1" expanded={open} onToggle={() => setOpen(o => !o)} label="settings.unlocked" colSpan={3}
          cells={<><TD>settings.unlocked</TD><TD>10:00</TD></>} detail={<dl><dt>Actor</dt><dd>user@example.com</dd></dl>} />
      </tbody></Table>
    )
  }
  it('toggles aria-expanded and mounts the detail only while open', () => {
    render(<Demo />)
    const btn = screen.getByRole('button', { name: 'Show details: settings.unlocked' })
    expect(btn.getAttribute('aria-expanded')).toBe('false')
    expect(btn.getAttribute('aria-controls')).toBeNull()   // 5.56.0 r2: it names the detail only while the detail exists
    expect(screen.queryByText('user@example.com')).toBeNull()
    fireEvent.click(btn)
    expect(btn.getAttribute('aria-expanded')).toBe('true')
    expect(screen.getByText('user@example.com')).toBeTruthy()
    expect(btn.getAttribute('aria-controls')).toBe('row1-detail')
    expect(document.getElementById('row1-detail')).toBeTruthy()
    fireEvent.click(btn)
    expect(document.getElementById('row1-detail')).toBeNull()
  })
})


describe('SettingsRow', () => {
  it('uses a real label when htmlFor is given, and links the description by id', () => {
    render(<SettingsRow id="r1" title="Run time (UTC)" htmlFor="rt" description="Daily start"><input id="rt" aria-describedby="r1-desc" /></SettingsRow>)
    expect(screen.getByLabelText('Run time (UTC)')).toBeTruthy()
    expect(screen.getByText('Daily start').id).toBe('r1-desc')
  })
  it('is a heading when there is no control to label', () => {
    render(<SettingsRow title="Evidence chain"><span>ok</span></SettingsRow>)
    expect(screen.getByRole('heading', { name: 'Evidence chain', level: 3 })).toBeTruthy()
  })
})

describe('Segmented', () => {
  const options = [{ value: 'a', label: 'Resources', count: 3 }, { value: 'b', label: 'Users' }, { value: 'c', label: 'Groups' }]
  it('is a named group of toggle buttons (not tabs) and reports a press', () => {
    const onChange = vi.fn()
    render(<Segmented label="View" value="a" options={options} onChange={onChange} />)
    expect(screen.getByRole('group', { name: 'View' })).toBeTruthy()
    expect(screen.queryByRole('tab')).toBeNull()
    expect(screen.getByRole('button', { name: /Resources/ }).getAttribute('aria-pressed')).toBe('true')
    expect(screen.getByRole('button', { name: 'Users' }).getAttribute('aria-pressed')).toBe('false')
    fireEvent.click(screen.getByRole('button', { name: 'Users' }))
    expect(onChange).toHaveBeenCalledWith('b')
  })
  it('arrow keys, Home and End move focus without pressing', () => {
    const onChange = vi.fn()
    render(<Segmented label="View" value="a" options={options} onChange={onChange} />)
    const first = screen.getByRole('button', { name: /Resources/ })
    first.focus()
    fireEvent.keyDown(first, { key: 'ArrowRight' })
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Users' }))
    fireEvent.keyDown(document.activeElement!, { key: 'End' })
    expect(document.activeElement).toBe(screen.getByRole('button', { name: 'Groups' }))
    fireEvent.keyDown(document.activeElement!, { key: 'ArrowRight' })
    expect(document.activeElement).toBe(first)
    expect(onChange).not.toHaveBeenCalled()
  })
})

describe('PageHeader', () => {
  beforeEach(() => mockMedia(false))
  it('has one h1, a group label, a count and a subtitle', () => {
    render(<PageHeader group="Evidence" title="Compliance Reports" count="12 reports" subtitle="Audit evidence." />)
    expect(screen.getByRole('heading', { level: 1, name: 'Compliance Reports' })).toBeTruthy()
    expect(screen.getByText('Evidence')).toBeTruthy()
    expect(screen.getByText('12 reports')).toBeTruthy()
  })
  it('shows every action on a wide screen', () => {
    render(<PageHeader title="T" actions={<button>Export</button>} moreActions={[{ key: 'e', label: 'Export', onSelect: () => {} }]} primary={<button>Refresh</button>} />)
    expect(screen.getByRole('button', { name: 'Export' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'More actions' })).toBeNull()
  })
  it('under 760 px keeps the primary action and folds the rest into a "More actions" menu', () => {
    mockMedia(true)
    const onSelect = vi.fn()
    render(<PageHeader title="T" actions={<button>Export</button>} moreActions={[{ key: 'e', label: 'Export CSV', onSelect }]} primary={<button>Refresh</button>} />)
    expect(screen.getByRole('button', { name: 'Refresh' })).toBeTruthy()
    expect(screen.queryByRole('button', { name: 'Export' })).toBeNull()
    fireEvent.click(screen.getByRole('button', { name: 'More actions' }))
    act(() => { fireEvent.click(within(screen.getByRole('menu')).getByRole('menuitem', { name: 'Export CSV' })) })
    expect(onSelect).toHaveBeenCalled()
  })
  it('never hides actions when the page gives no menu items', () => {
    mockMedia(true)
    render(<PageHeader title="T" actions={<button>Export</button>} />)
    expect(screen.getByRole('button', { name: 'Export' })).toBeTruthy()
  })
})

describe('Table narrow columns (5.56.0 r3)', () => {
  it('a narrow-only header is not hidden by the hide mode, and each row has as many cells as the header has columns', () => {
    render(
      <Table aria-label="demo" compact="hide">
        <thead><tr><TH narrow><span className="sr-only">Show details</span></TH><TH keep>Name</TH><TH>Secondary</TH><TH keep>Status</TH></tr></thead>
        <tbody>
          <ExpandableRow id="r1" narrowOnly expanded={false} onToggle={() => {}} label="one" colSpan={4}
            cells={<><TD keep>one</TD><TD>second</TD><TD keep>ok</TD></>} detail={<span>more</span>} />
        </tbody>
      </Table>,
    )
    const heads = screen.getAllByRole('columnheader', { hidden: true })
    const narrow = heads[0]
    expect(narrow.className).toContain('@min-[760px]:hidden')       // hidden on a wide table only
    expect(narrow.className).not.toContain('@max-[760px]:hidden')   // never hidden on a narrow one
    expect(heads[2].className).toContain('@max-[760px]:hidden')      // an ordinary column still hides
    const row = screen.getByRole('button', { name: 'Show details: one' }).closest('tr')!
    expect(row.children.length).toBe(heads.length)
    // The toggle cell and its header hide together, so the columns line up at both widths.
    expect(row.children[0].className).toContain('@min-[760px]:hidden')
    expect(row.children[2].className).toContain('@max-[760px]:hidden')
  })
})
