import { useContext, useId, useState, type ReactNode } from 'react'
import { ChevronDown, Minus, Plus, TriangleAlert } from 'lucide-react'
import type { HistoryDiffPart, HistoryOp, HistoryPerson } from '../../types/changeHistory'
import { fieldLabel, sectionLabel, valueText } from '../../utils/changeHistory'
import { OKTA_ID, PeopleContext, PersonRef, personText, withPeople } from './PersonRef'

type Kind = 'added' | 'removed' | 'changed' | 'unknown'
const KIND_STYLE: Record<Kind, { word: string; box: string; glyph: ReactNode }> = {
  added: { word: 'Added', box: 'bg-win-soft text-win', glyph: <Plus size={12} aria-hidden="true" /> },
  removed: { word: 'Removed', box: 'bg-loss-soft text-loss', glyph: <Minus size={12} aria-hidden="true" /> },
  changed: { word: 'Changed', box: 'bg-warn-soft text-warn', glyph: <span aria-hidden="true" className="text-xs font-bold leading-none">~</span> },
  unknown: { word: 'Unknown', box: 'bg-neutral-soft text-neutral', glyph: <TriangleAlert size={12} aria-hidden="true" /> },
}
const HATCH = { backgroundImage: 'repeating-linear-gradient(135deg, transparent 0 6px, var(--color-border) 6px 7px)' }

/** The legend: glyph and word for each kind, so colour is never the only signal. */
export function DiffLegend() {
  return (
    <ul className="m-0 flex list-none flex-wrap items-center gap-x-4 gap-y-1.5 p-0 text-[0.8125rem] text-text-dim" aria-label="Legend">
      {(['added', 'removed', 'changed'] as const).map(k => <li key={k} className="inline-flex items-center gap-1.5"><span className={`inline-flex h-5 w-5 items-center justify-center rounded ${KIND_STYLE[k].box}`}>{KIND_STYLE[k].glyph}</span>{KIND_STYLE[k].word}</li>)}
      <li className="inline-flex items-center gap-1.5"><span aria-hidden="true" className="inline-block h-5 w-5 rounded border border-dashed border-border-input" style={HATCH} />Unknown: not read</li>
    </ul>
  )
}

interface Row { key: string; section: string; kind: Kind; name: ReactNode; sub: ReactNode; before: ReactNode; after: ReactNode; aria: string }

/** `raw` keeps the text exactly as stored (the "Show the full value" view); otherwise a single line may name the Okta users and groups in it. */
function Pre({ v, raw = false, other }: { v: unknown; raw?: boolean; other?: { value: unknown; side: 'before' | 'after' } }) {
  const t = valueText(v)
  if (raw) return t.includes('\n') ? <pre className="m-0 max-h-60 overflow-auto whitespace-pre-wrap break-words font-mono text-xs text-text">{t}</pre> : <span className="break-words">{t}</span>
  // a list of ids is a list of people: one per line, each with its name (5.69.0); other structures keep their JSON with the ids named in place
  if (Array.isArray(v) && v.length > 0 && v.every(x => typeof x === 'string') && v.some(x => OKTA_ID.test(x as string))) {
    const was = Array.isArray(other?.value) ? new Set(other!.value as unknown[]) : null
    return <ul className="m-0 flex list-none flex-col gap-1.5 p-0">{(v as string[]).map((x, i) => <li key={i} className="break-words">{OKTA_ID.test(x) ? <PersonRef id={x} mark={was && !was.has(x) ? (other!.side === 'before' ? 'removed' : 'added') : undefined} /> : x}</li>)}</ul>
  }
  if (t.includes('\n')) return <pre className="m-0 max-h-60 overflow-auto whitespace-pre-wrap break-words font-mono text-xs text-text">{withPeople(t)}</pre>
  return <span className="break-words">{OKTA_ID.test(t) ? <PersonRef id={t} /> : withPeople(t)}</span>
}

/** "path: value" lines for a nested value (arrays joined with commas); the raw JSON stays one click away. */
function flatten(value: unknown, prefix = '', out: string[] = [], depth = 0): string[] {
  if (value !== null && typeof value === 'object' && !Array.isArray(value) && depth < 6) {
    for (const [k, v] of Object.entries(value as Record<string, unknown>)) flatten(v, prefix ? `${prefix}.${k}` : k, out, depth + 1)
  } else out.push(`${prefix}: ${Array.isArray(value) ? value.map(v => valueText(v)).join(', ') || '(none)' : valueText(value)}`)
  return out.slice(0, 40)
}

/** A path line breaks after a dot (a break opportunity), not in the middle of a word. */
function breakAtDots(line: string): ReactNode {
  const at = line.indexOf(': ')
  const path = at < 0 ? line : line.slice(0, at)
  const rest = at < 0 ? '' : line.slice(at)
  return <>{path.split('.').map((seg, i) => <span key={i}>{i > 0 && <>.<wbr /></>}{seg}</span>)}{withPeople(rest)}</>
}

function Facts({ label, value }: { label: string; value: unknown }) {
  const lines = flatten(value)
  return (
    <div>
      <span className="text-text-dim">{label}</span>
      <ul className="m-0 list-none p-0 font-mono text-xs text-text">{lines.map((l, i) => <li key={i} className="break-words">{breakAtDots(l)}</li>)}</ul>
      <details className="mt-0.5 text-xs"><summary className="cursor-pointer text-accent-text">Show the full value<span className="sr-only"> of {label.toLowerCase()}</span></summary><Pre v={value} raw /></details>
    </div>
  )
}

function ruleFacts(rule: unknown): ReactNode {
  const r = (rule && typeof rule === 'object' ? rule : {}) as Record<string, unknown>
  return (
    <div className="flex flex-col gap-1.5">
      {r.status !== undefined && <div><span className="font-semibold">Status</span> {valueText(r.status)}</div>}
      {r.conditions != null && <Facts label="Conditions" value={r.conditions} />}
      {r.actions != null && <Facts label="Actions" value={r.actions} />}
    </div>
  )
}

function rowsFor(ops: HistoryOp[], unknown: string[], net: string[], names: Record<string, string | null>, people: Record<string, HistoryPerson> = {}): { rows: Row[]; moved: HistoryOp[] } {
  const rows: Row[] = []
  const moved: HistoryOp[] = []
  ops.forEach((o, i) => {
    const key = `${o.section}-${o.op}-${o.id ?? o.field ?? i}-${i}`
    if (o.section === 'core') {
      const nested = (o.fields ?? []).length > 0
      rows.push({ key, section: 'core', kind: 'changed', name: fieldLabel(o.field ?? ''), sub: 'Setting', aria: `Setting ${fieldLabel(o.field ?? '')}, changed`,
        before: nested ? <NestedFields fields={o.fields!} side="before" /> : <span className="line-through decoration-loss/60"><Pre v={o.before} /></span>,
        after: nested ? <NestedFields fields={o.fields!} side="after" /> : <Pre v={o.after} /> })
    } else if (o.section === 'rules') {
      if (o.op === 'moved') { moved.push(o); return }
      if (o.op === 'added') rows.push({ key, section: 'rules', kind: 'added', name: o.name ?? o.id ?? 'Rule', sub: 'Rule', aria: `Rule ${o.name ?? o.id}, added`, before: <span className="text-text-dim">Not present</span>, after: <div><div className="font-semibold">Added at position {o.position}</div>{ruleFacts(o.after)}</div> })
      else if (o.op === 'removed') rows.push({ key, section: 'rules', kind: 'removed', name: o.name ?? o.id ?? 'Rule', sub: 'Rule', aria: `Rule ${o.name ?? o.id}, removed`, before: <div><div className="font-semibold">Was at position {o.position}</div>{ruleFacts(o.before)}</div>, after: <span className="text-text-dim">Not present</span> })
      else rows.push({ key, section: 'rules', kind: 'changed', name: o.name ?? o.id ?? 'Rule', sub: 'Rule', aria: `Rule ${o.name ?? o.id}, changed`, before: <NestedFields fields={o.fields ?? []} side="before" />, after: <NestedFields fields={o.fields ?? []} side="after" /> })
    } else {
      const noun = o.section === 'app_ids' ? 'App' : o.section === 'groups' ? 'Group' : 'User'
      const attr = (v: unknown) => (v === undefined || v === null ? '' : o.section === 'groups' ? ` (priority ${valueText(v)})` : o.section === 'direct_users' ? ` (${valueText(v)})` : '')
      const isPerson = (o.section === 'groups' || o.section === 'direct_users') && !!o.id
      rows.push({ key, section: o.section, kind: o.op === 'added' ? 'added' : o.op === 'removed' ? 'removed' : 'changed',
        name: isPerson ? <PersonRef id={o.id!} block /> : (o.section === 'app_ids' && o.id && names[o.id]) || o.id || '',
        sub: isPerson ? noun : o.section === 'app_ids' && o.id && names[o.id] ? `${noun} · ${o.id}` : noun, aria: `${noun} ${isPerson ? personText(o.id!, people[o.id!]) : o.id}, ${o.op}`,
        before: o.op === 'added' ? <span className="text-text-dim">Not present</span> : <span>{o.op === 'changed' ? `Assigned${attr(o.before)}` : `${o.section === 'app_ids' ? 'Mapped' : 'Assigned'}${attr(o.before)}`}</span>,
        after: o.op === 'removed' ? <span className="text-text-dim">Not present</span> : <span>{o.section === 'app_ids' ? 'Mapped' : 'Assigned'}{attr(o.after)}</span> })
    }
  })
  for (const u of unknown) rows.push({ key: `unknown-${u}`, section: u, kind: 'unknown', name: sectionLabel(u), sub: 'Not fully read', aria: `${sectionLabel(u)}, unknown`,
    before: <span className="text-text-dim">Not read, cannot say</span>, after: <span className="text-text-dim">Not read, cannot say</span> })
  void net
  return { rows, moved }
}

function NestedFields({ fields, side }: { fields: { path: string; op: string; before: unknown; after: unknown }[]; side: 'before' | 'after' }) {
  if (fields.length === 0) return <span className="text-text-dim">{side === 'before' ? 'Earlier value' : 'New value'}: see the full value in the sealed item</span>
  return (
    <ul className="m-0 flex list-none flex-col gap-1.5 p-0">
      {fields.map((f, i) => (
        <li key={i}><span className="font-semibold">{fieldLabel(f.path.split('.')[0])}</span>
          {f.path.includes('.') && <span className="ml-1 text-xs font-normal text-text-dim">{f.path.split('.').slice(1).join('.')}</span>}{' '}
          {side === 'before' ? <span className="decoration-loss/60"><Pre v={f.before} other={{ value: f.after, side: 'before' }} /></span> : <Pre v={f.after} other={{ value: f.before, side: 'after' }} />}</li>
      ))}
    </ul>
  )
}

/** The before and after of one comparison. Each row is its own labelled group ("Rule Contractors, added") with real "Before" and "After" captions, so a screen reader hears
 * the same thing the grid shows. Nothing from Okta is rendered as HTML. */
export function DiffGrid({ parts, beforeLabel, afterLabel, inline, names = {}, complete = true }: { parts: HistoryDiffPart[]; beforeLabel: string; afterLabel: string; inline: boolean; names?: Record<string, string | null>; complete?: boolean }) {
  const people = Object.assign({}, ...parts.map(p => p.people ?? {}))
  return <PeopleContext.Provider value={people}><DiffGridBody parts={parts} beforeLabel={beforeLabel} afterLabel={afterLabel} inline={inline} names={names} complete={complete} /></PeopleContext.Provider>
}

function DiffGridBody({ parts, beforeLabel, afterLabel, inline, names = {}, complete = true }: { parts: HistoryDiffPart[]; beforeLabel: string; afterLabel: string; inline: boolean; names?: Record<string, string | null>; complete?: boolean }) {
  const movedId = useId()
  const [movedOpen, setMovedOpen] = useState(false)
  const net = parts.flatMap(p => p.net_change ?? [])
  const people = useContext(PeopleContext)
  const all = parts.map(p => rowsFor(p.ops, p.unknown, p.net_change ?? [], names, people))
  const rows = all.flatMap(a => a.rows)
  const moved = all.flatMap(a => a.moved)
  const sections: string[] = []
  for (const r of rows) if (!sections.includes(r.section)) sections.push(r.section)
  return (
    <div>
      {!inline && (
        <div className="hidden grid-cols-[minmax(8rem,0.7fr)_minmax(0,1.2fr)_minmax(0,1.2fr)] border-y border-border bg-bg-subtle px-4 py-2 text-[0.8125rem] font-semibold text-text-dim min-[900px]:grid" aria-hidden="true">
          <div>Field</div><div>{beforeLabel}</div><div>{afterLabel}</div>
        </div>
      )}
      {parts.some(p => p.removed) && <p className="px-4 py-4 text-sm font-semibold text-loss">At {parts.find(p => p.removed)?.removed === 'before' ? 'the earlier' : 'this'} version the object was no longer in Okta’s list, so there is no state to compare on that side.</p>}
      {rows.length === 0 && !parts.some(p => p.removed) && <p className="px-4 py-5 text-sm text-text-dim">No tracked setting differs between these two versions.</p>}
      {sections.map(sec => (
        <section key={sec} aria-label={sectionLabel(sec)}>
          <h3 className="border-b border-border-sub bg-bg-card px-4 pb-1 pt-3 text-sm font-semibold text-text">{sectionLabel(sec)}</h3>
          {rows.filter(r => r.section === sec).map(r => {
            const st = KIND_STYLE[r.kind]
            const hatched = r.kind === 'unknown'
            return (
              <div key={r.key} role="group" aria-label={r.aria} className={`grid gap-0 border-b border-border-sub ${inline ? 'grid-cols-1' : 'grid-cols-1 min-[900px]:grid-cols-[minmax(8rem,0.7fr)_minmax(0,1.2fr)_minmax(0,1.2fr)]'}`}>
                <div className={`px-4 py-3 ${r.kind === 'added' ? 'bg-win-soft' : ''}`}>
                  <span className={`mb-1 inline-flex items-center gap-1 rounded px-1.5 py-0.5 text-xs font-semibold ${st.box}`}>{st.glyph}{st.word}</span>
                  <div className="text-sm font-semibold text-text [overflow-wrap:anywhere]">{r.name}</div>
                  <div className="text-xs text-text-dim">{r.sub}</div>
                </div>
                {inline ? (
                  <div className="px-4 py-3 text-sm" style={hatched ? HATCH : undefined}>
                    <Caption>{beforeLabel}</Caption><div className="mb-2">{r.before}</div>
                    <Caption>{afterLabel}</Caption><div>{r.after}</div>
                  </div>
                ) : (
                  <>
                    <div className={`px-4 py-3 text-sm ${r.kind === 'removed' || r.kind === 'changed' ? 'bg-loss-soft/60' : ''}`} style={hatched ? HATCH : undefined}><Caption>{beforeLabel}</Caption>{r.before}</div>
                    <div className={`px-4 py-3 text-sm ${r.kind === 'added' || r.kind === 'changed' ? 'bg-win-soft/60' : ''}`} style={hatched ? HATCH : undefined}><Caption>{afterLabel}</Caption>{r.after}</div>
                  </>
                )}
              </div>
            )
          })}
        </section>
      ))}
      {moved.length > 0 && (
        <div className="border-b border-border-sub px-4 py-2.5 text-[0.8125rem]">
          <button type="button" aria-expanded={movedOpen} aria-controls={movedId} onClick={() => setMovedOpen(o => !o)} className="inline-flex min-h-6 items-center gap-1 font-medium text-accent-text underline underline-offset-2 max-sm:min-h-11">
            <ChevronDown size={14} aria-hidden="true" className={movedOpen ? 'rotate-180' : ''} />{moved.length} {moved.length === 1 ? 'rule moved' : 'rules moved'}, not counted
          </button>
          <span className="ml-2 text-text-dim">Rules after an inserted or removed rule move down or up; that is not a change to them.</span>
          <ul id={movedId} hidden={!movedOpen} className="m-0 mt-2 list-disc pl-6 text-text-dim">{moved.map((m, i) => <li key={i}>{m.name ?? m.id}: position {String(m.before)} to {String(m.after)}</li>)}</ul>
        </div>
      )}
      {rows.length > 0 && complete && <p className="border-b border-border-sub px-4 py-3 text-xs text-text-dim">No other tracked setting changed between these versions.</p>}
      {net.length > 0 && <p className="px-4 py-3 text-xs text-text-dim">{net.map(sectionLabel).join(', ')}: this is the net change since the last full read. OCW cannot say when in that time each part changed.</p>}
    </div>
  )
}

/** The Before or After caption as real text: visible on a phone (where the columns stack), read out on a wide screen only through the header. */
function Caption({ children }: { children: ReactNode }) {
  return <span className="mb-0.5 block text-xs font-semibold text-text-dim min-[900px]:sr-only">{children}</span>
}
