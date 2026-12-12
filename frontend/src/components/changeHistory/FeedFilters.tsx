import { useEffect, useId, useState } from 'react'
import { Search, X } from 'lucide-react'
import type { HistoryRoute } from '../../utils/route'
import { Select } from '../Select'
import { Segmented } from '../ui/Segmented'
import { CHANGE_FILTER_LABELS, RANGES, TYPE_FILTER_LABELS } from '../../utils/changeHistory'

const ALL = '__all__'

/** The filter card: search, object type, kind of change, time range. Applied filters are chips that can be removed; "Clear all filters" resets them. All of it lives in the URL hash. */
export function FeedFilters({ route, onChange }: { route: HistoryRoute; onChange: (patch: Partial<HistoryRoute>) => void }) {
  const searchId = useId()
  const typeId = useId()
  const changeId = useId()
  const [text, setText] = useState(route.q)
  useEffect(() => setText(route.q), [route.q])
  const commit = () => { if (text.trim() !== route.q) onChange({ q: text.trim() }) }
  const chips: { key: string; label: string; clear: () => void }[] = []
  if (route.q) chips.push({ key: 'q', label: `Name: ${route.q}`, clear: () => onChange({ q: '' }) })
  if (route.type) chips.push({ key: 'type', label: `Type: ${TYPE_FILTER_LABELS[route.type]}`, clear: () => onChange({ type: null }) })
  if (route.change) chips.push({ key: 'change', label: `Change: ${CHANGE_FILTER_LABELS[route.change]}`, clear: () => onChange({ change: null }) })
  return (
    <section aria-label="Filters" className="card flex flex-col gap-3 p-4">
      <div className="flex flex-wrap items-center gap-3">
        <form role="search" className="relative min-w-[14rem] flex-1" onSubmit={e => { e.preventDefault(); commit() }}>
          <label htmlFor={searchId} className="sr-only">Search by name</label>
          <Search size={15} aria-hidden="true" className="pointer-events-none absolute left-3 top-1/2 -translate-y-1/2 text-text-faint" />
          <input id={searchId} type="search" className="text-input w-full pl-9" placeholder="Search by name" value={text} maxLength={100}
            onChange={e => setText(e.target.value)} onBlur={commit} />
        </form>
        <div className="flex flex-col items-start gap-1 sm:flex-row sm:items-center sm:gap-2">
          <label htmlFor={typeId} className="text-[0.8125rem] text-text-dim">Object type</label>
          <Select id={typeId} value={route.type ?? ALL} onValueChange={v => onChange({ type: v === ALL ? null : (v as 'policy' | 'app') })} placeholder="All types"
            options={[{ value: ALL, label: 'All types' }, { value: 'policy', label: TYPE_FILTER_LABELS.policy }, { value: 'app', label: TYPE_FILTER_LABELS.app }]} />
        </div>
        <div className="flex flex-col items-start gap-1 sm:flex-row sm:items-center sm:gap-2">
          <label htmlFor={changeId} className="text-[0.8125rem] text-text-dim">Kind of change</label>
          <Select id={changeId} value={route.change ?? ALL} onValueChange={v => onChange({ change: v === ALL ? null : (v as 'added' | 'changed' | 'removed') })} placeholder="All changes"
            options={[{ value: ALL, label: 'All changes' }, ...(['added', 'changed', 'removed'] as const).map(c => ({ value: c, label: CHANGE_FILTER_LABELS[c] }))]} />
        </div>
      </div>
      <div className="flex flex-wrap items-center gap-3">
        <Segmented nowrap label="Time range" value={route.range} onChange={r => onChange({ range: r as HistoryRoute['range'] })}
          options={[...RANGES.map(r => ({ value: r.value as string, ariaLabel: `Last ${r.label}`, label: <><span className="sm:hidden">{r.value.replace(/^(\d+)h$/, '$1 h').replace(/^(\d+)d$/, '$1 d')}</span><span className="hidden sm:inline">{r.label}</span></> })), { value: 'custom', ariaLabel: 'Custom range', label: 'Custom' }]} />
        {route.range === 'custom' && <CustomRange from={route.from} to={route.to} onChange={(from, to) => onChange({ from, to })} />}
      </div>
      {chips.length > 0 && (
        <div className="flex flex-wrap items-center gap-2 text-[0.8125rem]">
          <span className="text-text-dim">Filters:</span>
          {chips.map(c => (
            <span key={c.key} className="inline-flex items-center gap-1 rounded-full border border-accent-border bg-accent-dim py-0.5 pl-2.5 pr-1 font-medium text-accent-text">
              {c.label}
              <button type="button" onClick={c.clear} aria-label={`Remove filter ${c.label}`} className="inline-flex h-6 w-6 items-center justify-center rounded-full hover:bg-bg-hover max-sm:h-8 max-sm:w-8"><X size={12} aria-hidden="true" /></button>
            </span>
          ))}
          <button type="button" className="font-medium text-accent-text underline underline-offset-2" onClick={() => onChange({ q: '', type: null, change: null })}>Clear all filters</button>
        </div>
      )}
    </section>
  )
}

function CustomRange({ from, to, onChange }: { from: string | null; to: string | null; onChange: (from: string | null, to: string | null) => void }) {
  const a = useId()
  const b = useId()
  const [f, setF] = useState(from ?? '')
  const [t, setT] = useState(to ?? '')
  useEffect(() => { setF(from ?? ''); setT(to ?? '') }, [from, to])
  const bad = !!f && !!t && f > t
  const apply = (nf: string, nt: string) => { if (nf && nt && nf <= nt) onChange(nf, nt) }
  return (
    <div className="flex flex-wrap items-end gap-3">
      <div><label htmlFor={a} className="mb-0.5 block text-xs text-text-dim">From (UTC day)</label><input id={a} type="date" className="text-input" value={f} max={t || undefined} onChange={e => { setF(e.target.value); apply(e.target.value, t) }} /></div>
      <div><label htmlFor={b} className="mb-0.5 block text-xs text-text-dim">To (UTC day, inclusive)</label><input id={b} type="date" className="text-input" value={t} min={f || undefined} onChange={e => { setT(e.target.value); apply(f, e.target.value) }} /></div>
      {bad && <p role="alert" className="text-xs text-loss">The start day must not be after the end day.</p>}
    </div>
  )
}
