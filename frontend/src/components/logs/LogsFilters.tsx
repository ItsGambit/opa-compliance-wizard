import { useEffect, useId, useRef, useState } from 'react'
import { ChevronDown, Search, X } from 'lucide-react'
import { LOG_COMPONENTS, LOG_ERROR_KINDS, LOG_EVENTS, LOG_LEVELS, ROUTE_TEMPLATES } from '../../types/observability'
import { COMPONENT_LABEL, LEVEL_LABEL } from '../../utils/obsLabels'
import { formatReference, parseReference } from '../../utils/reference'
import type { CustomRange } from '../../utils/logsQuery'
import type { ObsQuery } from '../../utils/obsRoute'
import { Segmented } from '../ui/Segmented'

type RangeChoice = '15m' | '1h' | '24h' | 'custom'

/** The Logs page's filters (spec 6.3): level (at least), component (several), time range, one search box that also takes a pasted
 * reference, and under "More filters" the fixed fields route, event, environment and error kind. Every change is handed up as a patch
 * of the hash query, so the URL is always the state and a link reproduces the view. `null` removes a key. */
export function LogsFilters({ query, custom, onPatch, onCustom, onClear }: {
  query: ObsQuery
  custom: CustomRange | null
  onPatch: (patch: Record<string, string | null>) => void
  onCustom: (range: CustomRange | null) => void
  onClear: () => void
}) {
  const [text, setText] = useState(query.ref ? formatReference(query.ref) : (query.q ?? ''))
  useEffect(() => { setText(query.ref ? formatReference(query.ref) : (query.q ?? '')) }, [query.ref, query.q])
  const searchId = useId()
  const apply = (value: string) => {
    const ref = parseReference(value)
    if (ref) onPatch({ ref, q: null })
    else onPatch({ q: value.trim() || null, ref: null })
  }
  // Typing searches after a short pause; Enter searches at once.
  const timer = useRef<ReturnType<typeof setTimeout> | undefined>(undefined)
  const onType = (value: string) => {
    setText(value)
    clearTimeout(timer.current)
    timer.current = setTimeout(() => apply(value), 600)
  }
  useEffect(() => () => clearTimeout(timer.current), [])

  const range: RangeChoice = custom ? 'custom' : ((query.range as RangeChoice | undefined) ?? '1h')
  const selectedComponents = query.component ? query.component.split(',') : []
  const anyFilter = Object.keys(query).some(k => k !== 'range') || !!custom
  const [more, setMore] = useState(!!(query.route || query.event || query.env || query.kind))

  return (
    <div className="card flex flex-col gap-3 p-3.5" role="search" aria-label="Log filters">
      <div className="flex flex-wrap items-end gap-3">
        <div className="flex min-w-[220px] flex-1 flex-col gap-1">
          <label htmlFor={searchId} className="text-[0.8125rem] font-semibold text-text">Search or paste a reference</label>
          <div className="relative">
            <Search size={14} aria-hidden="true" className="pointer-events-none absolute left-2.5 top-1/2 -translate-y-1/2 text-text-faint" />
            <input id={searchId} type="search" value={text} onChange={e => onType(e.target.value)} autoComplete="off" spellCheck={false}
              onKeyDown={e => { if (e.key === 'Enter') { clearTimeout(timer.current); apply(text) } }}
              aria-describedby={`${searchId}-help`} placeholder="Message text, or 3f9a-1c2b-77d0" className="text-input w-full" style={{ paddingLeft: '2rem' }} />
          </div>
          <span id={`${searchId}-help`} className="text-xs text-text-dim">Text matches messages and error text only. A reference searches the whole retained log.</span>
        </div>
        <label className="flex flex-col gap-1 text-[0.8125rem] font-semibold text-text">
          Level (at least)
          <select className="text-input min-w-[9rem] font-normal" value={query.level ?? ''} onChange={e => onPatch({ level: e.target.value || null })}>
            <option value="">All levels</option>
            {LOG_LEVELS.map(l => <option key={l} value={l}>{LEVEL_LABEL[l]}</option>)}
          </select>
        </label>
        <ComponentPicker selected={selectedComponents} onChange={list => onPatch({ component: list.length ? list.join(',') : null })} />
      </div>

      <div className="flex flex-wrap items-end gap-3">
        <div className={`flex flex-col gap-1 ${query.ref ? 'opacity-60' : ''}`}>
          <span className="text-[0.8125rem] font-semibold text-text" id={`${searchId}-range`}>Time range</span>
          <Segmented<RangeChoice> label="Time range" value={range} onChange={v => {
            if (v === 'custom') { onCustom({ since: '', until: '' }); return }
            onCustom(null); onPatch({ range: v })
          }} options={[{ value: '15m', label: '15 minutes' }, { value: '1h', label: '1 hour' }, { value: '24h', label: '24 hours' }, { value: 'custom', label: 'Custom' }]} />
          {query.ref && <span className="text-xs text-text-dim">Not used while a reference is searched.</span>}
        </div>
        {custom && (
          <>
            <label className="flex flex-col gap-1 text-[0.8125rem] font-semibold text-text">From
              <input type="datetime-local" className="text-input font-normal" value={custom.since} onChange={e => onCustom({ ...custom, since: e.target.value })} />
            </label>
            <label className="flex flex-col gap-1 text-[0.8125rem] font-semibold text-text">To
              <input type="datetime-local" className="text-input font-normal" value={custom.until} onChange={e => onCustom({ ...custom, until: e.target.value })} />
            </label>
          </>
        )}
        <div className="ml-auto flex items-center gap-2">
          <button type="button" className="btn-secondary btn-sm" aria-expanded={more} onClick={() => setMore(m => !m)}>More filters</button>
          {anyFilter && <button type="button" className="btn-secondary btn-sm" onClick={onClear}><X size={13} aria-hidden="true" />Clear filters</button>}
        </div>
      </div>

      {more && (
        <div className="grid grid-cols-1 gap-3 border-t border-border-sub pt-3 min-[760px]:grid-cols-2 min-[1100px]:grid-cols-4">
          <label className="flex flex-col gap-1 text-[0.8125rem] font-semibold text-text">Error kind
            <select className="text-input font-normal" value={query.kind ?? ''} onChange={e => onPatch({ kind: e.target.value || null })}>
              <option value="">Any</option>
              {LOG_ERROR_KINDS.map(k => <option key={k} value={k}>{k.replace(/_/g, ' ')}</option>)}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-[0.8125rem] font-semibold text-text">Event
            <select className="text-input font-normal" value={query.event ?? ''} onChange={e => onPatch({ event: e.target.value || null })}>
              <option value="">Any</option>
              {LOG_EVENTS.map(k => <option key={k} value={k}>{k}</option>)}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-[0.8125rem] font-semibold text-text">Route
            <select className="text-input font-normal" value={query.route ?? ''} onChange={e => onPatch({ route: e.target.value || null })}>
              <option value="">Any</option>
              {ROUTE_TEMPLATES.map(k => <option key={k} value={k}>{k}</option>)}
            </select>
          </label>
          <label className="flex flex-col gap-1 text-[0.8125rem] font-semibold text-text">Environment
            <input className="text-input font-normal" value={query.env ?? ''} maxLength={64} onChange={e => onPatch({ env: e.target.value.trim() && /^[A-Za-z0-9 _.-]+$/.test(e.target.value) ? e.target.value : null })} />
          </label>
        </div>
      )}
    </div>
  )
}

/** A multi-select as a button that opens a group of tick boxes. Escape closes it and returns focus to the button. */
function ComponentPicker({ selected, onChange }: { selected: string[]; onChange: (list: string[]) => void }) {
  const [open, setOpen] = useState(false)
  const wrap = useRef<HTMLDivElement>(null)
  const btn = useRef<HTMLButtonElement>(null)
  useEffect(() => {
    if (!open) return
    const onDoc = (e: MouseEvent) => { if (!wrap.current?.contains(e.target as Node)) setOpen(false) }
    document.addEventListener('mousedown', onDoc)
    return () => document.removeEventListener('mousedown', onDoc)
  }, [open])
  const toggle = (c: string) => onChange(LOG_COMPONENTS.filter(x => (x === c ? !selected.includes(c) : selected.includes(x))))
  return (
    <div ref={wrap} className="relative flex flex-col gap-1" onKeyDown={e => { if (e.key === 'Escape' && open) { e.stopPropagation(); setOpen(false); btn.current?.focus() } }}>
      <span className="text-[0.8125rem] font-semibold text-text">Component</span>
      <button ref={btn} type="button" aria-expanded={open} aria-haspopup="true" onClick={() => setOpen(o => !o)} className="text-input flex min-w-[10rem] items-center justify-between gap-2 text-left">
        <span>{selected.length === 0 ? 'All components' : `${selected.length} selected`}</span>
        <ChevronDown size={14} aria-hidden="true" />
      </button>
      {open && (
        <fieldset className="absolute left-0 top-full z-20 mt-1 grid max-h-72 w-64 grid-cols-1 gap-0.5 overflow-y-auto rounded-[var(--radius)] border border-border bg-bg-elevated p-2 shadow-xl">
          <legend className="sr-only">Components</legend>
          {LOG_COMPONENTS.map(c => (
            <label key={c} className="flex cursor-pointer items-center gap-2 rounded px-1.5 py-1 text-sm text-text hover:bg-bg-hover">
              <input type="checkbox" className="accent-accent h-4 w-4" checked={selected.includes(c)} onChange={() => toggle(c)} />
              {COMPONENT_LABEL[c] ?? c}
            </label>
          ))}
        </fieldset>
      )}
    </div>
  )
}
