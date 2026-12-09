import { useEffect, useRef, useState } from 'react'
import { ArrowRight, Search } from 'lucide-react'
import { useEnvironments, useOktaLinks, useOktaPolicyDetail, useOktaSearch } from '../api/hooks'
import type { ApiErrorBody, OktaEntity, OktaLinkItem, OktaLinkSection, OktaRuleRow } from '../types'
import { ENTITY_LABEL, type Selection } from '../utils/oktaEntities'
import { Note } from './ui/Note'
import { Select } from './Select'
import { StatusBadge } from './StatusBadge'

// "What is this linked to?" for one user, group, app, policy or device (5.61.0). Everything shown is read from the stored snapshots; each
// item in a section opens that item, so a reader can walk user -> group -> app -> sign-in policy -> rule -> device and back.

const ENTITY_OPTIONS = (Object.keys(ENTITY_LABEL) as OktaEntity[]).map(value => ({ value, label: ENTITY_LABEL[value] }))
const SHOW_FIRST = 50

function statusVariant(status: string | null | undefined): 'active' | 'neutral' | 'warn' {
  if (status === 'ACTIVE') return 'active'
  if (status === 'INACTIVE' || status === 'DEPROVISIONED') return 'neutral'
  return 'warn'
}

function Section({ section, onSelect }: { section: OktaLinkSection; onSelect: (s: Selection) => void }) {
  const [all, setAll] = useState(false)
  const items = all ? section.items : section.items.slice(0, SHOW_FIRST)
  return (
    <section className="card p-3 flex flex-col gap-2" aria-label={section.title}>
      <div className="flex items-baseline gap-2">
        <h3 className="text-sm font-semibold text-text">{section.title}</h3>
        <span className="text-xs text-text-faint tabular-nums">{section.total}</span>
      </div>
      {section.note && <div className="text-xs text-text-dim">{section.note}</div>}
      {items.length === 0 ? (
        <div className="text-xs text-text-faint">None in the stored data.</div>
      ) : (
        <ul className="flex flex-col divide-y divide-border/50">
          {items.map((it, i) => (
            <li key={`${it.entity}:${it.id}:${i}`}>
              <ItemButton item={it} onSelect={onSelect} />
            </li>
          ))}
        </ul>
      )}
      {section.items.length > SHOW_FIRST && !all && (
        <button type="button" className="btn-secondary !px-2 text-xs self-start" onClick={() => setAll(true)}>Show all {section.items.length}</button>
      )}
      {section.total > section.items.length && all && <div className="text-xs text-text-faint">Showing the first {section.items.length} of {section.total}.</div>}
    </section>
  )
}

function ItemButton({ item, onSelect }: { item: OktaLinkItem; onSelect: (s: Selection) => void }) {
  return (
    <button type="button" onClick={() => onSelect({ entity: item.entity, id: item.id })}
      className="flex w-full items-start gap-2 px-1 py-1.5 text-left hover:bg-bg-hover rounded-[var(--radius)]" aria-label={`Open ${ENTITY_LABEL[item.entity].toLowerCase()} ${item.label}`}>
      <span className="text-xs font-semibold text-text-faint w-14 shrink-0 pt-0.5">{ENTITY_LABEL[item.entity]}</span>
      <span className="min-w-0 flex-1">
        <span className="block text-sm text-text break-words">{item.label}</span>
        {(item.sub || item.via) && (
          <span className="block text-xs text-text-faint break-words">{[item.sub, item.via].filter(Boolean).join(' · ')}</span>
        )}
      </span>
      {item.status && <StatusBadge label={item.status} variant={statusVariant(item.status)} />}
      <ArrowRight size={14} aria-hidden="true" className="mt-1 shrink-0 text-text-faint" />
    </button>
  )
}

function minutes(value: number | null | undefined): string {
  if (value == null) return '—'
  return value === 0 ? 'no limit' : `${value} min`
}

function RuleTable({ rules }: { rules: OktaRuleRow[] }) {
  if (rules.length === 0) return <div className="text-xs text-text-faint">No rules in the stored data.</div>
  return (
    <div className="overflow-x-auto" role="region" aria-label="Rules, scrolls sideways" tabIndex={0}>
      <table className="w-full min-w-[640px] text-sm">
        <thead>
          <tr className="text-left text-xs text-text-faint border-b border-border">
            <th className="px-2 py-1 font-medium">#</th>
            <th className="px-2 py-1 font-medium">Rule</th>
            <th className="px-2 py-1 font-medium">Who</th>
            <th className="px-2 py-1 font-medium">Network</th>
            <th className="px-2 py-1 font-medium">What it does</th>
          </tr>
        </thead>
        <tbody>
          {rules.map(r => {
            const who = r.who
            const parts = [
              who.include_groups.length ? `Groups: ${who.include_groups.join(', ')}` : null,
              who.include_users.length ? `Users: ${who.include_users.join(', ')}` : null,
              !who.include_groups.length && !who.include_users.length ? 'Everyone' : null,
              who.exclude_groups.length ? `except groups ${who.exclude_groups.join(', ')}` : null,
              who.exclude_users.length ? `except users ${who.exclude_users.join(', ')}` : null,
            ].filter(Boolean)
            const s = r.summary
            return (
              <tr key={r.id} className="border-b border-border/50 align-top">
                <td className="px-2 py-1.5 text-text-faint tabular-nums">{r.priority ?? '—'}</td>
                <td className="px-2 py-1.5">
                  <div className="text-text">{r.name}</div>
                  <StatusBadge label={r.status ?? 'unknown'} variant={statusVariant(r.status)} />
                </td>
                <td className="px-2 py-1.5 text-xs text-text-dim max-w-[22rem] break-words">{parts.join('; ')}</td>
                <td className="px-2 py-1.5 text-xs text-text-dim">{r.network ?? '—'}</td>
                <td className="px-2 py-1.5 text-xs text-text-dim">
                  {[s.access, s.factor, s.reauthenticate_in ? `re-authenticate ${s.reauthenticate_in}` : null,
                    s.session ? `idle ${minutes(s.session.idle_minutes)}, lifetime ${minutes(s.session.lifetime_minutes)}` : null].filter(Boolean).join(' · ') || '—'}
                </td>
              </tr>
            )
          })}
        </tbody>
      </table>
    </div>
  )
}

function PolicyRules({ environment, id, asOf }: { environment: string; id: string; asOf?: string }) {
  const { data, isLoading, isError } = useOktaPolicyDetail(environment, id, asOf)
  if (isLoading) return <div className="text-xs text-text-faint">Loading the rules…</div>
  if (isError || !data) return <div className="text-xs text-loss" role="alert">The rules could not be loaded.</div>
  return (
    <section className="card p-3 flex flex-col gap-2" aria-label="Rules">
      <div className="flex items-baseline gap-2">
        <h3 className="text-sm font-semibold text-text">Rules</h3>
        <span className="text-xs text-text-faint tabular-nums">{data.rules.length}</span>
      </div>
      {data.rules_state === 'unreadable' && <Note tone="warn">Okta did not let the capture read this policy's rules.</Note>}
      {data.truncated && <Note tone="warn">This policy has more rules than were kept; the list is partial.</Note>}
      <RuleTable rules={data.rules} />
      <div className="text-xs text-text-faint">Only each rule's people condition is linked here. Network, device, risk and time conditions are shown as Okta states them and are not evaluated.</div>
    </section>
  )
}

/** The value after it has stopped changing for `ms`: the search asks once the person pauses, not at every key. */
function useSettled(value: string, ms: number): string {
  const [settled, setSettled] = useState(value)
  useEffect(() => {
    const t = window.setTimeout(() => setSettled(value), ms)
    return () => window.clearTimeout(t)
  }, [value, ms])
  return settled
}

export function OktaLinksPanel({ selected, onSelect, asOf, focusPending, onFocused }: {
  selected: Selection | null; onSelect: (s: Selection | null) => void; asOf?: string
  /** True when a press (a Links button, a link item) asked for the item: focus moves to its heading once shown. Switching tabs with the arrow keys never asks. */
  focusPending?: boolean; onFocused?: () => void
}) {
  const { data: environments } = useEnvironments()
  const environment = environments?.active ?? undefined
  const [entity, setEntity] = useState<OktaEntity>(selected?.entity ?? 'user')
  const [query, setQuery] = useState('')
  const settledQuery = useSettled(query, 250)
  const search = useOktaSearch(environment, entity, settledQuery, asOf)
  const links = useOktaLinks(environment, selected?.entity, selected?.id, asOf)
  // Focus: a Links button or a link item that was pressed has just been replaced by this content, so focus would fall to the page's
  // start. It moves to the item's heading once that is shown (and back to the search box when the item is cleared).
  const headingRef = useRef<HTMLHeadingElement>(null)
  const searchRef = useRef<HTMLInputElement>(null)
  const shownKey = links.data ? `${links.data.entity}:${links.data.id}` : null
  useEffect(() => {
    if (shownKey && focusPending) {
      headingRef.current?.focus()
      onFocused?.()
    }
  }, [shownKey, focusPending, onFocused])
  const searching = query.trim().length >= 2 && (query !== settledQuery || search.isLoading)

  return (
    <div className="flex flex-col gap-3">
      <div className="card p-3 flex flex-col gap-2">
        <div className="text-sm font-semibold text-text">Find something to follow</div>
        <div className="flex flex-wrap items-center gap-2">
          <Select ariaLabel="Kind of thing to find" value={entity} onValueChange={v => { setEntity(v as OktaEntity); setQuery('') }} placeholder="Kind" options={ENTITY_OPTIONS} />
          <label className="relative flex-1 min-w-[14rem]">
            <span className="sr-only">Name, login or id</span>
            <Search size={14} aria-hidden="true" className="absolute left-2 top-2.5 text-text-faint" />
            <input ref={searchRef} className="text-input w-full !pl-7" placeholder={`Find a ${ENTITY_LABEL[entity].toLowerCase()} by name, login or id (2+ letters)`} value={query} onChange={e => setQuery(e.target.value)} />
          </label>
        </div>
        <div aria-live="polite">
          {query.trim().length >= 2 && (
            searching ? <div className="text-xs text-text-faint" role="status">Searching…</div>
              : (search.data?.results ?? []).length === 0 ? <div className="text-xs text-text-faint" role="status">Nothing matches in the stored data.</div>
                : (
                  <>
                    <div className="sr-only" role="status">{search.data!.results.length} result{search.data!.results.length === 1 ? '' : 's'}</div>
                    <ul className="flex flex-col divide-y divide-border/50" aria-label="Search results">
                      {search.data!.results.map(r => <li key={`${r.entity}:${r.id}`}><ItemButton item={r} onSelect={s => { onSelect(s); setQuery('') }} /></li>)}
                    </ul>
                  </>
                )
          )}
        </div>
      </div>

      {!selected ? (
        <div className="card p-4 text-sm text-text-dim" role="status">
          Pick a user, group, app, policy or device above, or open one from any other tab. You will see what it is linked to, and you can follow any link.
        </div>
      ) : links.isLoading ? (
        <div className="card p-4 text-sm text-text-faint">Loading…</div>
      ) : links.isError || !links.data ? (
        <div className="card p-4 text-sm text-loss" role="alert">
          {(links.error as Error & { body?: ApiErrorBody })?.message ?? 'That item is not in the stored snapshots.'}
        </div>
      ) : (
        <>
          <div className="card p-3 flex flex-wrap items-center gap-2">
            <span className="text-xs font-semibold text-text-faint">{ENTITY_LABEL[links.data.entity]}</span>
            <h2 ref={headingRef} tabIndex={-1} className="text-base font-semibold text-text break-words outline-none focus-visible:ring-2 focus-visible:ring-accent rounded-[var(--radius)]">
              <span className="sr-only">{ENTITY_LABEL[links.data.entity]}:</span>{' '}{links.data.item.label}
            </h2>
            {links.data.item.sub && <span className="text-xs text-text-dim">{links.data.item.sub}</span>}
            {links.data.item.status && <StatusBadge label={links.data.item.status} variant={statusVariant(links.data.item.status)} />}
            <span className="font-mono text-xs text-text-faint break-all">{links.data.id}</span>
            <button type="button" className="btn-secondary !px-2 text-xs ml-auto" onClick={() => { onSelect(null); window.setTimeout(() => searchRef.current?.focus(), 0) }}>Clear</button>
          </div>
          {links.data.entity === 'policy' && environment && <PolicyRules environment={environment} id={links.data.id} asOf={asOf} />}
          <div className="grid gap-3 @container">
            {links.data.sections.map(s => <Section key={s.key} section={s} onSelect={onSelect} />)}
          </div>
          <div className="text-xs text-text-faint">
            These links are the configuration as Okta states it. They are not a simulation of Okta's policy evaluation: a rule shown for a user means its people condition names the user or one of the user's groups.
          </div>
        </>
      )}
    </div>
  )
}
