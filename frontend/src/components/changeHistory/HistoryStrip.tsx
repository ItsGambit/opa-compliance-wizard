import { useId, useState } from 'react'
import { ChevronDown } from 'lucide-react'
import { useChangeHistoryStatus } from '../../api/hooks'
import type { HistoryStrip as Strip } from '../../types/changeHistory'
import { plural, shortTime, windowText } from '../../utils/changeHistory'

/** One line of the figures that matter, with the rest behind "Details". A real disclosure button (aria-expanded, aria-controls); the details are a list. */
export function HistoryStrip({ environment, strip, total, totalCapped, label = 'Changes in range' }: { environment: string; strip: Strip; total?: number; totalCapped?: boolean; label?: string }) {
  const [open, setOpen] = useState(false)
  const id = useId()
  const okta = strip.kinds.okta_policies
  const apps = strip.kinds.okta_apps
  // the counts scan the whole index, so a page view does not ask for them: they are fetched only when Details is opened
  const counts = useChangeHistoryStatus(open ? environment : undefined).data?.counts
  return (
    <section aria-label="Evidence behind this page" className="card px-4 py-3 text-[0.8125rem]">
      <div className="flex flex-wrap items-baseline justify-between gap-x-6 gap-y-1">
        <dl className="flex flex-wrap items-baseline gap-x-5 gap-y-1">
          {total !== undefined && <Item name={label} value={`${total.toLocaleString()}${totalCapped ? '+' : ''}`} />}
          <Item name="Okta read" value={shortTime(okta?.last_read_at ?? apps?.last_read_at)} />
          <Item name="Versions kept" value={`${strip.versions_kept} per object`} />
        </dl>
        <button type="button" aria-expanded={open} aria-controls={id} onClick={() => setOpen(o => !o)}
          className="inline-flex h-8 items-center gap-1 rounded-[var(--radius-sm)] px-2 text-[0.8125rem] font-medium text-accent-text hover:bg-bg-hover max-sm:h-11">
          Details <ChevronDown size={14} aria-hidden="true" className={open ? 'rotate-180' : ''} />
        </button>
      </div>
      <div id={id} hidden={!open}>
        {open && (
          <dl className="mt-3 grid grid-cols-1 gap-x-8 gap-y-2 border-t border-border-sub pt-3 sm:grid-cols-2 lg:grid-cols-3">
            <Detail name="Okta policies last read" value={shortTime(okta?.last_read_at)} />
            <Detail name="Okta apps last read" value={shortTime(apps?.last_read_at)} />
            <Detail name="History" value={strip.history.state === 'ready' ? 'Up to date' : strip.history.state === 'building' ? 'Being built' : 'Needs attention'} />
            <Detail name="Objects tracked" value={counts ? counts.objects.toLocaleString() : 'Loading…'} />
            <Detail name="Versions listed" value={counts ? counts.versions.toLocaleString() : 'Loading…'} />
            <Detail name="Older versions not listed" value={counts ? counts.pruned.toLocaleString() : 'Loading…'} />
            {strip.longest_gap && <Detail name="Longest gap between reads in this range" value={`${plural(Math.round(strip.longest_gap.hours), 'hour')} (${windowText(strip.longest_gap.from, strip.longest_gap.to)})`} />}
          </dl>
        )}
      </div>
    </section>
  )
}

function Item({ name, value }: { name: string; value: string }) {
  return <div className="flex items-baseline gap-1.5"><dt className="text-text-dim">{name}</dt><dd className="m-0 font-semibold text-text">{value}</dd></div>
}
function Detail({ name, value }: { name: string; value: string }) {
  return <div><dt className="text-xs text-text-faint">{name}</dt><dd className="m-0 text-text">{value}</dd></div>
}
