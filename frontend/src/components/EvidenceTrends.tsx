import { useQuery } from '@tanstack/react-query'
import { checkEvidencePackage } from '../api/client'
import type { Environment, Overview as OverviewData } from '../types'
import { can } from '../utils/environmentRows'
import { last90Days } from '../utils/evidencePackage'
import { HeatMap } from './HeatMap'
import { RefreshHistory } from './RefreshHistory'
import { coverageSegments } from '../utils/coverageRing'
import { Ring } from './ui/Ring'

function Card({ title, subtitle, children }: { title: string; subtitle: string; children: React.ReactNode }) {
  return (
    <div className="card p-3">
      <h3 className="text-[0.8125rem] font-semibold text-text">{title}</h3>
      <p className="mb-2 text-xs text-muted">{subtitle}</p>
      {children}
    </div>
  )
}

/** Below the three charts (5.57.0): the audit coverage ring (only for people who may run the evidence coverage check, the same permission the
 * Evidence package page uses) and the refresh history (everyone who sees the Overview). Either part is simply absent when it cannot be shown. */
export function EvidenceTrends({ o, environment, row, canAdmin }: { o: OverviewData; environment: string | undefined; row: Environment | undefined; canAdmin: boolean }) {
  const allowed = !!environment && (canAdmin || !row || can(row, 'build_evidence_package'))
  const period = last90Days()
  const coverage = useQuery({
    queryKey: ['evidence_coverage_ring', environment, row?.id ?? null, period.end],
    queryFn: () => checkEvidencePackage(environment!, period, row?.id),
    enabled: allowed,
    staleTime: 5 * 60_000,
    retry: false,
    refetchOnWindowFocus: false,
  })
  const history = o.trends.refresh_history
  const ring = allowed && coverage.data ? coverageSegments(coverage.data) : null
  const heat = o.trends.heat_map
  if (!ring && !history && !heat) return null
  return (
    <section aria-labelledby="ov-evtrends" className="flex flex-col gap-2.5">
      <h2 id="ov-evtrends" className="text-sm font-semibold text-text">Evidence over time</h2>
      <div className={`grid items-start gap-3 ${ring && history ? 'lg:grid-cols-[minmax(0,24rem)_minmax(0,1fr)]' : ring ? 'lg:grid-cols-[minmax(0,24rem)]' : ''}`} data-testid="trends-row">
        {ring && (
          <Card title="Audit period coverage" subtitle={`The last ${coverage.data!.days} days, ${coverage.data!.period.start} to ${coverage.data!.period.end} (UTC)`}>
            <Ring {...ring} center={<><span className="text-lg font-semibold text-text">{ring.segments[0].value}</span><span className="text-xs text-text-dim">of {ring.total} days</span></>} />
            <details className="mt-2"><summary className="cursor-pointer text-xs text-muted">How this is calculated</summary>
              <p className="mt-1.5 text-xs text-muted">The evidence package coverage check for the last {ring.total} UTC days, run now. A gap day is a day the archive does not cover (a failed or missed sync, data older than the archive, or pruned by retention).</p></details>
          </Card>
        )}
        {history && (
          <Card title="Refresh history" subtitle="Last 30 runs, from the audit log">
            <RefreshHistory runs={history} />
            <details className="mt-2"><summary className="cursor-pointer text-xs text-muted">How this is calculated</summary>
              <p className="mt-1.5 text-xs text-muted">Each bar is one finished refresh of this environment. Height is how long it took, from zero. A run counts as having a failed part when the OPA scan, the Okta scan or the System Log sync was refused, failed, timed out or was skipped. Only the time, length, outcome and trigger are shown.</p></details>
          </Card>
        )}
      </div>
      {heat && (
        <div className="card p-3">
          <div className="flex flex-wrap items-baseline justify-between gap-2">
            <h3 className="text-[0.8125rem] font-semibold text-text">Archived events by weekday and hour</h3>
            <span className="text-xs text-muted">last {heat.weeks} weeks · {heat.timezone === 'UTC' ? 'UTC' : `${heat.timezone} (local time)`} · evidence events</span>
          </div>
          <p className="mb-2 text-xs text-muted">Counted by this server as events are imported into the archive.</p>
          <HeatMap map={heat} />
          <details className="mt-2"><summary className="cursor-pointer text-xs text-muted">How this is calculated</summary>
            <p className="mt-1.5 text-xs text-muted">Each cell is the number of evidence events (the kinds the compliance reports use) published in that weekday and hour over the last {heat.weeks} weeks, in the time zone named above, so daylight-saving changes fall in the right local hour. The counts are kept by this server as it imports events, and built from the existing archive in the background after an upgrade. Only counts are stored, never names.</p></details>
        </div>
      )}
    </section>
  )
}
