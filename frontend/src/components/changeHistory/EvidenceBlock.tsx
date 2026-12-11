import type { HistoryVersion } from '../../types/changeHistory'
import { exactTime, shortTime, zoneLabel } from '../../utils/changeHistory'
import { CopyButton } from './CopyButton'

const short = (h: string | null | undefined) => (h ? `sha256 ${h.slice(0, 8)}…${h.slice(-7)}` : '—')

function Body({ v }: { v: HistoryVersion }) {
  return (
    <div>
      <p className="mb-3 text-sm text-text-dim">This version is worked out from sealed snapshots. The ids and hashes below are what the JSON export carries. OCW checks each item against its sealed hash before it shows a value.</p>
      {v.parts.map(p => (
        <dl key={p.item_key} className="mb-4 grid grid-cols-1 gap-x-8 gap-y-3 border-b border-border-sub pb-4 last:border-b-0 sm:grid-cols-2 lg:grid-cols-3">
          <Fact name="Sealed snapshot">{p.after ? `#${p.after.snapshot_id}, ${p.after.kind.replace(/_/g, ' ').replace(/^./, c => c.toUpperCase())}, ${shortTime(p.after.captured_at)}` : '—'}</Fact>
          <Fact name="Item"><code className="break-all font-mono text-xs">{p.item_key}</code></Fact>
          <Fact name="Sealed record">{p.after?.manifest ? <><code className="break-all font-mono text-xs">{p.after.manifest.source}</code>, record {p.after.manifest.id}</> : '—'}</Fact>
          <Fact name="Item hash"><Hash text={p.after_sha} label="Copy item hash" /></Fact>
          <Fact name="Snapshot hash"><Hash text={p.after?.snapshot_sha256} label="Copy snapshot hash" /></Fact>
          {p.before_sha && <Fact name="Item hash before"><Hash text={p.before_sha} label="Copy hash of the item before" /></Fact>}
        </dl>
      ))}
      <dl className="grid grid-cols-1 gap-x-8 gap-y-3 sm:grid-cols-2">
        <Fact name={`Window starts (${zoneLabel()})`}><span title={exactTime(v.window_from)}>{shortTime(v.window_from)}</span> <span className="text-text-dim">{v.window_basis === 'read' ? "from OCW's own log of reads, not sealed" : 'from the previous sealed snapshot'}</span></Fact>
        {v.sealed_window_from && v.window_basis === 'read' && <Fact name="Sealed lower bound"><span title={exactTime(v.sealed_window_from)}>{shortTime(v.sealed_window_from)}</span> <span className="text-text-dim">previous sealed snapshot</span></Fact>}
      </dl>
    </div>
  )
}
function Fact({ name, children }: { name: string; children: React.ReactNode }) {
  return <div className="min-w-0"><dt className="text-xs text-text-faint">{name}</dt><dd className="m-0 break-words text-sm text-text">{children}</dd></div>
}
function Hash({ text, label }: { text: string | null | undefined; label: string }) {
  if (!text) return <span>—</span>
  return <span className="inline-flex flex-wrap items-center gap-2"><code className="font-mono text-xs" title={text}>{short(text)}</code><CopyButton text={text} label={label} /></span>
}

/** The Evidence section. On a wide screen it is always open; on a phone it is a closed disclosure. That is two renderings switched by a media query (no script),
 * so a phone does not scroll past it and a screen reader on either size meets it once. */
export function EvidenceBlock({ version }: { version: HistoryVersion }) {
  const title = `Evidence for v${version.number}`
  return (
    <>
      <section aria-labelledby="ch-evidence" className="card hidden p-4 min-[760px]:block">
        <h2 id="ch-evidence" className="mb-2 text-sm font-semibold text-text">{title}</h2>
        <Body v={version} />
      </section>
      <details className="card p-4 min-[760px]:hidden">
        <summary className="cursor-pointer text-sm font-semibold text-text"><h2 className="inline">{title}</h2></summary>
        <div className="mt-3"><Body v={version} /></div>
      </details>
    </>
  )
}
