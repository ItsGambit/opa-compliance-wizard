import { useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { Check, ClipboardCopy, RefreshCw } from 'lucide-react'
import { checkHealthNow } from '../../api/observability'
import { useSystemHealth } from '../../api/hooks'
import { toast } from '../../hooks/useToast'
import { HEALTH_NEVER_CHECKED, STATUS_MEANINGS, type HealthItem, type HealthSection, type SystemHealth } from '../../types/observability'
import { formatDateTimeZone } from '../../utils/format'
import { approxDuration, formatUptime } from '../../utils/obsLabels'
import { pickObsQuery } from '../../utils/obsRoute'
import { DiagnosticsButton } from '../DiagnosticsButton'
import { ErrorNotice } from '../ErrorNotice'
import { Table, TD, TH } from '../ui/DataTable'
import { PageHeader } from '../ui/PageHeader'
import { Sparkline } from '../ui/Sparkline'
import { StatusWord } from '../ui/StatusWord'
import { StorageDetail } from './StorageDetail'
import { TextWithCommands } from '../ui/CopyBlock'
import { docsUrl } from '../../types/backups'

/** Backup rows whose fix is a channel, not a backup setting (design L-g): they link to Settings > Alerting. */
const NO_CHANNEL_TAILS = ['restored_no_channel', 'no_channel']

const TREND_WORD = { rising: 'Rising', steady: 'Steady', falling: 'Falling' } as const

/** `logs_filter` from the server is a hash-query string such as "component=scheduler"; it is read through the same validation as a link. */
function logsLinkFor(filter: string | null | undefined): string | null {
  if (!filter) return null
  const picked = pickObsQuery('logs', new URLSearchParams(filter))
  const s = new URLSearchParams(picked).toString()
  return s ? `#/logs?${s}` : null
}

function ItemRow({ item }: { item: HealthItem }) {
  const link = logsLinkFor(item.logs_filter)
  const isBackup = item.key.startsWith('storage.backups.')
  const hasCommand = /(^|\n)sudo /.test(item.what_to_do ?? '')      // a command is never prose that wraps at its own hyphens, on any row
  const showTodo = item.state !== 'ok' && (item.state !== 'off' || isBackup) && item.what_to_do      // a backup row that is off still says what to do next (design M6)
  return (
    <tr className="border-t border-border-sub align-top first:border-t-0 max-sm:flex max-sm:flex-col max-sm:gap-1 max-sm:px-1 max-sm:py-2">
      <th scope="row" className="w-56 px-3.5 py-3 text-left align-top text-sm font-semibold text-text max-sm:w-auto max-sm:py-0">{item.label}</th>
      <td className="w-36 px-3.5 py-3 align-top max-sm:w-auto max-sm:py-0"><StatusWord state={item.state} /></td>
      <TD keep>
        <div className="text-text">{item.reading}</div>
        <div className="mt-0.5 text-[0.8125rem] text-text-dim @min-[760px]:hidden">
          {item.checked_at ? <>Checked <time dateTime={item.checked_at}>{formatDateTimeZone(item.checked_at)}</time></> : HEALTH_NEVER_CHECKED}
        </div>
        {item.state === 'unknown' && item.reason && <div className="mt-0.5 text-[0.8125rem] text-text-dim">{item.reason}</div>}
        {item.trend && (
          <div className="mt-1.5 flex flex-wrap items-center gap-x-3 gap-y-1 text-[0.8125rem] text-text-dim">
            <span>{TREND_WORD[item.trend]} over 24 hours</span>
            {item.sparkline && item.sparkline.length >= 2 && (
              <span className="w-28"><Sparkline values={item.sparkline} label={`${item.label}, last 24 hours`} /></span>
            )}
          </div>
        )}
        {typeof item.projection_hours === 'number' && (
          <div className="mt-1 text-[0.8125rem] font-medium text-text">At this rate the limit is reached in {approxDuration(item.projection_hours)}.</div>
        )}
        {showTodo && (
          isBackup || hasCommand
            ? <div className="mt-1.5 max-w-[70ch] text-[0.8125rem] leading-snug text-text-dim"><span className="font-semibold text-text">What to do: </span><TextWithCommands text={item.what_to_do ?? ''} label={`Command for ${item.label}`} /></div>
            : <p className="mt-1.5 max-w-[70ch] text-[0.8125rem] leading-snug text-text-dim"><span className="font-semibold text-text">What to do: </span>{item.what_to_do}</p>
        )}
        {((isBackup && item.state !== 'ok') || (link && item.state !== 'ok' && item.state !== 'off')) && (
          <div className="mt-1 flex flex-wrap gap-x-4 gap-y-0">
            {isBackup && (item.key.endsWith('.staging')
              ? <a href={docsUrl(undefined) + '#restore'} className="inline-block text-[0.8125rem] text-accent-text underline max-sm:py-3" aria-label={`Restore guide for ${item.label}`}>Restore guide</a>
              : NO_CHANNEL_TAILS.some(t => item.key.endsWith('.' + t))
                ? <a href="#/settings/alerting" className="inline-block text-[0.8125rem] text-accent-text underline max-sm:min-h-11 max-sm:py-3" aria-label={`Open Settings > Alerting for ${item.label}`}>Open Settings &gt; Alerting</a>
                : <a href="#/settings/backups" className="inline-block text-[0.8125rem] text-accent-text underline max-sm:min-h-11 max-sm:py-3" aria-label={`Open Settings > Backups for ${item.label}`}>Open Settings &gt; Backups</a>)}
            {link && item.state !== 'off' && <a href={link} className="inline-block text-[0.8125rem] text-accent-text underline max-sm:min-h-11 max-sm:py-3" aria-label={`View ${item.label} in Logs`}>View in Logs</a>}
          </div>
        )}
        {item.key === 'storage.encryption' && <StorageDetail />}
      </TD>
      <TD>
        {item.checked_at
          ? <time dateTime={item.checked_at} className="whitespace-nowrap text-[0.8125rem]">{formatDateTimeZone(item.checked_at)}</time>
          : <span className="text-[0.8125rem] text-text-dim">{HEALTH_NEVER_CHECKED}</span>}
      </TD>
    </tr>
  )
}

function Section({ section }: { section: HealthSection }) {
  const id = `health-${section.key}`
  const items = section.items ?? []
  const table = (
    <Table caption={`${section.label}: items, status, reading and what to do`} compact="hide">
      <thead>
        <tr className="max-sm:sr-only"><TH keep>Item</TH><TH keep>Status</TH><TH keep>Reading</TH><TH>Last checked</TH></tr>
      </thead>
      <tbody>{items.map(item => <ItemRow key={item.key} item={item} />)}</tbody>
    </Table>
  )
  // A section with nothing to read into (every item OK or Off) starts collapsed, so what needs attention is not buried (spec 17).
  if (section.state === 'ok' || section.state === 'off') {
    return (
      <details data-testid={`health-collapsed-${section.key}`} className="flex flex-col gap-2">
        <summary className="flex cursor-pointer flex-wrap items-center gap-3">
          <h2 id={id} className="inline text-[1.0625rem] font-semibold text-text">{section.label}</h2>
          <StatusWord state={section.state} />
          <span className="text-[0.8125rem] text-text-dim">{items.length} {items.length === 1 ? 'item' : 'items'}</span>
        </summary>
        <div className="mt-2">{table}</div>
      </details>
    )
  }
  return (
    <section aria-labelledby={id} className="flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-3">
        <h2 id={id} className="text-[1.0625rem] font-semibold text-text">{section.label}</h2>
        <StatusWord state={section.state} />
      </div>
      {table}
    </section>
  )
}

/** "Needs attention, worst first": every Warning and Critical item with its reading, what to do and a link to its lines, above the
 * sections, so a Critical item is never below the fold. */
function NeedsAttention({ health }: { health: SystemHealth }) {
  const rows = (health.sections ?? []).flatMap(s => (s.items ?? []).filter(i => i.state === 'critical' || i.state === 'warning').map(i => ({ section: s.label, item: i })))
    .sort((a, b) => (a.item.state === b.item.state ? 0 : a.item.state === 'critical' ? -1 : 1))
  if (rows.length === 0) return null
  return (
    <section aria-labelledby="health-needs-attention" data-testid="health-needs-attention" className="card flex flex-col gap-2 border-warn/40 p-4">
      <h2 id="health-needs-attention" className="m-0 text-[1.0625rem] font-semibold text-text">Needs attention</h2>
      <ul className="m-0 flex list-none flex-col gap-3 p-0">
        {rows.map(({ section, item }) => {
          const link = logsLinkFor(item.logs_filter)
          return (
            <li key={`${section}-${item.key}`} className="flex flex-col gap-0.5">
              <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
                <StatusWord state={item.state} />
                <span className="text-sm font-semibold text-text">{section}: {item.label}</span>
                <span className="text-sm text-text-dim">{item.reading}</span>
              </div>
              {item.what_to_do && (item.key.startsWith('storage.backups.') || /(^|\n)sudo /.test(item.what_to_do)
                ? <div className="max-w-[70ch] text-[0.8125rem] text-text-dim"><span className="font-semibold text-text">What to do: </span><TextWithCommands text={item.what_to_do} label={`Summary: command for ${item.label}`} /></div>
                : <p className="m-0 max-w-[70ch] text-[0.8125rem] text-text-dim"><span className="font-semibold text-text">What to do: </span>{item.what_to_do}</p>)}
              {link && <a href={link} className="text-[0.8125rem] text-accent-text underline max-sm:inline-block max-sm:min-h-11 max-sm:py-3" aria-label={`View ${item.label} in Logs`}>View in Logs</a>}
            </li>
          )
        })}
      </ul>
    </section>
  )
}

/** Items that belong under "Worth checking": Unknown items with something to do (5.69.0) and, since 5.72.1, Off items that name a set-up step
 * (no alert channel, no backup set up), so a feature nobody turned on is never only a quiet row inside a collapsed group. */
function worthCheckingRows(health: SystemHealth) {
  return (health.sections ?? []).flatMap(s => (s.items ?? []).filter(i => (i.state === 'unknown' || i.state === 'off') && i.what_to_do).map(i => ({ section: s.label, item: i })))
}

/** "Worth checking" (5.69.0): items OCW cannot see into (Unknown), and items that are Off with a set-up step. Not amber and not counted as a warning: nothing is wrong that OCW has found,
 * but it is a question the operator may want answered, and it must not be lost now that Unknown does not appear in "Needs attention". */
function WorthChecking({ health }: { health: SystemHealth }) {
  const rows = worthCheckingRows(health)
  if (rows.length === 0) return null
  return (
    <section aria-labelledby="health-worth-checking" data-testid="health-worth-checking" className="card flex flex-col gap-2 p-4">
      <h2 id="health-worth-checking" className="m-0 text-[1.0625rem] font-semibold text-text">Worth checking</h2>
      <ul className="m-0 flex list-none flex-col gap-3 p-0">
        {rows.map(({ section, item }) => (
          <li key={`${section}-${item.key}`} className="flex flex-col gap-0.5">
            <div className="flex flex-wrap items-center gap-x-3 gap-y-1">
              <StatusWord state={item.state} />
              <span className="text-sm font-semibold text-text">{section}: {item.label}</span>
              <span className="text-sm text-text-dim">{item.reading}</span>
            </div>
            <p className="m-0 max-w-[70ch] text-[0.8125rem] text-text-dim"><span className="font-semibold text-text">What to do: </span>{item.what_to_do}</p>
          </li>
        ))}
      </ul>
    </section>
  )
}

/** One line for a ticket: the server builds the text (no names); this only puts it on the clipboard. */
async function copySummary(health: SystemHealth): Promise<boolean> {
  try { await navigator.clipboard.writeText(health.summary_text ?? ''); return true } catch { return false }
}

/** System health (spec 7.1): every item has one of five words with its own icon, a reading, when it was checked and, unless it is OK,
 * what to do. Administrators only; not behind the Settings unlock; built from memory on the server, so it answers when the archive
 * does not. */
export function HealthPage() {
  const { data: health, isLoading, isError, error, refetch, isFetching } = useSystemHealth()
  const queryClient = useQueryClient()
  const [copied, setCopied] = useState(false)
  const check = useMutation({
    mutationFn: checkHealthNow,
    onSuccess: r => { toast({ title: r.started ? 'Checking now' : 'Not started', description: r.message, variant: r.started ? 'success' : 'default' }); void queryClient.invalidateQueries({ queryKey: ['system_health'] }) },
    onError: (e: Error) => toast({ title: 'Could not start the check', description: e.message, variant: 'error' }),
  })
  const counts = health ? { w: health.warning_count ?? 0, c: health.critical_count ?? 0 } : null
  const notSetUp = health ? (health.sections ?? []).flatMap(s => s.items ?? []).filter(i => i.state === 'off' && i.what_to_do).length : 0
  const sentence = !health ? '' : health.overall === 'ok' ? `Everything that was checked is within its limits.${notSetUp ? ` ${notSetUp} ${notSetUp === 1 ? 'item is' : 'items are'} not set up. ${notSetUp === 1 ? 'It is' : 'They are'} listed under Worth checking.` : ''}`
    : health.overall === 'off' ? 'Nothing to report yet.'
      : counts && (counts.c || counts.w) ? `${counts.c ? `${counts.c} critical` : ''}${counts.c && counts.w ? ' and ' : ''}${counts.w ? `${counts.w} ${counts.w === 1 ? 'warning' : 'warnings'}` : ''} below.`
        : 'Some items could not be checked. The reason is given on each.'

  return (
    <div className="flex flex-col gap-5">
      <PageHeader group="Admin" title="System health"
        subtitle="Whether the server is working and whether it is heading for trouble: its process, archive, disk, background jobs, connections and updater. It is read from the server's own memory, so it still answers when the archive cannot be opened."
        actions={<>
          <button type="button" className="btn-secondary" onClick={() => check.mutate()} disabled={check.isPending}>
            <RefreshCw size={14} aria-hidden="true" className={check.isPending ? 'animate-spin' : ''} />Check now
          </button>
          <DiagnosticsButton className="btn-secondary" showHelp={false} />
          <button type="button" className="btn-secondary" disabled={!health} onClick={async () => { if (health && await copySummary(health)) { setCopied(true); setTimeout(() => setCopied(false), 2000) } }}>
            {copied ? <Check size={14} aria-hidden="true" /> : <ClipboardCopy size={14} aria-hidden="true" />}{copied ? 'Copied' : 'Copy summary'}
          </button>
        </>} />
      <div role="status" className="sr-only">{copied ? 'Summary copied' : ''}</div>

      {isLoading && <div className="py-6 text-center text-sm text-text-faint">Loading…</div>}
      {isError && <ErrorNotice title="Could not read System health" error={error} onRetry={() => void refetch()} retrying={isFetching} />}

      {health && (
        <>
          <div className="card flex flex-col gap-3 p-4" role="group" aria-label="Overall state">
            <div className="flex flex-wrap items-center gap-x-4 gap-y-2">
              <span className="text-sm font-semibold text-text">Overall</span>
              <StatusWord state={health.overall} />
              <span className="text-sm text-text-dim">{sentence}</span>
            </div>
            <dl className="m-0 grid grid-cols-1 gap-x-8 gap-y-1 text-[0.8125rem] text-text-dim min-[760px]:grid-cols-3">
              <div><dt className="inline text-text-faint">Version </dt><dd className="m-0 inline">{health.version}</dd></div>
              <div><dt className="inline text-text-faint">Up for </dt><dd className="m-0 inline">{formatUptime(health.uptime_seconds)}</dd></div>
              <div><dt className="inline text-text-faint">Read at </dt><dd className="m-0 inline"><time dateTime={health.generated_at}>{formatDateTimeZone(health.generated_at)}</time></dd></div>
            </dl>
            {health.last_restart && (
              <p className="m-0 border-t border-border-sub pt-2 text-sm text-text">
                <span className="font-semibold">Last restart: </span>{health.last_restart.text}
              </p>
            )}
          </div>

          <NeedsAttention health={health} />
          <WorthChecking health={health} />

          {(health.sections ?? []).filter(s => s.key !== 'last_restart' || (s.items ?? []).length > 0).map(s => <Section key={s.key} section={s} />)}

          <p className="m-0 text-sm text-text-dim" data-testid="health-updates-link">
            The diagnostics file for support (the button above) and the list of recent errors are also on the <a href="#/updates" className="text-accent-text underline">Updates page</a> (Server health).
          </p>

          <details className="card p-3.5 text-sm text-text-dim">
            <summary className="cursor-pointer font-semibold text-text">What the words mean</summary>
            <dl className="mt-2 grid grid-cols-1 gap-x-6 gap-y-2 min-[760px]:grid-cols-[auto_1fr]">
              {(['ok', 'warning', 'critical', 'unknown', 'off'] as const).map(s => (
                <div key={s} className="contents"><dt><StatusWord state={s} /></dt><dd className="m-0">{STATUS_MEANINGS[s]}</dd></div>
              ))}
            </dl>
          </details>
        </>
      )}
    </div>
  )
}
