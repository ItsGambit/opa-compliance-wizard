import { useMemo, useState, type ReactNode } from 'react'
import { useQueryClient } from '@tanstack/react-query'
import { Camera, RefreshCw } from 'lucide-react'
import { startOktaCapture } from '../api/client'
import { useEnvironments, useOktaAppsPolicies } from '../api/hooks'
import { toast } from '../hooks/useToast'
import type { ApiErrorBody, OktaAppsPoliciesReport as Report, OktaEntity, OktaPolicyCategory } from '../types'
import { formatDateTime } from '../utils/format'
import { ExportButtons } from './ExportButtons'
import type { Selection } from '../utils/oktaEntities'
import { OktaLinksPanel } from './OktaLinksPanel'
import { EvidenceStrip } from './ui/EvidenceStrip'
import { Note } from './ui/Note'
import { Tabs } from './ui/Tabs'
import { Select } from './Select'
import { StatusBadge } from './StatusBadge'

// Okta apps, policies, groups, users and devices, and how they link (5.61.0). One capture reads Okta and stores four chained snapshots;
// this page and every link on it are computed from those stored snapshots, never from a live Okta call, so "as of a date" and "now" are the same code.

type TabKey = 'policies' | 'apps' | 'groups' | 'devices' | 'review' | 'links'
const ALL = '__all__'
const ROW_LIMIT = 500

function statusVariant(status: string | null | undefined): 'active' | 'neutral' | 'warn' {
  if (status === 'ACTIVE') return 'active'
  if (status === 'INACTIVE') return 'neutral'
  return 'warn'
}

function matches(text: string, query: string): boolean {
  const q = query.trim().toLowerCase()
  return !q || text.toLowerCase().includes(q)
}

function OpenButton({ entity, id, label, onOpen }: { entity: OktaEntity; id: string; label: string; onOpen: (s: Selection) => void }) {
  return (
    <button type="button" className="btn-secondary !px-2 text-xs whitespace-nowrap" onClick={() => onOpen({ entity, id })} aria-label={`Show links for ${label}`}>Links</button>
  )
}

/** 5.65.0: a link to the object's Change history (a hash route, so it is a real link). */
function HistoryLink({ type, id, label }: { type: 'okta_policy' | 'okta_app'; id: string; label: string }) {
  return (
    <a className="btn-secondary !px-2 text-xs whitespace-nowrap" href={`#/reports/change_history?object=${type}:${encodeURIComponent(id)}`}>History <span className="sr-only">of {label}</span></a>
  )
}

function TableCard({ label, children, shown, total }: { label: string; children: ReactNode; shown: number; total: number }) {
  return (
    <div className="flex flex-col gap-1">
      <div className="card p-0 overflow-x-auto" role="region" aria-label={`${label}, scrolls sideways`} tabIndex={0}>
        <table className="w-full min-w-[720px] text-sm">{children}</table>
      </div>
      {total > shown && <div className="text-xs text-text-faint">Showing the first {shown} of {total}. Narrow the search to see the rest.</div>}
    </div>
  )
}

function Head({ cols }: { cols: string[] }) {
  return (
    <thead>
      <tr className="text-left text-xs text-text-faint border-b border-border">
        {cols.map(c => <th key={c} className="px-3 py-1.5 font-medium">{c}</th>)}
      </tr>
    </thead>
  )
}

function Empty({ children }: { children: ReactNode }) {
  return <div className="card p-4 text-sm text-text-dim" role="status">{children}</div>
}

function names(list: { name: string }[], max = 3): string {
  if (list.length === 0) return '—'
  const shown = list.slice(0, max).map(i => i.name).join(', ')
  return list.length > max ? `${shown} +${list.length - max} more` : shown
}

function PoliciesTab({ report, onOpen, query, category }: { report: Report; onOpen: (s: Selection) => void; query: string; category: string }) {
  const rows = report.policies.filter(p => (category === ALL || p.category === category) && matches(`${p.name} ${p.category_label} ${p.apps.map(a => a.label).join(' ')} ${p.groups.map(g => g.name).join(' ')}`, query))
  if (rows.length === 0) return <Empty>{report.policies.length === 0 ? 'No policies were read.' : 'No policy matches.'}</Empty>
  return (
    <TableCard label="Policies" shown={Math.min(rows.length, ROW_LIMIT)} total={rows.length}>
      <Head cols={['Policy', 'Status', 'Rules', 'Applies to', 'Names', 'Device conditions', '']} />
      <tbody>
        {rows.slice(0, ROW_LIMIT).map(p => {
          const groupsIn = p.groups.filter(g => g.where === 'policy' && g.role === 'include')
          const appliesTo = p.category === 'account_management' ? "Every user's own account actions"
            : p.apps.length ? `${p.apps.length} app${p.apps.length === 1 ? '' : 's'}: ${p.apps.slice(0, 2).map(a => a.label).join(', ')}${p.apps.length > 2 ? ` +${p.apps.length - 2}` : ''}`
              : groupsIn.length ? `Groups: ${names(groupsIn)}`
                : p.category === 'app_sign_in' ? (p.mappings_state === 'unreadable' ? 'Could not be read' : 'No app') : '—'
          const deviceRules = p.device_rules.length
          return (
            <tr key={p.id} className="border-b border-border/50 align-top">
              <td className="px-3 py-1.5">
                <div className="text-text">{p.name}</div>
                <div className="text-xs text-text-faint">{p.category_label}{p.system ? ' · built in' : ''}{p.priority != null ? ` · priority ${p.priority}` : ''}</div>
              </td>
              <td className="px-3 py-1.5"><StatusBadge label={p.status ?? 'unknown'} variant={statusVariant(p.status)} /></td>
              <td className="px-3 py-1.5 tabular-nums text-text-dim">{p.rules_state === 'unreadable' ? 'not read' : `${p.active_rule_count} of ${p.rule_count} active`}</td>
              <td className="px-3 py-1.5 text-xs text-text-dim max-w-[18rem]">{appliesTo}</td>
              <td className="px-3 py-1.5 text-xs text-text-dim max-w-[18rem]">
                {p.groups.length || p.users.length ? [p.groups.length ? `${p.groups.length} group ref${p.groups.length === 1 ? '' : 's'}` : null, p.users.length ? `${p.users.length} user ref${p.users.length === 1 ? '' : 's'}` : null].filter(Boolean).join(', ') : '—'}
              </td>
              <td className="px-3 py-1.5 text-xs text-text-dim">
                {deviceRules ? p.device_rules.map(d => `${d.rule}: ${[d.registered ? 'registered' : null, d.managed ? 'managed' : null, d.assurance.length ? `assurance (${d.assurance.map(a => a.name ?? a.id).join(', ')})` : null].filter(Boolean).join(' + ')}${d.matching_devices != null ? ` - ${d.matching_devices} device${d.matching_devices === 1 ? '' : 's'}` : ''}`).join('; ') : '—'}
              </td>
              <td className="px-3 py-1.5"><div className="flex flex-wrap gap-1.5"><OpenButton entity="policy" id={p.id} label={p.name ?? p.id} onOpen={onOpen} /><HistoryLink type="okta_policy" id={p.id} label={p.name ?? p.id} /></div></td>
            </tr>
          )
        })}
      </tbody>
    </TableCard>
  )
}

function AppsTab({ report, onOpen, query, status }: { report: Report; onOpen: (s: Selection) => void; query: string; status: string }) {
  const rows = report.apps.filter(a => (status === ALL || a.status === status) && matches(`${a.label} ${a.name} ${a.policy?.name ?? ''} ${a.groups.map(g => g.name).join(' ')}`, query))
  if (rows.length === 0) return <Empty>{report.apps.length === 0 ? 'No apps were read.' : 'No app matches.'}</Empty>
  return (
    <TableCard label="Apps" shown={Math.min(rows.length, ROW_LIMIT)} total={rows.length}>
      <Head cols={['App', 'Status', 'Sign-in policy', 'Assigned groups', 'Assigned users', '']} />
      <tbody>
        {rows.slice(0, ROW_LIMIT).map(a => (
          <tr key={a.id} className="border-b border-border/50 align-top">
            <td className="px-3 py-1.5"><div className="text-text">{a.label}</div><div className="text-xs text-text-faint">{a.name}{a.sign_on_mode ? ` · ${a.sign_on_label ?? a.sign_on_mode}` : ''}</div></td>
            <td className="px-3 py-1.5"><StatusBadge label={a.status ?? 'unknown'} variant={statusVariant(a.status)} /></td>
            <td className="px-3 py-1.5 text-text-dim">
              {a.policy ? (
                <button type="button" className="text-left text-accent-text hover:underline" onClick={() => onOpen({ entity: 'policy', id: a.policy!.id })}>{a.policy.name}</button>
              ) : a.policy_id_unreadable ? <span className="text-xs text-text-faint">Policy not read</span>
                : <span className="text-xs text-loss">None linked</span>}
            </td>
            <td className="px-3 py-1.5 text-xs text-text-dim max-w-[16rem]">{a.assignment_state === 'unreadable' ? 'not read' : names(a.groups)}</td>
            <td className="px-3 py-1.5 text-xs text-text-dim">
              {a.assignment_state === 'unreadable' ? 'not read' : assignedText(a)}
            </td>
            <td className="px-3 py-1.5"><div className="flex flex-wrap gap-1.5"><OpenButton entity="app" id={a.id} label={a.label ?? a.id} onOpen={onOpen} /><HistoryLink type="okta_app" id={a.id} label={a.label ?? a.id} /></div></td>
          </tr>
        ))}
      </tbody>
    </TableCard>
  )
}

function assignedText(a: Report['apps'][number]): string {
  const direct = `${a.direct_users_count} direct${a.direct_users_without_names ? ` (${a.direct_users_without_names} more not shown by name)` : ''}`
  return `${direct}, ${a.group_users_count}${a.assignments_truncated ? '+' : ''} through groups${a.assignments_truncated ? ' (the list of assignments was cut short, so the counts may be low)' : ''}`
}

function GroupsTab({ report, onOpen, query }: { report: Report; onOpen: (s: Selection) => void; query: string }) {
  const rows = report.groups.filter(g => matches(`${g.name} ${g.description ?? ''}`, query))
  if (rows.length === 0) return <Empty>{report.groups.length === 0 ? 'No groups were read.' : 'No group matches.'}</Empty>
  return (
    <>
      <div className="text-xs text-text-faint">{report.groups_listing_failed ? "Only the groups an app or policy names could be listed (the token cannot list groups)." : 'Every group in the org.'} Groups that an app is assigned to, or that a policy or rule names, are marked "named" and show what they are linked to; members are read for up to 1,000 named groups and then 500 more, and a group whose members were not read says so.</div>
      <TableCard label="Groups" shown={Math.min(rows.length, ROW_LIMIT)} total={rows.length}>
        <Head cols={['Group', 'Members', 'Apps assigned', 'Policies naming it', '']} />
        <tbody>
          {rows.slice(0, ROW_LIMIT).map(g => (
            <tr key={g.id} className="border-b border-border/50 align-top">
              <td className="px-3 py-1.5"><div className="text-text">{g.name}</div><div className="text-xs text-text-faint">{g.type_label ?? g.type ?? '—'}{g.named ? ' · named by an app or policy' : ''}{g.missing ? ' · no longer in Okta' : ''}</div></td>
              <td className="px-3 py-1.5 text-text-dim tabular-nums">
                {g.members_state === 'everyone' ? 'Everyone' : g.members_state === 'unreadable' || g.members_state === 'not_read' ? 'not read' : `${g.members_read ?? 0}${g.truncated ? '+ (partial)' : ''}`}
              </td>
              <td className="px-3 py-1.5 text-xs text-text-dim">{g.apps.length ? names(g.apps.map(a => ({ name: a.label }))) : '—'}</td>
              <td className="px-3 py-1.5 text-xs text-text-dim">{g.policies.length ? names(g.policies.map(p => ({ name: `${p.name} (${p.roles.join('/')})` }))) : '—'}</td>
              <td className="px-3 py-1.5"><OpenButton entity="group" id={g.id} label={g.name} onOpen={onOpen} /></td>
            </tr>
          ))}
        </tbody>
      </TableCard>
    </>
  )
}

function DevicesTab({ report, onOpen, query, platform }: { report: Report; onOpen: (s: Selection) => void; query: string; platform: string }) {
  const rows = report.devices.filter(d => (platform === ALL || d.platform === platform) && matches(`${d.display_name} ${d.model ?? ''} ${d.users.map(u => `${u.name} ${u.login ?? ''}`).join(' ')}`, query))
  const cut = report.devices_truncated && (
    <div className="text-xs text-text-faint">This page carries the first {report.devices.length} of {report.summary.devices?.total ?? report.devices.length} devices, so a search here only looks at those. Find any other device, or a person's devices, under Links.</div>
  )
  if (rows.length === 0) return <>{cut}<Empty>{report.devices.length === 0 ? 'No devices were read.' : 'No device in the first rows matches.'}</Empty></>
  return (
    <>
      {cut}
    <TableCard label="Devices" shown={Math.min(rows.length, ROW_LIMIT)} total={rows.length}>
      <Head cols={['Device', 'Platform', 'Registered', 'Managed', 'Users', '']} />
      <tbody>
        {rows.slice(0, ROW_LIMIT).map(d => (
          <tr key={d.id} className="border-b border-border/50 align-top">
            <td className="px-3 py-1.5"><div className="text-text">{d.display_name}</div><div className="text-xs text-text-faint">{[d.model, d.os_version].filter(Boolean).join(' · ')}</div></td>
            <td className="px-3 py-1.5 text-text-dim">{d.platform ?? '—'}</td>
            <td className="px-3 py-1.5 text-text-dim">{d.registered == null ? '—' : d.registered ? 'Yes' : 'No'}</td>
            <td className="px-3 py-1.5 text-text-dim">{(d.users_total ?? d.users.length) === 0 ? '—' : d.managed ? 'Yes' : 'No'}</td>
            <td className="px-3 py-1.5 text-xs text-text-dim max-w-[18rem]">{d.users.length ? `${names(d.users)}${(d.users_total ?? 0) > d.users.length ? ` +${(d.users_total ?? 0) - d.users.length} more` : ''}` : 'No user'}</td>
            <td className="px-3 py-1.5"><OpenButton entity="device" id={d.id} label={d.display_name} onOpen={onOpen} /></td>
          </tr>
        ))}
      </tbody>
    </TableCard>
    </>
  )
}

function ReviewTab({ report, onOpen }: { report: Report; onOpen: (s: Selection) => void }) {
  if (report.observations.length === 0) return <Empty>Nothing in the stored data matches the review checks.</Empty>
  return (
    <div className="flex flex-col gap-2">
      <Note tone="neutral">These are candidates for review, not findings. Each one is something the configuration says; whether it is a problem is for the person who knows the app or the policy.</Note>
      <ul className="flex flex-col gap-2" aria-label="Review candidates">
        {report.observations.map((o, i) => (
          <li key={`${o.code}:${o.id}:${i}`} className="card p-3 flex items-start gap-3">
            <StatusBadge label={o.severity === 'high' ? 'Look first' : 'Note'} variant={o.severity === 'high' ? 'error' : 'neutral'} />
            <div className="min-w-0 flex-1">
              <div className="text-sm text-text">{o.title}: <span className="font-semibold">{o.label}</span></div>
              <div className="text-xs text-text-dim">{o.detail}</div>
            </div>
            <OpenButton entity={o.entity} id={o.id} label={o.label} onOpen={onOpen} />
          </li>
        ))}
      </ul>
    </div>
  )
}

export function OktaAppsPoliciesReport() {
  const { data: environments } = useEnvironments()
  const environment = environments?.active ?? undefined
  const queryClient = useQueryClient()
  const [tab, setTab] = useState<TabKey>('policies')
  const [asOf, setAsOf] = useState('')
  const [query, setQuery] = useState('')
  const [category, setCategory] = useState<string>(ALL)
  const [appStatus, setAppStatus] = useState<string>(ALL)
  const [platform, setPlatform] = useState<string>(ALL)
  const [selected, setSelected] = useState<Selection | null>(null)
  const [starting, setStarting] = useState(false)
  const [focusPending, setFocusPending] = useState(false)
  const { data: report, isLoading, isError, error, refetch, isFetching } = useOktaAppsPolicies(environment, asOf || undefined)
  const capturing = starting || report?.capture?.status === 'running'
  const captureOff = report?.capture_enabled === false

  const open = (s: Selection | null) => { setSelected(s); if (s) { setTab('links'); setFocusPending(true) } }
  const switchTab = (t: TabKey) => { setTab(t); setQuery('') }

  const exportSections = useMemo(() => {
    if (!report || report.state !== 'ok') return []
    return [
      { title: 'Policies', rows: report.policies.map(p => ({ Policy: p.name ?? '', Kind: p.category_label, Status: p.status ?? '', Priority: String(p.priority ?? ''), 'Built in': p.system ? 'yes' : 'no', Rules: String(p.rule_count), 'Active rules': String(p.active_rule_count), Apps: p.apps.map(a => a.label).join('; '), Groups: p.groups.map(g => `${g.name} (${g.role}, ${g.where})`).join('; '), Users: p.users.map(u => `${u.name} (${u.role}, ${u.where})`).join('; ') })) },
      { title: 'Apps', rows: report.apps.map(a => ({ App: a.label ?? '', Name: a.name ?? '', Status: a.status ?? '', 'Sign-on mode': a.sign_on_mode ?? '', 'Sign-in policy': a.policy?.name ?? '', Groups: a.groups.map(g => g.name).join('; '), 'Direct users': String(a.direct_users_count), 'Users through groups': `${a.group_users_count}${a.assignments_truncated ? ' or more' : ''}` })) },
      { title: 'Groups', rows: report.groups.map(g => ({ Group: g.name, Type: g.type_label ?? g.type ?? '', Members: g.members_state === 'everyone' ? 'Everyone' : g.members_state === 'unreadable' || g.members_state === 'not_read' ? 'not read' : String(g.members_read ?? ''), Apps: g.apps.map(a => a.label).join('; '), Policies: g.policies.map(p => p.name).join('; ') })) },
      { title: report.devices_truncated ? `Devices (first ${report.devices.length} of ${report.summary.devices?.total ?? report.devices.length})` : 'Devices', rows: report.devices.map(d => ({ Device: d.display_name, Platform: d.platform ?? '', 'OS version': d.os_version ?? '', Registered: d.registered == null ? '' : d.registered ? 'yes' : 'no', Managed: d.managed ? 'yes' : 'no', Users: d.users.map(u => u.login ?? u.name).join('; ') })) },
      { title: 'Review candidates', rows: report.observations.map(o => ({ Check: o.title, Item: o.label, Detail: o.detail })) },
    ]
  }, [report])

  const capture = async () => {
    if (!environment) return
    setStarting(true)
    try {
      await startOktaCapture(environment, 'okta_apps_policies')
      queryClient.invalidateQueries({ queryKey: ['okta_apps_policies', environment] })
      await refetch()
    } catch (e) {
      toast({ title: 'Could not read Okta', description: (e as Error & { body?: ApiErrorBody }).message, variant: 'error' })
    } finally {
      setStarting(false)
    }
  }

  if (!environment) return <div className="card p-4 text-sm text-text-dim">Select an environment to see its Okta apps and policies.</div>
  if (isLoading) return <div className="card p-4 text-sm text-text-faint">Loading…</div>
  if (isError || !report) return <div className="card p-4 text-sm text-loss" role="alert">{(error as Error & { body?: ApiErrorBody })?.message ?? 'Could not load the report.'}</div>

  const ok = report.state === 'ok'
  const s = report.summary
  const categories = report.category_order.filter(c => s.policies?.by_category[c])
  const platforms = Object.keys(s.devices?.by_platform ?? {})
  const tabs: { value: TabKey; label: string; count?: number }[] = [
    { value: 'policies', label: 'Policies', count: report.policies.length },
    { value: 'apps', label: 'Apps', count: report.apps.length },
    { value: 'groups', label: 'Groups', count: report.groups.length },
    { value: 'devices', label: 'Devices', count: report.devices.length },
    { value: 'review', label: 'Review', count: report.observations.length },
    { value: 'links', label: 'Links' },
  ]
  const parts = [['Policies', 'okta_policies'], ['Apps', 'okta_apps'], ['Groups and users', 'okta_directory'], ['Devices', 'okta_devices']] as const
  const partTimes = parts.map(([label, kind]) => ({ label, at: (report.snapshots[kind] as { captured_at?: string } | null)?.captured_at })).filter(p => p.at)

  return (
    <div className="flex flex-col gap-3">
      <div className="card p-3 text-xs text-text-dim flex flex-col gap-1">
        <div className="font-semibold text-text text-sm">How this report works</div>
        <div>
          Each refresh reads Okta's policies (global session, app sign-in, account management, authenticator enrollment and the rest), its apps, its devices, and the groups and users those apps and policies name,
          and stores them as sealed snapshots. This page is computed from the stored snapshots, so choosing an earlier date shows what Okta said then.
        </div>
        <div>
          The links are the configuration as Okta states it: who is assigned to which app, which policy an app uses, which group a rule includes or excludes, which device a person has.
          They are <strong>not</strong> a simulation of Okta's policy evaluation: network zones, device state, risk and time are not evaluated.
        </div>
      </div>

      <div className="flex flex-wrap items-end gap-2">
        <label className="flex flex-col text-xs text-text-faint">
          As of
          <input type="date" className="text-input" value={asOf} onChange={e => setAsOf(e.target.value)} aria-describedby="okta-ap-asof-help" />
        </label>
        <span id="okta-ap-asof-help" className="sr-only">Shows the snapshots taken on or before this date. Leave empty for the latest.</span>
        <button type="button" className="btn-secondary !px-2 text-xs" onClick={capture} disabled={capturing || captureOff} title={captureOff ? 'Turned off in Sync settings' : 'Read Okta now and add it to the record'}>
          {capturing ? <RefreshCw size={12} className="animate-spin" aria-hidden="true" /> : <Camera size={12} aria-hidden="true" />} {capturing ? 'Reading Okta…' : 'Read Okta now'}
        </button>
        <button type="button" className="btn-secondary !px-2 text-xs" onClick={() => refetch()} disabled={isFetching}>
          <RefreshCw size={12} aria-hidden="true" /> Reload
        </button>
        {ok && <ExportButtons sections={exportSections} filenameBase="okta-apps-policies" />}
      </div>

      {captureOff && (
        <Note tone="warn">
          Reading Okta's apps and policies is turned off for this environment, so nothing new is captured. The snapshots already stored are kept and shown below.
          To turn it on again, open Settings, then this environment's sync settings, and tick "Okta apps, policies and groups capture".
        </Note>
      )}

      {!ok ? (
        <div className="card p-4 text-sm text-text-dim" role={report.state === 'refused' || report.state === 'error' ? 'alert' : 'status'}>{report.message}</div>
      ) : (
        <>
          <EvidenceStrip aria-label="Okta apps and policies in the snapshot" cells={[
            { key: 'apps', label: 'Apps', value: s.apps?.total ?? 0, lead: true, evidence: `${s.apps?.active ?? 0} active` },
            { key: 'policies', label: 'Policies', value: s.policies?.total ?? 0, evidence: `${s.policies?.rules ?? 0} rules` },
            { key: 'groups', label: 'Groups', value: s.groups?.referenced ?? 0, tone: (s.groups?.deleted ?? 0) > 0 ? 'flag' : 'default', evidence: (s.groups?.deleted ?? 0) > 0 ? `${s.groups?.deleted} no longer exist` : `${s.groups?.named ?? 0} named by an app or policy` },
            { key: 'devices', label: 'Devices', value: s.devices?.total ?? 0, evidence: `${s.devices?.managed ?? 0} managed` },
            { key: 'nopolicy', label: 'Apps without a sign-in policy', value: s.apps?.without_policy ?? 0, tone: (s.apps?.without_policy ?? 0) > 0 ? 'flag' : 'default' },
            { key: 'direct', label: 'Apps with direct users', value: s.apps?.with_direct_users ?? 0 },
            { key: 'review', label: 'Review candidates', value: s.observations?.total ?? 0, tone: (s.observations?.high ?? 0) > 0 ? 'warn' : 'default', evidence: `${s.observations?.high ?? 0} to look at first` },
          ]} />

          {partTimes.length > 0 && (
            <div className="text-xs text-text-faint" aria-label="When each part was captured">
              Captured: {partTimes.map(p => `${p.label} ${formatDateTime(p.at!)}`).join(' · ')}
              {report.last_read ? ` · Okta last read ${formatDateTime(report.last_read)}${partTimes.some(p => new Date(p.at!) < new Date(report.last_read!)) ? ' (a part is stored again only when it changes)' : ''}` : ''}
            </div>
          )}
          {report.notes.map(n => <Note key={n} tone="warn">{n}</Note>)}
          {report.capture?.status === 'error' && report.capture.error && <Note tone="bad" role="alert">The last read of Okta failed: {report.capture.error}</Note>}

          <Tabs label="Okta apps and policies" idBase="okta-ap" panelId="okta-ap-panel" value={tab} options={tabs} onChange={switchTab} />
          <div role="tabpanel" id="okta-ap-panel" aria-labelledby={`okta-ap-tab-${tab}`} className="flex flex-col gap-3">
            {tab !== 'links' && tab !== 'review' && (
              <div className="flex flex-wrap items-center gap-2">
                <label className="flex-1 min-w-[14rem]">
                  <span className="sr-only">Search this list</span>
                  <input className="text-input w-full" placeholder="Search this list" value={query} onChange={e => setQuery(e.target.value)} />
                </label>
                {tab === 'policies' && (
                  <Select ariaLabel="Kind of policy" value={category} onValueChange={setCategory} placeholder="All kinds" options={[{ value: ALL, label: 'All kinds' }, ...categories.map(c => ({ value: c, label: `${report.category_labels[c] ?? c} (${s.policies?.by_category[c]?.policies ?? 0})` }))]} />
                )}
                {tab === 'apps' && (
                  <Select ariaLabel="App status" value={appStatus} onValueChange={setAppStatus} placeholder="Any status" options={[{ value: ALL, label: 'Any status' }, { value: 'ACTIVE', label: 'Active' }, { value: 'INACTIVE', label: 'Inactive' }]} />
                )}
                {tab === 'devices' && (
                  <Select ariaLabel="Device platform" value={platform} onValueChange={setPlatform} placeholder="Any platform" options={[{ value: ALL, label: 'Any platform' }, ...platforms.map(p => ({ value: p, label: `${p} (${s.devices?.by_platform[p]})` }))]} />
                )}
              </div>
            )}
            {tab === 'policies' && <PoliciesTab report={report} onOpen={open} query={query} category={category as OktaPolicyCategory | typeof ALL} />}
            {tab === 'apps' && <AppsTab report={report} onOpen={open} query={query} status={appStatus} />}
            {tab === 'groups' && <GroupsTab report={report} onOpen={open} query={query} />}
            {tab === 'devices' && <DevicesTab report={report} onOpen={open} query={query} platform={platform} />}
            {tab === 'review' && <ReviewTab report={report} onOpen={open} />}
            {tab === 'links' && <OktaLinksPanel selected={selected} onSelect={open} asOf={asOf || undefined} focusPending={focusPending} onFocused={() => setFocusPending(false)} />}
          </div>
        </>
      )}
    </div>
  )
}
