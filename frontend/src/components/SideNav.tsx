import { useEffect, useRef, useState, type ReactNode } from 'react'
import {
  Activity,
  CircleArrowUp,
  ClipboardCheck,
  FolderTree,
  HeartPulse,
  KeyRound,
  Layers,
  LayoutDashboard,
  FileText,
  History,
  ListChecks,
  PackageCheck,
  PanelLeftClose,
  PanelLeftOpen,
  ScrollText,
  Search,
  Settings,
  ShieldCheck,
  UserCog,
  UserX,
  Network,
  X,
} from 'lucide-react'
import { useEnvironments, useSyncStatus, useVersion } from '../api/hooks'
import { useRefreshStatus } from '../hooks/useRefresh'
import { formatDateTimeZone } from '../utils/format'
import { completedText, latestRefresh } from '../utils/refresh'

const COLLAPSED_STORAGE_KEY = 'opa-compliance-wizard-nav-collapsed'

/** Tracks Tailwind's 760 px layout breakpoint (the page, the top bar and the drawer all switch there) so JS-driven layout choices
 * (the desktop collapse below) can be scoped to exactly the same
 * viewport range as the `min-[760px]:` classes already used throughout this
 * component -- collapse is a desktop-only concept; the mobile drawer is
 * always full-width/full-label regardless of a collapsed state persisted
 * from a prior desktop session. */
function useIsDesktop() {
  const [isDesktop, setIsDesktop] = useState(() => window.matchMedia('(min-width: 760px)').matches)
  useEffect(() => {
    const mq = window.matchMedia('(min-width: 760px)')
    const listener = (e: MediaQueryListEvent) => setIsDesktop(e.matches)
    mq.addEventListener('change', listener)
    return () => mq.removeEventListener('change', listener)
  }, [])
  return isDesktop
}

export interface AccessSubTab {
  value: string
  label: string
}

// Exported so App.tsx can drive which panel renders under the Compliance
// Reports top-level nav item -- Secrets Access Dashboard is a SUB-item here
// (per-project secret/folder drill-down), not its own top-level tab, since
// it now reads from the same compliance archive as the report cards do
// (see build_project_secrets_report_from_archive in create_secret_folders.py)
// and belongs conceptually under the same umbrella rather than sitting
// alongside it as an unrelated dashboard.
// Service Accounts (5.40.0) sits here for the same reason -- a per-account
// SaaS / Okta roster + history view read from the same archive.
export const REPORTS_SUB_TABS = [
  { value: 'browse', label: 'Browse Reports' },
  { value: 'groupings', label: 'Framework groupings' },
  { value: 'secrets_access', label: 'Secrets Access' },
  { value: 'service_accounts', label: 'Service Accounts' },
  { value: 'okta_admins', label: 'Okta Admins' },
  { value: 'change_history', label: 'Change history' },
  { value: 'ad_changes', label: 'AD account changes' },
  { value: 'okta_apps', label: 'Okta apps & policies' },
  { value: 'cross_checks', label: 'Cross-checks' },
  { value: 'evidence_package', label: 'Evidence package' },
]


interface Props {
  activeTab: string
  onTabChange: (value: string) => void
  reportsSubTab: string
  onReportsSubTabChange: (value: string) => void
  /** The Audit Log and the other admin entries: a verified admin, or a local-mode operator (/api/whoami's can_admin). The server
   * checks every request; hiding an entry is a usability rule, not the boundary. */
  canAdmin?: boolean
  /** 5.51.0: the Overview's counts are also for archive viewers (view_archive + live_read on the active environment), not only administrators. */
  canViewOverview?: boolean
  /** 5.62.0: the Folder Builder add-on is on. When it is not, the Build group is not drawn at all (no greyed entry, no badge). */
  folderBuilder?: boolean
  /** Admin-only (5.46.0): how many updates the (opt-in) check found, shown as a count badge on the Updates item. */
  updateCount?: number
  /** Below md the menu is a drawer, opened by the top bar's menu button. */
  drawerOpen: boolean
  onDrawerClose: () => void
}

/** One nav row. Collapsed: icon-only with a title tooltip as its label. Active: accent fill, accent text, aria-current="page". */
function NavItem({ active, label, icon: Icon, onClick, collapsed, count }: {
  active: boolean
  label: string
  icon: typeof FolderTree
  onClick: () => void
  collapsed?: boolean
  /** A count badge (e.g. 1 available update). */
  count?: number
}) {
  if (collapsed) {
    return (
      <button
        type="button"
        onClick={onClick}
        title={label}
        aria-label={count ? `${label} (${count} available)` : label}
        aria-current={active ? 'page' : undefined}
        className={`relative mx-auto flex h-[34px] w-[34px] items-center justify-center rounded-[var(--radius-sm)] ${
          active ? 'bg-accent-dim text-accent-text' : 'text-text-dim hover:bg-bg-hover'
        }`}
      >
        <Icon size={16} aria-hidden="true" />
        {!!count && <span aria-hidden="true" className="absolute right-1 top-1 h-2 w-2 rounded-full bg-accent" />}
      </button>
    )
  }
  return (
    <button
      type="button"
      onClick={onClick}
      aria-current={active ? 'page' : undefined}
      className={`flex h-[34px] w-full items-center gap-2.5 rounded-[var(--radius-sm)] px-2.5 text-left text-sm ${
        active ? 'bg-accent-dim font-semibold text-accent-text' : 'text-text-dim hover:bg-bg-hover'
      }`}
    >
      <Icon size={16} className="shrink-0" aria-hidden="true" />
      <span className="truncate">{label}</span>
      {!!count && (
        <span className="ml-auto rounded-full bg-accent px-[7px] py-px text-xs font-semibold text-white" aria-label={`${count} available`}>{count}</span>
      )}
    </button>
  )
}

/** A group heading: an h2 at 12 px; collapsed, a thin divider (the heading stays in the page for assistive technology). */
function Group({ label, collapsed, children }: { label: string; collapsed: boolean; children: ReactNode }) {
  return (
    <section aria-labelledby={`nav-group-${label}`} className="flex flex-col gap-0.5">
      {collapsed
        ? <><hr className="mx-2 my-1.5 border-0 border-t border-border-sub" /><h2 id={`nav-group-${label}`} className="sr-only">{label}</h2></>
        : <h2 id={`nav-group-${label}`} className="px-2.5 pb-1 pt-3 text-xs font-semibold text-text-faint">{label}</h2>}
      {children}
    </section>
  )
}

/** The version and the last refresh, at the foot of the menu. Reads the same status the Footer and the environment picker read; the
 * refresh line is left out when the status is refused. */
function NavFooter() {
  const { data: version } = useVersion()
  const { data: environments } = useEnvironments()
  const active = environments?.active ?? undefined
  const refresh = useRefreshStatus(active)
  const sync = useSyncStatus(active)
  const latest = refresh.isError ? null : latestRefresh(refresh.data, sync.data?.sync_state?.last_refresh)
  return (
    <div className="mt-2 flex flex-col gap-0.5 border-t border-border-sub px-2.5 pt-2.5 text-xs text-text-faint">
      {version && <span>Version {version.version}</span>}
      {latest && <span>Last refresh {formatDateTimeZone(latest.finishedAt)} · {completedText(latest.done, latest.total)}</span>}
    </div>
  )
}

export function SideNav({
  activeTab,
  onTabChange,
  reportsSubTab,
  onReportsSubTabChange,
  canAdmin,
  canViewOverview,
  folderBuilder,
  updateCount,
  drawerOpen,
  onDrawerClose,
}: Props) {
  // Desktop collapse (persisted -- a deliberate "make it narrower and leave it that way" choice, distinct from the mobile drawer, which
  // is always closed on load).
  const [collapsedPref, setCollapsedPref] = useState(() => localStorage.getItem(COLLAPSED_STORAGE_KEY) === 'true')
  useEffect(() => {
    localStorage.setItem(COLLAPSED_STORAGE_KEY, String(collapsedPref))
  }, [collapsedPref])
  const isDesktop = useIsDesktop()
  // Only ever true on desktop, so a collapsed preference saved on a wide screen never leaks into the mobile drawer.
  const collapsed = isDesktop && collapsedPref
  // The phone drawer is a modal layer: focus moves into it, Tab stays inside, Escape closes, and focus goes back to what opened it.
  const navRef = useRef<HTMLElement>(null)
  const modal = drawerOpen && !isDesktop
  const onCloseRef = useRef(onDrawerClose)
  onCloseRef.current = onDrawerClose
  useEffect(() => {
    if (!modal) return
    const opener = document.activeElement as HTMLElement | null
    const nav = navRef.current
    const focusables = () => Array.from(nav?.querySelectorAll<HTMLElement>('a[href], button:not([disabled]), [tabindex]:not([tabindex="-1"])') ?? []).filter(e => getComputedStyle(e).display !== 'none')
    nav?.querySelector<HTMLElement>('button[aria-label="Close menu"]')?.focus()
    const onKey = (e: KeyboardEvent) => {
      if (e.key === 'Escape') { e.preventDefault(); onCloseRef.current(); return }
      if (e.key !== 'Tab') return
      const els = focusables()
      if (els.length === 0) return
      const first = els[0], last = els[els.length - 1]
      const active = document.activeElement
      if (!nav?.contains(active)) { e.preventDefault(); first.focus() }
      else if (e.shiftKey && active === first) { e.preventDefault(); last.focus() }
      else if (!e.shiftKey && active === last) { e.preventDefault(); first.focus() }
    }
    document.addEventListener('keydown', onKey)
    return () => { document.removeEventListener('keydown', onKey); if (opener && document.contains(opener)) opener.focus() }
  }, [modal])
  const go = (fn: () => void) => () => { fn(); onDrawerClose() }
  const reports = (sub: string) => go(() => onReportsSubTabChange(sub))

  return (
    <>
      {/* Mobile-only backdrop, closes the drawer on outside click */}
      {drawerOpen && <div className="fixed inset-0 z-30 bg-black/50 min-[760px]:hidden" onClick={onDrawerClose} aria-hidden="true" />}
      {/* One column: a fixed overlay drawer below md when open; an ordinary flex sibling at md and above. */}
      <nav
        ref={navRef}
        aria-label="Main"
        className={`${drawerOpen ? 'flex' : 'hidden'} min-[760px]:flex ${collapsed ? 'min-[760px]:w-14' : 'min-[760px]:w-64'} fixed left-0 top-0 z-40 h-full w-64 flex-col overflow-y-auto border-r border-border bg-bg-card p-3 min-[760px]:relative min-[760px]:z-auto`}
      >
        <div className={`mb-1 flex items-center ${collapsed ? 'min-[760px]:justify-center' : 'justify-end'}`}>
          <button type="button" onClick={onDrawerClose} aria-label="Close menu" className="mr-auto flex h-8 w-8 items-center justify-center rounded-md text-text-faint hover:bg-bg-hover min-[760px]:hidden">
            <X size={16} aria-hidden="true" />
          </button>
          <button
            type="button"
            onClick={() => setCollapsedPref(c => !c)}
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="hidden h-8 w-8 shrink-0 items-center justify-center rounded-md text-text-faint hover:bg-bg-hover min-[760px]:flex"
          >
            {collapsed ? <PanelLeftOpen size={16} aria-hidden="true" /> : <PanelLeftClose size={16} aria-hidden="true" />}
          </button>
        </div>

        {canAdmin || canViewOverview ? (
          <Group label="Monitor" collapsed={collapsed}>
            {/* 5.50.0: the Overview is the home page for administrators. 5.51.0: archive viewers see its counts too (never names). */}
            {(canAdmin || canViewOverview) && (
              <NavItem active={activeTab === 'overview'} label="Overview" icon={LayoutDashboard} onClick={go(() => onTabChange('overview'))} collapsed={collapsed} />
            )}
            {canAdmin && (
              <NavItem active={activeTab === 'audit_log'} label="Audit Log" icon={ScrollText} onClick={go(() => onTabChange('audit_log'))} collapsed={collapsed} />
            )}
            {canAdmin && (
              <NavItem active={activeTab === 'activity'} label="Activity" icon={Activity} onClick={go(() => onTabChange('activity'))} collapsed={collapsed} />
            )}
            {canAdmin && (
              <NavItem active={activeTab === 'logs'} label="Logs" icon={FileText} onClick={go(() => onTabChange('logs'))} collapsed={collapsed} />
            )}
          </Group>
        ) : null}

        <Group label="Evidence" collapsed={collapsed}>
          <NavItem active={activeTab === 'reports' && reportsSubTab === 'browse'} label="Compliance Reports" icon={ClipboardCheck} onClick={go(() => onTabChange('reports'))} collapsed={collapsed} />
          <NavItem active={activeTab === 'reports' && reportsSubTab === 'groupings'} label="Framework groupings" icon={Layers} onClick={reports('groupings')} collapsed={collapsed} />
          <NavItem active={activeTab === 'access'} label="Access Explorer" icon={Search} onClick={go(() => onTabChange('access'))} collapsed={collapsed} />
          <NavItem active={activeTab === 'reports' && reportsSubTab === 'secrets_access'} label="Secrets Access" icon={KeyRound} onClick={reports('secrets_access')} collapsed={collapsed} />
          <NavItem active={activeTab === 'reports' && reportsSubTab === 'service_accounts'} label="Service Accounts" icon={UserCog} onClick={reports('service_accounts')} collapsed={collapsed} />
          <NavItem active={activeTab === 'reports' && reportsSubTab === 'okta_admins'} label="Okta Admins" icon={ShieldCheck} onClick={reports('okta_admins')} collapsed={collapsed} />
          <NavItem active={activeTab === 'reports' && reportsSubTab === 'change_history'} label="Change history" icon={History} onClick={reports('change_history')} collapsed={collapsed} />
          <NavItem active={activeTab === 'reports' && reportsSubTab === 'ad_changes'} label="AD account changes" icon={UserX} onClick={reports('ad_changes')} collapsed={collapsed} />
          <NavItem active={activeTab === 'reports' && reportsSubTab === 'okta_apps'} label="Okta apps & policies" icon={Network} onClick={reports('okta_apps')} collapsed={collapsed} />
          <NavItem active={activeTab === 'reports' && reportsSubTab === 'cross_checks'} label="Cross-checks" icon={ListChecks} onClick={reports('cross_checks')} collapsed={collapsed} />
          <NavItem active={activeTab === 'reports' && reportsSubTab === 'evidence_package'} label="Evidence package" icon={PackageCheck} onClick={reports('evidence_package')} collapsed={collapsed} />
        </Group>

        {folderBuilder && (
          <Group label="Build" collapsed={collapsed}>
            <NavItem active={activeTab === 'builder'} label="Folder Builder" icon={FolderTree} onClick={go(() => onTabChange('builder'))} collapsed={collapsed} />
          </Group>
        )}

        <Group label="Admin" collapsed={collapsed}>
          {canAdmin && (
            <NavItem active={activeTab === 'updates' || activeTab === 'update_keys'} label="Updates" icon={CircleArrowUp} onClick={go(() => onTabChange('updates'))} collapsed={collapsed} count={updateCount} />
          )}
          {canAdmin && (
            <NavItem active={activeTab === 'health'} label="System health" icon={HeartPulse} onClick={go(() => onTabChange('health'))} collapsed={collapsed} />
          )}
          <NavItem active={activeTab === 'settings'} label="Settings" icon={Settings} onClick={go(() => onTabChange('settings'))} collapsed={collapsed} />
        </Group>

        <div className="flex-1" />
        {!collapsed && <NavFooter />}
      </nav>
    </>
  )
}
