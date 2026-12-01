import { useEffect, useState } from 'react'
import { Brand } from './Brand'
import {
  Archive,
  ClipboardCheck,
  CircleArrowUp,
  FolderTree,
  LayoutDashboard,
  Info,
  KeyRound,
  ListChecks,
  UserX,
  Megaphone,
  Menu,
  Moon,
  PackageCheck,
  PanelLeftClose,
  PanelLeftOpen,
  Search,
  Settings,
  ShieldCheck,
  Sun,
  UserCog,
} from 'lucide-react'

const THEME_STORAGE_KEY = 'opa-compliance-wizard-theme'
const COLLAPSED_STORAGE_KEY = 'opa-compliance-wizard-nav-collapsed'

/** Tracks Tailwind's `md` breakpoint (768px) so JS-driven layout choices
 * (the desktop collapse below) can be scoped to exactly the same
 * viewport range as the `md:` classes already used throughout this
 * component -- collapse is a desktop-only concept; the mobile drawer is
 * always full-width/full-label regardless of a collapsed state persisted
 * from a prior desktop session. */
function useIsDesktop() {
  const [isDesktop, setIsDesktop] = useState(() => window.matchMedia('(min-width: 768px)').matches)
  useEffect(() => {
    const mq = window.matchMedia('(min-width: 768px)')
    const listener = (e: MediaQueryListEvent) => setIsDesktop(e.matches)
    mq.addEventListener('change', listener)
    return () => mq.removeEventListener('change', listener)
  }, [])
  return isDesktop
}

function useTheme() {
  const [theme, setTheme] = useState<'dark' | 'light'>(() => {
    const stored = localStorage.getItem(THEME_STORAGE_KEY)
    return stored === 'light' ? 'light' : 'dark'
  })

  useEffect(() => {
    if (theme === 'light') {
      document.documentElement.setAttribute('data-theme', 'light')
    } else {
      document.documentElement.removeAttribute('data-theme')
    }
    localStorage.setItem(THEME_STORAGE_KEY, theme)
  }, [theme])

  return { theme, toggle: () => setTheme(t => (t === 'light' ? 'dark' : 'light')) }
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
  { value: 'secrets_access', label: 'Secrets Access' },
  { value: 'service_accounts', label: 'Service Accounts' },
  { value: 'okta_admins', label: 'Okta Admins' },
  { value: 'ad_changes', label: 'AD account changes' },
  { value: 'cross_checks', label: 'Cross-checks' },
  { value: 'evidence_package', label: 'Evidence package' },
]

interface Props {
  activeTab: string
  onTabChange: (value: string) => void
  accessSubTabs: AccessSubTab[]
  accessSubTab: string
  onAccessSubTabChange: (value: string) => void
  reportsSubTab: string
  onReportsSubTabChange: (value: string) => void
  onOpenEnvironments: () => void
  // Gates whether the Audit Log top-level nav item AND the Access Control
  // utility pill render at all -- a non-admin viewer sees no trace of
  // either existing, matching the Audit Log page's own admin gate
  // (converted from a modal popup to a full page 2026-09-30, per user
  // feedback that it deserved the same real-page treatment as Compliance
  // Reports). Access Control follows that SAME gated pattern deliberately
  // -- NOT the ungated Announcement Banner pill just below it -- since
  // these are the Okta group IDs that control login/admin rights for
  // every user, not a cosmetic org-wide notice.
  isAdmin?: boolean
  // UI-06: Audit Log + Announcement banner key off this (verified admin OR
  // a local-mode operator -- the server exempts the latter, see /api/whoami's
  // can_admin). Access Control stays on isAdmin: saving it needs the hosted
  // step-up MFA flow, which a local run doesn't have.
  canAdmin?: boolean
  /** 5.51.0: the Overview's counts are also for archive viewers (view_archive + live_read on the active environment), not only administrators. */
  canViewOverview?: boolean
  onOpenBanner: () => void
  onOpenAccessControl: () => void
  onOpenAbout: () => void
  /** Admin-only (canAdmin): archives left behind by deleted environments. */
  onOpenOrphanedArchives?: () => void
  /** Admin-only (canAdmin, 5.42.0): what shared users may do by default. */
  onOpenSharedPermissions?: () => void
  /** Admin-only (5.46.0): how many updates the (opt-in) check found, shown as a count badge on the Updates item. */
  updateCount?: number
}

const TOP_LEVEL_ICON: Record<string, typeof FolderTree> = {
  reports: ClipboardCheck,
  access: Search,
  builder: FolderTree,
  audit_log: ListChecks,
  updates: CircleArrowUp,
}

const TOP_LEVEL_LABEL: Record<string, string> = {
  reports: 'Compliance Reports',
  access: 'Access Explorer',
  builder: 'Folder Builder',
  audit_log: 'Audit Log',
  updates: 'Updates',
}

/** One top-level nav row. When `collapsed`, renders icon-only (centered,
 * square) with a title tooltip as the only label; expanded renders the
 * ordinary icon+label row. Used for both this row and (via NavItem below)
 * sub-items, which never render in collapsed mode at all -- see SideNav. */
function NavItem({
  active,
  label,
  icon,
  onClick,
  collapsed,
  count,
}: {
  active: boolean
  label: string
  icon?: typeof FolderTree
  onClick: () => void
  collapsed?: boolean
  /** A count badge (e.g. 1 available update). */
  count?: number
}) {
  const Icon = icon
  if (collapsed) {
    return (
      <button
        type="button"
        onClick={onClick}
        title={label}
        aria-label={count ? `${label} (${count} available)` : label}
        aria-current={active ? 'page' : undefined}
        className={`relative w-9 h-9 mx-auto flex items-center justify-center rounded-md transition-colors ${
          active ? 'bg-accent text-white' : 'text-text-faint hover:bg-bg-hover hover:text-text-dim'
        }`}
      >
        {Icon && <Icon size={16} />}
        {!!count && <span aria-hidden="true" className="absolute top-1 right-1 h-2 w-2 rounded-full bg-accent" />}
      </button>
    )
  }
  return (
    <button
      type="button"
      onClick={onClick}
      aria-current={active ? 'page' : undefined}
      className={`w-full flex items-center gap-2.5 px-2.5 py-2 rounded-md text-sm text-left transition-colors ${
        active ? 'bg-accent-dim text-accent-text font-medium' : 'text-text-dim hover:bg-bg-hover'
      }`}
    >
      {Icon && <Icon size={15} className="shrink-0" />}
      <span className="truncate">{label}</span>
      {!!count && (
        <span className="ml-auto text-[11px] font-semibold bg-accent text-white rounded-full px-[7px] py-px" aria-label={`${count} available`}>{count}</span>
      )}
    </button>
  )
}

// Pill-shaped, semi-transparent utility button -- same treatment as the
// theme toggle originally had, now applied consistently to every utility
// action (Environments, Audit Log, Announcement banner, About, theme) so
// they read as one coherent group rather than the theme toggle looking
// like a one-off. Collapses to an icon-only square, same treatment as
// NavItem above, when the sidebar is collapsed.
function UtilityPill({
  label,
  icon,
  onClick,
  collapsed,
}: {
  label: string
  icon: typeof FolderTree
  onClick: () => void
  collapsed?: boolean
}) {
  const Icon = icon
  if (collapsed) {
    return (
      <button
        type="button"
        onClick={onClick}
        title={label}
        aria-label={label}
        className="w-9 h-9 mx-auto flex items-center justify-center rounded-full text-text-dim
          bg-[color-mix(in_srgb,var(--color-text)_6%,transparent)]
          hover:bg-[color-mix(in_srgb,var(--color-text)_10%,transparent)] transition-colors"
      >
        <Icon size={14} />
      </button>
    )
  }
  return (
    <button
      type="button"
      onClick={onClick}
      className="flex items-center gap-2 px-2.5 py-2 rounded-full text-sm text-text-dim
        bg-[color-mix(in_srgb,var(--color-text)_6%,transparent)]
        hover:bg-[color-mix(in_srgb,var(--color-text)_10%,transparent)] transition-colors"
    >
      <Icon size={14} />
      {label}
    </button>
  )
}

export function SideNav({
  activeTab,
  onTabChange,
  accessSubTabs,
  accessSubTab,
  onAccessSubTabChange,
  reportsSubTab,
  onReportsSubTabChange,
  onOpenEnvironments,
  isAdmin,
  canAdmin,
  canViewOverview,
  onOpenBanner,
  onOpenAccessControl,
  onOpenAbout,
  onOpenOrphanedArchives,
  onOpenSharedPermissions,
  updateCount,
}: Props) {
  const { theme, toggle } = useTheme()

  // Desktop collapse (persisted -- a deliberate "make it narrower and
  // leave it that way" choice, distinct from the mobile drawer below,
  // which is always closed on load). Real regression this replaces: an
  // earlier revision rendered a permanent icon-only rail AND the full
  // labeled panel as two separate always-visible columns, which is what
  // actually widened the sidebar on desktop -- this is one single column
  // that toggles between the two states instead of showing both at once.
  const [collapsedPref, setCollapsedPref] = useState(() => localStorage.getItem(COLLAPSED_STORAGE_KEY) === 'true')
  useEffect(() => {
    localStorage.setItem(COLLAPSED_STORAGE_KEY, String(collapsedPref))
  }, [collapsedPref])
  const isDesktop = useIsDesktop()
  // The actual effective collapsed state -- only ever true on desktop,
  // regardless of what's persisted, so a collapsed preference saved on a
  // wide screen never leaks into the mobile drawer's rendering.
  const collapsed = isDesktop && collapsedPref

  // Below md, collapsed/expanded doesn't apply at all -- the panel is
  // hidden by default and toggled open as a fixed overlay drawer instead
  // (closes itself on any nav click, or the backdrop, so it never lingers
  // open over the page underneath).
  const [drawerOpen, setDrawerOpen] = useState(false)
  const closeDrawer = () => setDrawerOpen(false)

  return (
    <div className="flex h-full shrink-0">
      {/* Mobile-only rail: just the hamburger, no icon rail duplicate of
          the panel below it (that duplication was the desktop bug). */}
      <div className="md:hidden w-12 bg-bg-elevated border-r border-border flex flex-col items-center pt-3">
        <button
          type="button"
          onClick={() => setDrawerOpen(o => !o)}
          className="w-8 h-8 flex items-center justify-center rounded-md text-text-faint hover:bg-bg-hover hover:text-text-dim"
          title="Toggle menu"
          aria-label="Toggle menu"
        >
          <Menu size={16} />
        </button>
      </div>

      {/* Mobile-only backdrop, closes the drawer on outside click */}
      {drawerOpen && <div className="md:hidden fixed inset-0 bg-black/50 z-30" onClick={closeDrawer} />}

      {/* The one sidebar column -- fixed overlay drawer below md when
          open; an ordinary flex sibling at md and above, width toggling
          between collapsed (icon rail) and expanded (labeled panel). */}
      <div
        className={`${drawerOpen ? 'flex' : 'hidden'} md:flex ${collapsed ? 'md:w-14' : 'md:w-64'} w-64
          bg-bg-elevated border-r border-border flex-col p-3 fixed md:relative top-0 left-0 h-full z-40 transition-[width] duration-150`}
      >
        <div className={`flex items-center mb-3 ${collapsed ? 'md:justify-center' : 'justify-between'} px-2`}>
          {!collapsed && <Brand />}
          <button
            type="button"
            onClick={() => setCollapsedPref(c => !c)}
            title={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            aria-label={collapsed ? 'Expand sidebar' : 'Collapse sidebar'}
            className="hidden md:flex w-7 h-7 shrink-0 items-center justify-center rounded-md text-text-faint hover:bg-bg-hover hover:text-text-dim"
          >
            {collapsed ? <PanelLeftOpen size={15} /> : <PanelLeftClose size={15} />}
          </button>
        </div>
        {/* Mobile drawer always shows the full title -- collapsed only
            ever applies at md and above (mobile has its own always-full
            drawer state, distinct from this desktop toggle). */}
        {collapsed && <div className="md:hidden px-2 mb-3"><Brand /></div>}

        <div className="flex flex-col gap-0.5">
          {/* 5.50.0: the Overview is the home page for administrators. 5.51.0: archive viewers see its counts too (never names). */}
          {(canAdmin || canViewOverview) && (
            <NavItem
              active={activeTab === 'overview'}
              label="Overview"
              icon={LayoutDashboard}
              onClick={() => { onTabChange('overview'); closeDrawer() }}
              collapsed={collapsed}
            />
          )}
          <NavItem
            active={activeTab === 'reports' && reportsSubTab !== 'okta_admins'}
            label={TOP_LEVEL_LABEL.reports}
            icon={TOP_LEVEL_ICON.reports}
            onClick={() => { onTabChange('reports'); closeDrawer() }}
            collapsed={collapsed}
          />
          {!collapsed && activeTab === 'reports' && reportsSubTab !== 'okta_admins' && (
            <div className="pl-6 flex flex-col gap-0.5 mb-1">
              {REPORTS_SUB_TABS.filter(sub => sub.value !== 'okta_admins').map(sub => (  // Okta Admins is a top-level item (5.51.0, as in the approved mockup)
                <NavItem
                  key={sub.value}
                  active={reportsSubTab === sub.value}
                  label={sub.label}
                  icon={sub.value === 'secrets_access' ? KeyRound : sub.value === 'service_accounts' ? UserCog : sub.value === 'okta_admins' ? ShieldCheck : sub.value === 'cross_checks' ? ListChecks : sub.value === 'evidence_package' ? PackageCheck : sub.value === 'ad_changes' ? UserX : undefined}
                  onClick={() => { onReportsSubTabChange(sub.value); closeDrawer() }}
                />
              ))}
            </div>
          )}

          <NavItem
            active={activeTab === 'access'}
            label={TOP_LEVEL_LABEL.access}
            icon={TOP_LEVEL_ICON.access}
            onClick={() => { onTabChange('access'); closeDrawer() }}
            collapsed={collapsed}
          />
          {!collapsed && activeTab === 'access' && (
            <div className="pl-6 flex flex-col gap-0.5 mb-1">
              {accessSubTabs.map(sub => (
                <NavItem
                  key={sub.value}
                  active={accessSubTab === sub.value}
                  label={sub.label}
                  onClick={() => { onAccessSubTabChange(sub.value); closeDrawer() }}
                />
              ))}
            </div>
          )}

          <NavItem
            active={activeTab === 'reports' && reportsSubTab === 'okta_admins'}
            label="Okta Admins"
            icon={ShieldCheck}
            onClick={() => { onReportsSubTabChange('okta_admins'); closeDrawer() }}
            collapsed={collapsed}
          />

          <NavItem
            active={activeTab === 'builder'}
            label={TOP_LEVEL_LABEL.builder}
            icon={TOP_LEVEL_ICON.builder}
            onClick={() => { onTabChange('builder'); closeDrawer() }}
            collapsed={collapsed}
          />

          {canAdmin && (
            <NavItem
              active={activeTab === 'audit_log'}
              label={TOP_LEVEL_LABEL.audit_log}
              icon={TOP_LEVEL_ICON.audit_log}
              onClick={() => { onTabChange('audit_log'); closeDrawer() }}
              collapsed={collapsed}
            />
          )}
          {canAdmin && (
            <NavItem
              active={activeTab === 'updates' || activeTab === 'update_keys'}
              label={TOP_LEVEL_LABEL.updates}
              icon={TOP_LEVEL_ICON.updates}
              onClick={() => { onTabChange('updates'); closeDrawer() }}
              collapsed={collapsed}
              count={updateCount}
            />
          )}
        </div>

        <div className="flex-1" />

        {/* Utility row -- everything that used to live as icon buttons in
            the page header (Environments' gear icon, banner settings,
            About) now lives here as one consistent group of pill-shaped
            buttons, alongside the theme toggle. Audit Log moved OUT of
            this group 2026-09-30 -- it's a full top-level nav item/page
            now, not a dialog trigger. */}
        <div className="flex flex-col gap-1 pt-2 border-t border-border-sub">
          <UtilityPill label="Environments" icon={Settings} onClick={() => { onOpenEnvironments(); closeDrawer() }} collapsed={collapsed} />
          {isAdmin && (
            <UtilityPill label="Access control" icon={ShieldCheck} onClick={() => { onOpenAccessControl(); closeDrawer() }} collapsed={collapsed} />
          )}
          {/* Gated behind isAdmin (external review fix, 2026-09-30) --
              changing the org-wide banner is now backend-admin-gated too
              (see POST /api/banner in serve.py); hiding the control from a
              non-admin here is a usability improvement, NOT the real
              enforcement boundary -- the backend check is what actually
              matters. */}
          {canAdmin && (
            <UtilityPill label="Announcement banner" icon={Megaphone} onClick={() => { onOpenBanner(); closeDrawer() }} collapsed={collapsed} />
          )}
          {canAdmin && onOpenSharedPermissions && (
            <UtilityPill label="Shared permissions" icon={KeyRound} onClick={() => { onOpenSharedPermissions(); closeDrawer() }} collapsed={collapsed} />
          )}
          {canAdmin && onOpenOrphanedArchives && (
            <UtilityPill label="Orphaned archives" icon={Archive} onClick={() => { onOpenOrphanedArchives(); closeDrawer() }} collapsed={collapsed} />
          )}
          <UtilityPill label="About" icon={Info} onClick={() => { onOpenAbout(); closeDrawer() }} collapsed={collapsed} />
          <UtilityPill
            label={theme === 'light' ? 'Light mode' : 'Dark mode'}
            icon={theme === 'light' ? Sun : Moon}
            onClick={toggle}
            collapsed={collapsed}
          />
        </div>
      </div>
    </div>
  )
}
