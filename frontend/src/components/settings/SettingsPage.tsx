import { useEffect, useRef, useState } from 'react'
import { useSettingsEnvironments } from '../../api/hooks'
import { canManageSync } from '../../utils/environmentRows'
import { SETTINGS_SECTIONS } from '../../utils/route'
import type { PendingStepUp } from '../../utils/stepUp'
import { ErrorNotice } from '../ErrorNotice'
import { SettingsGate } from '../SettingsGate'
import { PageHeader } from '../ui/PageHeader'
import { AboutSection } from './AboutSection'
import { AccessControlSection } from './AccessControlSection'
import { BannerSection } from './BannerSection'
import { AddonsSection } from './AddonsSection'
import { AlertingSection } from './AlertingSection'
import { BackupsSection } from './BackupsSection'
import { StorageSection } from './StorageSection'
import { LoggingSection } from './LoggingSection'
import { EnvironmentsSection } from './EnvironmentsSection'
import { OrphanedArchivesSection } from './OrphanedArchivesSection'
import { SharedPermissionsSection } from './SharedPermissionsSection'
import { SyncSettingsSection } from './SyncSettingsSection'

export type SettingsSectionId = (typeof SETTINGS_SECTIONS)[number]

const TITLES: Record<SettingsSectionId, string> = {
  environments: 'Environments',
  access_control: 'Access control',
  shared_permissions: 'Shared permissions',
  banner: 'Announcement banner',
  logging: 'Logging',
  alerting: 'Alerting',
  storage: 'Storage',
  backups: 'Backups',
  addons: 'Add-ons',
  orphaned_archives: 'Orphaned archives',
  about: 'About',
}

/** Who sees which section: the same flags as the sidebar buttons these replaced. A section a person cannot use is not listed at all.
 * This is a usability rule, not the boundary: the server checks every protected request. */
export function visibleSections(flags: { isAdmin?: boolean; canAdmin?: boolean }): SettingsSectionId[] {
  return SETTINGS_SECTIONS.filter(s => {
    if (s === 'access_control') return !!flags.isAdmin
    if (s === 'shared_permissions' || s === 'banner' || s === 'orphaned_archives' || s === 'logging' || s === 'alerting' || s === 'storage' || s === 'backups' || s === 'addons') return !!flags.canAdmin
    return true
  })
}

/** "a, b and c" for the subtitle, so it names only the sections this person can open. */
function listWords(items: string[]): string {
  return items.length < 2 ? items.join('') : `${items.slice(0, -1).join(', ')} and ${items[items.length - 1]}`
}

interface Props {
  /** The route's section and environment (validated by utils/route.ts, then looked up here). */
  section: string
  settingsEnv: string | null
  isAdmin?: boolean
  canAdmin?: boolean
  /** Input of a change whose MFA approval did not complete (or a Settings unlock that ran out mid-edit): handed to the section it came from. */
  restore: Extract<PendingStepUp, { kind: 'environment_change' }> | null
  onRestoreDone: () => void
  dataLocationNotice?: string | null
  /** Where "Not now" at the unlock prompt goes (the Overview, or Compliance Reports for people who cannot see it). */
  onNotNow: () => void
  navigateTo: (section: SettingsSectionId, env?: string | null) => void
}

/** 5.56.0: Settings is one page with a URL per section (it was five dialogs behind sidebar buttons). Each protected section is wrapped
 * in its own SettingsGate exactly as its dialog was: nothing behind the gate is mounted, and so nothing is fetched, before the unlock. */
export function SettingsPage({ section, settingsEnv, isAdmin, canAdmin, restore, onRestoreDone, dataLocationNotice, onNotNow, navigateTo }: Props) {
  const visible = visibleSections({ isAdmin, canAdmin })
  // A section the person may not see (a pasted link) shows the first one instead; nothing of the hidden one is mounted.
  const current: SettingsSectionId = (visible as string[]).includes(section) ? (section as SettingsSectionId) : visible[0]

  // The restored input belongs to the screen the approval came from; leaving that screen drops it.
  const landed = useRef(`${current}/${settingsEnv ?? ''}`)
  useEffect(() => {
    if (restore && landed.current !== `${current}/${settingsEnv ?? ''}`) onRestoreDone()
  }, [current, settingsEnv, restore, onRestoreDone])

  // An environment link that is not in the list sends the person back to the table; focus lands on the section heading so it is announced.
  const headingRef = useRef<HTMLHeadingElement>(null)
  const [focusHeading, setFocusHeading] = useState(false)
  useEffect(() => {
    if (focusHeading && !settingsEnv) { headingRef.current?.focus(); setFocusHeading(false) }
  }, [focusHeading, settingsEnv])

  return (
    <div className="flex flex-col gap-5">
      <PageHeader
        group="Admin"
        title="Settings"
        subtitle={`Sections: ${listWords(visible.map(s => TITLES[s]))}. Protected sections ask for MFA once, then stay open for 10 minutes.`}
      />
      <div className="flex flex-col gap-5 min-[760px]:flex-row min-[760px]:gap-8">
        {/* Links on every width (a select that navigated on change surprised keyboard and screen-reader users, WCAG 3.2.2):
            a column at 760 px and up, a wrapping row of links under it. */}
        <nav aria-label="Settings sections" className="shrink-0 min-[760px]:w-[220px]">
          <ul className="m-0 flex list-none flex-row flex-wrap gap-1 p-0 min-[760px]:flex-col min-[760px]:gap-0.5">
            {visible.map(s => (
              <li key={s}>
                <a href={`#/settings/${s}`} aria-current={s === current ? 'page' : undefined}
                  className={`block rounded-[var(--radius-sm)] px-3 py-2 text-sm ${s === current ? 'bg-accent-dim font-semibold text-accent-text' : 'text-text-dim hover:bg-bg-hover'}`}>
                  {TITLES[s]}
                </a>
              </li>
            ))}
          </ul>
        </nav>
        <div className="min-w-0 flex-1">
          <h2 ref={headingRef} tabIndex={-1} className="mb-3 text-[1.0625rem] font-semibold text-text outline-none">{TITLES[current]}</h2>
          {current === 'environments' && !settingsEnv && (
            <EnvironmentsSection isAdmin={isAdmin} canAdmin={canAdmin} restore={restore && restore.reopen !== 'orphaned_archives' && restore.reopen !== 'shared_permissions'
              && restore.reopen !== 'updates' && restore.reopen !== 'banner' && restore.reopen !== 'access_control'
              && restore.reopen !== 'logging' && restore.reopen !== 'alerting' && restore.reopen !== 'storage' && restore.reopen !== 'backups' && restore.reopen !== 'addons' ? restore : null} onNotNow={onNotNow} />
          )}
          {current === 'environments' && settingsEnv && (
            <SyncSettingsRoute envId={settingsEnv} restore={restore} onNotNow={onNotNow} back={() => { navigateTo('environments'); setFocusHeading(true) }} />
          )}
          {current === 'access_control' && <AccessControlSection draft={restore?.accessControlDraft} onNotNow={onNotNow} />}
          {current === 'shared_permissions' && (
            <SharedPermissionsSection draft={restore?.permissionsDraft && !restore.permissionsDraft.environmentId ? restore.permissionsDraft.settings : undefined} onNotNow={onNotNow} />
          )}
          {current === 'banner' && <BannerSection draft={restore?.bannerDraft} />}
          {current === 'logging' && (
            <SettingsGate area="settings" reopen="logging" what="Logging" onNotNow={onNotNow}><LoggingSection /></SettingsGate>
          )}
          {current === 'alerting' && (
            <SettingsGate area="settings" reopen="alerting" what="Alerting" onNotNow={onNotNow}><AlertingSection /></SettingsGate>
          )}
          {current === 'storage' && (
            <SettingsGate area="settings" reopen="storage" what="Storage" onNotNow={onNotNow}><StorageSection /></SettingsGate>
          )}
          {current === 'backups' && (
            <SettingsGate area="settings" reopen="backups" what="Backups" onNotNow={onNotNow}><BackupsSection /></SettingsGate>
          )}
          {current === 'addons' && <AddonsSection onNotNow={onNotNow} />}
          {current === 'orphaned_archives' && <OrphanedArchivesSection onNotNow={onNotNow} />}
          {current === 'about' && <AboutSection dataLocationNotice={dataLocationNotice} />}
        </div>
      </div>
    </div>
  )
}

/** One environment's sync settings. The id from the URL is only a lookup key: it is read after the unlock, from the same list the
 * Environments table uses, and anything that is not in it (or that this person may not manage) goes back to the table. */
function SyncSettingsRoute({ envId, restore, onNotNow, back }: {
  envId: string
  restore: Props['restore']
  onNotNow: () => void
  back: () => void
}) {
  return (
    <SettingsGate area="settings" reopen="environments" what="Environments" onNotNow={onNotNow}>
      <SyncSettingsLookup envId={envId} restore={restore} back={back} />
    </SettingsGate>
  )
}

function SyncSettingsLookup({ envId, restore, back }: { envId: string; restore: Props['restore']; back: () => void }) {
  const { data, isLoading, isError, error, refetch, isFetching } = useSettingsEnvironments()
  const env = data?.environments.find(e => e.id === envId)
  const allowed = !!env && canManageSync(env)
  const missing = !!data && !allowed
  useEffect(() => { if (missing) back() }, [missing, back])
  if (isLoading) return <div className="py-4 text-xs text-text-faint">Loading…</div>
  if (isError) return <ErrorNotice title="Could not load the environment" error={error} onRetry={() => { void refetch() }} retrying={isFetching} />
  if (!env || !allowed) return null
  return (
    <SyncSettingsSection env={env} onClose={back}
      restoreDraft={restore?.syncDraft?.environmentId === env.id ? restore.syncDraft.schedule : undefined} />
  )
}
