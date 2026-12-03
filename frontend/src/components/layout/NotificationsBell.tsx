import { useEffect, useMemo, useRef, useState } from 'react'
import * as Dialog from '@radix-ui/react-dialog'
import { useQuery, useQueryClient } from '@tanstack/react-query'
import { Bell, CircleAlert, Download, LockOpen, X } from 'lucide-react'
import { activateEnvironment, fetchAuditLog } from '../../api/client'
import { useEnvironments, useServerHealth, useWhoami } from '../../api/hooks'
import { toast } from '../../hooks/useToast'
import { countText, deriveNotifications, serverHealthNotifications, groupByDay, isUnread, readMarker, writeMarker, type NotificationItem } from '../../utils/notifications'
import { ERROR_NOTICE_COPY } from '../../types/observability'
import { logsHrefForReference } from '../../utils/reference'
import { canAdminFrom } from '../../utils/whoami'
import { formatDateTimeZone } from '../../utils/format'

const ICONS = { server_error: CircleAlert, refresh_failed: CircleAlert, update_available: Download, settings_unlocked: LockOpen } as const
const ICON_TONE = { bad: 'bg-loss-soft text-loss', info: 'bg-accent-dim text-accent-text', neutral: 'bg-neutral-soft text-neutral' } as const

/** The bell in the top bar (5.57.0). Administrators only: for anyone else it renders nothing and fetches nothing. The items come from the newest 200
 * audit entries (the Audit Log's own endpoint and permission), polled every minute while the tab is visible. Unread state is a timestamp in this
 * browser only. */
export function NotificationsBell() {
  const { data: whoami } = useWhoami()
  const canAdmin = canAdminFrom(whoami)
  const queryClient = useQueryClient()
  const { data: envs } = useEnvironments()
  const [open, setOpen] = useState(false)
  const [marker, setMarker] = useState<string | null>(readMarker)
  const { data: entries, isError, refetch, isFetching } = useQuery({
    queryKey: ['audit_log', 'notifications'],
    queryFn: async () => (await fetchAuditLog(200, 0)).entries,
    enabled: canAdmin,
    refetchInterval: 60_000,
    refetchIntervalInBackground: false,
    refetchOnWindowFocus: true,
    staleTime: 30_000,
    retry: false,
  })
  const { data: health } = useServerHealth(canAdmin)
  const items = useMemo(() => {
    const base = deriveNotifications(entries ?? [], whoami?.email)
    const serverItems = serverHealthNotifications(health)
    return [...serverItems, ...base].sort((a, b) => Date.parse(b.at) - Date.parse(a.at))
  }, [entries, whoami?.email, health])
  const unread = items.filter(i => isUnread(i, marker)).length

  // Announce a change of the count (politely), but not the first value on load.
  const [announce, setAnnounce] = useState('')
  const last = useRef<number | null>(null)
  useEffect(() => {
    if (!entries) return
    if (last.current !== null && last.current !== unread) setAnnounce(unread === 0 ? 'No unread notifications' : `${unread} unread notification${unread === 1 ? '' : 's'}`)
    last.current = unread
  }, [entries, unread])

  if (!canAdmin) return null

  const markAllRead = () => {
    if (items.length === 0) return
    const newest = items.reduce((a, b) => (Date.parse(a.at) >= Date.parse(b.at) ? a : b)).at
    writeMarker(newest)
    setMarker(newest)
  }
  const go = (item: NotificationItem) => {
    setOpen(false)
    // A refresh notification opens the environment it names: switch to it first when it is not the active one. A name that matches more than
    // one environment (and no recorded id) is not guessed at; the Overview then opens on the active environment.
    const list = envs?.environments ?? []
    const target = item.environmentId ? list.find(e => e.id === item.environmentId)
      : item.environmentName ? (list.filter(e => e.name === item.environmentName).length === 1 ? list.find(e => e.name === item.environmentName) : undefined) : undefined
    if (target && target.id !== envs?.active_id) {
      activateEnvironment(target.name, target.id).then(
        resp => {
          toast({ title: `Switched to '${resp.active}'`, variant: 'success' })
          void queryClient.invalidateQueries({ queryKey: ['environments'] })
          void queryClient.invalidateQueries({ queryKey: ['settings_environments'] })
          window.location.hash = item.href
        },
        (err: Error) => { toast({ title: 'Could not switch', description: err.message, variant: 'error' }); window.location.hash = item.href })
      return
    }
    window.location.hash = item.href
  }
  const groups = groupByDay(items)

  return (
    <Dialog.Root open={open} onOpenChange={setOpen}>
      <Dialog.Trigger asChild>
        <button type="button" aria-label={`Notifications, ${unread} unread`} title="Notifications"
          className="relative flex h-9 w-9 items-center justify-center rounded-md text-text-dim hover:bg-bg-hover">
          <Bell size={18} aria-hidden="true" />
          {unread > 0 && (
            <span aria-hidden="true" className="absolute -right-0.5 -top-0.5 min-w-[1.125rem] rounded-full border border-loss bg-loss-soft px-1 text-center text-xs font-semibold leading-4 text-loss">
              {countText(unread)}
            </span>
          )}
        </button>
      </Dialog.Trigger>
      <span role="status" aria-live="polite" className="sr-only">{announce}</span>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-black/40" />
        <Dialog.Content aria-describedby="ocw-notif-desc"
          className="fixed right-0 top-0 z-50 flex h-dvh w-full flex-col border-l border-border bg-bg-card shadow-xl min-[760px]:w-[520px]">
          <div className="flex items-center gap-2 border-b border-border px-4 py-3">
            <Dialog.Title className="text-base font-semibold text-text">Notifications</Dialog.Title>
            {unread > 0 && <span className="rounded-full bg-loss-soft px-2 py-0.5 text-xs font-semibold text-loss">{unread} unread</span>}
            <span className="ml-auto flex items-center gap-1.5">
              <button type="button" onClick={markAllRead} disabled={unread === 0} className="btn-secondary btn-sm disabled:opacity-50">Mark all as read</button>
              <Dialog.Close asChild>
                <button type="button" aria-label="Close notifications" title="Close" className="flex h-8 w-8 items-center justify-center rounded-md text-text-dim hover:bg-bg-hover">
                  <X size={16} aria-hidden="true" />
                </button>
              </Dialog.Close>
            </span>
          </div>
          <Dialog.Description id="ocw-notif-desc" className="sr-only">Failed refresh parts, available updates and Settings unlocks by other administrators, taken from the Audit Log.</Dialog.Description>
          <div className="min-h-0 flex-1 overflow-y-auto">
            {isError && (
              <div className="m-4 rounded-md border border-border bg-bg-subtle p-3 text-sm text-text-dim" role="alert">
                The Audit Log could not be read, so there is nothing to show here.{' '}
                <button type="button" className="text-accent-text underline" onClick={() => void refetch()} disabled={isFetching}>Try again</button>
              </div>
            )}
            {!isError && !entries && <p className="p-4 text-sm text-text-dim">Loading…</p>}
            {entries && items.length === 0 && !isError && (
              <div className="p-4 text-sm text-text-dim">
                <p className="font-medium text-text">Nothing needs your attention.</p>
                <p className="mt-1">A failed refresh part, an available update or a Settings unlock by another administrator appears here. This list is read from the latest 200 Audit Log entries.</p>
                <p className="mt-2"><a href="#/audit_log" onClick={() => setOpen(false)} className="text-accent-text underline">Open the Audit Log</a></p>
              </div>
            )}
            {groups.map(g => (
              <section key={g.label} aria-label={g.label}>
                <h3 className="px-4 pb-1 pt-3 text-xs font-semibold text-text-faint">{g.label}</h3>
                <ul className="m-0 list-none p-0">
                  {g.items.map(item => {
                    const Icon = ICONS[item.kind]
                    const fresh = isUnread(item, marker)
                    return (
                      <li key={item.id} className={`flex gap-3 border-b border-border-sub px-4 py-3 ${fresh ? 'bg-accent-dim' : ''}`}>
                        <span aria-hidden="true" className={`mt-0.5 flex h-7 w-7 shrink-0 items-center justify-center rounded-full ${ICON_TONE[item.tone]}`}><Icon size={14} /></span>
                        <div className="min-w-0 flex-1">
                          <p className="text-sm font-semibold text-text">{fresh && <span className="sr-only">Unread. </span>}{item.title}</p>
                          <p className="mt-0.5 text-sm text-text-dim">{item.detail}</p>
                          <p className="mt-1 text-xs text-text-dim">
                            <time dateTime={item.at}>{formatDateTimeZone(item.at)}</time>
                            {' · '}
                            <a href={item.href} onClick={e => { e.preventDefault(); go(item) }} className="text-accent-text underline">{item.actionLabel}</a>
                            {item.reference && <>{' · '}<a href={logsHrefForReference(item.reference)} onClick={() => setOpen(false)} className="text-accent-text underline">{ERROR_NOTICE_COPY.view_in_logs}</a></>}
                          </p>
                        </div>
                      </li>
                    )
                  })}
                </ul>
              </section>
            ))}
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
