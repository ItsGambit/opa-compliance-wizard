// The command menu (5.57.0). This file is a lazy chunk: it is loaded on the first Ctrl+K / Cmd+K or top-bar search click (see
// CommandMenuHost) and mounted only while the menu is open, so closing it drops the typed text. It searches the active environment plus
// the pages: it reads the environment list, the report list and an access scan only when this page already loaded one. The typed text is
// matched in this browser and sent nowhere; nothing is stored.
import { skipToken, useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import * as Dialog from '@radix-ui/react-dialog'
import { Boxes, CornerDownLeft, FileText, Lock, Navigation, Play, Search, Server, UserRound, Users } from 'lucide-react'
import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import { activateEnvironment, checkUpgradeNow, lockSettings, startOktaCapture } from '../api/client'
import { useEnvironments, useReportDefs } from '../api/hooks'
import { AccessModelContext } from '../hooks/useAccessModel'
import { useRefreshActions } from '../hooks/useRefresh'
import { toast } from '../hooks/useToast'
import type { SettingsStatus } from '../types'
import { buildEntries, rankEntries, type CommandEntry, type EntryKind } from '../utils/commandIndex'
import { activeRow, can } from '../utils/environmentRows'
import { HighlightedText } from '../utils/fuzzySearch'
import { useContext } from 'react'
import type { CommandMenuNav } from './CommandMenuHost'

const ICON: Record<EntryKind, typeof Search> = { action: Play, destination: Navigation, report: FileText, environment: Server, person: UserRound, group: Users }
const MAX_SHORTCUTS = 4
const isMac = () => typeof navigator !== 'undefined' && /Mac|iPhone|iPad/.test(navigator.platform || navigator.userAgent)

function Key({ children }: { children: ReactNode }) {
  return <kbd className="inline-flex min-w-5 items-center justify-center rounded border border-border-input bg-bg-subtle px-1 text-xs font-medium text-text-dim">{children}</kbd>
}

export interface CommandMenuProps extends CommandMenuNav {
  onClose: () => void
}

export default function CommandMenu({ onClose, navigate, openSettings, canAdmin, isAdmin, canViewOverview }: CommandMenuProps) {
  const queryClient = useQueryClient()
  const { data: environments } = useEnvironments()
  const active = environments?.active ?? undefined
  const row = activeRow(environments)
  const { data: reports } = useReportDefs(active)
  const { start: startRefresh } = useRefreshActions(active)
  const accessCtx = useContext(AccessModelContext)
  // The unlock state is only read from what the page already holds (it never asks the server for the menu's sake).
  const settingsStatus = useQuery<SettingsStatus>({ queryKey: ['settings_status', 'settings'], queryFn: skipToken })
  const updatesStatus = useQuery<SettingsStatus>({ queryKey: ['settings_status', 'updates'], queryFn: skipToken })
  const unlocked = [settingsStatus.data, updatesStatus.data].some(s => s?.mode === 'hosted' && s.unlocked)

  const entries = useMemo(() => buildEntries({
    canAdmin, isAdmin, canViewOverview, activeEnvironment: active ?? null,
    canRefresh: !!active && (!row || (can(row, 'sync_now') && can(row, 'live_read'))),
    canBuildEvidence: !!active && (canAdmin || !row || can(row, 'build_evidence_package')),
    unlocked, reports, environments: environments?.environments, model: accessCtx?.model ?? null,
  }), [canAdmin, isAdmin, canViewOverview, active, row, unlocked, reports, environments, accessCtx?.model])

  const [query, setQuery] = useState('')
  const [activeIndex, setActiveIndex] = useState(0)
  const [confirm, setConfirm] = useState<Extract<CommandEntry['target'], { type: 'environment' }> | null>(null)
  const groups = useMemo(() => rankEntries(entries, query), [entries, query])
  const flat = useMemo(() => groups.flatMap(g => g.items), [groups])
  // The numbers belong to the actions, not to the ranking: Refresh stays 1 however the list is ordered.
  const shortcuts = useMemo(() => new Map(entries.filter(e => e.kind === 'action').slice(0, MAX_SHORTCUTS).map((e, i) => [e.id, i + 1])), [entries])
  const listRef = useRef<HTMLDivElement>(null)
  const inputRef = useRef<HTMLInputElement>(null)
  // What had focus before the menu opened gets it back when the menu closes (the dialog only does this for its own trigger button).
  const opener = useRef<Element | null>(typeof document === 'undefined' ? null : document.activeElement)
  useEffect(() => () => {
    const el = opener.current
    setTimeout(() => { if (el instanceof HTMLElement && el.isConnected) el.focus() }, 0)
  }, [])
  const current = Math.min(activeIndex, Math.max(flat.length - 1, 0))

  useEffect(() => { setActiveIndex(0) }, [query])
  useEffect(() => { listRef.current?.querySelector('[aria-selected="true"]')?.scrollIntoView?.({ block: 'nearest' }) }, [current, groups])

  const activate = useMutation({
    mutationFn: (e: { name: string; id: string }) => activateEnvironment(e.name, e.id),
    onSuccess: resp => {
      toast({ title: `Switched to '${resp.active}'`, variant: 'success' })
      void queryClient.invalidateQueries({ queryKey: ['environments'] })
      void queryClient.invalidateQueries({ queryKey: ['settings_environments'] })
    },
    onError: (err: Error) => { toast({ title: 'Could not switch', description: err.message, variant: 'error' }); void queryClient.invalidateQueries({ queryKey: ['environments'] }) },
  })

  const run = (entry: CommandEntry) => {
    const t = entry.target
    if (t.type === 'environment') { setConfirm(t); return }   // asks first: switching changes every page's data
    onClose()
    if (t.type === 'route') navigate({ tab: t.route.tab, ...(t.route.reportsSubTab ? { reportsSubTab: t.route.reportsSubTab } : {}), ...(t.route.accessSubTab ? { accessSubTab: t.route.accessSubTab } : {}), reportKey: t.route.reportKey ?? null })
    else if (t.type === 'settings') openSettings(t.section)
    else if (t.action === 'refresh') void startRefresh()
    else if (t.action === 'record' && active) {
      startOktaCapture(active, 'ad_accounts').then(
        () => { toast({ title: 'Recording started', description: 'The AD account changes report shows it when it finishes.', variant: 'success' }); void queryClient.invalidateQueries({ queryKey: ['ad_account_changes', active] }) },
        (e: Error) => toast({ title: 'Could not record the accounts', description: e.message, variant: 'error' }))
    } else if (t.action === 'lock') {
      lockSettings().then(
        () => { toast({ title: 'Settings locked', variant: 'success' }); void queryClient.invalidateQueries({ queryKey: ['settings_status'] }) },
        (e: Error) => toast({ title: 'Could not lock', description: e.message, variant: 'error' }))
    } else if (t.action === 'check_updates') {
      checkUpgradeNow().then(
        () => { toast({ title: 'Checked for updates', variant: 'success' }); void queryClient.invalidateQueries({ queryKey: ['upgrade_status'] }); void queryClient.invalidateQueries({ queryKey: ['upgrade_notice'] }) },
        (e: Error) => toast({ title: 'Could not check now', description: e.message, variant: 'error' }))
    }
  }

  const onKeyDown = (e: React.KeyboardEvent) => {
    if ((e.metaKey || e.ctrlKey) && !e.altKey && !e.shiftKey && /^[1-4]$/.test(e.key)) {
      const hit = flat.find(r => shortcuts.get(r.entry.id) === Number(e.key))
      e.preventDefault()
      if (hit && !confirm) run(hit.entry)
      return
    }
    if (confirm) {
      if (e.key === 'Enter') { e.preventDefault(); onClose(); activate.mutate(confirm) }
      return
    }
    if (e.key === 'ArrowDown' || e.key === 'ArrowUp') {
      e.preventDefault()
      if (flat.length) setActiveIndex((current + (e.key === 'ArrowDown' ? 1 : -1) + flat.length) % flat.length)
    } else if (e.key === 'Home' || e.key === 'End') {
      if (flat.length) { e.preventDefault(); setActiveIndex(e.key === 'Home' ? 0 : flat.length - 1) }
    } else if (e.key === 'Enter') {
      e.preventDefault()
      if (flat[current]) run(flat[current].entry)
    }
  }

  const mod = isMac() ? '⌘' : 'Ctrl'
  let optionIndex = -1
  const activeId = !confirm && flat.length ? `cmd-opt-${current}` : undefined

  return (
    <Dialog.Root open onOpenChange={o => { if (!o) onClose() }}>
      <Dialog.Portal>
        <Dialog.Overlay className="fixed inset-0 z-40 bg-black/50" />
        <Dialog.Content
          aria-label="Command menu" aria-describedby={undefined} data-command-menu=""
          onKeyDown={onKeyDown}
          // Focus the field here, not with autoFocus: the dialog remembers what had focus when it opened and gives it back on close.
          onOpenAutoFocus={e => { e.preventDefault(); inputRef.current?.focus() }}
          onEscapeKeyDown={e => { if (confirm) { e.preventDefault(); setConfirm(null) } }}
          className="card fixed left-1/2 top-[10vh] z-50 flex max-h-[80vh] w-[calc(100vw-1.5rem)] max-w-[640px] -translate-x-1/2 flex-col overflow-hidden !p-0 shadow-xl"
        >
          <Dialog.Title className="sr-only">Command menu</Dialog.Title>
          <div className="flex items-center gap-2.5 border-b border-border px-3.5">
            <Search size={16} className="shrink-0 text-text-faint" aria-hidden="true" />
            <input
              role="combobox" aria-expanded="true" aria-controls="cmd-listbox" aria-activedescendant={activeId} aria-autocomplete="list" aria-label="Search pages, reports and actions"
              autoComplete="off" spellCheck={false} ref={inputRef}
              value={query} onChange={e => { setQuery(e.target.value); setConfirm(null) }}
              placeholder={`Search pages, reports${accessCtx?.model ? ', people' : ''} and actions`}
              className="h-12 min-w-0 flex-1 border-0 bg-transparent text-sm text-text placeholder:text-text-faint focus-visible:!outline-offset-[-3px]"
            />
            <span className="shrink-0 text-xs text-text-faint" role="status">{query.trim() ? `${flat.length} ${flat.length === 1 ? 'match' : 'matches'}` : ''}</span>
          </div>

          {confirm ? (
            <div className="flex flex-col gap-3 px-4 py-4" role="alertdialog" aria-label="Confirm environment switch">
              <p className="text-sm text-text">Switch to <strong>{confirm.name}</strong>? Every page then shows that environment's data.</p>
              <div className="flex gap-2">
                <button type="button" className="btn-primary" onClick={() => { onClose(); activate.mutate(confirm) }}>Switch<span className="sr-only"> to {confirm.name}</span></button>
                <button type="button" className="btn-secondary" onClick={() => setConfirm(null)}>Back</button>
              </div>
            </div>
          ) : (
            <div ref={listRef} className="min-h-0 flex-1 overflow-y-auto p-1.5">
              <div id="cmd-listbox" role="listbox" aria-label="Results">
                {groups.map(g => (
                  <div key={g.kind} role="group" aria-labelledby={`cmd-g-${g.kind}`}>
                    <div id={`cmd-g-${g.kind}`} className="flex items-center justify-between px-2.5 pb-1 pt-2.5 text-xs font-semibold text-text-faint">
                      <span>{g.title}</span>{g.total > g.items.length && <span className="font-normal">{g.items.length} of {g.total}</span>}
                    </div>
                    {g.items.map(r => {
                      optionIndex += 1
                      const i = optionIndex
                      const Icon = r.entry.kind === 'action' && r.entry.label === 'Lock now' ? Lock : ICON[r.entry.kind] ?? Boxes
                      const sel = i === current
                      const n = shortcuts.get(r.entry.id)
                      return (
                        <div key={r.entry.id} id={`cmd-opt-${i}`} role="option" aria-selected={sel}
                          onMouseMove={() => { if (!sel) setActiveIndex(i) }} onMouseDown={e => e.preventDefault()} onClick={() => run(r.entry)}
                          className={`flex cursor-pointer items-center gap-3 rounded-[var(--radius-sm)] px-2.5 py-2 ${sel ? 'bg-accent-dim' : ''}`}>
                          <Icon size={16} className="shrink-0 text-text-dim" aria-hidden="true" />
                          <div className="min-w-0 flex-1">
                            <div className="truncate text-sm text-text"><HighlightedText text={r.entry.label} indices={r.labelHits} /></div>
                            <div className="truncate text-xs text-text-dim">{r.entry.context}</div>
                          </div>
                          {n ? <span className="shrink-0 text-xs text-text-dim">{mod} {n}</span>
                            : sel ? <CornerDownLeft size={14} className="shrink-0 text-text-faint" aria-hidden="true" /> : null}
                        </div>
                      )
                    })}
                  </div>
                ))}
              </div>
              {flat.length === 0 && <p role="status" className="px-3 py-6 text-center text-sm text-text-dim">Nothing matches "{query.trim()}". Try a page or report name.</p>}
            </div>
          )}

          <div className="flex flex-wrap items-center gap-x-4 gap-y-1 border-t border-border bg-bg-subtle px-3.5 py-2 text-xs text-text-dim">
            <span className="inline-flex items-center gap-1.5"><Key>↑</Key><Key>↓</Key> move</span>
            <span className="inline-flex items-center gap-1.5"><Key>↵</Key> open</span>
            <span className="inline-flex items-center gap-1.5"><Key>esc</Key> close</span>
            {shortcuts.size > 0 && <span className="inline-flex items-center gap-1.5"><Key>{mod}</Key><Key>1</Key>-<Key>{shortcuts.size}</Key> actions</span>}
            <span className="ml-auto hidden min-[760px]:inline">Your search stays in this browser.</span>
          </div>
        </Dialog.Content>
      </Dialog.Portal>
    </Dialog.Root>
  )
}
