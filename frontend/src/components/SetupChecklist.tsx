// First-run setup checklist (5.57.0): three steps in the order they must happen, with completion read from the data. On a new install it
// replaces the bare "add an environment" form (the form is step 1); afterwards it is a card on the Overview that can be closed (per
// environment, in this browser) and goes away on its own when the steps this person can do are done.
import { Check, Loader2, RefreshCw, X } from 'lucide-react'
import { useState, type ReactNode } from 'react'
import { useEnvironments, useOverview, useWhoami } from '../api/hooks'
import { useRefreshActions, useRefreshStatus } from '../hooks/useRefresh'
import { activeRow } from '../utils/environmentRows'
import { dismissSetup, isSetupDismissed, progressOf, setupSteps, type SetupStep } from '../utils/setupSteps'
import { canAdminFrom } from '../utils/whoami'
import { BRAND_NAME } from '../utils/brand'
import type { EnvironmentFormValues } from '../types'
import type { SettingsSectionId } from './settings/SettingsPage'
import { Badge } from './ui/Badge'
import { EnvironmentSetup } from './EnvironmentSetup'

interface ChecklistProps {
  steps: SetupStep[]
  /** The step-1 form on a new install (nothing is connected yet). */
  environmentForm?: ReactNode
  /** The action button of each open step; a step without one is waiting on an earlier step. */
  actions?: Partial<Record<SetupStep['id'], ReactNode>>
  environmentName?: string | null
  heading?: ReactNode
  onDismiss?: () => void
  upNext?: { label: string; onClick: () => void }[]
}

function StepRow({ step, index, current, action, children, environmentName }: { step: SetupStep; index: number; current: boolean; action?: ReactNode; children?: ReactNode; environmentName?: string | null }) {
  return (
    <li aria-current={current ? 'step' : undefined} className="flex flex-col gap-2 border-t border-border-sub py-4 first:border-t-0 first:pt-0">
      <div className="flex items-start gap-3">
        <span aria-hidden="true" className={`mt-0.5 flex h-6 w-6 shrink-0 items-center justify-center rounded-full border text-xs font-semibold ${step.done ? 'border-win bg-win-soft text-win' : current ? 'border-accent text-accent-text' : 'border-border-input text-text-dim'}`}>
          {step.done ? <Check size={14} /> : index + 1}
        </span>
        <div className="min-w-0 flex-1">
          <div className="flex flex-wrap items-center justify-between gap-2">
            <h3 className={`text-sm font-semibold ${step.done ? 'text-text-dim line-through' : 'text-text'}`}>{step.title}{step.done && <span className="sr-only"> (done)</span>}</h3>
            {step.done ? (step.id === 'environment' && environmentName ? <Badge tone="ok">{environmentName}</Badge> : <Badge tone="ok">Done</Badge>) : action}
          </div>
          <p className="mt-1 text-xs leading-relaxed text-text-dim">{step.text}</p>
        </div>
      </div>
      {children && <div className="sm:ml-9">{children}</div>}
    </li>
  )
}

export function SetupChecklist({ steps, environmentForm, actions, environmentName, heading, onDismiss, upNext }: ChecklistProps) {
  const { shown, done, total, next } = progressOf(steps)
  return (
    <section aria-labelledby="setup-title" className="card relative flex flex-col gap-4 p-4 sm:p-5">
      <div className="flex items-start justify-between gap-3">
        <div>
          <h2 id="setup-title" className="text-base font-semibold text-text">{heading ?? 'Finish setting up'}</h2>
          <p className="mt-1 text-xs text-text-dim">Your progress is read from the app itself, so it is always current.</p>
        </div>
        {onDismiss && (
          <button type="button" onClick={onDismiss} aria-label="Close the setup checklist" title="Close the setup checklist" className="-m-1 flex h-8 w-8 shrink-0 items-center justify-center rounded-md text-text-dim hover:bg-bg-hover">
            <X size={16} aria-hidden="true" />
          </button>
        )}
      </div>
      <div className="flex items-center gap-3">
        <span className="shrink-0 text-sm font-semibold text-text">{done} of {total} done</span>
        <div role="progressbar" aria-label="Setup progress" aria-valuemin={0} aria-valuemax={total} aria-valuenow={done} aria-valuetext={`${done} of ${total} steps done`}
          className="h-2 min-w-0 flex-1 overflow-hidden rounded-full border border-border bg-bg-subtle">
          <div className="h-full bg-accent-text" style={{ width: `${total ? (done / total) * 100 : 0}%` }} />
        </div>
      </div>
      <ol className="flex flex-col">
        {shown.map((s, i) => (
          <StepRow key={s.id} step={s} index={i} current={next?.id === s.id} environmentName={environmentName} action={actions?.[s.id]}>
            {s.id === 'environment' && !s.done ? environmentForm : null}
          </StepRow>
        ))}
      </ol>
      {upNext && upNext.length > 0 && (
        <div className="border-t border-border-sub pt-3">
          <h3 className="text-sm font-semibold text-text">Up next, when these are done</h3>
          <ul className="mt-2 flex list-disc flex-col gap-1 pl-5 text-xs text-text-dim">
            {upNext.map(u => <li key={u.label}><button type="button" onClick={u.onClick} className="text-left text-accent-text underline underline-offset-2">{u.label}</button></li>)}
          </ul>
        </div>
      )}
    </section>
  )
}

/** The page a new install shows instead of the bare form: the same checklist, with the environment form as step 1. */
export function FirstRunSetup({ draft }: { draft?: Partial<EnvironmentFormValues> }) {
  const steps = setupSteps({ hasEnvironment: false })
  return (
    <div className="mx-auto flex max-w-2xl flex-col gap-4 py-8">
      <header>
        <p className="text-xs text-text-dim">First run</p>
        <h1 className="text-2xl font-semibold text-text">Set up {BRAND_NAME}</h1>
        <p className="mt-1 text-sm text-text-dim">Three steps. Connect an environment first; the other two open once it is connected.</p>
      </header>
      <SetupChecklist
        steps={steps} heading="Connect to Okta Privileged Access"
        environmentForm={<EnvironmentSetup embedded draft={draft} />}
        actions={{ refresh: <span className="text-xs text-text-dim">After step 1</span>, schedule: <span className="text-xs text-text-dim">After step 1</span> }}
      />
    </div>
  )
}

interface CardProps {
  openSettings: (section: SettingsSectionId, env?: string | null) => void
  openUpdates: () => void
}

/** The dismissible card on the Overview. It reads the Overview the page already loaded (same query key: no extra request) and shows
 * only the steps this person can act on; with none open, or once closed for this environment, it renders nothing. */
export function SetupCard({ openSettings, openUpdates }: CardProps) {
  const { data: environments } = useEnvironments()
  const { data: whoami } = useWhoami()
  const environment = environments?.active ?? undefined
  const envId = environments?.active_id ?? environment ?? ''
  const row = activeRow(environments)
  const { data: overview } = useOverview(environment)
  const status = useRefreshStatus(environment)
  const { start } = useRefreshActions(environment)
  // Read per render (the environment id is not known on the first one); the state only makes the card re-render when it is closed.
  const [, closed] = useState(0)
  const dismissed = !!envId && isSetupDismissed(envId)
  const canAdmin = canAdminFrom(whoami)
  if (!environment || !envId || dismissed || !overview?.sources.refresh) return null
  const steps = setupSteps({ hasEnvironment: true, refresh: overview.sources.refresh, row })
  const { done, total, next } = progressOf(steps)
  // Nothing left that this person can do (or nothing they can do at all): no card.
  if (!next || done === total) return null
  const running = status.data?.status === 'running'
  const btn = 'btn-primary shrink-0'
  const actions: Parameters<typeof SetupChecklist>[0]['actions'] = {
    refresh: next.id === 'refresh' ? (
      <button type="button" className={btn} onClick={() => void start()} disabled={running}>
        {running ? <Loader2 size={13} className="animate-spin" aria-hidden="true" /> : <RefreshCw size={13} aria-hidden="true" />}{running ? 'Refreshing…' : 'Refresh now'}
      </button>
    ) : undefined,
    schedule: <button type="button" className={next.id === 'schedule' ? btn : 'btn-secondary shrink-0'} onClick={() => openSettings('environments', row?.id ?? null)}>Open sync settings</button>,
  }
  const upNext = [
    ...(whoami?.is_admin ? [{ label: 'Set the login and administrator groups under Access control (hosted servers).', onClick: () => openSettings('access_control') }] : []),
    ...(canAdmin ? [{ label: 'Share the environment and choose what shared users may do.', onClick: () => openSettings('shared_permissions') }] : []),
    ...(canAdmin ? [{ label: 'Turn on the signed update check under Updates; it sends nothing about your tenant.', onClick: openUpdates }] : []),
  ]
  return (
    <SetupChecklist steps={steps} environmentName={environment} actions={actions} upNext={upNext} heading="Finish setting up"
      onDismiss={() => { dismissSetup(envId); closed(n => n + 1) }} />
  )
}
