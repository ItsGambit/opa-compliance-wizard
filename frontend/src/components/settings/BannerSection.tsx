import { useEffect, useRef, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { isStepUpRequired, saveBanner } from '../../api/client'
import { useBanner } from '../../api/hooks'
import { toast } from '../../hooks/useToast'
import type { BannerConfig, BannerVariant } from '../../types'
import { beginStepUp } from '../../utils/stepUp'
import { SaveBar } from './SaveBar'
import { SettingsRow } from '../ui/SettingsRow'

const VARIANTS: { value: BannerVariant; label: string }[] = [
  { value: 'info', label: 'Info (blue)' },
  { value: 'warning', label: 'Warning (amber)' },
  { value: 'danger', label: 'Danger (red)' },
]

/** The announcement banner, a Settings section since 5.56.0. Not behind the unlock (5.53.0 known limitation 5: only its save asks for MFA). */
export function BannerSection({ draft }: {
  /** 5.53.0: input restored after an MFA approval that didn't complete. */
  draft?: BannerConfig
}) {
  const { data: banner } = useBanner()
  const queryClient = useQueryClient()

  const [enabled, setEnabled] = useState(false)
  const [message, setMessage] = useState('')
  const [variant, setVariant] = useState<BannerVariant>('warning')
  const [dismissible, setDismissible] = useState(true)

  // Seeded from the server once when the section opens, so a second admin's more recent edit isn't silently clobbered by whatever
  // this browser had before. Once only: the banner query also refetches on window focus, and re-seeding on every refetch would
  // wipe an edit in progress.
  const seeded = useRef(false)
  useEffect(() => {
    const source = draft ?? banner
    if (source && !seeded.current) {
      seeded.current = true
      setEnabled(source.enabled)
      setMessage(source.message)
      setVariant(source.variant)
      setDismissible(source.dismissible)
    }
  }, [banner, draft])

  const saveMutation = useMutation({
    mutationFn: () => saveBanner({ enabled, message, variant, dismissible }),
    onSuccess: resp => {
      if (isStepUpRequired(resp)) {
        // 5.53.0: the banner reaches every user, so in hosted mode saving it needs a fresh MFA approval first.
        beginStepUp(resp.action_id, {
          kind: 'environment_change', action: resp.action, label: 'Announcement banner', startedAt: Date.now(),
          bannerDraft: { enabled, message, variant, dismissible }, reopen: 'banner',
        })
        return
      }
      toast({ title: enabled ? 'Banner published' : 'Banner disabled', variant: 'success' })
      queryClient.invalidateQueries({ queryKey: ['banner'] })
    },
    onError: (err: Error) => toast({ title: 'Could not save banner', description: err.message, variant: 'error' }),
  })

  const discard = () => {
    setEnabled(banner?.enabled ?? false)
    setMessage(banner?.message ?? '')
    setVariant(banner?.variant ?? 'warning')
    setDismissible(banner?.dismissible ?? true)
  }

  return (
    <div className="card p-5">
      <p className="mb-2 max-w-[78ch] text-[0.8125rem] text-text-dim">
        Shown at the top of every page for everyone using this dashboard: planned maintenance, a known incident, or any org-wide notice.
      </p>
      <SettingsRow id="bn-show" title="Show banner" description="When off, nobody sees it.">
        <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-text">
          <input type="checkbox" aria-describedby="bn-show-desc" checked={enabled} onChange={e => setEnabled(e.target.checked)} className="accent-accent h-4 w-4" />
          Show banner
        </label>
      </SettingsRow>
      <SettingsRow title="Message" htmlFor="banner-message">
        <textarea id="banner-message" className="text-input min-h-20 w-full max-w-xl resize-y" value={message} onChange={e => setMessage(e.target.value)}
          placeholder="e.g. Scheduled OPA maintenance Sat 10pm-12am PT: creates/updates will be paused." />
      </SettingsRow>
      <SettingsRow title="Style" htmlFor="banner-style">
        <select id="banner-style" className="text-input w-full max-w-xs" value={variant} onChange={e => setVariant(e.target.value as BannerVariant)}>
          {VARIANTS.map(v => <option key={v.value} value={v.value}>{v.label}</option>)}
        </select>
      </SettingsRow>
      <SettingsRow id="bn-dismiss" title="Let viewers dismiss it" description="A dismissed banner comes back when its message changes.">
        <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-text">
          <input type="checkbox" aria-describedby="bn-dismiss-desc" checked={dismissible} onChange={e => setDismissible(e.target.checked)} className="accent-accent h-4 w-4" />
          Let viewers dismiss it
        </label>
      </SettingsRow>
      <SaveBar saving={saveMutation.isPending} saveDisabled={enabled && !message.trim()} onSave={() => saveMutation.mutate()} onDiscard={discard} />
    </div>
  )
}
