import { useEffect, useRef, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { isStepUpRequired } from '../../api/client'
import { saveAlertSettings, testAlertChannel } from '../../api/observability'
import { useAlertSettings } from '../../api/hooks'
import { toast } from '../../hooks/useToast'
import { COPY, type AlertCondition, type AlertSettings, type AlertTestResult } from '../../types/observability'
import { beginStepUp } from '../../utils/stepUp'
import { ErrorNotice } from '../ErrorNotice'
import { Badge } from '../ui/Badge'
import { Note } from '../ui/Note'
import { SettingsRow } from '../ui/SettingsRow'
import { SaveBar } from './SaveBar'

const FORMATS = [{ value: 'generic', label: 'Generic (JSON)' }, { value: 'slack', label: 'Slack-compatible' }, { value: 'teams', label: 'Teams workflow' }] as const
const WEEKDAYS = ['Mon', 'Tue', 'Wed', 'Thu', 'Fri', 'Sat', 'Sun'] as const
const SEVERITY_TONE = { Info: 'info', Warning: 'warn', Critical: 'bad' } as const
const MAX_RECIPIENTS = 5
const TEST_COOLDOWN_MS = 30_000

/** Recipients typed one per line or separated by commas: trimmed, unique, at most five, each looking like an address. */
export function parseRecipients(text: string): { list: string[]; error: string | null } {
  const list = Array.from(new Set(text.split(/[\s,;]+/).map(s => s.trim()).filter(Boolean)))
  if (list.length > MAX_RECIPIENTS) return { list, error: `Up to ${MAX_RECIPIENTS} recipients.` }
  if (list.some(a => !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(a))) return { list, error: 'Each recipient needs to be an e-mail address.' }
  return { list, error: null }
}

/** Settings > Alerting (spec 9.1), a shell over the alert settings API: off until a channel is set up, webhook and e-mail channels whose
 * secrets are write-only (the page shows only the host and "Replace"), the conditions, quiet hours, limits and a test button per
 * channel. Behind the Settings unlock; a save asks for a fresh MFA approval in hosted mode and is written to the Audit Log. */
export function AlertingSection() {
  const { data, isLoading, isError, error, refetch, isFetching } = useAlertSettings()
  const queryClient = useQueryClient()
  const [webhookUrl, setWebhookUrl] = useState('')
  const [webhookFormat, setWebhookFormat] = useState<string>('generic')
  const [replacingWebhook, setReplacingWebhook] = useState(false)
  const [emailPassword, setEmailPassword] = useState('')
  const [replacingPassword, setReplacingPassword] = useState(false)
  const [removeWebhook, setRemoveWebhook] = useState(false)
  const [removeEmail, setRemoveEmail] = useState(false)
  const [email, setEmail] = useState({ host: '', port: '587', security: 'starttls', username: '', from_address: '', recipients: '' })
  const [conditions, setConditions] = useState<AlertCondition[]>([])
  const [quiet, setQuiet] = useState({ enabled: false, start: '22:00', end: '07:00', zone: '', days: [0, 1, 2, 3, 4, 5, 6] as number[], critical_ignores: true })
  const [misc, setMisc] = useState({ instance_label: '', include_link: true, site_address: '', reminder_critical_hours: '1', reminder_warning_hours: '6', max_per_hour: '20', max_per_day: '100' })
  const seeded = useRef(false)

  const seed = (s: AlertSettings) => {
    setWebhookFormat(s.webhook?.format ?? 'generic'); setWebhookUrl(''); setReplacingWebhook(false); setRemoveWebhook(false); setRemoveEmail(false)
    setEmailPassword(''); setReplacingPassword(false)
    setEmail({
      host: s.email?.host ?? '', port: String(s.email?.port ?? 587), security: s.email?.security ?? 'starttls', username: s.email?.username ?? '',
      from_address: s.email?.from_address ?? '', recipients: (s.email?.recipients ?? []).join('\n'),
    })
    setConditions(s.conditions ?? [])
    const q = s.quiet_hours ?? {}
    setQuiet({ enabled: !!q.enabled, start: q.start ?? '22:00', end: q.end ?? '07:00', zone: q.zone ?? '', days: q.days ?? [0, 1, 2, 3, 4, 5, 6], critical_ignores: q.critical_ignores ?? true })
    setMisc({
      instance_label: s.instance_label ?? '', include_link: s.include_link ?? true, site_address: s.site_address ?? '', reminder_critical_hours: String(s.reminder_critical_hours ?? 1),
      reminder_warning_hours: String(s.reminder_warning_hours ?? 6), max_per_hour: String(s.max_per_hour ?? 20), max_per_day: String(s.max_per_day ?? 100),
    })
  }
  useEffect(() => { if (data && !seeded.current) { seeded.current = true; seed(data) } }, [data])

  const recipients = parseRecipients(email.recipients)
  const whole = (v: string, min: number, max: number) => /^\d+$/.test(v) && Number(v) >= min && Number(v) <= max
  const problems: string[] = []
  if (email.host.trim() && recipients.error) problems.push(recipients.error)
  if (!whole(email.port, 1, 65535)) problems.push('The e-mail port is a number from 1 to 65535.')
  if (!whole(misc.max_per_hour, 1, 1000) || !whole(misc.max_per_day, 1, 10000)) problems.push('The message limits are whole numbers.')
  if (!whole(misc.reminder_critical_hours, 1, 168) || !whole(misc.reminder_warning_hours, 1, 168)) problems.push('Reminder hours are whole numbers from 1 to 168.')
  if (misc.site_address.trim() && !/^https:\/\/[^\s/?#@]+(:\d+)?(\/[^\s?#]*)?$/i.test(misc.site_address.trim())) problems.push('The site address must start with https:// and have no sign-in details.')
  if (replacingWebhook && webhookUrl.trim() && !/^https:\/\//i.test(webhookUrl.trim())) problems.push('The webhook address must start with https://.')

  const save = useMutation({
    mutationFn: () => saveAlertSettings({
      webhook_url: removeWebhook ? '' : replacingWebhook && webhookUrl.trim() ? webhookUrl.trim() : null,
      webhook_format: webhookFormat,
      email_password: removeEmail ? '' : replacingPassword && emailPassword ? emailPassword : null,
      settings: {
        email: removeEmail
          ? { host: '', port: Number(email.port), security: email.security as 'starttls' | 'tls', username: '', from_address: '', recipients: [] }
          : { host: email.host.trim(), port: Number(email.port), security: email.security as 'starttls' | 'tls', username: email.username.trim(), from_address: email.from_address.trim(), recipients: recipients.list },
        conditions: conditions.map(c => ({ key: c.key, enabled: c.enabled, threshold: c.threshold ?? null })),
        quiet_hours: quiet,
        instance_label: misc.instance_label.slice(0, 40), include_link: misc.include_link, site_address: misc.site_address.trim(),
        reminder_critical_hours: Number(misc.reminder_critical_hours), reminder_warning_hours: Number(misc.reminder_warning_hours),
        max_per_hour: Number(misc.max_per_hour), max_per_day: Number(misc.max_per_day),
      },
    }),
    onSuccess: resp => {
      if (isStepUpRequired(resp)) {
        beginStepUp(resp.action_id, { kind: 'environment_change', action: resp.action, label: 'Alerting settings', startedAt: Date.now(), reopen: 'alerting' })
        return
      }
      // the stored mail password belongs to the server and account it was entered for: the server removes it when either changes
      const passwordDropped = !!data?.email?.password_set && !resp.email?.password_set && !removeEmail && !(replacingPassword && emailPassword)
      toast({ title: 'Alerting settings saved', description: passwordDropped ? `${COPY.alert_saved} The stored mail password was removed because the mail server or user name changed. Enter it again.` : COPY.alert_saved, variant: 'success' })
      queryClient.setQueryData(['alert_settings'], resp)
      seed(resp)
    },
    onError: (e: Error) => toast({ title: 'Could not save alerting settings', description: e.message, variant: 'error' }),
  })

  if (isLoading) return <div className="py-4 text-xs text-text-faint">Loading…</div>
  if (isError || !data) return <ErrorNotice title="Could not load the alerting settings" error={error} onRetry={() => void refetch()} retrying={isFetching} />

  const anyChannel = !!(data.webhook?.configured || data.email?.configured)
  const setCond = (key: string, patch: Partial<AlertCondition>) => setConditions(list => list.map(c => (c.key === key ? { ...c, ...patch } : c)))

  return (
    <div className="flex max-w-4xl flex-col gap-5">
      <Note tone={anyChannel ? 'info' : 'warn'}>
        {anyChannel
          ? 'Alerts are on. They go to the channels below when a condition opens, as reminders while it stays open, and once when it resolves.'
          : 'Alerting is off until a channel is set up. Nothing is sent anywhere now.'}
        {' '}A server that has stopped cannot send an alert: also point an outside check at its /healthz address.
      </Note>

      <div className="card p-5">
        <h3 className="text-[0.9375rem] font-semibold text-text">Webhook</h3>
        <p className="mb-1 mt-1 max-w-[78ch] text-[0.8125rem] text-text-dim">Posts a short message over HTTPS. The address contains a secret, so it is kept on the server and never shown again.</p>
        <SettingsRow id="wh-address" title="Address" description="Only the host is shown. Replace it to change it.">
          {data.webhook?.configured && !replacingWebhook ? (
            <div className="flex flex-wrap items-center gap-3">
              <span className="font-mono text-sm text-text">{data.webhook.host ?? 'set'}</span>
              {removeWebhook ? (
                <><span className="text-sm text-text-dim">Will be removed when you save.</span><button type="button" className="btn-secondary btn-sm" onClick={() => setRemoveWebhook(false)}>Undo</button></>
              ) : (
                <><button type="button" className="btn-secondary btn-sm" onClick={() => setReplacingWebhook(true)}>Replace</button>
                  <button type="button" className="btn-secondary btn-sm" onClick={() => setRemoveWebhook(true)}>Remove</button></>
              )}
            </div>
          ) : (
            <input id="wh-url" type="password" autoComplete="off" aria-label="Webhook address" aria-describedby="wh-address-desc" placeholder="https://" className="text-input w-full max-w-xl" value={webhookUrl}
              onChange={e => { setReplacingWebhook(true); setWebhookUrl(e.target.value) }} />
          )}
        </SettingsRow>
        <SettingsRow title="Format" htmlFor="wh-format">
          <select id="wh-format" className="text-input w-60" value={webhookFormat} onChange={e => setWebhookFormat(e.target.value)}>
            {FORMATS.map(f => <option key={f.value} value={f.value}>{f.label}</option>)}
          </select>
        </SettingsRow>
        <TestRow channel="webhook" disabled={!data.webhook?.configured} last={data.webhook?.last_result} />
      </div>

      <div className="card p-5">
        <h3 className="text-[0.9375rem] font-semibold text-text">E-mail</h3>
        <p className="mb-1 mt-1 max-w-[78ch] text-[0.8125rem] text-text-dim">Plain-text messages through your mail server (SMTP) with STARTTLS or TLS.</p>
        <SettingsRow title="Mail server" htmlFor="em-host"><input id="em-host" className="text-input w-full max-w-sm" value={email.host} onChange={e => setEmail(v => ({ ...v, host: e.target.value }))} /></SettingsRow>
        <SettingsRow title="Port" htmlFor="em-port"><input id="em-port" inputMode="numeric" className="text-input w-28" value={email.port} onChange={e => setEmail(v => ({ ...v, port: e.target.value }))} /></SettingsRow>
        <SettingsRow title="Security" htmlFor="em-sec">
          <select id="em-sec" className="text-input w-60" value={email.security} onChange={e => setEmail(v => ({ ...v, security: e.target.value }))}>
            <option value="starttls">STARTTLS</option><option value="tls">TLS from the start</option>
          </select>
        </SettingsRow>
        <SettingsRow title="User name" htmlFor="em-user" description="Leave empty if the server needs no sign-in."><input id="em-user" autoComplete="off" className="text-input w-full max-w-sm" value={email.username} onChange={e => setEmail(v => ({ ...v, username: e.target.value }))} /></SettingsRow>
        <SettingsRow id="em-pass" title="Password" description="Kept on the server and never shown again.">
          {data.email?.password_set && !replacingPassword ? (
            <div className="flex items-center gap-3"><span className="text-sm text-text-dim">Set</span><button type="button" className="btn-secondary btn-sm" onClick={() => setReplacingPassword(true)}>Replace</button></div>
          ) : (
            <input type="password" autoComplete="new-password" aria-label="E-mail password" aria-describedby="em-pass-desc" className="text-input w-full max-w-sm" value={emailPassword} onChange={e => { setReplacingPassword(true); setEmailPassword(e.target.value) }} />
          )}
        </SettingsRow>
        <SettingsRow title="From address" htmlFor="em-from"><input id="em-from" className="text-input w-full max-w-sm" value={email.from_address} onChange={e => setEmail(v => ({ ...v, from_address: e.target.value }))} /></SettingsRow>
        <SettingsRow id="em-to" title="Recipients" htmlFor="em-recipients" description={`Up to ${MAX_RECIPIENTS}, one per line.`}>
          <textarea id="em-recipients" aria-describedby="em-to-desc" className="text-input min-h-20 w-full max-w-sm resize-y" value={email.recipients} aria-invalid={!!(email.host && recipients.error)} onChange={e => setEmail(v => ({ ...v, recipients: e.target.value }))} />
          {email.host.trim() && recipients.error && <p role="alert" className="mt-1 text-xs text-loss">{recipients.error}</p>}
        </SettingsRow>
        {(data.email?.configured || data.email?.password_set) && (
          <SettingsRow title="Remove" description="Stops e-mail alerts and removes the stored password. Takes effect when you save.">
            {removeEmail
              ? <div className="flex items-center gap-3"><span className="text-sm text-text-dim">The e-mail channel will be removed when you save.</span><button type="button" className="btn-secondary btn-sm" onClick={() => setRemoveEmail(false)}>Undo</button></div>
              : <button type="button" className="btn-secondary btn-sm" onClick={() => setRemoveEmail(true)}>Remove the e-mail channel</button>}
          </SettingsRow>
        )}
        <TestRow channel="email" disabled={!data.email?.configured} last={data.email?.last_result} />
      </div>

      <div className="card p-5">
        <h3 className="text-[0.9375rem] font-semibold text-text">Conditions</h3>
        <p className="mb-2 mt-1 max-w-[78ch] text-[0.8125rem] text-text-dim">What opens an alert. Each one can be switched off.</p>
        <ul className="m-0 list-none divide-y divide-border-sub p-0">
          {conditions.map(c => (
            <li key={c.key} className="flex flex-wrap items-center gap-x-4 gap-y-2 py-2.5">
              <label className="inline-flex min-w-0 flex-1 cursor-pointer items-center gap-2 text-sm text-text">
                <input type="checkbox" className="accent-accent h-4 w-4 shrink-0" checked={c.enabled} onChange={e => setCond(c.key, { enabled: e.target.checked })} />
                <span className="min-w-0">{c.label}</span>
              </label>
              <Badge tone={SEVERITY_TONE[c.severity]}>{c.severity}</Badge>
              {typeof c.threshold === 'number' && (
                <label className="inline-flex items-center gap-2 text-[0.8125rem] text-text-dim">Threshold
                  <input inputMode="numeric" aria-label={`Threshold for ${c.label}`} className="text-input w-20" value={c.threshold} onChange={e => setCond(c.key, { threshold: Number(e.target.value.replace(/\D/g, '')) || 0 })} />
                </label>
              )}
            </li>
          ))}
        </ul>
      </div>

      <div className="card p-5">
        <h3 className="text-[0.9375rem] font-semibold text-text">Timing and limits</h3>
        <SettingsRow id="qh" title="Quiet hours" description="Warnings are held and sent as one summary when the window ends.">
          <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-text">
            <input type="checkbox" aria-describedby="qh-desc" className="accent-accent h-4 w-4" checked={quiet.enabled} onChange={e => setQuiet(q => ({ ...q, enabled: e.target.checked }))} />Hold alerts during quiet hours
          </label>
          {quiet.enabled && (
            <div className="mt-3 flex flex-col gap-3">
              <div className="flex flex-wrap items-end gap-3">
                <label className="flex flex-col gap-1 text-[0.8125rem] font-semibold text-text">From<input type="time" className="text-input font-normal" value={quiet.start} onChange={e => setQuiet(q => ({ ...q, start: e.target.value }))} /></label>
                <label className="flex flex-col gap-1 text-[0.8125rem] font-semibold text-text">Until<input type="time" className="text-input font-normal" value={quiet.end} onChange={e => setQuiet(q => ({ ...q, end: e.target.value }))} /></label>
                <label className="flex flex-col gap-1 text-[0.8125rem] font-semibold text-text">Time zone (empty is the server's)<input className="text-input w-52 font-normal" value={quiet.zone} placeholder="e.g. Europe/London" onChange={e => setQuiet(q => ({ ...q, zone: e.target.value }))} /></label>
              </div>
              <fieldset className="flex flex-wrap gap-x-4 gap-y-1 border-0 p-0">
                <legend className="mb-1 text-[0.8125rem] font-semibold text-text">Days</legend>
                {WEEKDAYS.map((d, i) => (
                  <label key={d} className="inline-flex cursor-pointer items-center gap-1.5 text-sm text-text">
                    <input type="checkbox" className="accent-accent h-4 w-4" checked={quiet.days.includes(i)} onChange={e => setQuiet(q => ({ ...q, days: e.target.checked ? [...q.days, i].sort() : q.days.filter(x => x !== i) }))} />{d}
                  </label>
                ))}
              </fieldset>
              <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-text">
                <input type="checkbox" className="accent-accent h-4 w-4" checked={quiet.critical_ignores} onChange={e => setQuiet(q => ({ ...q, critical_ignores: e.target.checked }))} />Critical alerts ignore quiet hours
              </label>
            </div>
          )}
        </SettingsRow>
        <SettingsRow title="Reminders" description="How often a still-open alert is repeated, in hours.">
          <div className="flex flex-wrap gap-4">
            <label className="flex flex-col gap-1 text-[0.8125rem] font-semibold text-text">Critical<input inputMode="numeric" className="text-input w-24 font-normal" value={misc.reminder_critical_hours} onChange={e => setMisc(m => ({ ...m, reminder_critical_hours: e.target.value }))} /></label>
            <label className="flex flex-col gap-1 text-[0.8125rem] font-semibold text-text">Warning<input inputMode="numeric" className="text-input w-24 font-normal" value={misc.reminder_warning_hours} onChange={e => setMisc(m => ({ ...m, reminder_warning_hours: e.target.value }))} /></label>
          </div>
        </SettingsRow>
        <SettingsRow title="Message limits" description="Most messages in an hour and in a day, across all channels. Past the limit one message says so and the rest are counted, not sent.">
          <div className="flex flex-wrap gap-4">
            <label className="flex flex-col gap-1 text-[0.8125rem] font-semibold text-text">Per hour<input inputMode="numeric" className="text-input w-24 font-normal" value={misc.max_per_hour} onChange={e => setMisc(m => ({ ...m, max_per_hour: e.target.value }))} /></label>
            <label className="flex flex-col gap-1 text-[0.8125rem] font-semibold text-text">Per day<input inputMode="numeric" className="text-input w-24 font-normal" value={misc.max_per_day} onChange={e => setMisc(m => ({ ...m, max_per_day: e.target.value }))} /></label>
          </div>
        </SettingsRow>
        <SettingsRow title="Instance label" htmlFor="al-label" description="Helps you tell two servers apart. It is sent to the alert destination, so don't put anything private in it. Up to 40 characters.">
          <input id="al-label" maxLength={40} className="text-input w-full max-w-sm" value={misc.instance_label} onChange={e => setMisc(m => ({ ...m, instance_label: e.target.value }))} />
        </SettingsRow>
        <SettingsRow id="al-link" title="Link to System health" description={data.site_address_set ? 'The message includes a link to the System health page, built from the site address.' : 'No site address is set, so no link can be built yet. Enter it below.'}>
          <label className="inline-flex cursor-pointer items-center gap-2 text-sm text-text">
            <input type="checkbox" aria-describedby="al-link-desc" className="accent-accent h-4 w-4" checked={misc.include_link} onChange={e => setMisc(m => ({ ...m, include_link: e.target.checked }))} />Include a link
          </label>
        </SettingsRow>
        <SettingsRow title="Site address" htmlFor="al-site" description="The address people use to open this server, for example https://ocw.example.com. It is only used to build the link in a message. It must be an https address with no sign-in details. Leave it empty for no link.">
          <input id="al-site" type="url" inputMode="url" autoComplete="off" spellCheck={false} placeholder="https://ocw.example.com" className="text-input w-full max-w-md" value={misc.site_address} onChange={e => setMisc(m => ({ ...m, site_address: e.target.value }))} />
        </SettingsRow>
        {problems.length > 0 && <ul role="alert" className="mb-0 mt-3 list-disc pl-5 text-xs text-loss">{problems.map(p => <li key={p}>{p}</li>)}</ul>}
        <SaveBar saving={save.isPending} saveDisabled={problems.length > 0} onSave={() => save.mutate()} onDiscard={() => seed(data)} />
      </div>
    </div>
  )
}

/** "Send a test" for one channel: shows the result in words and keeps the button off for 30 seconds (the server's own limit). The server's reply body is never shown. */
function TestRow({ channel, disabled, last }: { channel: 'webhook' | 'email'; disabled: boolean; last?: string | null }) {
  const [result, setResult] = useState<AlertTestResult | null>(null)
  const [cooling, setCooling] = useState(false)
  const test = useMutation({
    mutationFn: () => testAlertChannel({ channel }),
    onSuccess: r => setResult(r),
    onError: (e: Error) => setResult({ ok: false, message: e.message }),
    onSettled: () => { setCooling(true); setTimeout(() => setCooling(false), TEST_COOLDOWN_MS) },
  })
  return (
    <SettingsRow title="Test" description={disabled ? 'Save a destination first, then send a test to check it arrives.' : 'Sends one short test message. Nothing is wrong.'}>
      <div className="flex flex-wrap items-center gap-3">
        <button type="button" className="btn-secondary" disabled={disabled || test.isPending || cooling} onClick={() => test.mutate()}>{test.isPending ? 'Sending…' : 'Send a test'}</button>
        <span role="status" className={`text-[0.8125rem] ${result ? (result.ok ? 'text-win' : 'text-loss') : 'text-text-dim'}`}>
          {result ? (result.ok ? COPY.alert_test_delivered : result.message) : last ?? ''}
        </span>
      </div>
    </SettingsRow>
  )
}
