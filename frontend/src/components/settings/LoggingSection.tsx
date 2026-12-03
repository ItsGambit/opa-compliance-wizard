import { useEffect, useRef, useState } from 'react'
import { useMutation, useQueryClient } from '@tanstack/react-query'
import { isStepUpRequired } from '../../api/client'
import { saveLogSettings } from '../../api/observability'
import { useLogSettings } from '../../api/hooks'
import { toast } from '../../hooks/useToast'
import { COPY, type LogSettings } from '../../types/observability'
import { formatDateTimeZone } from '../../utils/format'
import { beginStepUp } from '../../utils/stepUp'
import { ErrorNotice } from '../ErrorNotice'
import { Note } from '../ui/Note'
import { SettingsRow } from '../ui/SettingsRow'
import { SaveBar } from './SaveBar'

/** The ranges the server accepts (spec 6.2 and 10.3). */
export const LOG_LIMITS = {
  rotate_mb: { min: 1, max: 100, label: 'Rotate at (MB)' },
  keep_total_mb: { min: 20, max: 2048, label: 'Keep at most (MB in total)' },
  keep_days: { min: 1, max: 365, label: 'Keep for (days)' },
  activity_keep_days: { min: 1, max: 3650, label: 'Activity: keep for (days)' },
  activity_keep_mb: { min: 1, max: 200, label: 'Activity: keep at most (MB)' },
} as const
type NumKey = keyof typeof LOG_LIMITS

const DEFAULTS: Required<Pick<LogSettings, NumKey | 'level' | 'request_lines'>> = {
  rotate_mb: 10, keep_total_mb: 100, keep_days: 30, level: 'INFO', request_lines: 'all', activity_keep_days: 400, activity_keep_mb: 20,
}

/** An error text for a number field, or null when it is in range. */
export function limitError(key: NumKey, value: string): string | null {
  const { min, max } = LOG_LIMITS[key]
  const n = Number(value)
  if (value.trim() === '' || !Number.isInteger(n) || n < min || n > max) return `Enter a whole number from ${min} to ${max}.`
  return null
}

/** Settings > Logging (spec 6.2): how long the application log is kept, how big it may grow, and how detailed it is. Behind the Settings
 * unlock; every save asks for a fresh MFA approval in hosted mode and is written to the Audit Log. Reading the log itself is not here:
 * it is the Logs page. */
export function LoggingSection() {
  const { data, isLoading, isError, error, refetch, isFetching } = useLogSettings()
  const queryClient = useQueryClient()
  const [values, setValues] = useState<Record<NumKey, string>>({ rotate_mb: '', keep_total_mb: '', keep_days: '', activity_keep_days: '', activity_keep_mb: '' })
  const [level, setLevel] = useState<'INFO' | 'DEBUG'>('INFO')
  const [requestLines, setRequestLines] = useState<'all' | 'errors_and_slow'>('all')
  const [touched, setTouched] = useState(false)
  const seeded = useRef(false)
  const seed = (s: LogSettings) => {
    setValues({
      rotate_mb: String(s.rotate_mb ?? DEFAULTS.rotate_mb), keep_total_mb: String(s.keep_total_mb ?? DEFAULTS.keep_total_mb), keep_days: String(s.keep_days ?? DEFAULTS.keep_days),
      activity_keep_days: String(s.activity_keep_days ?? DEFAULTS.activity_keep_days), activity_keep_mb: String(s.activity_keep_mb ?? DEFAULTS.activity_keep_mb),
    })
    setLevel(s.level ?? 'INFO')
    setRequestLines(s.request_lines ?? 'all')
    setTouched(false)
  }
  useEffect(() => { if (data && !seeded.current) { seeded.current = true; seed(data) } }, [data])

  const errors = Object.fromEntries((Object.keys(LOG_LIMITS) as NumKey[]).map(k => [k, touched ? limitError(k, values[k]) : null])) as Record<NumKey, string | null>
  const invalid = (Object.keys(LOG_LIMITS) as NumKey[]).some(k => limitError(k, values[k]))

  const save = useMutation({
    mutationFn: () => saveLogSettings({
      rotate_mb: Number(values.rotate_mb), keep_total_mb: Number(values.keep_total_mb), keep_days: Number(values.keep_days),
      activity_keep_days: Number(values.activity_keep_days), activity_keep_mb: Number(values.activity_keep_mb), level, request_lines: requestLines,
    }),
    onSuccess: resp => {
      if (isStepUpRequired(resp)) {
        beginStepUp(resp.action_id, { kind: 'environment_change', action: resp.action, label: 'Logging settings', startedAt: Date.now(), reopen: 'logging' })
        return
      }
      toast({ title: 'Logging settings saved', variant: 'success' })
      queryClient.setQueryData(['log_settings'], resp)
      seed(resp)
    },
    onError: (e: Error) => toast({ title: 'Could not save logging settings', description: e.message, variant: 'error' }),
  })

  if (isLoading) return <div className="py-4 text-xs text-text-faint">Loading…</div>
  if (isError || !data) return <ErrorNotice title="Could not load the logging settings" error={error} onRetry={() => void refetch()} retrying={isFetching} />

  const numberRow = (key: NumKey, help: string) => (
    <SettingsRow title={LOG_LIMITS[key].label} htmlFor={`log-${key}`} description={help} id={`log-row-${key}`}>
      <input id={`log-${key}`} inputMode="numeric" className="text-input w-32" value={values[key]} aria-invalid={!!errors[key]} aria-describedby={`log-row-${key}-desc${errors[key] ? ` log-${key}-err` : ''}`}
        onChange={e => { setTouched(true); setValues(v => ({ ...v, [key]: e.target.value })) }} />
      {errors[key] && <p id={`log-${key}-err`} role="alert" className="mt-1 text-xs text-loss">{errors[key]}</p>}
    </SettingsRow>
  )

  return (
    <div className="card p-5">
      <p className="mb-2 max-w-[78ch] text-[0.8125rem] text-text-dim">
        The server keeps a log of what it does, in a folder next to its data. Whichever limit is reached first deletes the oldest file. It holds no passwords, tokens, e-mail addresses or server addresses.
        Read it on the <a href="#/logs" className="text-accent-text underline">Logs</a> page.
      </p>
      {numberRow('rotate_mb', 'A log file this big is closed and compressed, and a new one starts. 1 to 100.')}
      {numberRow('keep_total_mb', 'All log files together. When this is reached the oldest are deleted. 20 to 2,048.')}
      {numberRow('keep_days', 'Files older than this are deleted. 1 to 365.')}
      <SettingsRow id="log-level" title="Level" htmlFor="log-level-select" description="Info records requests, jobs and problems. Debug adds detail and switches itself back to Info after 1 hour.">
        <select id="log-level-select" aria-describedby="log-level-desc" className="text-input w-40" value={level} onChange={e => { setTouched(true); setLevel(e.target.value as 'INFO' | 'DEBUG') }}>
          <option value="INFO">Info</option>
          <option value="DEBUG">Debug (1 hour)</option>
        </select>
        {data.debug_until && <p role="status" className="mt-1.5 text-[0.8125rem] text-text">{COPY.debug_on.replace('{time}', formatDateTimeZone(data.debug_until))}</p>}
      </SettingsRow>
      <SettingsRow id="log-requests" title="Request lines" htmlFor="log-requests-select" description="One line for every request, or only the failed and slow ones (over 2 seconds). A quieter log keeps files smaller.">
        <select id="log-requests-select" aria-describedby="log-requests-desc" className="text-input w-64" value={requestLines} onChange={e => { setTouched(true); setRequestLines(e.target.value as 'all' | 'errors_and_slow') }}>
          <option value="all">All requests</option>
          <option value="errors_and_slow">Failed and slow requests only</option>
        </select>
      </SettingsRow>
      <h3 className="mt-5 text-sm font-semibold text-text">Activity timeline</h3>
      {numberRow('activity_keep_days', 'How long the Activity page remembers what the server did. 400 by default.')}
      {numberRow('activity_keep_mb', 'The most disk the Activity file may use. 20 by default.')}
      <div className="mt-3"><Note tone="info">If the disk has under 1 GB free, the server stops writing Info lines and keeps warnings and errors, whatever these settings say.</Note></div>
      <SaveBar saving={save.isPending} saveDisabled={invalid} onSave={() => save.mutate()} onDiscard={() => seed(data)} />
    </div>
  )
}
