import { useEffect, useMemo, useRef, useState, type ReactNode } from 'react'
import * as AlertDialog from '@radix-ui/react-alert-dialog'
import { useMutation, useQuery, useQueryClient } from '@tanstack/react-query'
import { Clock } from 'lucide-react'
import { isStepUpRequired } from '../../api/client'
import { confirmKeyCheck, fetchBackups, recordBackupCheck, requestKeyCheck, saveBackupChange } from '../../api/backups'
import { toast } from '../../hooks/useToast'
import { actorText, BACKUP_FIXED_LINE, checkPastedKey, docsUrl, LABEL_RE, type BackupChange, type BackupEntry, type BackupKey, type BackupsView } from '../../types/backups'
import { formatDateOnly, formatDateTimeZone } from '../../utils/format'
import { beginStepUp } from '../../utils/stepUp'
import { ErrorNotice } from '../ErrorNotice'
import { CopyBlock, TextWithCommands } from '../ui/CopyBlock'
import { Note } from '../ui/Note'

const SIZE_UNITS = ['bytes', 'KB', 'MB', 'GB', 'TB']
export function sizeText(n: number): string {
  let v = n
  let i = 0
  while (v >= 1000 && i < SIZE_UNITS.length - 1) { v /= 1000; i += 1 }
  return i === 0 ? `${v} bytes` : `${v.toFixed(1)} ${SIZE_UNITS[i]}`
}

/** Single quotes around a value for a shell, the way the page shows commands. */
export function shellQuote(v: string): string { return `'${v.replace(/'/g, `'\\''`)}'` }

async function sha256Hex(text: string): Promise<string | null> {
  try {
    const buf = await crypto.subtle.digest('SHA-256', new TextEncoder().encode(text))
    return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, '0')).join('')
  } catch { return null }
}

/** "02:00 UTC (6:00 PM PST)": a UTC time of day with the reader's local time beside it (R3 design M3). */
function utcWithLocal(hhmm: string): string {
  const [h, m] = hhmm.split(':').map(Number)
  const now = new Date()
  const d = new Date(Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate(), h || 0, m || 0))
  const local = d.toLocaleTimeString(undefined, { hour: 'numeric', minute: '2-digit', timeZoneName: 'short' })
  return `${hhmm} UTC (${local})`
}

function endSentence(t: string): string { return /[.!?]$/.test(t.trim()) ? t.trim() : `${t.trim()}.` }

function daysAgo(iso: string): number { return Math.max(0, Math.floor((Date.now() - new Date(iso).getTime()) / 86400000)) }

function groups4(hex: string): string { return hex.replace(/(.{4})(?=.)/g, '$1 ') }

const KEY_STATE_WORD = { waiting: 'Waiting for its check', checked: 'Checked', not_usable: 'Not usable' } as const

function download(name: string, b64: string) {
  const bin = atob(b64)
  const bytes = new Uint8Array(bin.length)
  for (let i = 0; i < bin.length; i += 1) bytes[i] = bin.charCodeAt(i)
  const url = URL.createObjectURL(new Blob([bytes], { type: 'application/octet-stream' }))
  const a = document.createElement('a')
  a.href = url
  a.download = name
  document.body.appendChild(a)
  a.click()
  a.remove()
  URL.revokeObjectURL(url)
}

function KeyRow({ k, onChanged, onlyChecked }: { k: BackupKey; onChanged: () => void; onlyChecked: boolean }) {
  const [code, setCode] = useState('')
  const [removing, setRemoving] = useState(false)
  const [problem, setProblem] = useState<string | null>(null)
  const challenge = useMutation({
    mutationFn: () => requestKeyCheck(k.fingerprint),
    onSuccess: r => { download(r.file_name, r.data_base64); setProblem(null); onChanged() },
    onError: (e: Error) => setProblem(e.message),
  })
  const confirm = useMutation({
    mutationFn: () => confirmKeyCheck(k.fingerprint, code),
    onSuccess: r => { setCode(''); setProblem(null); toast({ title: r.message, variant: 'success' }); onChanged() },
    onError: (e: Error) => { setProblem(e.message); onChanged() },
  })
  const idBase = `bk-${k.fingerprint.slice(0, 8)}`
  const short = k.fingerprint.slice(0, 8)
  return (
    <li className="border-t border-border-sub py-4 first:border-t-0">
      <div className="flex flex-wrap items-baseline justify-between gap-2">
        <h4 className="text-sm font-semibold text-text">{k.label}</h4>
        <span className={`inline-flex items-center gap-1 text-[0.8125rem] font-semibold ${k.state === 'not_usable' ? 'text-loss' : 'text-text'}`}>
          {k.state === 'waiting' && <Clock size={13} aria-hidden="true" />}{KEY_STATE_WORD[k.state]}{k.state === 'checked' && k.checked_at ? ` on ${formatDateOnly(k.checked_at)}` : ''}
        </span>
      </div>
      <p className="mb-0 mt-1 break-all font-mono text-xs text-text-dim"><span className="sr-only">Fingerprint of {k.label}: </span>{groups4(k.fingerprint)}</p>
      <p className="mb-0 mt-1 text-[0.8125rem] text-text-dim">
        Added on the server by {actorText(k.added_by)}{k.added_at ? ` on ${formatDateOnly(k.added_at)}` : ''}.
        {' '}{k.real_check ? `Last full read check: ${formatDateOnly(k.real_check.at)} (as stated by ${k.real_check.stated_by ?? 'an administrator'}).` : 'No full read check recorded for this key.'}
      </p>
      {k.state === 'not_usable' && <p className="mb-0 mt-1 text-[0.8125rem] text-text">{endSentence(k.unusable_reason ?? 'Not a valid post-quantum key')} Remove it on the server; backups never use it.</p>}
      {k.state === 'waiting' && (
        <div className="mt-3 max-w-[70ch] rounded-[var(--radius-sm)] border border-border-input p-3">
          <p className="m-0 text-[0.8125rem] text-text">Download the check file, open it on your own computer with the private key for {k.label}, and type the code it shows.</p>
          <div className="mt-2 flex flex-wrap items-center gap-2">
            <button type="button" className="btn-secondary btn-sm max-sm:min-h-11" disabled={challenge.isPending} onClick={() => challenge.mutate()}>Download check file</button>
            <code className="text-xs text-text-dim">{`ocw-key-check-${short}.age`}</code>
          </div>
          <CopyBlock label="Command to open the check file" text={`age -d -i backup-key.txt ocw-key-check-${short}.age`} />
          <form className="mt-3 flex flex-wrap items-end gap-2" noValidate onSubmit={e => { e.preventDefault(); if (code.trim()) confirm.mutate() }}>
            <div>
              <label htmlFor={`${idBase}-code`} className="block text-sm font-semibold text-text">Code</label>
              <input id={`${idBase}-code`} className="text-input w-40 font-mono" value={code} placeholder="XXXXX-XXXXX" autoComplete="off" spellCheck={false}
                aria-invalid={!!problem} aria-describedby={problem ? `${idBase}-problem` : undefined} onChange={e => setCode(e.target.value)} />
            </div>
            <button type="submit" className="btn-primary max-sm:min-h-11" aria-disabled={confirm.isPending || !code.trim()} aria-describedby={code.trim() ? undefined : `${idBase}-why`} onClick={e => { if (confirm.isPending || !code.trim()) e.preventDefault() }}>Confirm key</button>
            {!code.trim() && <span id={`${idBase}-why`} className="sr-only">Type the code first.</span>}
          </form>
          <p id={`${idBase}-problem`} aria-live="polite" className="mb-0 mt-2 text-[0.8125rem] text-loss empty:hidden">{problem}</p>
        </div>
      )}
      <div className="mt-3">
        <button type="button" className="btn-secondary btn-sm max-sm:min-h-11" onClick={() => setRemoving(true)}>Remove…</button>
      </div>
      <AlertDialog.Root open={removing} onOpenChange={setRemoving}>
        <AlertDialog.Portal>
          <AlertDialog.Overlay className="fixed inset-0 z-[60] bg-black/60" />
          <AlertDialog.Content className="card fixed left-1/2 top-1/2 z-[61] w-[calc(100vw-2rem)] -translate-x-1/2 -translate-y-1/2 p-5 sm:w-[34rem]">
            <AlertDialog.Title className="text-sm font-semibold text-text">Remove {k.label} on the server</AlertDialog.Title>
            <AlertDialog.Description className="mt-2 text-xs leading-relaxed text-text-dim">
              Run this on the server. Backups made from then on won't open with this key. Older backups still do. Don't destroy the private key while you keep backups that need it.
              {onlyChecked && <> This is the last checked key and backups are scheduled, so the server refuses: add and check another key first, or add <code>--stop-backups</code> to turn backups off.</>}
            </AlertDialog.Description>
            <CopyBlock label="Command to remove this key" text={`sudo ocw-updater backup-key remove ${k.fingerprint}`} />
            <div className="mt-4 flex justify-end"><AlertDialog.Cancel asChild><button type="button" className="btn-secondary max-sm:min-h-11">Close</button></AlertDialog.Cancel></div>
          </AlertDialog.Content>
        </AlertDialog.Portal>
      </AlertDialog.Root>
    </li>
  )
}

/** R3 design H1: a label stacked above its control at every width. SettingsRow switches to two columns on the VIEWPORT width (760 px), but this section
 * is only about 330 px wide at 900 px (the sidebar and the settings list take the rest), so the control got 20 px. */
function StackedField({ title, description, htmlFor, children }: { title: string; description?: ReactNode; htmlFor: string; children: ReactNode }) {
  return (
    <div className="border-b border-border-sub py-4 last:border-b-0">
      <label htmlFor={htmlFor} className="block text-sm font-semibold text-text">{title}</label>
      {description && <p className="mb-0 mt-1 text-[0.8125rem] leading-snug text-text-dim">{description}</p>}
      <div className="mt-2 min-w-0">{children}</div>
    </div>
  )
}

function CommandBuilder({ view }: { view: BackupsView }) {
  const [pub, setPub] = useState('')
  const [label, setLabel] = useState('')
  const [fp, setFp] = useState<string | null>(null)
  const pubProblem = checkPastedKey(pub, view.keys.length, view.max_keys)
  const labelProblem = label && !LABEL_RE.test(label) ? 'Use 1 to 60 characters: letters, digits, spaces and - _ . , ( )' : null
  const ready = !!pub.trim() && !pubProblem && !!label.trim() && !labelProblem
  useEffect(() => {
    let live = true
    if (ready) void sha256Hex(pub.trim()).then(h => { if (live) setFp(h) })
    else setFp(null)
    return () => { live = false }
  }, [pub, ready])
  const trimmed = pub.trim()
  return (
    <details className="card p-5" open={(view.keys.length === 0 && view.blocked?.reason !== 'key_file') || undefined}>
      <summary className="cursor-pointer text-[0.9375rem] font-semibold text-text max-sm:py-3">Add a backup key</summary>
      {view.updater !== 'ready' && (
        <div className="mt-3"><Note tone="info">
          {view.updater === 'old'
            ? <>This server's updater can't manage backup keys yet. Run this on the server to refresh it, then come back here:<CopyBlock label="Command that refreshes the updater" text={view.refresh_command} /></>
            : "This server has no updater, so backup keys can't be managed on it."}
        </Note></div>
      )}
      {view.updater === 'ready' && (<>
      <p className="mb-0 mt-1 max-w-[78ch] text-[0.8125rem] text-text-dim">
        On your own computer, make the key with age 1.4 or newer: <code>age-keygen -o backup-key.txt</code> (with age 1.3, add <code>-pq</code>; rage 0.13 or newer also works).
        Print its public half with <code>age-keygen -y backup-key.txt</code> and paste it here. Nothing you type here is saved.
      </p>
      <StackedField title="Public key (starts with age1pq1)" htmlFor="bk-pub" description="Paste the whole line. It is about 1,960 characters long.">
        <textarea id="bk-pub" rows={4} className="text-input w-full max-w-xl font-mono text-xs" value={pub} spellCheck={false} autoComplete="off" aria-describedby="bk-pub-problem" onChange={e => setPub(e.target.value)} />
        <p id="bk-pub-problem" aria-live="polite" className={`mt-1 text-[0.8125rem] ${pubProblem ? 'text-loss' : 'text-text-faint'}`}>{pubProblem ?? (trimmed ? `${trimmed.length} characters.` : '')}</p>
      </StackedField>
      <StackedField title="Label" htmlFor="bk-label" description="For example, Security team cabinet. Labels stay on the server and this page; they never go into alerts or backups.">
        <input id="bk-label" className="text-input w-full max-w-xl" value={label} maxLength={80} aria-describedby="bk-label-problem" onChange={e => setLabel(e.target.value)} />
        <p id="bk-label-problem" aria-live="polite" className={`mt-1 text-[0.8125rem] ${labelProblem ? 'text-loss' : 'text-text-faint'} empty:hidden`}>{labelProblem ?? (trimmed && !pubProblem && !label.trim() ? 'Add a label to build the command.' : '')}</p>
      </StackedField>
      {ready && (
        <div className="mt-2 max-w-[78ch]">
          <p className="m-0 text-sm font-semibold text-text">Recommended: copy the public half to the server as <code>key.pub</code>, then run</p>
          <CopyBlock label="Command that reads the key from a file" text={`sudo ocw-updater backup-key add --file key.pub --label ${shellQuote(label.trim())}`} />
          <details className="mt-3">
            <summary className="cursor-pointer text-sm text-text max-sm:py-3">Or paste the key in the command</summary>
            <CopyBlock breakAll label="Command that takes the key in the command line" text={`sudo ocw-updater backup-key add ${shellQuote(trimmed)} --label ${shellQuote(label.trim())}`} />
          </details>
          <p className="mb-0 mt-3 text-[0.8125rem] text-text-dim">
            The server shows the key's fingerprint and asks you to type ADD. Compare it with the one you work out on the computer that holds the private key:
          </p>
          <CopyBlock label="Command that prints the fingerprint on your own computer" text="age-keygen -y backup-key.txt | tr -d '\n' | sha256sum" />
          <p className="mb-0 mt-1 text-xs text-text-faint">On macOS use <code>shasum -a 256</code> in place of <code>sha256sum</code>.</p>
          {fp && <p className="mb-0 mt-2 break-all font-mono text-xs text-text-dim">This page worked out: {groups4(fp)}</p>}
          <p className="mb-0 mt-2 text-[0.8125rem] text-text-dim">The key then appears above as <strong className="text-text">Waiting for its check</strong>.</p>
        </div>
      )}
      </>)}
    </details>
  )
}

function BackupRow({ e, keys }: { e: BackupEntry; keys: BackupKey[] }) {
  const [deleting, setDeleting] = useState(false)
  const names = e.fingerprints.map(f => keys.find(k => k.fingerprint === f)?.label ?? `${f.slice(0, 8)}…`)
  return (
    <tr className="border-t border-border-sub align-top">
      <td className="px-2 py-2.5 text-[0.8125rem]"><time dateTime={e.created}>{formatDateTimeZone(e.created)}</time></td>
      <td className="px-2 py-2.5 text-[0.8125rem] whitespace-nowrap">{sizeText(e.bytes)}</td>
      <td className="px-2 py-2.5 text-[0.8125rem]"><span className="break-all font-mono text-xs">{e.sha256}</span></td>
      <td className="px-2 py-2.5 text-[0.8125rem]">{e.fingerprints.length}<span className="block text-xs text-text-dim">{names.join(', ')}</span></td>
      <td className="px-2 py-2.5 text-[0.8125rem]">{e.on_server === false ? 'Not on this server' : e.readback_ok ? 'Written, then read back from disk' : 'Read-back failed'}</td>
      <td className="px-2 py-2.5 text-[0.8125rem]">
        <button type="button" className="btn-secondary btn-sm max-sm:min-h-11" onClick={() => setDeleting(true)} aria-label={`Delete ${e.name}…`}>Delete…</button>
        <AlertDialog.Root open={deleting} onOpenChange={setDeleting}>
          <AlertDialog.Portal>
            <AlertDialog.Overlay className="fixed inset-0 z-[60] bg-black/60" />
            <AlertDialog.Content className="card fixed left-1/2 top-1/2 z-[61] w-[calc(100vw-2rem)] -translate-x-1/2 -translate-y-1/2 p-5 sm:w-[34rem]">
              <AlertDialog.Title className="text-sm font-semibold text-text">Delete this backup on the server</AlertDialog.Title>
              <AlertDialog.Description className="mt-2 text-xs leading-relaxed text-text-dim">Backups are deleted on the server, not from this page. Copies outside this server are not touched.</AlertDialog.Description>
              <CopyBlock label="Command to delete this backup" text={`sudo ocw-updater backup delete ${e.name}`} />
              <div className="mt-4 flex justify-end"><AlertDialog.Cancel asChild><button type="button" className="btn-secondary max-sm:min-h-11">Close</button></AlertDialog.Cancel></div>
            </AlertDialog.Content>
          </AlertDialog.Portal>
        </AlertDialog.Root>
      </td>
    </tr>
  )
}

function BackupCard({ e }: { e: BackupEntry }) {
  const [deleting, setDeleting] = useState(false)
  return (
    <li className="border-t border-border-sub py-3 first:border-t-0">
      <p className="m-0 text-sm font-semibold text-text"><time dateTime={e.created}>{formatDateTimeZone(e.created)}</time>, {sizeText(e.bytes)}</p>
      <p className="mb-0 mt-1 break-all font-mono text-xs text-text-dim"><span className="sr-only">sha256: </span>{e.sha256}</p>
      <p className="mb-0 mt-1 text-[0.8125rem] text-text-dim">Encrypted to {e.fingerprints.length} {e.fingerprints.length === 1 ? 'key' : 'keys'}. {e.on_server === false ? 'Not on this server.' : e.readback_ok ? 'Written, then read back from disk.' : 'Read-back failed.'}</p>
      <button type="button" className="btn-secondary btn-sm mt-2 max-sm:min-h-11" onClick={() => setDeleting(true)} aria-label={`Delete ${e.name}…`}>Delete…</button>
      <AlertDialog.Root open={deleting} onOpenChange={setDeleting}>
        <AlertDialog.Portal>
          <AlertDialog.Overlay className="fixed inset-0 z-[60] bg-black/60" />
          <AlertDialog.Content className="card fixed left-1/2 top-1/2 z-[61] w-[calc(100vw-2rem)] -translate-x-1/2 -translate-y-1/2 p-5">
            <AlertDialog.Title className="text-sm font-semibold text-text">Delete this backup on the server</AlertDialog.Title>
            <AlertDialog.Description className="mt-2 text-xs leading-relaxed text-text-dim">Backups are deleted on the server, not from this page. Copies outside this server are not touched.</AlertDialog.Description>
            <CopyBlock label="Command to delete this backup" text={`sudo ocw-updater backup delete ${e.name}`} />
            <div className="mt-4 flex justify-end"><AlertDialog.Cancel asChild><button type="button" className="btn-secondary max-sm:min-h-11">Close</button></AlertDialog.Cancel></div>
          </AlertDialog.Content>
        </AlertDialog.Portal>
      </AlertDialog.Root>
    </li>
  )
}

function RealCheck({ view, onChanged }: { view: BackupsView; onChanged: () => void }) {
  const checkedKeys = view.keys.filter(k => k.state === 'checked')
  const [name, setName] = useState('')
  const [fingerprint, setFingerprint] = useState('')
  const [variant, setVariant] = useState<'full' | 'quick'>('full')
  const [code, setCode] = useState('')
  const [problem, setProblem] = useState<string | null>(null)
  const chosenName = name || view.backups[0]?.name || ''
  const chosenKey = fingerprint || checkedKeys[0]?.fingerprint || ''
  const rec = useMutation({
    mutationFn: () => recordBackupCheck({ name: chosenName, fingerprint: chosenKey, code, variant }),
    onSuccess: r => { setCode(''); setProblem(null); toast({ title: r.message, variant: 'success' }); onChanged() },
    onError: (e: Error) => { setProblem(e.message); onChanged() },
  })
  if (view.backups.length === 0 || checkedKeys.length === 0) return null
  return (
    <div className="card p-5">
      <h3 className="text-[0.9375rem] font-semibold text-text">Check that a real backup opens</h3>
      {view.real_check_due && <div className="mt-2"><Note tone="warn">No one has opened a whole recent backup to check it for 180 days.</Note></div>}
      <p className="mb-0 mt-1 max-w-[78ch] text-[0.8125rem] text-text-dim">
        Take the latest backup from your off-site copy, open the whole file on your own computer with your key, and type the check code it shows. Reading the whole file means age checks every part of it.
      </p>
      <CopyBlock label="Command for Linux" text={`age -d -i backup-key.txt <file> | tar -xzOf - backup-check.json`} />
      <CopyBlock label="Command for macOS" text={`age -d -i backup-key.txt <file> | bsdtar -xOf - backup-check.json`} />
      <details className="mt-3 max-w-[78ch]">
        <summary className="cursor-pointer text-sm font-semibold text-text max-sm:py-3">Quick check (reads only the start)</summary>
        <CopyBlock label="Quick check command" text="age -d -i backup-key.txt <file> | tar -xzO --occurrence=1 backup-check.json" />
        <p className="mb-0 mt-2 text-[0.8125rem] text-text-dim">This shows your key opens the file, not that the whole file is intact. It doesn't reset the 180-day reminder.</p>
      </details>
      <form className="mt-4 grid max-w-xl gap-3" noValidate onSubmit={e => { e.preventDefault(); if (code.trim() && chosenName && chosenKey) rec.mutate() }}>
        <div>
          <label htmlFor="rc-backup" className="block text-sm font-semibold text-text">Backup</label>
          <select id="rc-backup" className="text-input w-full" value={chosenName} onChange={e => setName(e.target.value)}>
            {view.backups.slice(0, 20).map(b => <option key={b.name} value={b.name}>{formatDateTimeZone(b.created)} ({sizeText(b.bytes)})</option>)}
          </select>
        </div>
        <div>
          <label htmlFor="rc-key" className="block text-sm font-semibold text-text">Key you used</label>
          <select id="rc-key" className="text-input w-full" value={chosenKey} onChange={e => setFingerprint(e.target.value)}>
            {checkedKeys.map(k => <option key={k.fingerprint} value={k.fingerprint}>{k.label}</option>)}
          </select>
        </div>
        <fieldset className="border-0 p-0">
          <legend className="text-sm font-semibold text-text">How you read it</legend>
          <label className="mt-1 flex items-center gap-2 text-sm text-text max-sm:min-h-11"><input type="radio" name="rc-variant" checked={variant === 'full'} onChange={() => setVariant('full')} /> Full: the whole file</label>
          <label className="flex items-center gap-2 text-sm text-text max-sm:min-h-11"><input type="radio" name="rc-variant" checked={variant === 'quick'} onChange={() => setVariant('quick')} /> Quick: the start only</label>
        </fieldset>
        <div>
          <label htmlFor="rc-code" className="block text-sm font-semibold text-text">Code</label>
          <input id="rc-code" className="text-input w-40 font-mono" value={code} placeholder="XXXXX-XXXXX" autoComplete="off" spellCheck={false} aria-invalid={!!problem} aria-describedby={problem ? 'rc-problem' : undefined} onChange={e => setCode(e.target.value)} />
        </div>
        <div><button type="submit" className="btn-primary max-sm:min-h-11" aria-disabled={rec.isPending || !code.trim()} aria-describedby={code.trim() ? undefined : 'rc-why'} onClick={e => { if (rec.isPending || !code.trim()) e.preventDefault() }}>Record check</button>
          {!code.trim() && <span id="rc-why" className="sr-only">Type the code first.</span>}</div>
        <p id="rc-problem" aria-live="polite" className="m-0 text-[0.8125rem] text-loss empty:hidden">{problem}</p>
      </form>
    </div>
  )
}

/** Settings > Backups (5.72.0). Keys, the backup folder, deleting backups and lowering how many are kept are shown, never changed, here: they are
 * commands on the server. The page runs the two checks, builds the commands, and holds the step-up actions (schedule, Back up now, raise how many
 * are kept, the restore-drill record). Nothing on it downloads a backup. */
function changeSentence(change: BackupsView['recent_changes'][number]): string {
  const when = formatDateTimeZone(change.at)
  const fp = change.fingerprint_groups ? `: ${change.fingerprint_groups}…` : '.'
  return change.kind === 'added' ? `Backup key added on the server by ${actorText(change.by)} on ${when}${fp}`
    : change.kind === 'removed' ? `Backup key removed on the server by ${actorText(change.by)} on ${when}${fp}`
    : change.kind === 'folder' ? `Backup folder changed on the server by ${actorText(change.by)} on ${when}${change.folder ? ` to a folder named ${change.folder}` : ''}.`
    : `The number of kept backups was lowered on the server from ${change.from} to ${change.to} on ${when}.`
}

/** The key and folder changes of the last 7 days (up to three, newest first) with one command to check them (R4 R3-L4). */
function ChangeNotes({ changes }: { changes: BackupsView['recent_changes'] }) {
  const shown = changes.slice(-3).reverse()
  return (
    <Note tone="warn">
      {shown.map(c => <span key={`${c.kind}-${c.at}`} className="block">{changeSentence(c)}</span>)}
      <span className="block">If you didn't expect this, check the key history on the server:</span>
      <CopyBlock label="Command that lists the keys" text="sudo ocw-updater backup-key list" />
    </Note>
  )
}

/** R3 design M4: the status line carries the state's tone. A failure, a stale last backup or a schedule that was never turned on is a warning note; a
 * healthy line stays plain. */
function StatusNote({ data }: { data: BackupsView }) {
  const last = data.last_success
  const info = data.last_run_info
  const next = data.schedule.on ? `Next: daily at ${utcWithLocal(data.schedule.time)}.` : ''
  if (data.blocked) {
    // R4 R3-M1: while backups are blocked the red note says what to do; this note states the fact only, in a neutral tone (no action that is switched off)
    // a pause that comes from a lost settings file or key file says nothing about whether backups were made before: the files that held that are the ones in question
    const unknownPast = data.blocked.reason === 'state'
    const none = unknownPast ? 'Backups are paused.' : 'No backup has been made yet.'
    if (info?.kind === 'failed') return <Note tone="neutral">The last backup failed ({info.why ?? 'it did not finish'}). {last ? <>The last good backup is from <time dateTime={last.at}>{formatDateTimeZone(last.at)}</time>.</> : none}</Note>
    return <Note tone="neutral">{last ? <>Last backup <time dateTime={last.at}>{formatDateTimeZone(last.at)}</time>.</> : none}</Note>
  }
  if (info?.kind === 'failed') {
    return <Note tone="warn">The last backup failed ({info.why ?? 'it did not finish'}). {last ? <>The last good backup is from <time dateTime={last.at}>{formatDateTimeZone(last.at)}</time>.</> : 'No backup has been made yet.'} See Backups below.</Note>
  }
  if (!last) {
    return <Note tone={data.schedule.on ? 'neutral' : 'warn'}>No backup has been made yet. {data.schedule.on ? next : data.schedule_never_on ? 'Scheduled backups are not turned on. No backup is made unless someone chooses Back up now.' : 'Scheduled backups are off. Choose Back up now, or turn the schedule on.'}</Note>
  }
  if (!data.schedule.on) {
    const days = daysAgo(last.at)
    if (days > 7) return <Note tone="warn">The last backup is {days} days old, and scheduled backups are off. Choose Back up now, or turn the schedule on.</Note>
    return <Note tone={data.schedule_never_on ? 'warn' : 'neutral'}>Last backup <time dateTime={last.at}>{formatDateTimeZone(last.at)}</time>. {data.schedule_never_on ? 'Scheduled backups are not turned on. No backup is made unless someone chooses Back up now.' : 'Scheduled backups are off.'}</Note>
  }
  return <Note tone="neutral">Last backup <time dateTime={last.at}>{formatDateTimeZone(last.at)}</time>. {next}</Note>
}

export function BackupsSection() {
  const queryClient = useQueryClient()
  const { data, isLoading, isError, error, refetch, isFetching } = useQuery({ queryKey: ['backups'], queryFn: fetchBackups, staleTime: 0, refetchInterval: q => (q.state.data?.running ? 5000 : false) })
  const [time, setTime] = useState('02:00')
  const [offPrompt, setOffPrompt] = useState(false)
  const [raising, setRaising] = useState(false)
  const [keepTo, setKeepTo] = useState('')
  const [drill, setDrill] = useState('')
  const [noticeOff, setNoticeOff] = useState<'webhook' | 'email' | null>(null)
  const noticeConfirmRef = useRef<HTMLButtonElement>(null)
  const lastNoticeOff = useRef<string | null>(null)
  useEffect(() => {
    if (noticeOff) { lastNoticeOff.current = noticeOff; noticeConfirmRef.current?.focus() }
    else if (lastNoticeOff.current) {      // R4 R3-L5: after Cancel, Escape or the change, focus goes back to the row's "Turn off…" (or "Turn on") button
      const name = lastNoticeOff.current === 'webhook' ? 'Webhook' : 'Email'
      lastNoticeOff.current = null
      ;(document.querySelector(`[aria-label$="the Backup made notice for ${name}"]`) as HTMLElement | null)?.focus()
    }
  }, [noticeOff])
  const refresh = () => { void queryClient.invalidateQueries({ queryKey: ['backups'] }); void queryClient.invalidateQueries({ queryKey: ['system_health'] }) }
  useEffect(() => { if (data?.schedule.time) setTime(data.schedule.time) }, [data?.schedule.time])
  const save = useMutation({
    mutationFn: (change: BackupChange) => saveBackupChange(change),
    onSuccess: (resp, change) => {
      if (isStepUpRequired(resp)) {
        beginStepUp(resp.action_id, { kind: 'environment_change', action: resp.action, label: 'Backups', startedAt: Date.now(), reopen: 'backups' })
        return
      }
      queryClient.setQueryData(['backups'], resp)
      refresh()
      setOffPrompt(false); setNoticeOff(null); setRaising(false); setKeepTo(''); setDrill('')
      toast({ title: SAVED[change.kind](change), variant: 'success' })
    },
    onError: (e: Error) => toast({ title: 'Could not save the backup settings', description: e.message, variant: 'error' }),
  })
  const checked = useMemo(() => (data?.keys ?? []).filter(k => k.state === 'checked'), [data])

  if (isLoading) return <div className="py-4 text-xs text-text-faint">Loading…</div>
  if (isError || !data) return <ErrorNotice title="Could not load the backup settings" error={error} onRetry={() => void refetch()} retrying={isFetching} />

  const blocked = data.blocked          // R3 design M1: the one reason the server gives for every unavailable control
  const paused = !!blocked
  const pausedHint = blocked?.hint ?? ''
  const keep = data.keep ?? 14
  const raiseTo = Number(keepTo)
  const raiseProblem = !keepTo ? 'Enter a number.' : !Number.isInteger(raiseTo) || raiseTo <= keep || raiseTo > 365 ? `Enter a whole number above ${keep}, at most 365.` : null
  const last = data.last_success

  return (
    <div className="flex max-w-4xl flex-col gap-5">
      <Note tone="info">{BACKUP_FIXED_LINE}</Note>
      <Note tone="warn">
        <strong>A backup key opens everything in the backup, including the stored Okta and OPA credentials.</strong> Keep private keys off this server.
        {' '}<strong>If every key that opens a backup is lost, no one can open that backup: not you, not OCW, not its makers.</strong> Keep two keys in different places.
      </Note>
      {data.paused && (
        <Note tone="bad" role="alert">
          <span className="block">{data.paused.reading}</span>
          <span className="mt-1 block"><TextWithCommands text={data.paused.todo} label="Command that fixes it" /></span>
          {data.paused.command && <CopyBlock label="Command that fixes it" text={data.paused.command} />}
        </Note>
      )}
      {data.folder_health_warning && <Note tone="neutral">System health has a warning about the backup folder.</Note>}
      {data.keys.length > 0 && <StatusNote data={data} />}

      <div className="card p-5">
        <h3 className="text-[0.9375rem] font-semibold text-text">Backup keys</h3>
        {data.recent_changes.length > 0 && <div className="mt-2"><ChangeNotes changes={data.recent_changes} /></div>}
        {data.keys.length === 0 && blocked?.reason === 'key_file' ? (
          <p className="mb-0 mt-2 max-w-[78ch] text-[0.8125rem] text-text-dim">The keys can't be shown while the key file is missing or refused. Fix the file first (see the red note above).</p>
        ) : data.keys.length === 0 ? (
          <div className="mt-2 max-w-[78ch] text-[0.8125rem] text-text-dim">
            <p className="m-0"><strong className="text-text">No backup key yet.</strong> A backup key lets OCW encrypt backups that only its holders can open. Make one on your own computer, never on this server, then add its public half on the server.{data.updater === 'old' ? " First refresh this server's updater (the command is under Add a backup key)." : ' Add a backup key below builds the command.'}</p>
            <p className="mb-0 mt-2"><a className="text-accent-text underline max-sm:inline-block max-sm:py-3" href={`${docsUrl(data.version)}`}>How to make a key (hosting guide)</a></p>
            <p className="mb-0 mt-0 text-[0.8125rem]">Use age 1.3.0 or newer (with the -pq option on 1.3) or rage 0.13.0 or newer, from the upstream download page, because most Linux packages are older.</p>
          </div>
        ) : (
          <>
            <ul className="m-0 mt-2 list-none p-0">{data.keys.map(k => <KeyRow key={k.fingerprint} k={k} onChanged={refresh} onlyChecked={checked.length === 1 && k.state === 'checked' && data.schedule.on} />)}</ul>
            <p className="mb-0 mt-3 text-xs text-text-faint">Key file version {data.serial}{data.changed_at ? `. Changed on the server ${formatDateTimeZone(data.changed_at)} by ${actorText(data.changed_by)}.` : '.'}</p>
          </>
        )}
      </div>

      <CommandBuilder view={data} />

      <div className="card p-5">
        <h3 className="text-[0.9375rem] font-semibold text-text">Backup folder</h3>
        <p className="mb-0 mt-1 break-all font-mono text-[0.8125rem] text-text">{data.destination ?? (blocked?.reason === 'key_file' ? "Can't be read while the key file is missing or refused." : 'Not set on the server yet.')}</p>
        <p className="mb-0 mt-2 max-w-[78ch] text-[0.8125rem] text-text-dim">To change it, run on the server:</p>
        <CopyBlock label="Command to change the backup folder" text="sudo ocw-updater backup-destination set <folder>" />
        <p className="mb-0 mt-3 max-w-[78ch] text-[0.8125rem] text-text-dim">Backups here are readable only with a backup key. The storage can still delete or replace them, so keep copies somewhere that keeps old versions.</p>
      </div>

      <div className="card p-5">
        <h3 className="text-[0.9375rem] font-semibold text-text">Schedule</h3>
        {data.schedule_off && !data.schedule.on && <div className="mt-2"><Note tone="warn">Scheduled backups are off (turned off by {data.schedule_off.by} on {formatDateOnly(data.schedule_off.at)}). The kept backups stay.</Note></div>}
        <div className="mt-3 flex flex-wrap items-end gap-3">
          <div>
            <label htmlFor="bk-time" className="block text-sm font-semibold text-text">Daily at (UTC)</label>
            <input id="bk-time" type="time" className="text-input w-32" value={time} onChange={e => setTime(e.target.value)} disabled={save.isPending} />
          </div>
          {data.schedule.on ? (
            <>
              <button type="button" className="btn-secondary max-sm:min-h-11" disabled={save.isPending || time === data.schedule.time} onClick={() => save.mutate({ kind: 'schedule', on: true, time })}>Change time</button>
              <button type="button" className="btn-danger-outline max-sm:min-h-11" disabled={save.isPending} onClick={() => setOffPrompt(true)}>Turn off…</button>
            </>
          ) : (
            <button type="button" className="btn-primary max-sm:min-h-11" aria-disabled={save.isPending || checked.length === 0 || paused} aria-describedby="bk-sched-hint"
              onClick={e => { if (checked.length === 0 || save.isPending || paused) e.preventDefault(); else save.mutate({ kind: 'schedule', on: true, time }) }}>Turn on</button>
          )}
        </div>
        <p id="bk-sched-hint" className="mb-0 mt-2 text-xs text-text-faint">{data.schedule.on ? (paused ? `Scheduled backups are on, but no backup runs now. ${pausedHint}` : `Scheduled backups are on: every day at ${utcWithLocal(data.schedule.time)}.`) : paused ? pausedHint : checked.length === 0 ? 'Turning it on needs a checked key.' : data.schedule_never_on ? 'Turning it on makes a backup every day at the time above.' : 'Scheduled backups are off.'}</p>
      </div>

      <div className="card p-5">
        <h3 className="text-[0.9375rem] font-semibold text-text">Backup made notice</h3>
        <p className="mb-0 mt-1 max-w-[78ch] text-[0.8125rem] text-text-dim">After each backup, OCW sends a "Backup made" notice with the file name, size and sha256 to every alert channel. That message is your record of the backup outside this server: before a restore, compare the file's sha256 with it. These notices don't count toward the alert limits.</p>
        {data.channels.length === 0 && <div className="mt-3"><Note tone="warn">No alert channel is set up, so no notice is sent. Add a channel in <a className="underline" href="#/settings/alerting">Settings &gt; Alerting</a>.</Note></div>}
        <ul className="m-0 mt-3 list-none p-0">
          {data.channels.map(ch => {
            const off = data.notice_off.includes(ch) || data.notice_off.includes('all')
            const channel = ch as 'webhook' | 'email'
            const name = ch === 'webhook' ? 'Webhook' : 'Email'
            return (
              <li key={ch} className="flex flex-wrap items-center gap-3 border-t border-border py-2 first:border-t-0">
                <span className="min-w-28 text-sm font-semibold text-text">{name}</span>
                <span className={`text-[0.8125rem] ${off ? 'font-semibold text-warn' : 'text-text-dim'}`}>{off ? `Off: ${name} gets no sha256 record.` : 'On'}</span>
                {off
                  ? <button type="button" className="btn-secondary max-sm:min-h-11" disabled={save.isPending} aria-label={`Turn on the Backup made notice for ${name}`} onClick={() => save.mutate({ kind: 'notice', channel, on: true })}>Turn on</button>
                  : <button type="button" className="btn-secondary max-sm:min-h-11" disabled={save.isPending} aria-label={`Turn off the Backup made notice for ${name}`} aria-expanded={noticeOff === channel} onClick={() => setNoticeOff(noticeOff === channel ? null : channel)}>Turn off…</button>}
              </li>
            )
          })}
        </ul>
        {noticeOff && (() => {
          const name = noticeOff === 'webhook' ? 'Webhook' : 'Email'
          return (
            <div className="mt-3" onKeyDown={e => { if (e.key === 'Escape') setNoticeOff(null) }}>
              <Note tone="warn">
                <strong>Turn off the notice for {name}?</strong> {name} will no longer get a record of each backup's sha256. Without it, you have no copy outside this server to compare a backup against before you restore it. Every admin is alerted.
                <div className="mt-2 flex flex-wrap gap-2">
                  <button type="button" className="btn-danger max-sm:min-h-11" disabled={save.isPending} onClick={() => save.mutate({ kind: 'notice', channel: noticeOff, on: false })}>Turn off for {name}</button>
                  <button ref={noticeConfirmRef} type="button" className="btn-secondary max-sm:min-h-11" onClick={() => setNoticeOff(null)}>Cancel</button>
                </div>
              </Note>
            </div>
          )
        })()}
      </div>

      <div className="card p-5">
        <h3 className="text-[0.9375rem] font-semibold text-text">Kept backups</h3>
        <p className="mb-0 mt-1 max-w-[78ch] text-[0.8125rem] text-text-dim">Keeps the newest {keep} days of backups. The newest backup of each UTC day is that day's restore point; other backups made the same day are removed once they are 24 hours old. Back up now can run 3 times a day from this page.</p>
        <div className="mt-3 flex flex-wrap items-center gap-2">
          <button type="button" className="btn-secondary max-sm:min-h-11" aria-disabled={save.isPending || paused} aria-describedby="bk-raise-hint" onClick={() => { if (save.isPending || paused) return; setRaising(r => !r) }} aria-expanded={raising}>Raise…</button>
          <span id="bk-raise-hint" className="text-xs text-text-faint">{paused ? pausedHint : ''}</span>
        </div>
        {raising && (
          <form className="mt-3 flex flex-wrap items-end gap-2" noValidate onSubmit={e => { e.preventDefault(); if (!raiseProblem) save.mutate({ kind: 'keep_raise', keep: raiseTo }) }}>
            <div>
              <label htmlFor="bk-keep" className="block text-sm font-semibold text-text">Days of backups to keep</label>
              <input id="bk-keep" inputMode="numeric" className="text-input w-28" value={keepTo} aria-describedby="bk-keep-hint" onChange={e => setKeepTo(e.target.value.replace(/[^0-9]/g, ''))} />
            </div>
            <button type="submit" className="btn-primary max-sm:min-h-11" aria-disabled={save.isPending || !!raiseProblem} onClick={e => { if (raiseProblem || save.isPending) e.preventDefault() }}>Raise to this number</button>
            <p id="bk-keep-hint" className="m-0 basis-full text-xs text-text-faint">{raiseProblem ?? 'The server applies this within a minute.'}</p>
          </form>
        )}
        <p className="mb-0 mt-3 max-w-[78ch] text-[0.8125rem] text-text-dim">To keep fewer, run on the server. Every admin is alerted.</p>
        <CopyBlock label="Command to keep fewer backups" text="sudo ocw-updater backup keep <N>" />
      </div>

      <div className="card @container p-5">
        <div className="flex flex-wrap items-center justify-between gap-3">
          <h3 className="text-[0.9375rem] font-semibold text-text">Backups</h3>
          <button type="button" className="btn-primary max-sm:min-h-11" aria-disabled={save.isPending || data.running || checked.length === 0 || paused} aria-describedby="bk-run-hint"
            onClick={e => { if (save.isPending || data.running || checked.length === 0 || paused) { e.preventDefault(); return } save.mutate({ kind: 'run_now' }) }}>{data.running ? 'Backing up…' : 'Back up now'}</button>
        </div>
        <p id="bk-run-hint" className="mb-0 mt-1 text-xs text-text-faint empty:hidden">{data.running ? 'A backup is running.' : paused ? pausedHint : checked.length === 0 ? 'Back up now needs a checked key.' : ''}</p>
        {data.last_run_info && (
          <div className="mt-2">
            <Note tone={data.last_run_info.kind === 'skipped' ? 'info' : 'warn'}>
              {data.last_run_info.kind === 'failed' && data.last_run_info.at
                ? <>Last backup failed at {formatDateTimeZone(data.last_run_info.at)}: {data.last_run_info.why}.{last ? ` The previous one is from ${formatDateTimeZone(last.at)}.` : ''}</>
                : data.last_run_info.kind === 'skipped' && data.last_run_info.at
                  ? <>The backup at {formatDateTimeZone(data.last_run_info.at)} didn't start because {data.last_run_info.detail}. {data.last_run_info.again}</>
                  : data.last_run_info.reading}
              {data.last_run_info.todo && blocked?.reason === 'grant' && <> The fix is in the red note above.</>}
              {data.last_run_info.todo && blocked?.reason !== 'grant' && <> <TextWithCommands text={data.last_run_info.todo} label="Command that fixes the failure" /></>}
            </Note>
          </div>
        )}
        {data.backups.length === 0 ? (
          <p className="mb-0 mt-2 text-[0.8125rem] text-text-dim">{blocked?.reason === 'key_file' ? "The backups can't be listed while the key file is missing or refused (see the red note above)." : 'No backup has been made yet.'}</p>
        ) : (
          <>
          <ul className="m-0 mt-2 list-none p-0 @min-[760px]:hidden">{data.backups.map(b => <BackupCard key={b.name} e={b} />)}</ul>
          <div className="mt-2 hidden overflow-x-auto @min-[760px]:block">
            <table className="w-full min-w-[720px] border-collapse text-left">
              <caption className="sr-only">Backups made by OCW: time, size, sha256, keys, read-back result</caption>
              <thead><tr className="text-xs text-text-dim"><th scope="col" className="px-2 py-1.5 font-semibold">Made</th><th scope="col" className="px-2 py-1.5 font-semibold">Size</th><th scope="col" className="px-2 py-1.5 font-semibold">sha256</th><th scope="col" className="px-2 py-1.5 font-semibold">Keys used</th><th scope="col" className="px-2 py-1.5 font-semibold">Result</th><th scope="col" className="px-2 py-1.5 font-semibold"><span className="sr-only">Delete</span></th></tr></thead>
              <tbody>{data.backups.map(b => <BackupRow key={b.name} e={b} keys={data.keys} />)}</tbody>
            </table>
          </div>
          </>
        )}
        <p className="mb-0 mt-3 max-w-[78ch] text-xs text-text-faint">OCW can't tell whether copies have left this server. Copy each backup off the server with your own tools. Nothing on this page downloads a backup.</p>
      </div>

      <RealCheck view={data} onChanged={refresh} />

      <div className="card p-5">
        <h3 className="text-[0.9375rem] font-semibold text-text">Restore test record</h3>
        <p className="mb-0 mt-1 max-w-[78ch] text-[0.8125rem] text-text-dim">{data.restore_test ? `Last restore drill recorded: ${formatCalendarDay(data.restore_test.at)}, by ${data.restore_test.by}.` : 'No restore drill recorded yet.'} Run the restore drill on a spare server, then record it below.</p>
        <form className="mt-3 flex flex-wrap items-end gap-2" noValidate onSubmit={e => { e.preventDefault(); if (drill) save.mutate({ kind: 'restore_test', date: drill }) }}>
          <div>
            <label htmlFor="bk-drill" className="block text-sm font-semibold text-text">Date of the drill</label>
            <input id="bk-drill" type="date" className="text-input w-44" value={drill} max={new Date().toISOString().slice(0, 10)} onChange={e => setDrill(e.target.value)} />
          </div>
          <button type="submit" className="btn-secondary max-sm:min-h-11" aria-disabled={save.isPending || !drill} aria-describedby={drill ? undefined : 'bk-drill-why'} onClick={e => { if (!drill || save.isPending) e.preventDefault() }}>Record a restore drill</button>
          {!drill && <span id="bk-drill-why" className="sr-only">Choose a date first.</span>}
        </form>
      </div>

      <AlertDialog.Root open={offPrompt} onOpenChange={setOffPrompt}>
        <AlertDialog.Portal>
          <AlertDialog.Overlay className="fixed inset-0 z-[60] bg-black/60" />
          <AlertDialog.Content className="card fixed left-1/2 top-1/2 z-[61] w-[calc(100vw-2rem)] -translate-x-1/2 -translate-y-1/2 p-5 sm:w-[28rem]">
            <AlertDialog.Title className="text-sm font-semibold text-text">Turn off scheduled backups?</AlertDialog.Title>
            <AlertDialog.Description className="mt-2 text-xs leading-relaxed text-text-dim">No new backups will be made until it is turned on again. The kept backups stay. Every admin is alerted on every channel.</AlertDialog.Description>
            <div className="mt-4 flex flex-col gap-2 sm:flex-row-reverse sm:flex-wrap sm:justify-start">
              <button type="button" className="btn-danger max-sm:min-h-11" disabled={save.isPending} onClick={() => save.mutate({ kind: 'schedule', on: false })}>Turn off</button>
              <AlertDialog.Cancel asChild><button type="button" className="btn-secondary max-sm:min-h-11">Cancel</button></AlertDialog.Cancel>
            </div>
          </AlertDialog.Content>
        </AlertDialog.Portal>
      </AlertDialog.Root>
    </div>
  )
}

function formatCalendarDay(day: string): string { return formatDateOnly(`${day}T00:00:00Z`) }

const SAVED: Record<BackupChange['kind'], (c: BackupChange) => string> = {
  schedule: c => (c.kind === 'schedule' && c.on ? 'Scheduled backups are on' : 'Scheduled backups are off'),
  run_now: () => 'Backing up',
  keep_raise: () => 'Requested. The server applies this within a minute.',
  restore_test: () => 'Restore drill recorded',
  notice: c => (c.kind === 'notice' && c.on ? 'The Backup made notice is on' : 'The Backup made notice is off'),
}
