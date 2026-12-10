import { AlertTriangle } from 'lucide-react'
import type { UpgradeStatus } from '../../types'
import { CARD_TITLE, CommandBlock } from './parts'

/** Updater self-refresh: shown on the Updates page only while a refresh of the updater's own files (its systemd units and the ocw-updater command)
 * failed or was skipped. Nothing is broken and the upgrade itself finished; the next upgrade that changes those files would ask for the installer
 * until this is repaired. One command repairs it; the installer command is the fallback. The same state shows in System health and in
 * `ocw-updater status`. */
export function UpdaterFilesNotice({ status }: { status: UpgradeStatus }) {
  const f = status.upgrade?.updater_files
  if (!f) return null
  const why = f.message ? f.message.replace(/\.$/, '') : 'no reason was recorded'
  return (
    <section className="card p-4 border-warn/50" aria-labelledby="t-updater-files">
      <h2 className={CARD_TITLE} id="t-updater-files"><AlertTriangle size={14} className="text-warn" aria-hidden="true" />The updater's own files are older than this release needs</h2>
      <p className="text-xs text-text-dim m-0 max-w-[80ch]">
        {f.state === 'failed'
          ? <>The upgrade{f.version ? <> to {f.version}</> : null} finished, but the updater could not refresh its own files ({why}). Everything it tried was put back.</>
          : <>The upgrade{f.version ? <> to {f.version}</> : null} finished, but the updater did not refresh its own files ({why}).</>}
        {' '}Nothing is broken now. Until this is fixed, the next upgrade that changes those files will ask you to run the installer.
      </p>
      <div className="mt-2 flex flex-col gap-1.5">
        <span className="text-xs text-text">Run this on the server:</span>
        <CommandBlock label="Repair the updater's own files">{f.command}</CommandBlock>
        <span className="text-xs text-text-dim">If that is refused, run {f.installer_command}. It touches no data.</span>
      </div>
    </section>
  )
}
