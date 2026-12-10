import { AlertTriangle } from 'lucide-react'
import type { UpgradeStatus } from '../../types'
import { CARD_TITLE, CommandBlock } from './parts'

/** Updater self-refresh: shown on the Updates page only while a refresh of the updater's own files (its systemd units and the ocw-updater command)
 * failed, was skipped, or did not finish. The upgrade itself finished. Only fixed sentences are shown (the raw text stays in `ocw-updater status` and
 * the log). A refresh that was refused or undone cleanly changed nothing; one that did not finish may have left files half-replaced, and says so. */
export function UpdaterFilesNotice({ status }: { status: UpgradeStatus }) {
  const f = status.upgrade?.updater_files
  if (!f) return null
  const to = f.version ? <> to {f.version}</> : null
  return (
    <section className="card p-4 border-warn/50" aria-labelledby="t-updater-files">
      <h2 className={CARD_TITLE} id="t-updater-files">
        <AlertTriangle size={14} className="text-warn" aria-hidden="true" />
        {f.unfinished ? "The refresh of the updater's own files did not finish" : "The updater's own files are older than this release needs"}
      </h2>
      <p className="text-xs text-text-dim m-0 max-w-[80ch]">
        {f.unfinished
          ? <>The upgrade{to} finished, but the refresh of the updater's own files stopped part-way ({f.reason}). Some of them may be half-replaced. The updater keeps a record so it can put them back, and upgrades are paused until it does.</>
          : f.state === 'failed'
            ? <>The upgrade{to} finished, but the updater could not refresh its own files ({f.reason}). Everything it tried was put back, so nothing has changed. Until this is fixed, the next upgrade that changes those files will ask you to run the installer.</>
            : <>The upgrade{to} finished, but the updater did not refresh its own files ({f.reason}). Nothing has changed. Until this is fixed, the next upgrade that changes those files will ask you to run the installer.</>}
      </p>
      <div className="mt-2 flex flex-col gap-1.5">
        <span className="text-xs text-text">Run this on the server:</span>
        <CommandBlock label="Repair the updater's own files">{f.command}</CommandBlock>
        <span className="text-xs text-text-dim">If that is refused, or says its record cannot be used, run {f.installer_command}. It touches no data.</span>
      </div>
    </section>
  )
}
