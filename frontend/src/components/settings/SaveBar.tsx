import { useSettingsStatus } from '../../api/hooks'

/** The foot of a gated settings form: "Discard changes" (resets the form to the last stored value, no confirm) and the save button.
 * Hosted mode: "Verify and save" and a line saying a save asks for a fresh MFA approval and is written to the audit log.
 * Local mode: "Save", and no such line (there is no MFA there). */
export function SaveBar({ onSave, onDiscard, saveDisabled, discardDisabled, saving, hostedOnly }: {
  onSave: () => void
  onDiscard: () => void
  saveDisabled?: boolean
  discardDisabled?: boolean
  saving?: boolean
  /** The section's save is always hosted-style (Access control exists only behind the login gate). */
  hostedOnly?: boolean
}) {
  const { data } = useSettingsStatus('settings')
  const hosted = hostedOnly || data?.mode === 'hosted'
  return (
    <div className="mt-5 flex flex-col gap-2">
      <div className="flex flex-wrap items-center gap-2">
        <button type="button" className="btn-secondary" onClick={onDiscard} disabled={discardDisabled || saving}>Discard changes</button>
        <button type="button" className="btn-primary" onClick={onSave} disabled={saveDisabled || saving}>
          {hosted ? 'Verify and save' : 'Save'}
        </button>
      </div>
      {hosted && <p className="text-xs text-text-faint">Saving asks for a fresh MFA approval and is written to the audit log.</p>}
    </div>
  )
}
