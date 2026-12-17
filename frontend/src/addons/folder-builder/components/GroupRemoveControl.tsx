import { useRef, useState } from 'react'

interface Props {
  groupName: string
  userName: string
  /** The name the screens show for this person (the confirm sentence uses it); the accessible name uses it too; only the request carries the sign-in name. */
  displayName?: string
  /** Other policies this group also backs: removal takes that access away too. */
  otherPolicyCount: number
  pending: boolean
  onConfirm: () => void
  /** Visible text of the trigger: "Remove" in the rail, "Remove from group" in a resource view. */
  label?: string
}

/** Remove one user from one group, with its own confirm step (destructive,
 * same as every other delete in this app) and the blast-radius warning when
 * the group also backs other policies. The actual mutation is the caller's
 * (useRemoveUserFromGroup); this is only the inline control. */
export function GroupRemoveControl({ groupName, userName, displayName, otherPolicyCount, pending, onConfirm, label = 'Remove' }: Props) {
  const [confirming, setConfirming] = useState(false)
  const trigger = useRef<HTMLButtonElement>(null)
  const closeConfirm = () => { setConfirming(false); trigger.current?.focus() }
  return (
    <>
      <button
        ref={trigger}
        type="button"
        className="xp-linkbtn"
        title={`Remove '${displayName || userName}' from '${groupName}'`}
        aria-label={`${label} ${displayName || userName} from ${groupName}`}
        aria-expanded={confirming}
        onClick={() => setConfirming(c => !c)}
      >
        {label}
      </button>
      {confirming && (
        <div className="xp-confirm" role="group" aria-label={`Confirm removing ${displayName || userName} from ${groupName}`}>
          <span>
            Remove '{displayName || userName}' from '{groupName}'? Access that only this group gives them ends.
            {otherPolicyCount > 0 && (
              <>
                {' '}
                This group also backs {otherPolicyCount} other polic{otherPolicyCount === 1 ? 'y' : 'ies'} — removing
                takes away that access too, not just this one.
              </>
            )}
          </span>
          <button type="button" className="btn-danger !py-0.5 !px-2 shrink-0" disabled={pending} onClick={onConfirm}>
            {pending ? 'Removing…' : 'Remove'}
          </button>
          <button type="button" className="btn-secondary !py-0.5 !px-2 shrink-0" disabled={pending} onClick={closeConfirm}>
            Keep
          </button>
        </div>
      )}
    </>
  )
}
