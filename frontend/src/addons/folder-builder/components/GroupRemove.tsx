import { useRemoveUserFromGroup } from '../hooks/useRemoveUserFromGroup'
import { GroupRemoveControl } from './GroupRemoveControl'

interface Props {
  groupId: string
  groupName: string
  userName: string
  displayName?: string
  otherPolicyCount: number
  label: string
  onRemoved: (groupId: string) => void
}

/** Folder Builder add-on: remove one user from one group, from the Access Explorer. The Explorer only shows this while the
 * add-on is on (see components/GroupRemoveSlot.tsx); the change goes through the add-on's own route. */
export default function GroupRemove({ groupId, groupName, userName, displayName, otherPolicyCount, label, onRemoved }: Props) {
  const mutation = useRemoveUserFromGroup(onRemoved)
  return (
    <GroupRemoveControl
      groupName={groupName}
      userName={userName}
      displayName={displayName}
      label={label}
      otherPolicyCount={otherPolicyCount}
      pending={mutation.isPending}
      onConfirm={() => mutation.mutate({ groupId, userName })}
    />
  )
}
