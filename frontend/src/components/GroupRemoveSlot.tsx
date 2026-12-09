import { lazy, Suspense } from 'react'
import { useAddons } from '../api/hooks'

// The control and its change live in the Folder Builder add-on; this slot shows them only while it is on, and loads the code then.
const GroupRemove = lazy(() => import('../addons/folder-builder/components/GroupRemove'))

interface Props {
  groupId: string
  groupName: string
  userName: string
  otherPolicyCount: number
  label: string
  onRemoved: (groupId: string) => void
}

export function GroupRemoveSlot(props: Props) {
  const { data } = useAddons()
  if (!data?.addons['folder-builder']?.active) return null
  return (
    <Suspense fallback={null}>
      <GroupRemove {...props} />
    </Suspense>
  )
}
