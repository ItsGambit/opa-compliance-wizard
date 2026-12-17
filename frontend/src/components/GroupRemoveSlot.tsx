import { lazy, Suspense, type ComponentType } from 'react'
import { useAddons } from '../api/hooks'

// The control and its change live in the Folder Builder add-on; this slot shows them only while it is on, and loads the code then.
const removeModules = import.meta.glob('../addons/folder-builder/components/GroupRemove.tsx')
const GroupRemove = lazy(() => {
  const load = Object.values(removeModules)[0]
  return load ? (load() as Promise<{ default: ComponentType<Props> }>) : Promise.resolve({ default: () => null })
})

interface Props {
  groupId: string
  groupName: string
  userName: string
  displayName?: string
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
