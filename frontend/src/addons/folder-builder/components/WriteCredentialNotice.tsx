import { useQuery } from '@tanstack/react-query'
import { fetchFolderBuilderStatus } from '../api'
import { Note } from '../../../components/ui/Note'

/** Says, on the Folder Builder page, which credential its changes will use for the active environment. */
export function WriteCredentialNotice() {
  const { data } = useQuery({ queryKey: ['folder_builder_status'], queryFn: fetchFolderBuilderStatus, staleTime: 30_000 })
  const mode = data?.write_credential.mode
  if (!mode || mode === 'separate') return null
  if (mode === 'shared') {
    return (
      <Note tone="warn">
        This environment writes with the same credential it reads with. It keeps working, but it is better to give Folder Builder a credential
        of its own, so the one that reads can be as narrow as possible. Add it under Settings &gt; Add-ons.
      </Note>
    )
  }
  return (
    <Note tone="warn" role="alert">
      Folder Builder has no credential of its own for this environment, so it cannot create or change anything here yet. Previewing still works.
      An administrator or the environment's owner adds one under Settings &gt; Add-ons.
    </Note>
  )
}
