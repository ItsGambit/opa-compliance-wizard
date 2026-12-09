import { FolderBuilder } from './FolderBuilder'
import { UnlockBar } from './UnlockBar'
import { WriteCredentialNotice } from './WriteCredentialNotice'

/** The Folder Builder add-on's page (the chunk the app loads while the add-on is on). */
export default function FolderBuilderPage() {
  return (
    <div className="flex flex-col gap-4">
      <UnlockBar />
      <WriteCredentialNotice />
      <FolderBuilder />
    </div>
  )
}

// A marker the build checks for: it must be in this add-on's chunk and in no core chunk.
export const ADDON_MARKER = '__ocw_addon_folder_builder__'
