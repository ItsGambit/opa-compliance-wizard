import { lazy, Suspense, type ComponentType } from 'react'
import { useAddons } from '../api/hooks'
import { REPO_URL } from '../utils/links'
import { AddonMissing } from './AddonMissing'
import { Note } from './ui/Note'

// The page itself lives in the Folder Builder add-on: its code is a separate download that is only there (and only loaded) when the
// add-on is installed and turned on. (`import.meta.glob` finds nothing, and the build still works, where the add-on's sources are not in the tree.)
const pageModules = import.meta.glob('../addons/folder-builder/components/FolderBuilderPage.tsx')
const FolderBuilderPage = lazy(() => {
  const load = Object.values(pageModules)[0]
  return load ? (load() as Promise<{ default: ComponentType }>) : Promise.resolve({ default: AddonMissing })
})

export const ADDON_DOCS_URL = `${REPO_URL}/blob/main/docs/folder-builder-addon.md`

/** #/builder. While the add-on is off or not installed there is nothing to show but where it went (an old bookmark or a shared link). */
export function FolderBuilderRoute({ canAdmin }: { canAdmin: boolean }) {
  const { data, isLoading, isError } = useAddons()
  if (isLoading) return <div className="py-4 text-xs text-text-faint">Loading…</div>
  if (isError) return <Note tone="warn">The page could not check whether the Folder Builder add-on is on. Reload to try again.</Note>
  if (!data?.addons['folder-builder']?.active) {
    return (
      <div className="card p-5">
        <h2 className="text-[1.0625rem] font-semibold text-text">Folder Builder is an add-on and is not turned on here</h2>
        <p className="mt-2 max-w-[70ch] text-[0.8125rem] text-text-dim">
          This install only reads from OPA and Okta. Folder Builder creates and changes things there, so it is a separate download
          that someone with access to the server installs on purpose.
          {canAdmin ? ' Administrators can see its state under Settings > Add-ons.' : ' Ask an administrator if you need it.'}
        </p>
        <p className="mt-3 text-[0.8125rem]">
          <a className="text-accent-text underline" href={ADDON_DOCS_URL} target="_blank" rel="noreferrer">How the Folder Builder add-on is installed</a>
        </p>
      </div>
    )
  }
  return <Suspense fallback={<div className="py-4 text-xs text-text-faint">Loading…</div>}><FolderBuilderPage /></Suspense>
}
