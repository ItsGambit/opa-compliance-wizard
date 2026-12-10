import { Note } from './ui/Note'

/** What a core page shows in place of an add-on's page when this build holds none of the add-on's front-end code. That happens only for a
 * front end rebuilt from the main download, which does not carry the add-on's sources (they are built into the add-on's own package, with the
 * same build, so that the file names agree). The released front end is never in this state. */
export function AddonMissing() {
  return (
    <Note tone="warn">
      This copy of the front end was built without the Folder Builder add-on's pages. Use the front end that came with the release, which
      is built together with the add-on, or build from the full source.
    </Note>
  )
}
