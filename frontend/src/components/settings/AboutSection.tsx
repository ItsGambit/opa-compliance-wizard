import { AFFILIATION, BRAND_BLURB, BRAND_TAGLINE } from '../../utils/brand'
import { Brand } from '../Brand'
import { Note } from '../ui/Note'

/** About, a Settings section since 5.56.0 (it was a dialog). Open to everyone; nothing here is read from a gated route. */
export function AboutSection({ dataLocationNotice }: {
  /** 5.51.0 (Windows): the data folder is one other users of this computer may read. One line, with how to move it. */
  dataLocationNotice?: string | null
}) {
  return (
    <div className="card flex max-w-3xl flex-col gap-4 p-5 text-[0.8125rem] leading-relaxed text-text-dim">
      <div><Brand variant="lockup" tagline={BRAND_TAGLINE} /></div>
      <p>
        {BRAND_BLURB} It also includes Folder Builder, for creating OPA vault folders, resource groups,
        projects, groups and security policies.
      </p>
      <div className="rounded-[var(--radius)] border border-warn bg-warn-soft px-3.5 py-2.5 text-text">
        <p className="mb-1 font-medium text-text">No warranty</p>
        <p>
          This tool is provided <strong>as-is, with no warranty of any kind</strong>,
          express or implied — including no warranty of merchantability, fitness
          for a particular purpose, or non-infringement. It makes real API calls
          that create, modify, and delete real objects in your OPA and Okta
          tenants. <strong>You are solely responsible for reviewing what it does
          before running it, especially against a production environment, and you
          assume all risk of using it.</strong> It is not an official Okta product
          and comes with no support commitment.
        </p>
      </div>
      {dataLocationNotice && <Note tone="warn">{dataLocationNotice}</Note>}
      <p className="text-text-faint">{AFFILIATION}</p>
      <p className="text-text-faint">
        Licensed under MIT. Feedback and issues are welcome via the project's GitHub repository.
      </p>
    </div>
  )
}
