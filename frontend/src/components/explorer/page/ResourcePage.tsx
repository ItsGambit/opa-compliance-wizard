import { useEffect, useMemo, useState } from 'react'
import { useQuery } from '@tanstack/react-query'
import { ChevronLeft, ChevronRight } from 'lucide-react'
import { ApiError, fetchAccessModel } from '../../../api/client'
import { useEnvironments, useUserResourceAccess } from '../../../api/hooks'
import type { AccessModel, AccessModelResponse } from '../../../types'
import { aggregateResources, trackedRequests, type AccessLookup, type AccessResource } from '../../../utils/accessResources'
import { coverageNote } from '../../../utils/accessEvidence'
import { AFFILIATION } from '../../../utils/brand'
import { formatDateTimeZone } from '../../../utils/format'
import { rulesGrantedToGroupIds } from '../../../utils/policy'
import { scanFreshness } from '../../../utils/refresh'
import { resourceRefOf, resourceUsesShortCode } from '../../../utils/resourceRef'
import { classifyModelFailure, environmentGate, modelMatchesLink, resolvePage } from '../../../utils/resourcePageState'
import type { UsersRoute } from '../../../utils/route'
import { FreshnessStrip } from '../FreshnessStrip'
import { ResourceDetails } from '../ResourceDetails'
import { ResourceExportButtons } from '../ResourceExportButtons'
import { StatusBadge } from '../../StatusBadge'
import { WayInChain } from '../WayInChain'

interface Props {
  route: UsersRoute & { resourceRef: string; env: string }
  /** A model the app already holds (any environment: it is used only when its own `environment_id` matches the link). */
  heldModel?: AccessModel | null
  builtAt?: string | null
  onBackToPerson: () => void
  onHome: () => void
  onOpenResource: (ref: string) => void
}

function Message({ title, body, extra, alert, actions }: { title: string; body: string; extra?: string; alert?: boolean; actions: React.ReactNode }) {
  return (
    <section className="card p-6 xp-page-state" role={alert ? 'alert' : 'status'}>
      <h1 className="text-lg font-semibold m-0">{title}</h1>
      <p>{body}</p>
      {extra && <p className="xp-mute">{extra}</p>}
      <div>{actions}</div>
    </section>
  )
}

/** The full page of one resource of one person (`#/access/users/<id>/resource/<ref>?env=<environment>`). It never shows a name before the
 * checks pass, never starts a scan, and reads only the stored OPA scan and the archive.
 * The order of checks: neutral frame; the link's environment against the active one (no request until they match); the model request
 * (409 no environment, 403 denied, 404 no scan); the answer's own environment; then the person, the resource and whether there is a way in. */
export function ResourcePage({ route, heldModel, builtAt, onBackToPerson, onHome, onOpenResource }: Props) {
  const { data: environments } = useEnvironments()
  const gate = environmentGate(route.env, environments)
  const held = heldModel && heldModel.environment_id === route.env ? heldModel : null
  const query = useQuery<AccessModelResponse, ApiError>({
    queryKey: ['resource_page_model', route.env],
    queryFn: () => fetchAccessModel(),
    enabled: gate.kind === 'ok' && !held,
    retry: false,
    staleTime: 60_000,
  })
  useEffect(() => { document.title = 'Access Explorer' }, [])
  const homeBtn = <button type="button" className="btn-secondary" onClick={onHome}>Go to the app home</button>

  if (gate.kind === 'wait') return <section className="card p-6" role="status" aria-busy="true"><h1 className="text-lg font-semibold m-0">Access Explorer</h1><p className="xp-mute">Checking the environment…</p></section>
  if (gate.kind === 'none') return <Message title="No environment is active" body="Choose an environment in the environment menu, then open the link again." actions={homeBtn} />
  if (gate.kind === 'other') {
    return <Message title="This link was made in another environment" body="Switch to that environment in the environment menu, then open the link again."
      extra={gate.name ? `The link's environment: ${gate.name}.` : undefined} actions={homeBtn} />
  }
  if (!held) {
    if (query.isLoading || (!query.data && !query.error)) return <section className="card p-6" role="status" aria-busy="true"><h1 className="text-lg font-semibold m-0">Access Explorer</h1><p className="xp-mute">Opening the stored OPA scan…</p></section>
    if (query.error) {
      const failure = classifyModelFailure(query.error instanceof ApiError ? query.error.status : undefined, query.error instanceof ApiError ? query.error.body?.reason : undefined)
      if (failure === 'no_environment') return <Message title="No environment is active" body="Choose an environment in the environment menu, then open the link again." actions={homeBtn} />
      if (failure === 'denied') {
        return <Message alert title="You do not have access to this page" body="Access Explorer needs a permission your account does not have. Ask an OPA Compliance Wizard administrator to give you Access Explorer access, then open the link again."
          extra="Nothing about the person or resource in the link is shown here." actions={homeBtn} />
      }
      if (failure === 'no_scan') return <Message title="There is no stored OPA scan yet" body="Open Access Explorer and use Refresh OPA scan, then open the link again. This page does not start a scan." actions={homeBtn} />
      return <Message alert title="The stored OPA scan could not be opened" body={query.error.message} actions={homeBtn} />
    }
  }
  const model = held ?? query.data!.model
  if (!modelMatchesLink(model, route.env)) {
    return <Message title="This link was made in another environment" body="Switch to that environment in the environment menu, then open the link again." actions={homeBtn} />
  }
  const envName = environments?.environments.find(e => e.id === route.env)?.name ?? null
  const scanAt = held ? builtAt ?? null : query.data?.built_at ?? null
  return <Resolved route={route} model={model} envName={envName} builtAt={scanAt} stale={query.data?.stale} onBackToPerson={onBackToPerson} onHome={onHome} onOpenResource={onOpenResource} />
}

interface ResolvedProps { route: Props['route']; model: AccessModel; envName: string | null; builtAt: string | null; stale?: boolean; onBackToPerson: () => void; onHome: () => void; onOpenResource: (ref: string) => void }

function Resolved({ route, model, envName, builtAt, onBackToPerson, onHome, onOpenResource }: ResolvedProps) {
  const user = model.users.find(u => u.id === route.userId)
  const personResources = useMemo<AccessResource[]>(() => {
    if (!user) return []
    const groupIds = new Set(user.groups.map(g => g.id))
    const grants = rulesGrantedToGroupIds(model.policies, groupIds)
    return aggregateResources(grants, { groupsFor: p => p.principals.user_groups.filter(g => groupIds.has(g.id)), personId: user.id })
  }, [model, user])
  const result = useMemo(() => resolvePage(model, route.userId, route.resourceRef, personResources,
    () => aggregateResources(model.policies.flatMap(policy => policy.rules.map(rule => ({ policy, rule }))))), [model, route.userId, route.resourceRef, personResources])
  const personName = user ? (user.details?.full_name || user.name) : ''
  const where = <>of <strong>{envName ?? 'this environment'}</strong> from {builtAt ? formatDateTimeZone(builtAt) : 'the latest scan'}</>
  const back = <button type="button" className="btn-secondary" onClick={onBackToPerson}>{user ? `Back to ${personName}` : 'Back to the people list'}</button>
  const home = <button type="button" className="btn-secondary" onClick={onHome}>Go to the app home</button>
  if (result.kind === 'person_gone') return <section className="card p-6" role="status"><h1 className="text-lg font-semibold m-0">This person is not in the latest scan</h1><p>The link points to a person who is not in the OPA scan {where}.</p>{home}</section>
  if (result.kind === 'ambiguous') return <section className="card p-6" role="status"><h1 className="text-lg font-semibold m-0">This link matches more than one resource</h1><p>The latest scan has more than one resource with this link's code, so the page cannot tell which one is meant. Open the person's list and choose it there.</p>{back}</section>
  if (result.kind === 'resource_gone') return <section className="card p-6" role="status"><h1 className="text-lg font-semibold m-0">This resource is not in the latest scan</h1><p>The link points to a resource that is not in the OPA scan {where}. The link holds only its id, so its name cannot be shown.</p>{back}</section>
  if (result.kind === 'no_access') {
    const found = aggregateResources(model.policies.flatMap(policy => policy.rules.map(rule => ({ policy, rule })))).find(r => resourceRefOf(r) === route.resourceRef)
    return <section className="card p-6" role="status"><h1 className="text-lg font-semibold m-0">{personName} has no access to {found?.name ?? 'this resource'} in the latest scan</h1><p>{found?.name ?? 'This resource'} is in the OPA scan {where}, but no policy gives {personName} a way in.</p>{back}</section>
  }
  return <PageBody route={route} user={user!} model={model} resource={result.resource} resources={result.resources} index={result.index} envName={envName} builtAt={builtAt} personName={personName}
    onBackToPerson={onBackToPerson} onOpenResource={onOpenResource} />
}

interface BodyProps { route: Props['route']; user: AccessModel['users'][number]; model: AccessModel; resource: AccessResource; resources: AccessResource[]; index: number; envName: string | null; builtAt: string | null; personName: string; onBackToPerson: () => void; onOpenResource: (ref: string) => void }

function PageBody({ route, user, model, resource, resources, index, envName, builtAt, personName, onBackToPerson, onOpenResource }: BodyProps) {
  const [now] = useState(() => Date.now())
  const service = user.user_type === 'service'
  const requests = useMemo(() => trackedRequests([resource]), [resource])
  const q = useUserResourceAccess(user.id, requests, !service)
  const lookup: AccessLookup | undefined = service ? undefined : q.isError ? { status: 'error', message: q.error instanceof Error ? q.error.message : String(q.error), onRetry: () => { void q.refetch() } }
    : requests.length === 0 ? { status: 'ready', byId: new Map() } : q.data ? { status: 'ready', byId: new Map(Object.entries(q.data.results)) } : { status: 'loading' }
  const prev = resources[index - 1]
  const next = resources[index + 1]
  return (
    <article className="flex flex-col gap-4" aria-labelledby="xp-page-h1">
      <nav aria-label="Breadcrumb" className="xp-crumbs">
        <ol>
          <li>Access Explorer</li><li>Users</li><li>{personName}</li><li aria-current="page">{resource.name}</li>
        </ol>
      </nav>
      <header>
        <h1 id="xp-page-h1" className="text-xl font-semibold m-0">{resource.name}</h1>
        <p className="xp-mute">{[resource.typeLabel, resource.resolution.kind === 'resolved' ? resource.resolution.project_name : null].filter(Boolean).join(' · ')}
          {' '}{resource.status === 'not_in_effect' ? <StatusBadge label="Not in effect" variant="neutral" /> : resource.status === 'not_found' ? <StatusBadge label="Not found in any project" variant="neutral" /> : <StatusBadge label="In effect" variant="active" />}</p>
        <div className="flex flex-wrap gap-2">
          <button type="button" className="btn-secondary" onClick={onBackToPerson}>Back to {personName}</button>
          <ResourceExportButtons person={user} model={model} resource={resource} envId={route.env} envName={envName} />
        </div>
      </header>
      <FreshnessStrip builtAt={builtAt} environmentName={envName} freshness={builtAt ? scanFreshness(builtAt, now) : 'unknown'}
        activity={service ? undefined : q.data ? coverageNote(Object.values(q.data.results), now) : undefined}
        serviceNote={service ? 'Last used does not apply to a service account.' : undefined} />
      <section aria-labelledby="xp-page-ways" className="card p-4">
        <h2 id="xp-page-ways" className="text-base font-semibold m-0">Ways in ({resource.ways.length})</h2>
        <div className="xp-ways-cols">
          {resource.ways.map((w, i) => <WayInChain key={`${w.policy.id}-${i}`} person={personName} way={w} headingLevel={3} othersCount={resource.lines[i]?.othersCount ?? 0} />)}
        </div>
      </section>
      <section aria-labelledby="xp-page-about" className="card p-4">
        <h2 id="xp-page-about" className="text-base font-semibold m-0">About this access</h2>
        <ResourceDetails resource={resource} personName={personName} lookup={lookup} now={now} omitWays omitAboutHeading />
      </section>
      <nav aria-label="Other resources of this person" className="flex flex-wrap gap-2 justify-between">
        {prev ? <button type="button" className="btn-secondary" onClick={() => { const r = resourceRefOf(prev); if (r) onOpenResource(r) }}><ChevronLeft size={14} aria-hidden="true" /> Previous resource: {prev.name}</button> : <span />}
        {next ? <button type="button" className="btn-secondary" onClick={() => { const r = resourceRefOf(next); if (r) onOpenResource(r) }}>Next resource: {next.name} <ChevronRight size={14} aria-hidden="true" /></button> : <span />}
      </nav>
      <footer className="xp-mute" aria-label="About this link">
        <p>The address holds ids, not names: environment {route.env}, person {user.id}, resource {route.resourceRef}.{resourceUsesShortCode(resource) ? ' An account on a server is identified by a short code computed from its name.' : ''} Opening it needs your sign-in and Access Explorer permission.</p>
        <p>{AFFILIATION}</p>
      </footer>
    </article>
  )
}
