import { fnvHex, type AccessResource } from './accessResources'
import { RESOURCE_REF_PATTERN } from './route'

/** The route code of each resource kind (`#/access/users/<userId>/resource/<code>-<id>`). A relationship-derived grant uses `r` plus the code of its kind. */
const CODE: Record<string, string> = {
  individual_server: 'srv',
  individual_server_account: 'sva',
  secret: 'sec',
  secret_folder: 'fld',
  individual_managed_saas_app_account: 'msa',
  individual_unmanaged_saas_app_account: 'usa',
  individual_okta_account: 'okt',
  individual_database_account: 'dba',
  individual_active_directory_account: 'ada',
}
const PLAIN_ID = /^[A-Za-z0-9_-]{1,128}$/
const RELATIONSHIP = 'relationship_assignment:'

function idPart(res: Extract<AccessResource['resolution'], { kind: 'resolved' }>, kind: string): string | null {
  if (kind === 'individual_server_account') {
    const serverId = res.server_id ?? res.id
    if (!PLAIN_ID.test(serverId)) return null
    return res.account_name ? `${serverId}-${fnvHex(res.account_name)}` : serverId   // as the last-used lookup does: a server account without a name is the server's id
  }
  if (kind === 'individual_active_directory_account' || kind === 'individual_database_account') {
    const id = res.access_tracking_id ?? res.id
    return PLAIN_ID.test(id) ? id : `shared-${fnvHex(res.account_name ?? res.id)}`
  }
  return PLAIN_ID.test(res.id) ? res.id : null
}

/** The ref of a named resource, or null when it has none (a Not-named or standing row has no page, and neither has a kind this list does not know).
 * Ids and a short code only: the ref never holds a name. */
export function resourceRefOf(resource: AccessResource): string | null {
  const res = resource.resolution
  if (res.kind !== 'resolved') return null
  const viaRelationship = res.resource_kind.startsWith(RELATIONSHIP)
  const kind = viaRelationship ? res.resource_kind.slice(RELATIONSHIP.length) : res.resource_kind
  const code = CODE[kind]
  const id = code ? idPart(res, kind) : null
  if (!code || !id) return null
  const ref = `${viaRelationship ? 'r' : ''}${code}-${id}`
  return RESOURCE_REF_PATTERN.test(ref) ? ref : null
}

export type RefLookup = { status: 'found'; resource: AccessResource } | { status: 'none' } | { status: 'ambiguous' }

/** The resource a ref names among a person's resources. Two matches (a short code computed from a name can repeat) give 'ambiguous', never a guess. */
export function findByRef(resources: AccessResource[], ref: string): RefLookup {
  const hits = resources.filter(r => resourceRefOf(r) === ref)
  if (hits.length === 1) return { status: 'found', resource: hits[0] }
  return hits.length === 0 ? { status: 'none' } : { status: 'ambiguous' }
}

/** True when the ref's id is a short code computed from an account name (a server account that has a name, or a shared account without a plain id):
 * the page footer says so. */
export function resourceUsesShortCode(resource: AccessResource): boolean {
  const res = resource.resolution
  if (res.kind !== 'resolved') return false
  const kind = res.resource_kind.startsWith(RELATIONSHIP) ? res.resource_kind.slice(RELATIONSHIP.length) : res.resource_kind
  if (kind === 'individual_server_account') return !!res.account_name
  if (kind === 'individual_active_directory_account' || kind === 'individual_database_account') return !PLAIN_ID.test(res.access_tracking_id ?? res.id)
  return false
}
