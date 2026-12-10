// The Access map (5.62.0, tracker #158): the shapes the four read routes under /api/environments/{name}/access_map/ return.

export type MapKind = 'user' | 'okta_group' | 'group' | 'policy' | 'resource'
export type MapDir = 'out' | 'in'

export type MapLinkKind =
  | 'member' | 'member_rule' | 'pushed' | 'push_error' | 'opa_only' | 'in_okta_only'
  | 'opa_member' | 'opa_unknown' | 'named' | 'assignment' | 'grant'

export interface MapLink {
  kind: MapLinkKind
  /** The words on the link ("member", "named in policy", "ssh: admin"). */
  caption: string
  /** The reason in a sentence, for the tooltip and the details. */
  reason: string
  /** A link to review: drawn dotted, in the warning colour, with a dashed outline on its node. */
  review: boolean
  matched_by_name?: boolean
  matched_by?: string
  assignments?: string[]
  /** For member_rule: the rule(s) that assign people to the Okta group. Never a claim about this person. */
  rules?: string[]
}

export interface MapNode {
  /** kind:id, the same item wherever it appears. */
  key: string
  kind: MapKind
  id: string
  side: 'person' | 'okta' | 'opa'
  label: string
  /** The caption under the name ("OPA group, 6 members"). */
  sub: string
  link: MapLink | null
  /** Children in the direction asked, from the index (a closed junction shows it). */
  child_count: number
  /** The node this one hangs from, when its children depend on it (see the server's child_ctx). */
  ctx?: string | null
  okta_status?: string
  flags?: string[]
  partial?: string
  end?: boolean
  resource_kind?: string | null
  /** "Also via N more paths": the root reaches this leaf another way too. */
  also_via?: number
  facts?: Record<string, unknown>
}

export interface SnapshotRef { snapshot_id: number; captured_at: string; status: string; sha256?: string | null }
export interface OktaPartState { state: 'ok' | 'never_captured' | 'refused' | 'failed'; error_code?: string | null; attempt_at?: string; has_earlier?: boolean }
export interface MapSnapshots {
  snapshots: Record<string, SnapshotRef | null>
  as_of: string | null
  okta: { push: OktaPartState; rules: OktaPartState; has_push: boolean; mappings: number; unmatched_targets: number; partial_groups: string[] }
  index: { built_seconds: number; bytes_estimate: number }
  /** Set while a newer map is being built and this answer comes from the older one. */
  building?: { started_at: string } | null
  /** Set while the map shown is older than the newest snapshots: a newer one is being built, or could not be built (it is retried). */
  stale?: { reason: 'building' | 'failed'; error?: string | null; since?: string | null; newer_snapshot_at?: string | null } | null
  /** Parts of the map's extra sealed items that did not fit in that snapshot (resources, assignments). */
  sealed_partial?: string[]
}

export interface MapExpandResponse extends MapSnapshots {
  state: 'ok' | 'no_snapshot'
  node: MapNode | null
  children: MapNode[]
  total: number
  next: number | null
  in_okta_only?: number
}

export interface MapSearchResponse extends MapSnapshots { state: 'ok' | 'no_snapshot'; results: MapNode[] }

export interface MapChainNode { key: string; kind: MapKind; id: string; label: string; sub: string; link: MapLink | null }
export interface MapPathRow {
  chain: MapChainNode[]
  leaf: { kind: MapKind; count: number; by_kind: Record<string, number>; sample: string[]; review: number } | null
  paths: number
  review: boolean
  end?: string | null
}
export interface MapTotals { rows: number; paths: number; review_rows: number; distinct: Record<MapKind, number> }
export interface MapPathsResponse extends MapSnapshots {
  state: 'ok' | 'no_snapshot'
  root?: MapNode
  dir?: MapDir
  rows: MapPathRow[]
  next: number | null
  totals?: MapTotals
}

export interface MapFindResponse extends MapSnapshots {
  state: 'ok' | 'no_snapshot'
  results?: MapNode[]
  root?: MapNode
  target?: MapNode
  paths?: MapNode[][]
  total_paths?: number
  shown_paths?: number
  policy_count?: number
  grants?: string[]
}

/** What every map route answers while the map for the newest snapshots is not built yet (and no older one is kept): the page says so and asks again. */
export interface MapBuilding { state: 'building'; started_at: string | null; failed: boolean; message: string }
export const isBuilding = (r: { state: string }): r is MapBuilding => r.state === 'building'
