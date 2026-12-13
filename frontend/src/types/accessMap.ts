// The Access map (5.62.0, tracker #158): the shapes the four read routes under /api/environments/{name}/access_map/ return.

export type MapKind = 'user' | 'okta_group' | 'group' | 'policy' | 'resource'
/** What the Start from list searches: the five node kinds, plus the two kinds of container that are drawn as resources (5.62.2). */
export type MapSearchKind = MapKind | 'resource_group' | 'project'
export type MapDir = 'out' | 'in'

export type MapLinkKind =
  | 'member' | 'member_rule' | 'pushed' | 'push_error' | 'opa_only' | 'in_okta_only'
  | 'opa_member' | 'opa_unknown' | 'named' | 'assignment' | 'grant' | 'policy_inactive' | 'okta_inactive' | 'opa_disabled' | 'contains'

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
  /** 5.68.0: a policy on a date counted before the naming rules that has a server rule listing no servers. */
  not_listed_before_naming?: boolean
  end?: boolean
  resource_kind?: string | null
  /** 5.62.2: the project and the resource group a resource sits in (names), when the sealed snapshot or the latest scan says. */
  project?: string | null
  resource_group?: string | null
  /** 5.62.2: set on a resource group or a project, which can start a map in both directions. */
  container?: 'resource_group' | 'project'
  /** 5.62.2: the name is the latest scan's, not the sealed snapshot's (an older snapshot had none). */
  name_from?: 'latest_scan'
  /** 5.62.2: the resource group it sits in comes from the latest scan, not the sealed snapshot. */
  hierarchy_from?: 'latest_scan'
  /** 5.62.2: a person disabled in OPA or suspended in Okta, shown to review: why they are not counted. */
  not_counted?: string
  /** 5.62.2: sealed, but no active policy reaches it: found by search, drawn with "No configured path". */
  no_path?: boolean
  /** 5.62.2: an Okta group that is pushed to OPA but whose target name matches no OPA group; the name pushed to. */
  unmatched_push?: string
  /** "Also via N more paths": the root reaches this leaf another way too. */
  also_via?: number
  facts?: Record<string, unknown>
}

export interface SnapshotRef { snapshot_id: number; captured_at: string; status: string; sha256?: string | null }
export interface OktaPartState { state: 'ok' | 'never_captured' | 'refused' | 'failed'; error_code?: string | null; attempt_at?: string; has_earlier?: boolean }
export interface MapSnapshots {
  snapshots: Record<string, SnapshotRef | null>
  as_of: string | null
  okta: { push: OktaPartState; rules: OktaPartState; has_push: boolean; mappings: number; unmatched_targets: number; unmatched_group_count?: number; unmatched_groups?: { id: string; name: string | null; target: string }[]; partial_groups: string[] }
  index: { built_seconds: number; bytes_estimate: number }
  /** Set while a newer map is being built and this answer comes from the older one. */
  building?: { started_at: string } | null
  /** Set while the map shown is older than the newest snapshots: a newer one is being built, or could not be built (it is retried). */
  stale?: { reason: 'building' | 'failed'; error?: string | null; since?: string | null; newer_snapshot_at?: string | null } | null
  /** Parts of the map's extra sealed items that did not fit in that snapshot (resources, assignments). */
  sealed_partial?: string[]
  /** The date asked for is after today: this is the newest map and `as_of` is null. */
  as_of_future?: boolean
  /** 5.62.2: where names and resource groups come from, and when the next sealed snapshot is due. Absent from an older server. */
  map_data?: MapData
}

export interface MapData {
  format: number
  current_format: number
  /** The latest sealed snapshot was taken by a version before this one's map data. */
  older_snapshot: boolean
  names_sealed: boolean
  names_from_scan: boolean
  scan_at: string | null
  hierarchy_known: boolean
  /** The next successful scan seals a new snapshot at once (outside the 20 hour gate). */
  seal_on_next_scan: boolean
  next_seal_at: string | null
  /** 5.68.0: which naming rules counted the snapshot (0: before version 2), and whether it was counted before them. */
  naming_rules_version?: number
  before_naming_rules?: boolean
  /** The first date counted by the new naming rules (YYYY-MM-DD), or null when no snapshot is yet. */
  naming_rules_since?: string | null
}

export interface MapExpandResponse extends MapSnapshots {
  state: 'ok' | 'no_snapshot'
  node: MapNode | null
  children: MapNode[]
  total: number
  next: number | null
  in_okta_only?: number
}

export interface MapSearchResponse extends MapSnapshots { state: 'ok' | 'no_snapshot'; results: MapNode[]; /** More than 25 matched: type more letters. */ more?: boolean }

export interface MapChainNode { key: string; kind: MapKind; id: string; label: string; sub: string; link: MapLink | null; name_from?: 'latest_scan'; hierarchy_from?: 'latest_scan'; not_listed_before_naming?: boolean }
export interface MapPathRow {
  chain: MapChainNode[]
  leaf: { kind: MapKind; count: number; by_kind: Record<string, number>; sample: string[]; review: number; not_counted?: number } | null
  paths: number
  review: boolean
  end?: string | null
}
export interface MapTotals {
  rows: number; paths: number; review_rows: number; distinct: Record<MapKind, number>
  /** People shown to review (disabled in OPA, suspended or deprovisioned in Okta) and not counted as able to reach anything. */
  not_counted?: { people: number; self?: boolean; paths?: number; /** 5.63.0: policies in `distinct.policy` that are inactive in OPA and grant nothing, for every row. */ inactive_policies?: number }
  /** 5.63.0: groups and policies on at least one counted path (what the answer sentence and the export header count); `distinct` counts every one that appears. */
  on_path?: { okta_group: number; group: number; policy: number }
  /** For a resource group or a project start: what sits inside it. */
  contained?: { items: number; projects: number }
}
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
  /** The person is shown to review and not counted (disabled in OPA, suspended in Okta): the paths drawn are `uncounted_paths`, `total_paths` is 0. */
  not_counted?: string
  uncounted_paths?: number
}

/** What every map route answers while the map for the newest snapshots is not built yet (and no older one is kept): the page says so and asks again. */
export interface MapBuilding { state: 'building'; started_at: string | null; failed: boolean; message: string }
export const isBuilding = (r: { state: string }): r is MapBuilding => r.state === 'building'
