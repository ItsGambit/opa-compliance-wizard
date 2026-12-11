import type { HistoryDiff, HistoryFeed, HistoryObjectResponse, HistoryRow, HistoryStrip, HistoryVersion } from '../types/changeHistory'

export const strip = (over: Partial<HistoryStrip> = {}): HistoryStrip => ({
  kinds: { okta_policies: { last_snapshot_at: '2026-12-10T14:02:00.000Z', last_status: 'ok', last_read_at: '2026-12-10T14:02:00.000Z' }, okta_apps: { last_snapshot_at: '2026-12-10T14:02:00.000Z', last_status: 'ok', last_read_at: '2026-12-10T14:02:00.000Z' } },
  gaps: [], longest_gap: null, versions_kept: 5,
  history: { state: 'ready', counts: { objects: 12, versions: 9, pruned: 0 }, updated_at: '2026-12-10T14:03:00.000Z', kinds: {} }, ...over,
})

export const row = (over: Partial<HistoryRow> = {}): HistoryRow => ({
  version_id: 1, object_type: 'okta_policy', object_label: 'Okta policy', object_id: 'rstVPN0000000000001', name: 'VPN access', change: 'changed',
  seen_at: '2026-12-10T14:02:00.000Z', window_from: '2026-12-08T14:02:00.000Z', window_basis: 'snapshot', sealed_window_from: '2026-12-08T14:02:00.000Z',
  summary: { rules: { added: 1, changed: 1 } }, what_changed: 'Rules: 1 added, 1 changed', partial: false,
  events: [{ uuid: 'e1', event_type: 'policy.rule.add', published: '2026-12-09T17:14:00.000Z', actor: 'Morgan Lee', actor_login: 'morgan.lee@example.com', outcome: 'SUCCESS' }],
  events_total: 2, events_capped: false, events_reason: null, ...over,
})

export const feed = (rows: HistoryRow[] = [row()], over: Partial<HistoryFeed> = {}): HistoryFeed => ({
  rows, next_cursor: null, total: rows.length, total_capped: false, range: { from: '2026-11-10T00:00:00Z', to: null }, strip: strip(), ...over,
})

export const version = (over: Partial<HistoryVersion> = {}): HistoryVersion => ({
  ...row(), marker: false, number: 3,
  parts: [{ part: 'main', item_key: 'policy:rstVPN0000000000001', after_sha: 'a'.repeat(64), before_sha: 'b'.repeat(64),
    after: { snapshot_id: 8, kind: 'okta_policies', captured_at: '2026-12-10T14:02:00.000Z', item_count: 5, snapshot_sha256: 'c'.repeat(64), manifest: { id: 8, source: 'snapshot:okta_policies', since: 'x', until: '8', row_count: 5, batch_hash: null, prev_manifest_hash: null, created_at: 'x', content_hash: null, entry_hash: 'd'.repeat(64) } },
    before: null }],
  ...over,
})

export const objectResponse = (over: Partial<HistoryObjectResponse> = {}): HistoryObjectResponse => ({
  object: { object_type: 'okta_policy', object_label: 'Okta policy', object_id: 'rstVPN0000000000001', name: 'VPN access', state: 'present', first_seen_at: '2026-12-02T14:02:00.000Z', first_is_baseline: true, versions_pruned: 0, last_change_at: '2026-12-10T14:02:00.000Z', versions_kept: 5, oldest_state_number: 1 },
  versions: [version({ version_id: 3, number: 3 }), version({ version_id: 2, number: 2, summary: { fields: ['description'] }, what_changed: 'Description changed', change: 'changed', events_total: 0, events: [], events_reason: { code: 'none', text: "No event found in OCW's archive for this window." } })],
  strip: strip(), ...over,
})

export const diff = (over: Partial<HistoryDiff> = {}): HistoryDiff => ({
  object: { object_type: 'okta_policy', object_id: 'rstVPN0000000000001', name: 'VPN access' },
  title: { change: 'changed', seen_at: '2026-12-10T14:02:00.000Z', window_from: '2026-12-08T14:02:00.000Z', window_basis: 'snapshot' },
  from: { version_id: 3, side: 'before' }, to: { version_id: 3, side: 'after' },
  parts: [{ part: 'main', before: null, after: null, unknown: [], truncated: false, error: null, ops: [
    { section: 'rules', op: 'added', id: 'r2', name: '<img src=x onerror=alert(1)> Contractors', position: 2, after: { status: 'ACTIVE', conditions: { people: { groups: { include: ['Contractors'] } } } } },
    { section: 'rules', op: 'changed', id: 'r3', name: 'Default', fields: [{ path: 'status', op: 'changed', before: 'ACTIVE', after: 'INACTIVE' }] },
    { section: 'rules', op: 'moved', id: 'r4', name: 'Employees', before: 2, after: 3 },
    { section: 'app_ids', op: 'added', id: '0oaWIKI000000001' },
  ] }],
  names: { '0oaWIKI000000001': 'Wiki' }, evidence_mismatch: false, message: null, ...over,
})
