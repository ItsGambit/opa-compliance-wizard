"""Change history engine (5.65.0): an INDEX over the sealed configuration snapshots. It never stores a value.

What is stored (audit_store migration 16): which objects OCW tracks, the last sealed copy of each tracked item with its hashes, and one
row per (object, sealed snapshot) in which a tracked change was seen: pointers to the sealed items before and after the change and a
summary of field names and counts. Every value a page shows is computed at read time from sealed items that are re-hashed first
(change_history_read.py). The sealed snapshots are the evidence; this index is a finding aid and can be rebuilt (Rebuild).

One engine, one direction. Live derivation, catch-up, the backfill after an upgrade and Rebuild are the same code: walk a kind's sealed
snapshots in ascending snapshot id from a per-kind watermark (history_state.last_snapshot_id). A run:
  * is its own step. It is never called from a capture, from record_config_snapshot, from init_db or from a request handler, and it
    makes no network call (it imports no Okta or OPA client);
  * is idempotent and resumable: a batch that committed is skipped next time because history_items already holds the item's hash,
    a version cannot be written twice (unique identity index) and the watermark moves only after a snapshot is fully done;
  * holds the write lock one batch of whole objects at a time;
  * never infers "removed" from a failed, refused, timed-out, truncated or capped read.
Log lines hold counts, kinds and error codes only.
"""
import json
import threading
import time
from datetime import datetime, timedelta, timezone

import audit_store
import change_history_diff as dd

DERIVER_VERSION = 2      # 2: policy priority is the "order" section, per-type completeness and scope in tracked_state; rows written by version 1 (pre-release) are rebuilt
KIND_POLICIES, KIND_APPS = "okta_policies", "okta_apps"
TRACKED_KINDS = (KIND_POLICIES, KIND_APPS)
OBJECT_TYPES = {"okta_policy": "Okta policy", "okta_device_assurance": "Okta device assurance policy", "okta_app": "Okta app"}
_PREFIXES = {
    KIND_POLICIES: {"policy": ("okta_policy", "main"), "device_assurance": ("okta_device_assurance", "main")},
    KIND_APPS: {"app": ("okta_app", "main"), "app_assignments": ("okta_app", "assignments")},
}
DERIVE_BUDGET_SECS = 120
BATCH_OBJECTS = 500
SNAPSHOTS_PER_PASS = 50
VERSIONS_KEPT_DEFAULT, VERSIONS_KEPT_MIN, VERSIONS_KEPT_MAX = 5, 2, 100
POLICY_LIST_CAP = 2000              # okta_apps_policies.MAX_POLICIES: a type list this long may be cut
REBUILD_MIN_INTERVAL_SECS = 600
_locks_guard = threading.Lock()
_locks = {}


def _lock_for(environment_id):
    with _locks_guard:
        return _locks.setdefault(environment_id, threading.Lock())


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def classify(kind, item_key):
    """(object_type, object_id, part) for a sealed item key of a tracked kind, or None for an item that is not an object."""
    prefix, _, rest = str(item_key).partition(":")
    found = _PREFIXES.get(kind, {}).get(prefix)
    return (found[0], rest, found[1]) if found and rest else None


def _conn():
    return audit_store._get_connection()


# ---------------------------------------------------------------------------
# Settings and state
# ---------------------------------------------------------------------------
def get_settings(environment_id):
    """{"versions_kept", "user_history", "user_floor_snapshot_id", "curated_since", "prune_pending"}; defaults when no row yet."""
    row = _conn().execute("SELECT * FROM history_settings WHERE environment_id = ?", (environment_id,)).fetchone()
    if row is None:
        return {"versions_kept": VERSIONS_KEPT_DEFAULT, "user_history": 1, "user_floor_snapshot_id": 0, "curated_since": None, "prune_pending": 0, "rebuild_pending": 0, "housekeeping_retry_at": None}
    return {k: row[k] for k in ("versions_kept", "user_history", "user_floor_snapshot_id", "curated_since", "prune_pending", "rebuild_pending", "housekeeping_retry_at")}


def _ensure_settings(conn, environment_id):
    conn.execute("INSERT OR IGNORE INTO history_settings (environment_id, versions_kept, curated_since, updated_at) VALUES (?, ?, ?, ?)",
                 (environment_id, VERSIONS_KEPT_DEFAULT, _now_iso(), _now_iso()))


def validate_versions_kept(value):
    if isinstance(value, bool) or not isinstance(value, int) or not VERSIONS_KEPT_MIN <= value <= VERSIONS_KEPT_MAX:
        raise ValueError(f"Versions kept must be a whole number from {VERSIONS_KEPT_MIN} to {VERSIONS_KEPT_MAX}.")
    return value


def set_versions_kept(environment_id, value):
    """Saves N. Lowering it marks a background sweep (the next run prunes in batches); raising it takes effect for new changes, and older
    states return only through Rebuild. Returns {"versions_kept", "previous", "rebuild_suggested"}."""
    value = validate_versions_kept(value)
    conn = _conn()
    with audit_store._db_lock:
        try:
            conn.execute("BEGIN IMMEDIATE")
            _ensure_settings(conn, environment_id)
            prev = conn.execute("SELECT versions_kept FROM history_settings WHERE environment_id = ?", (environment_id,)).fetchone()[0]
            pruned_any = conn.execute("SELECT 1 FROM history_objects WHERE environment_id = ? AND versions_pruned > 0 LIMIT 1", (environment_id,)).fetchone()
            conn.execute("UPDATE history_settings SET versions_kept = ?, prune_pending = CASE WHEN ? < ? THEN 1 ELSE prune_pending END, updated_at = ? "
                         "WHERE environment_id = ?", (value, value, prev, _now_iso(), environment_id))
            conn.commit()
        except Exception:
            conn.rollback()
            raise
    return {"versions_kept": value, "previous": prev, "rebuild_suggested": bool(value > prev and pruned_any)}


def _state_row(conn, environment_id, kind):
    return conn.execute("SELECT * FROM history_state WHERE environment_id = ? AND kind = ?", (environment_id, kind)).fetchone()


def _ensure_state(conn, environment_id, kind):
    conn.execute("INSERT OR IGNORE INTO history_state (environment_id, kind, status, deriver_version, updated_at) VALUES (?, ?, 'building', ?, ?)",
                 (environment_id, kind, DERIVER_VERSION, _now_iso()))


def status(environment_id, with_counts=True):
    """What Settings and the page show: per kind the watermark and state, whether history is still being built, and (only on request: they count the whole index, so
    a page view never asks for them) the counts."""
    conn = _conn()
    kinds, building, failed = {}, False, False
    for kind in TRACKED_KINDS:
        row = _state_row(conn, environment_id, kind)
        newest = conn.execute("SELECT MAX(snapshot_id) FROM config_snapshots WHERE environment_id = ? AND kind = ?", (environment_id, kind)).fetchone()[0] or 0
        st = row["status"] if row else ("building" if newest else "ready")
        if row is None and newest:
            st = "building"
        if row and row["last_snapshot_id"] < newest and st == "ready":
            st = "building"
        kinds[kind] = {"status": st, "last_snapshot_id": row["last_snapshot_id"] if row else 0, "newest_snapshot_id": newest,
                       "last_error_code": row["last_error_code"] if row else None, "retry_at": row["retry_at"] if row else None}
        building = building or st == "building"
        failed = failed or st == "failed"
    updated = conn.execute("SELECT MAX(updated_at) FROM history_state WHERE environment_id = ?", (environment_id,)).fetchone()[0]
    settings = get_settings(environment_id)
    out = {"state": "failed" if failed else "building" if building else "ready", "kinds": kinds, "updated_at": updated, "settings": settings}
    if with_counts:
        counts = {
            "objects": conn.execute("SELECT COUNT(*) FROM history_objects WHERE environment_id = ?", (environment_id,)).fetchone()[0],
            "versions": conn.execute("SELECT COUNT(*) FROM history_versions WHERE environment_id = ? AND is_marker = 0", (environment_id,)).fetchone()[0],
            "pruned": conn.execute("SELECT COALESCE(SUM(versions_pruned), 0) FROM history_objects WHERE environment_id = ?", (environment_id,)).fetchone()[0],
            "items": conn.execute("SELECT COUNT(*) FROM history_items WHERE environment_id = ?", (environment_id,)).fetchone()[0],
        }
        counts["estimate_bytes"] = estimate_bytes(counts["objects"], counts["items"], settings["versions_kept"])
        out["counts"] = counts
    return out


ROW_BYTES = {"object": 150, "item": 150, "version": 400}   # measured in tests/test_change_history_engine_p1.py::test_the_estimate_matches_the_rows


def estimate_bytes(objects, items, versions_kept):
    """The worst case the Settings card shows beside "Versions kept": every object holding all its kept change rows. From row counts, never a scan."""
    return objects * ROW_BYTES["object"] + items * ROW_BYTES["item"] + objects * max(versions_kept - 1, 0) * ROW_BYTES["version"]


def environments_to_derive():
    """Environment ids with a tracked kind that has snapshots above its watermark (and is not waiting for a retry). Two small indexed reads
    per environment; used by the scheduler tick."""
    conn = _conn()
    out = []
    now = _now_iso()
    pending = {r[0] for r in conn.execute("SELECT environment_id FROM history_settings WHERE (prune_pending = 1 OR rebuild_pending = 1) "
                                          "AND (housekeeping_retry_at IS NULL OR housekeeping_retry_at <= ?)", (now,))}
    out.extend(sorted(pending))
    for (env,) in conn.execute("SELECT DISTINCT environment_id FROM config_snapshots WHERE kind IN (?, ?)", TRACKED_KINDS).fetchall():
        if env in pending:
            continue
        for kind in TRACKED_KINDS:
            newest = conn.execute("SELECT MAX(snapshot_id) FROM config_snapshots WHERE environment_id = ? AND kind = ?", (env, kind)).fetchone()[0] or 0
            row = _state_row(conn, env, kind)
            if row is not None and row["status"] == "off":
                continue
            if newest and (row is None or row["last_snapshot_id"] < newest) and (row is None or not row["retry_at"] or row["retry_at"] <= now):
                out.append(env)
                break
    return out


# ---------------------------------------------------------------------------
# Unchanged reads (OCW's own log; not sealed)
# ---------------------------------------------------------------------------
def _record_unchanged_read(conn, environment_id, kind):
    """A read that found the kind unchanged stores no snapshot; its time is kept beside the archive as the latest value per kind. Copy it
    into history_reads when it is newer than the newest stored snapshot (so every daily read leaves one row)."""
    try:
        import create_secret_folders as engine
        read_at = engine.get_apps_policies_last_read_kinds(environment_id).get(kind)
    except Exception:
        return
    stamp = audit_store._canonical_published(read_at) if isinstance(read_at, str) else None
    if not stamp:
        return
    newest = conn.execute("SELECT snapshot_id, captured_at, status FROM config_snapshots WHERE environment_id = ? AND kind = ? "
                          "ORDER BY snapshot_id DESC LIMIT 1", (environment_id, kind)).fetchone()
    if newest is None or newest["status"] != "ok" or stamp <= newest["captured_at"]:
        return
    with audit_store._db_lock:
        conn.execute("INSERT OR IGNORE INTO history_reads (environment_id, kind, read_at, snapshot_id) VALUES (?, ?, ?, ?)",
                     (environment_id, kind, stamp, newest["snapshot_id"]))
        conn.commit()


def _prev_row(conn, environment_id, kind, snapshot_id, floor):
    """The previous ok snapshot of the kind (with its meta), or None for the first."""
    return conn.execute("SELECT snapshot_id, captured_at, meta_json, item_count FROM config_snapshots WHERE environment_id = ? AND kind = ? AND status = 'ok' "
                        "AND snapshot_id < ? AND snapshot_id >= ? ORDER BY snapshot_id DESC LIMIT 1", (environment_id, kind, snapshot_id, floor)).fetchone()


def _windows(conn, environment_id, kind, snapshot_id, seen_at, prev):
    """(window_from, basis, sealed_window_from, previous ok snapshot id). The sealed bound is the previous ok snapshot of the kind; the read
    bound is the latest unchanged read after it that matched it."""
    if prev is None:
        return seen_at, "snapshot", None, None
    read = conn.execute("SELECT MAX(read_at) FROM history_reads WHERE environment_id = ? AND kind = ? AND snapshot_id = ? AND read_at < ?",
                        (environment_id, kind, prev["snapshot_id"], seen_at)).fetchone()[0]
    if read and read > prev["captured_at"]:
        return read, "read", prev["captured_at"], prev["snapshot_id"]
    return prev["captured_at"], "snapshot", prev["captured_at"], prev["snapshot_id"]


# ---------------------------------------------------------------------------
# One snapshot
# ---------------------------------------------------------------------------
def _item(conn, environment_id, snapshot_id, item_key):
    row = conn.execute("SELECT sha, json FROM config_snapshot_items WHERE snapshot_id = ? AND environment_id = ? AND item_key = ?",
                       (snapshot_id, environment_id, item_key)).fetchone()
    if row is None:
        return None, None
    try:
        return json.loads(row["json"]), row["sha"]
    except ValueError:
        return None, row["sha"]


# NOTE for P2: _policy_orders and the cap branch of blocked_scopes read the JSON of every policy item of one snapshot (a primary-key range, at most about 2,000
# policies). That is acceptable for the policies kind ONLY. Do not copy this pattern for large kinds (users, OPA state): keep what the order needs in
# history_items (it is already projected) so it comes from the index, never from every item's JSON (ADR-001 section 11.4).
def _policy_orders(conn, snapshot_id):
    """{policy type: [policy ids in priority order]} of one sealed snapshot (priority, then id; no priority last)."""
    rows = []
    try:
        rows = [(r["k"], r["t"], r["p"]) for r in conn.execute(
            "SELECT item_key AS k, json_extract(json, '$.type') AS t, json_extract(json, '$.priority') AS p FROM config_snapshot_items WHERE snapshot_id = ? AND item_key LIKE 'policy:%'",
            (snapshot_id,))]
    except Exception:       # a SQLite without json1: read the (bounded) items
        for r in conn.execute("SELECT item_key, json FROM config_snapshot_items WHERE snapshot_id = ? AND item_key LIKE 'policy:%'", (snapshot_id,)):
            try:
                o = json.loads(r["json"])
            except ValueError:
                continue
            rows.append((r["item_key"], o.get("type"), o.get("priority")))
    by_type = {}
    for key, t, pr in rows:
        by_type.setdefault(t, []).append((pr is None, pr if isinstance(pr, int) else 0, key))
    return {t: [k.split(":", 1)[1] for _n, _p, k in sorted(v)] for t, v in by_type.items()}


def _moved_policies(conn, snapshot_id, prev_snapshot_id):
    """Ids of policies whose place among the policies of their type changed between two reads. Inserting or removing a policy renumbers the others and moves
    none of them; a real reorder moves the policies outside the longest run that kept its relative order."""
    if prev_snapshot_id is None:
        return set()
    cur, prev = _policy_orders(conn, snapshot_id), _policy_orders(conn, prev_snapshot_id)
    moved = set()
    for t, order in cur.items():
        before = prev.get(t)
        if not before:
            continue
        in_before, in_cur = set(before), set(order)
        surv_prev = [i for i in before if i in in_cur]
        surv_cur = [i for i in order if i in in_before]
        if surv_prev == surv_cur:
            continue
        pos = [surv_prev.index(i) for i in surv_cur]
        stay = dd.longest_increasing(pos)
        moved |= {surv_cur[n] for n in range(len(surv_cur)) if n not in stay}
    return moved


ALL_SCOPES = "*"
DEVICE_ASSURANCE_CAP = 1000          # okta_apps_policies reads at most this many device assurance policies


def blocked_scopes(conn, kind, meta, item_count, snapshot_id):
    """The scopes this read did NOT cover completely (ADR-001 section 6 step 5), as a set of Okta policy types, "DEVICE_ASSURANCE", "APP" or ALL_SCOPES.
    An object of a blocked scope is never removed by this read, and an object first listed after a read that blocked its scope is the object's first
    record, not an "added" change. Per type: a type Okta does not offer has no objects and blocks only itself; a failed list blocks its own type;
    a list cut at its cap blocks its own type. A failed, empty or unreadable meta blocks everything."""
    if item_count == 0 or not isinstance(meta, dict):
        return {ALL_SCOPES}
    if kind == KIND_APPS:
        return {ALL_SCOPES} if meta.get("apps_truncated") else set()
    if kind != KIND_POLICIES:
        return {ALL_SCOPES}
    blocked = set()
    for u in meta.get("unreadable") or []:
        if not isinstance(u, dict):
            continue
        if u.get("part") == "policy_list":
            blocked.add(u.get("policy_type") if isinstance(u.get("policy_type"), str) else ALL_SCOPES)
        elif u.get("part") == "device_assurances":
            blocked.add("DEVICE_ASSURANCE")
    for t in meta.get("unavailable_types") or []:
        if isinstance(t, str):
            blocked.add(t)
    if int(meta.get("policies_total") or 0) >= POLICY_LIST_CAP:
        try:      # a type list is cut at POLICY_LIST_CAP: find the types whose list reached it, from the sealed items' type field
            for row in conn.execute("SELECT json_extract(json, '$.type') AS t, COUNT(*) AS n FROM config_snapshot_items WHERE snapshot_id = ? AND item_key LIKE 'policy:%' GROUP BY 1",
                                    (snapshot_id,)):
                if row["n"] >= POLICY_LIST_CAP or not isinstance(row["t"], str):
                    blocked.add(row["t"] if isinstance(row["t"], str) else ALL_SCOPES)
        except Exception:
            blocked.add(ALL_SCOPES)
    n_assurance = conn.execute("SELECT COUNT(*) FROM config_snapshot_items WHERE snapshot_id = ? AND item_key LIKE 'device_assurance:%'", (snapshot_id,)).fetchone()[0]
    if n_assurance >= DEVICE_ASSURANCE_CAP:
        blocked.add("DEVICE_ASSURANCE")
    return blocked


def _is_blocked(blocked, scope):
    return ALL_SCOPES in blocked or scope is None or scope in blocked


def _erased(conn, environment_id, object_type, object_id, settings):
    """THE one check every write path calls before it touches an object: an erased object is never derived again."""
    if conn.execute("SELECT 1 FROM history_erasures WHERE environment_id = ? AND object_type = ? AND object_id = ?",
                    (environment_id, object_type, object_id)).fetchone():
        return True
    return False


# Per-object lookups of versions, pinned to the identity index (environment_id, object_type, object_id, snapshot_id). Unpinned, SQLite takes the type feed index
# and walks every version of the object TYPE for each object written. Asserted by tests/test_change_history_engine_p1.py.
KEPT_CANDIDATES_SQL = ("SELECT version_id, seen_at FROM history_versions INDEXED BY idx_history_versions_identity "
                       "WHERE environment_id = ? AND object_type = ? AND object_id = ? AND is_marker = 0 ORDER BY seen_at DESC, snapshot_id DESC, version_id DESC")
DELETE_OLD_MARKERS_SQL = ("DELETE FROM history_versions INDEXED BY idx_history_versions_identity "
                          "WHERE environment_id = ? AND object_type = ? AND object_id = ? AND is_marker = 1 AND seen_at < ?")
VERSIONS_OF_OBJECT_SQL = ("SELECT * FROM history_versions INDEXED BY idx_history_versions_identity "
                          "WHERE environment_id = ? AND object_type = ? AND object_id = ?")


def _prune_object(conn, environment_id, object_type, object_id, keep_changes):
    """Keeps the newest `keep_changes` (= N - 1) change rows; deletes older ones and the markers older than the oldest kept one. Index rows only."""
    rows = conn.execute(KEPT_CANDIDATES_SQL, (environment_id, object_type, object_id)).fetchall()
    if len(rows) <= keep_changes:
        return 0
    drop = rows[keep_changes:]
    oldest_kept = rows[keep_changes - 1]["seen_at"] if keep_changes else None
    conn.executemany("DELETE FROM history_versions WHERE version_id = ?", [(r["version_id"],) for r in drop])
    if oldest_kept:
        conn.execute(DELETE_OLD_MARKERS_SQL, (environment_id, object_type, object_id, oldest_kept))
    conn.execute("UPDATE history_objects SET versions_pruned = versions_pruned + ? WHERE environment_id = ? AND object_type = ? AND object_id = ?",
                 (len(drop), environment_id, object_type, object_id))
    return len(drop)


def _insert_version(conn, environment_id, object_type, object_id, kind, snap, change, is_marker, win, parts, summary):
    cur = conn.execute(
        "INSERT INTO history_versions (environment_id, object_type, object_id, kind, snapshot_id, change, is_marker, seen_at, window_from, window_basis, "
        "sealed_window_from, parts_json, summary_json, deriver_version) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?) "
        "ON CONFLICT (environment_id, object_type, object_id, snapshot_id) DO NOTHING",
        (environment_id, object_type, object_id, kind, snap["snapshot_id"], change, 1 if is_marker else 0, snap["captured_at"], win[0], win[1], win[2],
         audit_store._canonical_json(parts), audit_store._canonical_json(summary), DERIVER_VERSION))
    return cur.rowcount > 0


# Per-object lookups of tracked items. Without a pin SQLite walks the (environment_id) prefix of the WITHOUT ROWID primary key (no statistics exist), which costs
# milliseconds per call on an enterprise-size environment and grows with the table; the (environment_id, object_type, object_id) index answers in microseconds.
# tests/test_change_history_engine_p1.py asserts the plan of each of these exact strings.
ITEMS_OF_OBJECT_SQL = ("SELECT * FROM history_items INDEXED BY idx_history_items_object "
                       "WHERE environment_id = ? AND object_type = ? AND object_id = ?")
PRESENT_KEYS_OF_OBJECT_SQL = ("SELECT item_key FROM history_items INDEXED BY idx_history_items_object "
                              "WHERE environment_id = ? AND object_type = ? AND object_id = ? AND present = 1")
PRESENT_ITEMS_OF_OBJECT_SQL = ("SELECT item_key, part, item_sha, snapshot_id FROM history_items INDEXED BY idx_history_items_object "
                               "WHERE environment_id = ? AND object_type = ? AND object_id = ? AND present = 1")
MARK_OBJECT_ABSENT_SQL = ("UPDATE history_items INDEXED BY idx_history_items_object SET present = 0 "
                          "WHERE environment_id = ? AND object_type = ? AND object_id = ?")


def _prepare_object(conn, environment_id, kind, snap, object_type, object_id, changed, first, prev_blocked, moved, settings, stats):
    """READS ONLY: one object's changed items of this snapshot are parsed, projected and compared, and what to write is returned as a plan (or None). This runs
    BEFORE the write lock is taken, so parsing up to 256 KiB per item never holds the process-wide write lock (only this engine writes history_* rows, and
    only one run per environment at a time, so what it reads here cannot change under it)."""
    if _erased(conn, environment_id, object_type, object_id, settings):
        stats["erased"] += 1
        return None
    existing = {r["item_key"]: r for r in conn.execute(
        ITEMS_OF_OBJECT_SQL, (environment_id, object_type, object_id))}
    obj_row = conn.execute("SELECT * FROM history_objects WHERE environment_id = ? AND object_type = ? AND object_id = ?",
                           (environment_id, object_type, object_id)).fetchone()
    parts, summary_ops, unknown_all, net, newly_unknown_all = [], [], set(), set(), set()
    name = None
    scope = None
    item_rows = []
    for part, item_key, sha in changed:
        obj, got_sha = _item(conn, environment_id, snap["snapshot_id"], item_key)
        if obj is None or got_sha != sha:
            stats["unreadable_items"] += 1       # a stored item that does not parse or changed under us: leave it for the next run
            continue
        sections, unknown, item_name = dd.project(object_type, part, obj)
        if part == "main" and item_name:
            name = item_name
        prev = existing.get(item_key)
        prev_state = json.loads(prev["tracked_sha"]) if prev is not None else None
        scope = dd.scope_of(object_type, obj)
        cur_state = dd.tracked_state(sections, unknown, snap["snapshot_id"], prev_state, scope)
        item_rows.append((part, item_key, sha, cur_state, prev, prev_state, obj, sections, unknown))
    if not item_rows:
        return None
    version_parts, ops_all = [], []
    for part, item_key, sha, cur_state, prev, prev_state, obj, sections, unknown in item_rows:
        if prev is None or not prev["present"]:
            version_parts.append({"part": part, "item_key": item_key, "after_sha": sha, "before_snapshot_id": None, "before_sha": None})
            unknown_all |= set(unknown)
            continue
        changed_sections, newly_unknown = dd.compare_state(prev_state, cur_state)
        if part == "main" and object_type == "okta_policy" and object_id in moved and "order" not in changed_sections:
            changed_sections = sorted(changed_sections + ["order"])      # a real reorder among the policies of its type
        newly_unknown_all |= set(newly_unknown)
        unknown_all |= set(cur_state["u"])
        if not changed_sections:
            continue
        before_obj, before_sha = _item(conn, environment_id, prev["snapshot_id"], item_key)
        entry = {"part": part, "item_key": item_key, "after_sha": sha, "before_snapshot_id": prev["snapshot_id"], "before_sha": prev["item_sha"],
                 "sections": changed_sections}
        # a section carried across an unreadable stretch: its "before" is the last copy that read it in full, which may be an older item
        carried = {}
        for sec in changed_sections:
            full = (prev_state.get("f") or {}).get(sec)
            if full and full != prev["snapshot_id"] and sec in (prev_state.get("u") or []):
                old, old_sha = _item(conn, environment_id, full, item_key)
                if old is not None:
                    osec, ounk, _n = dd.project(object_type, part, old)
                    if sec in osec:
                        carried[sec] = osec[sec]
                        entry.setdefault("before_full", {})[sec] = {"snapshot_id": full, "sha": old_sha}
                        net.add(sec)
        res = dd.diff_sections(object_type, part, before_obj, obj, sections=changed_sections, before_sections=carried or None)
        ops_all += res["ops"]
        version_parts.append(entry)
    existing_object = obj_row is not None
    # an object listed for the first time is a first record (no "added" version) when this is the kind's first read OR the previous read did not cover its scope
    baseline = first or (prev_blocked is not None and _is_blocked(prev_blocked, scope))
    change = None
    summary = None
    new_object = None
    marker = None
    if not existing_object:
        new_object = {"name": name, "baseline": baseline}
        if not baseline:
            change, summary = "added", dd.summarise([], unknown_all, extra={"added": True})
    else:
        returned = obj_row["state"] == "removed"
        if returned:
            change, summary = "added", dd.summarise(ops_all, unknown_all, net, {"added": True, "returned": True})
            version_parts = [p for p in version_parts] or [{"part": p[0], "item_key": p[1], "after_sha": p[2], "before_snapshot_id": None, "before_sha": None} for p in item_rows]
        elif version_parts and any(p.get("sections") for p in version_parts):
            change, summary = "changed", dd.summarise(ops_all, unknown_all, net)
        elif newly_unknown_all:
            marker = ([{"part": p[0], "item_key": p[1], "after_sha": p[2]} for p in item_rows], dd.summarise([], newly_unknown_all))
    return {"environment_id": environment_id, "kind": kind, "snap": snap, "object_type": object_type, "object_id": object_id, "settings": settings,
            "name": name, "new_object": new_object, "change": change, "summary": summary, "version_parts": version_parts, "marker": marker, "item_rows": item_rows}


def _write_object(conn, plan, win, stats):
    """WRITES ONLY (short, inside the caller's transaction and under the write lock): the plan from _prepare_object."""
    environment_id, kind, snap = plan["environment_id"], plan["kind"], plan["snap"]
    object_type, object_id, name = plan["object_type"], plan["object_id"], plan["name"]
    if plan["new_object"] is not None:
        baseline = plan["new_object"]["baseline"]
        conn.execute("INSERT INTO history_objects (environment_id, object_type, object_id, name, name_fold, state, first_seen_at, first_snapshot_id, "
                     "first_is_baseline, last_change_at, versions_pruned) VALUES (?, ?, ?, ?, ?, 'present', ?, ?, ?, ?, 0)",
                     (environment_id, object_type, object_id, name, (name or "").lower(), snap["captured_at"], snap["snapshot_id"], 1 if baseline else 0,
                      None if baseline else snap["captured_at"]))
        stats["objects"] += 1
    if plan["marker"] is not None:
        if _insert_version(conn, environment_id, object_type, object_id, kind, snap, "became_unreadable", True, win, plan["marker"][0], plan["marker"][1]):
            stats["markers"] += 1
    if plan["change"]:
        if _insert_version(conn, environment_id, object_type, object_id, kind, snap, plan["change"], False, win, plan["version_parts"], plan["summary"]):
            stats["versions"] += 1
        conn.execute("UPDATE history_objects SET last_change_at = ?, state = 'present' WHERE environment_id = ? AND object_type = ? AND object_id = ?",
                     (snap["captured_at"], environment_id, object_type, object_id))
        stats["pruned"] += _prune_object(conn, environment_id, object_type, object_id, plan["settings"]["versions_kept"] - 1)
    if name:
        conn.execute("UPDATE history_objects SET name = ?, name_fold = ? WHERE environment_id = ? AND object_type = ? AND object_id = ?",
                     (name, name.lower(), environment_id, object_type, object_id))
    for part, item_key, sha, cur_state, prev, prev_state, obj, sections, unknown in plan["item_rows"]:
        full = snap["snapshot_id"] if not unknown else (prev["full_read_snapshot_id"] if prev else None)
        conn.execute(
            "INSERT INTO history_items (environment_id, kind, item_key, object_type, object_id, part, item_sha, snapshot_id, tracked_sha, capture_format, present, "
            "full_read_snapshot_id) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1, ?) "
            "ON CONFLICT (environment_id, kind, item_key) DO UPDATE SET item_sha = excluded.item_sha, snapshot_id = excluded.snapshot_id, "
            "tracked_sha = excluded.tracked_sha, capture_format = excluded.capture_format, present = 1, full_read_snapshot_id = excluded.full_read_snapshot_id",
            (environment_id, kind, item_key, object_type, object_id, part, sha, snap["snapshot_id"], audit_store._canonical_json(cur_state),
             dd.CAPTURE_FORMAT, full))


# The anti-join of one snapshot's sealed items against what is tracked. The plan is PINNED to the sealed table's primary key (snapshot_id, item_key): without the
# pin SQLite picks the (environment_id) index and walks every item of every kind in the environment once per snapshot (reviewed 2026-12-10).
# tests/test_change_history_engine_p1.py asserts the plan from this very string.
CHANGED_ITEMS_SQL = (
    "SELECT i.item_key, i.sha FROM config_snapshot_items i INDEXED BY sqlite_autoindex_config_snapshot_items_1 "
    "LEFT JOIN history_items h ON h.environment_id = i.environment_id AND h.kind = ? AND h.item_key = i.item_key "
    "WHERE i.snapshot_id = ? AND i.environment_id = ? AND (h.item_sha IS NULL OR h.item_sha != i.sha OR h.present = 0)")


def _derive_snapshot(conn, environment_id, kind, snap, settings, floor, budget_end, stats, clock):
    """True when the snapshot is fully derived (the caller then advances the watermark)."""
    snapshot_id = snap["snapshot_id"]
    prev = _prev_row(conn, environment_id, kind, snapshot_id, floor)
    first = prev is None
    win = _windows(conn, environment_id, kind, snapshot_id, snap["captured_at"], prev)
    prev_blocked = None
    if prev is not None:
        try:
            prev_meta = json.loads(prev["meta_json"]) if prev["meta_json"] else None
        except ValueError:
            prev_meta = None
        prev_blocked = blocked_scopes(conn, kind, prev_meta, prev["item_count"], prev["snapshot_id"])
    # changed or new items: one anti-join on keys and hashes; no JSON is read here (the watermark commit after a snapshot's last batch is its own
    # transaction: ADR step 6 asks for the same one, but a re-run is idempotent, so a crash between them only repeats finished work)
    rows = conn.execute(CHANGED_ITEMS_SQL, (kind, snapshot_id, environment_id)).fetchall()
    groups = {}
    for r in rows:
        c = classify(kind, r["item_key"])
        if c:
            groups.setdefault((c[0], c[1]), []).append((c[2], r["item_key"], r["sha"]))
    objects = sorted(groups.items())
    moved = _moved_policies(conn, snapshot_id, prev["snapshot_id"] if prev is not None else None) if kind == KIND_POLICIES and groups else set()
    for start in range(0, len(objects), BATCH_OBJECTS):
        # read and parse first, with no write lock held; then take the lock only to write. The clock is read per object so a run stops within moments of its
        # budget: what was prepared is still written, and the next run continues (the anti-join skips every item already written, so a re-run is idempotent).
        plans = []
        out_of_time = False
        for (otype, oid), changed in objects[start:start + BATCH_OBJECTS]:
            if clock() > budget_end:
                out_of_time = True
                break
            plan = _prepare_object(conn, environment_id, kind, snap, otype, oid, sorted(changed), first, prev_blocked, moved, settings, stats)
            if plan is not None:
                plans.append(plan)
        if plans:
            with audit_store._db_lock:
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    for plan in plans:
                        _write_object(conn, plan, win, stats)
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
        if out_of_time:
            return False
    meta = None
    try:
        meta = json.loads(snap["meta_json"]) if snap["meta_json"] else None
    except ValueError:
        pass
    blocked = blocked_scopes(conn, kind, meta, snap["item_count"], snapshot_id)
    if not first and ALL_SCOPES not in blocked:
        gone = conn.execute(
            "SELECT h.item_key, h.object_type, h.object_id, h.tracked_sha FROM history_items h WHERE h.environment_id = ? AND h.kind = ? AND h.present = 1 AND NOT EXISTS "
            "(SELECT 1 FROM config_snapshot_items i WHERE i.snapshot_id = ? AND i.environment_id = h.environment_id AND i.item_key = h.item_key)",
            (environment_id, kind, snapshot_id)).fetchall()
        by_object = {}
        for r in gone:
            try:
                scope = json.loads(r["tracked_sha"]).get("t")
            except ValueError:
                scope = None
            if not _is_blocked(blocked, scope):       # a scope this read did not cover completely never loses an object
                by_object.setdefault((r["object_type"], r["object_id"]), []).append(r["item_key"])
        removals = list(by_object.items())
        for start in range(0, len(removals), BATCH_OBJECTS):
            batch = removals[start:start + BATCH_OBJECTS]
            done = 0
            with audit_store._db_lock:
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    for (otype, oid), keys in batch:
                        if clock() > budget_end:        # per object: what was applied is committed, the next run finds the rest still present
                            break
                        _apply_removal(conn, environment_id, kind, snap, otype, oid, keys, win, settings, stats)
                        done += 1
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
            if done < len(batch):
                return False
    return True


def _apply_removal(conn, environment_id, kind, snap, object_type, object_id, gone_keys, win, settings, stats):
    """An object leaves only when EVERY one of its tracked items is missing from a complete read; a part missing alone is a partial read."""
    if _erased(conn, environment_id, object_type, object_id, settings):
        return
    present = [r["item_key"] for r in conn.execute(PRESENT_KEYS_OF_OBJECT_SQL,
                                                   (environment_id, object_type, object_id))]
    if set(present) - set(gone_keys):
        return
    parts = []
    for r in conn.execute(PRESENT_ITEMS_OF_OBJECT_SQL,
                          (environment_id, object_type, object_id)).fetchall():
        parts.append({"part": r["part"], "item_key": r["item_key"], "after_sha": None, "before_snapshot_id": r["snapshot_id"], "before_sha": r["item_sha"]})
    conn.execute(MARK_OBJECT_ABSENT_SQL, (environment_id, object_type, object_id))
    conn.execute("UPDATE history_objects SET state = 'removed', last_change_at = ? WHERE environment_id = ? AND object_type = ? AND object_id = ?",
                 (snap["captured_at"], environment_id, object_type, object_id))
    if _insert_version(conn, environment_id, object_type, object_id, kind, snap, "removed", False, win, parts, {"removed": True}):
        stats["versions"] += 1
    stats["pruned"] += _prune_object(conn, environment_id, object_type, object_id, settings["versions_kept"] - 1)


# ---------------------------------------------------------------------------
# A run
# ---------------------------------------------------------------------------
def _backoff(fail_count):
    return _now_iso_plus(min(300 * (2 ** max(fail_count - 1, 0)), 6 * 3600))


def _now_iso_plus(seconds):
    return (datetime.now(timezone.utc) + timedelta(seconds=seconds)).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _set_state(conn, environment_id, kind, **fields):
    cols = ", ".join(f"{k} = ?" for k in fields)
    with audit_store._db_lock:
        conn.execute(f"UPDATE history_state SET {cols}, updated_at = ? WHERE environment_id = ? AND kind = ?", (*fields.values(), _now_iso(), environment_id, kind))
        conn.commit()


def _derive_kind(conn, environment_id, kind, settings, budget_end, stats, clock, force):
    with audit_store._db_lock:
        _ensure_state(conn, environment_id, kind)
        conn.commit()
    state = _state_row(conn, environment_id, kind)
    if state["status"] == "off":
        return
    if not force and state["retry_at"] and state["retry_at"] > _now_iso():
        return
    _record_unchanged_read(conn, environment_id, kind)
    floor = state["floor_snapshot_id"]
    target = conn.execute("SELECT MAX(snapshot_id) FROM config_snapshots WHERE environment_id = ? AND kind = ?", (environment_id, kind)).fetchone()[0] or 0
    _set_state(conn, environment_id, kind, target_snapshot_id=target)
    last = state["last_snapshot_id"]
    done = True
    while True:
        snaps = conn.execute("SELECT * FROM config_snapshots WHERE environment_id = ? AND kind = ? AND snapshot_id > ? AND snapshot_id >= ? "
                             "ORDER BY snapshot_id LIMIT ?", (environment_id, kind, last, floor, SNAPSHOTS_PER_PASS)).fetchall()
        if not snaps:
            break
        for snap in snaps:
            if clock() > budget_end:
                done = False
                break
            if snap["status"] == "ok":
                if not _derive_snapshot(conn, environment_id, kind, snap, settings, floor, budget_end, stats, clock):
                    done = False
                    break
                stats["snapshots"] += 1
            last = snap["snapshot_id"]      # a refused or failed read advances the watermark and writes nothing
            _set_state(conn, environment_id, kind, last_snapshot_id=last)
        if not done:
            break
    _set_state(conn, environment_id, kind, status="ready" if done else "building", fail_count=0, last_error_code=None, retry_at=None,
               deriver_version=DERIVER_VERSION)
    stats["building"] = stats.get("building", False) or not done


def derive(environment_id, budget_secs=DERIVE_BUDGET_SECS, clock=time.monotonic, force=False):
    """The one step: derive every tracked kind of one environment from its watermark. Returns counts {"snapshots","versions","markers",
    "objects","pruned","building","busy","failed"}; never raises for a derivation failure (it records an error code and a retry time)."""
    stats = {"snapshots": 0, "versions": 0, "markers": 0, "objects": 0, "pruned": 0, "erased": 0, "unreadable_items": 0, "building": False, "busy": False, "failed": False}
    lock = _lock_for(environment_id)
    if not lock.acquire(blocking=False):
        stats["busy"] = True
        return stats
    conn = _conn()
    try:
        with audit_store._db_lock:
            _ensure_settings(conn, environment_id)
            conn.commit()
        settings = get_settings(environment_id)
        budget_end = clock() + budget_secs
        # Housekeeping that was asked for in a request (and the rebuild a new deriver version needs) is done here, in the background, under the environment
        # lock. A failure is recorded on the SETTINGS row with a retry time that grows (never against a kind), and while a rebuild is pending NO kind is
        # derived: the index is half-deleted and a derivation now would sit against the newest watermark (a later rebuild step resets it anyway).
        try:
            _schedule_rebuild_if_outdated(conn, environment_id)
            settings = get_settings(environment_id)
            waiting = bool(settings["housekeeping_retry_at"] and settings["housekeeping_retry_at"] > _now_iso() and not force)   # a failed step backs off
            if settings["rebuild_pending"] and waiting:
                stats["building"] = True
                return stats
            if settings["rebuild_pending"]:
                if not _finish_rebuild(conn, environment_id, clock() + 60, clock):
                    stats["building"] = True
                    return stats
            if settings["prune_pending"] and not waiting:
                _sweep_prune(conn, environment_id, settings, clock() + 30, clock, stats)
            if not waiting:
                _housekeeping_ok(conn, environment_id)
        except Exception as exc:
            stats["failed"] = True
            stats["building"] = True
            with audit_store._db_lock:
                try:
                    conn.rollback()
                except Exception:
                    pass
            _housekeeping_failed(conn, environment_id, type(exc).__name__)
            return stats           # never derive a kind with a rebuild or a prune half done
        for kind in TRACKED_KINDS:
            try:
                _derive_kind(conn, environment_id, kind, settings, budget_end, stats, clock, force)
            except Exception as exc:
                stats["failed"] = True
                row = _state_row(conn, environment_id, kind)
                fails = (row["fail_count"] if row else 0) + 1
                with audit_store._db_lock:
                    try:
                        conn.rollback()
                    except Exception:
                        pass
                _ensure_failed(conn, environment_id, kind, fails, type(exc).__name__)
    finally:
        lock.release()
    return stats


def _schedule_rebuild_if_outdated(conn, environment_id):
    """Rows written by an older deriver version are rebuilt once (same request as Rebuild, without its rate limit)."""
    old = conn.execute("SELECT 1 FROM history_state WHERE environment_id = ? AND deriver_version < ? LIMIT 1", (environment_id, DERIVER_VERSION)).fetchone()
    if old is None:
        return
    with audit_store._db_lock:
        stamp = _now_iso()
        conn.execute("UPDATE history_settings SET rebuild_pending = 1, updated_at = ? WHERE environment_id = ?", (stamp, environment_id))
        conn.execute("UPDATE history_state SET last_snapshot_id = floor_snapshot_id, status = 'building', deriver_version = ?, updated_at = ? WHERE environment_id = ?",
                     (DERIVER_VERSION, stamp, environment_id))
        conn.commit()


def _housekeeping_failed(conn, environment_id, code):
    """Records a failed prune or rebuild step on the settings row with a retry time that doubles (5 minutes up to 6 hours)."""
    with audit_store._db_lock:
        row = conn.execute("SELECT housekeeping_error FROM history_settings WHERE environment_id = ?", (environment_id,)).fetchone()
        fails = 1
        if row and row["housekeeping_error"] and ":" in row["housekeeping_error"]:
            try:
                fails = int(row["housekeeping_error"].split(":", 1)[0]) + 1
            except ValueError:
                fails = 1
        conn.execute("UPDATE history_settings SET housekeeping_error = ?, housekeeping_retry_at = ?, updated_at = ? WHERE environment_id = ?",
                     (f"{fails}:{code[:64]}", _backoff(fails), _now_iso(), environment_id))
        conn.commit()


def _housekeeping_ok(conn, environment_id):
    with audit_store._db_lock:
        conn.execute("UPDATE history_settings SET housekeeping_error = NULL, housekeeping_retry_at = NULL WHERE environment_id = ? AND housekeeping_error IS NOT NULL", (environment_id,))
        conn.commit()


def _ensure_failed(conn, environment_id, kind, fails, code):
    with audit_store._db_lock:
        _ensure_state(conn, environment_id, kind)
        conn.execute("UPDATE history_state SET status = 'failed', fail_count = ?, last_error_code = ?, retry_at = ?, updated_at = ? WHERE environment_id = ? AND kind = ?",
                     (fails, code[:64], _backoff(fails), _now_iso(), environment_id, kind))
        conn.commit()


def _sweep_prune(conn, environment_id, settings, budget_end, clock, stats):
    """After N was lowered: prune every object in batches (primary-key order). Clears the flag when finished."""
    keep = settings["versions_kept"] - 1
    over = conn.execute("SELECT object_type, object_id FROM history_versions WHERE environment_id = ? AND is_marker = 0 GROUP BY object_type, object_id "
                        "HAVING COUNT(*) > ?", (environment_id, keep)).fetchall()
    for start in range(0, len(over), BATCH_OBJECTS):
        if clock() > budget_end:
            return
        with audit_store._db_lock:
            try:
                conn.execute("BEGIN IMMEDIATE")
                for r in over[start:start + BATCH_OBJECTS]:
                    stats["pruned"] += _prune_object(conn, environment_id, r["object_type"], r["object_id"], keep)
                conn.commit()
            except Exception:
                conn.rollback()
                raise
    with audit_store._db_lock:
        conn.execute("UPDATE history_settings SET prune_pending = 0 WHERE environment_id = ? AND versions_kept = ?", (environment_id, settings["versions_kept"]))
        conn.commit()


# ---------------------------------------------------------------------------
# Rebuild and orphan sweep
# ---------------------------------------------------------------------------
def rebuild(environment_id, now=None):
    """Asks for a rebuild: in ONE short transaction the watermarks go back to their floors, the state is "building" and the request is recorded
    (`rebuild_pending`); the deletes of the derived rows and the derivation itself then run in the background step (derive -> _finish_rebuild), never in
    the request. Crash-safe: a restart at any point finds the watermark already at the floor and the flag set, finishes the deletes and builds again
    (an object is never "added" for lack of its rows). history_reads, history_erasures and history_settings are kept. Refused (ValueError) within
    REBUILD_MIN_INTERVAL_SECS of the previous one."""
    conn = _conn()
    lock = _lock_for(environment_id)
    if not lock.acquire(blocking=False):
        raise ValueError("History is being built right now.")
    try:
        with audit_store._db_lock:
            try:
                conn.execute("BEGIN IMMEDIATE")
                _ensure_settings(conn, environment_id)
                row = conn.execute("SELECT rebuilt_at, rebuild_pending FROM history_settings WHERE environment_id = ?", (environment_id,)).fetchone()
                stamp = _now_iso()
                if row["rebuild_pending"]:      # asked twice before the background step ran: one rebuild, not two
                    conn.rollback()
                    return {"rebuilding": True, "already_requested": True}
                if row["rebuilt_at"] and (now or datetime.now(timezone.utc)) - datetime.strptime(row["rebuilt_at"][:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc) \
                        < timedelta(seconds=REBUILD_MIN_INTERVAL_SECS):
                    raise ValueError("History was rebuilt a few minutes ago. Try again later.")
                conn.execute("UPDATE history_settings SET rebuilt_at = ?, rebuild_pending = 1, updated_at = ? WHERE environment_id = ?", (stamp, stamp, environment_id))
                for kind in TRACKED_KINDS:
                    _ensure_state(conn, environment_id, kind)
                conn.execute("UPDATE history_state SET last_snapshot_id = floor_snapshot_id, status = 'building', fail_count = 0, last_error_code = NULL, retry_at = NULL, "
                             "updated_at = ? WHERE environment_id = ?", (stamp, environment_id))
                conn.commit()
            except Exception:
                conn.rollback()
                raise
    finally:
        lock.release()
    return {"rebuilding": True}


def _finish_rebuild(conn, environment_id, budget_end, clock):
    """Deletes the derived rows of one environment in batches (the watermark is already at the floor). True when done; False when the budget ended
    (the next run continues)."""
    for table, key in (("history_versions", ("version_id",)), ("history_items", ("kind", "item_key")), ("history_objects", ("object_type", "object_id"))):
        cols = ", ".join(key)
        cond = " AND ".join(f"{k} = ?" for k in key)
        while True:
            if clock() > budget_end:
                return False
            batch = conn.execute(f"SELECT {cols} FROM {table} WHERE environment_id = ? LIMIT 5000", (environment_id,)).fetchall()
            if not batch:
                break
            with audit_store._db_lock:
                conn.executemany(f"DELETE FROM {table} WHERE environment_id = ? AND {cond}", [(environment_id, *tuple(r)) for r in batch])
                conn.commit()
    with audit_store._db_lock:
        # the watermarks go back to their floors in the SAME transaction that clears the flag, so anything derived against a half-deleted index is redone
        conn.execute("UPDATE history_state SET last_snapshot_id = floor_snapshot_id, status = 'building', updated_at = ? WHERE environment_id = ?", (_now_iso(), environment_id))
        conn.execute("UPDATE history_settings SET rebuild_pending = 0, updated_at = ? WHERE environment_id = ?", (_now_iso(), environment_id))
        conn.commit()
    return True


def orphan_sweep():
    """Start-up: deletes history rows of an environment that no longer exists. A code rollback followed by an environment delete leaves them
    (the older release's purge does not know these tables). Reads only the small state and settings tables to find candidates."""
    conn = _conn()
    # derive() always writes history_state and history_settings first, so these two small tables name every environment that has history rows
    candidates = {r[0] for r in conn.execute("SELECT environment_id FROM history_state UNION SELECT environment_id FROM history_settings")}
    removed = 0
    for env in sorted(candidates):
        if conn.execute("SELECT 1 FROM app_environments WHERE environment_id = ?", (env,)).fetchone():
            continue
        if conn.execute("SELECT 1 FROM config_snapshots WHERE environment_id = ? LIMIT 1", (env,)).fetchone():
            continue
        with audit_store._db_lock:
            for table in ("history_versions", "history_items", "history_objects", "history_state", "history_reads", "history_erasures", "history_settings"):
                removed += conn.execute(f"DELETE FROM {table} WHERE environment_id = ?", (env,)).rowcount
            conn.commit()
    return removed
