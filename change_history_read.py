"""Change history, the read side (5.65.0): the feed, one object's history, a diff and the exports.

Rules (ADR-001 section 10 and 11):
  * Stored data only. No Okta or OPA call; no whole snapshot, whole chain or whole event table is read.
  * The client never supplies a snapshot id, an item key or a hash. It names an object (type and id) and version ids; the server
    resolves the pointers from its own rows and checks that every row belongs to this environment and this object.
  * A value shown or exported is computed from a sealed item that is re-hashed first. An item that does not match its sealed hash gives
    EVIDENCE_MISMATCH and no values.
  * Attribution is event-first: the config-change event types in the page's widest window (capped), then their targets.
  * The feed's "what changed" text is built from the stored summary alone.
"""
import base64
import json
from datetime import datetime, timedelta, timezone

import audit_store
import change_history as ch
import change_history_diff as dd

EVIDENCE_MISMATCH = "This evidence does not match its sealed hash."
FEED_DEFAULT_DAYS = 30
FEED_PAGE_DEFAULT, FEED_PAGE_MAX = 50, 200
FEED_TOTAL_CAP = 1000
FEED_TOTAL_EXPORT_CAP = 1_000_000   # the count behind the CSV's "newest N of M" note stops here (it says "more than" past it)
EXPORT_MAX_VERSIONS = 5000
MAX_ITEM_BYTES = 512 * 1024
EVENT_CAP = 5000
EVENT_MARGIN = timedelta(minutes=5)
EVENTS_PER_ROW = 5
CHANGE_DETAILS_CHARS = 2048
EXPORT_HEADER = "This file is an index into sealed snapshots. The snapshots are the evidence. Values below are computed from the sealed items at export time."

TYPE_FILTERS = {"policy": ("okta_policy", "okta_device_assurance"), "app": ("okta_app",)}
EVENT_TYPES = {
    "okta_policy": ("policy.lifecycle.create", "policy.lifecycle.update", "policy.lifecycle.delete", "policy.lifecycle.activate", "policy.lifecycle.deactivate",
                    "policy.lifecycle.overwrite", "policy.rule.add", "policy.rule.update", "policy.rule.delete", "policy.rule.activate", "policy.rule.deactivate",
                    "policy.mapping.create"),
    "okta_device_assurance": ("device.assurance.policy.add", "device.assurance.policy.update", "device.assurance.policy.delete"),
    "okta_app": ("application.lifecycle.create", "application.lifecycle.update", "application.lifecycle.delete", "application.lifecycle.activate",
                 "application.lifecycle.deactivate", "group.application_assignment.add", "group.application_assignment.update",
                 "group.application_assignment.remove", "application.user_membership.add", "application.user_membership.remove",
                 "application.user_membership.update"),
}
OBJECT_LABELS = {"okta_policy": "Okta policy", "okta_device_assurance": "Okta device assurance policy", "okta_app": "Okta app"}


class NotFound(Exception):
    pass


class BadRequest(ValueError):
    pass


def _conn():
    return audit_store._get_connection()


def _json(text, default=None):
    try:
        return json.loads(text)
    except (TypeError, ValueError):
        return default


# ---------------------------------------------------------------------------
# Sealed items, re-hashed on every read
# ---------------------------------------------------------------------------
def _sealed_item(environment_id, snapshot_id, item_key, expect_sha):
    """(object, None) for an item whose stored JSON re-hashes to its sealed sha and to the sha the version cites, else (None, reason). The
    snapshot is matched to the environment in the query itself."""
    row = _conn().execute("SELECT sha, json FROM config_snapshot_items WHERE snapshot_id = ? AND environment_id = ? AND item_key = ?",
                          (snapshot_id, environment_id, item_key)).fetchone()
    if row is None:
        return None, "missing"
    if len(row["json"]) > MAX_ITEM_BYTES:
        return None, "too_large"
    if audit_store._content_sha256(row["json"]) != row["sha"] or (expect_sha is not None and row["sha"] != expect_sha):
        return None, "mismatch"
    return _json(row["json"]), None


def _snapshot_evidence(environment_id, snapshot_id, cache):
    """Snapshot id, time, kind, sha256 and its sealed manifest row (the export_config_snapshot shape without the other items)."""
    if snapshot_id in cache:
        return cache[snapshot_id]
    conn = _conn()
    snap = conn.execute("SELECT snapshot_id, kind, status, captured_at, item_count, sha256, manifest_id FROM config_snapshots WHERE environment_id = ? AND snapshot_id = ?",
                        (environment_id, snapshot_id)).fetchone()
    out = None
    if snap is not None:
        manifest = conn.execute("SELECT id, source, since, until, row_count, batch_hash, prev_manifest_hash, created_at, content_hash, entry_hash "
                                "FROM ingestion_manifests WHERE id = ? AND environment_id = ?", (snap["manifest_id"], environment_id)).fetchone()
        out = {"snapshot_id": snap["snapshot_id"], "kind": snap["kind"], "captured_at": snap["captured_at"], "item_count": snap["item_count"],
               "snapshot_sha256": snap["sha256"], "manifest": dict(manifest) if manifest else None}
    cache[snapshot_id] = out
    return out


# ---------------------------------------------------------------------------
# Attribution: event-first
# ---------------------------------------------------------------------------
# Config-change events of some types in a window. PINNED to (environment_id, event_type, published): the ORDER BY otherwise makes SQLite walk the whole
# environment's events by time and test each row's type (reviewed 2026-12-10). The test asserts the plan from this string.
EVENTS_SQL = ("SELECT uuid, event_type, published, actor_display_name, actor_alternate_id, outcome_result FROM events INDEXED BY idx_events_env_type_published "
              "WHERE environment_id = ? AND event_type IN ({ph}) AND published >= ? AND published <= ? ORDER BY published DESC LIMIT ?")


def _targets_for(conn, environment_id, rows):
    targets = {}
    uuids = [r["uuid"] for r in rows]
    for i in range(0, len(uuids), 500):
        chunk = uuids[i:i + 500]
        for t in conn.execute(f"SELECT uuid, target_id FROM event_targets WHERE environment_id = ? AND uuid IN ({','.join('?' for _ in chunk)})", (environment_id, *chunk)):
            targets.setdefault(t["uuid"], set()).add(t["target_id"])
    return targets


def _event_dicts(rows, targets):
    return [{"uuid": r["uuid"], "event_type": r["event_type"], "published": r["published"], "actor": r["actor_display_name"], "actor_login": r["actor_alternate_id"],
             "outcome": r["outcome_result"], "targets": targets.get(r["uuid"], set())} for r in rows]


def _events_in(environment_id, types, start, end):
    """Config-change events of these types published in [start, end], newest first, at most EVENT_CAP, with their target ids."""
    if not types or not start or not end:
        return [], False
    conn = _conn()
    ph = ",".join("?" for _ in types)
    rows = conn.execute(EVENTS_SQL.format(ph=ph), (environment_id, *types, start, end, EVENT_CAP + 1)).fetchall()
    capped = len(rows) > EVENT_CAP
    rows = rows[:EVENT_CAP]
    return _event_dicts(rows, _targets_for(conn, environment_id, rows)), capped


# 5.71.0: the evidence package reads every event of the window, never the newest EVENT_CAP only. One query per event type, in pages by (published, rowid) so
# each page is an index range scan and only one page of events is in memory at a time. PACKAGE_EVENT_CEILING is a failsafe, not a cap that truncates: a type
# with more events than this in one window stops the build (CapReached) instead of leaving some out.
EVENT_PAGE = 2000
PACKAGE_EVENT_CEILING = 20_000_000
EVENTS_PAGE_SQL = ("SELECT rowid AS rid, uuid, event_type, published, actor_display_name, actor_alternate_id, outcome_result FROM events "
                   "INDEXED BY idx_events_env_type_published WHERE environment_id = ? AND event_type = ? AND published >= ? AND published <= ? "
                   "AND (published, rowid) > (?, ?) ORDER BY published, rowid LIMIT ?")


class CapReached(Exception):
    """A read that must be complete reached its failsafe ceiling. The caller stops; nothing is left out silently."""


def _event_pages(environment_id, types, start, end, page=EVENT_PAGE, ceiling=None):
    """Yields lists of event dicts (the shape _events_in returns) that together hold every config-change event of these types in [start, end]."""
    if not types or not start or not end:
        return
    ceiling = PACKAGE_EVENT_CEILING if ceiling is None else ceiling
    conn = _conn()
    for etype in types:
        last_pub, last_rid, seen = "", -1, 0
        while True:
            rows = conn.execute(EVENTS_PAGE_SQL, (environment_id, etype, start, end, last_pub, last_rid, page)).fetchall()
            if not rows:
                break
            seen += len(rows)
            if seen > ceiling:
                raise CapReached(f"More than {ceiling:,} events of type {etype} fall in one Change history window; the package was not built.")
            yield _event_dicts(rows, _targets_for(conn, environment_id, rows))
            last_pub, last_rid = rows[-1]["published"], rows[-1]["rid"]
            if len(rows) < page:
                break


def _shift(iso, delta):
    try:
        dt = datetime.strptime(iso[:19], "%Y-%m-%dT%H:%M:%S").replace(tzinfo=timezone.utc) + delta
    except (TypeError, ValueError):
        return iso
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _in_core(window_from, seen_at, published):
    """The window proper: from the previous read up to, not including, this one (so an event at the instant of a read belongs to exactly one
    change). A window of no length (an object first seen) holds only an event at that very instant."""
    if window_from == seen_at:
        return published == window_from
    return window_from <= published < seen_at


def _position(row, published):
    """"in_window", "margin_before", "margin_after" or None (outside the margin too)."""
    wf, sa = row["window_from"], row["seen_at"]
    if _in_core(wf, sa, published):
        return "in_window"
    if _shift(wf, -EVENT_MARGIN) <= published < wf:
        return "margin_before"
    if sa <= published <= _shift(sa, EVENT_MARGIN):
        return "margin_after"
    return None


def _neighbours(environment_id, object_type, object_id, cache):
    """[(version number, version_id, window_from, seen_at)] of the kept changes of one object, for telling which change an event in a margin belongs to."""
    key = (object_type, object_id)
    if key not in cache:
        try:
            obj = _object(environment_id, object_type, object_id)
            changes = [r for r in _version_rows(environment_id, object_type, object_id) if not r["is_marker"]]
            numbers = _numbers(obj, changes)
            cache[key] = [(numbers[r["version_id"]], r["version_id"], r["window_from"], r["seen_at"]) for r in changes]
        except NotFound:
            cache[key] = []
    return cache[key]


def _attribute(environment_id, rows, per_row=EVENTS_PER_ROW, variant="screen", uncapped=False):
    """Adds "events" (core and margin events, up to EVENTS_PER_ROW, then the ones that belong to a neighbouring change), "events_total" (events inside the
    window only), "events_margin_total", "events_elsewhere_total", "events_reason", "events_capped" and "coverage" to each row dict (needs object_type,
    object_id, version_id, window_from, seen_at). One event query per object type for the page's widest window, then matched in memory.
    Each event carries "position": in_window, margin_before or margin_after (5 minutes either side: Okta's event time and OCW's read time can differ).
    A margin event that lies inside another change's window of the same object carries "belongs_to" and is counted for that change only.
    5.71.0: `per_row` is how many events a row lists (None: all of them, which the evidence package uses); `variant` "file" words the read-state texts
    for a file ("when this package was built ...") instead of a screen ("Sync ... now"). `uncapped` (the package): read every event of each
    window in pages instead of the newest EVENT_CAP; the returned "capped" is then always False and CapReached is raised if the failsafe is hit."""
    by_type = {}
    for r in rows:
        by_type.setdefault(r["object_type"], []).append(r)
    capped_any = False
    reasons = _reason_context(environment_id)
    neighbours = {}
    for otype, group in by_type.items():
        start = _shift(min(r["window_from"] for r in group), -EVENT_MARGIN)
        end = _shift(max(r["seen_at"] for r in group), EVENT_MARGIN)
        capped = False
        acc = {id(r): ([], [], []) for r in group}
        if uncapped:
            chunks = ((events, False) for events in _event_pages(environment_id, EVENT_TYPES.get(otype, ()), start, end))
        else:
            chunks = iter([_events_in(environment_id, EVENT_TYPES.get(otype, ()), start, end)])
        for events, was_capped in chunks:
            capped = capped or was_capped
            for r in group:
                core, margin, elsewhere = acc[id(r)]
                for e in events:
                    if r["object_id"] not in e["targets"]:
                        continue
                    pos = _position(r, e["published"])
                    if pos is None:
                        continue
                    item = {k: v for k, v in e.items() if k != "targets"}
                    item["position"] = pos
                    if pos == "in_window":
                        core.append(item)
                        continue
                    other = next((n for n in _neighbours(environment_id, otype, r["object_id"], neighbours)
                                  if n[1] != r.get("version_id") and _in_core(n[2], n[3], e["published"])), None)
                    if other is not None:
                        item["belongs_to"] = {"number": other[0], "version_id": other[1]}
                        elsewhere.append(item)
                    else:
                        margin.append(item)
        capped_any = capped_any or capped
        for r in group:
            core, margin, elsewhere = acc[id(r)]
            shown = (core + margin)[:per_row]
            r["events_total"] = len(core)
            r["events_margin_total"] = len(margin)
            r["events_elsewhere_total"] = len(elsewhere)
            r["events"] = shown + elsewhere[:per_row]
            r["events_capped"] = capped
            r["coverage"] = _coverage(reasons, r)
            r["events_reason"] = None if core else _no_event_reason(reasons, otype, r, variant)
    return capped_any


def _coverage(ctx, row):
    """Has OCW read the System Log for this window? {"state": "read" | "partial" | "not_read" | "unknown", "read_until"}. The log is read up to a
    watermark; a window that ends after it was not looked at yet, so an empty list there says nothing about what happened."""
    wm = ctx.get("watermark")
    if not wm:
        return {"state": "unknown", "read_until": None}
    if row["seen_at"] <= wm:
        state = "read"
    elif row["window_from"] > wm:
        state = "not_read"
    else:
        state = "partial"
    # a pass that stopped early, a reset followed by a re-read or a CSV import can leave events inside a window the watermark has not reached: the
    # events are real, but the window is not fully read, so it counts as partly read and its counts are hedged
    if state == "not_read" and (row.get("events_total") or 0) > 0:
        state = "partial"
    return {"state": state, "read_until": wm}


def _now_iso():
    """The current time in the archive's timestamp form (a function so tests can fix it)."""
    return audit_store._canonical_published(datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z")


def _reason_context(environment_id):
    conn = _conn()
    scope = conn.execute("SELECT ingestion_scope FROM sync_schedules WHERE environment_id = ?", (environment_id,)).fetchone()
    oldest = conn.execute("SELECT MIN(published) FROM events WHERE environment_id = ?", (environment_id,)).fetchone()[0]
    settings = ch.get_settings(environment_id)
    state = audit_store.get_sync_state(environment_id) or {}
    # the newest event seen stays behind in a quiet org: the time a completed pass had read up to (5.67.0) counts too. A server that has not synced on
    # 5.67.0 yet has no such time and falls back to the watermark alone.
    now_iso = _now_iso()
    synced = audit_store._canonical_published(state.get("last_synced_at")) if state.get("last_synced_at") else None
    read_through = audit_store._canonical_published(state.get("read_through")) if state.get("read_through") else None
    # a read_through later than now cannot be true (a wrong clock, a bad import): it is ignored rather than trusted. last_synced_at is Okta's
    # own event time, which may sit a little ahead of this server's clock: it is never dropped for that (tracker 191-15, 5.69.0).
    if read_through and now_iso and read_through > now_iso:
        read_through = None
    watermark = max([x for x in (synced, read_through) if x], default=None)
    return {"env": environment_id, "scope": (scope[0] if scope else "curated") or "curated", "oldest": oldest, "curated_since": settings.get("curated_since"),
            "watermark": watermark}


def read_state_text(state, read_until, seen_at, variant="screen"):
    """The sentence for a window the System Log was not (fully) read for: the one source of these texts. variant "screen" tells the person to sync;
    "file" (the evidence package, 5.71.0) says what the state was when the file was built. None for any other state."""
    if state == "not_read":
        if variant == "file":
            return f"Not read yet: when this package was built, the System Log had been read up to {_utc_minute(read_until)}, before this window starts."
        return f"Not read yet: the System Log has been read up to {_utc_minute(read_until)}, before this window starts. Sync the System Log to look for events in it."
    if state == "partial":
        if variant == "file":
            return (f"Partly read: when this package was built, the System Log had been read up to {_utc_minute(read_until)}; this window ends at "
                    f"{_utc_minute(seen_at)}.")
        return f"Partly read: the System Log has been read up to {_utc_minute(read_until)}; this window ends at {_utc_minute(seen_at)}. Sync the System Log to look for the rest."
    return None


def _no_event_reason(ctx, object_type, row, variant="screen"):
    """Why no archived event matches, when OCW knows. Returns {"code", "text"}; the text is the sentence the page shows."""
    cov = row.get("coverage") or _coverage(ctx, row)
    if cov["state"] == "not_read":
        return {"code": "not_read", "text": read_state_text("not_read", cov["read_until"], row["seen_at"], variant)}
    if cov["state"] == "partial":
        return {"code": "partly_read", "text": read_state_text("partial", cov["read_until"], row["seen_at"], variant)}
    types = EVENT_TYPES.get(object_type, ())
    if object_type == "okta_app" and "direct_users" not in (row.get("summary") or {}):
        types = tuple(t for t in types if not t.startswith("application.user_membership."))   # only a change to directly assigned users needs those events
    if object_type == "okta_device_assurance" and ctx["scope"] != "all":
        return {"code": "scope", "text": "No event found in OCW's archive. The archive keeps only compliance events, and device assurance policy events are not among them (Sync settings, What to ingest)."}
    if ctx["scope"] != "all" and any(not audit_store.is_curated_event_type(t) for t in types):
        return {"code": "scope", "text": "No event found in OCW's archive. The archive keeps only compliance events, and events about directly assigned users are not among them (Sync settings, What to ingest)."}
    if cov["state"] == "unknown":
        return {"code": "unknown_coverage", "text": "OCW has no record of reading the System Log for this window."}
    if ctx["curated_since"] and ctx["scope"] != "all" and row["window_from"] < ctx["curated_since"]:
        return {"code": "before_curation", "text": "No event found in OCW's archive. OCW did not keep these events before Change history was added (5.65.0)."}
    conn = _conn()
    # lower bound on started_at (a run lasts hours, not days): without it the index walks every older run of a busy schedule for each row
    gap = conn.execute("SELECT 1 FROM sync_runs WHERE environment_id = ? AND started_at >= ? AND started_at <= ? AND (finished_at IS NULL OR finished_at >= ?) "
                       "AND COALESCE(outcome, 'failed') NOT IN ('ok') LIMIT 1", (ctx["env"], _shift(row["window_from"], -timedelta(days=2)), row["seen_at"], row["window_from"])).fetchone()
    if gap:
        return {"code": "sync_gap", "text": "No event found in OCW's archive. A System Log sync did not finish in this window, so events may be missing."}
    if ctx["oldest"] and row["window_from"] < ctx["oldest"]:
        return {"code": "before_archive", "text": "No event found in OCW's archive. The archive starts after the start of this window."}
    return {"code": "none", "text": "No event found in OCW's archive for this window."}


def _utc_minute(iso):
    """"2026-12-11 10:44 UTC" from a stored ISO time."""
    return (iso or "")[:16].replace("T", " ") + " UTC" if iso else "an unknown time"


def _change_details(environment_id, uuid):
    """Okta's own change details for one event (policy.lifecycle.update only, per the live check of 2026-12-10), as clipped raw text read from the
    archived event at view time. Never stored, never parsed further."""
    row = _conn().execute("SELECT raw_json FROM events WHERE environment_id = ? AND uuid = ?", (environment_id, uuid)).fetchone()
    raw = _json(row["raw_json"], {}) if row else {}
    out = []
    for t in raw.get("target") or []:
        cd = t.get("changeDetails") if isinstance(t, dict) else None
        if isinstance(cd, dict) and ("from" in cd or "to" in cd):
            text = lambda v: json.dumps(v, sort_keys=True, ensure_ascii=False)[:CHANGE_DETAILS_CHARS]   # noqa: E731
            out.append({"from": text(cd.get("from")), "to": text(cd.get("to"))})
    return out[:3]


# ---------------------------------------------------------------------------
# The feed
# ---------------------------------------------------------------------------
def _cursor_encode(seen_at, version_id):
    return base64.urlsafe_b64encode(f"{seen_at}|{version_id}".encode()).decode()


def _cursor_decode(cursor):
    try:
        seen_at, vid = base64.urlsafe_b64decode(cursor.encode()).decode().split("|", 1)
        audit_store._canonical_published(seen_at) or (_ for _ in ()).throw(ValueError())
        return seen_at, int(vid)
    except Exception:
        raise BadRequest("The page cursor is not valid.")


def _like(text):
    return "%" + text.lower().replace("\\", "\\\\").replace("%", "\\%").replace("_", "\\_") + "%"


def _feed_filter(environment_id, type_, change, q, frm, to):
    where, params = ["v.environment_id = ?", "v.is_marker = 0"], [environment_id]
    if type_:
        types = TYPE_FILTERS.get(type_) or ((type_,) if type_ in ch.OBJECT_TYPES else None)
        if not types:
            raise BadRequest("type must be policy, app or one of the object types")
        where.append(f"v.object_type IN ({','.join('?' for _ in types)})")
        params += list(types)
    if change:
        if change not in ("added", "changed", "removed"):
            raise BadRequest("change must be added, changed or removed")
        where.append("v.change = ?")
        params.append(change)
    if q:
        if len(q) > 100:
            raise BadRequest("q is too long")
        where.append("(v.object_type, v.object_id) IN (SELECT object_type, object_id FROM history_objects WHERE environment_id = ? AND name_fold LIKE ? ESCAPE '\\')")
        params += [environment_id, _like(q)]
    try:
        lo, hi = audit_store.normalize_window(frm, to) if (frm or to) else (None, None)
    except ValueError as exc:
        raise BadRequest(str(exc))
    if lo is None:
        lo = _shift(datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z"), -timedelta(days=FEED_DEFAULT_DAYS))
    where.append("v.seen_at >= ?")
    params.append(lo)
    if hi:
        where.append("v.seen_at <= ?")
        params.append(hi)
    return where, params, lo, hi


def _row_dict(r):
    summary = _json(r["summary_json"], {})
    return {"version_id": r["version_id"], "object_type": r["object_type"], "object_label": OBJECT_LABELS.get(r["object_type"], r["object_type"]),
            "object_id": r["object_id"], "name": r["name"], "change": r["change"], "seen_at": r["seen_at"], "window_from": r["window_from"],
            "window_basis": r["window_basis"], "sealed_window_from": r["sealed_window_from"], "summary": summary,
            "what_changed": dd.summary_text(summary), "partial": bool(summary.get("unknown"))}


def feed(environment_id, type_=None, change=None, q=None, frm=None, to=None, cursor=None, limit=FEED_PAGE_DEFAULT, with_strip=True):
    conn = _conn()
    try:
        limit = int(limit)
    except (TypeError, ValueError):
        raise BadRequest("limit must be a number")
    limit = max(1, min(limit, FEED_PAGE_MAX))
    where, params, lo, hi = _feed_filter(environment_id, type_, change, q, frm, to)
    page_where, page_params = list(where), list(params)
    if cursor:
        seen_at, vid = _cursor_decode(cursor)
        page_where.append("(v.seen_at < ? OR (v.seen_at = ? AND v.version_id < ?))")
        page_params += [seen_at, seen_at, vid]
    rows = conn.execute("SELECT v.*, o.name FROM history_versions v LEFT JOIN history_objects o ON o.environment_id = v.environment_id AND o.object_type = v.object_type "
                        "AND o.object_id = v.object_id WHERE " + " AND ".join(page_where) + " ORDER BY v.seen_at DESC, v.version_id DESC LIMIT ?",
                        (*page_params, limit + 1)).fetchall()
    more = len(rows) > limit
    rows = rows[:limit]
    total = conn.execute("SELECT COUNT(*) FROM (SELECT 1 FROM history_versions v WHERE " + " AND ".join(where) + " LIMIT ?)", (*params, FEED_TOTAL_CAP + 1)).fetchone()[0]
    items = [_row_dict(r) for r in rows]
    _attribute(environment_id, items)
    return {"rows": items, "next_cursor": _cursor_encode(rows[-1]["seen_at"], rows[-1]["version_id"]) if more and rows else None,
            "total": min(total, FEED_TOTAL_CAP), "total_capped": total > FEED_TOTAL_CAP, "range": {"from": lo, "to": hi},
            "strip": strip(environment_id, lo, hi) if with_strip else None}


def strip(environment_id, lo=None, hi=None):
    """The evidence strip and the gap notes: when each kind was last read, the history state, failed reads in the range and the longest gap
    between reads. Indexed reads of the small tracked kinds only."""
    conn = _conn()
    kinds = {}
    for kind in ch.TRACKED_KINDS:
        last = conn.execute("SELECT captured_at, status FROM config_snapshots WHERE environment_id = ? AND kind = ? ORDER BY snapshot_id DESC LIMIT 1", (environment_id, kind)).fetchone()
        read = conn.execute("SELECT MAX(read_at) FROM history_reads WHERE environment_id = ? AND kind = ?", (environment_id, kind)).fetchone()[0]
        kinds[kind] = {"last_snapshot_at": last["captured_at"] if last else None, "last_status": last["status"] if last else None, "last_read_at": max(filter(None, [read, last["captured_at"] if last else None]), default=None)}
    gaps = []
    if lo:
        for r in conn.execute("SELECT kind, status, captured_at, meta_json FROM config_snapshots WHERE environment_id = ? AND kind IN (?, ?) AND status != 'ok' "
                              "AND captured_at >= ? AND captured_at <= ? ORDER BY captured_at DESC LIMIT 50", (environment_id, *ch.TRACKED_KINDS, lo, hi or "9999")):
            gaps.append({"kind": r["kind"], "at": r["captured_at"], "status": r["status"], "error_code": (_json(r["meta_json"], {}) or {}).get("error_code")})
    longest = None
    if lo:
        times = sorted({r[0] for r in conn.execute("SELECT captured_at FROM config_snapshots WHERE environment_id = ? AND kind = ? AND status = 'ok' AND captured_at >= ? "
                                                  "AND captured_at <= ? LIMIT 1000", (environment_id, ch.KIND_POLICIES, lo, hi or "9999"))}
                       | {r[0] for r in conn.execute("SELECT read_at FROM history_reads WHERE environment_id = ? AND kind = ? AND read_at >= ? AND read_at <= ? LIMIT 1000",
                                                    (environment_id, ch.KIND_POLICIES, lo, hi or "9999"))})
        best = None
        for a, b in zip(times, times[1:]):
            try:
                span = (datetime.strptime(b[:19], "%Y-%m-%dT%H:%M:%S") - datetime.strptime(a[:19], "%Y-%m-%dT%H:%M:%S")).total_seconds() / 3600
            except ValueError:
                continue
            if best is None or span > best[0]:
                best = (span, a, b)
        longest = {"hours": round(best[0], 1), "from": best[1], "to": best[2]} if best else None
    st = ch.status(environment_id, with_counts=False)      # no counts here: they scan the whole index and belong to the Settings card (GET status)
    return {"kinds": kinds, "gaps": gaps, "longest_gap": longest, "history": {"state": st["state"], "updated_at": st["updated_at"],
                                                                                   "kinds": {k: {"status": v["status"], "last_snapshot_id": v["last_snapshot_id"], "newest_snapshot_id": v["newest_snapshot_id"],
                                                                                                 "last_error_code": v["last_error_code"]} for k, v in st["kinds"].items()}},
            "versions_kept": st["settings"]["versions_kept"]}


# ---------------------------------------------------------------------------
# One object
# ---------------------------------------------------------------------------
def _object(environment_id, object_type, object_id):
    if object_type not in ch.OBJECT_TYPES or not isinstance(object_id, str) or not object_id or len(object_id) > 128:
        raise BadRequest("type and id are required")
    row = _conn().execute("SELECT * FROM history_objects WHERE environment_id = ? AND object_type = ? AND object_id = ?", (environment_id, object_type, object_id)).fetchone()
    if row is None:
        raise NotFound("That object is not in the change history.")
    return row


def _version_rows(environment_id, object_type, object_id):
    rows = _conn().execute(ch.VERSIONS_OF_OBJECT_SQL, (environment_id, object_type, object_id)).fetchall()
    return sorted(rows, key=lambda r: (r["seen_at"], r["snapshot_id"], r["version_id"]))


def _numbers(obj, changes):
    """version number of each kept change row: the baseline is v1 (an object first seen later is v1 at its "added" row)."""
    offset = 2 if obj["first_is_baseline"] else 1
    return {r["version_id"]: obj["versions_pruned"] + i + offset for i, r in enumerate(changes)}


def object_history(environment_id, object_type, object_id):
    obj = _object(environment_id, object_type, object_id)
    rows = _version_rows(environment_id, object_type, object_id)
    changes = [r for r in rows if not r["is_marker"]]
    numbers = _numbers(obj, changes)
    cache = {}
    out = []
    for r in reversed(rows):
        d = _row_dict({**dict(r), "name": obj["name"]})
        d["marker"] = bool(r["is_marker"])
        d["number"] = numbers.get(r["version_id"])
        d["parts"] = []
        for p in _json(r["parts_json"], []):
            part = {"part": p.get("part"), "sections": p.get("sections"), "item_key": p.get("item_key"), "after_sha": p.get("after_sha"), "before_sha": p.get("before_sha"),
                    "before_full": p.get("before_full")}
            part["after"] = _snapshot_evidence(environment_id, r["snapshot_id"], cache)
            part["before"] = _snapshot_evidence(environment_id, p["before_snapshot_id"], cache) if p.get("before_snapshot_id") else None
            d["parts"].append(part)
        out.append(d)
    items = [r for r in out if not r["marker"]]
    _attribute(environment_id, items)
    for d in items:
        if d["events"]:
            for e in d["events"]:
                if e["event_type"] == "policy.lifecycle.update":
                    e["change_details"] = _change_details(environment_id, e["uuid"])
    first = changes[0] if changes else None
    return {"object": {"object_type": object_type, "object_label": OBJECT_LABELS[object_type], "object_id": object_id, "name": obj["name"], "state": obj["state"],
                       "first_seen_at": obj["first_seen_at"], "first_is_baseline": bool(obj["first_is_baseline"]), "versions_pruned": obj["versions_pruned"],
                       "last_change_at": obj["last_change_at"], "versions_kept": ch.get_settings(environment_id)["versions_kept"],
                       "oldest_state_number": (numbers[first["version_id"]] - 1) if first and obj["first_is_baseline"] else None},
            "versions": out, "strip": strip(environment_id)}


# ---------------------------------------------------------------------------
# Diffs from sealed items
# ---------------------------------------------------------------------------
def _part_pointers_after(versions, upto, parts):
    """For each part, the sealed item that holds the object's state right after versions[upto]: the newest version at or before it that changed
    the part; if none did, the "before" of the oldest kept version that did."""
    out = {}
    for part in parts:
        found = None
        for v in reversed(versions[:upto + 1]):
            for p in _json(v["parts_json"], []):
                if p.get("part") == part and p.get("after_sha"):
                    found = (v["snapshot_id"], p["item_key"], p["after_sha"])
                    break
                if p.get("part") == part and v["change"] == "removed":
                    found = "removed"          # the object was no longer listed at this point: say so, never show the state before the removal as "after"
                    break
            if found:
                break
        if found is None:
            for v in versions:
                for p in _json(v["parts_json"], []):
                    if p.get("part") == part and p.get("before_snapshot_id"):
                        found = (p["before_snapshot_id"], p["item_key"], p["before_sha"])
                        break
                if found:
                    break
        out[part] = found
    return out


def _part_pointers_before_first(versions, parts):
    out = {}
    for part in parts:
        out[part] = None
        for v in versions:
            for p in _json(v["parts_json"], []):
                if p.get("part") == part and p.get("before_snapshot_id"):
                    out[part] = (p["before_snapshot_id"], p["item_key"], p["before_sha"])
                    break
            if out[part]:
                break
    return out


def diff(environment_id, object_type, object_id, version_id=None, from_id=None, to_id=None, _shared=None):
    """The diff of one version (its before and its after), or between the states after two versions of the same object. Ids are version ids
    of THIS object; anything else is not found."""
    if _shared is None:       # (the JSON export reads the object and its rows once and shares them across the versions it diffs)
        _shared = {"obj": _object(environment_id, object_type, object_id),
                   "rows": [r for r in _version_rows(environment_id, object_type, object_id) if not r["is_marker"]], "cache": {}}
    obj, rows, cache = _shared["obj"], _shared["rows"], _shared["cache"]
    index = {r["version_id"]: i for i, r in enumerate(rows)}
    parts_all = sorted({p.get("part") for r in rows for p in _json(r["parts_json"], []) if p.get("part")})

    def need(vid):
        try:
            vid = int(vid)
        except (TypeError, ValueError):
            raise BadRequest("version ids must be numbers")
        if vid not in index:
            raise NotFound("That version is not in this object's history.")
        return index[vid]

    if version_id is not None:
        i = need(version_id)
        v = rows[i]
        before = {}
        after = {}
        for p in _json(v["parts_json"], []):
            name = p.get("part")
            before[name] = (p["before_snapshot_id"], p["item_key"], p["before_sha"]) if p.get("before_snapshot_id") else None
            after[name] = (v["snapshot_id"], p["item_key"], p["after_sha"]) if p.get("after_sha") else ("removed" if v["change"] == "removed" else None)
        sections_by_part = {p.get("part"): p.get("sections") for p in _json(v["parts_json"], [])}
        before_full = {p.get("part"): p.get("before_full") for p in _json(v["parts_json"], [])}
        label = {"from": {"version_id": v["version_id"], "side": "before"}, "to": {"version_id": v["version_id"], "side": "after"}}
        title = {"change": v["change"], "seen_at": v["seen_at"], "window_from": v["window_from"], "window_basis": v["window_basis"]}
    else:
        k = need(to_id)
        if str(from_id) == "base":
            # the state before the oldest kept change: the oldest state that can be shown
            if not rows or not any(q.get("before_snapshot_id") for q in _json(rows[0]["parts_json"], [])):
                raise BadRequest("There is no earlier state to compare with.")
            before, after = _part_pointers_before_first(rows, parts_all), _part_pointers_after(rows, k, parts_all)
            label = {"from": {"version_id": None, "side": "base"}, "to": {"version_id": rows[k]["version_id"], "side": "after"}}
            title = {"change": "changed", "seen_at": rows[k]["seen_at"], "window_from": rows[0]["window_from"], "window_basis": rows[0]["window_basis"]}
        else:
            j = need(from_id)
            if j >= k:
                raise BadRequest("from must be an older version than to")
            before, after = _part_pointers_after(rows, j, parts_all), _part_pointers_after(rows, k, parts_all)
            label = {"from": {"version_id": rows[j]["version_id"], "side": "after"}, "to": {"version_id": rows[k]["version_id"], "side": "after"}}
            title = {"change": "changed", "seen_at": rows[k]["seen_at"], "window_from": rows[j]["seen_at"], "window_basis": "snapshot"}
        sections_by_part, before_full = {}, {}
    results, mismatch = [], False
    part_objs = {}      # 5.69.0: the sealed items each part's diff read (names of people come from them too)
    for name in sorted(set(before) | set(after)):
        b, a = before.get(name), after.get(name)
        entry = {"part": name, "before": None, "after": None, "ops": [], "unknown": [], "truncated": False, "error": None, "removed": None}
        objs = {}
        for side, ptr in (("before", b), ("after", a)):
            if ptr == "removed":
                entry["removed"] = side
                objs[side] = None
                continue
            if ptr is None:
                objs[side] = None
                continue
            entry[side] = _snapshot_evidence(environment_id, ptr[0], cache)
            item, reason = _sealed_item(environment_id, ptr[0], ptr[1], ptr[2])
            if reason:
                entry["error"] = {"code": reason, "message": EVIDENCE_MISMATCH if reason == "mismatch" else
                                  "The sealed item could not be read." if reason == "missing" else "The sealed item is too large to show here."}
                mismatch = mismatch or reason == "mismatch"
                break
            objs[side] = item
        if entry["error"] is None:
            carried = None
            bf = (before_full.get(name) or {})
            if bf:
                carried = {}
                for sec, ptr in bf.items():
                    old, why = _sealed_item(environment_id, ptr["snapshot_id"], (b or a)[1], ptr["sha"])
                    if why:
                        entry["error"] = {"code": why, "message": EVIDENCE_MISMATCH if why == "mismatch" else "The sealed item could not be read."}
                        mismatch = mismatch or why == "mismatch"
                        break
                    secs, _u, _n = dd.project(object_type, name, old)
                    if sec in secs:
                        carried[sec] = secs[sec]
            if entry["error"] is None:
                if objs.get("before") is None and objs.get("after") is None and not entry["removed"]:
                    continue
                part_objs[name] = [o for o in objs.values() if o]
                res = dd.diff_sections(object_type, name, objs.get("before") or {}, objs.get("after") or {}, sections=sections_by_part.get(name) or None,
                                       before_sections=carried)
                entry.update({"ops": [] if entry["removed"] else res["ops"], "unknown": res["unknown"], "truncated": res["truncated"]})   # a removed object has no fields to list
                entry["net_change"] = sorted(bf) if bf else []
        results.append(entry)
    people_all, people_note = _people_for_parts(environment_id, results, part_objs, title.get("seen_at"))
    ids = sorted({o["id"] for part in results for o in part["ops"] if o.get("section") == "app_ids" and isinstance(o.get("id"), str)})[:200]
    names = {}
    if ids:
        names = {r["object_id"]: r["name"] for r in _conn().execute(
            f"SELECT object_id, name FROM history_objects WHERE environment_id = ? AND object_type = 'okta_app' AND object_id IN ({','.join('?' for _ in ids)})", (environment_id, *ids))}
    return {"object": {"object_type": object_type, "object_id": object_id, "name": obj["name"]}, "title": title, **label, "parts": results, "names": names,
            "people": people_all, "people_note": people_note, "evidence_mismatch": mismatch, "message": EVIDENCE_MISMATCH if mismatch else None}


def _people_for_parts(environment_id, results, part_objs, seen_at):
    """5.69.0: the names of the Okta users and groups a diff shows by id, per part (`part["people"]`) and as one map for the whole diff.
    From stored data only (see change_history_names). Never raises: a failed lookup leaves the ids as they are."""
    from change_history_names import MAX_IDS, collect_ids, label_of, resolve
    try:
        per_part, every = {}, []
        for part in results:
            ids = collect_ids(part["ops"], ordered=True)         # only what the screen shows: an id that is merely in a sealed item is not looked up or sent
            per_part[part["part"]] = ids
            every.extend(ids)
        every = list(dict.fromkeys(every))                     # first appearance first, so the cap drops the last ids shown, not a sorted tail
        found, counts = resolve(environment_id, every, seen_at, [o for objs in part_objs.values() for o in objs])
        for part in results:
            part["people"] = {i: {**found[i], "label": label_of(found[i])} for i in per_part[part["part"]] if i in found}
        everyone = {i: {**p, "label": label_of(p)} for i, p in found.items()}
        note = {"ids": counts["total"], "named": len(everyone), "unnamed": counts["total"] - len(everyone),
                "capped": counts["total"] > MAX_IDS}
        return everyone, note
    except Exception:  # noqa: BLE001  (names are a convenience: a failure shows the ids, as before)
        for part in results:
            part.setdefault("people", {})
        return {}, {"ids": 0, "named": 0, "unnamed": 0, "capped": False}


# ---------------------------------------------------------------------------
# Exports
# ---------------------------------------------------------------------------
# The notes of the JSON export, kept as constants because the evidence package's Change history README quotes the events and coverage notes (5.71.0:
# one source for the texts, so a package and the screen's export cannot word them differently).
EXPORT_TIMES_NOTE = ("Times are UTC (ISO 8601). window_basis 'read' means the lower bound comes from OCW's own log of reads (not sealed); 'snapshot' means the previous sealed snapshot. ")
EXPORT_NAMES_NOTE = ("Names: `names` maps an app id the diff shows to the app's name; where a diff shows an Okta user or group by id, `people` (in each diff part and in the version) gives the name and login (never the e-mail address) that OCW's own stored snapshots held. A name can be older than the version: `details_as_of` is the date of the snapshot it came from, and for a user Okta has deactivated or no longer has, `okta_status`, `missing_since` and `notation` say what the snapshots show. An id with no entry has no stored name. ")
EXPORT_EVENTS_NOTE = ("Who made a change is not recorded here: the events are System Log events for this object. `events` lists the events inside the window (position in_window) and "
                      "events_total counts them. `events_nearby` lists events up to 5 minutes outside it (margin_before or margin_after, because Okta's event time and OCW's read time can "
                      "differ); one that lies inside another change's window has belongs_to and is counted there, not here. ")
EXPORT_COVERAGE_NOTE = ("system_log_coverage says whether OCW had read the System Log for the window: read, partial or not_read (then an empty list says nothing about what "
                        "happened), unknown when no read is recorded; read_until is the time up to which the log had been read. When system_log_coverage is not read, events_total is a count so far, not a total.")


def export_object(environment_id, object_type, object_id):
    """JSON with, per version, the pointers and seals an auditor needs to re-check it offline, plus the values computed now."""
    hist = object_history(environment_id, object_type, object_id)
    versions = [v for v in hist["versions"] if not v["marker"]][:EXPORT_MAX_VERSIONS]
    out = []
    shared = {"obj": _object(environment_id, object_type, object_id), "rows": [r for r in _version_rows(environment_id, object_type, object_id) if not r["is_marker"]], "cache": {}}
    for v in versions:
        d = diff(environment_id, object_type, object_id, version_id=v["version_id"], _shared=shared)
        out.append({"number": v["number"], "change": v["change"], "seen_at": v["seen_at"], "window_from": v["window_from"], "window_basis": v["window_basis"],
                    "sealed_window_from": v["sealed_window_from"], "summary": v["summary"], "deriver_version": ch.DERIVER_VERSION,
                    "parts": v["parts"], "diff": d["parts"], "names": d["names"], "people": d["people"], "people_note": d["people_note"],
                    "evidence_mismatch": d["evidence_mismatch"],
                    "events": [e for e in v["events"] if e.get("position") == "in_window"],
                    "events_nearby": [e for e in v["events"] if e.get("position") != "in_window"], "events_total": v["events_total"], "events_margin_total": v["events_margin_total"],
                    "events_elsewhere_total": v["events_elsewhere_total"], "events_reason": v["events_reason"], "system_log_coverage": v["coverage"]})
    return {"format": "opa-compliance-wizard-change-history/1", "header": EXPORT_HEADER, "exported_at": datetime.now(timezone.utc).isoformat(),
            "object": hist["object"], "versions": out, "truncated": len(hist["versions"]) > len(versions), "versions_total": len(hist["versions"]), "versions_exported": len(versions),
            "note": EXPORT_TIMES_NOTE + EXPORT_NAMES_NOTE + EXPORT_EVENTS_NOTE + EXPORT_COVERAGE_NOTE
                    + (f" Only the newest {len(versions):,} of {len(hist['versions']):,} versions are in this file." if len(hist["versions"]) > len(versions) else "")}


def feed_total(environment_id, type_=None, change=None, q=None, frm=None, to=None):
    """How many rows the filtered feed holds, uncapped (a count over the indexed rows; the CSV says so when its file holds fewer)."""
    where, params, _lo, _hi = _feed_filter(environment_id, type_, change, q, frm, to)
    return _conn().execute("SELECT COUNT(*) FROM (SELECT 1 FROM history_versions v WHERE " + " AND ".join(where) + " LIMIT ?)",
                           (*params, FEED_TOTAL_EXPORT_CAP + 1)).fetchone()[0]


def csv_cap_note(total, sent):
    """The last row of a CSV that stops at the cap (None when the file holds every row)."""
    if total <= sent:
        return None
    of = f"more than {FEED_TOTAL_EXPORT_CAP:,}" if total > FEED_TOTAL_EXPORT_CAP else f"{total:,}"
    return (f"Note: this file holds the newest {sent:,} of {of} rows (the export stops at {EXPORT_MAX_VERSIONS:,}). "
            "Narrow the date range or the filters and export again to get the rest.")


def csv_note_row(note):
    """5.71.0: the cap note as a row of the feed CSV. It sits in "What changed" with the kind of object "(note)", so a filter on the kind finds it
    (until 5.70.0 it was in the first column)."""
    row = [""] * len(CSV_COLUMNS)
    row[CSV_COLUMNS.index("Kind of object")] = "(note)"
    row[CSV_COLUMNS.index("What changed")] = note
    return row


CSV_COLUMNS = ("Seen after (UTC)", "Seen by (UTC)", "Window basis", "Kind of object", "Name", "Object id", "Change", "What changed", "System Log events", "Not fully read")


def _csv_events_text(r):
    """The "System Log events" cell: who, from the events inside the window only (never a margin or neighbour event), or why there are none."""
    if not r["events_total"]:
        return (r["events_reason"] or {}).get("text", "")
    names = sorted({e["actor_login"] for e in r["events"] if e.get("position") == "in_window" and e.get("actor_login")})
    n = r["events_total"]
    so_far = " so far" if (r.get("coverage") or {}).get("state", "read") != "read" else ""      # the log was not fully read for this window: a floor, not a total
    if len(names) == 1:
        return f"{names[0]} · {n} event(s){so_far}"
    if names:
        return f"{names[0]} and {len(names) - 1} others · {n} events{so_far}"
    return f"{n} event(s){so_far}"


def csv_row(r):
    """The ten cells of one attributed feed row (a dict from feed() or _attribute), in CSV_COLUMNS order. The feed CSV and the evidence package's
    changes.csv build their first ten cells here."""
    return [r["window_from"], r["seen_at"], r["window_basis"], r["object_label"], r["name"] or "", r["object_id"], r["change"], r["what_changed"],
            _csv_events_text(r), "yes" if r["partial"] else ""]


def iter_feed_csv_rows(environment_id, type_=None, change=None, q=None, frm=None, to=None):
    """Up to EXPORT_MAX_VERSIONS rows of the filtered feed, a page at a time, as lists of strings."""
    cursor, sent = None, 0
    while sent < EXPORT_MAX_VERSIONS:
        page = feed(environment_id, type_, change, q, frm, to, cursor, FEED_PAGE_MAX, with_strip=False)   # the strip is for a screen, not for every page of a file
        for r in page["rows"]:
            if sent >= EXPORT_MAX_VERSIONS:
                return
            yield csv_row(r)
            sent += 1
        cursor = page["next_cursor"]
        if not cursor:
            return
