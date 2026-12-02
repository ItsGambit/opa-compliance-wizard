"""The Overview's events heat map (5.58.0): a precomputed rollup, built by this server's own Python, never in the browser and never
while a page is being served.

What is stored (audit_store migration 15): `heat_hour_counts`, one row per environment and UTC hour holding how many curated events
the archive has for that hour (counts only; no names, no event content), and `heat_rollup_state`, which says how far the rollup has
read (a rowid watermark) and whether the one-time build from the existing archive has finished.

How it stays current:
  * Import time. audit_store._insert_rows (the one place events enter the archive: System Log syncs, CSV imports) calls
    record_ingest() inside the same transaction that writes the events, so the counts and the events commit or roll back together.
  * One-time build. After an upgrade the archive already holds events; build() folds them in rowid chunks, each chunk its own
    transaction (bounded memory, safe to stop, resumes from the watermark, idempotent). The server's scheduler thread starts it
    through the existing capture-job runner when an environment is not built yet, and every refresh also calls refresh().
  * Support. `python heat_rollup.py rebuild <environment-id>` rebuilds one environment from the archive and logs the start and the
    finish in the audit log.

Only curated events are counted. Curated events are never pruned by retention or the size cap (audit_store.prune_events), so the
counts stay consistent with the archive; a row re-flagged as curated at start-up moves into the rollup in the same transaction
(reflag_adjust); deleting an environment's archive deletes its rollup rows (ARCHIVE_TABLES).

Reading: heat_map() reads at most 13 weeks of hourly rows (about 2,200) and groups them into weekday x hour cells in the viewer's
time zone, so daylight-saving changes land in the right local hour.
"""
import json
import re
import sys
import threading
from datetime import datetime, timedelta, timezone

import audit_store

CHUNK_ROWIDS = 250_000
WINDOW_WEEKS = 13
BUILDING, READY = "building", "ready"
_build_locks_guard = threading.Lock()
_build_locks = {}
_PUBLISHED_OK = "published GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]*'"


def _now_iso():
    return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")


def _add_counts(conn, environment_id, counts):
    if counts:
        conn.executemany(
            "INSERT INTO heat_hour_counts (environment_id, hour_utc, events) VALUES (?, ?, ?) "
            "ON CONFLICT(environment_id, hour_utc) DO UPDATE SET events = events + excluded.events",
            [(environment_id, h, c) for h, c in counts.items() if c])


def _state(conn, environment_id):
    return conn.execute("SELECT * FROM heat_rollup_state WHERE environment_id = ?", (environment_id,)).fetchone()


def record_ingest(conn, environment_id, rows, top_rowid):
    """Called by audit_store._insert_rows inside its transaction and lock, after new events were inserted. `rows` is one
    (UTC hour, rowid) per new curated event; `top_rowid` the highest rowid the batch added (curated or not).
    The rollup always holds exactly the curated events at or below its watermark (last_rowid). Built: the batch is added and the
    watermark moves over it. Still building: only rows the build has already passed are added (it will read the rest itself)."""
    state = _state(conn, environment_id)
    if state is None:
        return
    if state["status"] == READY:
        counts = {}
        for hour, _rid in rows:
            counts[hour] = counts.get(hour, 0) + 1
        _add_counts(conn, environment_id, counts)
        conn.execute("UPDATE heat_rollup_state SET last_rowid = MAX(last_rowid, ?), events_counted = events_counted + ?, updated_at = ? "
                     "WHERE environment_id = ?", (top_rowid, len(rows), _now_iso(), environment_id))
        return
    passed = [h for h, rid in rows if rid <= state["last_rowid"]]
    if passed:
        counts = {}
        for hour in passed:
            counts[hour] = counts.get(hour, 0) + 1
        _add_counts(conn, environment_id, counts)
        conn.execute("UPDATE heat_rollup_state SET events_counted = events_counted + ?, updated_at = ? WHERE environment_id = ?",
                     (len(passed), _now_iso(), environment_id))


def reflag_adjust(conn, environment_id, types):
    """audit_store.reflag_curated_rows is about to mark stored events of these types as curated: add the ones the rollup has
    already passed, in the same transaction (the others are read with their new flag when the build reaches them)."""
    state = _state(conn, environment_id)
    if state is None:
        return
    marks = ",".join("?" for _ in types)
    counts = {r[0]: r[1] for r in conn.execute(
        f"SELECT substr(published, 1, 13), COUNT(*) FROM events WHERE environment_id = ? AND is_curated = 0 AND rowid <= ? "
        f"AND event_type IN ({marks}) AND {_PUBLISHED_OK} GROUP BY 1", (environment_id, state["last_rowid"], *types))}
    _add_counts(conn, environment_id, counts)
    if counts:
        conn.execute("UPDATE heat_rollup_state SET events_counted = events_counted + ? WHERE environment_id = ?",
                     (sum(counts.values()), environment_id))


def verify_watermarks():
    """Start-up check (audit_store.init_db): a built rollup that finds events of its environment above its watermark was left behind
    by something that wrote the archive without it (an older release after a rollback); it goes back to 'building' and resumes from
    the watermark. Returns the environment ids sent back."""
    conn = audit_store._get_connection()
    sent_back = []
    for st in conn.execute("SELECT environment_id, last_rowid FROM heat_rollup_state WHERE status = ?", (READY,)).fetchall():
        top = conn.execute("SELECT MAX(rowid) FROM events WHERE environment_id = ? AND rowid > ?", (st["environment_id"], st["last_rowid"])).fetchone()[0]
        if top:
            with audit_store._db_lock:
                conn.execute("UPDATE heat_rollup_state SET status = ?, target_rowid = ?, completed_at = NULL, updated_at = ? WHERE environment_id = ?",
                             (BUILDING, top, _now_iso(), st["environment_id"]))
                conn.commit()
            sent_back.append(st["environment_id"])
    return sent_back


def environments_to_build():
    """Environment ids that hold events but whose rollup is missing or not finished."""
    conn = audit_store._get_connection()
    done = {r[0] for r in conn.execute("SELECT environment_id FROM heat_rollup_state WHERE status = ?", (READY,))}
    out, last = [], ""
    while True:  # one index probe per environment (a plain DISTINCT would walk every event on each scheduler poll)
        row = conn.execute("SELECT environment_id FROM events WHERE environment_id > ? ORDER BY environment_id LIMIT 1", (last,)).fetchone()
        if row is None:
            return out
        last = row[0]
        if last not in done:
            out.append(last)


def _lock_for(environment_id):
    with _build_locks_guard:
        return _build_locks.setdefault(environment_id, threading.Lock())


def refresh(environment_id, max_chunks=None, chunk_rowids=None, progress=None):
    """Builds or resumes this environment's rollup from the stored events. One chunk of rows is one transaction under the archive
    write lock (so an import can never slip between reading a chunk and moving the watermark); between chunks the job's stop flag is
    honoured and the lock is released. Idempotent: re-running adds nothing already counted. Returns
    {"events_counted", "chunks", "ready"}; a second caller while one build runs returns immediately with "busy": True."""
    chunk = chunk_rowids or CHUNK_ROWIDS
    lock = _lock_for(environment_id)
    if not lock.acquire(blocking=False):
        return {"events_counted": 0, "chunks": 0, "ready": False, "busy": True}
    try:
        conn = audit_store._get_connection()
        from create_secret_folders import checkpoint
        counted = chunks = 0
        while max_chunks is None or chunks < max_chunks:
            checkpoint()
            with audit_store._db_lock:
                try:
                    conn.execute("BEGIN IMMEDIATE")
                    st = _state(conn, environment_id)
                    top = conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM events").fetchone()[0]
                    now = _now_iso()
                    if st is None:
                        conn.execute("INSERT INTO heat_rollup_state (environment_id, status, last_rowid, target_rowid, started_at, updated_at) "
                                     "VALUES (?, ?, 0, ?, ?, ?)", (environment_id, BUILDING, top, now, now))
                        st = _state(conn, environment_id)
                    if st["status"] == READY:
                        conn.rollback()
                        return {"events_counted": counted, "chunks": chunks, "ready": True}
                    end = min(st["last_rowid"] + chunk, top)
                    counts = {r[0]: r[1] for r in conn.execute(
                        f"SELECT substr(published, 1, 13), COUNT(*) FROM events WHERE environment_id = ? AND is_curated = 1 "
                        f"AND rowid > ? AND rowid <= ? AND {_PUBLISHED_OK} GROUP BY 1", (environment_id, st["last_rowid"], end))}
                    _add_counts(conn, environment_id, counts)
                    n = sum(counts.values())
                    done = end >= top
                    conn.execute(
                        "UPDATE heat_rollup_state SET last_rowid = ?, target_rowid = MAX(target_rowid, ?), events_counted = events_counted + ?, "
                        "status = ?, completed_at = ?, updated_at = ? WHERE environment_id = ?",
                        (max(end, st["last_rowid"]), top, n, READY if done else BUILDING, now if done else None, now, environment_id))
                    conn.commit()
                except Exception:
                    conn.rollback()
                    raise
            counted += n
            chunks += 1
            if progress:
                progress(status(environment_id))
            if done:
                return {"events_counted": counted, "chunks": chunks, "ready": True}
        return {"events_counted": counted, "chunks": chunks, "ready": False}
    finally:
        lock.release()


def rebuild(environment_id, **kw):
    """Throws this environment's rollup away and builds it again from the archive."""
    conn = audit_store._get_connection()
    with audit_store._db_lock:
        for t in ("heat_hour_counts", "heat_rollup_state"):
            conn.execute(f"DELETE FROM {t} WHERE environment_id = ?", (environment_id,))
        conn.commit()
    return refresh(environment_id, **kw)


def status(environment_id):
    """{"state": "none"|"building"|"ready", "progress": 0..1, "events_counted"}."""
    st = _state(audit_store._get_connection(), environment_id)
    if st is None:
        return {"state": "none", "progress": 0.0, "events_counted": 0}
    if st["status"] == READY:
        return {"state": READY, "progress": 1.0, "events_counted": st["events_counted"]}
    span = max(st["target_rowid"], 1)
    return {"state": BUILDING, "progress": round(min(st["last_rowid"] / span, 0.99), 2), "events_counted": st["events_counted"]}


def _zone(name):
    """(ZoneInfo or UTC, the name actually used). An unknown or unavailable zone falls back to UTC and says so."""
    if isinstance(name, str) and _ZONE_RE.match(name):
        try:
            from zoneinfo import ZoneInfo
            return ZoneInfo(name), name
        except Exception:  # unknown name, or no time-zone database on this machine (Windows without tzdata)
            pass
    return timezone.utc, "UTC"


_ZONE_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_+\-]*(/[A-Za-z0-9_+\-]+){0,2}$")
DAY_NAMES = ("Mon", "Tue", "Wed", "Thu", "Fri", "Sat", "Sun")


def heat_map(environment_id, tz_name=None, end=None, weeks=WINDOW_WEEKS):
    """The weekday x hour grid for the `weeks` weeks ending at `end` (default now), in the named time zone, from the rollup only.
    cells[d][h]: d 0 = Monday, h 0..23 local hour. Counts only."""
    end = (end or datetime.now(timezone.utc)).astimezone(timezone.utc)
    start = (end - timedelta(weeks=weeks)).replace(minute=0, second=0, microsecond=0)
    zone, zone_name = _zone(tz_name)
    st = status(environment_id)
    out = {"state": st["state"], "progress": st["progress"], "timezone": zone_name, "weeks": weeks,
           "from": start.strftime("%Y-%m-%dT%H:00:00Z"), "to": end.strftime("%Y-%m-%dT%H:%M:%SZ"), "days": list(DAY_NAMES),
           "cells": None, "total": 0, "max": 0, "busiest": None}
    if st["state"] != READY:
        return out
    cells = [[0] * 24 for _ in range(7)]
    conn = audit_store._get_connection()
    for hour, n in conn.execute("SELECT hour_utc, events FROM heat_hour_counts WHERE environment_id = ? AND hour_utc >= ? AND hour_utc <= ? AND events > 0",
                                (environment_id, start.strftime("%Y-%m-%dT%H"), end.strftime("%Y-%m-%dT%H"))):
        local = datetime.strptime(hour, "%Y-%m-%dT%H").replace(tzinfo=timezone.utc).astimezone(zone)
        cells[local.weekday()][local.hour] += n
    out["cells"] = cells
    out["total"] = sum(map(sum, cells))
    out["max"] = max(max(r) for r in cells)
    if out["max"]:
        best = max(((cells[d][h], d, h) for d in range(7) for h in range(24)), key=lambda t: (t[0], -t[1], -t[2]))
        out["busiest"] = {"day": best[1], "hour": best[2], "events": best[0]}
    return out


def build_job(environment_id, environment_name=None, trigger="scheduled", actor_email=None, actor_sub=None):
    """The audited run behind the scheduler tick, the capture job and the support command: start and finish are logged."""
    import create_secret_folders as engine
    before = status(environment_id)
    engine.log_audit_event(actor_email, actor_sub, "heat_map.build_started", {"name": environment_name, "trigger": trigger, "from_progress": before["progress"]})
    try:
        result = refresh(environment_id)
    except Exception as exc:
        engine.log_audit_event(actor_email, actor_sub, "heat_map.build_failed", {"name": environment_name, "trigger": trigger, "error": type(exc).__name__})
        raise
    if result.get("busy"):
        return result
    engine.log_audit_event(actor_email, actor_sub, "heat_map.build_stopped" if not result["ready"] else "heat_map.build_finished",
                           {"name": environment_name, "trigger": trigger, "events_counted": result["events_counted"], "chunks": result["chunks"]})
    return result


def main(argv):
    """python heat_rollup.py status | rebuild <environment-id> | build <environment-id>"""
    if len(argv) < 2 or argv[1] not in ("status", "rebuild", "build") or (argv[1] != "status" and len(argv) < 3):
        print(main.__doc__)
        return 2
    audit_store.init_db()
    if argv[1] == "status":
        envs = {r[0] for r in audit_store._get_connection().execute("SELECT DISTINCT environment_id FROM events")}
        for e in sorted(envs):
            print(json.dumps({"environment_id": e, **status(e)}))
        return 0
    env = argv[2]
    if argv[1] == "rebuild":
        conn = audit_store._get_connection()
        with audit_store._db_lock:
            for t in ("heat_hour_counts", "heat_rollup_state"):
                conn.execute(f"DELETE FROM {t} WHERE environment_id = ?", (env,))
            conn.commit()
    result = build_job(env, trigger="support command", actor_email="support command")
    print(json.dumps({**result, **status(env)}))
    return 0 if result.get("ready") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
