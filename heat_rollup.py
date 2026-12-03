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
    finish in the audit log (see docs/upgrading.md for the exact command on a server).
  * Rollback. A previous release cannot keep the counts, and cannot record its version, so each rollup remembers the evidence-chain
    head it last saw (chain_seen). At start-up a rollup whose environment's head differs (events were written, or the archive was
    deleted and imported again, by something that did not update the counts) is thrown away and built again.

Only curated events are counted. Curated events are never pruned by retention or the size cap (audit_store.prune_events), so the
counts stay consistent with the archive; a row re-flagged as curated at start-up moves into the rollup in the same transaction
(reflag_adjust); deleting an environment's archive deletes its rollup rows (ARCHIVE_TABLES).

Reading: heat_map() reads at most 13 weeks of hourly rows (about 2,200) and groups them into weekday x hour cells in the viewer's
time zone, so daylight-saving changes land in the right local hour.
"""
import json
import os
import re
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

import audit_store

CHUNK_ROWIDS = 100_000
WINDOW_WEEKS = 13
BUILDING, READY = "building", "ready"
_build_locks_guard = threading.Lock()
_build_locks = {}
# `+environment_id` stops SQLite choosing the environment index (which walks every row of the environment on each chunk, so the build
# would be quadratic): the rowid range is read directly. tests/test_heat_map_5580.py asserts the plan.
_PUBLISHED_OK = "published GLOB '[0-9][0-9][0-9][0-9]-[0-9][0-9]-[0-9][0-9]T[0-9][0-9]*'"


CHUNK_SQL = ("SELECT substr(published, 1, 13), COUNT(*) FROM events WHERE rowid > ? AND rowid <= ? AND +environment_id = ? AND is_curated = 1 "
             "AND " + _PUBLISHED_OK + " GROUP BY 1")


# Events of one environment above its watermark, two ways. A small gap between the watermark and the newest row of the whole table (the usual
# case for a busy environment) is read as a rowid range, which touches only that gap; a large gap (an idle environment next to a busy one)
# goes through the environment index, whose size is that environment's own and not the archive's. Either alone is slow for the other case
# (an idle environment's range scan walked every newer row of every environment: 13 s at 3M rows). tests/test_heat_map_5580.py asserts both plans.
ABOVE_RANGE_SQL = "SELECT MAX(rowid) FROM events WHERE rowid > ? AND +environment_id = ?"
ABOVE_INDEX_SQL = "SELECT MAX(rowid) FROM events WHERE environment_id = ? AND rowid > ?"
ABOVE_RANGE_LIMIT = 200_000


def events_above(conn, environment_id, watermark):
    top = conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM events").fetchone()[0]
    if top <= watermark:
        return None
    if top - watermark <= ABOVE_RANGE_LIMIT:
        return conn.execute(ABOVE_RANGE_SQL, (watermark, environment_id)).fetchone()[0]
    return conn.execute(ABOVE_INDEX_SQL, (environment_id, watermark)).fetchone()[0]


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


def _chain_head(conn, environment_id):
    row = conn.execute("SELECT head_hash FROM chain_heads WHERE environment_id = ?", (environment_id,)).fetchone()
    return row[0] if row else ""


def verify_watermarks():
    """Start-up check (audit_store.init_db). A rollup is discarded and built again from the archive when
      * its environment's chain head is not the one it last saw (something that does not keep the counts wrote to the archive: a
        previous release after a rollback, including an archive delete followed by a new import that reuses row numbers), or
      * events of its environment sit above its watermark.
    Returns the environment ids sent back to be built."""
    conn = audit_store._get_connection()
    sent_back = []
    for st in conn.execute("SELECT environment_id, last_rowid, chain_seen, status FROM heat_rollup_state").fetchall():
        env = st["environment_id"]
        above = events_above(conn, env, st["last_rowid"])
        drift = st["chain_seen"] is None or st["chain_seen"] != _chain_head(conn, env)
        if not (above or drift):
            continue
        with audit_store._db_lock:
            for t in ("heat_hour_counts", "heat_rollup_state"):
                conn.execute(f"DELETE FROM {t} WHERE environment_id = ?", (env,))
            conn.commit()
        sent_back.append(env)
    return sent_back


def environments_to_build(now=None):
    """Environment ids that hold events but whose rollup is missing or not finished, leaving out those waiting for a retry."""
    conn = audit_store._get_connection()
    now_iso = (now or datetime.now(timezone.utc)).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    skip = {r[0] for r in conn.execute("SELECT environment_id FROM heat_rollup_state WHERE status = ? OR (retry_at IS NOT NULL AND retry_at > ?)", (READY, now_iso))}
    out, last = [], ""
    while True:  # one index probe per environment (a plain DISTINCT would walk every event on each scheduler poll)
        row = conn.execute("SELECT environment_id FROM events WHERE environment_id > ? ORDER BY environment_id LIMIT 1", (last,)).fetchone()
        if row is None:
            return out
        last = row[0]
        if last not in skip:
            out.append(last)


def _lock_for(environment_id):
    with _build_locks_guard:
        return _build_locks.setdefault(environment_id, threading.Lock())


def refresh(environment_id, max_chunks=None, chunk_rowids=None, progress=None):
    """Builds or resumes this environment's rollup from the stored events. One chunk of rows is one transaction under the archive
    write lock (so an import can never slip between reading a chunk and moving the watermark); between chunks the job's stop flag is
    honoured and the lock is released. Idempotent: re-running adds nothing already counted. Returns
    {"events_counted", "chunks", "ready", "max_lock_ms"}; a second caller while one build runs returns at once with "busy": True."""
    lock = _lock_for(environment_id)
    if not lock.acquire(blocking=False):
        return {"events_counted": 0, "chunks": 0, "ready": False, "busy": True}
    try:
        return _refresh_locked(environment_id, max_chunks, chunk_rowids, progress)
    finally:
        lock.release()


def _refresh_locked(environment_id, max_chunks=None, chunk_rowids=None, progress=None):
    chunk = chunk_rowids or CHUNK_ROWIDS
    conn = audit_store._get_connection()
    from create_secret_folders import checkpoint
    counted = chunks = 0
    max_hold = 0.0
    while max_chunks is None or chunks < max_chunks:
        checkpoint()
        with audit_store._db_lock:
            held = time.perf_counter()
            try:
                conn.execute("BEGIN IMMEDIATE")
                st = _state(conn, environment_id)
                top = conn.execute("SELECT COALESCE(MAX(rowid), 0) FROM events").fetchone()[0]
                now = _now_iso()
                if st is None:
                    conn.execute("INSERT INTO heat_rollup_state (environment_id, status, last_rowid, target_rowid, started_at, updated_at, chain_seen) "
                                 "VALUES (?, ?, 0, ?, ?, ?, ?)", (environment_id, BUILDING, top, now, now, _chain_head(conn, environment_id)))
                    st = _state(conn, environment_id)
                if st["status"] == READY:
                    conn.rollback()
                    return {"events_counted": counted, "chunks": chunks, "ready": True, "max_lock_ms": round(max_hold * 1000, 1)}
                end = min(st["last_rowid"] + chunk, top)
                counts = {r[0]: r[1] for r in conn.execute(CHUNK_SQL, (st["last_rowid"], end, environment_id))}
                _add_counts(conn, environment_id, counts)
                n = sum(counts.values())
                done = end >= top
                conn.execute(
                    "UPDATE heat_rollup_state SET last_rowid = ?, target_rowid = MAX(target_rowid, ?), events_counted = events_counted + ?, "
                    "status = ?, completed_at = ?, updated_at = ?, fail_count = ?, last_error = ?, retry_at = ? WHERE environment_id = ?",
                    (max(end, st["last_rowid"]), top, n, READY if done else BUILDING, now if done else None, now,
                     0 if done else st["fail_count"], None if done else st["last_error"], None if done else st["retry_at"], environment_id))
                conn.commit()
            except Exception:
                conn.rollback()
                raise
            finally:
                max_hold = max(max_hold, time.perf_counter() - held)
        counted += n
        chunks += 1
        if progress:
            progress(status(environment_id))
        if done:
            return {"events_counted": counted, "chunks": chunks, "ready": True, "max_lock_ms": round(max_hold * 1000, 1)}
    return {"events_counted": counted, "chunks": chunks, "ready": False, "max_lock_ms": round(max_hold * 1000, 1)}


def rebuild(environment_id, **kw):
    """Throws this environment's rollup away and builds it again from the archive."""
    _wipe(environment_id)
    return refresh(environment_id, **kw)


def _has_events(conn, environment_id):
    return conn.execute("SELECT 1 FROM events WHERE environment_id = ? LIMIT 1", (environment_id,)).fetchone() is not None


def status(environment_id):
    """{"state": "none" | "building" | "failed" | "ready", "progress": 0..1, "events_counted", and for "failed" "error" and "retry_at"}.
    "none" means this environment has archived no events at all (there is nothing to build, and nothing to wait for);
    events with no rollup yet are "building" (the scheduler is about to start it)."""
    conn = audit_store._get_connection()
    st = _state(conn, environment_id)
    if st is None:
        return {"state": BUILDING if _has_events(conn, environment_id) else "none", "progress": 0.0, "events_counted": 0}
    if st["status"] == READY:
        return {"state": READY, "progress": 1.0, "events_counted": st["events_counted"]}
    span = max(st["target_rowid"], 1)
    out = {"state": BUILDING, "progress": round(min(st["last_rowid"] / span, 0.99), 2), "events_counted": st["events_counted"]}
    if st["last_error"]:
        out.update(state="failed", error=st["last_error"], retry_at=st["retry_at"])
    return out


RETRY_FIRST_SECS, RETRY_CAP_SECS = 300, 6 * 3600


def _reason(exc):
    import sqlite3
    if isinstance(exc, sqlite3.Error):
        return "the archive database could not be read"
    if isinstance(exc, OSError):
        return "the disk could not be read"
    return "an unexpected error occurred"


def record_failure(environment_id, exc, now=None):
    """Remembers that a build failed and when it will be tried again: 5 minutes, doubling each time, at most 6 hours."""
    now = now or datetime.now(timezone.utc)
    conn = audit_store._get_connection()
    with audit_store._db_lock:
        st = _state(conn, environment_id)
        fails = (st["fail_count"] if st else 0) + 1
        retry = (now + timedelta(seconds=min(RETRY_FIRST_SECS * 2 ** (fails - 1), RETRY_CAP_SECS))).strftime("%Y-%m-%dT%H:%M:%S.000Z")
        if st is None:
            conn.execute("INSERT INTO heat_rollup_state (environment_id, status, last_rowid, target_rowid, started_at, updated_at, chain_seen, fail_count, last_error, retry_at) "
                         "VALUES (?, ?, 0, 0, ?, ?, ?, ?, ?, ?)", (environment_id, BUILDING, _now_iso(), _now_iso(), _chain_head(conn, environment_id), fails, _reason(exc), retry))
        else:
            conn.execute("UPDATE heat_rollup_state SET fail_count = ?, last_error = ?, retry_at = ?, updated_at = ? WHERE environment_id = ?",
                         (fails, _reason(exc), retry, _now_iso(), environment_id))
        conn.commit()
    return retry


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
    if st["state"] == "failed":
        out["error"] = {"message": st["error"], "retry_at": st["retry_at"]}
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
    """The audited run behind the scheduler tick, the capture-job runner and the support command. Start and finish are logged only once
    the build has the environment's build lock (a second caller returns {"busy": True} and logs nothing). A stop (the job's cancel
    flag) is logged as stopped. A failure is logged once as heat_map.build_failed and remembered with a retry time that backs off
    (record_failure); it is returned, not raised, so the caller does not log it a second time."""
    import create_secret_folders as engine
    lock = _lock_for(environment_id)
    if not lock.acquire(blocking=False):
        engine.job_outcome("skipped")
        return {"events_counted": 0, "chunks": 0, "ready": False, "busy": True}
    try:
        detail = {"name": environment_name, "trigger": trigger}
        engine.log_audit_event(actor_email, actor_sub, "heat_map.build_started", {**detail, "from_progress": status(environment_id)["progress"]})
        try:
            result = _refresh_locked(environment_id)
        except engine.JobCancelled:
            engine.job_outcome("cancelled")
            engine.log_audit_event(actor_email, actor_sub, "heat_map.build_stopped", detail)
            return {"events_counted": 0, "chunks": 0, "ready": False, "stopped": True}
        except Exception as exc:
            engine.job_outcome("failed", exc)
            retry = record_failure(environment_id, exc)
            engine.log_audit_event(actor_email, actor_sub, "heat_map.build_failed", {**detail, "error": type(exc).__name__, "retry_at": retry})
            return {"events_counted": 0, "chunks": 0, "ready": False, "failed": True, "error": _reason(exc), "retry_at": retry}
        engine.job_outcome("ok", rows=result.get("events_counted"))
        engine.log_audit_event(actor_email, actor_sub, "heat_map.build_finished",
                               {**detail, "events_counted": result["events_counted"], "chunks": result["chunks"], "max_lock_ms": result["max_lock_ms"]})
        return result
    finally:
        lock.release()


def _wipe(environment_id):
    conn = audit_store._get_connection()
    with audit_store._db_lock:
        for t in ("heat_hour_counts", "heat_rollup_state"):
            conn.execute(f"DELETE FROM {t} WHERE environment_id = ?", (environment_id,))
        conn.commit()


def main(argv):
    """python heat_rollup.py status | build <environment-id> | rebuild <environment-id>

    Run it as the account that runs the server, with the same data folder (on a server: sudo -u ocw env OPA_DATA_DIR=/var/lib/opa-compliance-wizard
    <venv>/bin/python heat_rollup.py status). `status` lists the environment ids that have archived events."""
    if len(argv) < 2 or argv[1] not in ("status", "rebuild", "build") or (argv[1] != "status" and len(argv) < 3):
        print(main.__doc__)
        return 2
    path = audit_store._audit_db_path()
    if not os.path.exists(path):
        print(f"No archive database was found at {path}. Nothing was changed. Set OPA_DATA_DIR (or OPA_AUDIT_DB_PATH) to the server's "
              "data folder and run this as the account that runs the server.", file=sys.stderr)
        return 2
    audit_store.init_db()
    conn = audit_store._get_connection()
    if argv[1] == "status":
        envs, last = [], ""
        while True:
            row = conn.execute("SELECT environment_id FROM events WHERE environment_id > ? ORDER BY environment_id LIMIT 1", (last,)).fetchone()
            if row is None:
                break
            last = row[0]
            envs.append(last)
        for e in envs:
            print(json.dumps({"environment_id": e, **status(e)}))
        if not envs:
            print("This archive holds no events yet.")
        return 0
    env = argv[2]
    if not _has_events(conn, env):
        print("No archived events carry that environment id. Nothing was changed. Run `status` to list the environment ids.", file=sys.stderr)
        return 2
    if argv[1] == "rebuild":
        _wipe(env)
    try:
        import create_secret_folders as engine
        name = (engine.list_all_environments().get(env) or {}).get("name")
    except Exception:
        name = None  # the environment list is only for the audit entry's label
    result = build_job(env, name, trigger="support command", actor_email="support command")
    if result.get("busy"):
        print("A build of this environment is already running on this computer; try again when it finishes.", file=sys.stderr)
        return 1
    print(json.dumps({**result, **status(env)}))
    return 0 if result.get("ready") else 1


if __name__ == "__main__":
    sys.exit(main(sys.argv))
