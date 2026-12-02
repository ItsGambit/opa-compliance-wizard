"""5.58.0: the Overview events heat map is read from a precomputed hour-by-hour rollup (heat_rollup.py), never counted while a page is served."""
import json
import random
import sqlite3
from datetime import datetime, timedelta, timezone

import pytest

import audit_store
import create_secret_folders as engine
import heat_rollup as hr
from test_http_authz_matrix import ADMIN, OWNER_A, OWNER_B, _call, _seed_owner_a_with_session, _who, matrix_server  # noqa: F401,E402

ENV = "88888888-8888-8888-8888-888888888888"
OTHER = "99999999-9999-9999-9999-999999999999"
CURATED = "user.session.start"
NOISE = "app.fiction.noise"


@pytest.fixture
def db(tmp_audit_store, tmp_environments_file):
    audit_store.init_db()


def _iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + "%03dZ" % (dt.microsecond // 1000)


def _ev(n, when, etype=CURATED):
    raw = {"uuid": f"ev-{n}", "eventType": etype, "published": _iso(when), "actor": {"id": "00uA", "alternateId": "a@example.com", "displayName": "A"},
           "outcome": {"result": "SUCCESS"}, "target": []}
    return audit_store._normalize_live_event(raw)


def _put(env, events, scope="all"):
    audit_store._insert_rows(audit_store._get_connection(), env, events, scope)


def _brute(env):
    """The truth, counted straight from the events."""
    rows = audit_store._get_connection().execute(
        "SELECT substr(published, 1, 13) AS h, COUNT(*) AS n FROM events WHERE environment_id = ? AND is_curated = 1 GROUP BY 1", (env,)).fetchall()
    return {r["h"]: r["n"] for r in rows}


def _rolled(env):
    rows = audit_store._get_connection().execute("SELECT hour_utc, events FROM heat_hour_counts WHERE environment_id = ? AND events > 0", (env,)).fetchall()
    return {r["hour_utc"]: r["events"] for r in rows}


def _random_events(seed, n, start, days, first=0):
    rnd = random.Random(seed)
    return [_ev(first + i, start + timedelta(seconds=rnd.randrange(days * 86400)), rnd.choice([CURATED, CURATED, NOISE])) for i in range(n)]


START = datetime(2026, 1, 1, tzinfo=timezone.utc)


def test_the_rollup_matches_a_brute_force_count_on_random_data(db):
    for seed in range(5):
        env = f"env-{seed}"
        _put(env, _random_events(seed, 400, START, 60, first=seed * 1000))
        assert hr.refresh(env)["ready"]
        assert _rolled(env) == _brute(env) and sum(_rolled(env).values()) > 0


def test_new_imports_update_the_rollup_in_the_same_transaction(db):
    assert hr.status(ENV)["state"] == "none"
    _put(ENV, _random_events(1, 100, START, 10))
    hr.refresh(ENV)
    assert hr.status(ENV)["state"] == "ready"
    _put(ENV, _random_events(2, 300, START, 10, first=5000))
    assert _rolled(ENV) == _brute(ENV)           # no refresh() call: the import itself did it
    _put(ENV, _random_events(2, 300, START, 10, first=5000))   # the same events again: nothing counted twice
    assert _rolled(ENV) == _brute(ENV)


def test_an_import_that_fails_leaves_neither_events_nor_counts(db, monkeypatch):
    _put(ENV, _random_events(1, 50, START, 5))
    hr.refresh(ENV)
    before, events = dict(_rolled(ENV)), audit_store._get_connection().execute("SELECT COUNT(*) FROM events").fetchone()[0]

    def boom(*a):
        raise RuntimeError("disk full")
    with monkeypatch.context() as m:
        m.setattr(hr, "record_ingest", boom)
        with pytest.raises(RuntimeError):
            _put(ENV, _random_events(9, 20, START, 5, first=9000))
    assert audit_store._get_connection().execute("SELECT COUNT(*) FROM events").fetchone()[0] == events
    assert _rolled(ENV) == before == _brute(ENV)


def test_the_build_is_resumable_idempotent_and_survives_imports_between_chunks(db):
    _put(ENV, _random_events(3, 900, START, 30))
    first = hr.refresh(ENV, max_chunks=1, chunk_rowids=200)
    assert first["ready"] is False and hr.status(ENV)["state"] == "building" and 0 < hr.status(ENV)["progress"] < 1
    _put(ENV, _random_events(4, 300, START, 30, first=7000))      # arrives while the build is part-way
    _put(OTHER, _random_events(5, 50, START, 30, first=8000))     # and another environment's rows share the rowid space
    while not hr.refresh(ENV, max_chunks=1, chunk_rowids=200)["ready"]:
        pass
    assert _rolled(ENV) == _brute(ENV)
    again = hr.refresh(ENV)
    assert again["ready"] and again["events_counted"] == 0 and _rolled(ENV) == _brute(ENV)
    assert hr.rebuild(ENV)["ready"] and _rolled(ENV) == _brute(ENV)       # a rebuild lands on the same numbers


def test_a_new_event_that_reuses_a_rowid_the_build_already_passed_is_still_counted(db):
    conn = audit_store._get_connection()
    _put(ENV, [_ev(i, START + timedelta(hours=i), CURATED) for i in range(89)] + [_ev(1000 + i, START + timedelta(hours=i), NOISE) for i in range(111)])
    hr.refresh(ENV, max_chunks=1, chunk_rowids=100)                 # the build has passed rowid 100, 200 rows exist
    conn.execute("DELETE FROM events WHERE environment_id = ? AND is_curated = 0", (ENV,)); conn.commit()   # what a retention prune does
    _put(ENV, [_ev(5000 + i, START + timedelta(days=3, hours=i), CURATED) for i in range(5)])   # SQLite hands out the freed low rowids again
    assert conn.execute("SELECT MIN(rowid) FROM events WHERE uuid = 'ev-5000'").fetchone()[0] <= 100
    while not hr.refresh(ENV, max_chunks=1, chunk_rowids=100)["ready"]:
        pass
    assert _rolled(ENV) == _brute(ENV)


def test_a_second_caller_while_a_build_runs_does_not_start_another(db):
    _put(ENV, _random_events(3, 50, START, 3))
    lock = hr._lock_for(ENV)
    lock.acquire()
    try:
        assert hr.refresh(ENV).get("busy") is True
    finally:
        lock.release()


def test_events_with_an_unreadable_time_are_left_out(db):
    conn = audit_store._get_connection()
    _put(ENV, [_ev(1, START)])
    conn.execute("INSERT INTO events (uuid, environment_id, event_type, published, is_curated, raw_json) VALUES ('odd', ?, ?, 'garbage', 1, '{}')", (ENV, CURATED))
    conn.commit()
    hr.refresh(ENV)
    assert sum(_rolled(ENV).values()) == 1


# ---- time zones ----
def _grid(tz, events, end=None):
    _put(ENV, events)
    hr.refresh(ENV)
    return hr.heat_map(ENV, tz, end or datetime(2026, 12, 1, tzinfo=timezone.utc), weeks=52)


def test_utc_and_a_named_zone_bucket_the_same_events_differently(db):
    ev = [_ev(1, datetime(2026, 6, 10, 2, 30, tzinfo=timezone.utc))]   # a Wednesday 02:30 UTC = Tuesday 19:30 in Los Angeles (UTC-7 in June)
    assert _grid("UTC", ev)["cells"][2][2] == 1
    la = hr.heat_map(ENV, "America/Los_Angeles", datetime(2026, 12, 1, tzinfo=timezone.utc), weeks=52)
    assert la["cells"][1][19] == 1 and la["timezone"] == "America/Los_Angeles" and la["cells"][2][2] == 0


def test_the_spring_forward_day_has_no_two_oclock_hour(db):
    # 2026-03-08: Los Angeles clocks jump from 02:00 to 03:00 at 10:00 UTC.
    ev = [_ev(i, datetime(2026, 3, 8, 9, 0, tzinfo=timezone.utc) + timedelta(minutes=30 * i)) for i in range(0, 6)]  # 09:00 .. 11:30 UTC
    cells = _grid("America/Los_Angeles", ev)["cells"]
    sunday = cells[6]
    assert sunday[1] == 2 and sunday[2] == 0 and sunday[3] == 2 and sunday[4] == 2 and sum(sunday) == 6    # 01:xx (PST), none at 02, 03:xx and 04:xx (PDT)


def test_the_fall_back_day_counts_the_repeated_hour_once_per_event(db):
    # 2026-11-01: 01:00-02:00 happens twice (08:00-10:00 UTC), both on a Sunday.
    ev = [_ev(i, datetime(2026, 11, 1, 8, 15, tzinfo=timezone.utc) + timedelta(minutes=45 * i)) for i in range(0, 4)]  # 08:15, 09:00, 09:45, 10:30 UTC
    sunday = _grid("America/Los_Angeles", ev)["cells"][6]
    assert sunday[1] == 3 and sunday[2] == 1 and sum(sunday) == 4


@pytest.mark.parametrize("bad", [None, "", "Not/AZone", "../../etc/passwd", "x" * 200, "UTC; DROP", 5])
def test_an_unknown_zone_name_falls_back_to_utc(db, bad):
    assert _grid(bad, [_ev(1, START)])["timezone"] == "UTC"


def test_only_the_window_is_read_and_the_payload_has_counts_only(db):
    end = datetime(2026, 12, 1, tzinfo=timezone.utc)
    ev = [_ev(1, end - timedelta(days=10)), _ev(2, end - timedelta(days=200)), _ev(3, end + timedelta(days=3))]
    _put(ENV, ev)
    hr.refresh(ENV)
    m = hr.heat_map(ENV, "UTC", end)
    assert set(m) == {"state", "progress", "timezone", "weeks", "from", "to", "days", "cells", "total", "max", "busiest"}
    assert m["total"] == 1 and m["max"] == 1 and len(m["cells"]) == 7 and all(len(r) == 24 for r in m["cells"]) and m["busiest"]["events"] == 1
    assert "a@example.com" not in json.dumps(m) and "ev-" not in json.dumps(m)


def test_building_and_none_states_carry_no_cells(db):
    assert hr.heat_map(ENV, "UTC")["state"] == "none"
    _put(ENV, _random_events(3, 600, START, 30))
    hr.refresh(ENV, max_chunks=1, chunk_rowids=100)
    m = hr.heat_map(ENV, "UTC")
    assert m["state"] == "building" and m["cells"] is None and 0 < m["progress"] < 1


# ---- retention, re-flagging, deletion, rollback ----
def test_retention_pruning_leaves_the_rollup_consistent_with_the_archive(db):
    old = datetime.now(timezone.utc) - timedelta(days=400)
    ev = _random_events(6, 300, old, 30) + _random_events(7, 200, datetime.now(timezone.utc) - timedelta(days=20), 10, first=3000)
    _put(ENV, ev)
    hr.refresh(ENV)
    before_noise = audit_store._get_connection().execute("SELECT COUNT(*) FROM events WHERE environment_id = ? AND is_curated = 0", (ENV,)).fetchone()[0]
    res = audit_store.prune_events(ENV, retention_days=90)
    assert res["pruned"] > 0 and before_noise > 0
    assert _rolled(ENV) == _brute(ENV) and sum(_rolled(ENV).values()) > 0


def test_a_size_cap_prune_keeps_it_consistent_too(db):
    _put(ENV, _random_events(8, 300, datetime.now(timezone.utc) - timedelta(days=30), 20))
    hr.refresh(ENV)
    audit_store.prune_events(ENV, max_size_mb=0)
    assert _rolled(ENV) == _brute(ENV)


def test_reflagging_stored_events_as_curated_moves_them_into_the_rollup(db, monkeypatch):
    _put(ENV, _random_events(9, 300, START, 20))
    hr.refresh(ENV)
    monkeypatch.setitem(audit_store.COMPLIANCE_EVENT_TYPES, NOISE, "session_activity")
    assert audit_store.reflag_curated_rows() > 0
    assert _rolled(ENV) == _brute(ENV)


def test_reflagging_while_the_build_is_part_way_does_not_double_count(db, monkeypatch):
    _put(ENV, _random_events(9, 600, START, 20))
    hr.refresh(ENV, max_chunks=1, chunk_rowids=150)
    monkeypatch.setitem(audit_store.COMPLIANCE_EVENT_TYPES, NOISE, "session_activity")
    audit_store.reflag_curated_rows()
    while not hr.refresh(ENV, max_chunks=1, chunk_rowids=150)["ready"]:
        pass
    assert _rolled(ENV) == _brute(ENV)


def test_deleting_an_environments_archive_deletes_its_rollup(db):
    _put(OTHER, _random_events(1, 40, START, 3))
    hr.refresh(OTHER)
    assert _rolled(OTHER)
    audit_store.purge_environment_archive(OTHER)
    c = audit_store._get_connection()
    assert not c.execute("SELECT 1 FROM heat_hour_counts WHERE environment_id = ?", (OTHER,)).fetchone()
    assert not c.execute("SELECT 1 FROM heat_rollup_state WHERE environment_id = ?", (OTHER,)).fetchone()


def test_events_written_while_an_older_release_ran_are_caught_up_at_start(db):
    _put(ENV, _random_events(1, 100, START, 5))
    hr.refresh(ENV)
    conn = audit_store._get_connection()
    ev = _ev(99999, START + timedelta(hours=3))
    conn.execute("INSERT INTO events (uuid, environment_id, event_type, published, is_curated, raw_json) VALUES (?, ?, ?, ?, 1, '{}')",
                 ("old-release", ENV, CURATED, ev[2]))   # what the previous release does: no rollup
    conn.commit()
    assert _rolled(ENV) != _brute(ENV)
    assert hr.verify_watermarks() == [ENV] and hr.status(ENV)["state"] == "building"
    assert ENV in hr.environments_to_build()
    assert hr.refresh(ENV)["ready"] and _rolled(ENV) == _brute(ENV)


def test_environments_to_build_lists_only_unfinished_ones(db):
    _put(ENV, _random_events(1, 20, START, 2))
    _put(OTHER, _random_events(2, 20, START, 2, first=500))
    hr.refresh(OTHER)
    assert hr.environments_to_build() == [ENV]


# ---- the previous release still works on a migrated database ----
def test_the_migration_adds_tables_only(db):
    c = audit_store._get_connection()
    names = {r[0] for r in c.execute("SELECT name FROM sqlite_master WHERE type = 'table'")}
    assert {"heat_hour_counts", "heat_rollup_state"} <= names
    assert json.load(open(__import__("os").path.join(__import__("os").path.dirname(audit_store.__file__), "server", "schema_migrations.json")))["migrations"]["15"]["rollback_safe"] is True


# ---- audit + support command ----
def test_the_support_command_rebuilds_one_environment_and_logs_it(db, tmp_audit_log, capsys):
    _put(ENV, _random_events(1, 200, START, 5))
    assert hr.main(["heat_rollup.py", "rebuild", ENV]) == 0
    out = json.loads(capsys.readouterr().out.strip().splitlines()[-1])
    assert out["state"] == "ready" and out["events_counted"] == sum(_rolled(ENV).values())
    actions = [e["action"] for e in engine.read_audit_log()]
    assert "heat_map.build_started" in actions and "heat_map.build_finished" in actions
    assert hr.main(["heat_rollup.py"]) == 2
    assert hr.main(["heat_rollup.py", "status"]) == 0


def test_the_scheduler_hands_an_unbuilt_environment_to_the_heat_build_runner(db, monkeypatch):
    from server import serve
    _put(ENV, _random_events(1, 30, START, 2))
    started = []
    monkeypatch.setattr(serve, "_start_heat_build", lambda *a, **k: started.append(a[:1]) or True)
    serve._heat_map_tick()
    assert started == [(ENV,)]
    hr.refresh(ENV)
    started.clear()
    serve._heat_map_tick()
    assert started == []


def test_the_scheduler_waits_while_that_environments_refresh_is_running(db, monkeypatch):
    from server import serve
    _put(ENV, _random_events(1, 30, START, 2))
    started = []
    monkeypatch.setattr(serve, "_start_heat_build", lambda *a, **k: started.append(a) or True)
    monkeypatch.setitem(serve._sync_jobs, ENV, {"status": "running"})
    serve._heat_map_tick()
    assert started == []


def test_the_heat_build_runner_builds_without_credentials_and_frees_its_slot(db, tmp_audit_log):
    from server import serve
    _put(ENV, _random_events(1, 60, START, 2))
    serve._run_heat_build(ENV, "dev", "cid")
    assert hr.status(ENV)["state"] == "ready" and ENV not in serve._heat_builds


def test_a_running_heat_build_does_not_make_capture_now_say_a_capture_is_running(db, monkeypatch):
    from server import serve
    serve._capture_jobs.clear()
    monkeypatch.setattr(serve.threading, "Thread", lambda *a, **k: type("T", (), {"start": lambda self: None})())
    with serve._heat_builds_lock:
        serve._heat_builds.add(ENV)
    try:
        assert serve._start_heat_build(ENV, "dev") is False                      # one heat build per environment
        assert serve._start_capture_job(ENV, "dev", None, "mfa_aggregates", None, None, None, None, None) is True   # but a capture starts
    finally:
        with serve._heat_builds_lock:
            serve._heat_builds.discard(ENV)
        serve._capture_jobs.clear()


# ---- review fixes ----
def test_an_environment_with_no_events_says_none_and_never_builds_or_polls(db):
    m = hr.heat_map(ENV, "UTC")
    assert m["state"] == "none" and m["cells"] is None
    assert hr.environments_to_build() == []
    _put(OTHER, _random_events(1, 10, START, 2))
    assert hr.heat_map(OTHER, "UTC")["state"] == "building"          # events but no rollup yet is a build that is about to start
    assert hr.environments_to_build() == [OTHER]


def test_the_chunk_query_reads_the_rowid_range_not_the_environment_index(db):
    _put(ENV, _random_events(1, 200, START, 5))
    plan = " ".join(r[3] for r in audit_store._get_connection().execute("EXPLAIN QUERY PLAN " + hr.CHUNK_SQL, (0, 100, ENV)))
    assert "INTEGER PRIMARY KEY" in plan and "rowid>" in plan and "idx_events_env" not in plan, plan


def test_the_build_reports_how_long_it_held_the_archive_lock(db):
    _put(ENV, _random_events(1, 200, START, 5))
    r = hr.refresh(ENV)
    assert r["ready"] and isinstance(r["max_lock_ms"], float) and r["max_lock_ms"] >= 0


def test_a_rollback_that_deleted_and_re_imported_the_archive_is_rebuilt_at_the_next_start(db, monkeypatch):
    _put(ENV, _random_events(1, 300, START, 10))
    hr.refresh(ENV)
    conn = audit_store._get_connection()
    seen = conn.execute("SELECT chain_seen FROM heat_rollup_state WHERE environment_id = ?", (ENV,)).fetchone()[0]
    with monkeypatch.context() as m:       # the previous release: events and the chain are written, the counts are not kept
        m.setattr(hr, "record_ingest", lambda *a: None)
        for t in ("event_targets", "events", "manifest_entries", "chain_heads", "ingestion_manifests"):
            conn.execute(f"DELETE FROM {t} WHERE environment_id = ?", (ENV,))
        conn.commit()
        rows = [audit_store._normalize_live_event({"uuid": f"n-{i}", "eventType": CURATED, "published": _iso(START + timedelta(days=40, minutes=i * 7)),
                                                   "actor": {"id": "a", "alternateId": "a@example.com", "displayName": "A"}, "outcome": {"result": "SUCCESS"}, "target": []}) for i in range(120)]
        _put(ENV, rows)
        audit_store._record_ingestion_manifest(conn, ENV, "live_sync", None, None, [(r[0], 1, "x") for r in rows])
    conn.execute("UPDATE heat_rollup_state SET chain_seen = ? WHERE environment_id = ?", (seen, ENV)); conn.commit()   # the old release never touches it
    assert _rolled(ENV) != _brute(ENV)                  # the drift is real: old counts, new events, row numbers reused
    assert hr.verify_watermarks() == [ENV]              # the new release starts, sees a different chain head
    assert hr.status(ENV)["state"] == "building" and hr.environments_to_build() == [ENV]
    assert hr.refresh(ENV)["ready"] and _rolled(ENV) == _brute(ENV)


def test_normal_imports_and_restarts_do_not_trigger_a_rebuild(db):
    _put(ENV, _random_events(1, 100, START, 5))
    hr.refresh(ENV)
    conn = audit_store._get_connection()
    rows = _random_events(2, 50, START, 5, first=900)
    _put(ENV, rows)
    audit_store._record_ingestion_manifest(conn, ENV, "live_sync", None, None, [(r[0], 1, "x") for r in rows])
    assert hr.verify_watermarks() == [] and hr.status(ENV)["state"] == "ready" and _rolled(ENV) == _brute(ENV)


def _seen_and_head(env):
    c = audit_store._get_connection()
    return (c.execute("SELECT chain_seen FROM heat_rollup_state WHERE environment_id = ?", (env,)).fetchone()[0],
            c.execute("SELECT head_hash FROM chain_heads WHERE environment_id = ?", (env,)).fetchone()[0])


class _FakeClient:
    def __init__(self, events):
        self.events = events

    def get_system_log_page(self, path):
        return [], None

    def get_system_log(self, since, until, limit, sort_order, max_pages):
        ev, self.events = self.events, []
        return ev, True


def _live(i, when):
    return {"uuid": f"s-{i}", "eventType": CURATED, "published": _iso(when), "actor": {"id": "a", "alternateId": "a@example.com", "displayName": "A"},
            "outcome": {"result": "SUCCESS"}, "target": []}


def test_a_configuration_snapshot_does_not_make_the_next_start_rebuild_the_counts(db):
    _put(ENV, _random_events(1, 100, START, 5))
    audit_store._record_ingestion_manifest(audit_store._get_connection(), ENV, "live_sync", None, None, [])
    hr.refresh(ENV)
    audit_store.record_config_snapshot(ENV, "okta_admins", [("k", {"id": "1"})])      # what every refresh does
    seen, head = _seen_and_head(ENV)
    assert seen == head
    assert hr.verify_watermarks() == [] and hr.status(ENV)["state"] == "ready"


@pytest.mark.parametrize("path", ["config_snapshot", "live_sync", "csv_import", "sync_recovery", "any_manifest"])
def test_every_path_that_writes_a_manifest_updates_the_noted_chain_head(db, tmp_path, path):
    _put(ENV, _random_events(1, 20, START, 2))
    audit_store._record_ingestion_manifest(audit_store._get_connection(), ENV, "live_sync", None, None, [])
    hr.refresh(ENV)
    before = _seen_and_head(ENV)
    assert before[0] == before[1]
    if path == "config_snapshot":
        audit_store.record_config_snapshot(ENV, "okta_admins", [("k", {"id": "1"})])
    elif path == "live_sync":
        audit_store.sync_okta_events(_FakeClient([_live(1, START + timedelta(days=1))]), ENV, "all", since=_iso(START))
    elif path == "csv_import":
        f = tmp_path / "e.csv"
        f.write_text("uuid,event_type,timestamp,actor.id,actor.display_name,actor.alternate_id,outcome.result,target0.id,target0.type\n"
                     "c-1,user.session.start,2026-02-01T00:00:00.000Z,a,A,a@example.com,SUCCESS,,\n", encoding="utf-8")
        audit_store.import_from_csv(str(f), ENV, "all")
    elif path == "sync_recovery":
        c = audit_store._get_connection()   # an event stored but never sealed, as a killed sync leaves it
        c.execute("INSERT INTO events (uuid, environment_id, event_type, published, is_curated, raw_json) VALUES ('lost', ?, ?, ?, 1, '{}')", (ENV, CURATED, _iso(START)))
        c.commit()
        assert audit_store.seal_unsealed_events(ENV)["sealed"] >= 1
    else:
        audit_store._record_ingestion_manifest(audit_store._get_connection(), ENV, "anything", None, None, [])
    seen, head = _seen_and_head(ENV)
    assert head != before[1] and seen == head
    assert hr.verify_watermarks() in ([], [ENV]) and (path != "config_snapshot" or hr.status(ENV)["state"] == "ready")


def test_the_above_watermark_check_picks_a_cheap_plan_for_a_small_gap_and_for_a_large_one(db):
    _put(ENV, _random_events(1, 200, START, 5))
    c = audit_store._get_connection()
    rng = " ".join(r[3] for r in c.execute("EXPLAIN QUERY PLAN " + hr.ABOVE_RANGE_SQL, (100, ENV)))
    idx = " ".join(r[3] for r in c.execute("EXPLAIN QUERY PLAN " + hr.ABOVE_INDEX_SQL, (ENV, 100)))
    assert "INTEGER PRIMARY KEY" in rng and "idx_events_env" not in rng, rng
    assert "idx_events_env" in idx and "SCAN events" not in idx, idx


def test_events_above_finds_rows_both_ways_and_nothing_when_there_are_none(db, monkeypatch):
    _put(ENV, _random_events(1, 50, START, 2))
    c = audit_store._get_connection()
    top = c.execute("SELECT MAX(rowid) FROM events").fetchone()[0]
    assert hr.events_above(c, ENV, top) is None and hr.events_above(c, ENV, top - 5) == top
    assert hr.events_above(c, OTHER, 0) is None
    monkeypatch.setattr(hr, "ABOVE_RANGE_LIMIT", 3)           # a gap this size goes through the environment index
    assert hr.events_above(c, ENV, top - 10) == top and hr.events_above(c, OTHER, top - 10) is None


def test_a_failing_build_is_remembered_backs_off_and_shows_why(db, tmp_audit_log, monkeypatch):
    _put(ENV, _random_events(1, 50, START, 2))

    def boom(*a, **k):
        raise OSError("secret path /var/x")
    monkeypatch.setattr(hr, "_refresh_locked", boom)
    r = hr.build_job(ENV, "dev")
    assert r["failed"] and r["error"] == "the disk could not be read"
    st = hr.status(ENV)
    assert st["state"] == "failed" and st["error"] == "the disk could not be read" and st["retry_at"]
    m = hr.heat_map(ENV, "UTC")
    assert m["state"] == "failed" and m["error"]["message"] == "the disk could not be read" and "secret" not in json.dumps(m)
    assert hr.environments_to_build() == []                                # waiting for its retry time
    first = datetime.strptime(st["retry_at"], "%Y-%m-%dT%H:%M:%S.000Z")
    assert hr.environments_to_build(now=datetime(2099, 1, 1)) == [ENV]     # after that time it is tried again
    hr.build_job(ENV, "dev"); hr.build_job(ENV, "dev")
    assert hr._state(audit_store._get_connection(), ENV)["fail_count"] == 3
    delays = []
    for n in (1, 2, 3, 4, 10):
        now = datetime(2030, 1, 1, tzinfo=timezone.utc)
        conn = audit_store._get_connection(); conn.execute("UPDATE heat_rollup_state SET fail_count = ?", (n - 1,)); conn.commit()
        delays.append((datetime.strptime(hr.record_failure(ENV, OSError(), now=now), "%Y-%m-%dT%H:%M:%S.000Z") - datetime(2030, 1, 1)).total_seconds())
    assert delays == [300, 600, 1200, 2400, 21600] and first
    actions = [e["action"] for e in engine.read_audit_log(limit=50)]
    assert actions.count("heat_map.build_failed") == 3 and "okta_snapshot.failed" not in actions


def test_the_failed_state_clears_when_a_later_build_succeeds(db, tmp_audit_log, monkeypatch):
    _put(ENV, _random_events(1, 50, START, 2))
    with monkeypatch.context() as m:
        m.setattr(hr, "_refresh_locked", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("x")))
        hr.build_job(ENV, "dev")
    assert hr.status(ENV)["state"] == "failed"
    assert hr.build_job(ENV, "dev")["ready"] and hr.status(ENV)["state"] == "ready" and _rolled(ENV) == _brute(ENV)


def test_a_busy_build_logs_nothing_and_a_stop_is_logged_as_stopped(db, tmp_audit_log, monkeypatch):
    _put(ENV, _random_events(1, 50, START, 2))
    lock = hr._lock_for(ENV)
    lock.acquire()
    try:
        assert hr.build_job(ENV, "dev")["busy"] is True
    finally:
        lock.release()
    assert [e["action"] for e in engine.read_audit_log(limit=50) if e["action"].startswith("heat_map")] == []
    monkeypatch.setattr(hr, "_refresh_locked", lambda *a, **k: (_ for _ in ()).throw(engine.JobCancelled("cancelled")))
    assert hr.build_job(ENV, "dev")["stopped"] is True
    assert [e["action"] for e in engine.read_audit_log(limit=50) if e["action"].startswith("heat_map")] == ["heat_map.build_stopped", "heat_map.build_started"]
    assert hr.status(ENV)["state"] == "building"          # a stop is not a failure: no retry delay


def test_the_support_command_refuses_a_missing_database(tmp_path, monkeypatch, capsys):
    monkeypatch.setattr(audit_store, "_audit_db_path", lambda: str(tmp_path / "nowhere" / "audit_store.db"))
    assert hr.main(["heat_rollup.py", "rebuild", ENV]) == 2
    assert "No archive database was found" in capsys.readouterr().err and not (tmp_path / "nowhere").exists()


def test_the_support_commands_audit_entries_carry_the_environment_name(db, tmp_audit_log, monkeypatch, capsys):
    _put(ENV, _random_events(1, 40, START, 2))
    monkeypatch.setattr(engine, "list_all_environments", lambda: {ENV: {"name": "example-org"}})
    assert hr.main(["heat_rollup.py", "rebuild", ENV]) == 0
    entries = [e for e in engine.read_audit_log(limit=50) if e["action"].startswith("heat_map.")]
    assert {e["action"] for e in entries} == {"heat_map.build_started", "heat_map.build_finished"}
    assert all(e["details"]["name"] == "example-org" and e["details"]["trigger"] == "support command" for e in entries)


def test_an_oversized_request_line_gets_a_414_not_a_dropped_connection(matrix_server):  # noqa: F811
    import socket
    from urllib.parse import urlparse
    base_url, _serve = matrix_server
    u = urlparse(base_url)
    with socket.create_connection((u.hostname, u.port), timeout=10) as s:
        s.sendall(b"GET /" + b"a" * 70000 + b" HTTP/1.1\r\nHost: x\r\n\r\n")
        reply = b""
        while b"\r\n" not in reply:
            chunk = s.recv(4096)
            if not chunk:
                break
            reply += chunk
    assert reply.startswith(b"HTTP/1.") and b" 414 " in reply.split(b"\r\n")[0]


def test_the_support_command_refuses_an_environment_id_with_no_events(db, capsys):
    _put(OTHER, _random_events(1, 10, START, 2))
    assert hr.main(["heat_rollup.py", "rebuild", ENV]) == 2
    assert "No archived events carry that environment id" in capsys.readouterr().err
    assert hr.main(["heat_rollup.py", "status"]) == 0 and OTHER in capsys.readouterr().out


# ---- the route: same gates as the other Overview figures; counts only ----
def test_the_overview_route_carries_the_heat_map_for_an_admin_and_an_archive_viewer_without_names(matrix_server, tmp_audit_log):  # noqa: F811
    base_url, serve = matrix_server
    env_id = _seed_owner_a_with_session(serve)
    engine.set_environment_shared("dev", OWNER_A, True)
    engine.set_shared_permissions({"view_archive": "allow", "live_read": "allow"}, environment_id=env_id)
    now = datetime.now(timezone.utc)
    _put(env_id, [_ev(i, now - timedelta(days=1, hours=i)) for i in range(5)])
    hr.refresh(env_id)
    for headers in (_who(ADMIN, admin=True), _who(OWNER_B)):
        r = _call(base_url, "GET", "/api/overview?environment=dev&tz=Europe/Berlin", headers=headers)
        assert r.status_code == 200, r.text
        m = r.json()["trends"]["heat_map"]
        assert m["state"] == "ready" and m["timezone"] == "Europe/Berlin" and m["total"] == 5 and len(m["cells"]) == 7
        assert "a@example.com" not in json.dumps(m)
    r = _call(base_url, "GET", "/api/overview?environment=dev&tz=Nowhere/Land", headers=_who(ADMIN, admin=True))
    assert r.json()["trends"]["heat_map"]["timezone"] == "UTC"


def test_a_viewer_without_the_overview_capabilities_gets_no_heat_map(matrix_server, tmp_audit_log):  # noqa: F811
    base_url, serve = matrix_server
    env_id = _seed_owner_a_with_session(serve)
    engine.set_environment_shared("dev", OWNER_A, True)
    engine.set_shared_permissions({"view_archive": "allow", "live_read": "deny"}, environment_id=env_id)
    r = _call(base_url, "GET", "/api/overview?environment=dev", headers=_who(OWNER_B))
    assert r.status_code == 403 and "heat_map" not in r.text
