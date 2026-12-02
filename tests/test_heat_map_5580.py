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


def test_the_scheduler_hands_an_unbuilt_environment_to_the_capture_runner(db, monkeypatch):
    from server import serve
    _put(ENV, _random_events(1, 30, START, 2))
    started = []
    monkeypatch.setattr(serve, "_start_capture_job", lambda *a, **k: started.append(a[:4]) or True)
    serve._heat_map_tick()
    assert started and started[0][0] == ENV and started[0][3] == "heat_map"
    hr.refresh(ENV)
    started.clear()
    serve._heat_map_tick()
    assert started == []


def test_the_scheduler_waits_while_that_environments_refresh_is_running(db, monkeypatch):
    from server import serve
    _put(ENV, _random_events(1, 30, START, 2))
    started = []
    monkeypatch.setattr(serve, "_start_capture_job", lambda *a, **k: started.append(a) or True)
    monkeypatch.setitem(serve._sync_jobs, ENV, {"status": "running"})
    serve._heat_map_tick()
    assert started == []


def test_the_capture_runner_runs_the_build_without_credentials(db, tmp_audit_log):
    from server import serve
    _put(ENV, _random_events(1, 60, START, 2))
    serve._capture_jobs.clear()
    serve._run_capture_job(ENV, "dev", None, "heat_map", None, "cid", None, None, None, None)
    assert serve._capture_jobs[ENV]["status"] == "done" and hr.status(ENV)["state"] == "ready"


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
