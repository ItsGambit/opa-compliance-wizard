"""5.59.0 Activity timeline (spec 8.1): the store, the sentences, retention, the audit link, restarts and the route.

V-22 (a refresh, an import, a roll-up, a prune, a settings change, a restart and an upgrade each produce the expected line with
a reference; lines with audit entries link both ways; no line holds an actor) and V-23 (a clean stop, an upgrade restart, a
simulated host restart and a kill each classify correctly and read right on the timeline) are the tests named v22_ and v23_.
"""
import json
import os
import stat

import pytest
import requests

import create_secret_folders as engine
from server import obs_activity as act, obs_runmark, obs_schema as schema, ocwlog

from test_http_authz_matrix import ADMIN, OWNER_B, _who, matrix_server  # noqa: F401  (fixture)


class Clock:
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t


REF = "3f9a1c2b77d0"


@pytest.fixture(autouse=True)
def _strict(monkeypatch):
    monkeypatch.setattr(ocwlog, "STRICT", True)
    ocwlog.CORRELATION_ID.set(None)


@pytest.fixture
def rig(tmp_path):
    """A log writer driven by hand with the activity store hooked on, as serve.main wires them."""
    clock = Clock()
    logger = ocwlog.Logger("app", mirror=False, clock=clock)
    assert logger.configure(str(tmp_path), autostart=False)
    runs, hist, audit = [], [], set()
    store = act.ActivityStore(str(tmp_path), clock=clock, settings_fn=lambda: logger.settings, runs_fn=lambda: runs,
                              history_fn=lambda: hist, audit_refs_fn=lambda: audit)
    assert store.open()
    logger.on_event = store.on_event
    r = type("Rig", (), {})()
    r.logger, r.store, r.clock, r.runs, r.hist, r.audit, r.dir = logger, store, clock, runs, hist, audit, tmp_path

    def emit(level, component, event, msg, correlation_id=None, **fields):
        r.clock.t += 1
        logger.emit(level, component, event, msg, fields, correlation_id=correlation_id)
        logger.drain()
    r.emit = emit
    yield r
    store.close()
    logger.stop()


def _texts(rig, **q):
    return [e["text"] for e in rig.store.query(**{**dict(limit=200), **q})["entries"]]


# ---- V-22 --------------------------------------------------------------------------------------------------------------------
def test_v22_each_kind_of_work_reads_as_one_plain_line_with_its_reference(rig, monkeypatch):
    monkeypatch.setattr(ocwlog.APP, "started", True)
    rig.emit("INFO", "scheduler", "job.finished", "Job finished.", correlation_id="sched-0001", job="scheduled_refresh",
             outcome="ok", ms=130_000, env="Example Env")
    rig.emit("INFO", "scheduler", "job.finished", "Job finished.", correlation_id="job-aa01", job="csv_import",
             outcome="ok", ms=31_000, rows=40112, env="Example Env")
    rig.emit("INFO", "scheduler", "job.finished", "Job finished.", correlation_id="job-aa02", job="heatmap_rollup",
             outcome="ok", ms=9000, env="Example Env")
    rig.emit("INFO", "archive", "archive.pruned", "Old events pruned.", job="pruning", outcome="ok", rows=12400, env="Example Env")
    rig.emit("INFO", "scheduler", "job.finished", "Job finished.", job="evidence_package", outcome="ok", ms=22_000)
    rig.emit("ERROR", "scheduler", "job.finished", "Job finished.", job="opa_scan", outcome="failed", ms=4000,
             env="Example Env", err="ValueError", kind="bug")
    rig.emit("INFO", "lifecycle", "lifecycle.started", "Server started.", pid=4242, ver="5.59.0")
    engine_rec = []
    # a settings change goes through the real audit writer, in a request that has a Reference
    ocwlog.CORRELATION_ID.set(REF)
    orig = engine.log_event
    engine.log_event = lambda *a, **k: (rig.emit(*a, **k), engine_rec.append(a))[0]
    try:
        entry = engine.log_audit_event(None, None, "alerts.update", {"changes": 1})
    finally:
        engine.log_event = orig
        ocwlog.CORRELATION_ID.set(None)
    assert entry["correlation_id"] == REF and engine_rec
    got = rig.store.query(limit=200)["entries"]
    by_event = {}
    for e in got:
        by_event.setdefault(e["event"], []).append(e)
    texts = [e["text"] for e in got]
    assert "Scheduled refresh of Example Env finished in 2 min 10 s." in texts
    assert "CSV import into Example Env: 40,112 rows in 31 s." in texts
    assert "Heat-map history built for Example Env." in texts
    assert "Pruned 12,400 events past their retention." in texts
    assert "Evidence package built (22 s)." in texts
    assert "OPA scan of Example Env failed after 4 s." in texts
    assert "Started (5.59.0)." in texts
    assert "Settings changed: alerting. See the Audit Log." in texts
    by_text = {e["text"]: e for e in got}
    assert by_text["Scheduled refresh of Example Env finished in 2 min 10 s."]["correlation_id"] == "sched-0001"
    assert by_text["Scheduled refresh of Example Env finished in 2 min 10 s."]["kind"] == "job"
    assert by_text["CSV import into Example Env: 40,112 rows in 31 s."]["kind"] == "import"
    assert by_text["Heat-map history built for Example Env."]["kind"] == "rollup"
    assert by_text["Pruned 12,400 events past their retention."]["kind"] == "prune"
    assert by_text["Evidence package built (22 s)."]["kind"] == "evidence"
    assert by_text["OPA scan of Example Env failed after 4 s."]["outcome"] == "failed"
    assert by_text["Settings changed: alerting. See the Audit Log."]["kind"] == "config"
    assert by_text["Settings changed: alerting. See the Audit Log."]["correlation_id"] == REF


def test_v22_lines_with_audit_entries_link_both_ways(rig, tmp_audit_log):
    ocwlog.CORRELATION_ID.set(REF)
    entry = engine.log_audit_event("someone@example.com", "sub-1", "banner.update", {"x": 1})
    ocwlog.CORRELATION_ID.set(None)
    assert entry["correlation_id"] == REF
    refs = act.AuditRefs(lambda n: engine._audit_log_lines_newest_first(engine._audit_log_path()))
    rig.store.audit_refs_fn = refs
    rig.emit("INFO", "config", "config.changed", "Settings changed: the announcement banner. See the Audit Log.", correlation_id=REF)
    rig.emit("INFO", "config", "config.changed", "Settings changed: the sync schedule. See the Audit Log.", correlation_id="aaaaaaaaaaaa")
    got = {e["correlation_id"]: e for e in rig.store.query(limit=10)["entries"]}
    assert got[REF]["has_audit_entries"] is True                 # Activity -> Audit Log
    assert got["aaaaaaaaaaaa"]["has_audit_entries"] is False
    back = [e for e in engine.read_audit_log() if e.get("correlation_id") == REF]   # Audit Log -> Activity (by reference)
    assert len(back) == 1
    assert [e["text"] for e in rig.store.query(ref=REF)["entries"]] == [got[REF]["text"]]
    # the older shape (the reference inside `details`, as the updater writes it) links too
    with open(engine._audit_log_path(), "a") as fh:
        fh.write(json.dumps({"action": "upgrade.step", "details": {"correlation_id": "upg-0001abcd"}}) + "\n")
    refs._at = -1e9
    assert "upg-0001abcd" in refs()


def test_v22_an_upgrade_reads_from_the_updater_history(rig):
    rig.hist[:] = [
        {"correlation_id": "upg-00000002", "action": "apply", "version_from": "5.59.0", "version_to": "5.60.0", "result": "rolled_back",
         "started_at": "2026-12-04T10:00:00Z", "updated_at": "2026-12-04T10:05:00Z", "seconds": 300},
        {"correlation_id": "upg-00000001", "action": "apply", "version_from": "5.58.2", "version_to": "5.59.0", "result": "completed",
         "started_at": "2026-12-03T03:59:00Z", "updated_at": "2026-12-03T03:59:48Z", "seconds": 48, "reason_text": "x" * 20},
        {"correlation_id": "upg-00000000", "action": "clear_failure", "result": "completed", "updated_at": "2026-12-01T00:00:00Z"},
    ]
    got = rig.store.query(kind="upgrade", limit=10)["entries"]
    assert [e["text"] for e in got] == ["Upgrade 5.59.0 → 5.60.0 was rolled back. Updates says why.",
                                        "Upgrade 5.58.2 → 5.59.0 completed in 48 s."]
    assert got[0]["outcome"] == "failed" and got[1]["outcome"] == "ok" and got[1]["correlation_id"] == "upg-00000001"
    assert got[1]["ts"] == "2026-12-03T03:59:48.000Z"


def test_v22_no_line_holds_an_actor_an_error_text_or_a_trace(rig):
    rig.emit("ERROR", "scheduler", "job.finished", "Job finished.", job="opa_scan", outcome="failed", ms=10, env="Example Env",
             err="ValueError", kind="bug", err_msg="boom at someone@example.com", trace=["a.py:1:f"], actor_ref="deadbeef")
    rig.emit("INFO", "config", "logs.debug_changed", "Detailed logging was switched.", actor_ref="deadbeef")
    raw = open(rig.store.path).read()
    assert raw.count("\n") == 2
    for forbidden in ("actor_ref", "deadbeef", "err_msg", "someone@example.com", "trace", "pid"):
        assert forbidden not in raw
    for line in raw.splitlines():
        rec = json.loads(line)
        assert set(rec) <= set(act.KEPT_FIELDS) and not [p for p in schema.validate_record(rec) if "requires" not in p]
    for e in rig.store.query(limit=10)["entries"]:
        assert set(e) == {"ts", "kind", "text", "outcome", "env", "correlation_id", "has_audit_entries", "event"}


def test_events_that_are_not_activity_or_are_told_another_way_are_not_stored(rig):
    rig.emit("INFO", "http", "request.completed", "Request completed.", route="/api/status", method="GET", status=200, ms=3)
    rig.emit("INFO", "scheduler", "job.started", "Job started.", job="scheduled_refresh")
    rig.emit("INFO", "lifecycle", "lifecycle.stopping", "Server is stopping.")
    rig.emit("INFO", "scheduler", "job.finished", "Job finished.", job="update_check", outcome="ok", ms=5)
    rig.emit("WARN", "lifecycle", "lifecycle.previous_stop_unclean", "The previous run stopped unexpectedly.")
    assert [e["event"] for e in rig.store.query()["entries"]] == []


def test_outcomes_read_right_for_failed_partial_cancelled_and_skipped(rig):
    for outcome in ("failed", "partial", "cancelled", "skipped"):
        rig.emit("WARN" if outcome != "failed" else "ERROR", "scheduler", "job.finished", "Job finished.", job="scheduled_refresh",
                 outcome=outcome, ms=2000, env="Example Env", **({"err": "ValueError", "kind": "bug"} if outcome == "failed" else {}))
    assert _texts(rig) == ["Scheduled refresh of Example Env was skipped.",
                           "Scheduled refresh of Example Env was stopped after 2 s.",
                           "Scheduled refresh of Example Env finished in 2 s with some problems.",
                           "Scheduled refresh of Example Env failed after 2 s."]
    assert len(rig.store.query(outcome="failed")["entries"]) == 1


# ---- V-23 --------------------------------------------------------------------------------------------------------------------
def test_v23_a_clean_stop_an_upgrade_a_host_restart_and_a_kill_each_read_right_on_the_timeline(rig, tmp_path):
    clock = rig.clock
    def restart(ver, how):
        """One run ends as `how` says, the next one starts: the two log lines the server writes, and the marker's history."""
        nonlocal marker
        if how in ("signal", "upgrade"):
            marker.stop(how)
            rig.emit("INFO", "lifecycle", "lifecycle.stopped", "Server stopped.")
        clock.t += 3
        marker = obs_runmark.RunMarker(str(tmp_path / "marker"), ver, clock)
        rig.emit("INFO", "lifecycle", "lifecycle.started", "Server started.", pid=1, ver=ver)
        marker.start(boot=(clock.t + 100 if how == "host" else clock.t - 10_000))
        rig.runs[:] = marker.history()
    marker = obs_runmark.RunMarker(str(tmp_path / "marker"), "5.58.2", clock)
    rig.emit("INFO", "lifecycle", "lifecycle.started", "Server started.", pid=1, ver="5.58.2")
    marker.start(boot=clock.t - 10_000)
    marker.heartbeat({"open_fds": 5, "fd_limit": 1024})
    clock.t += 60
    restart("5.58.2", "signal")                       # a clean stop: a service restart
    clock.t += 60
    restart("5.59.0", "upgrade")                      # an upgrade restart (the version changed too)
    clock.t += 60
    marker.heartbeat({"open_fds": 1019, "fd_limit": 1024, "rss_bytes": 2 * 1024 ** 3})
    clock.t += 60
    restart("5.59.0", "kill")                         # a kill: no stop mark, same boot, the last reading near the limit
    clock.t += 60
    marker.heartbeat({"open_fds": 5, "fd_limit": 1024})
    clock.t += 60
    restart("5.59.0", "host")                         # the machine was restarted: no stop mark, the boot is later than the last beat
    texts = _texts(rig)
    assert texts == ["Started (5.59.0) after the machine restarted.",                 # the host restart
                     "Started after an abrupt stop at 08:03 UTC (killed or crashed).",  # the kill
                     "Started (5.59.0) after an upgrade.", "Stopped for an upgrade.",  # the upgrade restart
                     "Started (5.58.2) after a normal stop.", "Stopped: service restart requested.",   # the clean stop
                     "Started (5.58.2)."]                                              # the first run: nothing before it
    kill = [e for e in rig.store.query(limit=50)["entries"] if e["text"].startswith("Started after an abrupt stop")][0]
    assert kill["outcome"] == "failed"
    # the classification behind the lines, including the kill's last reading and the word "likely"
    assert [h["previous"]["classification"] for h in rig.runs] == ["clean", "upgrade", "unclean", "host"]
    assert [h["previous"]["cause"] for h in rig.runs] == [None, None, "out of open files", None]
    unclean = obs_runmark.classify({"started_at": "2026-12-03T01:00:00.000Z", "heartbeat_at": "2026-12-03T03:11:00.000Z",
                                    "version": "5.59.0", "last": {"open_fds": 1019, "fd_limit": 1024, "rss_bytes": 2 * 1024 ** 3}},
                                   "5.59.0", None)
    assert unclean["classification"] == "unclean" and "1,019 of 1,024 open files" in unclean["text"]
    assert "Likely cause: out of open files." in unclean["text"]


def test_a_start_with_no_history_is_a_plain_start(rig):
    rig.emit("INFO", "lifecycle", "lifecycle.started", "Server started.", pid=1, ver="5.59.0")
    rig.emit("INFO", "lifecycle", "lifecycle.stopped", "Server stopped.")
    assert _texts(rig) == ["Stopped.", "Started (5.59.0)."]


# ---- filters, pages, bad input -----------------------------------------------------------------------------------------------
def _fill(rig, n):
    for i in range(n):
        rig.emit("INFO", "scheduler", "job.finished", "Job finished.", correlation_id="job-%04d" % i, job="csv_import", outcome="ok",
                 ms=1000, rows=i, env="Env %d" % (i % 2))


def test_pages_are_newest_first_and_the_cursor_walks_every_entry_once(rig):
    _fill(rig, 23)
    seen, cursor = [], None
    while True:
        page = rig.store.query(limit=10, cursor=cursor)
        seen += [e["correlation_id"] for e in page["entries"]]
        cursor = page["next_cursor"]
        if cursor is None:
            break
    assert seen == ["job-%04d" % i for i in range(22, -1, -1)]


def test_filters_kind_env_outcome_and_time(rig):
    _fill(rig, 6)
    rig.emit("ERROR", "scheduler", "job.finished", "Job finished.", job="evidence_package", outcome="failed", ms=5, err="OSError",
             kind="disk_full")
    assert len(rig.store.query(kind="import")["entries"]) == 6
    assert len(rig.store.query(kind="evidence")["entries"]) == 1
    assert len(rig.store.query(env="Env 1")["entries"]) == 3
    assert [e["kind"] for e in rig.store.query(outcome="failed")["entries"]] == ["evidence"]
    mid = act.iso(rig.clock.t - 3.5)
    assert len(rig.store.query(since=mid)["entries"]) == 4
    assert len(rig.store.query(until=mid)["entries"]) == 3


def test_the_query_string_is_validated(rig):
    ok = act.parse_query({"kind": ["job"], "outcome": ["failed"], "env": ["Example Env"], "limit": ["50"],
                          "since": ["2026-12-01T10:00:00.000Z"], "ref": ["3f9a-1c2b-77d0"]})
    assert ok["ref"] == "3f9a1c2b77d0" and ok["since"] == "2026-12-01T10:00:00.000Z" and ok["limit"] == 50
    for bad in ({"kind": ["nope"]}, {"outcome": ["maybe"]}, {"env": ["x" * 81]}, {"env": ["a\nb"]}, {"since": ["yesterday-ish"]},
                {"cursor": ["abc"]}, {"limit": ["many"]}, {"ref": ["not a ref"]}):
        with pytest.raises(act.BadQuery):
            act.parse_query(bad)
    assert act.parse_query({"limit": ["99999"]})["limit"] == act.MAX_LIMIT
    assert act.page(rig.store, {"kind": ["nope"]})[0] == 400


# ---- retention ----------------------------------------------------------------------------------------------------------------
def test_retention_by_age_with_a_fake_clock(rig):
    rig.logger.settings["activity_keep_days"] = 10
    for _ in range(5):
        rig.emit("INFO", "archive", "archive.available", "The archive database is available again.")
    rig.clock.t += 9 * 86400
    rig.emit("INFO", "archive", "archive.unavailable", "x", kind="database_unavailable") if False else None
    for _ in range(3):
        rig.emit("INFO", "archive", "archive.available", "The archive database is available again.")
    assert len(rig.store.query(limit=50)["entries"]) == 8
    rig.clock.t += 2 * 86400                      # the first five are now 11 days old
    rig.store.prune()
    assert len(rig.store.query(limit=50)["entries"]) == 3
    rig.store.prune()                             # nothing more to drop; idempotent
    assert len(rig.store.query(limit=50)["entries"]) == 3
    rig.emit("INFO", "archive", "archive.available", "The archive database is available again.")   # the handle still writes
    assert len(rig.store.query(limit=50)["entries"]) == 4


def test_retention_by_size_never_exceeds_the_cap_and_keeps_the_newest(rig):
    rig.logger.settings["activity_keep_mb"] = 1
    cap = 1024 * 1024
    for i in range(6000):
        rig.store.append({"v": 1, "ts": act.iso(rig.clock.t + i * 0.001), "level": "INFO", "component": "archive",
                          "event": "archive.available", "msg": "The archive database is available again." + "x" * 20,
                          "correlation_id": "job-%06d" % i})
    assert os.stat(rig.store.path).st_size <= cap
    got = rig.store.query(limit=1)["entries"]
    assert got[0]["correlation_id"] == "job-005999"
    with open(rig.store.path, "rb") as fh:
        for line in fh:
            json.loads(line)                       # every kept line is whole


def test_the_file_and_folder_are_private_and_the_settings_range_is_the_contract(rig):
    assert stat.S_IMODE(os.stat(rig.store.path).st_mode) == 0o600
    assert stat.S_IMODE(os.stat(os.path.dirname(rig.store.path)).st_mode) == 0o700
    spec = {s.key: s for s in schema.LOG_SETTINGS}
    assert (spec["activity_keep_days"].default, spec["activity_keep_mb"].default) == (400, 20)
    assert (spec["activity_keep_mb"].minimum, spec["activity_keep_mb"].maximum) == (1, 200)   # the Settings page offers the same range


def test_an_unwritable_folder_leaves_the_store_closed_and_the_query_empty(tmp_path):
    blocker = tmp_path / "data"
    blocker.write_text("a file where the folder should be")
    store = act.ActivityStore(str(blocker))
    assert store.open() is False and store.last_error
    assert store.query() == {"entries": [], "next_cursor": None}
    store.on_event({"event": "archive.available"})       # never raises


def test_a_corrupt_line_is_skipped(rig):
    rig.emit("INFO", "archive", "archive.available", "The archive database is available again.")
    with open(rig.store.path, "ab") as fh:
        fh.write(b"not json at all\n\n{\"v\":1}\n")
    rig.emit("INFO", "archive", "archive.available", "The archive database is available again.")
    assert len(rig.store.query()["entries"]) == 2


# ---- the route -----------------------------------------------------------------------------------------------------------------
def test_the_route_is_admin_only_and_answers_the_contract_shape(matrix_server, monkeypatch, tmp_path):
    base_url, serve = matrix_server
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "hosted")
    store = act.ActivityStore(str(tmp_path), runs_fn=lambda: [], history_fn=lambda: [], audit_refs_fn=lambda: {"job-0001"})
    assert store.open()
    store.append({"v": 1, "ts": "2026-12-03T05:00:00.000Z", "level": "INFO", "component": "scheduler", "event": "job.finished",
                  "msg": "Job finished.", "job": "scheduled_refresh", "outcome": "ok", "ms": 130000, "env": "Example Env",
                  "correlation_id": "job-0001"})
    monkeypatch.setattr(serve, "_ACTIVITY", store)
    assert requests.get(base_url + "/api/activity", headers=_who(OWNER_B), timeout=10).status_code == 403     # V-9 (activity part)
    assert requests.get(base_url + "/api/activity", timeout=10).status_code == 401
    r = requests.get(base_url + "/api/activity?kind=job&limit=5", headers=_who(ADMIN, admin=True), timeout=10)
    assert r.status_code == 200 and r.headers["X-OCW-Reference"]
    body = r.json()
    assert set(body) == {"entries", "next_cursor"} and body["next_cursor"] is None
    assert body["entries"] == [{"ts": "2026-12-03T05:00:00.000Z", "kind": "job", "text": "Scheduled refresh of Example Env finished in 2 min 10 s.",
                                "outcome": "ok", "env": "Example Env", "correlation_id": "job-0001", "has_audit_entries": True,
                                "event": "job.finished"}]
    bad = requests.get(base_url + "/api/activity?kind=nope", headers=_who(ADMIN, admin=True), timeout=10)
    assert bad.status_code == 400 and bad.json()["error"]
    monkeypatch.setattr(serve, "_ACTIVITY", None)
    assert requests.get(base_url + "/api/activity", headers=_who(ADMIN, admin=True), timeout=10).json() == {"entries": [], "next_cursor": None}
    store.close()


def test_the_audit_entry_is_unchanged_when_there_is_no_reference(tmp_audit_log):
    ocwlog.CORRELATION_ID.set(None)
    entry = engine.log_audit_event(None, None, "x.y", {})
    assert "correlation_id" not in entry
    ocwlog.CORRELATION_ID.set("not a reference")
    assert "correlation_id" not in engine.log_audit_event(None, None, "x.y", {})
    ocwlog.CORRELATION_ID.set(None)
