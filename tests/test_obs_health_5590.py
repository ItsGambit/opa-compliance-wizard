"""5.59.0 System health: gauges and projections, the self-check thread, reserve handles, the run marker,
the error shape, the circuit breaker, the branded pages and the health routes. V-numbers are the spec's (section 14.2).
Time is a fake clock throughout, so thresholds and tiers are exact."""
import errno
import json
import os
import re
import sqlite3
from datetime import datetime, timezone
import threading
import time

import pytest

from server import obs_errors, obs_gauges as gauges, obs_health, obs_resilience as resilience, obs_runmark as runmark


class Clock(object):
    def __init__(self, t=1_800_000_000.0):
        self.t = t

    def __call__(self):
        return self.t

    def advance(self, seconds):
        self.t += seconds
        return self.t


def _make_db(path):
    conn = sqlite3.connect(path)
    conn.execute("CREATE TABLE schema_migrations (version INTEGER, applied_at TEXT)")
    conn.execute("INSERT INTO schema_migrations VALUES (15, 'x')")
    conn.commit()
    conn.close()


@pytest.fixture
def mon(tmp_path, monkeypatch):
    db = str(tmp_path / "audit_store.db")
    _make_db(db)
    clock = Clock()
    logged = []
    monkeypatch.setattr(gauges, "fd_limit", lambda: 1024)
    # The host's own readings must not move a test: the pytest process late in a full run has hundreds of leftover threads and a
    # few hundred MB, and a loaded runner can cross a threshold (a CI failure of 3 == 2). Every host reading is fixed here; a test
    # that needs another value registers its own provider.
    monkeypatch.setattr(gauges, "thread_count", lambda: 6)
    monkeypatch.setattr(gauges, "read_rss_bytes", lambda: 100 * 1024 ** 2)
    monkeypatch.setattr(gauges, "memory_limit_bytes", lambda: None)
    monkeypatch.setattr(gauges, "cpu_seconds", lambda: 0.0)
    monkeypatch.setattr(gauges, "read_fds", lambda: (200, {"file": 150, "socket": 5, "pipe": 0, "database": 5, "other": 40}))
    m = obs_health.HealthMonitor(
        str(tmp_path), "5.59.0", lambda: db, expected_schema_fn=lambda: 15, clock=clock,
        log_fn=lambda level, event, msg, **f: logged.append((level, event, f)),
        updater_run_fn=lambda: None, boot_fn=lambda: None)
    m.logged = logged
    m.clock_obj = clock
    m._mono = clock       # 5.72.1: the fake clock also drives the monotonic readings; a test of a clock jump gives _mono its own Clock
    m.fds = {"v": 200}
    m.register_provider("open_fds", lambda: m.fds["v"])
    yield m
    m.reserve.release()


def _item(m, key):
    for sec in m.system_health()["sections"]:
        for it in sec["items"]:
            if it["key"] == key:
                return it
    raise KeyError(key)


def _run_minutes(m, minutes, fn=None):
    for i in range(minutes):
        now = m.clock_obj.advance(60)
        if fn:
            fn(i)
        m.tick(now)


# ---- projections --------------------------------------------------------------------------------
def test_projection_needs_both_windows_rising_and_ignores_jitter():
    ring = gauges.GaugeRing()
    t0 = 1_000_000.0
    for i in range(60):
        ring.add("x", 100 + (3 if i % 2 else -3), t0 + i * 60)      # noisy but flat
    assert gauges.project_hours(ring, "x", 1000, t0 + 59 * 60) is None
    assert gauges.trend_of(ring, "x", t0 + 59 * 60, 1000) == "steady"
    ring2 = gauges.GaugeRing()
    for i in range(60):
        ring2.add("x", 100 + 1.8 * i, t0 + i * 60)
    h = gauges.project_hours(ring2, "x", 1024, t0 + 59 * 60)
    assert 7.3 < h < 7.8
    assert gauges.trend_of(ring2, "x", t0 + 59 * 60, 1024) == "rising"


def test_projection_waits_for_enough_history():
    ring = gauges.GaugeRing()
    for i in range(3):
        ring.add("x", 100 + 50 * i, i * 60)
    assert gauges.project_hours(ring, "x", 1000, 180) is None


def test_ring_is_bounded_and_sparkline_is_thinned():
    ring = gauges.GaugeRing(max_points=100)
    for i in range(1000):
        ring.add("x", i, i * 60)
    assert len(ring.series("x")) == 100
    assert len(gauges.GaugeRing().sparkline("none")) == 0
    big = gauges.GaugeRing()
    for i in range(1400):
        big.add("x", i, 1_000_000 + i * 60)
    assert len(big.sparkline("x", now=1_000_000 + 1400 * 60)) <= 288


# ---- V-12: the 2026-12-02 leak replayed ---------------------------------------------------------------
def test_v12_leak_replay_warns_within_30_minutes_and_is_critical_two_hours_ahead(mon):
    mon.start_up()
    rate = 1.8
    state_at = {}
    for minute in range(1, 600):
        mon.fds["v"] = 200 + rate * minute
        now = mon.clock_obj.advance(60)
        mon.tick(now)
        it = _item(mon, "process.open_files")
        state_at.setdefault(it["state"], minute)
        if it["state"] == "critical":
            break
    assert state_at["warning"] <= 30, state_at
    assert it["state"] == "critical"
    remaining_minutes = (1024 - mon.fds["v"]) / rate
    assert remaining_minutes >= 120 - 5, remaining_minutes     # critical at least two hours before the limit
    assert "at this rate the limit is reached in about" in it["reading"]
    assert it["what_to_do"]
    assert mon.system_health()["overall"] == "critical"


def test_open_files_ok_when_steady_and_percent_thresholds(mon):
    mon.start_up()
    _run_minutes(mon, 40)
    assert _item(mon, "process.open_files")["state"] == "ok"
    mon.fds["v"] = 600                       # 58% of 1024: the jump projects the limit under 4 hours, but it is not a sustained climb
    _run_minutes(mon, 1)
    assert _item(mon, "process.open_files")["state"] == "warning"
    mon.fds["v"] = 900                       # 88%
    _run_minutes(mon, 1)
    assert _item(mon, "process.open_files")["state"] == "critical"


# ---- V-13 / V-14: every item has a word, a reading, a time and advice; memory only -----------------------
def test_v13_every_item_has_one_of_five_words_a_reading_and_advice_unless_ok(mon):
    mon.start_up()
    _run_minutes(mon, 2)
    h = mon.system_health()
    assert h["overall"] in ("ok", "warning", "critical", "unknown")
    seen = 0
    for sec in h["sections"]:
        assert sec["state"] in ("ok", "warning", "critical", "unknown", "off")
        for it in sec["items"]:
            seen += 1
            assert it["state"] in ("ok", "warning", "critical", "unknown", "off")
            assert it["reading"] and it["checked_at"]
            if it["state"] in ("warning", "critical"):
                assert it["what_to_do"], it["key"]
            if it["state"] == "unknown":
                assert it["reason"] or it["reading"], it["key"]
    assert seen >= 20
    keys = {i["key"] for s in h["sections"] for i in s["items"]}
    for k in ("process.open_files", "database.opens_and_writes", "database.schema", "disk.free", "jobs.scheduler",
              "runtime.python", "time.zone", "alerting.channels", "last_restart.last"):
        assert k in keys


def test_v14_health_and_status_answer_with_the_database_unreadable_and_no_files(mon, monkeypatch):
    mon.start_up()
    os.unlink(mon.db_path_fn())
    mon.breaker.note_failure(); mon.breaker.note_failure(); mon.breaker.note_failure()
    # nothing in the answer path may open a file or a connection
    monkeypatch.setattr(sqlite3, "connect", lambda *a, **k: (_ for _ in ()).throw(AssertionError("opened the archive")))
    real_open = open
    monkeypatch.setattr("builtins.open", lambda *a, **k: (_ for _ in ()).throw(AssertionError("opened a file")))
    t0 = time.perf_counter()
    for _ in range(20):
        h = mon.system_health()
        st = mon.status()
    elapsed = (time.perf_counter() - t0) / 20
    monkeypatch.setattr("builtins.open", real_open)
    assert elapsed < 0.05
    assert st["state"] == "degraded" and ("database", "degraded") in [(p["key"], p["state"]) for p in st["parts"]]
    assert h["sections"]


def test_status_has_no_numbers_or_detail(mon):
    mon.start_up()
    st = mon.status()
    assert set(st) == {"state", "parts", "notice", "alerting_on"}
    assert st["state"] == "ok" and st["notice"] is None
    assert {p["key"] for p in st["parts"]} == {"database", "disk", "okta", "opa", "scheduler", "errors"}


# ---- 5.72.1 (tracker 555): a wall-clock jump (a VM resume) is not a stopped scheduler ------------------
def _sched_mon(mon):
    mon.scheduler_poll_s = 300
    mon.start_up()
    mon._mono = Clock(5_000.0)                           # its own monotonic clock: the wall clock can now jump without it
    mon.note_scheduler_tick(mon.clock_obj.advance(300))
    mon.tick(mon.clock_obj.t)
    assert _item(mon, "jobs.scheduler")["state"] == "ok"
    return mon


def test_5721_an_eleven_hour_wall_clock_jump_is_not_a_critical_scheduler(mon):
    _sched_mon(mon)
    mon.clock_obj.advance(11 * 3600 + 19 * 60)           # the VM was saved and resumed: the wall clock moved, the monotonic one 1 s
    mon._mono.advance(1)
    mon.tick(mon.clock_obj.t)
    assert _item(mon, "jobs.scheduler")["state"] == "ok"
    assert mon.app_state()[0] == "ok"                    # strict /healthz answers 200
    assert sum(1 for e in mon.logged if e[1] == "selfcheck.clock_jump") == 1      # the jump is logged once, not on every minute
    mon.tick(mon.clock_obj.advance(60)); mon._mono.advance(60)
    assert sum(1 for e in mon.logged if e[1] == "selfcheck.clock_jump") == 1


def test_5721_a_real_stall_is_still_critical_on_both_clocks(mon):
    _sched_mon(mon)
    for _ in range(16):                                   # 16 minutes with no tick (3 x 300 s = 15 minutes), both clocks move
        mon.clock_obj.advance(60); mon._mono.advance(60)
        mon.tick(mon.clock_obj.t)
    assert _item(mon, "jobs.scheduler")["state"] == "critical"


def test_5721_a_stall_is_critical_even_when_the_wall_clock_also_jumped(mon):
    _sched_mon(mon)
    mon.clock_obj.advance(11 * 3600)
    mon._mono.advance(16 * 60)                            # really stopped for 16 minutes AND the wall clock jumped
    mon.tick(mon.clock_obj.t)
    assert _item(mon, "jobs.scheduler")["state"] == "critical"


def test_5721_without_a_monotonic_baseline_the_wall_clock_is_used(mon):
    """After a restart the process has no tick and no baseline (the first tick sets both): with a tick stamped without a
    monotonic reading the wall clock alone decides, exactly as in 5.72.0."""
    mon.scheduler_poll_s = 300
    mon.start_up()
    mon.note_scheduler_tick(mon.clock_obj.t)
    mon._sched_mono = None                                # what a state without a baseline looks like
    mon.tick(mon.clock_obj.advance(16 * 60))
    assert _item(mon, "jobs.scheduler")["state"] == "critical"


def test_5721_a_wall_clock_stepped_back_is_not_critical(mon):
    _sched_mon(mon)
    mon.clock_obj.advance(-3 * 3600)
    mon._mono.advance(60)
    mon.tick(mon.clock_obj.t)
    assert _item(mon, "jobs.scheduler")["state"] == "ok"


def test_5721_a_stopped_scheduler_is_still_critical_when_the_wall_clock_stepped_back(mon):
    _sched_mon(mon)
    mon.clock_obj.advance(-3 * 3600)                      # an NTP step back AND the scheduler really stopped for 16 minutes
    mon._mono.advance(16 * 60)
    mon.tick(mon.clock_obj.t)
    assert _item(mon, "jobs.scheduler")["state"] == "critical"


def test_5721_overall_state_for_healthz_treats_all_off_as_ok_and_worst_takes_a_generator():
    assert obs_health.worst(s for s in ("off", "off")) == "off"


def test_5721_healthz_overall_is_ok_when_every_item_is_off(mon):
    with mon._lock:
        mon._items = {"alerting.channels": {"state": "off"}}
    assert mon.overall_state() == "ok"


def test_5721_a_short_interval_job_is_not_late_after_a_wall_clock_jump(mon):
    """Tracker 555: jobs.scheduled_refresh warned beside the scheduler after the resume. A job's age is the smaller of its wall and monotonic ages."""
    mon.start_up()
    mon._mono = Clock(5_000.0)
    mon.note_job("scheduled_refresh", "ok", ms=1000, interval_s=3600)
    mon.tick(mon.clock_obj.advance(60)); mon._mono.advance(60)
    assert _item(mon, "jobs.scheduled_refresh")["state"] == "ok"
    mon.clock_obj.advance(11 * 3600 + 19 * 60); mon._mono.advance(1)          # the resume
    mon.tick(mon.clock_obj.t)
    it = _item(mon, "jobs.scheduled_refresh")
    assert it["state"] == "ok" and "late" not in it["reading"]


def test_5721_a_job_that_really_was_missed_is_still_late_and_so_after_a_jump(mon):
    mon.start_up()
    mon._mono = Clock(5_000.0)
    mon.note_job("scheduled_refresh", "ok", ms=1000, interval_s=3600)
    mon.clock_obj.advance(3 * 3600); mon._mono.advance(3 * 3600)               # both clocks: missed twice over
    mon.tick(mon.clock_obj.t)
    assert "late" in _item(mon, "jobs.scheduled_refresh")["reading"]
    mon.clock_obj.advance(-5 * 3600); mon._mono.advance(60)                    # a step back must not hide it
    mon.tick(mon.clock_obj.t)
    assert "late" in _item(mon, "jobs.scheduled_refresh")["reading"]


def test_5721_a_job_that_never_ran_is_not_late_after_a_jump_and_is_late_when_really_overdue(mon):
    mon.register_expected_job("scheduled_refresh", 3600) if hasattr(mon, "register_expected_job") else mon._expected_jobs.update({"scheduled_refresh": 3600})
    mon._mono = Clock(5_000.0)
    mon.start_up()
    mon.clock_obj.advance(11 * 3600); mon._mono.advance(10)
    mon.tick(mon.clock_obj.t)
    assert "late" not in _item(mon, "jobs.scheduled_refresh")["reading"]
    mon.clock_obj.advance(3 * 3600); mon._mono.advance(3 * 3600)
    mon.tick(mon.clock_obj.t)
    assert "late" in _item(mon, "jobs.scheduled_refresh")["reading"]


# ---- 5.72.1 (tracker 560 item 1): Off is not OK ------------------------------------------------------
def test_5721_a_group_whose_only_item_is_off_is_off_and_a_mixed_group_is_ok():
    assert obs_health.worst(["off"]) == "off"
    assert obs_health.worst(["off", "off"]) == "off"
    assert obs_health.worst(["ok", "off"]) == "ok"
    assert obs_health.worst(["off", "unknown"]) == "unknown"
    assert obs_health.worst(["off", "warning", "ok"]) == "warning"
    assert obs_health.worst([]) == "ok"


def test_5721_the_alerting_group_with_no_channel_reads_off_not_ok(mon):
    mon.start_up()
    sec = next(s for s in mon.system_health()["sections"] if s["key"] == "alerting")
    assert [i["state"] for i in sec["items"]] == ["off"]
    assert sec["state"] == "off" and sec["items"][0]["what_to_do"]


# ---- V-15: a stopped scheduler is Critical within 3 poll intervals -------------------------------------
def test_v15_stopped_scheduler_is_critical_within_three_poll_intervals(mon):
    mon.scheduler_poll_s = 300
    mon.start_up()
    for _ in range(5):                                   # the scheduler is alive for a while
        mon.note_scheduler_tick(mon.clock_obj.advance(300))
        mon.tick(mon.clock_obj.t)
    assert _item(mon, "jobs.scheduler")["state"] == "ok"
    for _ in range(14):                                  # then it stops; 14 minutes < 3 intervals
        mon.tick(mon.clock_obj.advance(60))
    assert _item(mon, "jobs.scheduler")["state"] == "ok"
    for _ in range(3):
        mon.tick(mon.clock_obj.advance(60))
    it = _item(mon, "jobs.scheduler")
    assert it["state"] == "critical" and it["what_to_do"]
    assert {"key": "scheduler", "state": "degraded"} in mon.status()["parts"]


def test_scheduler_that_never_ticks_is_unknown_then_critical(mon):
    mon.start_up()
    assert _item(mon, "jobs.scheduler")["state"] == "unknown"
    _run_minutes(mon, 17)
    assert _item(mon, "jobs.scheduler")["state"] == "critical"


# ---- V-16: the integrity check stops at its limit and never blocks a writer ------------------------------
def test_v16_integrity_stops_at_its_limit_reports_unknown_and_never_blocks_a_writer(mon, tmp_path):
    db = mon.db_path_fn()
    conn = sqlite3.connect(db)
    conn.execute("CREATE TABLE big (a TEXT)")
    conn.executemany("INSERT INTO big VALUES (?)", [("x" * 200,)] * 20000)
    conn.commit()
    conn.close()
    mon.start_up()
    r = mon.run_integrity_check(limit_s=-1)              # the limit has already passed: it must stop at once
    assert r["stopped"] is True and r["ok"] is None
    it = _item(mon, "database.integrity")
    assert it["state"] == "unknown" and "time limit" in it["reading"]
    # a writer is never blocked: take the write lock while a normal check runs
    writer = sqlite3.connect(db, timeout=1)
    writer.execute("BEGIN IMMEDIATE")
    r2 = mon.run_integrity_check()
    writer.execute("ROLLBACK")
    writer.close()
    assert r2["ok"] is True
    assert _item(mon, "database.integrity")["state"] == "ok"


def test_integrity_failure_is_critical_and_stale_pass_is_a_warning(mon):
    mon.start_up()
    now = mon.clock_obj.t
    mon._persist["integrity"] = {"at": obs_health._iso(now - 9 * 86400), "ok": True, "seconds": 41}
    mon._eval_integrity(now)
    assert _item(mon, "database.integrity")["state"] == "warning"
    mon._persist["integrity"] = {"at": obs_health._iso(now), "ok": False, "seconds": 3}
    mon._eval_integrity(now)
    assert _item(mon, "database.integrity")["state"] == "critical"


# ---- V-17: start-up checks finish in 5 s; a failed one starts degraded with a reason ------------------------
def test_v17_startup_checks_are_fast_and_a_failure_means_degraded_with_a_reason(tmp_path, monkeypatch):
    monkeypatch.setattr(gauges, "fd_limit", lambda: 1024)
    missing = str(tmp_path / "nope" / "audit_store.db")
    m = obs_health.HealthMonitor(str(tmp_path), "5.59.0", lambda: missing, expected_schema_fn=lambda: 15,
                                 clock=Clock(), updater_run_fn=lambda: None)
    t0 = time.time()
    rep = m.start_up()
    assert time.time() - t0 < 5 and rep["ms"] < 5000
    assert rep["degraded"] is True
    assert any(d["part"] == "database" and d["why"] for d in m.degraded_reasons)
    assert m.status()["state"] == "degraded"
    assert _item(m, "database.opens_and_writes")["state"] == "critical"
    m.reserve.release()


def test_startup_old_sqlite_or_clock_before_the_build_is_reported(mon):
    mon.clock_obj.t = 1_000_000.0     # 1970
    rep = mon.start_up()
    assert {c["key"]: c["state"] for c in rep["checks"]}["clock"] == "warning"


def test_schema_mismatch_is_critical(mon):
    mon.expected_schema_fn = lambda: 16
    mon.start_up()
    it = _item(mon, "database.schema")
    assert it["state"] == "critical" and "expects 16" in it["reading"]


# ---- reserve handles ------------------------------------------------------------------------------------
def test_reserve_handles_are_16_released_once_and_retaken_under_half():
    r = resilience.ReserveHandles()
    assert r.take() == 16 and r.held == 16
    assert r.release() == 16 and r.held == 0 and r.released_at is not None
    assert r.release() == 0
    assert r.retake_if_clear(900, 1024) is False        # still over 50%
    assert r.retake_if_clear(400, 1024) is True and r.held == 16
    r.release()


def test_reserve_lets_the_server_work_when_the_limit_is_reached(tmp_path):
    resource = pytest.importorskip("resource")
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    r = resilience.ReserveHandles()
    r.take()
    used = []
    try:
        base = len(os.listdir("/dev/fd")) if os.path.isdir("/dev/fd") else 40
        resource.setrlimit(resource.RLIMIT_NOFILE, (base + 6, hard))
        with pytest.raises(OSError) as ei:
            for _ in range(100):
                used.append(os.open(os.devnull, os.O_RDONLY))
        assert ei.value.errno == errno.EMFILE
        # the page is served from memory with no handle at all
        status, headers, body = resilience.render_error_page("trouble", "3f9a1c2b77d0", __import__("datetime").datetime.now(__import__("datetime").timezone.utc))
        assert status == 503 and b"3f9a-1c2b-77d0" in body
        # and the reserve, once released, leaves room to write an alert or the diagnostics
        assert r.release() == 16
        fd = os.open(os.devnull, os.O_RDONLY)
        os.close(fd)
    finally:
        for fd in used:
            os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
        r.release()


def test_first_open_files_error_releases_the_reserve_and_opens_the_breaker(mon):
    mon.start_up()
    assert mon.reserve.held == 16
    code = mon.resource_error(OSError(errno.EMFILE, "Too many open files"))
    assert code == "open_files" and mon.reserve.held == 0
    assert any(e[1] == "selfcheck.reserve_released" for e in mon.logged)
    mon.fds["v"] = 100
    _run_minutes(mon, 2)
    assert mon.reserve.held == 16                        # re-taken once the count is back under 50%


# ---- classification ------------------------------------------------------------------------------------
@pytest.mark.parametrize("exc,code", [
    (sqlite3.OperationalError("unable to open database file"), "database_unavailable"),
    (sqlite3.OperationalError("database or disk is full"), "disk_full"),
    (sqlite3.DatabaseError("database disk image is malformed"), "archive_integrity"),
    (sqlite3.OperationalError("disk I/O error"), "database_unavailable"),
    (OSError(errno.EMFILE, "x"), "open_files"),
    (OSError(errno.ENOSPC, "x"), "disk_full"),
    (MemoryError(), "out_of_memory"),
    (RuntimeError("The archive directory for '/x' does not exist; create it"), "database_unavailable"),
    (KeyError("boring bug"), None),
    (ValueError("nothing"), None),
])
def test_classify_exception(exc, code):
    assert resilience.classify_exception(exc) == code


def test_a_cause_chain_is_followed_and_an_open_failure_near_the_limit_is_open_files():
    try:
        try:
            raise OSError(errno.EMFILE, "x")
        except OSError as e:
            raise RuntimeError("wrapped") from e
    except RuntimeError as outer:
        assert resilience.classify_exception(outer) == "open_files"
    assert resilience.classify_exception(sqlite3.OperationalError("unable to open database file"), lambda: True) == "open_files"


# ---- circuit breaker (V-20) -----------------------------------------------------------------------------
def test_breaker_opens_after_three_failures_in_ten_seconds_and_closes():
    clock = Clock()
    b = resilience.ArchiveBreaker(clock=clock)
    assert b.allow()
    b.note_failure(); clock.advance(4); b.note_failure()
    assert b.allow() and not b.is_open()
    clock.advance(4); b.note_failure()
    assert b.is_open() and not b.allow()
    clock.advance(9)
    assert not b.allow()
    clock.advance(2)
    assert b.allow() is True and b.allow() is False       # one trial, the rest wait
    b.note_failure()                                     # the trial failed: open for another period
    assert b.is_open()
    b.close()
    assert not b.is_open() and b.allow()


def test_failures_outside_the_window_do_not_open_it():
    clock = Clock()
    b = resilience.ArchiveBreaker(clock=clock)
    for _ in range(5):
        b.note_failure()
        clock.advance(6)
    assert not b.is_open()


def test_the_self_check_thread_probes_and_closes_the_breaker(mon):
    mon.start_up()
    for _ in range(3):
        mon.breaker.note_failure()
    assert mon.breaker.is_open() and mon.status()["state"] == "degraded"
    mon.tick(mon.clock_obj.advance(6))                   # the archive is fine: the probe closes it
    assert not mon.breaker.is_open()
    assert mon.status()["state"] == "ok"
    assert [e[1] for e in mon.logged if e[1].startswith("archive.breaker")] == ["archive.breaker_opened", "archive.breaker_closed"]


# ---- the error shape (V-18) -----------------------------------------------------------------------------
def test_normalise_payload_adds_the_shape_and_keeps_error():
    out, headers = resilience.normalise_payload(503, {"error": "Specific sentence."}, "3f9a1c2b77d0")
    assert out["error"] == "Specific sentence."
    assert set(obs_errors.ERROR_BODY_FIELDS) <= set(out)
    assert out["temporary"] is True and headers == {"Retry-After": "30"}
    out, headers = resilience.normalise_payload(404, {"error": "not found", "extra": 1}, "abc")
    assert out["code"] == "not_found" and out["extra"] == 1 and headers == {}
    assert resilience.normalise_payload(200, {"a": 1}, "x") == ({"a": 1}, {})


def test_every_code_has_a_status_and_a_page_where_needed():
    for spec in obs_errors.ERROR_SPECS:
        body = resilience.error_payload(spec.code, "3f9a1c2b77d0")
        assert body["code"] == spec.code and body["what_to_do"] and body["error"]
        assert not re.search(r"Traceback|File not found|\.py|sqlite", json.dumps(body), re.I)


# ---- branded pages (V-19) ------------------------------------------------------------------------------
@pytest.mark.parametrize("kind,status", [("not_found", 404), ("trouble", 503), ("fault", 500), ("request", 400)])
def test_v19_pages_are_self_contained_and_carry_the_reference(kind, status):
    import datetime
    s, headers, body = resilience.render_error_page(kind, "3f9a1c2b77d0", datetime.datetime(2026, 12, 2, 21, 10))
    text = body.decode()
    assert s == status
    assert "Reference 3f9a-1c2b-77d0 · 2 Dec 2026, 21:10 UTC" in text
    assert not re.search(r"<script|src=\"http|href=\"http|url\(|@import|https?://", text)
    assert "prefers-color-scheme:dark" in text and "<svg" in text
    assert "Content-Security-Policy" in headers and "script-src" not in headers["Content-Security-Policy"]
    assert "default-src 'none'" in headers["Content-Security-Policy"]
    assert headers["X-OCW-Reference"] == "3f9a1c2b77d0"
    assert not re.search(r"5\.\d+\.\d+|Traceback|Python|File not found", text)
    if kind == "trouble":
        assert headers["Refresh"] == "30" and headers["Retry-After"] == "30"
        assert "stored evidence is not affected" in text
    if kind == "fault":
        assert "stored evidence" not in text


def test_the_evidence_sentence_is_dropped_where_it_is_not_true():
    import datetime
    _, _, body = resilience.render_error_page("trouble", "3f9a1c2b77d0", datetime.datetime.now(datetime.timezone.utc), evidence_unaffected=False)
    assert b"stored evidence" not in body and b"usually temporary" in body


def test_pages_escape_nothing_user_controlled_by_construction():
    import datetime
    _, _, body = resilience.render_error_page("not_found", "<script>x</script>", datetime.datetime.now(datetime.timezone.utc))
    assert b"<script>" not in body


def test_index_html_is_held_in_memory(tmp_path):
    p = tmp_path / "index.html"
    p.write_bytes(b"<html>one</html>")
    mem = resilience.StaticMemory(lambda: str(p))
    assert mem.get() == b"<html>one</html>"
    p.unlink()
    assert mem.get() == b"<html>one</html>"              # gone from disk: still served


# ---- V-23: "last restart and why" ------------------------------------------------------------------------
def _marker(tmp_path, version, clock):
    return runmark.RunMarker(str(tmp_path / "logs"), version, clock)


def test_v23_clean_stop_upgrade_host_restart_and_kill_classify_correctly(tmp_path):
    clock = Clock()
    # clean stop
    m1 = _marker(tmp_path, "5.59.0", clock)
    assert m1.start(boot=None) is None                    # the first run has no previous
    m1.heartbeat({"open_fds": 40, "fd_limit": 1024})
    clock.advance(120)
    m1.stop("signal")
    m1.stop("exit")                                       # the first reason wins
    m2 = _marker(tmp_path, "5.59.0", clock)
    prev = m2.start(boot=None)
    assert prev["classification"] == "clean" and prev["stop_reason"] == "signal"
    assert "Stopped normally (service restart)" in prev["text"]
    # an upgrade: the previous run was another version
    m2.stop("signal")
    m3 = _marker(tmp_path, "5.60.0", clock)
    prev = m3.start(boot=None)
    assert prev["classification"] == "upgrade" and "upgrade to 5.60.0" in prev["text"]
    # a kill with no stop mark and the same boot: unclean, with the last reading and a likely cause
    m3.heartbeat({"open_fds": 1019, "fd_limit": 1024, "rss_bytes": 2200 * 1024 * 1024})
    clock.advance(300)
    m4 = _marker(tmp_path, "5.60.0", clock)
    prev = m4.start(boot=clock.t - 100000)
    assert prev["classification"] == "unclean"
    assert "1,019 of 1,024 open files" in prev["text"] and "2.1 GB memory" in prev["text"]
    assert "Likely cause: out of open files." in prev["text"] and prev["cause"] == "out of open files"
    # a host restart: no stop mark and the boot time is later than the last heartbeat
    m4.heartbeat({"open_fds": 40, "fd_limit": 1024})
    clock.advance(600)
    m5 = _marker(tmp_path, "5.60.0", clock)
    prev = m5.start(boot=clock.t - 60)
    assert prev["classification"] == "host" and "rebooted or lost power" in prev["text"]


def test_an_unclean_stop_with_a_quiet_reading_says_no_cause(tmp_path):
    clock = Clock()
    m1 = _marker(tmp_path, "5.59.0", clock)
    m1.start(boot=None)
    m1.heartbeat({"open_fds": 40, "fd_limit": 1024, "rss_bytes": 100 * 1024 * 1024})
    prev = _marker(tmp_path, "5.59.0", clock).start(boot=None)
    assert prev["classification"] == "unclean" and "Likely cause" not in prev["text"] and prev["cause"] is None


def test_run_history_keeps_the_last_twenty_and_the_marker_is_private(tmp_path):
    clock = Clock()
    for _ in range(30):
        m = _marker(tmp_path, "5.59.0", clock)
        m.start(boot=None)
        clock.advance(60)
        m.stop("signal")
    assert len(_marker(tmp_path, "5.59.0", clock).history()) == 20
    assert (os.stat(str(tmp_path / "logs" / "run.json")).st_mode & 0o077) == 0
    assert (os.stat(str(tmp_path / "logs")).st_mode & 0o077) == 0


def test_a_logs_folder_that_cannot_be_written_never_stops_the_start(tmp_path):
    f = tmp_path / "file"
    f.write_text("x")
    m = runmark.RunMarker(str(f / "logs"), "5.59.0")     # a path under a file
    assert m.start(boot=None) is None
    assert m.heartbeat({"open_fds": 1}) is False


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_crash_hooks_log_a_critical_line_with_frames_but_no_source_or_values(tmp_path):
    import faulthandler
    import sys
    import threading
    logged = []
    m = _marker(tmp_path, "5.59.0", Clock())
    m.start(boot=None)
    old_hook, old_thread_hook = sys.excepthook, threading.excepthook
    try:
        m.install_hooks(log_fn=lambda level, event, msg, **f: logged.append((level, event, f)), main_thread_signals=False)

        def boom():
            secret_value = "do-not-log-me"
            raise ValueError(secret_value)
        t = threading.Thread(target=boom)
        t.start()
        t.join()
        threading.excepthook = old_thread_hook
        assert logged and logged[0][0] == "CRITICAL" and logged[0][1] == "lifecycle.crash"
        assert logged[0][2]["err"] == "ValueError"
        assert all(re.match(r"^[\w.]+:\d+:\w+$", fr) for fr in logged[0][2]["trace"])
        assert "do-not-log-me" not in json.dumps(logged)
        assert os.path.exists(str(tmp_path / "logs" / "crash.log"))
    finally:
        sys.excepthook, threading.excepthook = old_hook, old_thread_hook
        faulthandler.disable()


def test_crash_log_keeps_the_last_five(tmp_path):
    import faulthandler
    d = tmp_path / "logs"
    d.mkdir()
    for i in range(8):
        (d / "crash.log").write_text("crash %d\n" % i)
        m = runmark.RunMarker(str(d), "5.59.0")
        m._rotate_crash_log()
    names = sorted(os.listdir(str(d)))
    assert [n for n in names if n.startswith("crash.log.")] == ["crash.log.1", "crash.log.2", "crash.log.3", "crash.log.4"]


def test_unclean_stop_shows_on_system_health_for_24_hours(tmp_path, monkeypatch):
    monkeypatch.setattr(gauges, "fd_limit", lambda: 1024)
    clock = Clock()
    db = str(tmp_path / "a.db")
    _make_db(db)
    first = obs_health.HealthMonitor(str(tmp_path), "5.59.0", lambda: db, lambda: 15, clock, updater_run_fn=lambda: None)
    first.start_up()
    clock.advance(600)
    first._minute_tier(clock.t)                           # a heartbeat, then the process "dies" without a stop mark
    first.reserve.release()
    clock.advance(30)
    second = obs_health.HealthMonitor(str(tmp_path), "5.59.0", lambda: db, lambda: 15, clock, updater_run_fn=lambda: None,
                                      boot_fn=lambda: clock.t - 86400)
    second.start_up()
    it = _item(second, "last_restart.last")
    assert it["state"] == "warning" and "abrupt" in it["reading"].lower()
    assert second.system_health()["last_restart"]["classification"] == "unclean"
    clock.advance(90000)
    second._minute_tier(clock.t)
    second._quarter_tier(clock.t)
    assert _item(second, "last_restart.last")["state"] == "ok"
    first.reserve.release(); second.reserve.release()


# ---- settle check (8.3) ---------------------------------------------------------------------------------
def _upgraded_monitor(tmp_path, monkeypatch, baseline):
    monkeypatch.setattr(gauges, "fd_limit", lambda: 8192)
    clock = Clock()
    db = str(tmp_path / "a.db")
    _make_db(db)
    old = runmark.RunMarker(str(tmp_path / "logs"), "5.58.2", clock)
    old.start(boot=None)
    old.heartbeat({"open_fds": 100, "fd_limit": 8192}, baseline)
    old.stop("signal")
    clock.advance(10)
    logged = []
    m = obs_health.HealthMonitor(str(tmp_path), "5.59.0", lambda: db, lambda: 15, clock,
                                 log_fn=lambda level, event, msg, **f: logged.append((level, event, f)),
                                 updater_run_fn=lambda: None)
    m.logged, m.clock_obj, m.fds = logged, clock, {"v": 100}
    m.register_provider("open_fds", lambda: m.fds["v"])
    m.start_up()
    return m


def test_settle_check_flags_a_new_open_file_slope_within_thirty_minutes(tmp_path, monkeypatch):
    m = _upgraded_monitor(tmp_path, monkeypatch, {"fd_slope_per_min": 0.0, "errors_per_hour": 0, "db_connections": 2})
    assert m.settle["state"] == "pending"
    for i in range(1, 36):
        m.fds["v"] = 100 + 1.8 * i
        m.tick(m.clock_obj.advance(60))
    s = m.settle
    assert s["state"] == "failed" and s["passed"] is False and "open_files" in s["reasons"]
    it = _item(m, "updater.state")
    assert it["state"] == "warning" and "more open files every minute" in it["what_to_do"]
    assert any(e[1] == "selfcheck.settle" and e[0] == "WARN" for e in m.logged)
    saved = json.load(open(str(tmp_path / "logs" / "selfcheck.json")))
    assert saved["settle"]["state"] == "failed" and saved["settle"]["version"] == "5.59.0"
    m.reserve.release()


# 5.59.1 (#116): the recorded warm-up of a real server (memory 83 MB at start, 90 MB at 2 minutes, then settling to about 107 MB;
# open files 27 to 33 with no climb) must pass; a real leak must fail, and say so with the numbers.
_WARMUP_MB = [(0, 83), (2, 90), (10, 98), (20, 104), (30, 107), (40, 105)]


def _interp(points, minute):
    for (t0, v0), (t1, v1) in zip(points, points[1:]):
        if t0 <= minute <= t1:
            return v0 + (v1 - v0) * (minute - t0) / float(t1 - t0)
    return points[-1][1]


def test_settle_check_ignores_the_start_up_warm_up_ramp(tmp_path, monkeypatch):
    m = _upgraded_monitor(tmp_path, monkeypatch, {})          # no baseline: the first upgrade to 5.59.0
    minute = {"n": 0}
    monkeypatch.setattr(gauges, "read_rss_bytes", lambda: int(_interp(_WARMUP_MB, minute["n"]) * 1048576))
    for i in range(1, 36):
        minute["n"] = i
        m.fds["v"] = 27 + min(6, i // 4)                        # 27 to 33, never a climb that lasts
        m.tick(m.clock_obj.advance(60))
    assert m.settle["reasons"] == [] and m.settle["state"] == "passed", m._settle
    assert _item(m, "updater.state")["state"] == "ok"
    m.reserve.release()


def _run_memory_curve(tmp_path, monkeypatch, mb_at):
    m = _upgraded_monitor(tmp_path, monkeypatch, {})
    minute = {"n": 0}
    monkeypatch.setattr(gauges, "read_rss_bytes", lambda: int(mb_at(minute["n"]) * 1048576))
    for i in range(1, 36):
        minute["n"] = i
        m.tick(m.clock_obj.advance(60))
    m.reserve.release()
    return m.settle


def test_settle_check_memory_slowing_curves_pass_and_steady_leaks_fail(tmp_path, monkeypatch):
    import math
    cases = [
        ("owner warm-up curve", lambda n: _interp(_WARMUP_MB, n), True),
        ("warm-up curve scaled up by 20%", lambda n: 83 + 1.2 * (_interp(_WARMUP_MB, n) - 83), True),
        ("warm-up curve scaled up by 60%", lambda n: 83 + 1.6 * (_interp(_WARMUP_MB, n) - 83), True),
        ("levelling off (exponential)", lambda n: 100 + 40 * (1 - math.exp(-n / 12.0)), True),
        ("one step then flat", lambda n: 100 if n < 20 else 130, True),
        ("slow leak just below the floor", lambda n: 100 + 0.28 * n, True),
        ("slow leak just above the floor", lambda n: 100 + 0.40 * n, False),
        ("steady leak", lambda n: 83 + 2.0 * n, False),
    ]
    for name, curve, passes in cases:
        sub = tmp_path / name.replace(" ", "_").replace("%", "")
        sub.mkdir()
        s = _run_memory_curve(sub, monkeypatch, curve)
        assert ("memory" not in s["reasons"]) == passes, (name, s)


def test_sustained_growth_requires_the_recent_slope_to_hold_up(tmp_path, monkeypatch):
    # edge: a latest-ten-minutes slope that holds up (0.85x) still counts as growth; one that has dropped to 0.4x is levelling off
    for ratio, grows in ((0.85, True), (0.40, False)):
        sub = tmp_path / ("r%d" % int(ratio * 100))
        sub.mkdir()
        m = _upgraded_monitor(sub, monkeypatch, {})
        base = m._started
        for i in range(0, 36):
            t = base + i * 60
            # first half climbs at 1.0 MB/min, the last ten minutes at ratio x that
            v = 100 + (i * 1.0 if i < 25 else 25 + (i - 25) * ratio)
            m.ring.add("rss_bytes", v * 1048576, t)
        res = m._sustained_growth("rss_bytes", base + 35 * 60, 0.1 * 1048576 / 60.0)
        assert (res is not None) == grows, (ratio, res)
        m.reserve.release()


def test_settle_check_fails_a_real_leak_and_gives_the_numbers_everywhere(tmp_path, monkeypatch):
    m = _upgraded_monitor(tmp_path, monkeypatch, {})
    minute = {"n": 0}
    monkeypatch.setattr(gauges, "read_rss_bytes", lambda: int((83 + 2.0 * minute["n"]) * 1048576))
    for i in range(1, 36):
        minute["n"] = i
        m.fds["v"] = 100 + 2 * i
        m.tick(m.clock_obj.advance(60))
    s = m.settle
    assert s["state"] == "failed" and {"open_files", "memory"} <= set(s["reasons"])
    line = [e for e in m.logged if e[1] == "selfcheck.settle"][-1]
    assert line[0] == "WARN" and line[2]["outcome"] == "failed"
    assert re.search(r"open files rose from \d+ to \d+", line[2]["reason"]) and re.search(r"memory rose from \d+ MB to \d+ MB", line[2]["reason"])
    assert len(line[2]["reason"]) <= 200
    it = _item(m, "updater.state")
    assert it["state"] == "warning" and "open files rose from" in it["reading"]
    from server import obs_activity
    rec = {"v": 1, "ts": "2026-12-03T20:45:00.000Z", "level": "WARN", "component": "selfcheck", "event": "selfcheck.settle",
           "msg": "Post-upgrade settle check.", "outcome": "failed", "reason": line[2]["reason"]}
    entry = obs_activity.render_record(rec)
    assert entry is not None and "open files rose from" in entry["text"]
    m.reserve.release()


def test_settle_check_warm_up_is_counted_from_the_process_start_even_when_the_upgrade_is_noticed_late(tmp_path, monkeypatch):
    m = _upgraded_monitor(tmp_path, monkeypatch, {})
    started = m._started
    settled, _recent = m._settle_points("open_fds", started + 3600)
    assert all(p[0] >= started + obs_health.SETTLE_WARMUP_S for p in settled)
    m.reserve.release()


def test_settle_check_passes_when_nothing_changed_and_never_rolls_back(tmp_path, monkeypatch):
    m = _upgraded_monitor(tmp_path, monkeypatch, {"fd_slope_per_min": 0.0, "errors_per_hour": 0, "db_connections": 2})
    for _ in range(35):
        m.tick(m.clock_obj.advance(60))
    assert m.settle["state"] == "passed" and m.settle["passed"] is True
    assert _item(m, "updater.state")["state"] == "ok"
    assert any(e[1] == "selfcheck.settle" and e[2].get("outcome") == "ok" for e in m.logged)
    m.reserve.release()


def test_settle_check_counts_errors_against_the_old_baseline_and_a_failed_first_job(tmp_path, monkeypatch):
    m = _upgraded_monitor(tmp_path, monkeypatch, {"fd_slope_per_min": 0.0, "errors_per_hour": 1, "db_connections": 2})
    for i in range(10):
        m.note_unexpected_error("bug")
    m.note_job("scheduled_refresh", "failed")
    for _ in range(35):
        m.tick(m.clock_obj.advance(60))
    assert m.settle["state"] == "failed" and {"errors", "job"} <= set(m.settle["reasons"])
    m.reserve.release()


def test_no_settle_check_when_the_version_did_not_change(tmp_path, monkeypatch):
    monkeypatch.setattr(gauges, "fd_limit", lambda: 1024)
    clock = Clock()
    db = str(tmp_path / "a.db")
    _make_db(db)
    for _ in range(2):
        m = obs_health.HealthMonitor(str(tmp_path), "5.59.0", lambda: db, lambda: 15, clock, updater_run_fn=lambda: None)
        m.start_up()
        m.marker.stop("signal")
        m.reserve.release()
    assert m.settle["state"] == "none"


# ---- hooks that feed items ---------------------------------------------------------------------------------
def test_jobs_late_failed_and_three_in_a_row(mon):
    mon.start_up()
    mon.note_job("scheduled_refresh", "ok", ms=130000, interval_s=86400)
    _run_minutes(mon, 1)
    assert _item(mon, "jobs.scheduled_refresh")["state"] == "ok"
    mon.note_job("scheduled_refresh", "failed")
    _run_minutes(mon, 1)
    it = _item(mon, "jobs.scheduled_refresh")
    assert it["state"] == "warning" and it["what_to_do"]
    mon.note_job("scheduled_refresh", "failed"); mon.note_job("scheduled_refresh", "failed")
    _run_minutes(mon, 1)
    assert _item(mon, "jobs.scheduled_refresh")["state"] == "critical"
    mon.note_job("scheduled_refresh", "ok", interval_s=3600)
    mon.clock_obj.advance(3 * 3600)
    _run_minutes(mon, 1)
    assert "late" in _item(mon, "jobs.scheduled_refresh")["reading"]


def test_vendor_calls_make_the_integration_items_and_the_degraded_bar(mon):
    mon.start_up()
    assert _item(mon, "integrations.okta")["state"] == "unknown"
    mon.note_vendor("okta", 200)
    _run_minutes(mon, 1)
    assert _item(mon, "integrations.okta")["state"] == "ok"
    mon.note_vendor("okta", "network")
    _run_minutes(mon, 1)
    assert _item(mon, "integrations.okta")["state"] == "warning"
    st = mon.status()
    assert st["state"] == "degraded" and "Okta can't be refreshed" in st["notice"] and "Okta" in st["notice"]
    for _ in range(3):
        mon.note_vendor("opa", 401)
    _run_minutes(mon, 1)
    assert _item(mon, "integrations.opa")["state"] == "critical"


def test_clock_skew_comes_from_a_vendor_date_header(mon):
    from email.utils import formatdate
    mon.start_up()
    mon.note_vendor("okta", 200, date_header=formatdate(mon.clock_obj.t - 400, usegmt=True))
    _run_minutes(mon, 1)
    assert _item(mon, "time.clock")["state"] == "critical"
    mon.note_vendor("okta", 200, date_header=formatdate(mon.clock_obj.t - 90, usegmt=True))
    _run_minutes(mon, 1)
    assert _item(mon, "time.clock")["state"] == "warning"
    mon.note_vendor("okta", 200, date_header=formatdate(mon.clock_obj.t - 1, usegmt=True))
    _run_minutes(mon, 1)
    assert _item(mon, "time.clock")["state"] == "ok"


def test_errors_per_hour_and_a_storm_but_not_a_resource_error(mon):
    mon.start_up()
    for _ in range(6):
        mon.note_unexpected_error("bug", route="GET /api/a")
    _run_minutes(mon, 1)
    assert _item(mon, "process.errors")["state"] == "warning"       # many errors on one route: a warning
    for i in range(50):
        mon.note_unexpected_error("bug", route="GET /api/b" if i % 2 else "GET /api/c")
    _run_minutes(mon, 1)
    assert _item(mon, "process.errors")["state"] == "critical"      # 20+ from two or more routes within 5 minutes
    mon.clock_obj.advance(4000)
    _run_minutes(mon, 1)
    assert _item(mon, "process.errors")["state"] == "ok"
    mon.note_unexpected_error("open_files", resource=True)          # a resource error has its own condition
    _run_minutes(mon, 1)
    assert _item(mon, "process.errors")["state"] == "ok"


def test_disk_thresholds_and_full_within_a_day_projection(mon, monkeypatch):
    mon.start_up()
    total = 100 * 1024 ** 3
    state = {"free": 61 * 1024 ** 3}
    monkeypatch.setattr(gauges, "disk_reading", lambda p: (state["free"], total, 1_000_000, 1_000_000))
    _run_minutes(mon, 1)
    assert _item(mon, "disk.free")["state"] == "ok"
    state["free"] = 12 * 1024 ** 3
    _run_minutes(mon, 1)
    assert _item(mon, "disk.free")["state"] == "warning"
    state["free"] = 4 * 1024 ** 3
    _run_minutes(mon, 1)
    assert _item(mon, "disk.free")["state"] == "critical"
    assert mon.status()["parts"][1] == {"key": "disk", "state": "degraded"}


def test_a_disk_filling_fast_is_critical_with_a_projection(mon, monkeypatch):
    total = 100 * 1024 ** 3
    state = {"free": 50 * 1024 ** 3}
    monkeypatch.setattr(gauges, "disk_reading", lambda p: (state["free"], total, 1_000_000, 1_000_000))
    mon.start_up()
    for _ in range(40):
        state["free"] -= 1024 ** 3 // 2           # half a GB a minute: the 50 GB left lasts under two hours
        _run_minutes(mon, 1)
    it = _item(mon, "disk.free")
    assert it["state"] == "critical" and it["projection_hours"] is not None and it["projection_hours"] < 24
    assert "full in" in it["reading"]


GB = 1024 ** 3


def _disk(mon, monkeypatch, free_gb=62.0, work_gb=0.0, total_gb=100):
    """A `total_gb` volume (100 GB unless a test says otherwise) whose free space follows `state`: `used` is the rest in bytes, `work`
    the GB in <data>/backup-work (sparse files, so no real disk is used)."""
    total = total_gb * GB
    state = {"used": total - free_gb * GB - work_gb * GB, "work": work_gb}
    workdir = os.path.join(mon.data_dir, "backup-work")
    os.makedirs(workdir, exist_ok=True)

    def set_work(gb):
        state["work"] = gb
        with open(os.path.join(workdir, "copy.tmp"), "wb") as f:
            f.truncate(int(gb * GB))

    set_work(work_gb)
    monkeypatch.setattr(gauges, "disk_reading",
                        lambda p: (total - state["used"] - int(state["work"] * GB), total, 1_000_000, 1_000_000))
    return state, set_work


def test_one_step_of_disk_use_is_not_a_fill_rate(mon, monkeypatch):
    state, _ = _disk(mon, monkeypatch)
    mon.start_up()
    _run_minutes(mon, 60)
    state["used"] += 5 * GB                   # a kept backup file or a copy lands: one step, then flat
    for _ in range(60):
        _run_minutes(mon, 1)
        it = _item(mon, "disk.free")
        assert it["state"] == "ok", it["reading"]
        assert it.get("projection_hours") is None
        assert "full in" not in it["reading"]


def test_a_temporary_copy_that_appears_and_goes_is_ok(mon, monkeypatch):
    state, _ = _disk(mon, monkeypatch)
    mon.start_up()
    _run_minutes(mon, 40)
    for step in (+1, -1):
        state["used"] += step * 5 * GB
        for _ in range(35):
            _run_minutes(mon, 1)
            assert _item(mon, "disk.free")["state"] == "ok"


def test_bytes_growing_in_the_backup_work_folder_are_not_counted(mon, monkeypatch):
    state, set_work = _disk(mon, monkeypatch)
    mon.start_up()
    _run_minutes(mon, 40)
    for i in range(15):                       # the temporary database copy growing slowly: 1 GB a minute for 15 minutes
        set_work(i + 1)
        _run_minutes(mon, 1)
        it = _item(mon, "disk.free")
        assert it["state"] == "ok", (i, it["reading"])
        assert "full in" not in it["reading"]


def _partial_setup(mon, monkeypatch, same_device=True, name="ocw-backup-20261231T000000Z.tar.gz.age.partial", unreadable=False):
    """A 28 GB volume with 17.5 GB free (the lab's figures) and a backup folder registered as the destination provider. Returns
    (state, grow), where grow(gb) sets the file `name` in the folder to `gb` GB (sparse) and adds the same to the used bytes."""
    state, _ = _disk(mon, monkeypatch, free_gb=17.5, total_gb=28)
    dest = os.path.join(mon.data_dir, "dest-folder")
    if not unreadable:
        os.makedirs(dest, exist_ok=True)
    mon.register_provider("backup_destination", lambda: dest)
    if not same_device:
        real_stat = os.stat

        class _Other(object):
            def __init__(self, st):
                self._st = st
                self.st_dev = st.st_dev + 1

            def __getattr__(self, k):
                return getattr(self._st, k)

        def fake_stat(path, *a, **kw):
            st = real_stat(path, *a, **kw)
            return _Other(st) if str(path) == dest else st
        monkeypatch.setattr(os, "stat", fake_stat)
    grown = {"gb": 0.0}

    def grow(gb):
        state["used"] += (gb - grown["gb"]) * GB
        grown["gb"] = gb
        with open(os.path.join(dest, name), "wb") as f:
            f.truncate(int(gb * GB))
    return state, grow


def test_a_backup_archive_being_written_on_the_data_volume_is_not_a_fill(mon, monkeypatch):
    state, grow = _partial_setup(mon, monkeypatch)
    mon.start_up()
    _run_minutes(mon, 40)
    for i in range(15):                       # the archive streams into <folder>/ocw-backup-*.partial: 0.1 GB a minute for 15 minutes
        grow(0.1 * (i + 1))
        _run_minutes(mon, 1)
        it = _item(mon, "disk.free")
        assert it["state"] == "ok", (i, it["reading"])
        assert "full in" not in it["reading"]


def test_the_same_archive_growth_in_a_folder_on_another_volume_is_unaffected_by_the_exclusion(mon, monkeypatch):
    state, grow = _partial_setup(mon, monkeypatch, same_device=False)
    mon.start_up()
    _run_minutes(mon, 40)
    for i in range(15):
        grow(0.1 * (i + 1))                   # those bytes are on the data volume in this test, and another volume's file is not ours to leave out
        _run_minutes(mon, 1)
    it = _item(mon, "disk.free")
    assert it["state"] == "critical" and it["projection_hours"] is not None, it["reading"]


def test_a_growing_file_in_the_backup_folder_that_is_not_a_partial_still_counts(mon, monkeypatch):
    state, grow = _partial_setup(mon, monkeypatch, name="something-else.bin")
    mon.start_up()
    _run_minutes(mon, 40)
    for i in range(15):
        grow(0.1 * (i + 1))
        _run_minutes(mon, 1)
    it = _item(mon, "disk.free")
    assert it["state"] == "critical" and it["projection_hours"] is not None, it["reading"]


def test_an_unreadable_backup_folder_counts_as_zero_and_never_raises(mon, monkeypatch):
    state, grow = _partial_setup(mon, monkeypatch, unreadable=True)     # the folder does not exist
    mon.start_up()
    _run_minutes(mon, 3)
    assert _item(mon, "disk.free")["state"] == "ok"
    assert mon._backup_work_bytes() == 0
    os.makedirs(os.path.join(mon.data_dir, "dest-folder"))
    real_scandir = os.scandir

    def boom(path):
        if str(path).endswith("dest-folder"):
            raise PermissionError(13, "denied")
        return real_scandir(path)
    monkeypatch.setattr(os, "scandir", boom)
    _run_minutes(mon, 3)
    assert mon._backup_work_bytes() == 0
    assert _item(mon, "disk.free")["state"] == "ok"


def test_the_same_growth_outside_the_work_folder_is_critical(mon, monkeypatch):
    state, _ = _disk(mon, monkeypatch)
    mon.start_up()
    _run_minutes(mon, 40)
    for _ in range(15):
        state["used"] += GB
        _run_minutes(mon, 1)
    it = _item(mon, "disk.free")
    assert it["state"] == "critical" and it["projection_hours"] is not None and it["projection_hours"] < 24


def test_free_space_under_the_floor_is_critical_during_a_step(mon, monkeypatch):
    state, _ = _disk(mon, monkeypatch, free_gb=4.6)
    mon.start_up()
    _run_minutes(mon, 40)
    state["used"] += 0.2 * GB
    for _ in range(5):
        _run_minutes(mon, 1)
        assert _item(mon, "disk.free")["state"] == "critical"


def test_a_missing_or_unreadable_work_folder_counts_as_zero(mon, monkeypatch):
    state, set_work = _disk(mon, monkeypatch)
    import shutil
    shutil.rmtree(os.path.join(mon.data_dir, "backup-work"))
    mon.start_up()
    _run_minutes(mon, 3)
    assert _item(mon, "disk.free")["state"] == "ok"
    os.makedirs(os.path.join(mon.data_dir, "backup-work"))

    def boom(path):
        raise PermissionError(13, "denied")
    monkeypatch.setattr(os, "scandir", boom)
    assert mon._backup_work_bytes() == 0


def test_a_provider_that_raises_never_breaks_a_check(mon):
    mon.start_up()
    mon.register_provider("log_writer", lambda: 1 / 0)
    mon.register_provider("db_connections", lambda: 1 / 0)
    _run_minutes(mon, 2)
    assert _item(mon, "process.log_writer")["state"] == "unknown"


def test_log_writer_provider_drives_its_item(mon):
    mon.start_up()
    mon.register_provider("log_writer", lambda: {"dropped": 3, "writable": True})
    _run_minutes(mon, 1)
    assert _item(mon, "process.log_writer")["state"] == "warning"
    mon.register_provider("log_writer", lambda: {"dropped": 0, "writable": False})
    _run_minutes(mon, 1)
    assert _item(mon, "process.log_writer")["state"] == "critical"


def test_alerting_is_off_until_a_channel_exists(mon):
    mon.start_up()
    assert _item(mon, "alerting.channels")["state"] == "off"
    assert mon.system_health()["overall"] != "critical"
    mon.register_provider("alerting", lambda: [{"key": "webhook", "label": "Webhook", "state": "ok", "reading": "Last sent 01 Dec, delivered"}])
    _run_minutes(mon, 16)
    assert _item(mon, "alerting.webhook")["state"] == "ok"


def test_state_changes_notify_listeners_and_log_once(mon):
    seen = []
    mon.add_listener(lambda key, old, new, item: seen.append((key, old, new)))
    mon.start_up()
    mon.fds["v"] = 900
    _run_minutes(mon, 1)
    assert ("process.open_files", "ok", "critical") in seen
    # Count only the open-files item. Other checks may take their FIRST reading a minute later on a slow runner (CI showed
    # process.cpu and database.integrity moving from not-yet-measured to ok in the second minute); that is not a repeat.
    def changes(key):
        return [e for e in mon.logged if e[1] == "selfcheck.changed" and e[2].get("check") == key]
    n = len(changes("process.open_files"))
    before = len(mon.logged)
    _run_minutes(mon, 1)
    others = [e for e in mon.logged[before:] if e[1] == "selfcheck.changed"]
    assert len(changes("process.open_files")) == n, others    # no repeat while it stays critical


def test_the_updater_state_drives_its_item_and_the_maintenance_state(mon):
    run = {"v": None}
    mon.updater_run_fn = lambda: run["v"]
    mon.start_up()
    run["v"] = {"result": None, "step": "restarting", "version_to": "5.60.0", "started_at": obs_health._iso(mon.clock_obj.t)}
    _run_minutes(mon, 16)
    assert mon.status()["state"] == "maintenance"
    run["v"] = {"result": "rolled_back", "step": "completed", "version_to": "5.60.0"}
    _run_minutes(mon, 16, lambda i: mon.note_scheduler_tick())
    assert _item(mon, "updater.state")["state"] == "warning" and mon.status()["state"] == "ok"
    run["v"] = {"result": None, "step": "downloaded", "version_to": "5.60.0", "started_at": obs_health._iso(mon.clock_obj.t - 3600)}
    _run_minutes(mon, 16)
    assert _item(mon, "updater.state")["state"] == "critical"


def test_python_version_notes(mon, monkeypatch):
    monkeypatch.setattr(obs_health.sys, "version_info", (3, 12, 3, "final", 0))
    mon.start_up()
    it = _item(mon, "runtime.python")
    assert it["state"] == "ok" and it["reading"] == "3.12.3, supported"
    monkeypatch.setattr(obs_health.sys, "version_info", (3, 15, 0, "final", 0))
    mon._eval_runtime(mon.clock_obj.t)
    assert _item(mon, "runtime.python")["state"] == "warning"
    monkeypatch.setattr(obs_health.sys, "version_info", (3, 9, 6, "final", 0))     # 5.69.0: 3.9 is below the minimum now
    mon._eval_runtime(mon.clock_obj.t)
    it = _item(mon, "runtime.python")
    assert it["state"] == "critical" and "older than the minimum (3.10)" in it["reading"]
    monkeypatch.setattr(obs_health.sys, "version_info", (3, 8, 0, "final", 0))
    mon._eval_runtime(mon.clock_obj.t)
    assert _item(mon, "runtime.python")["state"] == "critical"


def test_platform_support_item_follows_the_clock(mon, monkeypatch):
    from server import platform_support
    info = platform_support.detect("ID=ubuntu\nVERSION_ID=\"22.04\"\n", (3, 10, 12), "/usr", "Linux")
    real = platform_support.evaluate
    monkeypatch.setattr(platform_support, "detect", lambda *a, **k: info)
    mon.start_up()
    mon.clock_obj.t = datetime(2026, 12, 15, tzinfo=timezone.utc).timestamp()
    mon._eval_platform(mon.clock_obj.t)
    it = _item(mon, "runtime.platform")
    assert it["label"] == "Platform support" and it["state"] == "ok"
    mon.clock_obj.t = datetime(2027, 3, 2, tzinfo=timezone.utc).timestamp()
    mon._eval_platform(mon.clock_obj.t)
    it = _item(mon, "runtime.platform")
    assert it["state"] == "warning" and it["reading"].startswith("Ubuntu 22.04 stops getting security fixes on 1 June 2027.")
    assert it["what_to_do"] and "Supported platforms" in it["what_to_do"]


def test_check_now_runs_once_a_minute_and_one_at_a_time(mon):
    mon.start_up()
    started, msg = mon.check_now()
    assert started is True
    started, msg = mon.check_now(mon.clock_obj.t + 5)
    assert started is False and "moment ago" in msg
    assert mon.check_now(mon.clock_obj.t + 120)[0] is True


def test_the_thread_never_dies_on_a_failing_tick(mon, monkeypatch):
    mon.start_up()
    boom = {"n": 0}

    def bad(now):
        boom["n"] += 1
        mon._last_minute = 0
        raise RuntimeError("x")
    monkeypatch.setattr(mon, "_minute_tier", bad)
    monkeypatch.setattr(obs_health, "LOOP_WAIT_S", 0.01)
    mon.clock = time.time
    mon._last_minute = 0
    mon.start_thread()
    time.sleep(0.2)
    mon.stop()
    assert boom["n"] >= 2 and mon._thread.is_alive()


def test_the_thread_holds_no_archive_connection_between_checks(mon):
    mon.start_up()
    import gc
    conns_before = [o for o in gc.get_objects() if isinstance(o, sqlite3.Connection)]
    _run_minutes(mon, 20)
    mon.run_integrity_check()
    gc.collect()
    conns_after = [o for o in gc.get_objects() if isinstance(o, sqlite3.Connection)]
    assert len(conns_after) <= len(conns_before)


def test_summary_text_names_nothing_and_lists_what_is_not_ok(mon):
    mon.fds["v"] = 900
    mon.start_up()
    _run_minutes(mon, 1)
    text = mon.system_health()["summary_text"]
    assert text.startswith("System health: Critical") and "Open files" in text and "What to do" in text
    assert str(mon.data_dir) not in text


def test_alert_channels_show_as_soon_as_the_alert_manager_registers(mon):
    # Lab finding: after a restart the page said "Alert channels: Off" for up to 15 minutes, because the alert manager
    # registers after the first self-check and the item was only re-checked at the 15-minute tier.
    mon.start_up()
    _run_minutes(mon, 1)
    assert _item(mon, "alerting.channels")["state"] == "off"
    mon.register_provider("alerting", lambda: [{"key": "webhook", "label": "Webhook", "state": "ok", "reading": "Last sent: never"}])
    assert _item(mon, "alerting.webhook")["state"] == "ok"
    with pytest.raises(KeyError):                            # the "not set up" item is gone
        _item(mon, "alerting.channels")


# ---- 5.59.0 lab findings: no flapping during a steady leak; the updater item clears within a minute --------------
def test_open_files_goes_ok_warning_critical_without_flapping_during_a_steady_leak(mon):
    rank = {"ok": 0, "warning": 1, "critical": 2}
    seen = []
    jitter = [0, 2, -2, 1, -1, 3, -3, 0, 2, -1]
    t = {"n": 0}

    def step(i):
        t["n"] += 1
        mon.fds["v"] = int(200 + 1.8 * t["n"] + jitter[i % len(jitter)])
    _run_minutes(mon, 420, lambda i: step(i))
    # collect states minute by minute on a second leg that keeps leaking at the same rate
    for i in range(420, 600):
        _run_minutes(mon, 1, lambda _i, i=i: step(i))
        seen.append(_item(mon, "process.open_files")["state"])
        if mon.fds["v"] >= 1000:
            break
    ranks = [rank[s] for s in seen]
    assert ranks == sorted(ranks), seen                      # never steps back down while the leak goes on
    assert "critical" in seen


def test_the_growth_detectors_critical_rule_agrees_and_leaves_only_past_five_hours(mon):
    mon.fds["v"] = 400                      # 39% of the limit: only the growth detector's alert drives the state
    for hours, crit, expect in ((6.0, False, "warning"), (3.9, True, "critical"), (4.6, False, "critical"),
                                (3.95, True, "critical"), (5.4, False, "warning")):
        mon.register_provider("leak_alerts", lambda h=hours, c=crit: {"files": {"hours_left": h, "critical": c}})
        _run_minutes(mon, 1)
        assert _item(mon, "process.open_files")["state"] == expect, (hours, expect)


def test_open_files_recovery_clears_the_state(mon):
    mon.fds["v"] = 900
    _run_minutes(mon, 3)
    assert _item(mon, "process.open_files")["state"] == "critical"
    mon.fds["v"] = 200
    _run_minutes(mon, 60)
    assert _item(mon, "process.open_files")["state"] == "ok"


def test_the_updater_item_clears_within_a_minute_of_the_completed_record(mon):
    run = {"v": {"step": "health_check", "result": None, "version_to": "5.60.0", "started_at": "2026-12-03T10:00:00Z"}}
    _run_minutes(mon, 2)                    # past start-up: the next 15-minute check is far away
    mon.updater_run_fn = lambda: run["v"]
    _run_minutes(mon, 1)
    assert "in progress" in _item(mon, "updater.state")["reading"]
    run["v"] = {"step": "completed", "result": "completed", "version_to": "5.60.0"}
    _run_minutes(mon, 1)
    it = _item(mon, "updater.state")
    assert "in progress" not in it["reading"] and "completed" in it["reading"]


# ---- 5.59.0 review: a one-off jump is not Critical, a real leak still is -----------------------------------
def test_a_one_off_jump_in_open_files_is_never_critical_while_it_is_flat_afterwards(mon):
    mon.start_up()
    _run_minutes(mon, 40)
    mon.fds["v"] = 600                       # 200 -> 600 once, then flat (58% of the limit)
    states = []
    for _ in range(45):
        _run_minutes(mon, 1)
        states.append(_item(mon, "process.open_files")["state"])
    assert "critical" not in states, states
    assert states[0] == "warning"


def test_a_jump_inside_the_last_ten_minutes_still_needs_both_halves_to_climb(mon):
    mon.start_up()
    _run_minutes(mon, 40)
    for step in range(12):                   # a leak that has been climbing for 12 minutes, then a jump on top of it
        mon.fds["v"] = 200 + step * 20
        _run_minutes(mon, 1)
    assert _item(mon, "process.open_files")["state"] == "critical"   # sustained climb (20 files a minute): critical as before
    assert mon._sustained_climb("open_fds", mon.clock_obj.t) is True


def test_sustained_climb_rejects_a_step_and_accepts_a_slow_leak(mon):
    mon.start_up()
    base = mon.clock_obj.t
    for i in range(11):
        mon.ring.add("flat_then_jump", 200 if i < 5 else 600, base + i * 60)
        mon.ring.add("leak", 200 + 1.8 * i, base + i * 60)
        mon.ring.add("step_plus_noise", 200 if i < 5 else (600 if i < 9 else 601), base + i * 60)
    now = base + 10 * 60
    assert mon._sustained_climb("flat_then_jump", now) is False
    assert mon._sustained_climb("step_plus_noise", now) is False
    assert mon._sustained_climb("leak", now) is True
    assert mon._sustained_climb("missing", now) is False


# ---- 5.59.0 review: the service settings item -------------------------------------------------------------
def _settings_item(m):
    return _item(m, "updater.service_settings")


def test_service_settings_item_shows_the_failure_the_command_and_clears_when_the_limit_matches(mon, tmp_path, monkeypatch):
    import resource
    limit = [1024]
    monkeypatch.setattr(resource, "getrlimit", lambda *_a: (limit[0], limit[0]))
    mon.systemd_dir = str(tmp_path / "systemd")
    mon.updater_run_fn = lambda: {"result": "completed", "version_to": "5.59.0", "service_settings": "not applied: Read-only file system"}
    mon.start_up()
    _run_minutes(mon, 1)
    it = _settings_item(mon)
    assert it["state"] == "warning" and "not applied: Read-only file system" in it["reading"]
    assert "--refresh-updater" in it["what_to_do"]
    d = tmp_path / "systemd" / "opa-compliance-wizard.service.d"
    d.mkdir(parents=True)
    (d / "50-ocw-managed.conf").write_text("[Service]\nLimitNOFILE=8192\n")
    mon.tick(mon.clock_obj.advance(900))
    assert _settings_item(mon)["state"] == "warning"      # the file alone is not enough: the running service has not been restarted
    limit[0] = 8192
    mon.tick(mon.clock_obj.advance(900))
    assert _settings_item(mon)["state"] == "ok"
    (d / "50-ocw-managed.conf").unlink()                  # a hand-made drop-in with the right values gives the same limit: OK
    mon.tick(mon.clock_obj.advance(900))
    assert _settings_item(mon)["state"] == "ok" and "8192" in _settings_item(mon)["reading"]


def test_service_settings_item_says_not_applied_yet_for_an_upgrade_by_an_older_updater(mon, tmp_path, monkeypatch):
    import resource
    monkeypatch.setattr(resource, "getrlimit", lambda *_a: (1024, 1024))
    mon.systemd_dir = str(tmp_path / "none")
    mon.updater_run_fn = lambda: {"result": "completed", "version_to": "5.59.0"}
    mon.start_up()
    _run_minutes(mon, 1)
    it = _settings_item(mon)
    assert it["state"] == "warning" and it["reading"].startswith("Service settings: not applied yet")
    assert "sudo ./install.sh --refresh-updater" in it["what_to_do"]


def test_service_settings_item_is_absent_on_a_server_that_has_not_used_the_updater(mon):
    mon.start_up()
    _run_minutes(mon, 1)
    keys = {i["key"] for s in mon.system_health()["sections"] for i in s["items"]}
    assert "updater.service_settings" not in keys


# ---- updater self-refresh: the updater's own files ---------------------------------------------------------------------------
def test_updater_files_item_warns_with_the_command_until_a_refresh_succeeds_and_is_absent_before_any(mon):
    mon.updater_run_fn = lambda: {"result": "completed", "version_to": "5.65.0"}
    mon.refresh_state_fn = lambda: None
    mon.start_up()
    _run_minutes(mon, 1)
    assert "updater.files" not in {i["key"] for s in mon.system_health()["sections"] for i in s["items"]}
    mon.refresh_state_fn = lambda: {"state": "failed", "code": "unit_not_loaded", "reason": "a unit did not load after the change", "unfinished": False, "version": "5.65.0"}
    mon.tick(mon.clock_obj.advance(900))
    it = _item(mon, "updater.files")
    assert it["state"] == "warning" and "older than this release needs (a unit did not load after the change)" in it["reading"]
    assert "sudo ocw-updater refresh-updater" in it["what_to_do"] and "get-ocw.sh --refresh-updater --version" in it["what_to_do"]
    mon.refresh_state_fn = lambda: {"state": "skipped", "code": "skipped", "reason": "this upgrade did not refresh them", "unfinished": False, "version": "5.65.0"}
    mon.tick(mon.clock_obj.advance(900))
    assert _item(mon, "updater.files")["state"] == "warning"
    mon.refresh_state_fn = lambda: {"state": "failed", "code": "undo_failed", "reason": "the undo did not finish", "unfinished": True, "version": "5.65.0"}
    mon.tick(mon.clock_obj.advance(900))
    it = _item(mon, "updater.files")
    assert it["state"] == "warning" and "did not finish" in it["reading"] and "half-replaced" in it["reading"] and "--recover" in it["what_to_do"]
    assert "older than this release needs" not in it["reading"]
    mon.refresh_state_fn = lambda: {"state": "ok", "code": "refreshed", "reason": "", "unfinished": False, "version": "5.65.0"}
    mon.tick(mon.clock_obj.advance(900))
    assert _item(mon, "updater.files")["state"] == "ok"
