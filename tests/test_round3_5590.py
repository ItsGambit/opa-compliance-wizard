"""5.59.0, fix round 3: the gaps the 5.59.0 blind fault drill found that were still open.

Each test names the drill condition it reproduces (F1 to F9 are the drill's fault numbers). They run the real code paths with a fake
clock, a temp data folder and real files and locks; nothing here needs a vendor, a root account or a real outage."""
import errno
import io
import json
import os
import socket
import sqlite3
import tarfile
import threading
import time
from pathlib import Path

import pytest

import create_secret_folders as engine
from server import (diagnostics, diagnostics_offline, error_tracker, obs_activity, obs_dbcause, obs_gauges as gauges, obs_health,
                    obs_runmark, ocwlog)
from test_obs_health_5590 import Clock, _item, _make_db, _run_minutes


@pytest.fixture
def mon(tmp_path, monkeypatch):
    """A health monitor over a real archive file, host readings fixed (threads, memory, CPU, files, disk), a fake clock."""
    db = str(tmp_path / "audit_store.db")
    _make_db(db)
    clock = Clock()
    logged = []
    monkeypatch.setattr(gauges, "fd_limit", lambda: 1024)
    monkeypatch.setattr(gauges, "thread_count", lambda: 6)
    monkeypatch.setattr(gauges, "read_rss_bytes", lambda: 100 * 1024 ** 2)
    monkeypatch.setattr(gauges, "memory_limit_bytes", lambda: None)
    monkeypatch.setattr(gauges, "cpu_seconds", lambda: 0.0)
    monkeypatch.setattr(gauges, "read_fds", lambda: (200, {"file": 150, "socket": 5, "pipe": 0, "database": 5, "other": 40}))
    m = obs_health.HealthMonitor(
        str(tmp_path), "5.59.0", lambda: db, expected_schema_fn=lambda: 15, clock=clock,
        log_fn=lambda level, event, msg, **f: logged.append((level, event, f)),
        updater_run_fn=lambda: None, boot_fn=lambda: None)
    m.logged, m.clock_obj, m.db = logged, clock, db
    m.start_up()
    yield m
    m.reserve.release()


def _not_root():
    if hasattr(os, "geteuid") and os.geteuid() == 0:
        pytest.skip("root can read any file, so a mode-0000 file is not unreadable to it")


# ---- 1 (F2): an archive file this account cannot read, while the app runs ----------------------------------------------------
def test_f2_an_unreadable_archive_file_goes_critical_within_a_minute_with_the_cause_named(mon, monkeypatch):
    _not_root()
    assert _item(mon, "database.opens_and_writes")["state"] == "ok"
    monkeypatch.setattr(obs_dbcause, "_euid", lambda: os.getuid() + 1)         # the file now belongs to another account (root)
    os.chmod(mon.db, 0)
    try:
        _run_minutes(mon, 1)
        item = _item(mon, "database.opens_and_writes")
        assert item["state"] == "critical"
        assert "cannot be read or written by this server's account" in item["reading"]
        assert "owned by another account" in item["reading"] and "mode 0000" in item["reading"]
        assert "ownership" in item["what_to_do"]                                 # the fix for this cause, not the generic advice
        state, parts, notice = mon.app_state()
        assert state == "degraded" and ("database", "degraded") in parts and notice   # the banner
        errors = [l for l in mon.logged if l[0] == "ERROR" and l[1] == "archive.unavailable"]
        assert errors and errors[0][2]["cause"] == "permission_denied" and errors[0][2]["kind"] == "database_unavailable"
        # the in-app error list (errors.json) takes the same line
        error_tracker.reset()
        error_tracker.record_log({"event": "archive.unavailable", "component": "archive", "level": "ERROR", "fields": errors[0][2]})
        assert "database_unreadable" in error_tracker.summary()["resource_conditions"]
        # the bell: the alert manager reads critical items of this section
        assert mon.system_health()["overall"] == "critical"
    finally:
        os.chmod(mon.db, 0o600)
        error_tracker.reset()
    _run_minutes(mon, 1)
    assert _item(mon, "database.opens_and_writes")["state"] == "ok"
    assert mon.app_state()[0] == "ok"
    assert any(l[1] == "archive.available" for l in mon.logged)


def test_the_file_check_really_opens_the_file_it_does_not_trust_stat_or_memory(tmp_path):
    _not_root()
    path = tmp_path / "a.db"
    conn = sqlite3.connect(str(path))
    conn.execute("CREATE TABLE t (x)")
    conn.commit()
    conn.close()
    assert obs_dbcause.check_file(str(path))[0] is True
    os.chmod(path, 0)
    try:
        ok, cause, facts = obs_dbcause.check_file(str(path))
        assert (ok, cause, facts["file_mode"]) == (False, "permission_denied", "0000")
    finally:
        os.chmod(path, 0o600)
    path.write_bytes(b"this is not a database at all")
    assert obs_dbcause.check_file(str(path))[:2] == (False, "corrupt")
    path.unlink()
    assert obs_dbcause.check_file(str(path))[:2] == (False, "missing")


def test_a_file_that_opens_but_cannot_be_written_is_critical_too(tmp_path):
    _not_root()
    path = tmp_path / "a.db"
    sqlite3.connect(str(path)).close()
    os.chmod(path, 0o444)
    try:
        assert obs_dbcause.check_file(str(path))[:2] == (False, "permission_denied")
    finally:
        os.chmod(path, 0o600)


# ---- 2 (F3): the archive's write lock held by another process for minutes -----------------------------------------------------
def test_f3_a_lock_held_for_minutes_is_a_warning_then_critical_when_writes_are_lost_and_clears_after(mon):
    holder = sqlite3.connect(mon.db, isolation_level=None)
    holder.execute("BEGIN EXCLUSIVE")
    try:
        assert _item(mon, "database.lock")["state"] == "ok"
        mon.clock_obj.advance(10)
        mon._eval_lock(mon.clock_obj())                      # first sign of the lock: not yet 30 s
        assert _item(mon, "database.lock")["state"] == "ok"
        mon.clock_obj.advance(45)
        mon._eval_lock(mon.clock_obj())                      # the same lock, 45 s later, writes only waiting
        item = _item(mon, "database.lock")
        assert item["state"] == "warning" and "Archive locked by another process" in item["reading"] and "writes are waiting" in item["reading"]
        assert "backup tool" in item["what_to_do"]
        mon.note_write_failure("locked")                     # a background write gave up
        mon.note_write_failure("locked")
        mon._eval_lock(mon.clock_obj())
        item = _item(mon, "database.lock")
        assert item["state"] == "critical" and "2 writes lost" in item["reading"]
        assert mon.app_state()[0] == "degraded"
        assert any(l[0] == "ERROR" and l[1] == "archive.unavailable" and l[2].get("cause") == "locked" for l in mon.logged)
        assert mon.system_health()["overall"] == "critical"
    finally:
        holder.execute("ROLLBACK")
        holder.close()
    mon.clock_obj.advance(30)
    mon._eval_lock(mon.clock_obj())
    assert _item(mon, "database.lock")["state"] == "critical"      # still inside the clear time: no flapping
    mon.clock_obj.advance(120)
    mon._eval_lock(mon.clock_obj())
    assert _item(mon, "database.lock")["state"] == "ok"
    assert mon.app_state()[0] == "ok"


def test_a_lock_that_costs_no_write_stays_a_warning(mon):
    holder = sqlite3.connect(mon.db, isolation_level=None)
    holder.execute("BEGIN EXCLUSIVE")
    try:
        mon._eval_lock(mon.clock_obj.advance(1))
        mon._eval_lock(mon.clock_obj.advance(60))
        assert _item(mon, "database.lock")["state"] == "warning"
        assert mon.app_state()[0] == "ok"                             # the banner is for lost writes, not for a wait
    finally:
        holder.execute("ROLLBACK")
        holder.close()


def test_a_lock_failure_in_the_log_feeds_the_lock_condition(mon):
    mon.note_log_record({"event": "op.error", "fields": {"kind": "database_unavailable", "cause": "locked", "err_msg": "database is locked"}})
    mon.clock_obj.advance(40)
    mon.note_log_record({"event": "op.error", "fields": {"kind": "database_unavailable", "cause": "locked"}})
    mon._eval_lock(mon.clock_obj())
    assert _item(mon, "database.lock")["state"] == "critical"


# ---- 3 (F3, F9): a job that did not finish its work is not "ok" ---------------------------------------------------------------
@pytest.fixture
def jobs_log(tmp_path, monkeypatch):
    logger = ocwlog.Logger("app", mirror=False)
    assert logger.configure(str(tmp_path / "logs"), autostart=False)
    monkeypatch.setattr(ocwlog, "APP", logger)
    monkeypatch.setattr(ocwlog, "STRICT", True)
    ocwlog.CORRELATION_ID.set(None)
    yield logger
    logger.stop()


def _finished(logger):
    logger.drain()
    logger._fh.flush()
    lines = [json.loads(x) for x in Path(logger.path).read_text(encoding="utf-8").splitlines() if x]
    return [r for r in lines if r["event"] == "job.finished"]


def test_f9_a_refresh_with_failed_vendor_calls_is_partial_with_the_reason_not_ok(jobs_log):
    @ocwlog.logged_job("scheduled_refresh", "refresh")
    def refresh():
        ocwlog.log_event("WARN", "sync", "vendor.failed", "Okta answered with a server error and did not recover in time.",
                         vendor="okta", category="service_error", endpoint="users", attempts=4, status=500)
        ocwlog.log_event("WARN", "sync", "vendor.failed", "Okta answered with a server error and did not recover in time.",
                         vendor="okta", category="service_error", endpoint="users.roles", attempts=4, status=500)
        ocwlog.job_outcome("ok")                            # the refresh's own parts all read "ok", as in the drill
    refresh()
    (done,) = _finished(jobs_log)
    assert done["outcome"] == "partial" and done["level"] == "WARN" and done["problems"] == 2
    assert done["reason"] == "Okta calls failed (2)"


def test_the_worker_threads_of_a_refresh_tell_the_job_that_started_them(jobs_log):
    @ocwlog.logged_job("scheduled_refresh", "refresh")
    def refresh():
        state = ocwlog.JOB_STATE.get()

        def worker():
            ocwlog.JOB_STATE.set(state)                     # what serve._run_lane does
            ocwlog.log_event("WARN", "sync", "vendor.failed", "OPA answered with a server error.", vendor="opa", category="service_error",
                             endpoint="service_token", attempts=4)
        t = threading.Thread(target=worker)
        t.start()
        t.join()
    refresh()
    (done,) = _finished(jobs_log)
    assert done["outcome"] == "partial" and "OPA calls failed" in done["reason"]


def test_f3_a_scan_whose_result_could_not_be_stored_is_partial_and_names_the_lock(jobs_log):
    @ocwlog.logged_job("opa_scan", "scan")
    def scan():
        ocwlog.log_event("WARN", "scan", "op.warning", "The OPA scan could not be stored.", kind="database_unavailable", cause="locked")
    scan()
    (done,) = _finished(jobs_log)
    assert done["outcome"] == "partial" and "the archive is locked" in done["reason"]


def test_a_missing_optional_resource_and_a_clean_job_stay_ok(jobs_log):
    @ocwlog.logged_job("system_log_sync", "sync")
    def sync():
        ocwlog.log_event("WARN", "sync", "vendor.failed", "Okta says what was asked for does not exist.", vendor="okta",
                         category="not_found", endpoint="users", attempts=1, status=404)
    sync()
    (done,) = _finished(jobs_log)
    assert done["outcome"] == "ok" and "problems" not in done and "reason" not in done


def test_a_failed_job_keeps_failed_and_carries_the_reason_too(jobs_log):
    @ocwlog.logged_job("opa_scan", "scan")
    def scan():
        ocwlog.log_event("WARN", "scan", "vendor.failed", "x", vendor="opa", category="service_error", endpoint="teams", attempts=4)
        raise RuntimeError("boom")
    with pytest.raises(RuntimeError):
        scan()
    (done,) = _finished(jobs_log)
    assert done["outcome"] == "failed" and done["reason"] == "OPA calls failed"


def test_a_partial_job_shows_on_activity_and_on_system_health_with_the_reason(mon, jobs_log):
    ocwlog.JOB_FINISHED_HOOK = lambda job, outcome, ms, rows, reason: mon.note_job(job, outcome, ms=ms, rows=rows, reason=reason, now=mon.clock_obj())
    try:
        @ocwlog.logged_job("scheduled_refresh", "refresh")
        def refresh():
            ocwlog.log_event("WARN", "sync", "vendor.failed", "x", vendor="okta", category="service_error", endpoint="users", attempts=4)
        refresh()
    finally:
        ocwlog.JOB_FINISHED_HOOK = None
    (done,) = _finished(jobs_log)
    text = obs_activity.render_record(done)["text"]
    assert "incomplete: Okta calls failed" in text
    _run_minutes(mon, 1)
    item = _item(mon, "jobs.scheduled_refresh")
    assert item["state"] == "warning" and "incomplete" in item["reading"] and "Okta calls failed" in item["reading"]


# ---- 4 (F5): "0 errors" while writes fail -------------------------------------------------------------------------------------
def test_f5_failed_writes_count_as_errors_on_system_health_and_in_the_error_list(mon):
    for _ in range(40):
        rec = {"event": "audit.write_failed", "component": "archive", "level": "ERROR", "fields": {"kind": "disk_full", "err": "OSError"},
               "correlation_id": None}
        error_tracker.record_log(rec)
        mon.note_log_record(rec)
    _run_minutes(mon, 1)
    item = _item(mon, "process.errors")
    assert item["state"] == "warning" and item["reading"].startswith("40 in the last hour") and "writes to the archive or the Audit Log" in item["reading"]
    assert error_tracker.summary()["last_hour"] >= 40            # errors.json says the same
    error_tracker.reset()


# ---- 5 (F8): one rule for a refused credential --------------------------------------------------------------------------------
@pytest.mark.parametrize("vendor,what", [("okta", "token"), ("opa", "key")])
def test_f8_a_refused_credential_is_critical_for_both_vendors_and_says_to_rotate(mon, vendor, what):
    mon.note_vendor(vendor, 200)
    mon.note_vendor(vendor, 401)
    _run_minutes(mon, 1)
    item = _item(mon, "integrations." + vendor)
    assert item["state"] == "critical"
    assert item["reading"].startswith("Credentials rejected: rotate the %s." % what)
    assert "Settings" in item["what_to_do"]
    mon.note_vendor(vendor, 200)
    _run_minutes(mon, 1)
    assert _item(mon, "integrations." + vendor)["state"] == "ok"


def test_a_403_is_the_same_rule_and_a_server_error_stays_a_warning(mon):
    mon.note_vendor("okta", 403)
    mon.note_vendor("opa", 500)
    _run_minutes(mon, 1)
    assert _item(mon, "integrations.okta")["state"] == "critical"
    assert _item(mon, "integrations.opa")["state"] == "warning"


# ---- 6 (F6): an abrupt stop ---------------------------------------------------------------------------------------------------
def test_f6_the_next_start_says_the_stop_was_abrupt_and_names_the_job_that_was_running(tmp_path):
    clock = Clock()
    logs = str(tmp_path)
    first = obs_runmark.RunMarker(logs, "5.59.0", clock)
    first.start(None, False)
    first.note_jobs(["scheduled_refresh", "opa_scan"])
    first.heartbeat({"open_fds": 40, "threads": 6, "rss_bytes": 100 * 1024 ** 2}, {})
    # killed here: no stop was recorded
    clock.advance(30)
    second = obs_runmark.RunMarker(logs, "5.59.0", clock)
    second.start(None, False)
    prev = second.previous
    assert prev["classification"] == "unclean"
    assert prev["text"].startswith("The last stop was abrupt (killed or crashed)")
    assert "The scheduled refresh and OPA scan then running was interrupted." in prev["text"]
    assert prev["interrupted"] == ["scheduled refresh", "OPA scan"]


def test_f6_the_start_logs_it_and_system_health_shows_it(tmp_path):
    clock = Clock()
    logged = []
    db = str(tmp_path / "audit_store.db")
    _make_db(db)
    mk = obs_runmark.RunMarker(str(tmp_path / "logs"), "5.59.0", clock)
    os.makedirs(str(tmp_path / "logs"), exist_ok=True)
    mk.start(None, False)
    mk.note_jobs(["system_log_sync"])
    clock.advance(20)
    m = obs_health.HealthMonitor(str(tmp_path), "5.59.0", lambda: db, expected_schema_fn=lambda: 15, clock=clock,
                                 log_fn=lambda level, event, msg, **f: logged.append((level, event, msg, f)),
                                 updater_run_fn=lambda: None, boot_fn=lambda: None)
    m.start_up()
    try:
        line = [l for l in logged if l[1] == "lifecycle.previous_stop_unclean"][0]
        assert "abrupt (killed or crashed)" in line[2] and "System Log sync then running was interrupted" in line[2]
        assert any(l[1] == "job.interrupted" and l[3].get("job") == "system_log_sync" for l in logged)
        last = _item(m, "last_restart.last")
        assert last["state"] == "warning" and "abrupt" in last["reading"]
    finally:
        m.reserve.release()


def test_f6_the_diagnostics_carry_the_last_journal_lines_scrubbed_when_they_can_be_read(tmp_path, monkeypatch):
    seen = {}

    def run(cmd, **kw):
        seen["cmd"] = cmd

        class Done:
            returncode = 0
            stdout = ("2026-12-03T05:30:01+0000 systemd[1]: opa-compliance-wizard.service: Main process exited, code=killed, status=9/KILL\n"
                      '2026-12-03T05:30:02+0000 python[5]: {"v":1,"msg":"Started refresh of \'Prod Tenant\'","ts":"x"}\n'
                      "2026-12-03T05:30:03+0000 python[5]: Traceback for 'Prod Tenant' mail person@example.com\n"
                      "2026-12-03T05:30:03+0000 python[5]:   File \"x.py\", line 3, in f\n"
                      "2026-12-03T05:30:03+0000 python[5]: ValueError: Killed for Acme Corp status=1\n")
        return Done()
    monkeypatch.setattr(diagnostics.subprocess, "run", run)
    monkeypatch.setattr(diagnostics, "unit_name", lambda: "opa-compliance-wizard.service")

    class Engine:
        KNOWN_ENVIRONMENT_VALUES = {"Prod Tenant"}
        LOG_RING = []

        @staticmethod
        def list_all_environments():
            return {}

        @staticmethod
        def _data_dir():
            return str(tmp_path)
    built = diagnostics.build(Engine, "5.59.0", "hosted", lambda: {}, lambda: {})
    assert seen["cmd"][:3] == ["journalctl", "-u", "opa-compliance-wizard.service"] and "--since" in seen["cmd"] and seen["cmd"][-1] == "200"
    tar = tarfile.open(fileobj=io.BytesIO(built["data"]))
    text = tar.extractfile("journal-tail.txt").read().decode()
    assert "status=9/KILL" in text                                  # the service manager's own words survive
    assert "Prod Tenant" not in text and "person@example.com" not in text
    assert "journal-tail.txt: the last 200" in built["manifest"]
    # round 3: only JSON log lines and the service manager's lifecycle lines are kept; traceback and other free text are dropped
    assert "Traceback" not in text and "Acme Corp" not in text and "File " not in text
    assert '"msg"' in text and len(text.splitlines()) == 2
    assert "reduced to the app's own JSON log lines" in built["manifest"] and "scrubbed like the log lines" not in built["manifest"]


def test_round3_the_journal_lines_are_bounded():
    lines = "".join("2026-12-03T05:30:%02d+0000 systemd[1]: Started opa-compliance-wizard.service. %s\n" % (i % 60, "x" * 900) for i in range(500))
    out = diagnostics._scrub_journal_text(lines)
    assert len(out.splitlines()) <= diagnostics.JOURNAL_LINES and max(len(l) for l in out.splitlines()) <= diagnostics.JOURNAL_LINE_CHARS


@pytest.mark.parametrize("failure", ["denied", "missing_tool", "empty"])
def test_the_journal_is_skipped_silently_when_it_cannot_be_read(tmp_path, monkeypatch, failure):
    def run(cmd, **kw):
        if failure == "missing_tool":
            raise FileNotFoundError("journalctl")

        class Done:
            returncode = 1 if failure == "denied" else 0
            stdout = "" if failure == "denied" else "-- No entries --\n"
        return Done()
    monkeypatch.setattr(diagnostics.subprocess, "run", run)

    class Engine:
        KNOWN_ENVIRONMENT_VALUES = {"Prod Tenant"}
        LOG_RING = []

        @staticmethod
        def list_all_environments():
            return {}

        @staticmethod
        def _data_dir():
            return str(tmp_path)
    built = diagnostics.build(Engine, "5.59.0", "hosted", lambda: {}, lambda: {})
    assert "journal-tail.txt" not in built["files"]
    assert "journal-tail.txt: not included" in built["manifest"] and "COULD NOT BE COLLECTED" not in built["manifest"].split("journal-tail.txt")[1].split("\n")[0]


def test_the_troubleshooting_guide_tells_the_administrator_how_to_get_the_journal():
    text = (Path(__file__).resolve().parent.parent / "docs" / "troubleshooting.md").read_text(encoding="utf-8")
    assert "journalctl -u opa-compliance-wizard" in text and "abrupt" in text.lower()


# ---- 7 (F4): offline diagnostics with nothing to say where the data folder is ---------------------------------------------------
def test_f4_offline_diagnostics_with_no_folder_and_no_settings_says_where_it_looked_never_just_missing(tmp_path, monkeypatch):
    monkeypatch.delenv("OPA_DATA_DIR", raising=False)
    monkeypatch.setattr(diagnostics_offline, "DEFAULT_DATA_DIR", str(tmp_path / "no-such-standard-folder"))
    monkeypatch.setattr(diagnostics_offline, "UNIT_DIRS", (str(tmp_path / "no-units"),))
    monkeypatch.setattr(diagnostics_offline, "_ROOT", str(tmp_path / "install"))
    os.makedirs(str(tmp_path / "install"))
    built = diagnostics_offline.build_offline(None, env_file=str(tmp_path / "absent.env"), now=1_800_000_000)
    tar = tarfile.open(fileobj=io.BytesIO(built["data"]))
    report = json.loads(tar.extractfile("archive.json").read().decode())
    assert "Not found at" in report["looks_like_text"] and "--data-dir" in report["looks_like_text"]
    assert report["looks_like_text"] != "The archive database file is missing, or the folder it lives in is."
    assert built["not_found"].startswith("Not found at") and "no data folder was named or found" in built["not_found"]


def test_f4_the_data_folder_is_read_from_the_systemd_unit_and_its_settings_file(tmp_path, monkeypatch):
    monkeypatch.delenv("OPA_DATA_DIR", raising=False)
    data = tmp_path / "custom-data"
    data.mkdir()
    units = tmp_path / "units"
    (units / "opa-compliance-wizard.service.d").mkdir(parents=True)
    (units / "opa-compliance-wizard.service").write_text("[Service]\nEnvironment=PYTHONUNBUFFERED=1 OPA_DATA_DIR=%s\n" % data)
    monkeypatch.setattr(diagnostics_offline, "DEFAULT_DATA_DIR", str(tmp_path / "none"))
    assert diagnostics_offline.data_dir_source(str(tmp_path / "absent.env"), (str(units),)) == (str(data), "the service's unit file")
    (units / "opa-compliance-wizard.service").write_text('[Service]\nEnvironmentFile=-%s\n' % (tmp_path / "svc.env"))
    (tmp_path / "svc.env").write_text("OPA_DATA_DIR=%s\n" % data)
    assert diagnostics_offline.data_dir_source(str(tmp_path / "absent.env"), (str(units),))[0] == str(data)
    (units / "opa-compliance-wizard.service").write_text("[Service]\n")
    (units / "opa-compliance-wizard.service.d" / "override.conf").write_text('[Service]\nEnvironment="OPA_DATA_DIR=%s"\n' % data)
    assert diagnostics_offline.data_dir_source(str(tmp_path / "absent.env"), (str(units),))[0] == str(data)


# ---- 8: hysteresis, and host readings that cannot move a test ------------------------------------------------------------------
def _threads(mon, value):
    mon.sampler.register("threads", lambda: value)
    _run_minutes(mon, 1)
    return _item(mon, "process.threads")["state"]


def test_threads_clear_only_10_percent_inside_the_limit(mon):
    assert _threads(mon, 150) == "ok"
    assert _threads(mon, 201) == "warning"
    assert _threads(mon, 195) == "warning"          # just under 200 is not clear
    assert _threads(mon, 181) == "warning"
    assert _threads(mon, 180) == "ok"
    assert _threads(mon, 501) == "critical"
    assert _threads(mon, 480) == "critical"
    assert _threads(mon, 449) == "warning"          # critical clears at 450, the warning rule still holds


def test_memory_clears_only_10_percent_inside_the_limit(mon, monkeypatch):
    gib = 1024 ** 3
    mon.sampler.register("rss_bytes", lambda: int(1.1 * gib))
    _run_minutes(mon, 1)
    assert _item(mon, "process.memory")["state"] == "warning"
    mon.sampler.register("rss_bytes", lambda: int(0.95 * gib))
    _run_minutes(mon, 1)
    assert _item(mon, "process.memory")["state"] == "warning"
    mon.sampler.register("rss_bytes", lambda: int(0.89 * gib))
    _run_minutes(mon, 1)
    assert _item(mon, "process.memory")["state"] == "ok"
    monkeypatch.setattr(gauges, "memory_limit_bytes", lambda: 2 * gib)
    mon.sampler.register("rss_bytes", lambda: int(1.85 * gib))
    _run_minutes(mon, 1)
    assert _item(mon, "process.memory")["state"] == "critical"
    mon.sampler.register("rss_bytes", lambda: int(1.7 * gib))      # under 90% of the limit, not yet under 81%
    _run_minutes(mon, 1)
    assert _item(mon, "process.memory")["state"] == "critical"
    mon.sampler.register("rss_bytes", lambda: int(1.5 * gib))
    _run_minutes(mon, 1)
    assert _item(mon, "process.memory")["state"] == "warning"


def test_disk_clears_only_10_percent_above_the_floor(mon, monkeypatch):
    total = 1000 * 1024 ** 3

    def disk(free_pct):
        monkeypatch.setattr(gauges, "disk_reading", lambda path: (int(total * free_pct / 100), total, 5_000_000, 10_000_000))
        _run_minutes(mon, 1)
        return _item(mon, "disk.free")["state"]
    assert disk(50) == "ok"
    assert disk(14) == "warning"
    assert disk(15.5) == "warning"                  # above 15% but not 10% above it
    assert disk(16.8) == "ok"
    assert disk(4) == "critical"
    assert disk(5.2) == "critical"                  # above the 5% floor, not yet 10% above it


def test_the_host_readings_in_the_fixture_are_fixed_so_a_loaded_runner_cannot_move_a_test(mon):
    sample = mon.sampler.sample(mon.clock_obj())
    assert (sample["threads"], sample["rss_bytes"], sample["cpu_seconds"]) == (6, 100 * 1024 ** 2, 0.0)


# ---- 9 (F9 attempt 1): a client that went away is not a bug ---------------------------------------------------------------------
def _drive_failing_request(monkeypatch, exc):
    """Runs one request whose handler raises `exc`; returns (answer bytes, logged errors, bugs, completed log events)."""
    import server.serve as serve
    from server import obs_http
    import audit_store
    audit_store.run_migrations()
    monkeypatch.setattr(serve, "NGINX_PROXY_SECRET", "test-proxy-secret")
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "hosted")
    monkeypatch.setattr(serve, "INTERNAL_API_SHARED_SECRET", None)
    errors, completed, bugs = [], [], []
    monkeypatch.setattr(engine, "log_error", lambda *a, **k: errors.append((a, k)))
    monkeypatch.setattr(obs_http.ocwlog, "log_event", lambda level, comp, event, msg, **f: completed.append((level, event, f)))
    monkeypatch.setattr(serve.obs_health, "note_unexpected_error", lambda *a, **k: bugs.append(a))
    error_tracker.reset()

    def fails(*a, **k):
        raise exc
    monkeypatch.setattr(serve, "_can_admin", fails)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    srv = serve.StrictBindHTTPServer(("127.0.0.1", port), serve.Handler)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    try:
        c = socket.create_connection(("127.0.0.1", port), timeout=5)
        c.sendall(b"GET /api/overview/people HTTP/1.1\r\nHost: x\r\nX-Nginx-Proxy-Secret: test-proxy-secret\r\nX-Auth-Sub: 00uADMIN\r\n"
                  b"X-Auth-Is-Admin: true\r\nCookie: opa_wizard_session=abc\r\nConnection: close\r\n\r\n")
        c.settimeout(5)
        answer = c.recv(4096)
        c.close()
        for _ in range(50):
            if completed:
                break
            time.sleep(0.05)
    finally:
        srv.shutdown()
        srv.server_close()
    return answer, errors, bugs, completed


def test_f9_a_broken_pipe_from_a_client_that_went_away_is_not_a_bug_and_is_not_counted(tmp_audit_store, tmp_environments_file, fake_keyring,
                                                                                      tmp_audit_log, monkeypatch):
    exc = BrokenPipeError(errno.EPIPE, "Broken pipe")
    exc._ocw_client_write = True                                   # what the handler's output stream sets when the client's own socket fails
    answer, errors, bugs, completed = _drive_failing_request(monkeypatch, exc)
    assert answer == b""                                          # nothing is written to a closed connection (no 500 on top of the pipe)
    assert errors == [] and bugs == []                            # no request.failed, no "bug", not counted
    assert error_tracker.summary()["request_errors_last_hour"] == 0
    assert [(l, e, f["status"]) for l, e, f in completed if e == "request.completed"] == [("INFO", "request.completed", 499)]


@pytest.mark.parametrize("exc", [ConnectionResetError(errno.ECONNRESET, "reset"), BrokenPipeError(errno.EPIPE, "pipe")])
def test_round3_a_reset_from_an_outbound_call_is_not_a_client_gone_499(tmp_audit_store, tmp_environments_file, fake_keyring, tmp_audit_log,
                                                                        monkeypatch, exc):
    answer, errors, bugs, completed = _drive_failing_request(monkeypatch, exc)
    assert answer.startswith(b"HTTP/1.") and b" 500 " in answer.split(b"\r\n", 1)[0] or b" 503 " in answer.split(b"\r\n", 1)[0]
    assert errors and errors[0][0][2] != "client.gone"            # logged as a failure with its own kind
    assert error_tracker.summary()["request_errors_last_hour"] == 1
    assert 499 not in [f["status"] for l, e, f in completed]


def test_round3_only_errors_writing_to_the_clients_own_socket_are_marked():
    import server.serve as serve

    class Raw:
        def write(self, data):
            raise BrokenPipeError(errno.EPIPE, "pipe")
        flush = write
        closed = False
    w = serve._ClientWriter(Raw())
    with pytest.raises(BrokenPipeError) as caught:
        w.write(b"x")
    assert serve.from_client_socket(caught.value) and w.closed is False
    assert not serve.from_client_socket(ConnectionResetError(errno.ECONNRESET, "from an outbound call"))


def test_f9_a_request_that_waits_is_named_while_it_waits_with_the_line_it_waits_at(mon):
    from server import obs_http
    release = threading.Event()
    done = threading.Event()

    class H:
        command, path = "POST", "/api/environments/prod/activate"

    def waiting():
        rid = 999001
        with obs_http._INFLIGHT_LOCK:
            obs_http._INFLIGHT[rid] = {"ident": threading.get_ident(), "t0": time.monotonic() - 95, "flagged": False,
                                       "route": obs_http.route_for(H.command, H.path)}
        try:
            release.wait(10)
        finally:
            with obs_http._INFLIGHT_LOCK:
                obs_http._INFLIGHT.pop(rid, None)
            done.set()
    t = threading.Thread(target=waiting, daemon=True)
    t.start()
    time.sleep(0.2)
    mon.register_provider("inflight", obs_http.inflight_over)
    _run_minutes(mon, 1)
    _run_minutes(mon, 1)                                          # reported once, not every minute
    release.set()
    done.wait(5)
    lines = [l for l in mon.logged if l[1] == "op.warning" and "still waiting" in str(l[2]) or l[1] == "op.warning" and l[2].get("ms")]
    mine = [l for l in mon.logged if l[1] == "op.warning" and l[2].get("route") == "/api/environments/:name/activate"]
    assert len(mine) == 1 and mine[0][2]["ms"] >= 90000
    assert mine[0][2]["trace"][0].endswith(":wait") or ".py:" in mine[0][2]["trace"][0]


# ---- round 3: the lock probe tells this server's own long write from another process ------------------------------------------------
def test_round3_the_servers_own_long_write_is_not_reported_as_another_process(mon, monkeypatch):
    import audit_store
    holder = sqlite3.connect(mon.db, isolation_level=None)
    holder.execute("BEGIN EXCLUSIVE")
    try:
        monkeypatch.setattr(audit_store, "in_process_writers", lambda: 1)       # one of this server's own connections is writing
        mon._jobs["refresh"] = {"running": True}
        mon._eval_lock(mon.clock_obj.advance(1))
        mon._eval_lock(mon.clock_obj.advance(90))
        item = _item(mon, "database.lock")
        assert item["state"] == "ok" and "long write is in progress" in item["reading"] and "refresh" in item["reading"]
        assert "another process" not in item["reading"]
        monkeypatch.setattr(audit_store, "in_process_writers", lambda: 0)       # nobody of ours is writing: it is another process
        mon._eval_lock(mon.clock_obj.advance(1))
        mon._eval_lock(mon.clock_obj.advance(60))
        assert _item(mon, "database.lock")["state"] == "warning"
    finally:
        holder.execute("ROLLBACK")
        holder.close()


def test_round3_in_process_writers_counts_open_write_transactions(tmp_audit_store):
    import audit_store
    audit_store.run_migrations()
    conn = audit_store._get_connection()
    assert audit_store.in_process_writers() == 0
    conn.execute("BEGIN IMMEDIATE")
    try:
        assert audit_store.in_process_writers() == 1
    finally:
        conn.rollback()
    assert audit_store.in_process_writers() == 0
    audit_store.close_thread_connection()


def test_the_journal_is_read_only_for_this_apps_own_unit(monkeypatch, tmp_path):
    # CI found it: under a CI runner's service the cgroup names the runner's unit, and its journal was packed.
    from server import diagnostics as d
    cg = tmp_path / "cgroup"
    monkeypatch.setattr(d, "Path", lambda p: cg if p == "/proc/self/cgroup" else __import__("pathlib").Path(p))
    cg.write_text("0::/system.slice/actions.runner.example.service\n")
    assert d.unit_name() is None
    assert d.journal_text(run=lambda *a, **k: (_ for _ in ()).throw(AssertionError("journalctl must not run"))) is None
    cg.write_text("0::/system.slice/opa-compliance-wizard.service\n")
    assert d.unit_name() == "opa-compliance-wizard.service"
    cg.write_text("0::/system.slice/opa-second-site.service\n")
    assert d.unit_name() == "opa-second-site.service"
