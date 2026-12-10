"""5.59.0: the gaps the 5.58.2 blind fault drill found (tracker #103 to #110, and the banner that stayed an hour after recovery).

Each test names the case it answers. They run the real code paths with a scripted network, a temp data folder and a fake clock; nothing
here needs a vendor, a root account or a real outage."""
import errno
import json
import os
import sqlite3
import subprocess
import sys
import tarfile
import io
import urllib.error
from pathlib import Path

import pytest

import audit_store
import create_secret_folders as engine
from server import error_tracker, obs_dbcause, obs_gauges, obs_health, obs_vendor, resource_monitor
from test_review_batch4_engine import _FakeHTTPError, _Resp, _ScriptedOpener, no_sleep  # noqa: F401  (the scripted network)

ROOT = Path(__file__).resolve().parent.parent


@pytest.fixture
def events(monkeypatch):
    seen = []
    monkeypatch.setattr(engine, "log_event", lambda level, comp, event, msg, **f: seen.append({"level": level, "event": event, "msg": msg, **f}))
    obs_vendor.TRACKER.reset()
    yield seen
    obs_vendor.TRACKER.reset()


# ---- #103 (cases C, F, G): why a vendor call failed, and how it ended ---------------------------------------------------------
def test_a_rejected_credential_says_so_in_plain_words_with_the_status(monkeypatch, no_sleep, events):
    url = "https://acme.okta.com/api/v1/users/00uABCDEFGHIJKLMNOP/roles"
    monkeypatch.setattr(engine, "_SAFE_OPENER", _ScriptedOpener([_FakeHTTPError(url, 401, body=b'{"errorCode":"E0000011"}')]))
    with pytest.raises(engine.OktaApiError) as exc:
        engine.http_json_request("GET", url, error_cls=engine.OktaApiError)
    assert exc.value.status == 401
    failed = [e for e in events if e["event"] == "vendor.failed"]
    assert len(failed) == 1
    f = failed[0]
    assert (f["vendor"], f["category"], f["status"], f["endpoint"], f["attempts"]) == ("okta", "credentials_rejected", 401, "users.roles", 1)
    assert "rejected the credentials" in f["msg"] and "Replace it in Settings" in f["msg"]
    blob = json.dumps(events)
    for secret in ("acme", "okta.com", "00uABCDEFGHIJKLMNOP", "E0000011"):
        assert secret not in blob


def test_retries_carry_the_vendor_the_kind_of_call_and_the_try_number_then_one_line_says_it_gave_up(monkeypatch, no_sleep, events):
    url = "https://opa.example.com/v1/teams/acme/service_token"
    monkeypatch.setattr(engine, "_SAFE_OPENER", _ScriptedOpener([_FakeHTTPError(url, 500)] * 4))
    with pytest.raises(engine.OpaApiError):
        engine.http_json_request("POST", url, error_cls=engine.OpaApiError, idempotent=True, allow_methods=frozenset({"GET", "POST"}))
    retries = [e for e in events if e["event"] == "vendor.retrying"]
    assert [r["attempts"] for r in retries] == [1, 2, 3] and all(r["vendor"] == "opa" and r["status"] == 500 and r["endpoint"] == "service_token" for r in retries)
    failed = [e for e in events if e["event"] == "vendor.failed"]
    assert len(failed) == 1 and failed[0]["category"] == "service_error" and failed[0]["attempts"] == 4 and failed[0]["level"] == "WARN"
    assert "status page" in failed[0]["msg"]


def test_a_vendor_that_answers_again_gets_one_recovered_line_with_the_count_and_the_duration(monkeypatch, no_sleep, events):
    url = "https://acme.okta.com/api/v1/logs"
    clock = {"t": 1000.0}
    monkeypatch.setattr(obs_vendor, "TRACKER", obs_vendor.VendorTracker(lambda: clock["t"]))
    monkeypatch.setattr(engine, "_SAFE_OPENER", _ScriptedOpener([_FakeHTTPError(url, 500)] * 4 + [_Resp(b"[]")]))
    with pytest.raises(engine.OktaApiError):
        engine.http_json_request("GET", url, error_cls=engine.OktaApiError)
    assert obs_vendor.TRACKER.failing()["okta"]["calls"] == 4
    clock["t"] += 150
    assert engine.http_json_request("GET", url, error_cls=engine.OktaApiError) == []
    rec = [e for e in events if e["event"] == "vendor.recovered"]
    assert len(rec) == 1 and rec[0]["vendor"] == "okta" and rec[0]["count"] == 4 and rec[0]["ms"] == 150000
    assert not obs_vendor.TRACKER.failing()


def test_network_failures_are_categorised_and_never_name_the_host(monkeypatch, no_sleep, events):
    url = "https://opa.example.com/v1/teams/acme/resource_groups"
    monkeypatch.setattr(engine, "_SAFE_OPENER", _ScriptedOpener([urllib.error.URLError(ConnectionRefusedError())] * 4))
    with pytest.raises(engine.OpaApiError):
        engine.http_json_request("GET", url)
    failed = [e for e in events if e["event"] == "vendor.failed"]
    assert failed[0]["category"] == "cannot_connect" and "status" not in failed[0] and "example.com" not in json.dumps(failed)


def test_an_opa_401_is_not_called_a_failure_while_the_token_refresh_can_still_fix_it(monkeypatch, no_sleep, events):
    client = object.__new__(engine.OpaClient)
    client.base_url, client.team_name, client.key_id, client.key_secret = "https://opa.example.com", "acme", "k", "s"
    client.bearer_token = "old"
    import threading
    client._token_lock = threading.Lock()
    client._current_user = None
    calls = []

    def fetch():
        client.bearer_token = "new"
    client._fetch_token = fetch
    monkeypatch.setattr(engine, "_SAFE_OPENER", _ScriptedOpener([_FakeHTTPError("https://opa.example.com/v1/x", 401), _Resp(b'{"ok": true}')]))
    assert client.request("GET", "/v1/teams/acme/groups") == {"ok": True}
    assert [e["event"] for e in events] == ["vendor.retrying"]          # the refresh retry is logged; no "credentials rejected" for a stale token
    events.clear()
    monkeypatch.setattr(engine, "_SAFE_OPENER", _ScriptedOpener([_FakeHTTPError("https://opa.example.com/v1/x", 401)] * 2))
    with pytest.raises(engine.OpaApiError):
        client.request("GET", "/v1/teams/acme/groups")
    failed = [e for e in events if e["event"] == "vendor.failed"]
    assert len(failed) == 1 and failed[0]["category"] == "credentials_rejected"       # one line, once the retry failed too


def test_a_missing_capability_is_not_permitted_not_a_bad_credential():
    assert obs_vendor.category_of(401, '{"message":"Missing capability: x"}') == "not_permitted"
    assert obs_vendor.category_of(401, "") == "credentials_rejected"
    assert obs_vendor.category_of(403) == "not_permitted" and obs_vendor.category_of(429) == "rate_limited"
    assert obs_vendor.category_of("network", "SSLCertVerificationError: CERTIFICATE_VERIFY_FAILED") == "certificate"


def test_a_failed_job_line_carries_the_status_the_category_and_the_vendor():
    from server import ocwlog
    f = ocwlog.error_fields(engine.OpaApiError(401, "https://opa.example.com/v1/teams/acme/service_token", "nope"))
    assert (f["vendor"], f["status"], f["category"], f["endpoint"], f["kind"]) == ("opa", 401, "credentials_rejected", "service_token", "vendor_api")
    assert "acme" not in json.dumps({k: v for k, v in f.items() if k != "err_msg"})


def test_endpoint_classes_hold_no_ids_names_or_hosts():
    ec = obs_vendor.endpoint_class
    assert ec("https://acme.okta.com/api/v1/devices/guo123/users") == "devices.users"
    assert ec("/api/v1/groups/admins/users") == "groups.users" and ec("/api/v1/users/me/groups") == "users.groups"
    assert ec("") == "other" and "@" not in ec("/api/v1/users/someone@example.com/roles")


# ---- #104 (cases E, H): "unable to open database file" has four causes -------------------------------------------------------
def test_a_missing_database_file_is_named(tmp_path):
    cause, facts = obs_dbcause.diagnose(str(tmp_path / "gone.db"))
    assert cause == "missing" and facts["folder_exists"] is True
    assert obs_dbcause.diagnose(str(tmp_path / "no-folder" / "a.db"))[0] == "missing"


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="permission checks mean nothing as root")
def test_a_file_the_account_cannot_use_is_a_permission_problem_and_says_the_mode(tmp_path):
    db = tmp_path / "a.db"
    db.write_bytes(b"x")
    os.chmod(db, 0o000)
    try:
        cause, facts = obs_dbcause.diagnose(str(db))
    finally:
        os.chmod(db, 0o600)
    assert cause == "permission_denied" and facts["file_mode"] == "0000"


@pytest.mark.skipif(not hasattr(os, "geteuid") or os.geteuid() == 0, reason="permission checks mean nothing as root")
def test_a_folder_that_cannot_be_written_is_named(tmp_path):
    folder = tmp_path / "ro"
    folder.mkdir()
    db = folder / "a.db"
    db.write_bytes(b"x")
    os.chmod(folder, 0o500)
    try:
        cause, facts = obs_dbcause.diagnose(str(db))
    finally:
        os.chmod(folder, 0o700)
    assert cause == "folder_not_writable" and facts["folder_writable"] is False


def test_running_out_of_files_is_named_before_anything_else(tmp_path, monkeypatch):
    db = tmp_path / "a.db"
    db.write_bytes(b"x")
    monkeypatch.setattr(audit_store, "file_limit", lambda: 15)
    monkeypatch.setattr(audit_store, "open_file_count", lambda: 14)
    cause, facts = obs_dbcause.diagnose(str(db))
    assert cause == "out_of_files" and facts == {"open_files": 14, "file_limit": 15}


@pytest.mark.parametrize("text,cause", [("database is locked", "locked"), ("database disk image is malformed", "corrupt"),
                                        ("file is not a database", "corrupt"), ("database or disk is full", "disk_full")])
def test_sqlite_messages_map_to_a_cause(text, cause):
    exc = sqlite3.OperationalError(text) if cause != "corrupt" else sqlite3.DatabaseError(text)
    assert obs_dbcause.cause_of_exception(exc) == cause
    assert obs_dbcause.cause_of_exception(ValueError("x")) is None
    assert obs_dbcause.cause_of_exception(OSError(errno.EMFILE, "x")) == "out_of_files"


def test_the_same_message_is_filed_under_the_real_cause_in_the_error_list(tmp_path, monkeypatch):
    error_tracker.reset()
    monkeypatch.setattr(audit_store, "_audit_db_path", lambda: str(tmp_path / "gone.db"))
    error_tracker.record(sqlite3.OperationalError("unable to open database file"), "/api/reports/x", now=100.0, reference="3f9a1c2b77d0")
    s = error_tracker.summary(now=110.0)
    assert s["resource_conditions"] == ["database_unreadable"] and s["resource_causes"] == {"database_unreadable": "missing"}
    assert s["entries"][0]["cause"] == "missing" and s["entries"][0]["reference"] == "3f9a1c2b77d0"
    error_tracker.reset()
    monkeypatch.setattr(audit_store, "file_limit", lambda: 15)
    monkeypatch.setattr(audit_store, "open_file_count", lambda: 15)
    error_tracker.record(sqlite3.OperationalError("unable to open database file"), "/api/reports/x", now=100.0)   # the drill's case E
    s = error_tracker.summary(now=110.0)
    assert s["resource_conditions"] == ["open_files"] and s["entries"][0]["cause"] == "out_of_files"


def test_the_banner_message_for_an_unreadable_archive_says_why_and_what_to_do(tmp_path, monkeypatch):
    import server.serve as serve
    error_tracker.reset()
    monkeypatch.setattr(audit_store, "_audit_db_path", lambda: str(tmp_path / "gone.db"))
    error_tracker.record(sqlite3.OperationalError("unable to open database file"), "/api/reports/x")
    health = serve._server_health()
    assert health["severity"] == "critical"
    assert "file is missing" in health["messages"][0] and "Restore the database from a backup" in health["messages"][0]


# ---- #105 (cases B, C, D, E, G): the error list sees what the log sees; warning and thresholds ------------------------------
def test_what_the_log_shows_reaches_the_error_list():
    error_tracker.reset()
    for rec in ({"event": "job.finished", "component": "scheduler", "fields": {"job": "system_log_sync", "outcome": "failed", "err": "OperationalError"}},
                {"event": "vendor.failed", "component": "sync", "fields": {"vendor": "okta", "category": "service_error", "endpoint": "users.roles"}},
                {"event": "audit.write_failed", "component": "archive", "fields": {"kind": "disk_full", "err": "OSError"}},
                {"event": "op.error", "component": "scan", "fields": {"err": "KeyError"}}):
        error_tracker.record_log(rec, now=100.0)
    s = error_tracker.summary(now=120.0)
    kinds = {(e["kind"], e["route"]) for e in s["entries"]}
    assert ("job", "job:system_log_sync") in kinds and ("vendor", "vendor:okta:users.roles") in kinds and ("resource", "audit_log") in kinds
    assert s["resource_conditions"] == ["disk_full"]
    assert s["warning"] is True                                   # an active resource condition always sets it (it was always false before)
    assert "request.failed" not in repr(s)
    error_tracker.record_log({"event": "request.failed", "component": "http", "fields": {"err": "X"}}, now=100.0)   # counted by record() with its route
    assert len(error_tracker._ring) == 4


def test_the_log_writer_hands_error_lines_to_the_error_list_even_when_its_queue_is_full(monkeypatch):
    from server import ocwlog
    got = []
    logger = ocwlog.Logger("test", mirror=False)
    logger.error_sink = got.append
    logger.queue_max = 0
    logger.emit("ERROR", "scan", "op.error", "x", {"err": "KeyError", "kind": "bug"})
    logger.emit("INFO", "scan", "op.warning" if False else "job.started", "x", {"job": "opa_scan"})
    assert [g["event"] for g in got] == ["op.error"]


def test_a_locked_archive_is_a_named_warning_condition_not_a_silent_job_failure():
    error_tracker.reset()
    from server import ocwlog
    f = ocwlog.error_fields(sqlite3.OperationalError("database is locked"))
    assert f["cause"] == "locked" and f["kind"] == "database_unavailable"
    error_tracker.record_log({"event": "job.finished", "component": "scheduler", "fields": {"job": "okta_scan", "outcome": "failed", **f}})
    s = error_tracker.summary()
    assert s["resource_conditions"] == ["database_locked"] and s["resource_causes"]["database_locked"] == "locked"
    import server.serve as serve
    health = serve._server_health()
    assert health["severity"] == "warning" and "locked by another process" in health["messages"][0] and "Find what else holds the database" in health["messages"][0]


def _health_with_files(monkeypatch, used, limit):
    import server.serve as serve
    error_tracker.reset()
    monkeypatch.setattr(audit_store, "file_limit", lambda: limit)
    monkeypatch.setattr(audit_store, "open_file_count", lambda: used)
    return serve._server_health()


def test_open_files_are_a_warning_over_half_and_critical_over_eighty_percent_without_any_error(monkeypatch):
    assert _health_with_files(monkeypatch, 49, 100)["severity"] == "ok"
    warn = _health_with_files(monkeypatch, 60, 100)
    assert warn["severity"] == "warning" and "60 of 100" in warn["messages"][0]
    crit = _health_with_files(monkeypatch, 93, 100)                            # the drill's 93% with nothing raised
    assert crit["severity"] == "critical" and "93 of 100" in crit["messages"][0]


def test_a_real_process_at_ninety_percent_of_a_tiny_limit_is_critical():
    """Case E for real: lower the limit of a child process (prlimit's own call) and open files up to 93% of it."""
    code = (
        "import os, resource, sys\n"
        "sys.path.insert(0, %r)\n"
        "os.environ['OPA_WIZARD_SKIP_DOTENV'] = '1'\n"
        "import server.serve as serve\n"
        "resource.setrlimit(resource.RLIMIT_NOFILE, (60, 60))\n"
        "fh = [open(os.devnull) for _ in range(60 - len(os.listdir('/dev/fd')) - 6)]\n"
        "h = serve._server_health()\n"
        "print(h['severity'], h['process']['open_files'], h['process']['file_limit'])\n" % str(ROOT))
    if not os.path.isdir("/dev/fd"):
        pytest.skip("no /dev/fd on this system")
    out = subprocess.run([sys.executable, "-c", code], capture_output=True, text=True, timeout=120, cwd=str(ROOT),
                         env={**os.environ, "OPA_WIZARD_SKIP_DOTENV": "1"})
    assert out.returncode == 0, out.stderr[-500:]
    sev, used, limit = out.stdout.split()[-3:]
    assert sev == "critical" and int(limit) == 60 and int(used) >= 0.8 * 60


# ---- #106 (case A): a killed process leaves a record --------------------------------------------------------------------------
def test_a_kill_leaves_an_unclean_record_with_how_long_it_ran_and_the_jobs_it_interrupted(tmp_path, monkeypatch):
    from server import obs_runmark, ocwlog
    logs = str(tmp_path / "logs")
    script = (
        "import sys, time, os\n"
        "sys.path.insert(0, %r)\n"
        "from server import obs_runmark, ocwlog\n"
        "m = obs_runmark.RunMarker(%r, '5.59.0')\n"
        "m.start(boot=0)\n"
        "m.heartbeat({'open_fds': 9})\n"
        "ocwlog.JOB_HOOK = m.note_jobs\n"
        "ocwlog.job_started('scheduled_refresh')\n"
        "print('ready', flush=True)\n"
        "time.sleep(60)\n" % (str(ROOT), logs))
    child = subprocess.Popen([sys.executable, "-c", script], stdout=subprocess.PIPE, text=True)
    try:
        for line in child.stdout:                                   # the job-start log line goes to the same console first
            if line.strip() == "ready":
                break
        else:
            pytest.fail("the child never got ready")
        child.kill()                                          # kill -9: no handler, no stop mark
        child.wait(timeout=10)
    finally:
        if child.poll() is None:
            child.kill()
    m2 = obs_runmark.RunMarker(logs, "5.59.0")
    prev = m2.start(boot=None)
    assert prev["classification"] == "unclean"
    assert m2.interrupted_jobs == ["scheduled_refresh"] and m2.previous_ran_ms is not None and m2.previous_ran_ms >= 0


def test_the_next_start_writes_the_unclean_line_and_one_interrupted_line_per_job(tmp_path, monkeypatch):
    from server import obs_runmark
    monkeypatch.setattr(obs_gauges, "fd_limit", lambda: 1024)
    logs = tmp_path / "logs"
    logs.mkdir()
    old = obs_runmark.RunMarker(str(logs), "5.59.0")
    old.start(boot=0)
    old.heartbeat({"open_fds": 9})
    old.note_jobs(["okta_scan", "system_log_sync"])               # then the process dies: no stop mark
    seen = []
    db = str(tmp_path / "a.db")
    sqlite3.connect(db).close()
    mon = obs_health.HealthMonitor(str(tmp_path), "5.59.0", lambda: db, log_fn=lambda level, event, msg, **f: seen.append((level, event, f)),
                                   updater_run_fn=lambda: None, boot_fn=lambda: 0)
    mon.start_up()
    mon.reserve.release()
    unclean = [s for s in seen if s[1] == "lifecycle.previous_stop_unclean"]
    assert len(unclean) == 1 and unclean[0][0] == "WARN" and "ms" in unclean[0][2]
    assert sorted(s[2]["job"] for s in seen if s[1] == "job.interrupted") == ["okta_scan", "system_log_sync"]


def test_the_timeline_says_which_job_was_interrupted():
    from server import obs_activity
    entry = obs_activity.render_record({"ts": "2026-12-03T08:24:12.000Z", "level": "WARN", "component": "scheduler", "event": "job.interrupted",
                                            "msg": "x", "job": "scheduled_refresh"})
    assert entry["outcome"] == "failed" and entry["text"] == "Scheduled refresh was running when the server stopped, so it did not finish."


# ---- #107 (case D): a full disk raises a condition and the banner -------------------------------------------------------------
def test_a_nearly_full_disk_is_critical_on_the_banner_before_any_write_fails(monkeypatch):
    import server.serve as serve
    error_tracker.reset()
    monkeypatch.setattr(obs_gauges, "disk_reading", lambda p: (200 * 1024 ** 2, 100 * 1024 ** 3, 1000, 1000))
    h = serve._server_health()
    assert h["severity"] == "critical" and "nearly full (200 MB left)" in h["messages"][0]
    monkeypatch.setattr(obs_gauges, "disk_reading", lambda p: (3 * 1024 ** 3, 40 * 1024 ** 3, 1000, 1000))
    assert serve._server_health()["severity"] == "warning"
    monkeypatch.setattr(obs_gauges, "disk_reading", lambda p: (50 * 1024 ** 3, 100 * 1024 ** 3, 1000, 1000))
    assert serve._server_health()["severity"] == "ok"


def test_failed_audit_writes_on_a_full_disk_make_a_resource_condition(monkeypatch):
    import server.serve as serve
    error_tracker.reset()
    monkeypatch.setattr(obs_gauges, "disk_reading", lambda p: (0, 100 * 1024 ** 3, 1000, 1000))
    for _ in range(3):
        error_tracker.record_log({"event": "audit.write_failed", "component": "archive", "fields": {"kind": "disk_full", "err": "OSError"}})
    h = serve._server_health()
    assert h["severity"] == "critical" and h["errors"]["resource_conditions"] == ["disk_full"] and h["errors"]["warning"] is True


# ---- the banner that stayed an hour after recovery ---------------------------------------------------------------------------
def test_a_condition_ends_the_moment_its_recovery_check_passes_and_never_outlives_five_minutes(monkeypatch):
    error_tracker.reset()
    state = {"healthy": False}
    error_tracker.set_recovery_probe("disk_full", lambda: state["healthy"])
    try:
        error_tracker.record(OSError(errno.ENOSPC, "x"), "/api/audit_log", now=1000.0)
        assert error_tracker.summary(now=1020.0)["resource_conditions"] == ["disk_full"]
        state["healthy"] = True                                              # the disk has room again
        assert error_tracker.summary(now=1040.0)["resource_conditions"] == []     # cleared at once, not an hour later
    finally:
        error_tracker.set_recovery_probe("disk_full", None)
    error_tracker.reset()
    error_tracker.record(OSError(errno.ENOSPC, "x"), "/api/audit_log", now=1000.0)
    assert error_tracker.summary(now=1000.0 + 299)["resource_conditions"] == ["disk_full"]
    assert error_tracker.summary(now=1000.0 + 301)["resource_conditions"] == []          # no probe: five minutes at most


def test_the_running_server_registers_the_recovery_checks_and_the_error_sink(monkeypatch):
    import server.serve as serve
    from server import ocwlog
    monkeypatch.setattr(ocwlog.APP, "error_sink", None)
    error_tracker._probes.clear()
    serve._install_health_hooks()
    assert set(error_tracker._probes) == {"open_files", "disk_full", "database_unreadable", "database_locked"}
    error_tracker.reset()
    ocwlog.APP.error_sink({"event": "op.error", "component": "sync", "level": "ERROR", "fields": {"kind": "disk_full"}, "correlation_id": None})
    assert error_tracker.summary()["last_hour"] == 1       # the sink feeds the in-app error list (and System health, when a monitor runs)
    error_tracker.reset()
    error_tracker._probes.clear()
    monkeypatch.setattr(ocwlog.APP, "error_sink", None)


# ---- #109: the leak detector's false alarms -----------------------------------------------------------------------------------
def _sample(t, files=20, rss=60.0, threads=8, limit=8192):
    return {"t": float(t), "files": files, "kinds": None, "db_conns": 3, "threads": threads, "rss_mb": rss, "limit": limit,
            "pct": round(100.0 * files / limit, 1)}


@pytest.fixture
def rm_clean():
    resource_monitor.reset()
    yield resource_monitor
    resource_monitor.reset()


def test_memory_growing_during_the_first_ten_minutes_is_not_called_a_leak(rm_clean):
    for i in range(10):
        resource_monitor.record(_sample(60 * i, rss=58 + 9 * i))               # the drill's warm-up: +9 MB a minute
    assert resource_monitor.alerts() == {}


def test_memory_must_keep_rising_for_fifteen_minutes_and_by_a_real_amount(rm_clean):
    for i in range(30):
        resource_monitor.record(_sample(60 * i, rss=60 + (9 * i if i < 10 else 81 + 0.2 * (i - 10))))   # warm-up growth, then a plateau
    assert "rss_mb" not in resource_monitor.alerts()
    resource_monitor.reset()
    for i in range(40):
        resource_monitor.record(_sample(60 * i, rss=60 + 8 * i))                # +8 MB a minute for 40 minutes, long after the warm-up
    assert "rss_mb" in resource_monitor.alerts()


def test_open_files_rising_slowly_far_from_the_limit_raise_nothing(rm_clean):
    for i in range(30):
        resource_monitor.record(_sample(60 * i, files=14 + 2 * i))              # +2 a minute of 8192: about 66 hours away (the drill's red herring)
    assert resource_monitor.alerts() == {}
    resource_monitor.reset()
    for i in range(30):
        resource_monitor.record(_sample(60 * i, files=14 + 2 * i, limit=300))   # the same climb against a limit of 300 is hours away
    assert resource_monitor.alerts()["files"]["hours_left"] <= 24


def test_a_changed_open_file_limit_is_reported_once(rm_clean):
    logged = []
    resource_monitor.record(_sample(0, limit=8192), log=lambda level, text: logged.append((level, text)))
    resource_monitor.record(_sample(60, limit=15), log=lambda level, text: logged.append((level, text)))
    resource_monitor.record(_sample(120, limit=15), log=lambda level, text: logged.append((level, text)))
    assert logged == [("WARN", "The open-file limit changed from 8192 to 15 while the server was running.")]


# ---- #110 (case I): diagnostics when the server will not start ---------------------------------------------------------------
def _sha(path):
    import hashlib
    return hashlib.sha256(Path(path).read_bytes()).hexdigest()


def _members(data):
    with tarfile.open(fileobj=io.BytesIO(data), mode="r:gz") as tf:
        return {m.name: tf.extractfile(m).read().decode("utf-8", "replace") for m in tf.getmembers() if m.isfile()}


def test_the_offline_command_names_a_damaged_archive_without_touching_it(tmp_path):
    data = tmp_path / "data"
    (data / "logs").mkdir(parents=True)
    db = data / "audit_store.db"
    db.write_bytes(b"this is not an sqlite database " * 20)
    (data / "logs" / "app.jsonl").write_text(
        '{"level":"ERROR","component":"lifecycle","event":"lifecycle.crash","msg":"Failed for \'Some Person\' at user@example.com 10.1.2.3"}\n')
    before = _sha(db)
    out = tmp_path / "out.tar.gz"
    run = subprocess.run([sys.executable, str(ROOT / "server" / "diagnostics_offline.py"), "--data-dir", str(data), "--out", str(out)],
                         capture_output=True, text=True, timeout=60, cwd=str(tmp_path))
    assert run.returncode == 0, run.stderr
    assert _sha(db) == before and sorted(os.listdir(data)) == ["audit_store.db", "logs"]       # nothing created, nothing changed (no -wal, no -shm)
    assert (out.stat().st_mode & 0o777) == 0o600
    members = _members(out.read_bytes())
    archive = json.loads(members["archive.json"])
    assert archive["looks_like"] == "corrupt" and "restore the newest good backup" in archive["looks_like_text"].lower()
    assert "MANIFEST.txt" in members and "redaction-report.txt" in members
    blob = "\n".join(members.values())
    for private in ("Some Person", "user@example.com", "10.1.2.3", str(data)):
        assert private not in blob


def test_the_offline_command_reports_a_missing_database_and_a_read_only_check_of_a_good_one(tmp_path):
    from server import diagnostics_offline as off
    data = tmp_path / "d"
    data.mkdir()
    built = off.build_offline(str(data), now=1_800_000_000)
    assert json.loads(_members(built["data"])["archive.json"])["looks_like"] == "missing"
    good = data / "audit_store.db"
    conn = sqlite3.connect(str(good))
    conn.execute("CREATE TABLE t (x)")
    conn.commit()
    conn.close()
    built = off.build_offline(str(data), now=1_800_000_000)
    info = json.loads(_members(built["data"])["archive.json"])
    assert info["quick_check"] == "ok" and info["present"] is True


def test_a_start_up_failure_says_why_in_plain_words_and_names_the_offline_command(capsys, monkeypatch):
    import server.serve as serve
    from server import ocwlog
    seen = []
    monkeypatch.setattr(engine, "log_error", lambda comp, event, msg, exc, level="ERROR", **f: seen.append((comp, event, level, msg)))
    monkeypatch.setattr(ocwlog.APP, "sync", lambda *a, **k: None)
    serve._explain_startup_failure(sqlite3.DatabaseError("database disk image is malformed"))
    text = capsys.readouterr().err
    assert "could not start" in text and "damaged" in text and "Nothing has been changed" not in text
    assert "diagnostics_offline.py" in text and "restore the newest good backup" in text.lower()
    assert seen == [("lifecycle", "lifecycle.crash", "CRITICAL", "The server could not start. The archive database file is damaged.")]


def test_the_in_app_file_carries_the_run_history_the_health_items_and_vendor_state(tmp_path):
    import server.serve as serve
    parts = serve._diagnostics_extra_parts()
    assert {k[0] for k in parts} == {"runs.json", "health.json", "vendors.json"}
    for fn in parts.values():
        json.dumps(fn(), default=str)


def test_a_rejected_key_exchange_is_logged_as_a_rejected_credential_even_inside_the_token_refresh(monkeypatch, no_sleep, events):
    import threading
    client = object.__new__(engine.OpaClient)
    client.base_url, client.team_name, client.key_id, client.key_secret = "https://opa.example.com", "acme", "k", "s"
    client.bearer_token, client._token_lock, client._current_user = "old", threading.Lock(), None
    monkeypatch.setattr(engine, "_SAFE_OPENER", _ScriptedOpener([_FakeHTTPError("https://opa.example.com/v1/x", 401),          # the call: stale token
                                                                _FakeHTTPError("https://opa.example.com/v1/teams/acme/service_token", 401)]))   # the refresh: key refused
    with pytest.raises(engine.OpaApiError):
        client.request("GET", "/v1/teams/acme/groups")
    failed = [e for e in events if e["event"] == "vendor.failed"]
    assert len(failed) == 1 and failed[0]["endpoint"] == "service_token" and failed[0]["category"] == "credentials_rejected"


def test_a_vendor_failure_with_no_call_since_is_not_reported_as_failing_forever():
    clock = {"t": 1000.0}
    tracker = obs_vendor.VendorTracker(lambda: clock["t"])
    tracker.observe("okta", 500)
    assert "okta" in tracker.failing()
    clock["t"] += obs_vendor.FAILING_FOR_S + 1
    assert tracker.failing() == {}
    assert tracker.observe("okta", 200)[0] == "recovered"      # the next good call still says it recovered
