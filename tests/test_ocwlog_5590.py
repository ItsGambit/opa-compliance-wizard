"""5.59.0 structured log: the writer, rotation and retention, storms, the redaction contract, the read API, the legacy
ratchet and the enqueue budget. The V-conditions that need the running server (V-2, V-6, V-10, V-11) drive it through the
authorisation matrix's test server."""
import ast
import gzip
import io
import json
import os
import random
import re
import statistics
import string
import threading
import time
from pathlib import Path

import pytest

import leakdump
import requests

import audit_store
import create_secret_folders as engine
from server import obs_routes, obs_schema, ocwlog, ocwlog_read
from test_auth_gate import gate  # noqa: F401  (fixture reuse)
from test_http_authz_matrix import ADMIN, ROUTES, _call, _who, matrix_server  # noqa: F401  (fixture reuse)

ROOT = Path(__file__).resolve().parent.parent
SCRUB = ocwlog.ocw_scrub


class Clock:
    def __init__(self, t=1_800_000_000.25):
        self.t = t

    def __call__(self):
        return self.t


@pytest.fixture(autouse=True)
def _strict(monkeypatch):
    monkeypatch.setattr(ocwlog, "STRICT", True)
    ocwlog.CORRELATION_ID.set(None)   # another test's request id must not leak into this one's lines
    from server import logs_routes
    logs_routes._last_download.clear()
    logs_routes._last_view.clear()


@pytest.fixture
def lg(tmp_path):
    clock = Clock()
    logger = ocwlog.Logger("app", mirror=False, clock=clock)
    assert logger.configure(str(tmp_path), autostart=False)
    logger.clock_obj = clock
    yield logger
    logger.stop()


def read_lines(logger):
    logger.drain()
    logger._fh.flush()
    return [json.loads(x) for x in Path(logger.path).read_text(encoding="utf-8").splitlines() if x]


@pytest.fixture
def live_log(tmp_path, monkeypatch):
    """The process-wide logger pointed at a temp folder, writer thread running (what serve.main does)."""
    logger = ocwlog.APP
    logger.stop()
    monkeypatch.setattr(ocwlog, "APP", logger)
    assert logger.configure(str(tmp_path))
    logger.mirror = False
    yield logger, tmp_path
    logger.stop()
    logger.dir = None
    logger.mirror = True


# ---- V-1 -------------------------------------------------------------------------------------------------------------
def test_v01_every_line_is_valid_schema_json_with_real_milliseconds(lg):
    c = lg.clock_obj
    lg.emit("INFO", "http", "request.completed", "Request completed.",
            {"route": "/api/version", "method": "GET", "status": 200, "ms": 3})
    c.t += 0.007
    lg.emit("ERROR", "http", "request.failed", "Request failed.",
            {"route": "other", "method": "POST", "status": 500, "ms": 9, "err": "ValueError", "kind": "bug", "err_msg": "boom",
             "trace": ["serve.py:10:do_GET"]})
    lg.emit("INFO", "scheduler", "job.finished", "Job finished.", {"job": "opa_scan", "outcome": "ok", "ms": 100, "rows": 4, "env": "Prod"})
    lg.emit("INFO", "lifecycle", "lifecycle.started", "Server started.", {"pid": 1, "ver": "5.59.0"})
    engine_level = ocwlog.normalise_level("SUCCESS")
    assert engine_level == "INFO"
    lg.emit("INFO", "http", "legacy", "plain text", {"outcome": "ok"}, correlation_id="3f9a1c2b77d0")
    rows = read_lines(lg)
    assert len(rows) == 5
    raw = Path(lg.path).read_text(encoding="utf-8").splitlines()
    for line in raw:
        assert obs_schema.validate_line(line) == [], line
    assert len({r["ts"][-4:] for r in rows}) > 1 and not all(r["ts"].endswith(".000Z") for r in rows)
    assert rows[0]["ts"].endswith(".250Z") and rows[1]["ts"].endswith(".257Z")


def test_a_field_outside_the_schema_raises_in_tests_and_is_dropped_in_production(lg, monkeypatch):
    with pytest.raises(ocwlog.LogFieldError):
        lg.emit("INFO", "http", "legacy", "x", {"email": "a@example.com"})
    with pytest.raises(ocwlog.LogFieldError):
        lg.emit("INFO", "http", "no.such.event", "x", {})
    with pytest.raises(ocwlog.LogFieldError):
        lg.emit("INFO", "http", "request.completed", "x", {"route": "other"})  # required fields missing
    monkeypatch.setattr(ocwlog, "STRICT", False)
    lg.emit("INFO", "http", "legacy", "kept", {"email": "a@example.com", "ms": 4})
    assert lg.invalid_fields_total == 1
    row = read_lines(lg)[-1]
    assert "email" not in row and row["ms"] == 4


def test_log_event_calls_in_the_source_use_registered_events_and_schema_fields():
    """A static check: every engine.log_event / log_event / log_error call with literal arguments names a registered event
    and only schema fields."""
    problems = []
    names = {"log_event", "log_error"}
    for path in list(ROOT.glob("*.py")) + list((ROOT / "server").rglob("*.py")):
        if path.name.startswith("test_"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for n in ast.walk(tree):
            if not isinstance(n, ast.Call):
                continue
            fn = n.func
            name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", None)
            if name not in names or len(n.args) < 3:
                continue
            ev_index = 2 if name == "log_event" else 1
            ev = n.args[ev_index]
            if isinstance(ev, ast.Constant) and isinstance(ev.value, str) and ev.value not in obs_schema.EVENTS:
                problems.append("%s:%d unregistered event %s" % (path.name, n.lineno, ev.value))
            for kw in n.keywords:
                if kw.arg and kw.arg not in obs_schema.CALLER_FIELDS and kw.arg not in ("level",):
                    problems.append("%s:%d field outside the schema: %s" % (path.name, n.lineno, kw.arg))
    assert not problems, problems


# ---- V-4, the budget ---------------------------------------------------------------------------------------------------
def test_v04_a_full_queue_drops_and_counts_without_delaying_the_caller(tmp_path):
    logger = ocwlog.Logger("app", mirror=False, queue_max=50)
    assert logger.configure(str(tmp_path), autostart=False)
    try:
        times = []
        for i in range(2000):
            t0 = time.perf_counter()
            logger.emit("INFO", "http", "request.completed", "Request completed.",
                        {"route": "/api/version", "method": "GET", "status": 200, "ms": i % 5})
            times.append(time.perf_counter() - t0)
        assert logger.stats()["queue_depth"] == 50
        assert logger.dropped_total == 1950 and logger.stats()["dropped_total"] == 1950
        assert statistics.median(times) < 200e-6
        logger.drain()
        rows = [json.loads(x) for x in Path(logger.path).read_text().splitlines()]
        dropped = [r for r in rows if r["event"] == "logs.dropped"]
        assert dropped and dropped[0]["count"] == 1950 and dropped[0]["level"] == "WARN"
    finally:
        logger.stop()


def test_enqueue_costs_at_most_50us_median_and_200us_p99(tmp_path):
    """spec 14.1: one log call on a request thread, writer thread running (enqueue only)."""
    logger = ocwlog.Logger("app", mirror=False)
    assert logger.configure(str(tmp_path))
    try:
        for attempt in range(3):
            times = []
            for i in range(20000):
                t0 = time.perf_counter_ns()
                logger.emit("INFO", "http", "request.completed", "Request completed.",
                            {"route": "/api/environments/:name/okta_admins", "method": "GET", "status": 200, "ms": 12,
                             "actor_ref": "3f9a1c2b"}, correlation_id="3f9a1c2b77d0")
                times.append(time.perf_counter_ns() - t0)
                if i % 2000 == 1999:
                    time.sleep(0.05)   # the writer keeps up, as it does between real requests
            times.sort()
            median, p99 = times[len(times) // 2] / 1000, times[int(len(times) * 0.99)] / 1000
            if median <= 50 and p99 <= 200:
                break
        assert median <= 50 and p99 <= 200, (median, p99)
    finally:
        logger.stop()


# ---- V-5 ---------------------------------------------------------------------------------------------------------------
def test_v05_rotation_and_retention_by_size_and_age_with_a_fake_clock(tmp_path):
    clock = Clock()
    logger = ocwlog.Logger("app", mirror=False, clock=clock, rotate_mb=1, keep_total_mb=4, keep_days=30)
    assert logger.configure(str(tmp_path), autostart=False)
    try:
        filler = "x" * 560
        for i in range(21000):   # ~12 MB of lines: many rotations
            logger.emit("INFO", "http", "legacy", filler + str(i), {})
            if i % 500 == 0:
                logger.drain()
                clock.t += 1
        logger.drain()
        logger._fh.flush()
        files = sorted(os.listdir(os.path.join(str(tmp_path), "logs")))
        rotated = [f for f in files if f.endswith(".gz")]
        assert rotated and "app.jsonl" in files
        total = sum(os.path.getsize(os.path.join(str(tmp_path), "logs", f)) for f in files if f.startswith("app"))
        assert total <= 4 * 1024 * 1024
        # every rotated file is a gzip of whole JSON lines
        first = os.path.join(str(tmp_path), "logs", rotated[0])
        with gzip.open(first, "rt", encoding="utf-8") as fh:
            assert all(json.loads(l)["v"] == 1 for l in fh)
        mode = os.stat(os.path.join(str(tmp_path), "logs", "app.jsonl")).st_mode & 0o777
        assert mode == 0o600 and (os.stat(os.path.join(str(tmp_path), "logs")).st_mode & 0o777) == 0o700
        # age: 31 days later everything rotated is gone
        clock.t += 31 * 86400
        logger.tick()
        assert not [f for f in os.listdir(os.path.join(str(tmp_path), "logs")) if f.endswith(".gz")]
    finally:
        logger.stop()


def test_v05_debug_switches_itself_back_after_an_hour(lg):
    c = lg.clock_obj
    lg.emit("DEBUG", "http", "legacy", "dropped: debug is off", {})
    lg.apply_settings({"level": "DEBUG"})
    assert lg.debug_active()
    lg.emit("DEBUG", "http", "legacy", "kept: debug is on", {})
    c.t += 3599
    assert lg.debug_active()
    c.t += 2
    lg.tick()
    assert not lg.debug_active() and lg.settings["level"] == "INFO"
    lg.emit("DEBUG", "http", "legacy", "dropped again", {})
    msgs = [r["msg"] for r in read_lines(lg)]
    assert "kept: debug is on" in msgs and not any("dropped" in m for m in msgs)
    saved = json.loads(Path(lg.settings_path).read_text())
    assert saved["level"] == "INFO" and "debug_until" not in saved


def test_settings_are_clamped_and_persisted(lg):
    out = lg.apply_settings({"rotate_mb": 5000, "keep_days": 0, "request_lines": "errors_and_slow", "bogus": 1})
    assert out["rotate_mb"] == 50 and out["keep_days"] == 1 and out["request_lines"] == "errors_and_slow" and "bogus" not in out
    assert json.loads(Path(lg.settings_path).read_text())["keep_days"] == 1
    lg.emit("INFO", "http", "request.completed", "Request completed.", {"route": "other", "method": "GET", "status": 200, "ms": 5})
    lg.emit("INFO", "http", "request.completed", "Request completed.", {"route": "other", "method": "GET", "status": 200, "ms": 2500})
    lg.emit("INFO", "http", "request.completed", "Request completed.", {"route": "other", "method": "GET", "status": 404, "ms": 1})
    assert [r["ms"] for r in read_lines(lg)] == [2500, 1]


# ---- V-7 ---------------------------------------------------------------------------------------------------------------
def test_v07_a_storm_of_identical_errors_is_collapsed(lg):
    c = lg.clock_obj
    for i in range(300):
        lg.emit("ERROR", "http", "request.failed", "Request failed.",
                {"route": "/api/overview", "method": "GET", "status": 503, "ms": i, "err": "OperationalError", "kind": "open_files"})
        c.t += 0.05
    lg.drain()
    c.t += 61
    lg.tick()
    rows = read_lines(lg)
    assert len(rows) <= 8
    written = [r for r in rows if "repeat" not in r]
    summary = [r for r in rows if "repeat" in r]
    assert len(written) == 5 and len(summary) == 1
    assert summary[0]["repeat"] == 295 and summary[0]["repeat_window_s"] == 60
    assert len(written) + summary[0]["repeat"] == 300
    assert obs_schema.validate_record(summary[0]) == []


def test_a_storm_that_continues_writes_one_line_a_minute_then_stops_being_a_storm(lg):
    c = lg.clock_obj
    def burst(n):
        for _ in range(n):
            lg.emit("WARN", "sync", "vendor.retrying", "A vendor API call hit a network error; retrying.", {"err": "URLError"})
    burst(20); lg.drain()
    c.t += 61; lg.tick(); burst(20); lg.drain()
    c.t += 61; lg.tick()
    c.t += 61; lg.tick()   # a quiet minute ends the storm
    burst(1); lg.drain()
    rows = read_lines(lg)
    repeats = [r["repeat"] for r in rows if "repeat" in r]
    assert repeats == [15, 20]
    assert [r for r in rows if "repeat" not in r][-1]["event"] == "vendor.retrying"
    assert len([r for r in rows if "repeat" not in r]) == 6   # 5 at first, then the first line after the storm ended


def test_routine_polls_are_counted_and_written_once_a_minute(lg):
    c = lg.clock_obj
    for _ in range(40):
        lg.emit("INFO", "http", "request.completed", "Request completed.",
                {"route": "/api/status", "method": "GET", "status": 200, "ms": 1})
    lg.emit("INFO", "http", "request.completed", "Request completed.", {"route": "/api/status", "method": "GET", "status": 500, "ms": 1})
    lg.drain()
    c.t += 61
    lg.tick()
    rows = read_lines(lg)
    summary = [r for r in rows if r["event"] == "request.summary"]
    assert len(summary) == 1 and summary[0]["count"] == 40 and summary[0]["route"] == "/api/status"
    assert [r for r in rows if r["event"] == "request.completed" and r["status"] == 500]
    assert len(rows) == 2


# ---- the writer survives bad conditions -----------------------------------------------------------------------------
def test_the_file_stays_open_so_lines_are_written_when_no_handles_are_left(lg):
    import resource
    soft, hard = resource.getrlimit(resource.RLIMIT_NOFILE)
    held = []
    try:
        n_open = len(os.listdir("/dev/fd")) if os.path.isdir("/dev/fd") else 20
        resource.setrlimit(resource.RLIMIT_NOFILE, (n_open + 8, hard))
        while True:
            try:
                held.append(os.open(os.devnull, os.O_RDONLY))
            except OSError:
                break
        with pytest.raises(OSError):
            open(os.devnull)
        lg.emit("CRITICAL", "lifecycle", "lifecycle.crash", "An unhandled fault stopped a thread or the server.",
                {"err": "OSError", "trace": ["serve.py:1:main"]}, correlation_id="3f9a1c2b77d0")
        lg.drain()
        # the reader cannot open the files now: the page is answered from memory, and says so
        page = ocwlog_read.query(lg, ocwlog_read.Filter(level="ERROR"), limit=10)
        assert page["file_ok"] is False and page["lines"] and page["lines"][0]["event"] == "lifecycle.crash"
    finally:
        for fd in held:
            os.close(fd)
        resource.setrlimit(resource.RLIMIT_NOFILE, (soft, hard))
    assert any(r["event"] == "lifecycle.crash" for r in read_lines(lg))


def test_a_clean_stop_drains_the_queue(tmp_path):
    logger = ocwlog.Logger("app", mirror=False)
    assert logger.configure(str(tmp_path))
    for i in range(500):
        logger.emit("INFO", "http", "legacy", "line %d" % i, {})
    logger.stop()
    rows = [json.loads(x) for x in Path(tmp_path, "logs", "app.jsonl").read_text().splitlines()]
    assert len(rows) == 500 and not logger.started


def test_the_journal_mirror_gets_warnings_and_lifecycle_but_not_request_lines(tmp_path, capsys):
    logger = ocwlog.Logger("app", mirror=True)
    assert logger.configure(str(tmp_path), autostart=False)
    try:
        logger.emit("INFO", "http", "request.completed", "Request completed.", {"route": "other", "method": "GET", "status": 200, "ms": 1})
        logger.emit("INFO", "lifecycle", "lifecycle.stopping", "Server is stopping.", {})
        logger.emit("INFO", "scheduler", "job.started", "Job started.", {"job": "opa_scan"})
        logger.emit("WARN", "sync", "op.warning", "something odd", {})
        logger.emit("INFO", "http", "legacy", "chatter", {})
        logger.drain()
        out = capsys.readouterr()
        assert "lifecycle.stopping" in out.out and "job.started" in out.out and "request.completed" not in out.out + out.err
        assert "op.warning" in out.err and "chatter" not in out.out + out.err
        assert all(obs_schema.validate_line(l) == [] for l in (out.out + out.err).splitlines())
    finally:
        logger.stop()


# ---- redaction (V-3) ---------------------------------------------------------------------------------------------------
MARKERS = {
    "email": "ghost.marker1@example.org",
    "ssws": "00" + "AbCdEfGhIjKlMnOpQrStUvWxYz0123456789abcd",
    "jwt": "eyJhbGciOiJSUzI1NiJ9.eyJzdWIiOiJtYXJrZXIifQ.c2lnbmF0dXJlbWFya2Vy",
    "ip": "203.0.113.77",
    "host": "marker-tenant.example.org",
    "subject": "00uMARKERSUBJECT123456",
    "secret": "zzSecretMarkerValue-9f8e7d6c",
    "team": "markerteamxyz",
    "run": "a1b2c3d4e5f60718293a4b5c6d7e8f9001122334",
}


def _no_markers(text):
    for name, value in MARKERS.items():
        assert value not in text, "%s survived: %s" % (name, text[:300])


def test_v03_write_time_scrub_removes_every_marker_from_free_text(lg, monkeypatch):
    monkeypatch.setenv("MARKER_PROXY_SECRET", MARKERS["secret"])
    ocwlog.note_tenant(MARKERS["team"])
    lg._scrub_sources = None
    lg._refresh_scrub(force=True)
    text = " | ".join(["mail " + MARKERS["email"], "tok " + MARKERS["ssws"], "jwt " + MARKERS["jwt"], "ip " + MARKERS["ip"],
                       "host https://%s/api/v1/users?x=1" % MARKERS["host"], "sub " + MARKERS["subject"], "secret " + MARKERS["secret"],
                       "team " + MARKERS["team"], "run " + MARKERS["run"], "Authorization: Bearer abc.def.ghi",
                       "Cookie: session=SESSIONMARKER"])
    lg.emit("WARN", "sync", "op.warning", text, {"err_msg": text, "err": "ValueError", "kind": "bug"})
    lg.emit("INFO", "http", "legacy", text, {})
    raw = Path(lg.path).read_text(encoding="utf-8") if (read_lines(lg) or True) else ""
    _no_markers(raw)
    assert "SESSIONMARKER" not in raw and "abc.def.ghi" not in raw


def test_property_the_scrubber_is_idempotent_and_never_lets_a_marker_pattern_through():
    rnd = random.Random(5590)
    alphabet = string.ascii_letters + string.digits + " .,:;@/_-=\"'[]{}()"
    red = SCRUB.Redactor(secret_values=[MARKERS["secret"]], tenant_values=[MARKERS["team"]])
    pieces = list(MARKERS.values())
    for _ in range(400):
        noise = "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 60)))
        text = noise + " " + rnd.choice(pieces) + " " + "".join(rnd.choice(alphabet) for _ in range(rnd.randint(0, 40)))
        once = red.redact(text)
        assert red.redact(once) == once, (text, once)
        for name, value in MARKERS.items():
            assert value not in once, (name, text)


def test_the_support_bundle_and_the_log_share_one_redactor():
    import sys
    sys.path.insert(0, str(ROOT / "server" / "updater" / "root"))
    import ocw_bundle
    assert ocw_bundle.Redactor is SCRUB.Redactor and ocw_bundle.HOST_TLDS is SCRUB.HOST_TLDS


# ---- V-8 ---------------------------------------------------------------------------------------------------------------
def legacy_call_count():
    """Call sites of the old one-line log in the application's own code (the updater and the gate have their own)."""
    count = 0
    files = [p for p in list(ROOT.glob("*.py")) + list((ROOT / "server").glob("*.py")) + list((ROOT / "server" / "updater").glob("*.py"))
             if not p.name.startswith("test_") and p.name not in ("conftest.py", "auth_gate.py")]
    for path in files:
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for n in ast.walk(tree):
            if isinstance(n, ast.Call):
                fn = n.func
                name = fn.attr if isinstance(fn, ast.Attribute) else getattr(fn, "id", None)
                if name == "log" and len(n.args) >= 2:
                    if isinstance(fn, ast.Name) or (isinstance(fn, ast.Attribute) and (
                            (isinstance(fn.value, ast.Name) and fn.value.id in ("engine", "create_secret_folders", "_engine")) or
                            (isinstance(fn.value, ast.Call) and getattr(fn.value.func, "id", "") == "_engine"))):
                        count += 1
    return count


def test_v08_the_count_of_legacy_log_calls_never_rises():
    assert obs_schema.LEGACY_CALL_RATCHET is not None, "record the count in obs_schema.LEGACY_CALL_RATCHET"
    n = legacy_call_count()
    assert n <= obs_schema.LEGACY_CALL_RATCHET, (
        "%d legacy engine.log calls, the ratchet is %d: use engine.log_event (or lower the ratchet when you migrate more)"
        % (n, obs_schema.LEGACY_CALL_RATCHET))


def test_no_warn_or_error_call_site_is_legacy():
    """Every ERROR and WARN call in the application's own code is migrated (the updater and the gate keep their own writers)."""
    bad = []
    for path in list(ROOT.glob("*.py")) + list((ROOT / "server").glob("*.py")) + list((ROOT / "server" / "updater").glob("*.py")):
        if path.name.startswith("test_") or path.name in ("conftest.py", "auth_gate.py"):
            continue
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for n in ast.walk(tree):
            if isinstance(n, ast.Call) and n.args and isinstance(n.args[0], ast.Constant) and n.args[0].value in ("WARN", "ERROR"):
                fn = n.func
                if (getattr(fn, "attr", None) or getattr(fn, "id", None)) == "log":
                    bad.append("%s:%d" % (path.name, n.lineno))
    assert not bad, bad


# ---- the read API ---------------------------------------------------------------------------------------------------------
def _seed(lg):
    c = lg.clock_obj
    for i in range(30):
        lg.emit("INFO", "http", "request.completed", "Request completed.",
                {"route": "/api/overview", "method": "GET", "status": 200, "ms": i}, correlation_id="%012x" % (0xabc000 + i))
        c.t += 10
    lg.emit("ERROR", "sync", "op.error", "The sync broke", {"err": "ValueError", "kind": "vendor_api", "err_msg": "bad things"},
            correlation_id="3f9a1c2b77d0")
    c.t += 10
    lg.emit("WARN", "scan", "op.warning", "Slow scan", {"env": "Prod"})
    lg.drain()
    lg._fh.flush()


def test_filters_by_level_component_time_reference_and_text(lg):
    _seed(lg)
    page = ocwlog_read.query(lg, ocwlog_read.Filter(level="WARN"), limit=50)
    assert [r["event"] for r in page["lines"]] == ["op.warning", "op.error"] and page["file_ok"]
    assert [r["event"] for r in ocwlog_read.query(lg, ocwlog_read.Filter(component="sync"))["lines"]] == ["op.error"]
    assert ocwlog_read.query(lg, ocwlog_read.Filter(ref="3f9a-1c2b-77d0"))["lines"][0]["err_msg"] == "bad things"
    assert ocwlog_read.query(lg, ocwlog_read.Filter(ref="3f9a1c2b77d0"))["reference_found"] is True
    assert ocwlog_read.query(lg, ocwlog_read.Filter(ref="ffff-ffff-ffff"))["reference_found"] is False
    assert [r["msg"] for r in ocwlog_read.query(lg, ocwlog_read.Filter(q="BAD THINGS"))["lines"]] == ["The sync broke"]
    assert ocwlog_read.query(lg, ocwlog_read.Filter(env="Prod"))["lines"][0]["msg"] == "Slow scan"
    mid = ocwlog_read._iso(lg.clock_obj.t - 100)
    recent = ocwlog_read.query(lg, ocwlog_read.Filter(since=mid), limit=500)["lines"]
    assert 0 < len(recent) < 32 and all(r["ts"] >= mid for r in recent)
    older = ocwlog_read.query(lg, ocwlog_read.Filter(until=mid), limit=500)["lines"]
    assert older and all(r["ts"] <= mid for r in older) and len(older) + len(recent) in (32, 33)
    assert ocwlog_read.query(lg, ocwlog_read.Filter(), limit=5)["lines"][0]["event"] == "op.warning"   # newest first
    assert len(ocwlog_read.query(lg, ocwlog_read.Filter(), limit=9999)["lines"]) == 32


def test_live_tail_returns_only_new_lines_after_the_cursor_even_across_a_rotation(tmp_path):
    clock = Clock()
    lg = ocwlog.Logger("app", mirror=False, clock=clock, rotate_mb=1, keep_total_mb=50)
    assert lg.configure(str(tmp_path), autostart=False)
    try:
        for i in range(5):
            lg.emit("INFO", "http", "legacy", "old %d" % i, {})
        lg.drain(); lg._fh.flush()
        first = ocwlog_read.query(lg, ocwlog_read.Filter(), limit=100)
        assert len(first["lines"]) == 5 and first["next_cursor"]
        cursor = first["next_cursor"]
        assert ocwlog_read.query(lg, ocwlog_read.Filter(), cursor=cursor)["lines"] == []
        lg.emit("INFO", "http", "legacy", "new A", {}); lg.emit("WARN", "http", "op.warning", "new B", {})
        lg.drain(); lg._fh.flush()
        tail = ocwlog_read.query(lg, ocwlog_read.Filter(), cursor=cursor)
        assert [r["msg"] for r in tail["lines"]] == ["new B", "new A"]
        assert [r["msg"] for r in ocwlog_read.query(lg, ocwlog_read.Filter(level="WARN"), cursor=cursor)["lines"]] == ["new B"]
        cursor = tail["next_cursor"]
        for i in range(2600):   # more than 1 MB: the file rotates while the page was open
            clock.t += 0.001
            lg.emit("INFO", "http", "legacy", "fill %d %s" % (i, "y" * 480), {})
            if i % 100 == 0:
                lg.drain()
        lg.drain(); lg._fh.flush()
        assert lg.rotated_files()
        seen = []
        for _ in range(200):
            page = ocwlog_read.query(lg, ocwlog_read.Filter(), cursor=cursor, limit=500)
            seen += [r["msg"] for r in page["lines"]]
            if not page["lines"]:
                break
            cursor = page["next_cursor"]
        fills = {m.split()[1] for m in seen if m.startswith("fill ")}
        assert len(fills) == 2600
    finally:
        lg.stop()


def test_a_download_is_redacted_capped_and_keeps_environment_names_only_when_asked(lg):
    ocwlog.note_tenant(MARKERS["team"])
    lg._refresh_scrub(force=True)
    for i in range(20):
        lg.emit("INFO", "scheduler", "job.finished", "Job finished.",
                {"job": "opa_scan", "outcome": "ok", "ms": i, "env": "Quarterly Prod"})
    lg.emit("WARN", "sync", "op.warning", "reach https://%s now, mail %s" % (MARKERS["host"], MARKERS["email"]), {"err_msg": MARKERS["team"]})
    lg.drain(); lg._fh.flush()
    data, summary = ocwlog_read.build_download(lg, ocwlog_read.Filter(), everything=True)
    text = gzip.decompress(data).decode()
    _no_markers(text)
    assert "Quarterly Prod" not in text and re.search(r"env-[0-9a-f]{6}", text) and summary["lines"] == 21
    kept, _ = ocwlog_read.build_download(lg, ocwlog_read.Filter(), everything=True, keep_env_names=True)
    assert "Quarterly Prod" in gzip.decompress(kept).decode()
    _no_markers(gzip.decompress(kept).decode())
    capped, s2 = ocwlog_read.build_download(lg, ocwlog_read.Filter(), everything=True, max_bytes=1500)
    assert s2["truncated"] and s2["lines"] < 21 and len(gzip.decompress(capped)) <= 1500


# ---- the routes (V-2, V-6, V-9 server half, V-10, V-11) --------------------------------------------------------------------
def _request_lines(logger, until=None, wait=3.0):
    """The lines written so far. The request line is written just after the answer is sent, so a caller that needs it waits
    (`until(lines)` true, at most `wait` seconds)."""
    end = time.monotonic() + wait
    while True:
        logger.sync(2)
        lines = [json.loads(l) for l in Path(logger.path).read_text(encoding="utf-8").splitlines() if l]
        if until is None or until(lines) or time.monotonic() > end:
            return lines
        time.sleep(0.02)


def test_v02_every_route_writes_exactly_one_request_line_with_its_template(live_log, matrix_server):
    # live_log comes first: the server fixture's readiness probe (GET /api/version) then logs into THIS log. The handler writes its line after
    # it has sent the response, so on a starved machine that line can arrive after the test's first `before` count and be taken for a second
    # line of the first route (CI failure 2026-12-12, Python 3.9, "2 == 1" on /api/version). Wait for the probe's line, then count.
    logger, tmp = live_log
    base, serve = matrix_server
    _request_lines(logger, until=lambda lines: any(r.get("event") == "request.completed" and r.get("route") == "/api/version" for r in lines), wait=10)
    checked = 0
    for route in ROUTES.values():
        path = route.sample.split("?")[0]
        sep = "&" if "?" in route.sample else "?"
        sample = route.sample + sep + "token=QUERYMARKER-%d" % checked
        want = obs_routes.template_for(route.method, path)
        assert want not in (obs_routes.OTHER, obs_routes.STATIC), path
        before = len(_request_lines(logger))
        polled_before = (logger._poll.get((want, route.method)) or [0, 0])[1]
        resp = _call(base, route.method, sample, route.body, _who(ADMIN, admin=True))

        def mine(lines, want=want, method=route.method):
            return [r for r in lines[before:] if r["event"] in ("request.completed", "request.failed") and r.get("route") == want
                    and r.get("method") == method]
        if want in obs_schema.SUMMARISED_ROUTES and resp.status_code < 400:
            end = time.monotonic() + 3
            while (logger._poll.get((want, route.method)) or [0, 0])[1] == polled_before and time.monotonic() < end:
                time.sleep(0.02)
            assert (logger._poll[(want, route.method)])[1] == polled_before + 1, (route.method, path)
            assert not mine(_request_lines(logger)), "a routine poll is counted, not written"
        else:
            found = mine(_request_lines(logger, until=lambda lines: bool(mine(lines))))
            assert len(found) == 1, (route.method, path, resp.status_code, [(r.get("ts"), r.get("correlation_id"), r.get("actor_ref"), r.get("status")) for r in found], leakdump.state())
            line = found[0]
            assert line["status"] == resp.status_code and line["ms"] >= 0
        checked += 1
    assert checked == len(ROUTES)
    raw = Path(logger.path).read_text(encoding="utf-8")
    assert "QUERYMARKER" not in raw and "aaaaaaaa-0000" not in raw


def test_v10_a_reference_finds_the_request_line_and_its_error_line(matrix_server, live_log, monkeypatch):
    base, serve = matrix_server
    logger, tmp = live_log

    def boom(*a, **k):
        raise RuntimeError("detail for " + MARKERS["email"])
    monkeypatch.setattr(engine, "get_banner_config", boom)
    resp = requests.get(base + "/api/banner", headers=_who(ADMIN, admin=True), timeout=10)
    assert resp.status_code == 500
    ref = resp.json()["correlation_id"]
    _request_lines(logger, until=lambda lines: any(r.get("correlation_id") == ref and r["event"] == "request.completed" for r in lines))
    page = requests.get(base + "/api/logs?ref=" + ref[:4] + "-" + ref[4:8] + "-" + ref[8:], headers=_who(ADMIN, admin=True), timeout=10).json()
    events = sorted(r["event"] for r in page["lines"])
    assert page["reference_found"] is True and events == ["request.completed", "request.failed"]
    failed = [r for r in page["lines"] if r["event"] == "request.failed"][0]
    assert failed["err"] == "RuntimeError" and failed["kind"] == "bug" and MARKERS["email"] not in json.dumps(page)
    assert failed["trace"] and all(re.match(r"^[\w.\-]+\.py:\d+:[\w<>.]+$", f) for f in failed["trace"])


def test_v09_a_viewer_gets_403_and_an_administrator_filters_over_http(matrix_server, live_log):
    base, serve = matrix_server
    for path in ("/api/logs", "/api/logs/download", "/api/logs/settings"):
        assert requests.get(base + path, headers=_who("00uVIEWER"), timeout=10).status_code == 403
    assert requests.post(base + "/api/logs/settings", json={}, headers=_who("00uVIEWER"), timeout=10).status_code == 403
    admin = _who(ADMIN, admin=True)
    requests.get(base + "/api/environments/nope/okta_admins", headers=admin, timeout=10)
    got = requests.get(base + "/api/logs?level=INFO&component=http&since=900&limit=500", headers=admin, timeout=10).json()
    assert got["file_ok"] and got["lines"] and all(r["component"] == "http" for r in got["lines"])
    assert got["live_poll_ms"] == 2000 and got["live_max_minutes"] == 15


def test_v06_the_logs_api_answers_with_the_archive_database_unreadable(matrix_server, live_log, monkeypatch):
    import sqlite3
    base, serve = matrix_server
    logger, tmp = live_log

    def unreadable(*a, **k):
        raise sqlite3.OperationalError("unable to open database file")
    monkeypatch.setattr(audit_store, "_get_connection", unreadable)
    engine.log_event("ERROR", "archive", "archive.unavailable", "The archive database became unavailable.", kind="database_unavailable")
    resp = requests.get(base + "/api/logs?level=ERROR", headers=_who(ADMIN, admin=True), timeout=10)
    assert resp.status_code == 200 and resp.json()["lines"][0]["event"] == "archive.unavailable"
    # and the lines are still written
    assert "archive.unavailable" in Path(logger.path).read_text(encoding="utf-8")


def test_v11_a_download_is_redacted_rate_limited_and_recorded(matrix_server, live_log, tmp_audit_log):
    import hashlib
    base, serve = matrix_server
    logger, tmp = live_log
    ocwlog.note_tenant(MARKERS["team"])
    engine.log_event("WARN", "sync", "op.warning", "mail %s at %s" % (MARKERS["email"], MARKERS["host"]), err_msg=MARKERS["ssws"])
    admin = _who(ADMIN, admin=True)
    r = requests.get(base + "/api/logs/download?all=1", headers=admin, timeout=10)
    assert r.status_code == 200 and r.headers["Content-Type"] == "application/gzip"
    body = gzip.decompress(r.content).decode()
    _no_markers(body)
    assert all(obs_schema.validate_line(l) == [] for l in body.splitlines())
    again = requests.get(base + "/api/logs/download?all=1", headers=admin, timeout=10)
    assert again.status_code == 429 and int(again.headers["Retry-After"]) >= 1
    entries = [json.loads(l) for l in Path(tmp_audit_log).read_text().splitlines() if l]
    dl = [e for e in entries if e["action"] == "logs.downloaded"]
    assert len(dl) == 1 and dl[0]["details"]["sha256"] == hashlib.sha256(r.content).hexdigest() and dl[0]["details"]["lines"] == len(body.splitlines())
    # viewing is recorded once an hour per administrator
    for _ in range(3):
        requests.get(base + "/api/logs", headers=admin, timeout=10)
    entries = [json.loads(l) for l in Path(tmp_audit_log).read_text().splitlines() if l]
    assert len([e for e in entries if e["action"] == "logs.viewed"]) == 1


def test_log_settings_change_needs_the_unlock_in_hosted_mode_and_is_audited(matrix_server, live_log, tmp_audit_log, monkeypatch):
    from test_http_authz_matrix import _unlock
    base, serve = matrix_server
    admin = _who(ADMIN, admin=True)
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "hosted")
    locked = requests.post(base + "/api/logs/settings", json={"keep_days": 7}, headers=admin, timeout=10)
    assert locked.status_code == 403 and locked.json()["reason"] == "settings_locked"
    _unlock(serve, ADMIN)
    ok = requests.post(base + "/api/logs/settings", json={"keep_days": 7, "level": "DEBUG"}, headers=admin, timeout=10)
    assert ok.status_code == 200 and ok.json()["keep_days"] == 7 and ok.json()["debug_until"]
    bad = requests.post(base + "/api/logs/settings", json={"keep_days": 9999}, headers=admin, timeout=10)
    assert bad.status_code == 400
    got = requests.get(base + "/api/logs/settings", headers=admin, timeout=10).json()
    assert got["keep_days"] == 7 and got["level"] == "DEBUG"
    entries = [json.loads(l) for l in Path(tmp_audit_log).read_text().splitlines() if l]
    changed = [e for e in entries if e["action"] == "logs.settings_changed"]
    assert len(changed) == 1 and changed[0]["details"]["changes"]["keep_days"] == {"from": 30, "to": 7}


# ---- hostile input (V-3, the app log and its error lines) -----------------------------------------------------------------------
def test_v03_hostile_input_never_reaches_the_log(matrix_server, live_log, monkeypatch):
    base, serve = matrix_server
    logger, tmp = live_log
    ocwlog.note_tenant(MARKERS["team"], MARKERS["host"])
    monkeypatch.setenv("HOSTILE_API_TOKEN", MARKERS["secret"])
    logger._refresh_scrub(force=True)
    hostile_headers = {
        **_who(ADMIN, admin=True),
        "User-Agent": "agent " + MARKERS["email"],
        "X-Forwarded-For": MARKERS["ip"],
        "X-Real-IP": MARKERS["ip"],
        "Referer": "https://%s/x?t=%s" % (MARKERS["host"], MARKERS["ssws"]),
        "Authorization": "Bearer " + MARKERS["jwt"],
        "X-Auth-User": MARKERS["email"],
    }
    bad_paths = ["/api/environments/%s/okta_admins?subject=%s&token=%s" % (MARKERS["team"], MARKERS["subject"], MARKERS["ssws"]),
                 "/api/reports/%s?email=%s" % (MARKERS["run"], MARKERS["email"]),
                 "/api/%s/%s" % (MARKERS["host"], MARKERS["subject"]),
                 "/static/%s.js?x=%s" % (MARKERS["email"].replace("@", "%40"), MARKERS["jwt"])]
    for p in bad_paths:
        requests.get(base + p, headers=hostile_headers, timeout=10)
    body = {"name": MARKERS["team"], "base_domain": MARKERS["host"], "okta_api_token": MARKERS["ssws"], "key_secret": MARKERS["secret"],
            "email": MARKERS["email"], "note": MARKERS["jwt"]}
    for p in ("/api/banner", "/api/csv", "/api/preview", "/api/environments", "/api/groups", "/api/logs/settings", "/api/execute"):
        requests.post(base + p, json=body, headers=hostile_headers, timeout=10)
    requests.delete(base + "/api/environments/" + MARKERS["team"], headers=hostile_headers, timeout=10)
    # vendor error texts and exception messages carrying the markers, through every migrated call shape
    text = " ".join(MARKERS.values())
    engine.log("ERROR", "legacy " + text)
    engine.log_error("sync", "op.error", "A background job failed.", RuntimeError(text))
    engine.log_event("WARN", "sync", "op.warning", "msg " + text, err_msg=text)
    engine.log_error(None, "vendor.retrying", "A vendor API call hit a network error; retrying.", OSError(text), level="WARN")
    logger.sync(3)
    raw = Path(logger.path).read_text(encoding="utf-8")
    assert raw
    _no_markers(raw)
    assert all(obs_schema.validate_line(l) == [] for l in raw.splitlines())
    # and the API's own view and download of it
    r = requests.get(base + "/api/logs?limit=500", headers=_who(ADMIN, admin=True), timeout=10)
    _no_markers(r.text)


def test_the_gate_log_is_written_by_the_same_module(gate, tmp_path):
    auth_gate = gate
    gate_logger = ocwlog.Logger("gate", mirror=False, rotate_mb=5, keep_total_mb=20)
    assert gate_logger.configure(str(tmp_path), autostart=False)
    try:
        old = auth_gate.GATE_LOG
        auth_gate.GATE_LOG = gate_logger
        auth_gate.log("WARN", "group lookup for %s failed: %s" % (MARKERS["subject"], MARKERS["email"]))
        auth_gate.log("SUCCESS", "gate listening")
        auth_gate.GATE_LOG = old
        gate_logger.drain(); gate_logger._fh.flush()
        raw = Path(tmp_path, "logs", "gate.jsonl").read_text()
        _no_markers(raw)
        assert all(obs_schema.validate_line(l) == [] for l in raw.splitlines()) and '"component":"gate"' in raw
    finally:
        gate_logger.stop()
