"""5.59.0 integration: the pieces built on 5.58.2 and by the 5.59.0 lanes compose (one request wrapper, one redactor, one sampler)."""
import gc
import socket
import sys
import threading
import time
from pathlib import Path

import pytest
import requests

import audit_store

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT / "server" / "updater" / "root"))


# ---- one redactor ---------------------------------------------------------------------------------------------------------
def test_the_one_redactor_has_the_5582_path_scrub():
    import ocw_bundle
    import ocw_scrub
    assert ocw_bundle.Redactor is ocw_scrub.Redactor
    red = ocw_scrub.Redactor(path_roots=[("/opt/ocw/app", "<install>"), ("/var/lib/ocw", "<data>")])
    out = red.redact("File /opt/ocw/app/server/x.py line 3; db /var/lib/ocw/audit.db; home /home/someone/.cache and /Users/someone/Library")
    assert "<install>/server/x.py" in out and "<data>/audit.db" in out
    assert "someone" not in out and out.count("<home>") == 2
    assert red.counts.get("paths") == 4


# ---- one sampler ----------------------------------------------------------------------------------------------------------
def _monitor(tmp_path, monkeypatch, logged):
    from server import obs_gauges, obs_health
    monkeypatch.setattr(obs_gauges, "fd_limit", lambda: 1000)
    return obs_health.HealthMonitor(str(tmp_path), "5.59.0", lambda: ":memory:", log_fn=lambda level, event, msg, **f: logged.append((level, event)),
                                    updater_run_fn=lambda: None, boot_fn=lambda: None)


def test_the_heartbeat_is_fed_by_the_health_monitors_one_sample_per_minute(tmp_path, monkeypatch):
    from server import resource_monitor
    mon = _monitor(tmp_path, monkeypatch, [])
    seen = []
    monkeypatch.setattr(resource_monitor, "take_sample", lambda *a, **k: pytest.fail("a second sampler read the counters"))
    mon.register_provider("heartbeat", lambda readings, now: seen.append((readings.get("open_fds"), now)))
    mon.register_provider("open_fds", lambda: 42)
    mon._minute_tier(1_000_000.0, first=True)
    mon._minute_tier(1_000_060.0)
    assert [s[0] for s in seen] == [42, 42]
    # a heartbeat that raises never takes the check down
    mon.register_provider("heartbeat", lambda readings, now: 1 / 0)
    mon._minute_tier(1_000_120.0)


def test_the_serve_heartbeat_logs_one_line_and_warns_once(monkeypatch):
    from server import resource_monitor, serve
    from server import obs_gauges
    monkeypatch.setattr(resource_monitor, "WARMUP_SECONDS", 0)
    monkeypatch.setattr(obs_gauges, "fd_limit", lambda: 1000)
    lines = []
    monkeypatch.setattr(serve.engine, "log_event", lambda level, comp, event, msg, **f: lines.append((level, event, msg)))
    base = 1_000_000.0
    for i in range(7):
        serve._resource_heartbeat({"open_fds": 100 + 5 * i, "fds_socket": 3, "fds_database": 4, "fds_file": 5, "threads": 8,
                                   "rss_bytes": 80 * 1024 * 1024, "db_connections": 2}, base + 60 * i)
    heartbeats = [l for l in lines if l[1] == "selfcheck.heartbeat"]
    warns = [l for l in lines if l[0] == "WARN"]
    assert len(heartbeats) == 7 and heartbeats[0][2].startswith("[health] open files 100")
    assert len(warns) == 1 and "Open files growing" in warns[0][2]


def test_the_growth_alert_is_one_condition_with_the_open_files_item(tmp_path, monkeypatch):
    logged = []
    mon = _monitor(tmp_path, monkeypatch, logged)
    mon.register_provider("open_fds", lambda: 100)
    mon._minute_tier(1_000_000.0, first=True)
    assert mon._items["process.open_files"]["state"] == "ok"
    mon.register_provider("leak_alerts", lambda: {"files": {"critical": False, "rate_per_min": 4}})
    mon._minute_tier(1_000_060.0)
    assert mon._items["process.open_files"]["state"] == "warning"
    mon.register_provider("leak_alerts", lambda: {"files": {"critical": True}})
    mon._minute_tier(1_000_120.0)
    assert mon._items["process.open_files"]["state"] == "critical"
    mon.register_provider("leak_alerts", lambda: {})
    mon._minute_tier(1_000_180.0)
    assert mon._items["process.open_files"]["state"] == "ok"
    assert sum(1 for l in logged if l == ("WARN", "selfcheck.changed")) == 2   # warning, then critical: one line per change, none per minute


# ---- one request wrapper: the connection close still runs after every request -------------------------------------------
@pytest.fixture
def server_url(tmp_audit_store, tmp_environments_file, fake_keyring, tmp_audit_log, monkeypatch):
    import server.serve as serve
    audit_store.run_migrations()
    monkeypatch.setattr(serve, "NGINX_PROXY_SECRET", "test-proxy-secret")
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "hosted")
    monkeypatch.setattr(serve, "INTERNAL_API_SHARED_SECRET", None)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    srv = serve.StrictBindHTTPServer(("127.0.0.1", port), serve.Handler)
    threading.Thread(target=srv.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    base = "http://127.0.0.1:%d" % port
    for _ in range(50):
        try:
            requests.get(base + "/api/version", timeout=0.5)
            break
        except requests.exceptions.ConnectionError:
            time.sleep(0.1)
    yield base, serve
    srv.shutdown()
    srv.server_close()


HEADERS = {"X-Nginx-Proxy-Secret": "test-proxy-secret", "X-Auth-Sub": "00uADMIN", "X-Auth-Is-Admin": "true", "Cookie": "opa_wizard_session=abc"}


def test_the_connection_is_closed_after_a_request_that_fails_inside_the_guard(server_url, monkeypatch):
    base, serve = server_url
    gc.collect()
    before = audit_store.open_connection_count()
    boom = {"n": 0}
    real = serve._can_admin

    def failing(*a, **k):
        boom["n"] += 1
        audit_store._get_connection()          # the request holds a connection when it blows up
        raise RuntimeError("test failure")
    monkeypatch.setattr(serve, "_can_admin", failing)
    gc.disable()
    try:
        for _ in range(40):
            r = requests.get(base + "/api/overview/people", headers=HEADERS, timeout=10)
            assert r.status_code == 500 and r.headers.get("X-OCW-Reference")
        time.sleep(0.3)
        assert boom["n"] >= 40
        assert audit_store.open_connection_count() <= before + 3
    finally:
        gc.enable()
        monkeypatch.setattr(serve, "_can_admin", real)


def test_the_handler_wraps_are_in_the_one_order(server_url):
    """obs_http (the request line) is outside the guard (the error shape), which is outside the route dispatcher; the connection close is
    the server's process_request_thread, outside all three."""
    base, serve = server_url
    import inspect
    assert serve.Handler.do_GET.__qualname__.endswith("method")            # obs_http's wrapper is the outermost
    assert "guarded" in inspect.getsource(serve._install_request_guard)
    assert "close_thread_connection" in inspect.getsource(serve.StrictBindHTTPServer.process_request_thread)


def test_a_refused_log_download_answers_in_the_one_error_shape(server_url, monkeypatch):
    """The 429 of a second download inside 30 seconds used to be the lane's own two-field body (found by the full run: it only
    showed when an earlier test had just made a download)."""
    base, serve = server_url
    monkeypatch.setattr(serve.logs_routes, "download", lambda *a, **k: (429, {"Retry-After": "16"}, {"error": "A log download was just made.", "retry_after": 16}))
    r = requests.get(base + "/api/logs/download", headers=HEADERS, timeout=10)
    body = r.json()
    assert r.status_code == 429 and r.headers["Retry-After"] == "16"
    assert {"error", "code", "temporary", "what_to_do", "correlation_id"} <= set(body) and body["retry_after"] == 16


def test_a_log_download_holds_a_small_part_of_a_big_log_in_memory(tmp_path):
    """The release soak found memory climbing by hundreds of MB every 30 seconds: the download read the whole retained log (up to 100 MB)
    into a list, several times over. It now streams: a 30 MB log is read with a few MB of memory, and the answer stays under its cap."""
    import json
    import tracemalloc
    from server import ocwlog, ocwlog_read
    logger = ocwlog.Logger("app", mirror=False)
    assert logger.configure(str(tmp_path), autostart=False)
    line = json.dumps({"v": 1, "ts": "2026-12-03T05:09:31.482Z", "level": "INFO", "component": "http", "event": "request.completed", "msg": "Request completed.",
                       "route": "/api/overview", "method": "GET", "status": 200, "ms": 3, "correlation_id": "3f9a1c2b77d0"}, separators=(",", ":")) + "\n"
    with open(logger.path, "a", encoding="utf-8") as fh:
        for _ in range(int(30 * 1024 * 1024 / len(line))):
            fh.write(line)
    tracemalloc.start()
    try:
        data, summary = ocwlog_read.build_download(logger, ocwlog_read.Filter(), everything=True, max_bytes=8 * 1024 * 1024)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
        logger.stop()
    assert summary["truncated"] is True and summary["lines"] > 1000
    assert peak < 20 * 1024 * 1024, "the download held %d MB of a 30 MB log" % (peak // (1024 * 1024))


def test_reading_a_file_newest_first_gives_every_line_across_block_boundaries(tmp_path, monkeypatch):
    from server import ocwlog_read
    path = tmp_path / "app.jsonl"
    lines = ["line-%03d-%s" % (i, "x" * (i % 17)) for i in range(120)]
    path.write_text("\n".join(lines) + "\n", encoding="utf-8")
    for chunk in (1, 7, 64, 4096):
        monkeypatch.setattr(ocwlog_read, "_REVERSE_CHUNK", chunk)
        assert list(ocwlog_read._iter_lines_newest_first(str(path))) == list(reversed(lines)), chunk
    path.write_text("no newline at the end", encoding="utf-8")
    assert list(ocwlog_read._iter_lines_newest_first(str(path))) == ["no newline at the end"]
    path.write_text("", encoding="utf-8")
    assert list(ocwlog_read._iter_lines_newest_first(str(path))) == []


def test_a_page_of_the_logs_holds_a_small_part_of_a_big_log_in_memory(tmp_path):
    """The soak's other finding: each Logs request read the whole current file (10 to 100 MB) into a list."""
    import json
    import tracemalloc
    from server import ocwlog, ocwlog_read
    logger = ocwlog.Logger("app", mirror=False)
    assert logger.configure(str(tmp_path), autostart=False)
    line = json.dumps({"v": 1, "ts": "2026-12-03T05:09:31.482Z", "level": "INFO", "component": "http", "event": "request.completed", "msg": "Request completed.",
                       "route": "/api/overview", "method": "GET", "status": 200, "ms": 3, "correlation_id": "3f9a1c2b77d0"}, separators=(",", ":")) + "\n"
    with open(logger.path, "a", encoding="utf-8") as fh:
        for _ in range(int(30 * 1024 * 1024 / len(line))):
            fh.write(line)
    tracemalloc.start()
    try:
        page = ocwlog_read.query(logger, ocwlog_read.Filter(), limit=100)
        _current, peak = tracemalloc.get_traced_memory()
    finally:
        tracemalloc.stop()
        logger.stop()
    assert len(page["lines"]) == 100
    assert peak < 6 * 1024 * 1024, "a page of the logs held %d MB of a 30 MB file" % (peak // (1024 * 1024))
