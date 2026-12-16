"""5.58.2: permanent guards against resource leaks (file handles, threads), after the 5.58.0/5.58.1 incident in which every request
and job thread left its archive-database connection open (~500 open connections after 9 hours, then "Too many open files").

* Every GET route the server registers is requested 20 times from 8 threads (the way ThreadingHTTPServer meets real traffic) with the
  garbage collector off, and the process's open files and threads must return to their starting values. The route list is the
  authz matrix's, which test_matrix_covers_every_route pins to the router table, so a new route is covered here automatically (or
  the matrix test fails first).
* Background workers (the scheduler, the heat-map build, any job thread) are run and must leave no files behind; every thread the
  server starts must be a serve._DbThread (checked on the source), so a new job cannot forget to close its connection.
* The runtime guard: the open-file pressure notice and warning.
"""
import ast
import gc
import os
import threading
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path

import pytest
import requests

import audit_store
import leakdump
import create_secret_folders as engine
from test_http_authz_matrix import ADMIN, ROUTES, SERVE_PY, _route_conditions, _who, matrix_server  # noqa: F401  (the fixture)

REPS = 20
CLIENT_THREADS = 6
FD_BUDGET = 8       # sockets in TIME_WAIT are not fds; a few fds of slack for lazy imports and logs
THREAD_BUDGET = 3
# GET routes the sweep cannot request as-is, with the reason. Empty on purpose: every route answers (even if with a 4xx) without state.
EXEMPT = {}


def _settled(read, ceiling, timeout=5.0):
    deadline = time.time() + timeout
    while True:
        value = read()
        if value <= ceiling or time.time() > deadline:
            return value
        time.sleep(0.05)


def _get(url, headers):
    # The listen queue is short (5): a burst can be refused by the OS before the server accepts it. That is the client's retry, not a leak.
    for attempt in range(5):
        try:
            return requests.get(url, headers=headers, timeout=30).status_code
        except requests.exceptions.ConnectionError:
            time.sleep(0.05 * (attempt + 1))
    raise AssertionError(f"{url} never connected")


def _get_routes():
    return sorted(r.sample for key, r in ROUTES.items() if r.method == "GET" and key not in EXEMPT)


def test_leak_sweep_covers_every_get_route_the_server_registers():
    discovered = {src for method, src, _ in _route_conditions() if method == "GET"}
    covered = {src for (method, src) in ROUTES if method == "GET"}
    assert discovered == covered, f"GET routes with no sweep sample: {sorted(discovered - covered)}"
    assert not EXEMPT or all(reason for reason in EXEMPT.values())


def test_every_get_route_leaves_no_files_or_threads(matrix_server):
    base_url, serve = matrix_server
    headers = _who(ADMIN, admin=True)
    paths = _get_routes() * REPS
    # warm-up: lazy imports and first-use files are not leaks
    for sample in _get_routes():
        requests.get(base_url + sample, headers=headers, timeout=15)
    time.sleep(0.3)
    base_files = _settled(leakdump.quiet_file_count, 0, timeout=0.2)
    base_threads = threading.active_count()
    base_handles = audit_store.open_connection_count() if hasattr(audit_store, "open_connection_count") else 0
    gc.collect()
    gc.disable()  # a connection freed "eventually" by the collector is exactly the leak; prove none depends on it
    try:
        with ThreadPoolExecutor(CLIENT_THREADS) as pool:
            list(pool.map(lambda sample: _get(base_url + sample, headers), paths))
        files = _settled(leakdump.quiet_file_count, base_files + FD_BUDGET)
        threads = _settled(threading.active_count, base_threads + THREAD_BUDGET)
        handles = audit_store.open_connection_count() if hasattr(audit_store, "open_connection_count") else 0
    finally:
        gc.enable()
    assert files <= base_files + FD_BUDGET, f"open files grew {base_files} -> {files} after {len(paths)} requests (leak)"
    assert threads <= base_threads + THREAD_BUDGET, f"threads grew {base_threads} -> {threads}"
    assert handles <= base_handles + 3, f"{handles} database connections still open (started with {base_handles})"


# ---------------------------------------------------------------------------
# Background workers
# ---------------------------------------------------------------------------
def test_every_thread_the_server_starts_closes_its_connection():
    """Source check: serve.py starts threads only as _DbThread (which closes the thread's connection when it ends)."""
    tree = ast.parse(Path(SERVE_PY).read_text(encoding="utf-8"))
    bare = []
    for node in ast.walk(tree):
        if isinstance(node, ast.Call):
            func = node.func
            name = func.attr if isinstance(func, ast.Attribute) else getattr(func, "id", "")
            owner = func.value.id if isinstance(func, ast.Attribute) and isinstance(func.value, ast.Name) else ""
            if (name == "Thread" and owner == "threading") or name == "Timer":
                bare.append(node.lineno)
    # the one legitimate subclass declaration is `class _DbThread(threading.Thread)`, which is not a call
    assert not bare, f"serve.py starts a thread without _DbThread at lines {bare}: it would leak its database connection"


@pytest.mark.filterwarnings("ignore::pytest.PytestUnhandledThreadExceptionWarning")
def test_a_job_thread_closes_its_connection_even_when_it_fails(tmp_audit_store):
    import server.serve as serve
    audit_store.run_migrations()
    audit_store.close_thread_connection()
    base = audit_store.open_file_count()
    gc.disable()
    try:
        def failing():
            audit_store._get_connection().execute("SELECT 1")
            raise RuntimeError("boom")
        for _ in range(10):
            t = serve._DbThread(target=failing)
            t.start()
            t.join()
        assert _settled(audit_store.open_file_count, base + 2) <= base + 2
    finally:
        gc.enable()


def test_the_scheduler_loop_leaves_no_files_behind(tmp_audit_store, tmp_environments_file, fake_keyring, tmp_audit_log, monkeypatch):
    import server.serve as serve
    audit_store.run_migrations()
    audit_store.close_thread_connection()
    base = audit_store.open_file_count()
    monkeypatch.setattr(serve, "SCHEDULER_POLL_INTERVAL_SECS", 0.05)
    monkeypatch.setattr(serve.update_service, "maybe_start", lambda *a, **k: None)
    stop = serve._scheduler_stop_event
    stop.clear()
    gc.disable()
    try:
        t = serve._DbThread(target=serve._scheduler_loop)
        t.start()
        time.sleep(0.6)  # a dozen polls
        stop.set()
        t.join(10)
        assert not t.is_alive()
        assert _settled(audit_store.open_file_count, base + 2) <= base + 2
    finally:
        gc.enable()
        stop.clear()


def test_a_heat_map_build_leaves_no_files_behind(tmp_audit_store, tmp_environments_file, fake_keyring, tmp_audit_log):
    import server.serve as serve
    audit_store.run_migrations()
    audit_store.close_thread_connection()
    base = audit_store.open_file_count()
    gc.disable()
    try:
        for i in range(10):
            t = serve._DbThread(target=serve._run_heat_build, args=(f"00000000-0000-4000-8000-00000000000{i}", "dev", "test"))
            t.start()
            t.join(30)
        assert _settled(audit_store.open_file_count, base + 2) <= base + 2
    finally:
        gc.enable()


# ---------------------------------------------------------------------------
# Runtime guard
# ---------------------------------------------------------------------------
def test_file_pressure_reports_only_above_half_the_limit(monkeypatch):
    monkeypatch.setattr(audit_store, "file_limit", lambda: 1000)
    monkeypatch.setattr(audit_store, "open_file_count", lambda: 500)
    assert audit_store.file_pressure() is None
    monkeypatch.setattr(audit_store, "open_file_count", lambda: 501)
    pressure = audit_store.file_pressure()
    assert pressure["open_files"] == 501 and pressure["limit"] == 1000
    monkeypatch.setattr(audit_store, "file_limit", lambda: None)  # no limit to read: say nothing
    assert audit_store.file_pressure() is None


def test_the_health_check_warns_when_files_run_short(tmp_path, monkeypatch):
    """5.59.0: the per-poll scheduler WARN of 5.58.2 became the System health 'Open files' item (one WARN when it changes, over 50%)."""
    from server import obs_gauges, obs_health
    logged = []
    monkeypatch.setattr(obs_gauges, "fd_limit", lambda: 100)
    mon = obs_health.HealthMonitor(str(tmp_path), "5.59.0", lambda: ":memory:", log_fn=lambda level, event, msg, **f: logged.append((level, event)),
                                   updater_run_fn=lambda: None, boot_fn=lambda: None)
    mon.register_provider("open_fds", lambda: 60)
    mon._minute_tier(1_000_000.0, first=True)
    item = next(i for i in mon._items.values() if i["key"] == "process.open_files")
    assert item["state"] == "warning" and "60 of 100" in item["reading"]
    assert ("WARN", "selfcheck.changed") in logged
    mon.register_provider("open_fds", lambda: 10)
    mon._minute_tier(1_000_060.0)
    assert mon._items["process.open_files"]["state"] == "ok"


def test_quiet_file_count_closes_this_threads_connection_but_still_shows_a_real_leak(tmp_audit_store):
    """The measure the guards use: this thread's own archive connection is closed first (so SQLite's parked descriptors are released), and a descriptor
    held by anything else still counts."""
    audit_store.run_migrations()
    audit_store._get_connection().execute("select 1").fetchall()
    with_conn = audit_store.open_file_count()
    quiet = leakdump.quiet_file_count()
    assert quiet < with_conn                                   # the connection's descriptor is gone
    held = [os.open(os.devnull, os.O_RDONLY) for _ in range(12)]
    try:
        assert leakdump.quiet_file_count() >= quiet + 12       # a real leak is not hidden
    finally:
        for fd in held:
            os.close(fd)
