"""5.58.2: the server must not leak archive-database connections (production incident: ~500 open connections after 9 hours until
the 1024-file limit was hit). An sqlite3 connection sits in a reference cycle, so a request thread ending does not free it; only
the cyclic garbage collector does. The tests turn the collector OFF so the result never depends on it, serve many requests of
every kind, and count the process's open handles on the archive database."""
import gc
import os
import socket
import subprocess
import threading
import time

import pytest

import leakdump
import requests

import audit_store

SECRET = "test-proxy-secret"
HEADERS = {"X-Nginx-Proxy-Secret": SECRET, "X-Auth-Sub": "00uADMIN", "X-Auth-Is-Admin": "true", "Cookie": "opa_wizard_session=abc"}
PATHS = ["/api/settings/status", "/api/audit_log", "/api/overview", "/api/access_control", "/api/environments", "/api/whoami"]


def _handle_targets(db_path):
    """Every open descriptor on the archive, named by what it is (db, -wal, -shm, other) with its number: for the failure message."""
    out = []
    if os.path.isdir("/proc/self/fd"):
        for name in sorted(os.listdir("/proc/self/fd"), key=lambda n: int(n) if n.isdigit() else 0):
            try:
                target = os.readlink(f"/proc/self/fd/{name}")
            except OSError:
                continue
            if target.startswith(db_path):
                suffix = target[len(db_path):]
                out.append(f"fd{name}={'db' if suffix == '' else suffix.lstrip('-') if suffix in ('-wal', '-shm') else 'other:' + suffix}")
    return ", ".join(out) or "(none listed)"


def _leak_report(db_path, handles, statuses):
    return (f"{handles} open handles on the archive database after 300 requests (leak). Descriptors: {_handle_targets(db_path)}. "
            f"Last request statuses: {statuses[-12:]}. Live state: {leakdump.state(os.path.dirname(db_path))}. "
            f"Connections counted by the store: {audit_store.open_connection_count() if hasattr(audit_store, 'open_connection_count') else 'n/a'}.")


def _handles_on(db_path):
    """Open file handles of this process whose target is the archive database or its -wal (Linux /proc, else lsof)."""
    if os.path.isdir("/proc/self/fd"):
        count = 0
        for name in os.listdir("/proc/self/fd"):
            try:
                if os.readlink(f"/proc/self/fd/{name}").startswith(db_path):
                    count += 1
            except OSError:
                pass
        return count
    out = subprocess.run(["lsof", "-p", str(os.getpid())], capture_output=True, text=True).stdout
    return sum(1 for line in out.splitlines() if db_path in line)


@pytest.fixture
def hosted_server(tmp_audit_store, tmp_environments_file, fake_keyring, tmp_audit_log, tmp_path, monkeypatch):
    import server.serve as serve
    audit_store.run_migrations()
    monkeypatch.setattr(serve, "NGINX_PROXY_SECRET", SECRET)
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "hosted")
    monkeypatch.setattr(serve, "INTERNAL_API_SHARED_SECRET", None)
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    server_instance = serve.StrictBindHTTPServer(("127.0.0.1", port), serve.Handler)
    threading.Thread(target=server_instance.serve_forever, kwargs={"poll_interval": 0.05}, daemon=True).start()
    base = f"http://127.0.0.1:{port}"
    for _ in range(50):
        try:
            requests.get(base + "/api/version", timeout=0.5)
            break
        except requests.exceptions.ConnectionError:
            time.sleep(0.1)
    yield base, audit_store._audit_db_path()
    server_instance.shutdown()
    server_instance.server_close()


def test_request_threads_leave_no_open_database_handles(hosted_server):
    base, db_path = hosted_server
    gc.collect()
    base_conns = audit_store.open_connection_count() if hasattr(audit_store, "open_connection_count") else 0
    gc.disable()  # the leak is "only the collector frees them"; prove the fix without leaning on it
    try:
        statuses = []
        for i in range(300):
            r = requests.get(base + PATHS[i % len(PATHS)], headers=HEADERS, timeout=10)
            statuses.append((PATHS[i % len(PATHS)].rsplit("/", 1)[-1], r.status_code))
        # a request thread closes its connection just after its response is sent; on a starved machine that takes longer than a fixed 0.3 s
        # (CI, 6 > 5 on Python 3.12). Wait for the handles to settle, at most 5 s: a real leak never settles, and the bound is unchanged.
        end = time.monotonic() + 5
        time.sleep(0.3)
        handles = _handles_on(db_path)
        while handles > 5 and time.monotonic() < end:
            time.sleep(0.1)
            handles = _handles_on(db_path)
        assert handles <= 5, _leak_report(db_path, handles, statuses)
        if hasattr(audit_store, "open_connection_count"):
            assert audit_store.open_connection_count() <= base_conns + 3   # relative: other tests in this process may hold connections
    finally:
        gc.enable()


def test_close_thread_connection_is_idempotent_and_reopens(tmp_audit_store):
    audit_store.run_migrations()
    audit_store.close_thread_connection()
    before = audit_store.open_connection_count()
    conn = audit_store._get_connection()
    assert audit_store.open_connection_count() == before + 1
    audit_store.close_thread_connection()
    audit_store.close_thread_connection()  # twice is fine
    assert audit_store.open_connection_count() == before
    assert audit_store._get_connection() is not conn  # a later call opens a fresh one
    audit_store.close_thread_connection()


def test_job_threads_close_their_connection(tmp_audit_store):
    import server.serve as serve
    audit_store.run_migrations()
    audit_store.close_thread_connection()
    before = audit_store.open_connection_count()
    gc.disable()
    try:
        for _ in range(20):
            t = serve._DbThread(target=audit_store._get_connection)
            t.start()
            t.join()
        assert audit_store.open_connection_count() == before
    finally:
        gc.enable()
