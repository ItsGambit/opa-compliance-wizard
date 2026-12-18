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
import traceback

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
    return ", ".join(out[:24]) + (f", ... {len(out) - 24} more" if len(out) > 24 else "") if out else "(none listed)"


class _ConnectionTrace:
    """Test-only evidence (never in the product): every archive connection opened while the test runs, with the thread and the code path
    that opened it, and whether it was closed. Installed by patching the test's own view of sqlite3.connect and the connection class's close."""

    def __init__(self):
        self.records = []        # (connection, thread name, code path)
        self.closed = set()      # id() of every connection whose close() was called
        self._lock = threading.Lock()

    def install(self, monkeypatch):
        import sqlite3
        real_connect, real_close = sqlite3.connect, audit_store._TrackedConnection.close

        def traced_connect(*args, **kwargs):
            conn = real_connect(*args, **kwargs)
            frames = traceback.extract_stack()[:-1][-6:]
            where = " < ".join(f"{os.path.basename(f.filename)}:{f.lineno}:{f.name}" for f in reversed(frames))
            with self._lock:
                self.records.append((conn, threading.current_thread().name, where))
            return conn

        def traced_close(conn):
            with self._lock:
                self.closed.add(id(conn))
            return real_close(conn)

        monkeypatch.setattr(sqlite3, "connect", traced_connect)
        monkeypatch.setattr(audit_store._TrackedConnection, "close", traced_close)

    def report(self):
        with self._lock:
            records, closed = list(self.records), set(self.closed)
        never_closed = [(thread, where) for conn, thread, where in records if id(conn) not in closed]
        return (f"{len(records)} archive connections opened during the test, {len(never_closed)} never closed"
                + "".join(f"; [{thread}] {where}" for thread, where in never_closed[:8]))


def _leak_report(db_path, handles, statuses, trace=None):
    out = (f"{handles} open handles on the archive database after 300 requests (leak). Descriptors: {_handle_targets(db_path)}. "
           f"Last request statuses: {statuses[-12:]}. Live state: {leakdump.state(os.path.dirname(db_path))}. "
           f"Connections counted by the store: {audit_store.open_connection_count() if hasattr(audit_store, 'open_connection_count') else 'n/a'}.")
    if trace is not None:
        out += f" Trace: {trace.report()}."
    return out


def _held_handles_on(db_path):
    """Handles on the archive that something still holds, after this thread has closed its own connection.

    SQLite parks the descriptor of a connection that closes while another connection of this process holds a lock on the same file (closing
    any descriptor of a file drops every POSIX lock the process holds on it), and closes it when the last lock is released or the last
    connection closes. The test thread's own connection (opened by the fixture) is that other connection, so after a burst of requests a few
    parked descriptors are there: 1 or 2 on a build box, 3 on a hosted runner (tracker 195: db, wal, shm of the test's own connection plus three
    parked db descriptors made 6 against a limit of 5). They are owned by no Python object and are not a leak. Closing this thread's own
    connection first drops them, so what is left is a descriptor held by a connection that was never closed: a leaked connection leaves its db
    and -wal descriptors here, which is more than any parked descriptor can account for."""
    audit_store.close_thread_connection()
    return _handles_on(db_path)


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


def test_request_threads_leave_no_open_database_handles(hosted_server, monkeypatch):
    base, db_path = hosted_server
    trace = _ConnectionTrace()
    trace.install(monkeypatch)
    gc.collect()
    base_conns = audit_store.open_connection_count() if hasattr(audit_store, "open_connection_count") else 0
    gc.disable()  # the leak is "only the collector frees them"; prove the fix without leaning on it
    try:
        statuses = []
        for i in range(300):
            r = requests.get(base + PATHS[i % len(PATHS)], headers=HEADERS, timeout=10)
            statuses.append((PATHS[i % len(PATHS)].rsplit("/", 1)[-1], r.status_code))
        # a request thread closes its connection just after its response is sent; on a starved machine that takes longer than a fixed 0.3 s.
        # Wait for the handles to settle, at most 5 s: a real leak never settles. The count is taken after this thread closes its own
        # connection (see _held_handles_on): nothing may be left, so one leaked connection fails it.
        end = time.monotonic() + 5
        time.sleep(0.3)
        descriptors = _handle_targets(db_path)
        handles = _held_handles_on(db_path)
        while handles > 0 and time.monotonic() < end:
            time.sleep(0.1)
            descriptors = _handle_targets(db_path)
            handles = _held_handles_on(db_path)
        assert handles == 0, _leak_report(db_path, handles, statuses, trace) + f" Descriptors before this thread closed its own connection: {descriptors}."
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


def test_held_handles_ignore_parked_descriptors_but_still_show_a_leaked_connection(tmp_audit_store):
    """Tracker 195, the two halves of the guard. (1) A connection closed while this thread's own connection is open can leave its
    descriptor parked by SQLite, and the raw count then includes it; the held count does not. (2) A connection a thread never closes is
    still seen after this thread closes its own."""
    audit_store.run_migrations()
    db_path = audit_store._audit_db_path()
    own = audit_store._get_connection()
    own.execute("BEGIN")
    own.execute("SELECT COUNT(*) FROM schema_migrations").fetchall()      # this thread holds a read lock while the others close

    def open_and_close():
        audit_store._get_connection().execute("SELECT COUNT(*) FROM schema_migrations").fetchall()
        audit_store.close_thread_connection()

    for _ in range(3):
        t = threading.Thread(target=open_and_close)
        t.start()
        t.join()
    raw = _handles_on(db_path)
    assert raw >= 1, "this machine did not park a descriptor: nothing to tell apart"
    assert _held_handles_on(db_path) == 0, _handle_targets(db_path)

    opened, release = threading.Event(), threading.Event()

    def forgetful():
        audit_store._get_connection().execute("SELECT 1").fetchall()
        opened.set()               # holds its connection and does not call close_thread_connection
        release.wait(30)
        audit_store.close_thread_connection()    # test cleanup, so the store's gauge goes back to where this test found it

    leaked = threading.Thread(target=forgetful)
    leaked.start()
    try:
        assert opened.wait(10)
        assert _held_handles_on(db_path) >= 2, _handle_targets(db_path)
    finally:
        release.set()
        leaked.join()
