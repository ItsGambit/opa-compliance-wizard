"""Guard for the damaged archive of 2026-12-03 (5.59.0): nothing in the server may open the archive file except through SQLite.

On POSIX a file lock belongs to the process, not to the descriptor: closing ANY descriptor of a file drops every lock the process
holds on it (SQLite, "How To Corrupt An SQLite Database File", section 2.2). 5.59.0's per-minute self-check opened the archive with
os.open(), read 16 bytes and closed it. From then on the server's connections held no lock; the updater's pre-upgrade backup (a second
process) closed its connection as "the last one", checkpointed and DELETED the write-ahead log under the running server; the server
went on with a deleted log and a new one, and the checkpoint at the clean stop copied stale log pages into the archive (page 1 first).

Each test runs in a child process (file locks are per process, and the test runner holds connections of its own):
* after every archive self-check, another process still cannot take SQLite's exclusive lock, and no Python-level open() touched the file;
* the whole sequence (self-check, the updater's real backup tool in a second process, more writes, a clean stop) leaves a sound archive.
"""
import json
import os
import subprocess
import sys
from pathlib import Path

import pytest

REPO = Path(__file__).resolve().parent.parent
pytestmark = pytest.mark.skipif(os.name == "nt", reason="POSIX file locks")

_CHILD = r'''
import fcntl, json, os, sqlite3, subprocess, sys, threading
repo, work, mode = sys.argv[1], sys.argv[2], sys.argv[3]
db = os.path.join(work, "audit_store.db")
os.environ.update(OPA_AUDIT_DB_PATH=db, OPA_DATA_DIR=work, OPA_WIZARD_SKIP_DOTENV="1")
sys.path[:0] = [repo, os.path.join(repo, "server")]
import audit_store
from server import obs_dbcause

opened, armed = [], []      # armed once the server has its connection (creating a missing archive file is the one allowed open)
def hook(event, args):
    if armed and event == "open" and isinstance(args[0], (str, bytes)) and os.fsdecode(args[0]).startswith(db):
        opened.append(os.fsdecode(args[0])[len(work) + 1:])
sys.addaudithook(hook)

LOCK_PROBE = """
import fcntl, os, sys
fd = os.open(sys.argv[1], os.O_RDWR)
try:
    fcntl.lockf(fd, fcntl.LOCK_EX | fcntl.LOCK_NB, 510, 0x40000002)   # SQLite's shared-lock byte range
    print("free")
except OSError:
    print("held")
"""
def lock_seen_by_another_process():
    return subprocess.run([sys.executable, "-c", LOCK_PROBE, db], stdout=subprocess.PIPE, universal_newlines=True).stdout.strip()

def request_thread(fn):
    box = {}
    def run():
        try:
            box["r"] = fn(audit_store._get_connection())
        except Exception as exc:
            box["r"] = "%s: %s" % (type(exc).__name__, exc)
        finally:
            audit_store.close_thread_connection()
    t = threading.Thread(target=run); t.start(); t.join()
    return box["r"]

out = {}
main = audit_store._get_connection()            # the long-lived connection of a running server
main.execute("CREATE TABLE guard_events(id INTEGER PRIMARY KEY, env TEXT, kind TEXT, body TEXT)")
with main:
    main.executemany("INSERT INTO guard_events(env, kind, body) VALUES(?,?,?)",
                     (("00000000-0000-4000-8000-000000000001", "k%05d" % (i % 977), "x" * 40) for i in range(60000)))
with main:
    main.execute("CREATE INDEX guard_idx ON guard_events(env, kind, id)")
out["lock_before"] = lock_seen_by_another_process()
armed.append(1)
out["check_file"] = list(obs_dbcause.check_file(db))[:2]
obs_dbcause.diagnose(db)
obs_dbcause.cause_of_exception(sqlite3.OperationalError("unable to open database file"))
out["python_opens_of_the_archive"] = sorted(set(opened))
del armed[:]
out["lock_after_checks"] = lock_seen_by_another_process()
if mode == "full":
    tool = os.path.join(repo, "server", "updater", "root", "ocw_activate.py")
    p = subprocess.run([sys.executable, "-I", "-B", tool, "_dbtool", "backup", db, os.path.join(work, "backup.db")],
                       stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True, timeout=300)
    out["backup"] = json.loads(p.stdout.strip().splitlines()[-1])["ok"]
    out["wal_kept_while_server_runs"] = os.path.exists(db + "-wal")
    with main:
        main.execute("UPDATE guard_events SET body='y' WHERE id=1")
    out["request_write"] = request_thread(lambda c: (c.execute("CREATE TABLE guard_t2(a)"), c.execute("INSERT INTO guard_t2 VALUES(1)"), c.commit(), "ok")[-1])
    audit_store.close_thread_connection()       # the clean stop
    chk = subprocess.run([sys.executable, "-c", "import sqlite3,sys;print(sqlite3.connect(sys.argv[1]).execute('PRAGMA integrity_check').fetchone()[0])", db],
                         stdout=subprocess.PIPE, stderr=subprocess.STDOUT, universal_newlines=True)
    out["integrity_after_stop"] = chk.stdout.strip().splitlines()[-1]
    with open(db, "rb") as fh:
        out["header_ok"] = fh.read(16) == b"SQLite format 3\x00"
print(json.dumps(out))
'''


def _child(tmp_path, mode):
    p = subprocess.run([sys.executable, "-c", _CHILD, str(REPO), str(tmp_path), mode], stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                       universal_newlines=True, timeout=600)
    assert p.returncode == 0, p.stderr[-2000:]
    return json.loads(p.stdout.strip().splitlines()[-1])


def test_the_archive_self_checks_never_open_the_file_outside_sqlite_and_keep_the_servers_locks(tmp_path):
    out = _child(tmp_path, "locks")
    assert out["check_file"] == [True, None]
    assert out["python_opens_of_the_archive"] == [], "the archive (or its -wal/-shm) was opened with open()/os.open(): closing that drops SQLite's locks"
    if out["lock_before"] != "held":
        pytest.skip("this platform's SQLite does not hold a POSIX shared lock another process can see")
    assert out["lock_after_checks"] == "held", "a self-check dropped the server's lock on the archive"


@pytest.mark.skipif(not sys.platform.startswith("linux"), reason="needs stock SQLite locking (the supported server platform)")
def test_self_check_then_updater_backup_then_clean_stop_leaves_a_sound_archive(tmp_path):
    out = _child(tmp_path, "full")
    assert out["backup"] is True
    assert out["wal_kept_while_server_runs"], "a second process removed the write-ahead log of a running server"
    assert out["request_write"] == "ok"
    assert out["header_ok"] and out["integrity_after_stop"] == "ok", out
