#!/usr/bin/env python3
"""Archive safety gate: runs a release's own server on a production-sized archive through many load / stop / restart cycles and
fails when the archive is damaged, loses committed rows, or the server stops protecting it.

    python tools/archive_gate.py --root DIR --db ~/ocw-lab-db/audit_store.db [--cycles 10] [--seconds 75] [--work DIR]

--root is the release to test (an extracted tarball or a checkout: the folder holding server/serve.py). --db is a lab archive made
by tools/lab_archive.py (over 3 GB; never a real one). The archive is copied to --work first; the lab copy is never written.
Run it with a Python that has the release's requirements installed. Linux only (it reads /proc).

Why it exists: on 2026-12-03 release 5.59.0 damaged a 1.5 GB production archive at a clean stop during an upgrade. Nothing before
that release had tested a stop on a large archive, or a second process (the updater's backup) opening the archive of a running
server. See tests/test_archive_lock_guard.py for the unit-level guard; this is the end-to-end one.

One cycle:
  1. start the release's server (hosted mode, as tools/soak.py does) on the work copy; wait until it answers;
  2. load, all at once: HTTP readers on the GET routes; a writer process that stores new events through the release's own
     audit_store._insert_rows (the sync path); report processes running the release's own report and export queries over whole
     environments (large sorts; the number that spilled to temporary files is reported);
  3. the stop, in the middle of that work. Even cycles are an UPGRADE: the job processes get SIGTERM, then the release's own updater
     tool takes its snapshot and backup (second processes, the server still running and serving), then SIGTERM to the server.
     Odd cycles are a PLAIN STOP: SIGTERM to the server and every job in the same instant;
  4. checks (any failure fails the gate, and the work folder is kept for inspection):
     - the server exits within 60 s;
     - the file header is SQLite's, and PRAGMA integrity_check says ok (a new process, as the next start would see it);
     - no committed row is lost: the event count is at least what the writer had committed, and never drops between cycles;
     - while it ran, the server kept SQLite's lock on the archive whenever it had the file open (/proc/locks), never held a
       deleted -wal or -shm file open, and never opened the archive, its -wal or its -shm outside SQLite (a Python audit hook);
     - the updater's backup reported ok.
  The next cycle's start is the restart.

Exit code 0 = PASS, 1 = FAIL (do not release), 2 = could not run.
"""
import argparse
import json
import os
import random
import shutil
import signal
import socket
import subprocess
import sys
import tempfile
import threading
import time
import urllib.error
import urllib.request
from pathlib import Path

REPO = Path(__file__).resolve().parent.parent
SECRET = "gate-proxy-secret"
HEADERS = {"X-Nginx-Proxy-Secret": SECRET, "X-Auth-Sub": "00uGATEADMIN", "X-Auth-Is-Admin": "true", "Cookie": "opa_wizard_session=gate"}
FALLBACK_ROUTES = ["/api/version", "/api/settings/status", "/api/reports", "/api/environments", "/api/archives/orphaned", "/api/audit_log"]
CHUNK = 250                 # events per writer transaction (a sync page)
WRITER_PAUSE_S = 0.4
START_LIMIT_S = 900         # the first start on a large archive runs one-time backfills before the port opens (minutes on a loaded box)

SITECUSTOMIZE = r'''
import os, sys
_db, _log = os.environ.get("OCW_GATE_DB"), os.environ.get("OCW_GATE_OPENLOG")
if _db and _log and hasattr(sys, "addaudithook"):
    def _hook(event, args, _db=_db, _log=_log, _fsdecode=os.fsdecode, _open=os.open, _write=os.write, _close=os.close):
        if event == "open" and args and isinstance(args[0], (str, bytes)):
            try:
                name = _fsdecode(args[0])
            except Exception:
                return
            if name in (_db, _db + "-wal", _db + "-shm"):
                import traceback
                frames = [f for f in traceback.extract_stack()[:-1] if "sitecustomize" not in f.filename][-3:]
                where = " < ".join("%s:%d" % (os.path.basename(f.filename), f.lineno) for f in reversed(frames))
                fd = _open(_log, os.O_WRONLY | os.O_APPEND | os.O_CREAT, 0o600)
                try:
                    _write(fd, ("%s opened by %s\n" % (name[len(_db):] or "archive", where)).encode())
                finally:
                    _close(fd)
    sys.addaudithook(_hook)
if os.environ.get("OCW_GATE_STACKS"):
    # Where a slow start is spending its time: the gate sends SIGUSR2 once if the server has not answered after 45 s. Only then,
    # never on a timer: a stack dump of all threads while request threads start and end can crash the interpreter (it did, twice,
    # in this gate's first version, 36 to 45 s into a loaded server).
    import faulthandler, signal
    _stacks = open(os.environ["OCW_GATE_STACKS"], "w")
    faulthandler.register(signal.SIGUSR2, file=_stacks, all_threads=True)
'''

JOB = r'''
import json, os, sys, time
root, tools, db, kind, out_path = sys.argv[1:6]
os.environ.update(OPA_AUDIT_DB_PATH=db, OPA_DATA_DIR=os.path.dirname(db), OPA_WIZARD_SKIP_DOTENV="1")
sys.path[:0] = [root, os.path.join(root, "server"), tools]
import audit_store, lab_archive
state = json.load(open(sys.argv[6]))
shape = lab_archive.Shape(state["seed"], state["envs"], audit_store.COMPLIANCE_EVENT_TYPES)
conn = audit_store._get_connection()

def note(**kw):
    tmp = out_path + ".tmp"
    with open(tmp, "w") as fh:
        json.dump(kw, fh)
    os.replace(tmp, out_path)

if kind == "writer":
    batch = int(sys.argv[7])
    total = conn.execute("SELECT count(*) FROM events").fetchone()[0]
    conn.commit()
    note(committed=total, batch=batch)
    while True:
        for env, events in sorted(lab_archive.make_batch(state["seed"], batch, shape).items()):
            for i in range(0, len(events), int(sys.argv[8])):
                rows = [audit_store._normalize_live_event(e) for e in events[i:i + int(sys.argv[8])]]
                total += audit_store._insert_rows(conn, env, rows, "all")[0]
                note(committed=total, batch=batch)
                time.sleep(float(sys.argv[9]))
        batch += 1
        note(committed=total, batch=batch)
else:
    import random
    rnd, n, spills = random.Random(int(sys.argv[7])), 0, 0
    def spilled():
        n = 0
        for f in os.listdir("/proc/self/fd"):
            try:
                n += "etilqs" in os.readlink("/proc/self/fd/" + f)       # SQLite's temporary files (already unlinked)
            except OSError:
                pass                                                     # the listing's own handle
        return n
    keys = sorted(audit_store.COMPLIANCE_REPORTS)
    while True:
        env = rnd.choices(shape.envs, shape.env_weights)[0]
        pick = rnd.random()
        if pick < 0.4:
            audit_store.run_report(rnd.choice(keys), env, limit=5000)
        elif pick < 0.6:
            audit_store.count_events_by_resource(env, audit_store._event_types_for_report(rnd.choice(keys)))
        else:
            # an export of a whole environment, oldest first (the evidence export's order): a sort far larger than the page cache
            cur = conn.execute("SELECT uuid, event_type, published, actor_alternate_id, raw_json FROM events WHERE environment_id = ? "
                               "ORDER BY actor_alternate_id, published", (env,))
            cur.fetchmany(200)
            spills += 1 if spilled() else 0
            for _ in range(20):
                if not cur.fetchmany(2000):
                    break
            cur.close()
        conn.commit()
        n += 1
        note(queries=n, sorts_spilled_to_temp_files=spills)
'''

VERIFY = r'''
import json, sqlite3, sys
out = {"header_ok": open(sys.argv[1], "rb").read(16) == b"SQLite format 3\x00"}
try:
    conn = sqlite3.connect(sys.argv[1], timeout=60)
    out["integrity"] = [r[0] for r in conn.execute("PRAGMA " + sys.argv[2]).fetchmany(5)]
    out["events"] = conn.execute("SELECT count(*) FROM events").fetchone()[0]
    conn.close()
except Exception as exc:
    out["integrity"] = ["%s: %s" % (type(exc).__name__, exc)]
print(json.dumps(out))
'''


def route_samples():
    """The GET routes of the release's route table (as tools/soak.py finds them), else a short fixed list."""
    try:
        import importlib.util
        spec = importlib.util.spec_from_file_location("_matrix", REPO / "tests" / "test_http_authz_matrix.py")
        sys.path[:0] = [str(REPO), str(REPO / "tests")]
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return sorted({r.sample for r in module.ROUTES.values() if r.method == "GET"})
    except Exception:
        return list(FALLBACK_ROUTES)


class Watch(threading.Thread):
    """Samples the server once a second: its lock on the archive, and deleted -wal/-shm files it still holds open."""

    def __init__(self, pid, db):
        super().__init__(daemon=True)
        self.pid, self.db, self.stop = pid, db, threading.Event()
        self.samples = self.unlocked = self.unlocked_run = self.worst_run = 0
        self.deleted = set()

    def run(self):
        ino = os.stat(self.db).st_ino
        while not self.stop.wait(1.0):
            links = []
            try:
                for f in os.listdir("/proc/%d/fd" % self.pid):
                    try:
                        links.append(os.readlink("/proc/%d/fd/%s" % (self.pid, f)))
                    except OSError:
                        pass                    # closed since the listing
            except OSError:
                continue
            for link in links:
                if link.startswith(self.db + "-") and link.endswith("(deleted)"):
                    self.deleted.add(link[len(self.db):])
            if self.db not in links:
                self.unlocked_run = 0
                continue
            self.samples += 1
            try:
                with open("/proc/locks") as fh:
                    held = any(parts[1] == "POSIX" and parts[4] == str(self.pid) and parts[5].endswith(":%d" % ino)
                               for parts in (line.split() for line in fh) if len(parts) >= 8)
            except OSError:
                continue
            if held:
                self.unlocked_run = 0
            else:
                self.unlocked += 1
                self.unlocked_run += 1
                self.worst_run = max(self.worst_run, self.unlocked_run)


def run(root, lab_db, cycles, seconds, work=None, reports=2, check="integrity_check", keep=False, keep_going=False, out=print):
    if not sys.platform.startswith("linux"):
        out("archive_gate: Linux only")
        return 2
    root, lab_db = str(Path(root).resolve()), os.path.abspath(os.path.expanduser(lab_db))
    state_path = lab_db + ".lab.json"
    if not (os.path.exists(lab_db) and os.path.exists(state_path) and os.path.exists(os.path.join(root, "server", "serve.py"))):
        out("archive_gate: need --root with server/serve.py and --db made by tools/lab_archive.py (with its .lab.json)")
        return 2
    t_all = time.time()
    work = tempfile.mkdtemp(prefix="ocw-gate-", dir=os.path.abspath(os.path.expanduser(work)) if work else os.path.dirname(lab_db))
    db = os.path.join(work, "audit_store.db")
    out("archive_gate: release %s, lab archive %.2f GB, copying to %s" % (root, os.path.getsize(lab_db) / 2**30, work))
    shutil.copyfile(lab_db, db)
    os.chmod(db, 0o600)
    shutil.copyfile(state_path, db + ".lab.json")
    hook_dir = os.path.join(work, "hook")
    os.makedirs(hook_dir)
    Path(hook_dir, "sitecustomize.py").write_text(SITECUSTOMIZE)
    open_log = os.path.join(work, "python-opens.log")
    tool = os.path.join(root, "server", "updater", "root", "ocw_activate.py")
    paths = route_samples()
    failures, batch, last_events, total_requests, total_spills, total_queries = [], json.load(open(state_path))["batches"], None, 0, 0, 0

    def verify(label):
        t0 = time.time()
        p = subprocess.run([sys.executable, "-I", "-c", VERIFY, db, check], stdout=subprocess.PIPE, stderr=subprocess.PIPE, universal_newlines=True)
        try:
            res = json.loads(p.stdout.strip().splitlines()[-1])
        except (ValueError, IndexError):
            res = {"header_ok": False, "integrity": [p.stderr.strip()[-300:]]}
        res["seconds"] = round(time.time() - t0, 1)
        if not res["header_ok"]:
            failures.append("%s: the archive no longer starts with SQLite's header" % label)
        if res.get("integrity") != ["ok"]:
            failures.append("%s: %s says %s" % (label, check, "; ".join(res.get("integrity") or ["nothing"])[:300]))
        return res

    first = verify("before the first start")
    out("archive_gate: lab copy %s ok=%s, %s events, checked in %.0f s" % (check, not failures, first.get("events"), first["seconds"]))
    last_events = first.get("events")
    hard = []                # failures that end the run even with --keep-going (nothing left to test)
    for cycle in range(1, cycles + 1):
        if failures and (hard or not keep_going):
            break
        seen = len(failures)
        upgrade = cycle % 2 == 0
        label = "cycle %d (%s)" % (cycle, "upgrade: backup by the updater tool, then stop" if upgrade else "plain stop")
        sock = socket.socket()
        sock.bind(("127.0.0.1", 0))
        port = sock.getsockname()[1]
        sock.close()
        env = dict(os.environ, OPA_WIZARD_SKIP_DOTENV="1", OPA_AUDIT_DB_PATH=db, HOME=work, OPA_DATA_DIR=work, DEPLOYMENT_MODE="hosted",
                   NGINX_PROXY_SECRET=SECRET, PYTHONDONTWRITEBYTECODE="1", PYTHONPATH=hook_dir, OCW_GATE_DB=db, OCW_GATE_OPENLOG=open_log,
                   OCW_GATE_STACKS=os.path.join(work, "slow-start-stacks-%02d.txt" % cycle))
        server_log = open(os.path.join(work, "server-%02d.log" % cycle), "wb")
        server = subprocess.Popen([sys.executable, os.path.join(root, "server", "serve.py"), "--port", str(port), "--no-browser"],
                                  env=env, cwd=root, stdout=server_log, stderr=subprocess.STDOUT)
        base = "http://127.0.0.1:%d" % port
        jobs, stop_load, count = [], threading.Event(), [0]
        watch = None
        try:
            t0, asked_stacks = time.time(), False
            while True:
                try:
                    urllib.request.urlopen(base + "/api/version", timeout=2).read()
                    break
                except Exception:
                    if not asked_stacks and time.time() - t0 > 45 and server.poll() is None:
                        asked_stacks = True
                        server.send_signal(signal.SIGUSR2)
                    if server.poll() is not None or time.time() - t0 > START_LIMIT_S:
                        failures.append("%s: the server did not answer within %d s of its start (see %s and slow-start-stacks-*.txt beside it)" % (
                            label, START_LIMIT_S, server_log.name))
                        break
                    time.sleep(0.2)
            if len(failures) > seen:
                hard.append(1)
                break
            started_in = time.time() - t0
            watch = Watch(server.pid, db)
            watch.start()

            def reader():
                rnd = random.Random()
                while not stop_load.is_set():
                    try:
                        urllib.request.urlopen(urllib.request.Request(base + rnd.choice(paths), headers=HEADERS), timeout=30).read()
                    except Exception:
                        if server.poll() is not None:
                            return
                    count[0] += 1

            for _ in range(6):
                threading.Thread(target=reader, daemon=True).start()
            job_env = dict(os.environ, PYTHONDONTWRITEBYTECODE="1")
            notes = []
            for i, kind in enumerate(["writer"] + ["report"] * reports):
                note = os.path.join(work, "job-%s-%d.json" % (kind, i))
                notes.append((kind, note))
                extra = [str(batch), str(CHUNK), str(WRITER_PAUSE_S)] if kind == "writer" else [str(cycle * 100 + i)]
                jobs.append(subprocess.Popen([sys.executable, "-c", JOB, root, str(Path(__file__).resolve().parent), db, kind, note, db + ".lab.json"] + extra,
                                             env=job_env, stdout=subprocess.DEVNULL, stderr=open(os.path.join(work, "job-%s-%d.err" % (kind, i)), "ab")))
            deadline = time.time() + seconds
            while time.time() < deadline:
                time.sleep(1)
                if server.poll() is not None:
                    failures.append("%s: the server exited on its own with code %s" % (label, server.returncode))
                    break
                dead = [k for (k, _n), j in zip(notes, jobs) if j.poll() is not None]
                if dead:
                    failures.append("%s: a %s job failed (see job-*.err in %s)" % (label, dead[0], work))
                    break
            if len(failures) > seen:
                hard.append(1)
                break
            # ---- the stop, mid-work
            backup_note = ""
            if upgrade:
                for j in jobs:
                    j.send_signal(signal.SIGTERM)
                for j in jobs:
                    j.wait(60)
                if os.path.exists(tool):
                    for args in (["snapshot", db], ["backup", db, os.path.join(work, "backup-%02d.db" % cycle)]):
                        p = subprocess.run([sys.executable, "-I", "-B", tool, "_dbtool"] + args, stdout=subprocess.PIPE, stderr=subprocess.PIPE,
                                           universal_newlines=True, timeout=1800)
                        try:
                            res = json.loads(p.stdout.strip().splitlines()[-1])
                        except (ValueError, IndexError):
                            res = {"ok": False, "error": p.stderr.strip()[-200:]}
                        if not res.get("ok"):
                            failures.append("%s: the updater's %s failed: %s" % (label, args[0], json.dumps(res)[:300]))
                    try:
                        os.remove(os.path.join(work, "backup-%02d.db" % cycle))
                    except OSError:
                        pass
                    backup_note = ", updater snapshot and backup taken while it ran"
                time.sleep(5)       # the server keeps serving between the backup and the stop, as in a real upgrade
                server.send_signal(signal.SIGTERM)
            else:
                server.send_signal(signal.SIGTERM)
                for j in jobs:
                    j.send_signal(signal.SIGTERM)
            t_stop = time.time()
            try:
                server.wait(60)
            except subprocess.TimeoutExpired:
                failures.append("%s: the server did not stop within 60 s of SIGTERM" % label)
            for j in jobs:
                try:
                    j.wait(60)
                except subprocess.TimeoutExpired:
                    j.kill()
            stop_s = time.time() - t_stop
        finally:
            stop_load.set()
            if watch:
                watch.stop.set()
            for p in jobs + [server]:
                if p.poll() is None:
                    p.kill()
                    p.wait()
            server_log.close()
        if hard:
            break
        # ---- checks
        committed = None
        for kind, note in notes:
            try:
                data = json.load(open(note))
            except (OSError, ValueError):
                continue
            if kind == "writer":
                committed, batch = data["committed"], data["batch"]
            else:
                total_spills += data.get("sorts_spilled_to_temp_files", 0)
                total_queries += data.get("queries", 0)
        total_requests += count[0]
        if watch.worst_run >= 2:
            failures.append("%s: the server held the archive open WITHOUT SQLite's lock (%d of %d samples): another process can now remove its "
                            "write-ahead log" % (label, watch.unlocked, watch.samples))
        if watch.deleted:
            failures.append("%s: the server kept a deleted %s open: its write-ahead log was removed under it" % (label, " and ".join(sorted(watch.deleted))))
        if os.path.exists(open_log) and os.path.getsize(open_log):
            lines = sorted(set(Path(open_log).read_text().splitlines()))
            os.remove(open_log)
            failures.append("%s: the server opened the archive outside SQLite (closing such a handle drops SQLite's locks): %s" % (label, "; ".join(lines[:4])))
        res = verify(label)
        if res.get("events") is not None:
            if committed is not None and res["events"] < committed:
                failures.append("%s: committed rows were lost: the writer had committed %d events, the archive has %d" % (label, committed, res["events"]))
            if last_events is not None and res["events"] < last_events:
                failures.append("%s: the archive has fewer events (%d) than after the cycle before (%d)" % (label, res["events"], last_events))
            last_events = res["events"]
        out("archive_gate: %s: started in %.1f s, %d requests, stop took %.1f s%s, %s %s in %.0f s, %s events, %.2f GB" % (
            label, started_in, count[0], stop_s, backup_note, check, "ok" if res.get("integrity") == ["ok"] else "FAILED", res["seconds"],
            res.get("events"), os.path.getsize(db) / 2**30))
    out("archive_gate: %d requests, %d report queries (%d large sorts spilled to temporary files), %.0f s in all" % (
        total_requests, total_queries, total_spills, time.time() - t_all))
    if failures:
        for f in failures:
            out("archive_gate: FAIL  " + f)
        out("archive_gate: FAIL. Do not release. The work folder is kept: " + work)
        return 1
    if not keep:
        shutil.rmtree(work, ignore_errors=True)
    out("archive_gate: PASS")
    return 0


def main():
    parser = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    parser.add_argument("--root", default=str(REPO), help="the release to test (default: this checkout)")
    parser.add_argument("--db", default="~/ocw-lab-db/audit_store.db", help="the lab archive (tools/lab_archive.py)")
    parser.add_argument("--cycles", type=int, default=10)
    parser.add_argument("--seconds", type=int, default=75, help="load per cycle before the stop (over 60, so the per-minute self-checks run)")
    parser.add_argument("--reports", type=int, default=2, help="report processes (use 1 on a small machine)")
    parser.add_argument("--work", default=None, help="where the work copy goes (default: beside the lab archive)")
    parser.add_argument("--quick", action="store_true", help="PRAGMA quick_check instead of integrity_check")
    parser.add_argument("--keep", action="store_true", help="keep the work folder after a PASS too")
    parser.add_argument("--keep-going", action="store_true", help="run the remaining cycles after a failed check (to see what a fault leads to)")
    args = parser.parse_args()
    sys.exit(run(args.root, args.db, args.cycles, args.seconds, args.work, args.reports, "quick_check" if args.quick else "integrity_check", args.keep, args.keep_going))


if __name__ == "__main__":
    main()
