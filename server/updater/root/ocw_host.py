"""Everything the root-owned updater does to the machine, in one place.

Separating "what the upgrade does" (ocw_activate.py: a state machine) from
"how the machine is touched" (this file) lets the whole state machine run in
tests against a fake machine with injected faults, and keeps the dangerous
calls (systemctl, nginx, chown, the symlink switch, the database tool) easy to
review. Standard library only; root never imports anything from a release.

SystemHost does the real work. tests/updater_fakes.py subclasses it and
replaces `run`, `http_get`, `sleep`, `now`, `free_bytes` and `chown_tree`, so
the parsing of systemctl output etc. below is exercised by the tests too.
"""

import http.client
import hashlib
import json
import os
import re
import shutil
import stat
import sqlite3
import subprocess
import sys
import time

_UNIT_OK = re.compile(r"^[A-Za-z0-9@:._-]{1,120}$")
BACKUP_NAME_OK = re.compile(r"^[A-Za-z0-9._-]{1,200}$")


def deep_check_timeout(db):
    """Seconds the full check may run: a cold read took about 160 s per GB on the slowest disk measured, so allow about four times
    that and never under two hours."""
    try:
        gb = os.path.getsize(db) / float(1 << 30)
    except OSError:
        gb = 0.0
    return max(2 * 3600, 3600 + int(gb * 600))


class HostError(Exception):
    pass


class SystemHost:
    def __init__(self, app_uid=None, app_gid=None):
        self.app_uid, self.app_gid = app_uid, app_gid

    # --- time ---------------------------------------------------------------
    def now(self):
        return time.time()

    def storage_env(self):
        """5.69.0: what the storage check may touch (the real machine; the tests' fake host gives it an empty one)."""
        import ocw_storage
        return ocw_storage.Env(root=True)

    def sleep(self, seconds):
        time.sleep(seconds)

    # --- processes ------------------------------------------------------------
    def run(self, argv, timeout=120):
        """(returncode, combined output). Never raises for a missing program."""
        try:
            p = subprocess.run(argv, stdout=subprocess.PIPE, stderr=subprocess.STDOUT, text=True, timeout=timeout,
                               errors="replace", stdin=subprocess.DEVNULL)
            return p.returncode, p.stdout
        except FileNotFoundError:
            return 127, f"{argv[0]}: not found"
        except subprocess.TimeoutExpired:
            return 124, f"{argv[0]}: timed out after {timeout}s"

    def systemctl(self, *args, timeout=120):
        return self.run(["systemctl", *args], timeout=timeout)

    def unit_prop(self, unit, prop):
        rc, out = self.systemctl("show", "-p", prop, "--value", unit)
        return out.strip() if rc == 0 else ""

    def unit_exists(self, unit):
        return self.systemctl("cat", unit)[0] == 0

    def unit_enabled(self, unit):
        return self.systemctl("is-enabled", "--quiet", unit)[0] == 0

    def unit_active(self, unit):
        return self.systemctl("is-active", "--quiet", unit)[0] == 0

    def restart(self, unit):
        rc, out = self.systemctl("restart", unit, timeout=180)
        return rc == 0, out

    def start(self, unit, timeout=3600):
        rc, out = self.systemctl("start", unit, timeout=timeout)
        return rc == 0, out

    def analyze_verify(self, paths):
        """(rc, output) of `systemd-analyze verify` on unit files; rc 127 when systemd-analyze is not there."""
        return self.run(["systemd-analyze", "verify", "--man=no", *paths], timeout=60)

    def try_restart(self, unit):
        """Restart a unit only if it is running (a changed .path or .timer picks its new definition up; a service is never restarted this way)."""
        rc, out = self.systemctl("try-restart", unit, timeout=60)
        return rc == 0

    def stop(self, unit):
        rc, out = self.systemctl("stop", unit, timeout=180)
        return rc == 0, out

    def extra_gate_units(self):
        rc, out = self.systemctl("list-unit-files", "opa-auth-gate-*.service", "--no-legend")
        units = []
        for line in out.splitlines() if rc == 0 else []:
            name = line.split()[0] if line.split() else ""
            if name.endswith(".service"):
                name = name[:-len(".service")]
                if _UNIT_OK.match(name) and self.unit_enabled(name):
                    units.append(name)
        return units

    def gate_port(self, unit):
        out = self.unit_prop(unit, "ExecStart")
        m = re.search(r"--port[ =](\d+)", out)
        return int(m.group(1)) if m else 8767

    def journal(self, unit_pattern, lines=500, since=None):
        argv = ["journalctl", "-u", unit_pattern, "-n", str(lines), "--no-pager", "-o", "cat"]
        if since:
            argv += ["--since", since]
        rc, out = self.run(argv, timeout=60)
        return out

    def status_text(self, unit):
        return self.systemctl("status", unit, "--no-pager", "-l")[1]

    def daemon_reload(self):
        return self.systemctl("daemon-reload")[0] == 0

    def open_file_limit(self, unit):
        """The open-file limit the running service really has (its /proc limits), else the configured LimitNOFILE, else ''."""
        pid = self.unit_prop(unit, "MainPID")
        if pid.isdigit() and int(pid) > 0:
            try:
                with open(f"/proc/{int(pid)}/limits", encoding="ascii", errors="replace") as fh:
                    for line in fh:
                        if line.startswith("Max open files"):
                            return line.split()[3]
            except OSError:
                pass
        return self.unit_prop(unit, "LimitNOFILE")

    def nginx_test(self):
        return self.run(["nginx", "-t"], timeout=60)

    def nginx_reload(self):
        return self.systemctl("reload", "nginx")[0] == 0

    # --- HTTP on loopback ---------------------------------------------------------
    def http_get(self, port, path, headers=None, timeout=3):
        """(status | None, body text). Only ever 127.0.0.1."""
        try:
            conn = http.client.HTTPConnection("127.0.0.1", int(port), timeout=timeout)
            conn.request("GET", path, headers=headers or {})
            resp = conn.getresponse()
            body = resp.read(65536).decode("utf-8", "replace")
            conn.close()
            return resp.status, body
        except (OSError, http.client.HTTPException, ValueError):
            return None, ""

    # --- files ---------------------------------------------------------------------
    def free_bytes(self, path):
        return shutil.disk_usage(path).free

    def chown_tree(self, root, uid=0, gid=0):
        """Make a release tree immutable for everyone but root: owner uid:gid, setuid/setgid and group/other write bits
        cleared, on every entry. The top directory is locked FIRST, and every entry is handled through a descriptor opened
        without following links (never by path), so a concurrent change by the account that built the tree cannot redirect a
        chown or chmod. A hard-linked file, or anything that is not a plain file, directory or link, refuses the tree."""
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        top = os.open(root, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | nofollow)
        try:
            self._lock_dir(top, uid, gid, "")
        finally:
            os.close(top)

    @staticmethod
    def _clean_mode(mode):
        return (mode & 0o777) & ~0o022

    def _lock_dir(self, dirfd, uid, gid, rel):
        nofollow = getattr(os, "O_NOFOLLOW", 0)
        st = os.fstat(dirfd)
        os.fchown(dirfd, uid, gid)
        os.fchmod(dirfd, self._clean_mode(st.st_mode))
        for name in os.listdir(dirfd):
            where = f"{rel}/{name}".lstrip("/")
            lst = os.stat(name, dir_fd=dirfd, follow_symlinks=False)
            if stat.S_ISLNK(lst.st_mode):
                os.chown(name, uid, gid, dir_fd=dirfd, follow_symlinks=False)
            elif stat.S_ISDIR(lst.st_mode):
                sub = os.open(name, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | nofollow, dir_fd=dirfd)
                try:
                    self._lock_dir(sub, uid, gid, where)
                finally:
                    os.close(sub)
            elif stat.S_ISREG(lst.st_mode):
                fd = os.open(name, os.O_RDONLY | nofollow | getattr(os, "O_NONBLOCK", 0), dir_fd=dirfd)
                try:
                    fst = os.fstat(fd)
                    if not stat.S_ISREG(fst.st_mode) or (fst.st_ino, fst.st_dev) != (lst.st_ino, lst.st_dev):
                        raise HostError(f"{where} changed while it was being locked")
                    if fst.st_nlink > 1:
                        raise HostError(f"{where} has more than one hard link")
                    os.fchown(fd, uid, gid)
                    os.fchmod(fd, self._clean_mode(fst.st_mode))
                finally:
                    os.close(fd)
            else:
                raise HostError(f"{where} is not a plain file, directory or link")

    def switch_symlink(self, link, target):
        """Atomic: build a temporary symlink beside it and rename over it."""
        tmp = f"{link}.tmp-{os.getpid()}"
        try:
            os.unlink(tmp)
        except FileNotFoundError:
            pass
        os.symlink(target, tmp)
        os.replace(tmp, link)
        fd = os.open(os.path.dirname(link), os.O_RDONLY)
        try:
            os.fsync(fd)
        finally:
            os.close(fd)

    # --- the database tool runs as the application user ------------------------------
    def archive_check(self, db, timeout=600):
        """The check after the application stopped: the archive through SQLite (as the application account), never a raw open of
        the file. Returns {"verdict": "ok"|"damaged"|"not_checked", "detail", "seconds"}. A tool that cannot run, or runs out of
        time, is "not_checked": the caller never claims anything then."""
        t0 = time.time()
        try:
            res = self.db_tool(["archive_check", db], timeout=timeout)
        except HostError as exc:
            return {"verdict": "not_checked", "detail": str(exc)[:200], "seconds": round(time.time() - t0, 1)}
        if res.get("verdict") not in ("ok", "damaged", "not_checked"):
            return {"verdict": "not_checked", "detail": str(res.get("error") or "the check gave no answer")[:200], "seconds": round(time.time() - t0, 1)}
        res.setdefault("seconds", round(time.time() - t0, 1))
        return res

    def deep_check(self, db, should_stop=lambda: False, timeout=None):
        """The tier-2 full check as a child at the lowest CPU and I/O priority, as the application account; it is killed at once
        when `should_stop()` turns true (a request arrived). Returns the tool's dict, or {"verdict": "postponed"} / "not_checked"."""
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ocw_activate.py")
        argv = [sys.executable, "-I", "-B", script, "_dbtool", "archive_check_full", db]
        for prefix in (["ionice", "-c", "3"], ["nice", "-n", "19"]):
            if shutil.which(prefix[0]):
                argv = prefix + argv
        kwargs = {}
        if hasattr(os, "geteuid") and os.geteuid() == 0 and self.app_uid is not None:
            kwargs = {"user": self.app_uid, "group": self.app_gid, "extra_groups": []}
        if timeout is None:
            timeout = deep_check_timeout(db)
        t0 = time.time()
        try:
            p = subprocess.Popen(argv, stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, stdin=subprocess.DEVNULL, **kwargs)
        except OSError as exc:
            return {"verdict": "not_checked", "detail": str(exc)[:200], "seconds": 0}
        while True:
            try:
                out, err = p.communicate(timeout=2)
                break
            except subprocess.TimeoutExpired:
                if should_stop():
                    p.kill()
                    p.communicate()
                    return {"verdict": "postponed", "detail": "a request arrived", "seconds": round(time.time() - t0, 1)}
                if time.time() - t0 > timeout:
                    p.kill()
                    p.communicate()
                    return {"verdict": "not_checked", "detail": "the full check ran out of time", "seconds": round(time.time() - t0, 1)}
        try:
            res = json.loads(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            res = {"verdict": "not_checked", "detail": (err or out).strip()[:200]}
        res["seconds"] = round(time.time() - t0, 1)
        return res

    def db_tool(self, args, timeout=3600):
        """Runs `ocw_activate.py _dbtool ...` as the application user (never as
        root: a root SQLite connection could leave root-owned -wal/-shm files
        the application cannot open). Returns the parsed JSON it prints."""
        script = os.path.join(os.path.dirname(os.path.abspath(__file__)), "ocw_activate.py")  # run with -B: no .pyc written
        kwargs = {}
        if hasattr(os, "geteuid") and os.geteuid() == 0 and self.app_uid is not None:
            kwargs = {"user": self.app_uid, "group": self.app_gid, "extra_groups": []}
        try:
            p = subprocess.run([sys.executable, "-I", "-B", script, "_dbtool", *args], stdout=subprocess.PIPE,
                               stderr=subprocess.PIPE, text=True, timeout=timeout, stdin=subprocess.DEVNULL, **kwargs)
        except (OSError, subprocess.TimeoutExpired) as exc:
            raise HostError(f"database tool failed to run: {exc}")
        try:
            return json.loads(p.stdout.strip().splitlines()[-1]) if p.stdout.strip() else {"ok": False, "error": p.stderr.strip()[:300]}
        except ValueError:
            return {"ok": False, "error": (p.stderr or p.stdout).strip()[:300]}


# --- the database tool itself (runs in the child process above) --------------------------


def dbtool_main(argv):
    """_dbtool snapshot <db> [since [heads-json]] | backup <db> <dst> | quick <db> | restore <src> <db>.
    Prints one JSON line. Runs as the application user."""
    cmd = argv[0]
    try:
        if cmd == "snapshot":
            heads = None
            if len(argv) > 3 and argv[3]:
                try:
                    heads = json.loads(argv[3])
                except ValueError:
                    heads = None
            print(json.dumps(snapshot(argv[1], argv[2] if len(argv) > 2 else None, heads)))
        elif cmd == "backup":
            print(json.dumps(backup(argv[1], argv[2], argv[3] if len(argv) > 3 and argv[3] else None)))
        elif cmd == "archive_check":
            print(json.dumps(archive_check(argv[1])))
        elif cmd == "archive_check_full":
            print(json.dumps(archive_check_full(argv[1])))
        elif cmd == "backfill_pending":
            print(json.dumps(backfill_pending(argv[1])))
        elif cmd == "restore":
            print(json.dumps(restore_copy(argv[1], argv[2], argv[3] if len(argv) > 3 and argv[3] else None)))
        else:
            print(json.dumps({"ok": False, "error": "unknown command"}))
            return 2
    except Exception as exc:  # noqa: BLE001
        print(json.dumps({"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:200]}", "enospc": getattr(exc, "errno", None) == 28}))
        return 1
    return 0


def _ro(db):
    # Runs as the application user, so a normal connection is safe (it creates at most the -wal/-shm
    # files the application itself would); a mode=ro connection cannot open a WAL database
    # whose -shm does not exist yet. Only ever called for a database that exists.
    return sqlite3.connect(db, timeout=30)


_DAMAGED_WORDS = ("not a database", "malformed", "corrupt", "disk image")


def _open_ro(db):
    """(connection, error). `mode=ro` first; a WAL archive without its -shm cannot be opened that way, so the fallback is a normal
    connection as the application account (the same open the application itself does)."""
    last = ""
    for uri in (f"file:{db}?mode=ro", None):
        try:
            conn = sqlite3.connect(uri, uri=True, timeout=30) if uri else sqlite3.connect(db, timeout=30)
            conn.execute("PRAGMA schema_version").fetchone()   # the first page is read here: a file that is not a database fails now
            return conn, ""
        except sqlite3.Error as exc:
            last = str(exc)
            if uri and "unable to open" in last.lower():
                continue
            break
    return None, last


def _verdict_of(message):
    return "damaged" if any(w in message.lower() for w in _DAMAGED_WORDS) else "not_checked"


def archive_check(db, max_objects=2000):
    """TIER 1, between the stop and the start (5.60.0): seconds, even on a multi-gigabyte archive. ONLY through SQLite, read-only:
    never os.open() the archive (closing a raw descriptor drops SQLite's POSIX locks held by the same process, which is what
    damaged an archive on 2026-12-03). It checks: the file header (SQLite refuses a file whose first page is not a database
    header), the page size and page count against the file's size, the free-page count, that sqlite_master reads, and that the
    root page of every table and index reads. A page deep inside a big table is NOT read here: that is the full check (tier 2),
    run after the start. Returns one JSON-able dict with `verdict` ok | damaged | not_checked."""
    if not os.path.exists(db):
        return {"ok": True, "exists": False, "verdict": "ok", "tier": 1, "detail": "there is no archive file yet"}
    conn, err = _open_ro(db)
    if conn is None:
        return {"ok": False, "exists": True, "verdict": _verdict_of(err), "tier": 1, "detail": err[:300]}
    try:
        size = os.path.getsize(db)
        page_size = conn.execute("PRAGMA page_size").fetchone()[0]
        page_count = conn.execute("PRAGMA page_count").fetchone()[0]
        free = conn.execute("PRAGMA freelist_count").fetchone()[0]
        if page_size < 512 or page_size & (page_size - 1):
            return {"ok": False, "exists": True, "verdict": "damaged", "tier": 1, "detail": f"the page size {page_size} is not valid"}
        if page_count * page_size > size and not os.path.exists(db + "-wal"):
            return {"ok": False, "exists": True, "verdict": "damaged", "tier": 1,
                    "detail": f"the header says {page_count} pages of {page_size} bytes but the file holds {size // page_size}"}
        if free < 0 or free > page_count:
            return {"ok": False, "exists": True, "verdict": "damaged", "tier": 1, "detail": f"the free-page count {free} is not valid"}
        objs = conn.execute("SELECT type, name, tbl_name FROM sqlite_master WHERE type IN ('table','index') AND rootpage > 0").fetchall()
        read = 0
        for typ, name, tbl in objs[:max_objects]:
            qn, qt = '"%s"' % str(name).replace('"', '""'), '"%s"' % str(tbl).replace('"', '""')
            try:
                if typ == "table":
                    conn.execute(f"SELECT 1 FROM {qn} NOT INDEXED LIMIT 1").fetchall()
                else:
                    conn.execute(f"SELECT 1 FROM {qt} INDEXED BY {qn} LIMIT 1").fetchall()
                read += 1
            except sqlite3.OperationalError as exc:
                if "no query solution" in str(exc) or "virtual" in str(exc).lower():
                    continue   # a partial or expression index the planner cannot scan alone: its table was read
                raise
        return {"ok": True, "exists": True, "verdict": "ok", "tier": 1, "size": size, "pages": page_count, "root_pages_read": read,
                "detail": f"header, page size, page count, free pages, schema and {read} root pages read"}
    except sqlite3.Error as exc:
        return {"ok": False, "exists": True, "verdict": _verdict_of(str(exc)), "tier": 1, "detail": str(exc)[:300]}
    finally:
        conn.close()


def backfill_pending(db):
    """Whether the one-time scan that fills the event correlation columns (a new version runs it at its first start) is still to do:
    read through SQLite, read-only. A table that is not there yet means the migration has not run: pending."""
    if not os.path.exists(db):
        return {"ok": True, "pending": False}
    conn, err = _open_ro(db)
    if conn is None:
        return {"ok": False, "pending": None, "detail": err[:200]}
    try:
        try:
            row = conn.execute("SELECT 1 FROM backfill_markers WHERE name = 'event_correlation_columns'").fetchone()
        except sqlite3.OperationalError:
            return {"ok": True, "pending": True}
        return {"ok": True, "pending": row is None}
    except sqlite3.Error as exc:
        return {"ok": False, "pending": None, "detail": str(exc)[:200]}
    finally:
        conn.close()


def archive_check_full(db):
    """TIER 2, after the start, in the background at low priority: the full PRAGMA quick_check. Minutes on a large archive."""
    if not os.path.exists(db):
        return {"ok": True, "verdict": "ok", "tier": 2, "detail": "there is no archive file"}
    conn, err = _open_ro(db)
    if conn is None:
        return {"ok": False, "verdict": _verdict_of(err), "tier": 2, "detail": err[:300]}
    try:
        rows = [str(r[0]) for r in conn.execute("PRAGMA quick_check").fetchmany(5)]
        if rows == ["ok"]:
            return {"ok": True, "verdict": "ok", "tier": 2, "detail": "quick_check ok"}
        return {"ok": False, "verdict": "damaged", "tier": 2, "detail": ("quick_check: " + "; ".join(rows))[:300]}
    except sqlite3.Error as exc:
        return {"ok": False, "verdict": _verdict_of(str(exc)), "tier": 2, "detail": str(exc)[:300]}
    finally:
        conn.close()


def _second(stamp):
    """A timestamp cut to whole seconds ("2026-12-11T16:57:03.000Z" and "2026-12-11T16:57:03Z" both give "2026-12-11T16:57:03"),
    so the two formats compare as the same moment."""
    return str(stamp or "").strip().rstrip("Z").split(".")[0]


_SINCE_OK = re.compile(r"^\d{4}-\d\d-\d\dT\d\d:\d\d:\d\dZ$")


def manifest_entry_hash(prev_hash, environment_id, source, since, until, row_count, created_at, batch_hash, content_hash):
    """The chain link the application computes (audit_store._manifest_entry_hash), copied here because root code never imports the
    application. tests/test_updater_state_machine.py proves the two give the same hash; change both together or that test fails."""
    parts = [prev_hash or "", environment_id, source, since or "", until or "", str(row_count), created_at, batch_hash, content_hash]
    return hashlib.sha256("\n".join(parts).encode("utf-8")).hexdigest()


def recovery_explained(conn, recorded_heads, since):
    """For each environment whose chain head moved since `recorded_heads` (the heads before the upgrade): True when the move is
    only the new version sealing older events at its first start, else False. That is the case when every manifest added after
    the recorded head is a "sync_recovery" row created at or after `since`, the rows link in an unbroken line starting at the
    recorded head, each row's stored link hash is what its own fields hash to (so a row whose fields were edited is refused), no
    event it seals was already sealed before the recorded head, and the current head is the last of them. Anything else (a lost
    head, a broken link, another source, a row older than `since`, a head not at the end, a recorded head that more than one row
    carries) is False. `since` must be an exact UTC time (YYYY-MM-DDTHH:MM:SSZ), else nothing is explained. Read-only.
    Environments whose head did not move are left out."""
    out = {}
    if not isinstance(recorded_heads, dict) or not isinstance(since, str) or not _SINCE_OK.match(since):
        return out
    start = _second(since)
    try:
        current = {str(r[0]): str(r[1]) for r in conn.execute("SELECT environment_id, head_hash FROM chain_heads")}
    except sqlite3.OperationalError:
        return out
    for env, recorded in recorded_heads.items():
        env, recorded = str(env), str(recorded)
        if env not in current or current[env] == recorded:
            continue
        ok = False
        try:
            found = conn.execute("SELECT id FROM ingestion_manifests WHERE environment_id = ? AND COALESCE(entry_hash, batch_hash) = ? LIMIT 2",
                                 (env, recorded)).fetchall()
            if len(found) == 1:         # the recorded head must name exactly one row, or the walk could start in the wrong place
                first = found[0][0]
                rows = conn.execute("SELECT source, since, until, row_count, batch_hash, prev_manifest_hash, created_at, content_hash, entry_hash "
                                    "FROM ingestion_manifests WHERE environment_id = ? AND id > ? ORDER BY id LIMIT 10000", (env, first)).fetchall()
                link = recorded
                ok = bool(rows) and len(rows) < 10000
                for source, since_, until, count, batch, prev, created, content, entry in rows:
                    if (source != "sync_recovery" or not entry or not content or prev != link or _second(created) < start
                            or manifest_entry_hash(prev, env, source, since_, until, count, created, batch, content) != entry):
                        ok = False
                        break
                    link = entry
                ok = ok and link == current[env]
                if ok:                  # a recovery seals events no manifest names yet: none may already be sealed at or before the recorded head
                    again = conn.execute("SELECT 1 FROM manifest_entries n JOIN manifest_entries o ON o.environment_id = n.environment_id "
                                         "AND o.uuid = n.uuid AND o.manifest_id <= ? WHERE n.environment_id = ? AND n.manifest_id > ? LIMIT 1",
                                         (first, env, first)).fetchone()
                    ok = again is None
        except sqlite3.Error:
            ok = False
        out[env] = ok
    return out


def snapshot(db, since=None, recorded_heads=None):
    """Read-only facts about the archive: schema version, quick_check, audit
    chain heads, whether a sync is running. A missing database is not an error
    (a fresh install): schema 0 and no heads. With `since` and the heads recorded
    before the upgrade it also reports `recovery_only` (see recovery_explained)."""
    if not os.path.exists(db):
        return {"ok": True, "exists": False, "schema_version": 0, "quick_check": "ok", "chain_heads": {}, "sync_running": False,
                "size": 0}
    conn = _ro(db)
    try:
        out = {"ok": True, "exists": True, "size": os.path.getsize(db)}
        try:
            out["schema_version"] = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0] or 0
        except sqlite3.OperationalError:
            out["schema_version"] = 0
        out["quick_check"] = conn.execute("PRAGMA quick_check").fetchone()[0]
        try:
            out["chain_heads"] = {str(r[0]): str(r[1]) for r in conn.execute("SELECT environment_id, head_hash FROM chain_heads")}
        except sqlite3.OperationalError:
            out["chain_heads"] = {}
        running = False
        try:
            cutoff = time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(time.time() - 1800))
            running = conn.execute("SELECT COUNT(*) FROM sync_state WHERE last_sync_status = 'running' "
                                   "AND COALESCE(last_sync_attempt_at, last_synced_at, '') > ?", (cutoff,)).fetchone()[0] > 0
        except sqlite3.OperationalError:
            try:
                running = conn.execute("SELECT COUNT(*) FROM sync_state WHERE last_sync_status = 'running'").fetchone()[0] > 0
            except sqlite3.OperationalError:
                running = False
        out["sync_running"] = running
        out["env_names"] = environment_names(conn, db)
        out["sync_after"] = False
        if since:
            try:
                out["sync_after"] = conn.execute("SELECT COUNT(*) FROM sync_state WHERE COALESCE(last_sync_attempt_at, last_synced_at, '') > ?",
                                                 (since.replace("Z", ""),)).fetchone()[0] > 0
            except sqlite3.OperationalError:
                pass
        out["recovery_only"] = recovery_explained(conn, recorded_heads, since)
        return out
    finally:
        conn.close()


def environment_names(conn, db):
    """Distinct tenant / environment names and hosts the application knows (so a support bundle can hide them)."""
    names = set()
    try:
        for row in conn.execute("SELECT display_name, team_name, base_domain, okta_url FROM app_environments"):
            names.update(v for v in row if isinstance(v, str))
    except sqlite3.Error:
        pass
    try:  # the legacy environments file next to the archive: opened as the application account, plain files only
        import stat as _stat
        path = os.path.join(os.path.dirname(os.path.abspath(db)), "environments.json")
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        with os.fdopen(fd, "rb") as fh:
            if _stat.S_ISREG(os.fstat(fh.fileno()).st_mode):
                def walk(o, depth=0):
                    if depth > 5:
                        return
                    if isinstance(o, dict):
                        for k, v in o.items():
                            if k in ("display_name", "name", "team_name", "base_domain", "okta_url", "org_url") and isinstance(v, str):
                                names.add(v)
                            else:
                                walk(v, depth + 1)
                    elif isinstance(o, list):
                        for v in o[:500]:
                            walk(v, depth + 1)
                walk(json.loads(fh.read(4 << 20).decode("utf-8")))
    except (OSError, ValueError):
        pass
    return sorted(n for n in names if 3 <= len(n) <= 200)[:500]


def _write_progress(path, doc):
    """Tiny JSON file the updater polls for a long step's progress. Written next to the work files, atomically; never raises."""
    try:
        tmp = path + ".tmp"
        with open(tmp, "w", encoding="utf-8") as fh:
            fh.write(json.dumps(doc))
        os.replace(tmp, path)
    except OSError:
        pass


def backup(db, dst, progress_path=None):
    """SQLite online backup of `db` into the new file `dst` (SQLite's backup
    API copes with a database that is being written to), then integrity_check
    of the copy. The copy is written owner-only. The backup runs in steps of a few thousand pages, without sleeping between them, and
    writes how far it is (at most once a second) to `progress_path` when one is given."""
    if not os.path.exists(db):
        return {"ok": True, "exists": False}
    old = os.umask(0o077)
    try:
        src = sqlite3.connect(db, timeout=60)
        out = sqlite3.connect(dst)
        try:
            page_size = src.execute("PRAGMA page_size").fetchone()[0]
            last = [0.0]

            def step(_status, remaining, total):
                now = time.time()
                if progress_path and (now - last[0] >= 1.0 or remaining == 0):
                    last[0] = now
                    _write_progress(progress_path, {"phase": "backup", "done": (total - remaining) * page_size, "total": total * page_size, "at": now})
            src.backup(out, pages=4096, progress=step, sleep=0)
            check = out.execute("PRAGMA integrity_check").fetchone()[0]
        finally:
            out.close()
            src.close()
    finally:
        os.umask(old)
    # The copy must be ONE self-contained file: only the main file is kept and checksummed, so nothing of it may live in a
    # write-ahead log beside it. Closing the last connection folds the log in and removes it; if a log with content is still
    # there, the copy is not complete and is refused. Empty leftovers are removed.
    pending = _side_files_pending(dst)
    if pending:
        return {"ok": False, "exists": True, "integrity_check": "the copy is not self-contained: " + pending, "size": os.path.getsize(dst)}
    return {"ok": check == "ok", "exists": True, "integrity_check": check, "size": os.path.getsize(dst)}


def _side_files_pending(path):
    """"" when `path` stands alone. A non-empty `-wal` beside it means part of the database is not in the main file: says so and leaves
    it. An empty `-wal` and any `-shm` (an index, no data) are removed."""
    wal = path + "-wal"
    try:
        if os.path.lexists(wal) and (os.path.islink(wal) or os.path.getsize(wal) > 0):
            return "a write-ahead log with content was left beside it"
    except OSError as exc:
        return "its write-ahead log could not be examined (%s)" % (exc.strerror or "error")
    for ext in ("-wal", "-shm"):
        try:
            os.unlink(path + ext)
        except OSError:
            pass
    return ""


COPY_CHUNK = 8 << 20


def _sha_of(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:       # a plain file we just wrote (never the live archive), read in large blocks
        while True:
            blk = fh.read(COPY_CHUNK)
            if not blk:
                break
            h.update(blk)
    return h.hexdigest()


def restore_copy(src, dst, expect_sha=None):
    """Copy a backup file to a NEW file beside the live database (the caller renames it into place), in large blocks with one
    fsync at the end. Verified before it is returned:
      * with `expect_sha` (the checksum recorded when the backup was made and integrity-checked): the copy's checksum must equal it,
        then the seconds-long archive check (header, schema, root pages). The backup's full integrity check was done once, when it
        was made; a matching checksum proves this file is that file. This is what keeps a 3 GB restore to minutes of copying.
      * without it (an older backup): the full integrity_check, as before."""
    shutil.copyfile(src, dst)             # the kernel's own copy (copy_file_range / sendfile): no pass through Python
    fd = os.open(dst, os.O_RDONLY)
    try:
        os.fsync(fd)                      # one flush, after the whole copy
    finally:
        os.close(fd)
    os.chmod(dst, 0o600)
    size = os.path.getsize(dst)
    if expect_sha:
        read_back = _sha_of(dst)        # one pass over the COPY: proves every byte of it is the byte that was checked when the backup was made
        if read_back != expect_sha:
            return {"ok": False, "integrity_check": "the copy's checksum does not match the backup's recorded checksum", "size": size}
        res = archive_check(dst)
        for ext in ("-wal", "-shm"):      # a normal open of a WAL-mode copy can leave these beside it
            try:
                os.unlink(dst + ext)
            except OSError:
                pass
        return {"ok": res.get("verdict") == "ok", "integrity_check": ("checksum matched the backup's recorded checksum; " + str(res.get("detail")))
                if res.get("verdict") == "ok" else str(res.get("detail")), "size": size, "sha256": expect_sha, "verified": "checksum"}
    conn = sqlite3.connect(f"file:{dst}?immutable=1", uri=True)
    try:
        check = conn.execute("PRAGMA integrity_check").fetchone()[0]
    finally:
        conn.close()
    return {"ok": check == "ok", "integrity_check": check, "size": size, "verified": "integrity_check"}
