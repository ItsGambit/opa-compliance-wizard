"""5.59.0 (drill follow-up): the diagnostics file when the server will not start.

The Download diagnostics button needs a running server, which is exactly what an administrator does not have when the archive is
damaged or the folder is not writable. This command builds a file for support from what is on disk, with the app stopped:

    python3 server/diagnostics_offline.py [--data-dir /var/lib/opa-compliance-wizard] [--out ocw-diagnostics.tar.gz]

It reads the data folder's own small files (the run marker and history, the self-check state, the tail of the log, the activity
timeline), checks the archive database WITHOUT changing it (file present, sizes, mode, whether the service account owns it, whether the
folder is writable, the disk, and a read-only quick check of the main file) and says in plain words which of the known causes it looks
like. Everything is redacted with the same redactor as the in-app file before it is packed. Nothing is changed or uploaded; the archive is
opened read-only and never copied. Run it as the service account (or as root, which only matters for reading files that account owns).
"""
import argparse
import glob
import gzip
import importlib.util
import json
import os
import platform
import re
import sqlite3
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
sys.path.insert(0, _ROOT)

LOG_LINES = 2000
ACTIVITY_LINES = 300
_QUOTED = re.compile(r"'[^'\n]{1,300}'|\"[^\"\n]{1,300}\"")


def _load(name, path):
    spec = importlib.util.spec_from_file_location(name, path)
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


def _version():
    try:
        with open(os.path.join(_ROOT, "create_secret_folders.py"), encoding="utf-8") as fh:
            m = re.search(r'^SCRIPT_VERSION = "([^"]+)"', fh.read(), re.M)
        return m.group(1) if m else "unknown"
    except OSError:
        return "unknown"


def default_data_dir():
    override = os.environ.get("OPA_DATA_DIR")
    return override if override and os.path.isabs(override) else _ROOT


def _read_json(path, default=None):
    try:
        with open(path, encoding="utf-8") as fh:
            return json.load(fh)
    except (OSError, ValueError):
        return default


def _tail_lines(path, n):
    try:
        opener = gzip.open if path.endswith(".gz") else open
        with opener(path, "rt", encoding="utf-8", errors="replace") as fh:
            lines = fh.read().splitlines()
        return lines[-n:]
    except (OSError, EOFError):
        return []


def _log_lines(logs_dir, n, warn_only):
    """The newest `n` lines of the application log across the live file and the newest rotated files; WARN and above when asked."""
    files = [os.path.join(logs_dir, "app.jsonl")] + sorted(glob.glob(os.path.join(logs_dir, "app-*.jsonl.gz")), reverse=True)[:3]
    out = []
    for path in files:
        out = _tail_lines(path, n) + out
        if len(out) >= n:
            break
    if warn_only:
        keep = []
        for line in out:
            try:
                rec = json.loads(line)
            except ValueError:
                continue
            if isinstance(rec, dict) and str(rec.get("level", "")).upper() in ("WARN", "WARNING", "ERROR", "CRITICAL"):
                keep.append(line)
        out = keep
    return out[-n:]


def _scrub_line(line):
    try:
        rec = json.loads(line)
    except ValueError:
        return None
    if isinstance(rec, dict) and isinstance(rec.get("msg"), str):
        rec["msg"] = _QUOTED.sub("'[name]'", rec["msg"])
        return json.dumps(rec)
    return line


def archive_report(db_path):
    """Facts about the archive file, gathered with stat/access calls and one read-only quick check. Never changes anything."""
    info = {"file_name": os.path.basename(db_path)}
    for suffix in ("", "-wal", "-shm"):
        key = "size_bytes" + suffix.replace("-", "_")
        try:
            info[key] = os.path.getsize(db_path + suffix)
        except OSError:
            info[key] = None
    info["present"] = info["size_bytes"] is not None
    folder = os.path.dirname(db_path) or "."
    info["folder_exists"] = os.path.isdir(folder)
    try:
        st = os.stat(db_path)
        info["file_mode"] = "%04o" % (st.st_mode & 0o7777)
        if hasattr(os, "geteuid"):
            info["file_owner_is_this_account"] = (st.st_uid == os.geteuid())
        info["readable_and_writable_by_this_account"] = os.access(db_path, os.R_OK | os.W_OK)
    except OSError:
        pass
    info["folder_writable_by_this_account"] = os.access(folder, os.W_OK | os.X_OK) if info["folder_exists"] else False
    try:
        sv = os.statvfs(folder)
        info["free_disk_mb"] = round(sv.f_bavail * sv.f_frsize / (1024 * 1024))
        info["volume_read_only"] = bool(sv.f_flag & getattr(os, "ST_RDONLY", 1))
    except (OSError, AttributeError):
        pass
    if info["present"]:
        try:
            conn = sqlite3.connect("file:%s?mode=ro&immutable=1" % db_path.replace("?", "%3f").replace("#", "%23"), uri=True, timeout=2)
            try:
                row = conn.execute("PRAGMA quick_check(1)").fetchone()
                info["quick_check"] = (row[0] if row else "no answer")[:200]
            finally:
                conn.close()
        except sqlite3.Error as exc:
            info["quick_check"] = "could not run: " + type(exc).__name__
            if isinstance(exc, sqlite3.DatabaseError) and not isinstance(exc, sqlite3.OperationalError):
                info["quick_check_says_damaged"] = True   # "file is not a database" / "malformed": SQLite read the file and rejected it
    try:
        from server import obs_dbcause
        cause, facts = obs_dbcause.diagnose(db_path)
        info["looks_like"] = cause
        info["looks_like_text"] = obs_dbcause.sentence(cause) + " " + obs_dbcause.what_to_do(cause)
        if info.get("quick_check_says_damaged") or (info.get("quick_check") and info["quick_check"] != "ok"
                                                    and not str(info["quick_check"]).startswith("could not run")):
            info["looks_like"] = "corrupt"
            info["looks_like_text"] = obs_dbcause.sentence("corrupt") + " " + obs_dbcause.what_to_do("corrupt")
    except Exception as exc:  # pragma: no cover
        info["looks_like"] = "could not be worked out (%s)" % type(exc).__name__
    return info


def build_offline(data_dir=None, now=None, db_path=None):
    """Returns {"name", "data", "manifest", "files"} like diagnostics.build."""
    now = now or time.time()
    data_dir = os.path.abspath(data_dir or default_data_dir())
    logs_dir = os.path.join(data_dir, "logs")
    db_path = db_path or os.environ.get("OPA_AUDIT_DB_PATH") or os.path.join(data_dir, "audit_store.db")
    root_dir = os.path.join(_HERE, "updater", "root")
    if root_dir not in sys.path:
        sys.path.insert(0, root_dir)   # ocw_bundle imports the shared redactor (ocw_scrub) by its plain name
    bundle = _load("ocw_bundle_offline", os.path.join(root_dir, "ocw_bundle.py"))
    roots = [(_ROOT, "<install>"), (data_dir, "<data>")]
    secrets = [v for k, v in os.environ.items() if k.upper().endswith(("SECRET", "TOKEN", "PASSWORD", "KEY")) and v]
    red = bundle.Redactor(secret_values=secrets, path_roots=roots)
    raw, manifest = {}, []

    def part(name, what, fn, as_json=True):
        try:
            value = fn()
            raw[name] = json.dumps(value, indent=2, sort_keys=True, default=str) if as_json else str(value)
            manifest.append("%s: %s" % (name, what))
        except Exception as exc:
            manifest.append("%s: COULD NOT BE COLLECTED (%s): %s" % (name, type(exc).__name__, what))

    part("versions.json", "app, Python and system versions (the server is not running)", lambda: {
        "app_version": _version(), "python": sys.version.split()[0], "system": platform.system(), "system_release": platform.release(),
        "machine": platform.machine(), "collected_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now)), "server_running": "not checked",
        "sqlite": sqlite3.sqlite_version})
    part("archive.json", "the archive database checked without changing it: present, sizes, mode, owner, folder, disk, quick check and what it looks like",
         lambda: archive_report(db_path))
    part("run.json", "the run marker: when the last run started, its last readings and the jobs it was running", lambda: _read_json(os.path.join(logs_dir, "run.json"), {}))
    part("run-history.json", "the last starts and how each previous run ended", lambda: [json.loads(l) for l in _tail_lines(os.path.join(logs_dir, "run-history.jsonl"), 50) if l.strip().startswith("{")])
    part("selfcheck.json", "the self-check state saved by the last run", lambda: _read_json(os.path.join(logs_dir, "selfcheck.json"), {}))
    part("config.json", "configuration summary: names of settings, never values of secrets", lambda: {
        "settings_present": sorted(k for k in os.environ if k.startswith(("OPA_", "NGINX_", "INTERNAL_", "EXTRA_", "DEPLOYMENT_"))),
        "data_folder_exists": os.path.isdir(data_dir), "logs_folder_exists": os.path.isdir(logs_dir)})
    part("log-tail.txt", "the newest WARN, ERROR and CRITICAL lines of the application log (at most %d); written already scrubbed, scrubbed again here" % LOG_LINES,
         lambda: "\n".join(x for x in (_scrub_line(l) for l in _log_lines(logs_dir, LOG_LINES, True)) if x) + "\n", as_json=False)
    part("activity-tail.txt", "the newest %d lines of the Activity timeline" % ACTIVITY_LINES,
         lambda: "\n".join(_tail_lines(os.path.join(logs_dir, "activity.jsonl"), ACTIVITY_LINES)) + "\n", as_json=False)

    def crash():
        path = os.path.join(logs_dir, "crash.log")
        lines = _tail_lines(path, 300)
        return "\n".join(lines) + "\n" if lines else "(no crash file)\n"
    part("crash.txt", "the newest crash file (the traceback of an unexpected stop), if there is one", crash, as_json=False)

    members = {name: red.redact(text) for name, text in raw.items()}
    manifest.append("")
    manifest.append("Redacted before packing (counts only): " + ", ".join("%s %s" % (k, v) for k, v in sorted(red.counts.items())) if red.counts
                    else "Redacted before packing: nothing needed replacing")
    manifest.append("Never included: passwords, API keys or tokens, the session key, the archive database or any row of it, request bodies, "
                    "cookies, e-mail addresses, host names or IP addresses. The archive was opened read-only and not copied.")
    members["MANIFEST.txt"] = red.redact("\n".join(["OPA Compliance Wizard diagnostics (offline: built with the server stopped)", ""] + manifest)) + "\n"
    members["redaction-report.txt"] = red.report()
    data = bundle._tar_bytes(members, now)
    name = time.strftime("ocw-diagnostics-offline-%Y%m%dT%H%M%SZ", time.gmtime(now)) + ".tar.gz"
    return {"name": name, "data": data, "manifest": members["MANIFEST.txt"], "files": sorted(members)}


def main(argv=None):
    ap = argparse.ArgumentParser(description="Build the diagnostics file for support without a running server.")
    ap.add_argument("--data-dir", default=None, help="the data folder (default: OPA_DATA_DIR, else the install folder)")
    ap.add_argument("--db", default=None, help="the archive database file (default: OPA_AUDIT_DB_PATH, else audit_store.db in the data folder)")
    ap.add_argument("--out", default=None, help="where to write the file (default: ./ocw-diagnostics-offline-<time>.tar.gz)")
    args = ap.parse_args(argv)
    built = build_offline(args.data_dir, db_path=args.db)
    out = args.out or built["name"]
    fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    with os.fdopen(fd, "wb") as fh:
        fh.write(built["data"])
    print("Wrote %s (%d bytes). It holds no passwords, tokens or personal data; read MANIFEST.txt inside before you send it." % (out, len(built["data"])))
    print(built["manifest"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
