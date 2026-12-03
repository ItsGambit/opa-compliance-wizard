"""5.59.0 (drill follow-up): the diagnostics file when the server will not start.

The Download diagnostics button needs a running server, which is exactly what an administrator does not have when the archive is
damaged or the folder is not writable. This command builds a file for support from what is on disk, with the app stopped:

    python3 server/diagnostics_offline.py [--data-dir /var/lib/opa-compliance-wizard] [--out ocw-diagnostics.tar.gz]

It reads the data folder's own small files (the run marker and history, the self-check state, the tail of the log, the activity
timeline), checks the archive database WITHOUT changing it (file present, sizes, mode, whether the service account owns it, whether the
folder is writable, the disk, and a read-only quick check of the main file) and says in plain words which of the known causes it looks
like. Everything is redacted with the same redactor as the in-app file before it is packed: environment names (read from the log lines
and, when it can be opened, the archive) and the tenant details are replaced, and the secrets of the service's settings file are removed
when that file can be read. Nothing is changed or uploaded; the archive is opened read-only and never copied.

Run it as the service account. If it is run as root it still reads only regular files owned by the data folder's owner: every input is
opened without following links, so a link planted inside the data folder cannot make it pack a system file.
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
import stat
import sys
import time

_HERE = os.path.dirname(os.path.abspath(__file__))
_ROOT = os.path.dirname(_HERE)
sys.path.insert(0, _ROOT)

LOG_LINES = 2000
ACTIVITY_LINES = 300
TAIL_BYTES = 4 * 1024 * 1024        # at most this much of the end of any one file is read
GZ_MAX_BYTES = 16 * 1024 * 1024     # at most this much of a rotated file, uncompressed
DEFAULT_ENV_FILE = "/etc/opa-compliance-wizard.env"
DEFAULT_DATA_DIR = "/var/lib/opa-compliance-wizard"
_SECRET_NAME = ("SECRET", "TOKEN", "PASSWORD", "KEY")
_expect_uid = None   # the owner of the data folder: only files owned by it are read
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


def _env_file_values(path=None):
    """KEY=value pairs of the service's settings file, when it can be read (a person running this by hand usually has not got them in
    the environment). Never raises."""
    out = {}
    try:
        with open(path or os.environ.get("OCW_ENV_FILE") or DEFAULT_ENV_FILE, encoding="utf-8", errors="replace") as fh:
            for line in fh.read(200_000).splitlines():
                m = re.match(r"^\s*(?:export\s+)?([A-Za-z_][A-Za-z0-9_]*)=(.*)$", line)
                if m:
                    out[m.group(1)] = m.group(2).strip().strip("'\"")
    except OSError:
        pass
    return out


UNIT_DIRS = ("/etc/systemd/system", "/run/systemd/system", "/usr/lib/systemd/system", "/lib/systemd/system")
UNIT_NAME = "opa-compliance-wizard.service"


def _unit_values(unit_dirs=None, unit_name=UNIT_NAME):
    """KEY=value pairs the service's systemd unit sets (`Environment=` lines, and the `EnvironmentFile=` files they point to), from the
    unit file and its drop-ins, whichever the account running this can read. A person on the server with no settings of their own is
    usually in the shell, not in the service, so the unit is where the data folder is written down. Never raises."""
    out = {}
    files = []
    for d in (unit_dirs or UNIT_DIRS):
        files.append(os.path.join(d, unit_name))
        files += sorted(glob.glob(os.path.join(d, unit_name + ".d", "*.conf")))
    for path in files:
        try:
            with open(path, encoding="utf-8", errors="replace") as fh:
                text = fh.read(200_000)
        except OSError:
            continue
        for line in text.splitlines():
            line = line.strip()
            if line.startswith("Environment="):
                for token in re.findall(r'"([^"]*)"|(\S+)', line[len("Environment="):]):
                    pair = token[0] or token[1]
                    key, _, value = pair.partition("=")
                    if re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", key):
                        out[key] = value.strip("'\"")
            elif line.startswith("EnvironmentFile="):
                target = line[len("EnvironmentFile="):].strip().lstrip("-")
                if os.path.isabs(target):
                    for k, v in _env_file_values(target).items():
                        out.setdefault(k, v)
    return out


def data_dir_source(env_file=None, unit_dirs=None):
    """(folder, where it came from) for the data folder a person means when they give none: OPA_DATA_DIR in the environment; else the one
    in the service's settings file; else the one in the service's unit file; else the standard server folder when it exists; else the
    install folder (a computer install)."""
    override = os.environ.get("OPA_DATA_DIR")
    if override and os.path.isabs(override):
        return override, "the OPA_DATA_DIR setting of this shell"
    named = _env_file_values(env_file).get("OPA_DATA_DIR")
    if named and os.path.isabs(named) and os.path.isdir(named):
        return named, "the service's settings file"
    unit = _unit_values(unit_dirs).get("OPA_DATA_DIR")
    if unit and os.path.isabs(unit) and os.path.isdir(unit):
        return unit, "the service's unit file"
    if os.path.isdir(DEFAULT_DATA_DIR):
        return DEFAULT_DATA_DIR, "the standard server folder"
    return _ROOT, "the install folder (no data folder was named or found)"


def default_data_dir(env_file=None, unit_dirs=None):
    """The data folder a person means when they give none (see data_dir_source)."""
    return data_dir_source(env_file, unit_dirs)[0]


def _read_json(path, default=None):
    try:
        text = "".join(_tail_lines(path, 100000, raw=True))
        return json.loads(text)
    except (OSError, ValueError):
        return default


def _open_regular(path):
    """Opens a file for reading without following a link, and only when it is a regular file owned by the data folder's owner.
    Raises OSError otherwise. Returns a file descriptor."""
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_CLOEXEC", 0)
    fd = os.open(path, flags)
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode):
            raise OSError("not a regular file")
        if _expect_uid is not None and st.st_uid != _expect_uid:
            raise OSError("not owned by the data folder's owner")
    except OSError:
        os.close(fd)
        raise
    return fd


def _tail_lines(path, n, raw=False):
    """The last `n` lines of a file (a rotated .gz is read up to GZ_MAX_BYTES), at most TAIL_BYTES from the end. `raw` returns the
    whole text as one item. Anything that is not a plain file of the data folder's owner yields nothing."""
    try:
        fd = _open_regular(path)
    except OSError:
        return []
    try:
        with os.fdopen(fd, "rb") as fh:
            if path.endswith(".gz"):
                data = gzip.GzipFile(fileobj=fh).read(GZ_MAX_BYTES)
            else:
                size = os.fstat(fh.fileno()).st_size
                if size > TAIL_BYTES:
                    fh.seek(size - TAIL_BYTES)
                data = fh.read(TAIL_BYTES)
        text = data.decode("utf-8", "replace")
        if raw:
            return [text]
        return text.splitlines()[-n:]
    except (OSError, EOFError, ValueError):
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


def _env_of(line):
    try:
        rec = json.loads(line)
    except ValueError:
        return None
    return rec.get("env") if isinstance(rec, dict) and isinstance(rec.get("env"), str) else None


def _clean_line(line, red):
    """One JSON log or activity line: the environment is replaced by its placeholder, quoted names in the message are blanked, and
    the free text is redacted. Lines that are not JSON are dropped."""
    try:
        rec = json.loads(line)
    except ValueError:
        return None
    if not isinstance(rec, dict):
        return None
    if isinstance(rec.get("env"), str) and rec["env"]:
        rec["env"] = "env-" + red.hash_of(rec["env"])
    for key in ("msg", "err_msg"):
        if isinstance(rec.get(key), str):
            rec[key] = red.redact(_QUOTED.sub("'[name]'", rec[key]))
    return json.dumps(rec)


def _archive_tenant_values(db_path):
    """Environment names and tenant details from the archive, read-only, when it can be opened. ([], []) otherwise."""
    names, tenants = [], []
    try:
        conn = sqlite3.connect("file:%s?mode=ro&immutable=1" % db_path.replace("?", "%3f").replace("#", "%23"), uri=True, timeout=2)
        try:
            for name, base, team, url, key_id in conn.execute(
                    "SELECT display_name, base_domain, team_name, okta_url, key_id FROM app_environments LIMIT 500"):
                names.append(name)
                tenants += [base, team, url, key_id]
                if isinstance(url, str) and "://" in url:
                    tenants.append(url.split("://", 1)[1].split("/", 1)[0])
        finally:
            conn.close()
    except (sqlite3.Error, OSError):
        pass
    return [n for n in names if isinstance(n, str)], [t for t in tenants if isinstance(t, str)]


def not_found_text(db_path, source=None):
    """What to say when there is no archive file where this command looked: where it looked and how to point it elsewhere. It never says only
    'missing': on a server whose data folder is not the standard one, a person who gave no --data-dir would otherwise be told the archive is gone."""
    where = " (the folder came from %s)" % source if source else ""
    return ("Not found at %s%s. If the data folder is elsewhere, pass --data-dir <folder>: the folder is named as OPA_DATA_DIR in the service's "
            "unit file (systemctl cat %s) or in its settings file. If this is the right folder, the archive file really is missing: restore it "
            "from a backup (Backups and restore in the hosting guide)." % (db_path, where, UNIT_NAME))


def archive_report(db_path, source=None):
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
    if not info["present"] and info.get("looks_like") == "missing":
        info["looks_like_text"] = not_found_text(db_path, source)
        info["not_found_at"] = db_path
    return info


def _check_folder(path, uid):
    """The data folder's `logs` folder must be a real folder (not a link) owned by the data folder's owner."""
    try:
        st = os.lstat(path)
    except OSError:
        return False
    return stat.S_ISDIR(st.st_mode) and (uid is None or st.st_uid == uid)


def build_offline(data_dir=None, now=None, db_path=None, env_file=None):
    """Returns {"name", "data", "manifest", "files"} like diagnostics.build."""
    global _expect_uid
    now = now or time.time()
    source = "the --data-dir you gave" if data_dir else None
    if not data_dir:
        data_dir, source = data_dir_source(env_file)
    data_dir = os.path.abspath(data_dir)
    logs_dir = os.path.join(data_dir, "logs")
    try:
        _expect_uid = os.stat(data_dir).st_uid
    except OSError:
        _expect_uid = None
    if not _check_folder(logs_dir, _expect_uid):
        logs_dir = os.path.join(data_dir, "logs-not-usable")   # a link or a folder of another owner: read nothing from it
    db_path = db_path or os.environ.get("OPA_AUDIT_DB_PATH") or os.path.join(data_dir, "audit_store.db")
    root_dir = os.path.join(_HERE, "updater", "root")
    if root_dir not in sys.path:
        sys.path.insert(0, root_dir)   # ocw_bundle imports the shared redactor (ocw_scrub) by its plain name
    bundle = _load("ocw_bundle_offline", os.path.join(root_dir, "ocw_bundle.py"))
    roots = [(_ROOT, "<install>"), (data_dir, "<data>")]
    file_values = _env_file_values(env_file)
    secrets = [v for k, v in list(os.environ.items()) + list(file_values.items()) if k.upper().endswith(_SECRET_NAME) and v]
    log_lines = _log_lines(logs_dir, LOG_LINES, True)
    activity_lines = _tail_lines(os.path.join(logs_dir, "activity.jsonl"), ACTIVITY_LINES)
    env_names, tenants = _archive_tenant_values(db_path)
    env_names += [e for e in (_env_of(l) for l in log_lines + activity_lines) if e]
    red = bundle.Redactor(secret_values=secrets, path_roots=roots, env_names=env_names, tenant_values=tenants)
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
         lambda: archive_report(db_path, source))
    part("run.json", "the run marker: when the last run started, its last readings and the jobs it was running", lambda: _read_json(os.path.join(logs_dir, "run.json"), {}))
    part("run-history.json", "the last starts and how each previous run ended", lambda: [json.loads(l) for l in _tail_lines(os.path.join(logs_dir, "run-history.jsonl"), 50) if l.strip().startswith("{")])
    part("selfcheck.json", "the self-check state saved by the last run", lambda: _read_json(os.path.join(logs_dir, "selfcheck.json"), {}))
    part("config.json", "configuration summary: names of settings, never values of secrets", lambda: {
        "settings_present": sorted(k for k in os.environ if k.startswith(("OPA_", "NGINX_", "INTERNAL_", "EXTRA_", "DEPLOYMENT_"))),
        "data_folder_exists": os.path.isdir(data_dir), "logs_folder_exists": os.path.isdir(logs_dir)})
    part("log-tail.txt", "the newest WARN, ERROR and CRITICAL lines of the application log (at most %d); written already scrubbed, scrubbed again here" % LOG_LINES,
         lambda: "\n".join(x for x in (_clean_line(l, red) for l in log_lines) if x) + "\n", as_json=False)
    part("activity-tail.txt", "the newest %d lines of the Activity timeline (environment names replaced)" % ACTIVITY_LINES,
         lambda: "\n".join(x for x in (_clean_line(l, red) for l in activity_lines) if x) + "\n", as_json=False)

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
                    "cookies, e-mail addresses. Host names, IP addresses and environment names are replaced by placeholders, and quoted names in "
                    "log lines are blanked; a name printed without quotes cannot be recognised, so read the log and crash parts before you send "
                    "the file. The archive was opened read-only and not copied. Files that are links, or not owned by the data folder's owner, were not read.")
    members["MANIFEST.txt"] = red.redact("\n".join(["OPA Compliance Wizard diagnostics (offline: built with the server stopped)", ""] + manifest)) + "\n"
    members["redaction-report.txt"] = red.report()
    data = bundle._tar_bytes(members, now)
    name = time.strftime("ocw-diagnostics-offline-%Y%m%dT%H%M%SZ", time.gmtime(now)) + ".tar.gz"
    result = {"name": name, "data": data, "manifest": members["MANIFEST.txt"], "files": sorted(members)}
    if not os.path.exists(db_path):
        result["not_found"] = not_found_text(db_path, source)
    return result


def main(argv=None):
    ap = argparse.ArgumentParser(description="Build the diagnostics file for support without a running server.")
    ap.add_argument("--data-dir", default=None, help="the data folder (default: OPA_DATA_DIR, else the one in the service's settings file, "
                    "else /var/lib/opa-compliance-wizard, else the install folder)")
    ap.add_argument("--env-file", default=None, help="the service's settings file, read only for the secret values to remove "
                    "(default: /etc/opa-compliance-wizard.env when it can be read)")
    ap.add_argument("--db", default=None, help="the archive database file (default: OPA_AUDIT_DB_PATH, else audit_store.db in the data folder)")
    ap.add_argument("--out", default=None, help="where to write the file (default: ./ocw-diagnostics-offline-<time>.tar.gz)")
    args = ap.parse_args(argv)
    built = build_offline(args.data_dir, db_path=args.db, env_file=args.env_file)
    out = args.out or built["name"]
    not_found = built.get("not_found")
    if not_found:
        print(not_found, file=sys.stderr)
    try:
        fd = os.open(out, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
    except OSError as exc:
        print("Could not create %s (%s). Give --out a path this account can write, for example inside the data folder." % (out, exc.strerror), file=sys.stderr)
        return 1
    with os.fdopen(fd, "wb") as fh:
        fh.write(built["data"])
    print("Wrote %s (%d bytes). It holds no passwords, tokens or personal data; read MANIFEST.txt inside before you send it." % (out, len(built["data"])))
    print(built["manifest"])
    return 0


if __name__ == "__main__":
    sys.exit(main())
