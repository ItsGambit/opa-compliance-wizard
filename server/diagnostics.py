"""5.58.2: the diagnostics download: one small .tar.gz an administrator can send to support when the server misbehaves.

It reuses the support bundle's redactor (server/updater/root/ocw_bundle.py Redactor: secrets, tokens, headers, e-mail addresses, Okta ids,
host names, IP addresses and tenant names are replaced before anything is packed). It holds: versions and uptime, the handle / thread /
memory gauges now, open files by kind (file names only), the error list, the app's own recent WARN-and-above log lines, a stack summary of
every thread, the state of the background jobs, a configuration summary (names of settings, never values of secrets) and a MANIFEST of what
is in the file and what could not be collected. It is built from memory and from the process's own /proc, so it still works while the archive
database cannot be opened and few file handles are left; every part is collected on its own and a part that fails is named in the manifest.
It is never uploaded anywhere."""
import importlib.util
import json
import os
import platform
import re
import subprocess
import sys
import threading
import time
import traceback
from pathlib import Path

_BUNDLE_PATH = Path(__file__).resolve().parent / "updater" / "root" / "ocw_bundle.py"
LOG_LINES = 2000
JOURNAL_LINES = 200
JOURNAL_SINCE = "-24h"
DEFAULT_UNIT = "opa-compliance-wizard.service"
_OWN_UNIT = re.compile(r"opa-[A-Za-z0-9_.@-]{1,70}\.service")
_started = time.time()  # overwritten by mark_started() when the server starts (this module is imported lazily)


def mark_started():
    global _started
    _started = time.time()


def _load_bundle_module():
    spec = importlib.util.spec_from_file_location("ocw_bundle_for_diagnostics", _BUNDLE_PATH)
    module = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(module)
    return module


def _gauges():
    import audit_store
    out = {"open_files": audit_store.open_file_count(), "file_limit": audit_store.file_limit(),
           "open_database_handles": audit_store.open_connection_count(), "threads": threading.active_count()}
    try:
        for line in Path("/proc/self/status").read_text().splitlines():
            if line.startswith("VmRSS:"):
                out["memory_mb"] = round(int(line.split()[1]) / 1024, 1)
    except OSError:
        try:
            import resource
            out["memory_mb_peak"] = round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / (1024 * 1024 if sys.platform == "darwin" else 1024), 1)
        except Exception:
            pass
    return out


def _open_files_by_kind():
    """Counts of this process's open files by kind, with names reduced to the file name (no folders)."""
    folder = "/proc/self/fd"
    if not os.path.isdir(folder):
        return {"note": "not available on this platform"}
    kinds = {"database": 0, "database_wal": 0, "database_shm": 0, "sockets": 0, "pipes": 0, "other": 0}
    names = {}
    for entry in os.listdir(folder):
        try:
            target = os.readlink(f"{folder}/{entry}")
        except OSError:
            continue
        base = os.path.basename(target)
        if target.startswith("socket:"):
            kinds["sockets"] += 1
        elif target.startswith("pipe:"):
            kinds["pipes"] += 1
        elif base.endswith(".db-wal"):
            kinds["database_wal"] += 1
        elif base.endswith(".db-shm"):
            kinds["database_shm"] += 1
        elif base.endswith(".db"):
            kinds["database"] += 1
        else:
            kinds["other"] += 1
            names[base] = names.get(base, 0) + 1
    return {"by_kind": kinds, "other_file_names": dict(sorted(names.items(), key=lambda kv: -kv[1])[:30])}


def _thread_dump():
    names = {t.ident: t.name for t in threading.enumerate()}
    lines = []
    for ident, frame in sys._current_frames().items():
        lines.append(f"Thread {names.get(ident, 'unknown')} (id {ident})")
        for fs in traceback.extract_stack(frame)[-12:]:
            lines.append(f"  {os.path.basename(fs.filename)}:{fs.lineno} in {fs.name}")
        lines.append("")
    return "\n".join(lines)


def _config_summary(deployment_mode, extra):
    keep = ("DEPLOYMENT_MODE", "OPA_WIZARD_SKIP_DOTENV", "PYTHONDONTWRITEBYTECODE")
    env_names = sorted(k for k in os.environ if k.startswith(("OPA_", "NGINX_", "INTERNAL_", "EXTRA_", "DEPLOYMENT_")))
    out = {"deployment_mode": deployment_mode, "settings_present": env_names,
           "plain_settings": {k: os.environ.get(k) for k in keep if os.environ.get(k) is not None}}
    out.update(extra)
    try:
        import audit_store
        path = audit_store._audit_db_path()
        info = {"file_name": os.path.basename(path)}
        for suffix in ("", "-wal", "-shm"):
            try:
                info["size_bytes" + suffix.replace("-", "_")] = os.path.getsize(path + suffix)
            except OSError:
                info["size_bytes" + suffix.replace("-", "_")] = None
        try:
            st = os.statvfs(os.path.dirname(path) or ".")
            info["free_disk_mb"] = round(st.f_bavail * st.f_frsize / (1024 * 1024))
        except (OSError, AttributeError):
            pass
        try:   # 5.59.0: the facts that tell "unable to open database file" apart (owner, mode, folder, volume), and what it would be
            from server import obs_dbcause
            cause, facts = obs_dbcause.diagnose(path)
            info.update(facts)
            info["cause_if_it_failed_now"] = cause
        except Exception:
            pass
        out["archive_database"] = info
    except Exception as exc:
        out["archive_database"] = f"could not be read ({type(exc).__name__})"
    return out


def unit_name():
    """The systemd unit this server runs in (from its own control group); None when it runs under a service that is not this app's
    (then no journal is read); the standard name when there is no control group information."""
    try:
        for line in Path("/proc/self/cgroup").read_text().splitlines():
            for part in reversed(line.rsplit(":", 1)[-1].split("/")):
                if re.fullmatch(r"[A-Za-z0-9_.@:-]{1,80}\.service", part) and not part.startswith("user@"):
                    # Only this app's own unit: a server started under some other service (a CI runner, a wrapper) must not pack
                    # that service's journal. The app's units are named opa-* (the second site uses its own opa-* name).
                    return part if _OWN_UNIT.fullmatch(part) else None
    except OSError:
        pass
    return DEFAULT_UNIT


def journal_text(unit=None, run=None):
    """The last JOURNAL_LINES lines the system journal holds for this service (`journalctl -u <unit> --since -24h -n 200`), or None when they
    cannot be read: the service account is usually not allowed to (it needs the systemd-journal group), there is no systemd, or the call
    fails. Best effort and silent. This is where the service manager says how a process ended ("killed", "signal 9", "oom-kill")."""
    unit = unit or unit_name()
    if not unit:
        return None
    run = run or subprocess.run
    cmd = ["journalctl", "-u", unit, "--no-pager", "--no-hostname", "-o", "short-iso", "--since", JOURNAL_SINCE, "-n", str(JOURNAL_LINES)]
    try:
        done = run(cmd, capture_output=True, text=True, timeout=8, check=False)
    except (OSError, subprocess.SubprocessError, ValueError):
        return None
    out = (getattr(done, "stdout", "") or "").strip()
    if getattr(done, "returncode", 1) != 0 or not out or out.startswith("-- No entries --"):
        return None
    return out + "\n"


_LIFECYCLE = re.compile(r"Main process exited|status=|code=(?:killed|exited|dumped)|Killed|killed|oom|Out of memory|Failed with result|"
                        r"Scheduled restart|Started |Starting |Stopped |Stopping |Deactivated successfully|Consumed ", re.I)
JOURNAL_LINE_CHARS = 400
_FROM_SERVICE_MANAGER = re.compile(r"^\S+\s+(?:systemd|systemd-[a-z]+)\[\d+\]:")  # the service manager itself, not the app's output


def _scrub_journal_text(text):
    """Only two kinds of journal line are kept, both bounded: this app's own JSON log lines (scrubbed like the log tail) and the service
    manager's lifecycle lines (started, stopped, killed, exit status, out of memory). Everything else (traceback bodies, other free text)
    is dropped, because free text can carry a name the redactor cannot recognise. Lifecycle lines also have quoted values blanked, and
    the whole member then goes through the one redactor."""
    out = []
    for line in text.splitlines()[-JOURNAL_LINES:]:
        cut = line.find("{")
        if cut >= 0:
            try:
                json.loads(line[cut:])
                out.append((line[:cut] + _scrub_log_line(line[cut:]))[:JOURNAL_LINE_CHARS * 3])
                continue
            except ValueError:
                pass
        if _FROM_SERVICE_MANAGER.search(line) and _LIFECYCLE.search(line):
            out.append(_QUOTED.sub("'[name]'", line)[:JOURNAL_LINE_CHARS])
    return "\n".join(out) + "\n" if out else "(no log or lifecycle lines in the journal window)\n"


def _secret_values():
    found = [v for k, v in os.environ.items() if k.upper().endswith(("SECRET", "TOKEN", "PASSWORD", "KEY")) and v]
    try:
        import create_secret_folders as _csf
        found.extend(_csf.known_secret_values())
    except Exception:
        pass
    return found


def _environment_names(engine):
    """Tenant-identifying values (names, domains, URLs, teams) to be replaced wherever they appear, and whether they are known.

    Read from the archive, plus every value the engine has seen since start (engine.KNOWN_ENVIRONMENT_VALUES), so they are still known
    while the archive cannot be opened. Returns (values, known): known is False when the archive could not be read AND nothing was
    remembered, in which case no free-text log line may be packed (it could name a tenant the redactor cannot recognise)."""
    found = set(getattr(engine, "KNOWN_ENVIRONMENT_VALUES", ()) or ())
    known = bool(found)
    try:
        for meta in engine.list_all_environments().values():
            for field in ("name", "base_domain", "team_name", "okta_url", "environment_id", "id"):
                v = meta.get(field)
                if isinstance(v, str) and v:
                    found.add(v)
        known = True
    except Exception:
        pass
    for v in list(found):
        if v.startswith(("http://", "https://")):
            found.add(v.split("://", 1)[1].split("/", 1)[0])
    return found, known


_QUOTED = re.compile(r"'[^'\n]{1,300}'|\"[^\"\n]{1,300}\"")


def _scrub_log_line(line):
    """One JSON log line with every quoted value in its message replaced: the engine quotes the names it logs (users, groups, folders,
    resources: 'name'), which the redactor cannot recognise as personal. Lines that are not JSON are dropped by filter_app_journal anyway."""
    try:
        rec = json.loads(line)
    except ValueError:
        return line
    if isinstance(rec, dict) and isinstance(rec.get("msg"), str):
        rec["msg"] = _QUOTED.sub("'[name]'", rec["msg"])
        return json.dumps(rec)
    return line


def build(engine, app_version, deployment_mode, job_state, error_summary, now=None, extra_parts=None, journal_fn=None, extra_roots=()):
    """Returns {"name", "data", "manifest"}. `job_state` is a callable giving the background-job summary (counts only).
    `extra_parts` (5.59.0) is {file name: callable} for parts the server adds: run history, the System health items, vendor state."""
    bundle = _load_bundle_module()
    now = now or time.time()
    env_names, env_names_known = _environment_names(engine)
    roots = [(str(Path(__file__).resolve().parent.parent), "<install>")]
    try:
        roots.append((str(Path(engine._data_dir()).resolve()), "<data>"))
    except Exception:
        pass
    roots.extend(extra_roots or ())               # 5.72.0: the backup folder and the updater folder (design F-H2)
    red = bundle.Redactor(secret_values=_secret_values(), env_names=env_names, path_roots=roots)
    raw, manifest = {}, []

    def part(name, what, fn, as_json=True):
        try:
            value = fn()
            raw[name] = json.dumps(value, indent=2, sort_keys=True, default=str) if as_json else str(value)
            manifest.append(f"{name}: {what}")
        except Exception as exc:  # a failed part never stops the others
            manifest.append(f"{name}: COULD NOT BE COLLECTED ({type(exc).__name__}): {what}")

    part("versions.json", "app, Python and system versions, uptime", lambda: {
        "app_version": app_version, "python": sys.version.split()[0], "system": platform.system(), "system_release": platform.release(),
        "machine": platform.machine(), "server_uptime_seconds": round(now - _started), "collected_at_utc": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(now))})
    part("gauges.json", "open files, limit, database connections, threads, memory now", _gauges)
    part("open-files.json", "open files by kind (file names only, no folders)", _open_files_by_kind)
    def trend():
        from server import resource_monitor
        return {"samples": [{k: v for k, v in s.items() if k != "t"} | {"seconds_ago": round(now - s["t"])} for s in resource_monitor.samples()],
                "alerts": list(resource_monitor.alerts().values())}
    part("resource-trend.json", "the last ~15 one-minute heartbeat samples and any growth alert", trend)
    part("errors.json", "the in-memory error list: route templates and error classes only", error_summary)
    part("threads.txt", "a stack summary of every thread (file names and line numbers only)", _thread_dump, as_json=False)
    part("jobs.json", "state of the background jobs (counts only)", job_state)
    part("config.json", "configuration summary: names of settings, never secret values", lambda: _config_summary(deployment_mode, {}))

    for extra_name, extra_fn in (extra_parts or {}).items():
        part(extra_name[0], extra_name[1], extra_fn)

    def log_tail():
        if not env_names_known:
            return ("(left out: the environment names could not be read from the archive and none were remembered since the server "
                    "started, so the log lines could not be scrubbed of them)\n")
        lines = list(engine.LOG_RING)[-LOG_LINES:]
        kept = bundle.filter_app_journal("\n".join(lines), cap=LOG_LINES)
        kept = "\n".join(_scrub_log_line(l) for l in kept.splitlines()) + ("\n" if kept else "")
        return kept or "(no WARN or ERROR lines since the server started)\n"
    part("log-tail.txt", f"the app's own latest log lines at WARN or above, from memory (at most {LOG_LINES}; lower levels hold free text that cannot be scrubbed; "
                         "the system journal needs root and is not included)", log_tail, as_json=False)

    journal = None
    if env_names_known:   # the same rule as the log lines: no free text is packed when tenant names could not be recognised
        try:
            journal = (journal_fn or journal_text)()
        except Exception:
            journal = None
    if journal:
        raw["journal-tail.txt"] = _scrub_journal_text(journal)
        manifest.append(f"journal-tail.txt: the last {JOURNAL_LINES} system-journal lines for this service from the last 24 hours, reduced to the app's own JSON log lines "
                        "(scrubbed like the log tail) and the service manager's start, stop and exit lines (how it saw the server stop); other lines are "
                        "left out; the whole file then goes through the redactor")
    else:
        manifest.append("journal-tail.txt: not included (the system journal is not readable by the service account). If the server stopped "
                        "without a reason in the log, read it as an administrator and send it too: see 'Abrupt stops' in the troubleshooting guide")

    members = {name: red.redact(text) for name, text in raw.items()}
    manifest.append("")
    manifest.append("Redacted before packing (counts only): " + ", ".join(f"{k} {v}" for k, v in sorted(red.counts.items())) if red.counts
                    else "Redacted before packing: nothing needed replacing")
    manifest.append("Never included: passwords, API keys or tokens, the session key, the archive database or any row of it, "
                    "request bodies, cookies, e-mail addresses, host names or IP addresses. Environment names and the quoted names in log lines "
                    "(users, groups, folders) are replaced; a name the log printed without quotes cannot be recognised, so read log-tail.txt "
                    "before you send the file.")
    members["MANIFEST.txt"] = red.redact("\n".join(["OPA Compliance Wizard diagnostics", ""] + manifest)) + "\n"
    members["redaction-report.txt"] = red.report()
    data = bundle._tar_bytes(members, now)
    name = time.strftime("ocw-diagnostics-%Y%m%dT%H%M%SZ", time.gmtime(now)) + ".tar.gz"
    return {"name": name, "data": data, "manifest": members["MANIFEST.txt"], "files": sorted(members)}
