"""The update check as a feature: settings, stored state, when to run, what to
tell the audit log. serve.py only wires this to its scheduler loop and routes.

Stored in one small JSON file (update_check.json, next to the app; override
with OPA_UPDATE_STATE_PATH), never in the archive database:
  settings  enabled (null = never answered, true, false), share_version,
            channel ("stable" default | "prerelease", 5.49.0)
  state     latest version seen, its published date, release URL, whether a
            signed artifact is attached, last check time and result, plus the
            bookkeeping needed to be polite (ETag, next check time, failure
            counter). No host name, tenant, user or credential is stored.

Switches (operator, environment): OPA_UPDATE_CHECK=off always wins and
cannot be overridden from the UI; =on enables the check without any admin
action; unset leaves it to the admin setting, which defaults to OFF -- a
fresh or upgraded install never phones anywhere until it is switched on.
OPA_UPDATE_CHANNEL=stable|prerelease fixes the release channel from the
environment (the admin setting then cannot change it). The prerelease channel
reads GET /releases (a page of releases) instead of /releases/latest and offers
the newest release, stable or prerelease; every release is verified against the
pinned keys regardless of channel. OPA_RELEASE_LIST_URL names the list endpoint
of a mirror (default: derived from OPA_RELEASE_API_URL when that ends in
/releases/latest).
OPA_RELEASE_API_URL / OPA_REVOCATION_URL_BASE point the check at a mirror;
OPA_REVOCATION_URL adds a second, owner-controlled source of revocation.json.

Audit trail (the app's existing audit log, system events; each carries the
check's correlation_id so the JSON server log lines match):
  upgrade.settings          an admin turned the check or "share version" on/off
  upgrade.check             one row per check: up_to_date | update_available |
                            failed (reason code). An identical repeated failure
                            is NOT logged again; the next success says how many
                            failed since when.
  upgrade.key_revoked / key_added / key_list_installed / key_revocation_rejected   see keys.py
Details keep room for a later "bundle" reference (a downloadable support
file) without a schema change.
"""

import hashlib
import json
import os
import re
import stat
import threading
import uuid
from datetime import datetime, timedelta, timezone
from pathlib import Path
from urllib.parse import urlparse

from . import check
from . import keys as keylib

STATE_ENV = "OPA_UPDATE_STATE_PATH"
API_URL_ENV = "OPA_RELEASE_API_URL"
REVOCATION_BASE_ENV = "OPA_REVOCATION_URL_BASE"
REVOCATION_URL_ENV = "OPA_REVOCATION_URL"
SWITCH_ENV = "OPA_UPDATE_CHECK"
CHANNEL_ENV = "OPA_UPDATE_CHANNEL"
LIST_URL_ENV = "OPA_RELEASE_LIST_URL"
CHANNELS = ("stable", "prerelease")
OK_INTERVAL = timedelta(hours=24)
ERROR_INTERVAL = timedelta(hours=6)
MIN_RATE_LIMIT_WAIT = timedelta(hours=1)
MAX_RATE_LIMIT_WAIT = timedelta(hours=24)

_lock = threading.RLock()
_running = threading.Event()


def _engine():
    return keylib._engine()


def state_path():
    override = os.environ.get(STATE_ENV)
    return override or str(Path(os.environ.get("OPA_DATA_DIR") or keylib.REPO_ROOT) / "update_check.json")


def _iso(dt):
    return dt.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse_iso(text):
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc)
    except (TypeError, ValueError):
        return None


# --- the root-owned updater's output (5.47.0) --------------------------------------------------------
# The updater (updater/ocw_activate.py, root) writes upgrade/state.json (world-readable) and, on a failure,
# a redacted support bundle into upgrade/bundles/ (readable by this account). This module only READS them.
BUNDLE_NAME_RE = __import__("re").compile(r"^ocw-support-[A-Za-z0-9._-]{1,160}\.tar\.gz$")
MAX_BUNDLE_BYTES = 6 * 1024 * 1024
_RUN_FIELDS = ("correlation_id", "action", "version_from", "version_to", "step", "result", "reason_code", "started_at",
               "updated_at", "seconds", "failed_step", "operator_closed_at", "operator_closed_by", "operator_reason", "reason_text", "changed", "next_step", "bundle", "schema_before", "schema_after", "service_settings")


def upgrade_dir():
    override = os.environ.get("OPA_UPGRADE_DIR")
    return Path(override) if override else Path(os.environ.get("OPA_DATA_DIR") or keylib.REPO_ROOT) / "upgrade"


REFRESH_REASON_TEXT = {
    # a refresh that did not finish cleanly: the files may be half-replaced and a record waits (the repair is --recover)
    "undo_failed": "the undo did not finish", "helper_failed": "the helper that applies it was stopped part-way", "no_result": "the helper left no answer",
    "internal_error": "the helper hit an unexpected error", "corrupt": "its record could not be read",
    # a refresh that was refused or undone cleanly: every file is as it was
    "verify_failed": "systemd said a new unit file is not valid", "unit_not_loaded": "a unit did not load after the change",
    "reload_failed": "systemd could not reload its units", "restart_failed": "a path or timer unit could not be restarted",
    "path_not_active": "a path or timer unit was not running after the change", "smoke_failed": "the new ocw-updater command did not run",
    "units_down": "a unit could not be started again after the undo", "stale_plan": "the files changed after it was prepared",
    "bad_plan": "the prepared change was not usable", "no_plan": "no prepared change was found", "unsafe_target": "one of the files or folders was not as expected",
    "skipped": "this upgrade did not refresh them",
    "undone_after_interrupt": "the refresh was interrupted, and its changes were put back",
    "record_cleared": "the record of an interrupted refresh was cleared without checking the files",
}
REFRESH_UNFINISHED = {"undo_failed", "helper_failed", "no_result", "internal_error", "corrupt"}   # = ocw_refresh.UNFINISHED_CODES


def refresh_state():
    """What the root updater recorded about refreshing its own units and command (upgrade/refresh-state.json: root-written, world-readable):
    {state: ok|failed|skipped, code, reason (a fixed sentence, never the raw text), unfinished (files may be half-replaced), version (N.N.N or None), at}, or
    None. The raw message and any command in the file are never used here."""
    try:
        with open(upgrade_dir() / "refresh-state.json", encoding="utf-8") as fh:
            doc = json.load(fh)
    except (OSError, ValueError):
        return None
    if not isinstance(doc, dict) or doc.get("state") not in ("ok", "failed", "skipped"):
        return None
    code = doc.get("code") if isinstance(doc.get("code"), str) else ""
    ver = doc.get("version") if isinstance(doc.get("version"), str) and re.fullmatch(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}", doc.get("version")) else None
    return {"state": doc["state"], "code": code[:40], "reason": REFRESH_REASON_TEXT.get(code, "it did not finish"), "unfinished": code in REFRESH_UNFINISHED,
            "version": ver, "at": doc.get("at") if isinstance(doc.get("at"), int) and not isinstance(doc.get("at"), bool) else None}


def upgrade_run():
    """The updater's current/last run (fields only, no paths or manifest), or None when there is none or this
    install does not use the updater layout."""
    import json
    try:
        with open(upgrade_dir() / "state.json", encoding="utf-8") as fh:
            st = json.load(fh)
    except (OSError, ValueError):
        return None
    return {k: st.get(k) for k in _RUN_FIELDS} if isinstance(st, dict) else None


def read_bundle(name):
    """(status, bytes-or-error-text) for a support bundle by file name. Only a plain name in upgrade/bundles/ is
    ever opened: no path separators, no links, regular files up to 6 MB."""
    if not isinstance(name, str) or not BUNDLE_NAME_RE.match(name) or ".." in name:
        return 400, "Not a support bundle name."
    flags = os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(upgrade_dir() / "bundles" / name), flags)
    except OSError:
        return 404, "No such support bundle."
    try:
        st = os.fstat(fd)
        import stat as _stat
        if not _stat.S_ISREG(st.st_mode) or st.st_size > MAX_BUNDLE_BYTES:
            return 404, "No such support bundle."
        with os.fdopen(fd, "rb", closefd=False) as fh:
            return 200, fh.read(MAX_BUNDLE_BYTES + 1)
    finally:
        os.close(fd)


# --- the plain-language upgrade report (5.60.0) ------------------------------------------------------
# The root-owned updater writes upgrade/reports/<run>/report.txt (the human report) and report.jsonl (its machine twin).
# This account only READS them: plain run references, no links followed, size-capped, parsed as data.
REPORT_RUN_RE = __import__("re").compile(r"^upg-[0-9a-z-]{1,40}$")
REPORT_FILES = {"text": ("report.txt", 256 * 1024), "json": ("report.jsonl", 1024 * 1024)}
MAX_VIEW_EVENTS = 1500
_EVENT_KEYS = ("t", "seq", "run", "step", "event", "ok", "seconds", "text")


def _report_module():
    """The one renderer (updater/root/ocw_report.py), loaded the way ocwlog loads ocw_scrub. None when it cannot be loaded."""
    import importlib.util
    import sys
    mod = sys.modules.get("ocw_report")
    if mod is not None:
        return mod
    try:
        path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "root", "ocw_report.py")
        spec = importlib.util.spec_from_file_location("ocw_report", path)
        mod = importlib.util.module_from_spec(spec)
        sys.modules["ocw_report"] = mod
        spec.loader.exec_module(mod)
        return mod
    except Exception:
        sys.modules.pop("ocw_report", None)
        return None


def _open_report_file(run, fname, cap):
    """(bytes or None) for upgrade/reports/<run>/<fname>, opened step by step with O_NOFOLLOW; regular files only, at most `cap` bytes."""
    import stat as _stat
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    fds = []
    try:
        fd = os.open(str(upgrade_dir() / "reports"), os.O_RDONLY | nofollow | getattr(os, "O_DIRECTORY", 0))
        fds.append(fd)
        fd = os.open(run, os.O_RDONLY | nofollow | getattr(os, "O_DIRECTORY", 0), dir_fd=fds[-1])
        fds.append(fd)
        fd = os.open(fname, os.O_RDONLY | nofollow, dir_fd=fds[-1])
        fds.append(fd)
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode) or st.st_size > cap:
            return None
        with os.fdopen(fd, "rb", closefd=False) as fh:
            return fh.read(cap + 1)
    except (OSError, TypeError, NotImplementedError):
        return None
    finally:
        for f in fds:
            try:
                os.close(f)
            except OSError:
                pass


def maintenance_flag():
    """The ISO time the updater's maintenance page was put up, or None when it is not up (or this install has no updater layout).
    Read only: the flag is a root-owned file under the install folder, beside the releases."""
    opt = os.environ.get("OPA_OPT_DIR")
    if not opt:
        root = Path(keylib.REPO_ROOT).resolve()
        if root.parent.name != "releases":
            return None
        opt = str(root.parent.parent)
    path = os.path.join(opt, "maintenance", "active.html")
    try:
        st = os.lstat(path)
    except OSError:
        return None
    import stat as _stat
    import time as _time
    return _time.strftime("%Y-%m-%dT%H:%M:%SZ", _time.gmtime(st.st_mtime)) if _stat.S_ISREG(st.st_mode) else None


def archive_alert():
    """The failure left by the updater's full archive check (upgrade/archive-alert.json), or None when there is none. Read as data:
    a plain file only, no links, size-capped; the updater removes it when a later full check passes."""
    import json
    import stat as _stat
    try:
        fd = os.open(str(upgrade_dir() / "archive-alert.json"), os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except OSError:
        return None
    try:
        st = os.fstat(fd)
        if not _stat.S_ISREG(st.st_mode) or st.st_size > 16 * 1024:
            return None
        with os.fdopen(fd, "rb", closefd=False) as fh:
            raw = fh.read(16 * 1024 + 1)
        obj = json.loads(raw.decode("utf-8", "replace"))
    except (OSError, ValueError):
        return None
    finally:
        os.close(fd)
    if not isinstance(obj, dict) or obj.get("verdict") != "damaged":
        return None
    return {k: _clip(obj.get(k), 120) for k in ("run", "at", "verdict", "backup_name", "backup_at", "tier")}


def report_runs():
    """The run references that have a report on disk (a set; empty when this install has none, e.g. older runs)."""
    nofollow = getattr(os, "O_NOFOLLOW", 0)
    try:
        fd = os.open(str(upgrade_dir() / "reports"), os.O_RDONLY | nofollow | getattr(os, "O_DIRECTORY", 0))
    except OSError:
        return set()
    try:
        return {n for n in os.listdir(fd)[:500] if REPORT_RUN_RE.match(n)}
    except OSError:
        return set()
    finally:
        os.close(fd)


def _clip(v, n):
    return v[:n] if isinstance(v, str) else v


def _clean_value(v, depth=0):
    """Bounded, JSON-plain copy of a fact value (strings clipped, nesting limited)."""
    if isinstance(v, str):
        return v[:2000]
    if isinstance(v, (bool, int, float)) or v is None:
        return v
    if depth < 3 and isinstance(v, dict):
        return {str(k)[:60]: _clean_value(x, depth + 1) for k, x in list(v.items())[:40]}
    if depth < 3 and isinstance(v, list):
        return [_clean_value(x, depth + 1) for x in v[:40]]
    return None


def read_report(run, kind):
    """(status, payload) for a run's report. kind: 'text' or 'json' -> (200, bytes); 'view' -> (200, dict with `run`, `text`
    (the rendered report or None) and `events` (the twin, parsed and bounded)). 404 when there is no report for that run
    (runs from before the report existed have none), 400 for a name that is not a run reference."""
    import json
    if not isinstance(run, str) or not REPORT_RUN_RE.match(run) or ".." in run:
        return 400, "Not an upgrade reference."
    if kind in REPORT_FILES:
        fname, cap = REPORT_FILES[kind]
        data = _open_report_file(run, fname, cap)
        if data is None or len(data) > cap:
            return 404, "There is no report for this upgrade."
        return 200, data
    if kind != "view":
        return 400, "Unknown report format."
    raw_txt = _open_report_file(run, *REPORT_FILES["text"])
    raw_json = _open_report_file(run, *REPORT_FILES["json"])
    if raw_txt is None and raw_json is None:
        return 404, "There is no report for this upgrade."
    events = []
    if raw_json is not None and len(raw_json) <= REPORT_FILES["json"][1]:
        for line in raw_json.decode("utf-8", "replace").splitlines():
            if len(events) >= MAX_VIEW_EVENTS:
                break
            try:
                ev = json.loads(line)
            except ValueError:
                continue
            if not isinstance(ev, dict) or ev.get("v") != 1:
                continue
            row = {k: _clean_value(ev.get(k)) for k in _EVENT_KEYS}
            row["facts"] = _clean_value(ev.get("facts")) if isinstance(ev.get("facts"), dict) else {}
            events.append(row)
    text = raw_txt.decode("utf-8", "replace") if raw_txt is not None and len(raw_txt) <= REPORT_FILES["text"][1] else None
    summ = None
    mod = _report_module()
    if mod is not None and events:
        try:
            full = [dict(e, v=1) for e in events if e.get("event") in mod.EVENTS]
            summ = {k: _clean_value(v) for k, v in mod.summary(full).items()}
            if text is None:
                text = mod.render(full)        # report.txt missing (a killed updater): the same words, rendered from the record
        except Exception:
            summ = None
    return 200, {"run": run, "text": text, "events": events, "summary": summ}


def default_data():
    return {"settings": {"enabled": None, "share_version": False, "manual_only": False, "second_approval": False, "channel": "stable"},
            "state": {"latest_version": None, "published_at": None, "release_url": None, "signed_artifact": None,
                      "size": None, "notes_title": None, "notes": None, "last_check_by": None,
                      "last_check_at": None, "last_status": None, "last_code": None, "next_check_at": None,
                      "etag": None, "channel": None, "latest_prerelease": False, "consecutive_failures": 0, "failing_since": None,
                      "revocation_etags": {}, "revocation_seen": {}}}


class SettingsDamaged(Exception):
    """The updates settings file exists (or was known to exist) but cannot be trusted. Nothing may be written over it."""

    def __init__(self, cause):
        super().__init__(cause)
        self.cause = cause


SETTINGS_FILE_MAX = 1024 * 1024
_SENTINEL_SUFFIX = ".two-person"      # 5.72.1: written while the two-person rule is on, so a file that vanishes is not read as "never set"
_damage_seen = [None]                 # (cause, size, mtime) already audited: one audit line per distinct damage, not one per read


def _sentinel_path():
    return state_path() + _SENTINEL_SUFFIX


def _sentinel_present():
    """True/False; an unreadable answer is True (fail closed)."""
    try:
        os.stat(_sentinel_path())
        return True
    except FileNotFoundError:
        return False
    except OSError:
        return True


def _read_settings_file():
    """(stored_dict | None, damage_cause | None). No file and no marker: (None, None) = the defaults are right.
    Anything else that is not a complete, well-formed file is a damage cause (plain words, no path, no content)."""
    try:
        kind = os.lstat(state_path()).st_mode
    except FileNotFoundError:
        return None, ("the file is missing although the two-person rule was switched on" if _sentinel_present() else None)
    except PermissionError:
        return None, "the file cannot be read: permission denied"
    except OSError as exc:
        return None, "the file cannot be read: %s" % (os.strerror(exc.errno) if exc.errno else type(exc).__name__)
    if not stat.S_ISREG(kind):
        return None, "the file is not a plain file"       # a pipe, device or link is never opened: opening a pipe would block while the lock is held
    try:
        with open(state_path(), "rb", opener=lambda p, f: os.open(p, f | getattr(os, "O_NONBLOCK", 0) | getattr(os, "O_NOFOLLOW", 0))) as fh:
            raw = fh.read(SETTINGS_FILE_MAX + 1)
    except FileNotFoundError:
        return None, ("the file is missing although the two-person rule was switched on" if _sentinel_present() else None)
    except PermissionError:
        return None, "the file cannot be read: permission denied"
    except OSError as exc:
        return None, "the file cannot be read: %s" % (os.strerror(exc.errno) if exc.errno else type(exc).__name__)
    if len(raw) > SETTINGS_FILE_MAX:
        return None, "the file is larger than expected"
    if not raw.strip():
        return None, "the file is empty"
    try:
        stored = json.loads(raw.decode("utf-8"))
    except (ValueError, UnicodeDecodeError):
        return None, "the file is not valid JSON, damaged or cut short"
    except RecursionError:                      # a file of nested brackets under the size cap: damage like any other, never an exception (5.72.1 review M-1)
        return None, "the file is nested too deeply to read"
    if not isinstance(stored, dict):
        return None, "the file does not hold a settings object"
    if not isinstance(stored.get("settings"), dict):
        return None, "the settings section is missing or of the wrong type"
    if "state" in stored and not isinstance(stored["state"], dict):
        return None, "the state section is of the wrong type"
    if "second_approval" in stored["settings"] and not isinstance(stored["settings"]["second_approval"], bool):
        return None, "the two-person setting is not true or false"
    if "second_approval" not in stored["settings"] and _sentinel_present():
        return None, "the two-person setting is missing although the rule was switched on"
    return stored, None


def load():
    """Always returns a complete structure. No file yet: the defaults. A file that exists but cannot be trusted (damaged, empty,
    unreadable, the wrong type) or that vanished while the two-person rule was on: the rule is treated as ON, `integrity` says why,
    and save() refuses to write over it (5.72.1, tracker #236: before this, any such file read as the defaults, which switch the rule off)."""
    data = default_data()
    stored, cause = _read_settings_file()
    if stored is not None:
        for section in ("settings", "state"):
            if isinstance(stored.get(section), dict):
                for k in data[section]:
                    if k in stored[section]:
                        data[section][k] = stored[section][k]
    if data["settings"]["enabled"] not in (None, True, False):
        data["settings"]["enabled"] = None
    data["settings"]["share_version"] = data["settings"]["share_version"] is True
    data["settings"]["manual_only"] = data["settings"]["manual_only"] is True
    if data["settings"]["channel"] not in CHANNELS:
        data["settings"]["channel"] = "stable"
    data["settings"]["second_approval"] = data["settings"]["second_approval"] is True
    data["integrity"] = None
    if cause:
        data["settings"]["second_approval"] = True
        data["integrity"] = {"file": os.path.basename(state_path()), "cause": cause}
        _report_damage(data["integrity"])
    else:
        _damage_seen[0] = None
        if stored is not None and data["settings"]["second_approval"] and not _sentinel_present():
            try:
                _write_sentinel()          # a server that had the rule on before 5.72.1: mark it now (best effort)
            except OSError:
                pass
    return data


def _report_damage(integrity):
    key = (integrity["cause"], _file_signature())
    if _damage_seen[0] == key:
        return
    _damage_seen[0] = key
    try:
        _audit("upgrade.settings_unreadable", {"file": integrity["file"], "cause": integrity["cause"],
                                               "effect": "the two-person rule is treated as on and upgrades are refused until the file is restored or replaced"})
        _engine().log_event("ERROR", "updater", "updater.settings_damaged", "The updates settings file cannot be trusted; the two-person rule is treated as on.",
                            reason=integrity["cause"])
    except Exception:  # noqa: BLE001 - reporting must never break a read; the integrity flag still holds
        pass


def _file_signature():
    try:
        st = os.stat(state_path())
        return (st.st_size, st.st_mtime_ns)
    except OSError:
        return None


def _write_sentinel():
    fd = os.open(_sentinel_path(), os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    try:
        os.write(fd, b"two-person rule is on\n")
    finally:
        os.close(fd)


def save(data):
    if data.get("integrity"):
        raise SettingsDamaged(data["integrity"]["cause"])
    out = {k: v for k, v in data.items() if k != "integrity"}
    if out["settings"].get("second_approval") is True:
        _write_sentinel()                  # first: a crash between the two writes leaves the rule protected, not off
    _engine()._atomic_write_json(state_path(), out)
    if out["settings"].get("second_approval") is not True:
        try:
            os.unlink(_sentinel_path())
        except FileNotFoundError:
            pass
        except OSError as exc:              # the file is already written with the rule off: a marker that stays is harmless (the file's own value wins); never fail the save (5.72.1 review F10)
            try:
                _engine().log_event("WARNING", "updater", "updater.marker_not_removed", "The two-person marker file could not be removed; the settings were saved.",
                                    reason=os.strerror(exc.errno) if exc.errno else type(exc).__name__)
            except Exception:  # noqa: BLE001 - logging must never break a save
                pass


def _set_aside():
    """Break-glass: the damaged file is RENAMED beside itself (named by the time, never overwriting an earlier one), so an unreadable
    original is kept as it is and only needs write access to the folder. Returns the new base name, or None when there was no file.
    Raises SettingsDamaged when the marker cannot be written first or the file cannot be moved: nothing is moved or written over it."""
    path = state_path()
    if not os.path.lexists(path):
        return None
    try:
        # The marker goes down BEFORE the rename: with no file and no marker the rule reads as "never turned on" (5.72.1 review F1). If the
        # marker cannot be written, nothing is moved and the damaged file keeps the rule on.
        _write_sentinel()
    except OSError as exc:
        raise SettingsDamaged("the two-person marker could not be written: %s" % (os.strerror(exc.errno) if exc.errno else type(exc).__name__))
    stamp = datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")
    for n in range(100):
        target = "%s.damaged-%s%s" % (path, stamp, "" if n == 0 else "-%d" % n)
        if os.path.lexists(target):
            continue
        try:
            os.rename(path, target)
        except OSError as exc:
            raise SettingsDamaged("the damaged file could not be kept aside: %s" % (os.strerror(exc.errno) if exc.errno else type(exc).__name__))
        return os.path.basename(target)
    raise SettingsDamaged("the damaged file could not be kept aside: too many earlier copies")


def repair_settings(audit):
    """The administrator's explicit repair (5.72.1): keeps the damaged file beside itself, writes a new one with the two-person rule ON and the
    other updates settings at their defaults. Only when the file is damaged. Returns (http_status, body)."""
    with _lock:
        data = load()
        if not data["integrity"]:
            return 409, {"error": "The updates settings file is fine; there is nothing to repair.", "reason": "not_damaged"}
        was = data["integrity"]
        try:
            kept = _set_aside()
        except SettingsDamaged as exc:
            return 409, {"error": "The updates settings file was not repaired: %s. Nothing was changed." % exc.cause, "reason": "repair_failed"}
        fresh = default_data()
        fresh["settings"]["second_approval"] = True
        fresh["integrity"] = None
        save(fresh)
    audit("upgrade.settings_recovered", {"file": was["file"], "cause": was["cause"], "kept_as": kept, "second_approval": True,
                                         "effect": "a new settings file was written with the two-person rule on; other updates settings are back to their defaults",
                                         "correlation_id": _engine().CORRELATION_ID.get()})
    return 200, {"repaired": True, "kept_as": kept, **status(load(), _installed_version_hint())}


def _installed_version_hint():
    try:
        return _engine().SCRIPT_VERSION
    except Exception:  # noqa: BLE001
        return ""


def env_switch():
    """('on'|'off'|None, invalid_text|None)."""
    raw = (os.environ.get(SWITCH_ENV) or "").strip().lower()
    if raw in ("on", "off"):
        return raw, None
    return None, (raw or None)


def is_enabled(data):
    """(enabled, source) with source env_off | env_on | setting | default_off."""
    switch, _bad = env_switch()
    if switch == "off":
        return False, "env_off"
    if switch == "on":
        return True, "env_on"
    if data["settings"]["enabled"] is True:
        return True, "setting"
    return False, "default_off" if data["settings"]["enabled"] is None else "setting"


def api_url():
    return os.environ.get(API_URL_ENV) or check.DEFAULT_API_URL


def effective_channel(data):
    """('stable'|'prerelease', 'env'|'setting'). The environment wins, like OPA_UPDATE_CHECK."""
    raw = (os.environ.get(CHANNEL_ENV) or "").strip().lower()
    if raw in CHANNELS:
        return raw, "env"
    return data["settings"]["channel"], "setting"


def list_url():
    """The 'list releases' endpoint the prerelease channel reads, or None when
    a mirror is configured that does not say where its list is."""
    explicit = os.environ.get(LIST_URL_ENV)
    if explicit:
        return explicit
    api = api_url()
    suffix = "/releases/latest"
    if api.endswith(suffix):
        return api[:-len("/latest")] + "?per_page=10"
    return None


def revocation_base():
    base = os.environ.get(REVOCATION_BASE_ENV) or check.DEFAULT_REVOCATION_BASE
    return base if base.endswith("/") else base + "/"


def revocation_sources(applied_serial=None):
    """[(name, url)]: the revocation.json asset of the project's `revocation`
    release, the asset of a per-serial release `revocation-<next serial>` (GitHub's
    immutable releases allow one publication per tag, so a second revocation cannot
    reuse the first tag), and an optional owner-controlled static URL
    (OPA_REVOCATION_URL)."""
    sources = [("release_assets", revocation_base() + keylib.REVOCATION_FILE_NAME)]
    base = revocation_base()
    if applied_serial is not None and base.endswith("/revocation/"):
        sources.append(("release_assets_next", f"{base[:-len('revocation/')]}revocation-{int(applied_serial) + 1}/{keylib.REVOCATION_FILE_NAME}"))
    static = os.environ.get(REVOCATION_URL_ENV)
    if static:
        sources.append(("static_url", static))
    return sources


def _allowed_hosts():
    hosts = check.GITHUB_HOSTS
    if os.environ.get(API_URL_ENV) or os.environ.get(REVOCATION_BASE_ENV):
        hosts = check.hosts_for(api_url(), revocation_base())
        if os.environ.get(LIST_URL_ENV):
            hosts = frozenset(hosts) | check.hosts_for(os.environ[LIST_URL_ENV])
    if os.environ.get(REVOCATION_URL_ENV):
        hosts = frozenset(hosts) | check.hosts_for(os.environ[REVOCATION_URL_ENV])
    return hosts


def newer(a, b):
    try:
        return keylib.parse_version(a) > keylib.parse_version(b)
    except keylib.KeyListError:
        return False


def status(data, installed_version):
    enabled, source = is_enabled(data)
    switch, bad = env_switch()
    st = data["state"]
    latest = None
    if st["latest_version"]:
        latest = {"version": st["latest_version"], "published_at": st["published_at"],
                  "release_url": st["release_url"], "signed_artifact": st["signed_artifact"], "size": st["size"],
                  "notes_title": st["notes_title"], "notes": st["notes"], "prerelease": st["latest_prerelease"] is True}
    revocation = None
    try:
        kl = keylib.effective_key_list()
        keys = {"pinned": bool(kl["keys"]), "serial": kl["serial"], "error": None, "keys": keylib.describe_keys(kl)}
        recent = _recent_revocation(kl)
        if recent:
            revocation = recent
    except keylib.KeyListError as exc:
        keys = {"pinned": False, "serial": None, "error": str(exc), "keys": []}
    settings = data["settings"]
    if switch == "off" or settings["enabled"] is False:
        frequency = "off"
    elif settings["enabled"] is True or switch == "on":
        frequency = "manual" if settings["manual_only"] else "daily"
    else:
        frequency = None
    now = datetime.now().astimezone()
    return {
        "installed_version": installed_version,
        "check": {"enabled": enabled, "source": source, "env_locked": switch is not None,
                  "env_invalid_value": bad, "prompt_needed": data["settings"]["enabled"] is None and switch is None,
                  "share_version": data["settings"]["share_version"], "second_approval": data["settings"]["second_approval"],
                  "settings_damaged": data.get("integrity"), "mirror": bool(os.environ.get(API_URL_ENV)),
                  "frequency": frequency, "url": api_url(),
                  "channel": effective_channel(data)[0], "channel_source": effective_channel(data)[1]},
        "latest": latest,
        "update_available": bool(latest and newer(latest["version"], installed_version)),
        "last_check": {"at": st["last_check_at"], "status": st["last_status"], "code": st["last_code"],
                       "next_at": st["next_check_at"] if enabled else None,
                       "consecutive_failures": st["consecutive_failures"], "failing_since": st["failing_since"],
                       "by": st["last_check_by"]},
        "signing_keys": keys,
        "revocation": revocation,
        "installed_at": _installed_at(),
        "server": {"time": now.astimezone(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"), "zone": now.tzname(),
                   "utc_offset_minutes": int(now.utcoffset().total_seconds() // 60)},
    }


def _installed_at():
    """When the running code was put in place: the mtime of the manifest a signed
    install leaves behind, else of the engine file. None if unreadable."""
    for name in ("manifest.json", "create_secret_folders.py"):
        try:
            return datetime.fromtimestamp((Path(keylib.REPO_ROOT) / name).stat().st_mtime, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
        except OSError:
            continue
    return None


REVOCATION_BANNER_DAYS = 30


def _recent_revocation(kl):
    """The latest applied revocation if it was applied in the last 30 days (drives the red notice), else None."""
    history = kl.get("history") or []
    if not history:
        return None
    last = history[-1]
    applied = _parse_iso(last.get("applied_at"))
    if applied is None or datetime.now(timezone.utc) - applied > timedelta(days=REVOCATION_BANNER_DAYS):
        return None
    return last


def set_settings(enabled=None, share_version=None, manual_only=None, channel=None, second_approval=None):
    """Returns the changes {name: [old, new]} (empty if nothing changed)."""
    with _lock:
        data = load()
        if data["integrity"]:
            # A damaged file is only ever replaced by an administrator who switches the rule ON; turning it off (or any other change) waits until the file is fixed.
            if second_approval is not True:
                raise SettingsDamaged(data["integrity"]["cause"])
            kept = _set_aside()
            _audit("upgrade.settings_recovered", {"file": data["integrity"]["file"], "cause": data["integrity"]["cause"], "kept_as": kept,
                                                  "effect": "a new settings file was written with the two-person rule on; other settings are back to their defaults"})
            data = default_data()
            data["integrity"] = None
        changes = {}
        if manual_only is not None and manual_only != data["settings"]["manual_only"]:
            changes["manual_only"] = [data["settings"]["manual_only"], manual_only]
            data["settings"]["manual_only"] = manual_only
        if enabled is not None and enabled != data["settings"]["enabled"]:
            changes["enabled"] = [data["settings"]["enabled"], enabled]
            data["settings"]["enabled"] = enabled
        if share_version is not None and share_version != data["settings"]["share_version"]:
            changes["share_version"] = [data["settings"]["share_version"], share_version]
            data["settings"]["share_version"] = share_version
        if channel is not None and channel != data["settings"]["channel"]:
            changes["channel"] = [data["settings"]["channel"], channel]
            data["settings"]["channel"] = channel
            st = data["state"]   # what was learned on the other channel is not valid on this one
            st["etag"], st["channel"], st["next_check_at"] = None, None, None
            _clear_latest(st)
        if second_approval is not None and second_approval != data["settings"]["second_approval"]:
            changes["second_approval"] = [data["settings"]["second_approval"], second_approval]
            data["settings"]["second_approval"] = second_approval
        if changes:
            if enabled is True:  # a fresh answer to "check now?" -> do not wait up to a day
                data["state"]["next_check_at"] = None
            save(data)
        return changes


FREQUENCIES = {"daily": (True, False), "manual": (True, True), "off": (False, False)}


def change_settings(enabled, share_version, installed_version, audit, frequency=None, channel=None, second_approval=None):
    """The one settings change used by the web route and the CLI (same rules,
    same audit event). `audit(action, details)` records who did it. Returns
    (http_status, body)."""
    switch, _bad = env_switch()
    manual_only = None
    if frequency is not None:
        enabled, manual_only = FREQUENCIES[frequency]
    if enabled is True and switch == "off":
        return 409, {"error": "The update check is switched off by OPA_UPDATE_CHECK=off in this server's environment, "
                              "which always wins. Remove that setting (and restart) to allow it.", "reason": "env_locked"}
    if channel is not None and effective_channel(load())[1] == "env" and channel != effective_channel(load())[0]:
        return 409, {"error": "The release channel is fixed by OPA_UPDATE_CHANNEL in this server's environment, which always "
                              "wins. Remove that setting (and restart) to change it here.", "reason": "env_locked"}
    try:
        changes = set_settings(enabled, share_version, manual_only, channel, second_approval)
    except SettingsDamaged as exc:
        return 409, {"error": "No setting was changed because the updates settings file can't be trusted: %s. The two-person rule stays on until you restore "
                              "update_check.json from a backup or choose Repair the updates settings file in Settings > Updates." % exc.cause, "reason": "settings_damaged"}
    if changes:
        now_settings = load()["settings"]
        shown = "off" if now_settings["enabled"] is False else ("manual" if now_settings["manual_only"] else "daily") if now_settings["enabled"] else "unset"
        audit("upgrade.settings", {"frequency": shown, "share_version": now_settings["share_version"], "channel": now_settings["channel"], "second_approval": now_settings["second_approval"], "changes": changes,
                                   "correlation_id": _engine().CORRELATION_ID.get()})
        if enabled is True and not manual_only and switch != "off":
            kick(installed_version)
    return 200, {"changed": changes, **status(load(), installed_version)}


def apply_settings_request(payload, installed_version, audit):
    """Validates a JSON body {frequency?: daily|manual|off, share_version?: bool} (or the older
    {enabled: bool}); `enabled` and `frequency` cannot be combined."""
    if isinstance(payload, dict) and "repair_settings" in payload:
        if payload != {"repair_settings": True}:
            return 400, {"error": 'Send {"repair_settings": true} on its own.'}
        return repair_settings(audit)
    error = validate_settings_payload(payload)
    if error:
        return 400, {"error": error}
    return change_settings(payload.get("enabled"), payload.get("share_version"), installed_version, audit, payload.get("frequency"),
                           payload.get("channel"), payload.get("second_approval"))


def validate_settings_payload(payload):
    """None if the body is acceptable, else a message."""
    if isinstance(payload, dict) and "repair_settings" in payload:
        return None if payload == {"repair_settings": True} else 'Send {"repair_settings": true} on its own.'
    allowed = {"enabled", "share_version", "frequency", "channel", "second_approval"}
    if not isinstance(payload, dict) or not payload or set(payload) - allowed:
        return ('Send {"frequency": "daily"|"manual"|"off"}, {"share_version": true|false}, {"channel": "stable"|"prerelease"} '
                'and/or {"second_approval": true|false}.')
    if "frequency" in payload and ("enabled" in payload or payload["frequency"] not in FREQUENCIES):
        return 'frequency must be "daily", "manual" or "off" (and cannot be combined with enabled).'
    for key in ("enabled", "share_version", "second_approval"):
        if key in payload and not isinstance(payload[key], bool):
            return f"{key} must be true or false."
    if "channel" in payload and payload["channel"] not in CHANNELS:
        return 'channel must be "stable" or "prerelease".'
    return None


def due(data, now):
    if data.get("integrity"):
        return False       # a settings file that cannot be trusted: no automatic check (it could not save its result)
    enabled, _source = is_enabled(data)
    if not enabled or data["settings"]["manual_only"]:
        return False   # "manual only": the daily check never runs by itself
    nxt = _parse_iso(data["state"]["next_check_at"])
    return nxt is None or now >= nxt


def _audit(action, details, actor=None):
    """`actor`: (email, sub) of the admin who asked, or None for a system event."""
    engine = _engine()
    details = dict(details)
    details.setdefault("correlation_id", engine.CORRELATION_ID.get())
    engine.log("INFO", f"{action}: {details}")
    engine.log_audit_event(actor[0] if actor else None, actor[1] if actor else None, action, details)


def _revocation_step(st, installed_user_agent):
    """Fetch and apply a published revocation from each source. Returns a list
    of short outcome strings (one per source) for the audit row."""
    allowed = _allowed_hosts()
    outcomes = []
    try:
        serial = keylib.effective_key_list()["serial"]
    except keylib.KeyListError:
        serial = None
    for name, url in revocation_sources(serial):
        got = check.fetch(url, allowed, st["revocation_etags"].get(name), installed_user_agent,
                          max_bytes=keylib.MAX_JSON_BYTES, accept="application/octet-stream")
        if got.status == "not_modified":
            outcomes.append(f"{name}:unchanged")
        elif got.status == "not_found":
            outcomes.append(f"{name}:none_published")
        elif got.status != "ok":
            outcomes.append(f"{name}:fetch_failed:{got.code}")
        else:
            st["revocation_etags"][name] = got.etag
            digest = hashlib.sha256(got.body).hexdigest()
            if st["revocation_seen"].get(name) == digest:
                outcomes.append(f"{name}:already_handled")
                continue
            st["revocation_seen"][name] = digest
            try:
                keylib.apply_revocation_bytes(got.body, source=name)
                outcomes.append(f"{name}:applied")
            except keylib.KeyListError as exc:
                if exc.code == "replayed":
                    outcomes.append(f"{name}:already_applied")
                else:
                    _audit("upgrade.key_revocation_rejected", {"reason": exc.code, "source": name, "message": str(exc)[:300]})
                    outcomes.append(f"{name}:rejected:{exc.code}")
    return outcomes


def run_check(*args, **kwargs):
    """One full check (see _run_check); 5.59.0: written to the structured log as the job `update_check`."""
    return _engine().logged_job("update_check", "updater")(_run_check)(*args, **kwargs)


def _run_check(installed_version, now=None, force=False, trigger="scheduler", actor=None, channel=None):
    """One full check, persisted and audited. Never raises. Safe to call from
    a thread; a second concurrent call returns None. `force` runs it although
    the check is off (the CLI's --force; recorded as such) -- but never when
    OPA_UPDATE_CHECK=off, which always wins."""
    if _running.is_set():
        _engine().job_outcome("skipped")
        return None
    _running.set()
    try:
        engine = _engine()
        if engine.CORRELATION_ID.get() is None:
            engine.CORRELATION_ID.set(f"upd-{uuid.uuid4().hex[:8]}")
        now = now or datetime.now(timezone.utc)
        with _lock:
            data = load()
        if data["integrity"]:
            return {"outcome": "blocked", "result": "blocked", "reason": "settings_damaged"}
        enabled, source = is_enabled(data)
        if source == "env_off":
            return {"outcome": "blocked", "result": "blocked", "reason": "env_off"}
        if not enabled and not force:
            return None
        st = data["state"]
        ua = check.USER_AGENT + (f"/{installed_version}" if data["settings"]["share_version"] else "")
        channel = channel or effective_channel(data)[0]
        if st.get("channel") != channel:   # an ETag from the other channel's URL must not be replayed
            st["etag"] = None
        st["channel"] = channel
        if channel == "prerelease":
            url = list_url()
            got = (check.fetch(url, _allowed_hosts(), st["etag"], ua, max_bytes=check.MAX_LIST_RESPONSE_BYTES) if url else
                   check.Fetched("error", "channel_unsupported", "The prerelease channel needs OPA_RELEASE_LIST_URL when a "
                                 "mirror is configured.", None, None, None))
        else:
            got = check.fetch(api_url(), _allowed_hosts(), st["etag"], ua)
        previous_code = st["last_code"] if st["last_status"] != "ok" else None
        result = "failed"
        code = got.code
        next_at = now + ERROR_INTERVAL
        latest = None
        if got.status in ("ok", "not_modified", "not_found"):
            try:
                if got.status == "ok":
                    latest = (check.parse_latest_from_list(got.body) if channel == "prerelease"
                              else check.parse_latest(got.body))
                    st["etag"] = got.etag
                    if latest is None:
                        _clear_latest(st)
                    else:
                        st.update(latest_version=latest.version, published_at=latest.published_at,
                                  release_url=latest.release_url, signed_artifact=latest.signed_artifact, size=latest.size,
                                  notes_title=latest.notes_title, notes=latest.notes, latest_prerelease=latest.prerelease)
                elif got.status == "not_found":
                    _clear_latest(st)
                    st["etag"] = None
                result = "update_available" if (st["latest_version"] and newer(st["latest_version"], installed_version)) \
                    else "up_to_date"
                code = "ok" if got.status != "not_found" else "no_release"
                next_at = now + OK_INTERVAL
            except ValueError as exc:
                code = str(exc)
        elif got.status == "rate_limited":
            wait = timedelta(seconds=got.retry_after) if got.retry_after is not None else MIN_RATE_LIMIT_WAIT
            next_at = now + min(max(wait, MIN_RATE_LIMIT_WAIT), MAX_RATE_LIMIT_WAIT)
        revocation = None
        if result != "failed":
            revocation = _revocation_step(st, ua)
        st["last_check_at"] = _iso(now)
        st["next_check_at"] = _iso(next_at)
        st["last_status"] = "ok" if result != "failed" else ("rate_limited" if got.status == "rate_limited" else "error")
        st["last_code"] = code
        st["last_check_by"] = actor[0] if actor else (trigger if trigger != "scheduler" else None)
        failures_before, since = st["consecutive_failures"], st["failing_since"]
        details = {"outcome": result, "result": _human_result(result, installed_version, st["latest_version"], code),
                   "installed_version": installed_version, "latest_version": st["latest_version"],
                   "reason": None if result != "failed" else code,
                   "source": _source_text(got), "channel": channel}
        if trigger != "scheduler":
            details["trigger"] = trigger
        if not enabled:
            details["forced"] = True
        notable = [o for o in (revocation or []) if o.split(":", 1)[1] not in
                   ("none_published", "unchanged", "already_handled", "already_applied")]
        details["revocations"] = "; ".join(notable) if notable else "none"
        log_row = True
        if result == "failed":
            st["consecutive_failures"] = failures_before + 1
            st["failing_since"] = since or _iso(now)
            log_row = previous_code != code  # identical repeated failure: stay quiet
        else:
            if failures_before:
                details["recovered_after_failures"] = failures_before
                details["failing_since"] = since
            st["consecutive_failures"], st["failing_since"] = 0, None
        with _lock:
            fresh = load()
            fresh["state"] = st
            save(fresh)
        if log_row:
            _audit("upgrade.check", details, actor)
        return details
    except Exception as exc:  # noqa: BLE001 - the check must never take the scheduler down
        try:
            _engine().job_outcome("failed", exc)
            _engine().log_error("updater", "op.error", "The update check failed.", exc)
        except Exception:  # noqa: BLE001
            pass
        return None
    finally:
        _running.clear()


def _clear_latest(st):
    for k in ("latest_version", "published_at", "release_url", "signed_artifact", "size", "notes_title", "notes"):
        st[k] = None
    st["latest_prerelease"] = False


def _human_result(outcome, installed, latest, code):
    if outcome == "update_available":
        return f"newer release found: {latest} (installed {installed})"
    if outcome == "up_to_date":
        return f"up to date ({installed})" if code != "no_release" else f"up to date ({installed}); no stable release published"
    return f"failed: {code}"


def _source_text(got):
    host = urlparse(api_url()).hostname or "release server"
    if got.status == "not_modified":
        return f"{host} · 304 Not Modified"
    if got.status == "ok":
        return f"{host} · ETag changed"
    return f"{host} · {got.code}"


MANUAL_CHECK_MIN_INTERVAL = timedelta(seconds=60)
_last_manual = {"at": None}


def check_now(installed_version, actor_email, actor_sub, now=None):
    """Admin's "Check now": runs one check in the request (<= ~20 s), at most once a minute.
    Returns (http_status, body)."""
    now = now or datetime.now(timezone.utc)
    data = load()
    if data["integrity"]:
        return 409, {"error": "No request was sent: the updates settings file can't be trusted (%s). Choose Repair the updates settings file in Settings > Updates." % data["integrity"]["cause"],
                     "reason": "settings_damaged"}
    enabled, source = is_enabled(data)
    if not enabled:
        why = ("OPA_UPDATE_CHECK=off in this server's environment" if source == "env_off"
               else "the update check is off; turn it on (Daily or Manual) first")
        return 409, {"error": f"No request was sent: {why}.", "reason": source}
    last = _last_manual["at"]
    if last is not None and now - last < MANUAL_CHECK_MIN_INTERVAL:
        return 429, {"error": "Check now is limited to once a minute; try again shortly.", "reason": "rate_limited"}
    _last_manual["at"] = now
    out = run_check(installed_version, now=now, trigger=f"admin:{actor_email or actor_sub or 'local'}",
                    actor=(actor_email, actor_sub), force=True)
    if out is None:
        return 409, {"error": "A check is already running; try again in a moment.", "reason": "busy"}
    return 200, {"outcome": out["outcome"], **status(load(), installed_version)}


def maybe_start(installed_version, now=None):
    """Called from the scheduler loop each poll: starts a check in its own
    thread when one is due (never blocks the loop's sync work)."""
    now = now or datetime.now(timezone.utc)
    try:
        with _lock:
            data = load()
        if _running.is_set() or not due(data, now):
            return False
    except Exception:  # noqa: BLE001
        return False
    threading.Thread(target=run_check, args=(installed_version, now), daemon=True, name="update-check").start()
    return True


def kick(installed_version):
    """Right after an admin switches the check on: run one soon."""
    threading.Thread(target=run_check, args=(installed_version,), daemon=True, name="update-check").start()
