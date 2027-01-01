"""5.72.0: encrypted backups, the application side (ADR-004 sections 5 to 9).

  * `Backups(ctx)` is the one object the web process holds: the app's own state (checks and their MACs, the schedule, what it saw in
    root's key file), the job (`run_backup`), automatic retention, the two checks, the health items and the alerts.
  * The same module is the command line the root updater calls as the application account:
        python -m server.backup delete-plan NAME... | --key FINGERPRINT
        python -m server.backup delete --via cli --actor A --actor-uid U --loginuid L NAME... | --key FINGERPRINT
    `delete_backups` is the only code outside automatic retention that unlinks a backup file. No web route reaches it.
  * Keys, the folder and how many backups are kept come only from root's file (server/backup_keys.py). Nothing here writes them.

A backup is encrypted ONLY to keys that are in root's file, valid and checked in this application at the serial of their `add`. The
check codes' MACs live in the application's state under `<data>/backup-check.key`, never in the destination and never in a backup.
Standard library plus server.age_lite and server.backup_keys.
"""
import base64
import contextlib
import errno
import fcntl
import hashlib
import hmac
import io
import json
import logging
import os
import re
import secrets
import shutil
import sqlite3
import stat
import sys
import tarfile
import threading
import types
import time
from datetime import datetime, timedelta, timezone

from server import age_lite, backup_alerts, backup_format, backup_keys

NAME_RE = re.compile(r"^ocw-backup-\d{8}T\d{6}Z\.tar\.gz\.age\Z")
FP_RE = re.compile(r"^[0-9a-f]{64}\Z")
STATE_FILE = "backup-app-state.json"
ROOT_STATE_FILE = "backup-state.json"
CHECK_KEY_FILE = "backup-check.key"
INDEX_FILE = "backups-index.json"
WORK_DIR = "backup-work"
DEFAULT_UPDATER_DIR = "/opt/opa-compliance-wizard/updater"
TRUSTED_ROOT_UID = 0     # the only uid whose ownership of the key file is trusted; no environment variable may change it (R2 MH1)
CODE_ALPHABET = "0123456789ABCDEFGHJKMNPQRSTVWXYZ"          # Crockford base32
CHALLENGE_TTL_S = 24 * 3600
CHALLENGE_ATTEMPTS = 5
REAL_ATTEMPTS = 5
FULL_CHECK_DAYS = 180
RESTORE_TEST_DAYS = 365
CHANGE_SHOW_S = 7 * 86400
MIN_AGE_PRUNE_S = 24 * 3600
KEEP_MIN, KEEP_MAX, KEEP_DEFAULT = 3, 365, 14
MANUAL_PER_DAY = 3
NOTICE_CHANNELS = ("webhook", "email")
CODES_KEEP = 400
RUN_RETRY_S = 3600
RETRY_AFTER_S = {1: 3600, 2: 3 * 3600, 3: 7 * 3600}     # after the scheduled run (attempt 1): attempts 2, 3 and 4 at +1 h, +3 h and +7 h (design SW-H3)
NO_RETRY_REASONS = ("keys_file_refused", "pq_unavailable", "state_unreadable", "settings_newer", "destination_grant_refused", "no_checked_key", "paused")
OWN_ROW_REASONS = ("keys_file_refused", "pq_unavailable", "state_unreadable", "settings_newer", "destination_grant_refused", "paused")      # these have a pause row of their own
MISSED_AFTER_S = 2 * 86400 + 2 * 3600
STALL_MIN_S = 2 * 3600           # a backup running longer than max(2 h, 4 x the last good run) is stalled (design SW-H4)
STALL_FACTOR = 4
STALE_OFF_S = 7 * 86400          # with the schedule off, a last good backup older than this is a warning (design H1)
ENV_ALLOW = backup_format.ENV_ALLOW        # R2 M3: the one list the writer and the restore reader share (DEPLOYMENT_MODE is never carried)
ENV_EXCLUDE = ("DEPLOYMENT_MODE", "OPA_DATA_DIR", "NGINX_PROXY_SECRET", "INTERNAL_API_SHARED_SECRET")
SMALL_DATA = ("access_control.json", "banner_config.json", "release_keys.local.json", "storage_policy.json")
NOT_INCLUDED = ["session keys and every login gate's session key", "NGINX_PROXY_SECRET", "INTERNAL_API_SHARED_SECRET", "other environment settings",
                "the TLS key and the web server site", "the backup key file", "backup-check.key", "pre-upgrade copies", "support bundles"]
MISMATCH_WORDS = "a key whose fingerprint does not match the key file"
REASONS = {"pq_unavailable": "this server's cryptography library can't make post-quantum backups", "keys_file_refused": "the backup key file can't be trusted",
           "no_checked_key": "no backup key has passed its check", "no_space": "there is not enough free space", "readback_failed": "the file written did not read back whole",
           "busy": "a sync, an evidence build or an upgrade was running", "destination": "the backup folder can't be used", "paused": "backups are paused",
           "error": "an unexpected error stopped it", "state_unreadable": "the backup settings file on the server could not be read",
           "secret_unreadable": "the backup check secret could not be read", "running": "a backup was already running", "member_refused": "a file in the backup set is one a restore would refuse",
           "destination_not_writable": "the backup folder isn't writable by the OCW service", "destination_grant_refused": "the backup folder was refused at the last upgrade",
           "password_unwritable": "the keyring password in this server's settings can't be written into a backup exactly",
           "heads_unreadable": "part of the archive's change record could not be read from its copy",
           "settings_newer": "the backup settings were written by a newer version of the application"}

_running = threading.Lock()
_running_flag = [False]


def is_running():
    """True while a backup job holds the lock: syncs, evidence builds and upgrades wait for it (mutual exclusion)."""
    return _running_flag[0]


def _iso(t=None):
    return datetime.fromtimestamp(time.time() if t is None else t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(text):
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except (TypeError, ValueError):
        return None


def human(n):
    n = float(n or 0)
    for unit in ("bytes", "KB", "MB", "GB", "TB"):
        if n < 1000 or unit == "TB":
            return ("%d bytes" % n) if unit == "bytes" else ("%.1f %s" % (n, unit))
        n /= 1000.0


def group4(fp):
    return " ".join(fp[i:i + 4] for i in range(0, len(fp), 4))


def new_code():
    """10 characters of Crockford base32 (50 bits), written XXXXX-XXXXX."""
    raw = "".join(secrets.choice(CODE_ALPHABET) for _ in range(10))
    return raw[:5] + "-" + raw[5:]


def normalise_code(text):
    t = re.sub(r"[\s\-]", "", str(text or "")).upper().translate(str.maketrans({"O": "0", "I": "1", "L": "1"}))
    return t[:5] + "-" + t[5:] if re.fullmatch("[0-9A-HJKMNP-TV-Z]{10}", t) else None


def _atomic_write(path, data, mode=0o600):
    tmp = "%s.tmp.%d.%s" % (path, os.getpid(), secrets.token_hex(3))
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, mode)
    try:
        try:
            view = memoryview(data)
            while len(view):                                  # P4 E5: a short write is finished or fails; it is never renamed over the good file
                n = os.write(fd, view)
                if n <= 0:
                    raise OSError(errno.EIO, "short write")
                view = view[n:]
            os.fsync(fd)
        finally:
            os.close(fd)
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)                                    # a full disk gains no leftover file at every save
        raise
    dfd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


def _journal_crash(step, exc):
    """The journal's copy of a crash: the class, the errno and the code frames, never the exception's text (it can hold the backup folder, design F-H2)."""
    import traceback
    frames = "".join(traceback.format_tb(exc.__traceback__))[-3000:]
    logging.getLogger("ocw.backup").error("backup failed at step %s: %s errno=%s\n%s", step, type(exc).__name__, getattr(exc, "errno", None), frames)


def failure_rows(paused=True):
    """When the backup rows cannot be built (or the object cannot be made at all) the answer is a failure row and a `hold` row, never nothing: an
    open alert is neither confirmed nor cleared by silence (design B3, SW-H5)."""
    row = {"key": "storage.backups.health_failed", "label": "Backups", "state": "warning",
           "reading": "Backup status could not be read, so the backup rows are hidden.", "what_to_do": "Open View in Logs below and send the newest line's reference with a support bundle.", "logs_filter": "component=scheduler"}
    row.update(backup_alerts.row_alert("health_failed", "rows_raise"))
    return [row, {"key": "storage.backups.hold", "label": "Backups", "state": "ok", "reading": "",
                  "hold": list(Backups.NON_PAUSE_HOLD) + (["backup_paused|"] if paused else [])}]


def _lost_line(what, exc):
    """A step that must never stop a backup failed. The class and errno go to the process log (the journal); never the message (it can name the folder)."""
    logging.getLogger("ocw.backup").warning("backup: %s step failed: %s errno=%s", what, type(exc).__name__, getattr(exc, "errno", None))


def _default_log(level, event, msg, **fields):
    """The structured application log (server/ocwlog.py), looked up at call time. Lines go under the scheduler component: the backup is a job."""
    try:
        from server import ocwlog
        cid = fields.pop("correlation_id", None)
        ocwlog.APP.emit(level, "lifecycle" if event.startswith("restore.") else "scheduler", event, msg, fields, cid)
    except Exception as exc:      # noqa: BLE001  logging never stops a backup; the loss goes to the process log, by class only
        _lost_line("log", exc)


class Ctx(object):
    """What the module needs from its host; `serve.py` builds one from the engine. Every field has a harmless default for tests."""

    def __init__(self, data_dir, db_path, audit_log_path, keyring_dir=None, updater_dir=None, env=None, audit=None, notify=None, busy=None,
                 chain_heads=None, clock=time.time, root_uid=None, from_dir="/", version="", server_name="", channels=None, log=None, job_note=None, alert_open=None, undelivered=None, rows_changed=None):
        self.data_dir, self.db_path, self.audit_log_path, self.keyring_dir = data_dir, db_path, audit_log_path, keyring_dir
        self.updater_dir = updater_dir or os.environ.get("OCW_UPDATER_DIR") or DEFAULT_UPDATER_DIR
        self.env = os.environ if env is None else env
        self.audit = audit or (lambda action, details, actor_email=None, actor_sub=None: None)
        self.notify = notify or (lambda text, severity, condition, reference=None, caps=True: None)   # caps False: outside the alert caps
        self.busy = busy or (lambda: None)
        self.chain_heads = chain_heads or (lambda: {})
        self.from_dir = from_dir
        self.clock, self.root_uid, self.version, self.server_name = clock, (TRUSTED_ROOT_UID if root_uid is None else root_uid), version, server_name
        self.channels = channels or (lambda: [])
        self.log = log or _default_log                       # (level, event, msg, **fields): the structured log; the server passes its own
        self.job_note = job_note or (lambda outcome, ms, reason=None: None)      # tells System health how the job ended
        self.rows_changed = rows_changed or (lambda: None)     # () -> None: System health rebuilds the Backups rows now, not at its next 15-minute pass (design 5.4)
        self.undelivered = undelivered or (lambda: [])        # () -> [{ref, channel, ...}]: "Backup made" records that never reached a channel (A22)
        self.alert_open = alert_open                          # (alert key) -> True once the alert manager has opened that alert; None where there is none (tests)

    @property
    def keys_path(self):
        return os.path.join(self.updater_dir, backup_keys.FILE_NAME)


class BackupError(Exception):
    def __init__(self, reason, message=None, step=None):
        super().__init__(message or REASONS.get(reason, reason))
        self.reason, self.step = reason, step


class Refused(Exception):
    """A check or request the person can fix: carries a plain message and an HTTP-like status."""

    def __init__(self, message, status=400, reason="invalid", **extra):
        super().__init__(message)
        self.status, self.reason, self.extra = status, reason, extra


def check_destination(path, app_uid=None):
    """The folder root named: absolute, real (no link at any step), a directory the application account owns and nobody else can write."""
    app_uid = os.geteuid() if app_uid is None else app_uid
    if not isinstance(path, str) or not path.startswith("/"):
        raise BackupError("destination", "The backup folder is not set to an absolute path.")
    cur = "/"
    for part in [p for p in path.split("/") if p]:
        cur = os.path.join(cur, part)
        try:
            st = os.lstat(cur)
        except OSError:
            raise BackupError("destination", "The backup folder %s does not exist." % path)
        if stat.S_ISLNK(st.st_mode) or not stat.S_ISDIR(st.st_mode):
            raise BackupError("destination", "The backup folder path has a link or a file in it.")
    st = os.lstat(path)
    if st.st_uid != app_uid or st.st_mode & 0o022 or not st.st_mode & 0o200:
        raise BackupError("destination", "The backup folder must belong to the application account and be writable only by it.")
    if not folder_writable(path):
        raise BackupError("destination_not_writable", None, "destination")
    return path


def folder_writable(path):
    """False when the service cannot write there: a read-only mount (what ProtectSystem=strict shows for a folder that has no write grant) or no write
    permission. Reads only: nothing is written to find out (R5)."""
    try:
        if os.statvfs(path).f_flag & os.ST_RDONLY:
            return False
    except OSError:
        return False
    return os.access(path, os.W_OK)


GRANT_REFUSED_FILE = "backup-grant-refused.json"


class _Reader(object):
    """Reads exactly `size` bytes (a short read is an error, never padded) and hashes them."""

    def __init__(self, fh, size):
        self.fh, self.left, self.size = fh, size, size
        self.h = hashlib.sha256()

    def read(self, n=-1):
        n = self.left if n is None or n < 0 else min(n, self.left)
        data = self.fh.read(n) if n else b""
        if n and not data:
            raise BackupError("error", "A file was shorter than it was when the backup started.")
        self.left -= len(data)
        self.h.update(data)
        return data


def _tarinfo(name, size, mtime):
    ti = tarfile.TarInfo(name)
    ti.size, ti.mode, ti.uid, ti.gid, ti.uname, ti.gname, ti.mtime = size, 0o600, 0, 0, "", "", int(mtime)
    return ti


class Backups(object):
    def __init__(self, ctx):
        self.ctx = ctx
        self._lock = threading.RLock()
        self._thread = None
        self.last_attempt = 0.0
        self._st = None
        self.limit_hits = {}

    # ------------------------------------------------------------------------------------------------ app state
    @property
    def state_path(self):
        return os.path.join(self.ctx.data_dir, STATE_FILE)

    def default_state(self):
        return {"schema": 1, "schedule": {"on": False, "time": "02:00"}, "schedule_off": None, "checks": {}, "real_check_codes": {}, "real_checks": {},
                "keys_seen": {}, "restore_test": None, "last_run": None, "last_success": None, "first_backup_at": None, "notice_off": [],
                "changes": [], "stop_handled": 0, "manual_runs": [], "state_lost": None, "missed_alerted": None,
                "retry": None, "running_since": None, "tick_fail": 0, "stall_logged": None, "prune_fail": None, "restored": None, "dest_seen": None,
                "file_latch": None, "last_skip": None}

    BAD_KEEP = 5

    def state(self):
        with self._lock:
            if self._st is None:
                self._st = self.default_state()
                try:
                    with open(self.state_path, "rb") as fh:
                        raw = fh.read(4 << 20)
                except FileNotFoundError:
                    kept = self._newest_bad()
                    if kept:                             # P4 S-M6: a missing file with a kept `.bad-*` beside it is a lost file, never a first run
                        self._state_lost("is missing", "damaged", move=False, kept=kept, earlier=True)
                    return self._st                      # otherwise a first run: the only case that starts from defaults silently
                except OSError as exc:
                    self._state_lost("could not be read (%s)" % type(exc).__name__, "unreadable")
                    return self._st
                try:
                    data = json.loads(raw.decode("utf-8"))
                    if not isinstance(data, dict) or type(data.get("schema")) is not int:
                        raise ValueError("shape")
                except ValueError:
                    self._state_lost("is damaged or not in the form this version writes", "damaged")
                    return self._st
                if data["schema"] > 1:
                    # P4 E7: written by a newer version (a rollback): read for the fields this version knows, never moved, never rewritten
                    self._no_save = True
                    self._st["newer_version"] = True
                elif data["schema"] != 1:
                    self._state_lost("is damaged or not in the form this version writes", "damaged")
                    return self._st
                known = {k: v for k, v in data.items() if k in self._st}
                bad = self._bad_shape(known)
                if bad and not self._st.get("newer_version"):
                    self._state_lost("is damaged or not in the form this version writes", "damaged")
                    return self._st
                self._st.update({k: v for k, v in known.items() if not (bad and k in bad)})
            return self._st

    def _newest_bad(self):
        try:
            names = sorted(n for n in os.listdir(self.ctx.data_dir) if n.startswith(STATE_FILE + ".bad-"))
        except OSError:
            return None
        return names[-1] if names else None

    @staticmethod
    def _bad_shape(d):
        """Names of the fields whose value is not the shape this version writes (a hand edit, a bug, a newer version). Types only; values are checked where used."""
        bad = set()
        want = {"schedule": dict, "checks": dict, "real_check_codes": dict, "real_checks": dict, "keys_seen": dict, "notice_off": list, "changes": list,
                "manual_runs": list}
        for k, t in want.items():
            if k in d and not isinstance(d[k], t):
                bad.add(k)
        sc = d.get("schedule")
        if isinstance(sc, dict) and (type(sc.get("on")) is not bool or not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", str(sc.get("time", "")))):
            bad.add("schedule")
        for k in ("last_run", "last_success", "retry", "running_since", "state_lost", "schedule_off", "restore_test", "restored", "dest_seen", "prune_fail", "file_latch",
                  "last_skip"):
            if k in d and d[k] is not None and not isinstance(d[k], dict):
                bad.add(k)
        for k in ("changes",):
            if isinstance(d.get(k), list) and any(not isinstance(c, dict) or not isinstance(c.get("at"), (int, float)) for c in d[k]):
                bad.add(k)
        if isinstance(d.get("manual_runs"), list) and any(not isinstance(t, (int, float)) or isinstance(t, bool) for t in d["manual_runs"]):
            bad.add("manual_runs")
        for k in ("tick_fail", "stop_handled"):
            if k in d and (type(d[k]) is not int):
                bad.add(k)
        return bad

    def _state_lost(self, why, code="damaged", move=True, kept=None, earlier=False):
        """R1 M6: an unreadable or malformed app state file is never replaced by defaults without a trace. The file is kept aside, backups pause
        (until an administrator turns the schedule on again after checking their keys), health shows an error and one alert goes out."""
        if move:
            kept = "%s.bad-%s" % (STATE_FILE, datetime.fromtimestamp(self.ctx.clock(), timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
            try:
                os.replace(self.state_path, os.path.join(self.ctx.data_dir, kept))
            except OSError:
                kept = None
                self._no_save = True                     # could not move it aside: never write over it
            self._prune_bad()
        self._st["state_lost"] = {"at": _iso(self.ctx.clock()), "kept_as": kept, "why": why, "code": code, "earlier": bool(earlier)}
        self.ctx.audit("backup.state_unreadable", {"why": why, "kept_as": kept})
        try:
            self.save()                                  # at once: a restart before the next save must not turn "lost" into "first run" and clear the alert
        except OSError as exc:
            self._log("ERROR", "backup.job_crashed", "The backup settings file could not be saved.", step="save", err=type(exc).__name__,
                      errno=exc.errno if isinstance(exc.errno, int) else None, kind="bug")      # the row says so for as long as this process runs

    def _prune_bad(self):
        """P4 L3: the newest few kept copies of a lost settings file stay; older ones go (each removal is logged by count in the next clean-up line)."""
        try:
            names = sorted(n for n in os.listdir(self.ctx.data_dir) if n.startswith(STATE_FILE + ".bad-"))
        except OSError:
            return
        for n in names[:-self.BAD_KEEP]:
            _unlink(os.path.join(self.ctx.data_dir, n))

    _no_save = False
    _step = "preflight"

    def save(self):
        with self._lock:
            st = self.state()
            if self._no_save:
                return
            _atomic_write(self.state_path, json.dumps(st, sort_keys=True).encode("utf-8"))
            self._export_for_root()

    def _export_for_root(self):
        """<data>/backup-state.json: what root's last-checked-key rule reads (fingerprints that are checked at their serial; no secrets)."""
        v = self.keys_view_cached
        checked = [k["fingerprint"] for k in (v.keys if v else []) if self.is_checked(k)]
        seen = self.state()["keys_seen"].get("serial")
        st = self.state()
        lr, ls = st.get("last_run"), st.get("last_success")
        try_word = None
        if isinstance(lr, dict):
            try_word = "ok" if lr.get("ok") else ("skipped" if lr.get("skipped") else "failed")
        reason = lr.get("reason") if isinstance(lr, dict) and not lr.get("ok") and isinstance(lr.get("reason"), str) and re.fullmatch(r"[a-z_]{1,40}", lr["reason"]) else None
        body = {"schema": 1, "written_at": _iso(self.ctx.clock()), "checked": checked, "schedule_on": bool(st["schedule"]["on"]),
                "serial_seen": seen if type(seen) is int else 0,
                # P4 A-M6: for `ocw-updater status` and the nightly patch script: fixed words and times only, nothing a person typed
                "schedule_time": st["schedule"].get("time"), "running": bool(st.get("running_since")) and is_running(),
                "last_ok_at": ls.get("at") if isinstance(ls, dict) else None, "last_try": try_word, "last_reason": reason}
        _atomic_write(os.path.join(self.ctx.data_dir, ROOT_STATE_FILE), json.dumps(body, sort_keys=True).encode("utf-8"), mode=0o644)

    keys_view_cached = None
    LATCH_S = 24 * 3600

    @property
    def _file_latch(self):
        """The key-file refusal kept until its alert has opened (F-H3), in app state so a restart inside the 24 hours keeps it (P4 S-M6)."""
        lt = self.state().get("file_latch")
        if isinstance(lt, dict) and isinstance(lt.get("at"), (int, float)) and isinstance(lt.get("reason"), str):
            return lt
        return None

    @_file_latch.setter
    def _file_latch(self, value):
        st = self.state()
        if st.get("file_latch") != value:
            st["file_latch"] = value
            try:
                self.save()
            except OSError as exc:
                _lost_line("latch_save", exc)

    def check_secret(self):
        """32 random bytes keying the check-code MACs (C2): 0600 in the data folder; made on first use."""
        path = os.path.join(self.ctx.data_dir, CHECK_KEY_FILE)
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except FileNotFoundError:
            raw = secrets.token_bytes(32)                # only "absent" on first use makes a new secret (R1 M6)
            _atomic_write(path, raw)
            return raw
        except OSError as exc:
            raise BackupError("secret_unreadable", "The backup check secret can't be opened (%s). Nothing was changed." % type(exc).__name__)
        try:
            raw = os.read(fd, 64)
        except OSError as exc:
            raise BackupError("secret_unreadable", "The backup check secret can't be read (%s). Nothing was changed." % type(exc).__name__)
        finally:
            os.close(fd)
        if len(raw) != 32:
            raise BackupError("secret_unreadable", "The backup check secret file is damaged. It was not replaced.")
        return raw

    def _mac(self, salt, code):
        try:
            secret = self.check_secret()
        except BackupError as exc:
            raise Refused(str(exc), 409, exc.reason)
        return hmac.new(secret, salt + b"\x00" + code.encode("ascii"), hashlib.sha256).hexdigest()

    # ------------------------------------------------------------------------------------------------ root's file
    def refresh_keys(self):
        """Reads root's file, applies the serial rules, writes the audit events and alerts for a change, and returns the View."""
        with self._lock:
            st = self.state()
            view, new_seen = backup_keys.load(self.ctx.keys_path, st["keys_seen"], self.ctx.root_uid, from_dir=self.ctx.from_dir)
            self.keys_view_cached = view
            was = st["keys_seen"]
            if view.tampered and not (was.get("tamper") or {}).get("reason"):
                self.ctx.audit("backup.keys_file_refused", {"reason": view.reason, "serial": view.serial})
            elif view.reason == "missing" and (was.get("serial") or 0) > 0 and self._last_refusal != "missing":
                self.ctx.audit("backup.keys_file_refused", {"reason": "missing"})
            elif not view.ok and not view.tampered and view.reason != "missing" and self._last_refusal != view.reason:
                self.ctx.audit("backup.keys_file_refused", {"reason": view.reason})
            if not view.ok and (view.tampered or view.reason != "missing" or (was.get("serial") or 0) > 0):
                cur_latch = self._file_latch
                if not (cur_latch and cur_latch.get("reason") == view.reason and cur_latch.get("serial") == view.serial):
                    self._file_latch = {"reason": view.reason, "serial": view.serial, "at": self.ctx.clock()}      # kept until the alert has opened (F-H3)
            fresh_refusal = (not view.ok) and self._last_refusal != view.reason
            recovered = view.ok and self._last_refusal is not None
            self._last_refusal = None if view.ok else view.reason
            if fresh_refusal or recovered:
                self._rows_changed()                     # the edge reaches System health at once (F-H3 a)
            if new_seen != was:
                st["keys_seen"] = new_seen
            if view.change:
                self._announce_change(view.change)
            if view.ok and view.stop_backups and view.stop_backups.get("serial", 0) > st["stop_handled"]:
                st["stop_handled"] = view.stop_backups["serial"]
                if st["schedule"]["on"]:
                    st["schedule"]["on"] = False
                    st["schedule_off"] = {"by": "the server (backup-key remove --stop-backups)", "at": _iso(self.ctx.clock())}
                    self.ctx.audit("backup.settings_changed", {"schedule": "off", "via": "stop_backups"})
                    st["retry"] = None            # the schedule-off row carries the alert (design SW-H1)
            if new_seen != was or view.change or st["schedule_off"]:
                self.save()
            return view

    _last_refusal = None

    def _rows_changed(self):
        """Asks System health for a fresh read of the Backups rows: at every job end, every key-file refusal and every settings change, so a good backup
        clears the result row at once instead of at the next 15-minute pass."""
        try:
            self.ctx.rows_changed()
        except Exception as exc:      # noqa: BLE001  the next 15-minute pass still reads them; the loss is logged
            self._log("WARN", "backup.rows_failed", "The backup rows could not be refreshed.", step="rows_refresh", err=type(exc).__name__, kind="bug")

    def _event(self, aid, severity, cond, reference=None, **vals):
        """One direct notice from the catalogue (backup_alerts.EVENTS): fixed words and values only, outside the caps (design rules 2, 3 and 8)."""
        self.ctx.notify(backup_alerts.render_event(aid, **vals), severity, cond, reference, False)

    def _announce_change(self, ch):
        st = self.state()
        added, removed = ch["added"], ch["removed"]
        self.ctx.audit("backup.keys_changed_seen", {k: ch[k] for k in ("from_serial", "to_serial", "added", "removed", "keep_from", "keep_to")})
        who = ch.get("by") or "an unknown account"
        now = self.ctx.clock()
        computed = ch.get("computed") or {}
        ver = ch["to_serial"]

        def shown(fp):
            c = computed.get(fp)
            return c if c and c == fp else MISMATCH_WORDS            # the one computed from the key; one that differs from the file's field is named so, never by that field (F-L6)
        for i, fp in enumerate(added):
            self._event("A7", "Critical", "backup.key_added", "serial %s key %d" % (ver, i + 1), fp=shown(fp), version=ver)
            st["changes"].append({"at": now, "kind": "added", "fingerprint": fp, "serial": ver, "by": who})
        for i, fp in enumerate(removed):
            self._event("A8", "Warning", "backup.key_removed", "serial %s key %d" % (ver, i + 1), fp=shown(fp), version=ver)
            st["changes"].append({"at": now, "kind": "removed", "fingerprint": fp, "serial": ver, "by": who})
        if ch.get("destination_from") and ch.get("destination_to") != ch.get("destination_from"):
            self._event("A11", "Warning", "backup.folder_changed", "serial %s" % ver, version=ver)       # no folder name, on a channel or in the row (F-M2)
            st["changes"].append({"at": now, "kind": "folder", "serial": ver, "by": who})
        kf, kt = ch.get("keep_from"), ch.get("keep_to")
        if isinstance(kf, int) and isinstance(kt, int) and kt != kf:
            if kt < kf:
                self.ctx.audit("backup.keep_changed", {"from": kf, "to": kt, "via": "cli"})
                self._event("A16", "Warning", "backup.keep_lowered", "serial %s" % ver, a=kf, b=kt)
                st["changes"].append({"at": now, "kind": "keep_lowered", "from": kf, "to": kt, "serial": ver, "by": who})
            else:
                self.ctx.audit("backup.keep_changed", {"from": kf, "to": kt, "via": "raise"})
        st["changes"] = [c for c in st["changes"] if now - c["at"] < 30 * 86400][-50:]

    # ------------------------------------------------------------------------------------------------ keys and checks
    def is_checked(self, key):
        c = self.state()["checks"].get(key["fingerprint"]) or {}
        return bool(c.get("checked_at")) and c.get("add_serial") == key.get("add_serial") and key.get("usable", False)

    def usable_recipients(self, view):
        return [k for k in view.keys if k["usable"] and k["fingerprint_matches"] and self.is_checked(k)]

    def _limit(self, kind, per_minute, who=None):
        """A per-minute cap, kept per kind and per administrator (L12), under the lock."""
        now = self.ctx.clock()
        slot = (kind, who or "")
        with self._lock:
            hits = [t for t in self.limit_hits.get(slot, []) if now - t < 60]
            if len(hits) >= per_minute:
                self.limit_hits[slot] = hits
                raise Refused("Too many check requests. Wait a minute and try again.", 429, "rate_limited", retry_after=60)
            hits.append(now)
            self.limit_hits[slot] = hits

    def _key_by_fp(self, fp):
        view = self.refresh_keys()
        if not view.ok:
            raise Refused("Backups are paused: %s" % view.reason_text, 409, "keys_file_refused")
        for k in view.keys:
            if k["fingerprint"] == fp:
                return k
        raise Refused("No backup key has that fingerprint.", 404, "no_such_key")

    def make_challenge(self, fp, actor_email=None):
        """A new check file for a waiting key: a code encrypted to that key alone. Returns (file name, bytes). Each call replaces the last
        challenge of that key (only a MAC of the code is kept)."""
        self._require_writable()
        self._limit("challenge", 12, actor_email)
        key = self._key_by_fp(fp)
        if self.is_checked(key):
            raise Refused("This key is already checked. A new check file is only for a key that is waiting; to check it again, root removes the key and adds it again.",
                          409, "already_checked")
        if not key["usable"]:
            raise Refused("This key is not usable: %s" % (key["unusable_reason"] or "it is not a valid post-quantum key."), 409, "not_usable")
        try:
            age_lite.probe()
        except age_lite.PQUnavailable:
            raise Refused(REASONS["pq_unavailable"].capitalize() + ".", 409, "pq_unavailable")
        code = new_code()
        data = age_lite.encrypt_bytes((code + "\n").encode("ascii"), [key["recipient"]])
        salt = secrets.token_bytes(16)
        with self._lock:
            self.state()["checks"][fp] = {"add_serial": key["add_serial"], "challenge_salt": salt.hex(), "code_mac": self._mac(salt, code),
                                          "expires_at": self.ctx.clock() + CHALLENGE_TTL_S, "attempts": 0, "checked_at": None}
            self.ctx.audit("backup.check_file_created", {"fingerprint": fp, "add_serial": key["add_serial"]}, actor_email)
            self.save()
        return "ocw-key-check-%s.age" % fp[:8], data

    def confirm_key(self, fp, code, actor_email=None):
        self._require_writable()
        self._limit("confirm", 20, actor_email)
        key = self._key_by_fp(fp)
        with self._lock:
            c = self.state()["checks"].get(fp)
            if not c or not c.get("code_mac"):
                raise Refused("There is no check file for this key. Download a check file first.", 409, "no_challenge")
            if self.ctx.clock() > c.get("expires_at", 0):
                raise Refused("This check has expired. Download a new check file.", 409, "expired")
            if c["attempts"] >= CHALLENGE_ATTEMPTS:
                raise Refused("This check file can't be used any more. Download a new one.", 409, "spent")
            norm = normalise_code(code)
            c["attempts"] += 1
            ok = norm is not None and hmac.compare_digest(self._mac(bytes.fromhex(c["challenge_salt"]), norm), c["code_mac"])
            if not ok:
                left = CHALLENGE_ATTEMPTS - c["attempts"]
                self.ctx.audit("backup.key_check_failed", {"fingerprint": fp, "add_serial": key["add_serial"], "attempt": c["attempts"]}, actor_email)
                self.save()
                if left <= 0:
                    self._key_check_locked(fp, c["attempts"])
                    raise Refused("This check file can't be used any more. Download a new one.", 409, "spent")
                raise Refused("That code doesn't match. Check that you opened the file with the private key for %s. %d %s left."
                              % (key["label"], left, "try" if left == 1 else "tries"), 400, "wrong_code", tries_left=left)
            c.update({"checked_at": _iso(self.ctx.clock()), "code_mac": None, "challenge_salt": None, "attempts": 0})
            self.ctx.audit("backup.key_confirmed", {"fingerprint": fp, "add_serial": key["add_serial"], "attempt": 1}, actor_email)
            self.save()
        return {"message": "Checked. Backups from now on are encrypted to this key too."}

    def _key_check_locked(self, fp, attempts):
        """A10: the check of a key is spent after five wrong codes. The log holds the first 16 characters only (F-L3); the notice names them in groups."""
        self._log("WARN", "backup.key_check_locked", "A backup key check is locked.", fingerprint_prefix=fp[:16], attempts=attempts)
        self.ctx.audit("backup.key_check_locked", {"fingerprint_prefix": fp[:16], "attempts": attempts})
        self._event("A10", "Warning", "backup.check_locked", fp[:16], fp=group4(fp[:16]) + "...")

    def record_real_check(self, name, fp, code, variant, actor_email=None):
        self._require_writable()
        self._limit("real", 20, actor_email)
        if variant not in ("full", "quick"):
            raise Refused("Choose Full or Quick.", 400, "bad_variant")
        if not NAME_RE.match(str(name)):
            raise Refused("That is not the name of a backup made by OCW.", 400, "bad_name")
        key = self._key_by_fp(fp)
        with self._lock:
            st = self.state()
            rec = st["real_check_codes"].get(name)
            if not rec:
                raise Refused("OCW has no check code for that backup. Choose a backup this server made.", 404, "no_code")
            if rec.get("attempts", 0) >= REAL_ATTEMPTS:
                raise Refused("Too many wrong codes for this backup. Use the next backup.", 409, "spent")
            norm = normalise_code(code)
            wrong = norm is None or not hmac.compare_digest(self._mac(bytes.fromhex(rec["salt"]), norm), rec["mac"])
            if wrong:
                rec["attempts"] = rec.get("attempts", 0) + 1       # only wrong codes count: up to 8 holders can check the same backup (L2)
            if wrong:
                self.ctx.audit("backup.real_check_failed", {"backup_name": name, "fingerprint": fp, "variant": variant, "attempt": rec["attempts"]}, actor_email)
                self.save()
                raise Refused("That code doesn't match. Check that you opened this backup (%s) with the private key for %s." % (name, key["label"]), 400, "wrong_code")
            now = _iso(self.ctx.clock())
            st["real_checks"][fp] = dict(st["real_checks"].get(fp) or {})
            if variant == "full":
                st["real_checks"][fp].update({"backup_name": name, "checked_at": now, "stated_by": actor_email or "an administrator", "variant": "full"})
            else:
                st["real_checks"][fp].update({"quick_backup_name": name, "quick_checked_at": now})
            self.ctx.audit("backup.real_check_recorded", {"backup_name": name, "fingerprint": fp, "variant": variant, "attempt": rec["attempts"]}, actor_email)
            self.save()
        if variant == "quick":
            return {"message": "Recorded. A quick check shows your key opens the file, not that the whole file is intact. It doesn't reset the 180-day reminder."}
        return {"message": "Checked on %s: the whole backup of %s opened with %s (as you stated)." % (now[:10], _day_of(name), key["label"])}

    def record_restore_test(self, date, actor_email=None, via_step_up=False):
        self._require_writable()
        try:
            d = datetime.strptime(str(date), "%Y-%m-%d").replace(tzinfo=timezone.utc)
        except ValueError:
            raise Refused("Give the date as YYYY-MM-DD.", 400, "bad_date")
        if d.timestamp() > self.ctx.clock() + 86400:
            raise Refused("The date can't be in the future.", 400, "bad_date")
        with self._lock:
            self.state()["restore_test"] = {"at": d.strftime("%Y-%m-%d"), "by": actor_email or "an administrator"}
            self.ctx.audit("backup.restore_test_recorded", {"date": d.strftime("%Y-%m-%d"), **_sv(via_step_up)}, actor_email)
            self.save()

    # ------------------------------------------------------------------------------------------------ settings
    def set_schedule(self, on, time_text, actor_email=None, via_step_up=False):
        if not isinstance(on, bool):
            raise Refused("on must be true or false.", 400, "invalid")
        if not re.fullmatch(r"([01]\d|2[0-3]):[0-5]\d", str(time_text or "02:00")):
            raise Refused("Give the time as HH:MM in UTC.", 400, "invalid")
        self._require_writable()
        view = self.refresh_keys()
        with self._lock:
            st = self.state()
            if on:
                if not view.ok:
                    raise Refused("Backups are paused: %s" % view.reason_text, 409, "keys_file_refused")
                if not self.usable_recipients(view):
                    raise Refused("Scheduled backups need at least one checked backup key. Check a key first.", 409, "no_checked_key")
                if st["schedule"]["on"] and not st["state_lost"]:
                    # P4 C4: a new time with the schedule already on changes only the time. The missed-run clock, a pending retry and every open
                    # alert stay; they close only on a real good backup.
                    st["schedule"] = dict(st["schedule"], time=time_text or "02:00")
                else:
                    st["schedule"] = {"on": True, "time": time_text or "02:00", "on_at": _iso(self.ctx.clock())}
                    st["schedule_off"] = None
                    st["retry"] = None
                if st["state_lost"]:
                    self.ctx.audit("backup.state_unreadable_acknowledged", {"kept_as": st["state_lost"].get("kept_as")}, actor_email)
                    st["state_lost"] = None
                self.ctx.audit("backup.settings_changed", {"schedule": "on", "time": st["schedule"]["time"], **_sv(via_step_up)}, actor_email)
            elif st["schedule"]["on"]:
                st["schedule"] = {"on": False, "time": st["schedule"]["time"]}
                st["schedule_off"] = {"by": actor_email or "an administrator", "at": _iso(self.ctx.clock())}
                self.ctx.audit("backup.settings_changed", {"schedule": "off", **_sv(via_step_up)}, actor_email)
                # no direct notice: the schedule-off row is a state with its own alert and clear text (design SW-H1)
            self.save()
        self._rows_changed()

    def _require_writable(self):
        """P4 E7: settings written by a newer version are read, never changed here (the file is not rewritten)."""
        if self.state().get("newer_version"):
            raise Refused("The backup settings were written by a newer version of the application, so this version does not change them. "
                          "Run the newer version again to change them.", 409, "settings_newer")

    def set_notice(self, channel, on, actor_email=None, via_step_up=False):
        """The "Backup made" notice, per channel (default on). Turning it off removes the off-server record of each backup's sha256 on that channel."""
        self._require_writable()
        if channel not in NOTICE_CHANNELS or not isinstance(on, bool):
            raise Refused("Give a channel (webhook or email) and on as true or false.", 400, "invalid")
        with self._lock:
            off = list(NOTICE_CHANNELS) if "all" in self.state()["notice_off"] else list(self.state()["notice_off"])      # R2 L9: `all` means every channel
            if on:
                off = [c for c in off if c != channel]
            elif channel not in off:
                off.append(channel)
            self.state()["notice_off"] = sorted(off)
            self.save()
        self._rows_changed()
        self.ctx.audit("backup.settings_changed", {"notice_channel": channel, "notice": "on" if on else "off", **_sv(via_step_up)}, actor_email)
        # no direct notice: the `no_notice.<channel>` row is a state with its own alert and clear text (design SW-H1)

    def request_keep_raise(self, n, actor_email, send, via_step_up=False):
        """Raise only. `send(n, actor)` writes the inbox request. A value that is not higher than root's file says is refused here."""
        view = self.refresh_keys()
        if not view.ok:
            raise Refused("Backups are paused: %s" % view.reason_text, 409, "keys_file_refused")
        if type(n) is not int or not KEEP_MIN <= n <= KEEP_MAX:
            raise Refused("Give a whole number from %d to %d." % (KEEP_MIN, KEEP_MAX), 400, "invalid")
        cur = view.keep if view.keep is not None else KEEP_DEFAULT
        if n <= cur:
            raise Refused("The web page can only raise the number of backups kept (it is %d now). To keep fewer, run: sudo ocw-updater backup keep %d (on the server)." % (cur, n),
                          400, "not_higher")
        if not send(n, actor_email):
            raise Refused("This server's updater can't take the request. Run on the server: sudo ocw-updater backup keep %d" % n, 409, "no_updater")
        self.ctx.audit("backup.settings_changed", {"keep_raise_requested": n, **_sv(via_step_up)}, actor_email)
        return {"message": "Requested. The server applies this within a minute."}

    # ------------------------------------------------------------------------------------------------ index and files
    def updater_state(self):
        """"ready": the root updater has the backup commands; "old": it is installed but its files predate 5.72.0 (it must refresh itself);
        "none": no updater folder at all (a desktop or hand-run server)."""
        cur = os.path.join(self.ctx.updater_dir, "current")
        if not os.path.isdir(self.ctx.updater_dir):
            return "none"
        return "ready" if os.path.exists(os.path.join(cur, "ocw_backupkeys.py")) or os.path.exists(os.path.join(self.ctx.updater_dir, "ocw_backupkeys.py")) else "old"

    def dest(self, view=None):
        view = view or self.keys_view_cached or self.refresh_keys()
        if not view.ok:
            raise BackupError("keys_file_refused", "The backup key file can't be trusted.")
        return check_destination(view.destination)

    def read_index(self, dest):
        return self._read_idx(dest)

    def _read_idx(self, dest):
        """read_index plus what the application does when the list had to be rebuilt: one log line, one audit line and the pruning row until a
        prune has gone through over the rebuilt list (P4 A-M5)."""
        idx = read_index(dest)
        n = idx.pop("_rebuilt", None)
        if n is not None:
            ev = "backup.index_rebuilt" if "backup.index_rebuilt" in _declared_events() else "backup.prune_failed"
            self._log("WARN" if ev == "backup.index_rebuilt" else "ERROR", ev, "The list of backups could not be read and was rebuilt from the folder.",
                      step="index", err="IndexRebuilt", count=n, kind="bug")
            self.ctx.audit("backup.index_rebuilt", {"entries": n})
            with self._lock:
                self.state()["prune_fail"] = {"at": _iso(self.ctx.clock()), "err": "IndexRebuilt"}
                try:
                    self.save()
                except OSError as exc:
                    _lost_line("index_note_save", exc)
        return idx

    def list_backups(self):
        view = self.keys_view_cached or self.refresh_keys()
        if not view.ok or not view.destination:
            return []
        try:
            idx = reconcile_index(view.destination, self._read_idx(view.destination))
            missing = set()
            for names in self._undelivered_names().values():
                missing |= names
            return sorted(({**e, "record_not_delivered": e["name"] in missing} for e in idx["backups"]), key=lambda e: e["name"], reverse=True)
        except OSError:
            return []

    # ------------------------------------------------------------------------------------------------ the job
    def _manual_today(self, now):
        day = _iso(now)[:10]
        return [t for t in self.state()["manual_runs"] if _iso(t)[:10] == day]

    def start(self, trigger, actor_email=None, attempt=1):
        """Starts a backup on its own thread. Returns (started, message). From the web ("manual") the run is limited to MANUAL_PER_DAY per UTC
        day (R1 H2): a Refused says when it can run again; the 2nd run in a day sends a Warning on every channel. Root's command line is not
        limited (it does not come through here)."""
        with self._lock:
            if is_running() or (self._thread and self._thread.is_alive()):
                return False, "A backup is already running."
            if trigger == "manual":
                now = self.ctx.clock()
                today = self._manual_today(now)
                if len(today) >= MANUAL_PER_DAY:
                    tomorrow = datetime.fromtimestamp(now, timezone.utc).replace(hour=0, minute=0, second=0, microsecond=0) + timedelta(days=1)
                    raise Refused("Back up now can run %d times a day from this page, and it has. It can run again at %s UTC. Scheduled backups are not affected."
                                  % (MANUAL_PER_DAY, tomorrow.strftime("%Y-%m-%d 00:00")), 429, "manual_limit", retry_at=tomorrow.strftime("%Y-%m-%dT%H:%M:%SZ"))
                self.state()["manual_runs"] = [t for t in self.state()["manual_runs"] if now - t < 2 * 86400] + [now]
                self.save()
                if len(today) + 1 == 2:
                    self._event("A6", "Warning", "backup.manual_repeat", _iso(now)[:10])
            t = threading.Thread(target=self._thread_main, args=(trigger, actor_email, attempt), name="backup-job", daemon=True)
            self._thread = t
            _running_flag[0] = True       # claimed before the thread runs, so a sync can't slip in between
            t.start()
        return True, "Backing up."

    def _thread_main(self, trigger, actor_email, attempt=1):
        try:
            self.run_backup(trigger, actor_email, _claimed=True, attempt=attempt)
        except Exception as exc:      # noqa: BLE001  run_backup records its own failures; this keeps the thread quiet and says what stopped it
            self._crash_line(exc)

    def _log(self, level, event, msg, **fields):
        try:
            self.ctx.log(level, event, msg, **fields)
        except Exception as exc:      # noqa: BLE001  a log line never stops a backup
            _lost_line("log", exc)

    def _crash_line(self, exc):
        """backup.job_crashed: the class, the errno and the step only. Never str(exc) (it can carry the backup folder, design F-H2); the traceback goes to the journal."""
        self._log("ERROR", "backup.job_crashed", "The backup job stopped on an unexpected error.", step=self._step, err=type(exc).__name__,
                  errno=getattr(exc, "errno", None) if isinstance(getattr(exc, "errno", None), int) else None, kind="bug")

    _run_mono = None
    _run_at = None

    def run_backup(self, trigger="schedule", actor_email=None, _claimed=False, attempt=1):
        t0 = time.monotonic()
        if not _claimed:
            if not _running.acquire(blocking=False):
                return {"ok": False, "reason": "running"}
            _running_flag[0] = True
        elif not _running.acquire(blocking=False):
            _running_flag[0] = False
            return {"ok": False, "reason": "running"}
        self._step = "preflight"
        self.last_attempt = self.ctx.clock()
        mono = self._run_mono = time.monotonic()      # P4 L1: durations and the stall test use the monotonic clock while this process runs
        cid = "job-backup-%s" % datetime.fromtimestamp(self.ctx.clock(), timezone.utc).strftime("%Y%m%dt%H%M%S").lower()
        with self._lock:
            self.state()["running_since"] = {"at": _iso(self.ctx.clock()), "attempt": attempt, "trigger": trigger}
            self._run_at = self.state()["running_since"]["at"]
            self.state()["stall_logged"] = None
            try:
                self.save()
            except OSError as exc:      # a full or read-only data folder here must not leave the lock held: go on, the run fails in its own try and the finally releases it
                self._log("ERROR", "backup.job_crashed", "The backup settings file could not be saved.", step="save", err=type(exc).__name__,
                          errno=exc.errno if isinstance(exc.errno, int) else None, kind="bug")
        self._log("INFO", "job.started", "Job started.", job="backup", trigger=trigger, attempt=attempt, correlation_id=cid)
        res = {"ok": False, "reason": "error"}
        try:
            res = self._run(trigger, t0)
            return res
        except BackupError as exc:
            res = self._failed(exc.reason, str(exc), exc.step or self._step, trigger, attempt)
            return res
        except age_lite.PQUnavailable:
            res = self._failed("pq_unavailable", REASONS["pq_unavailable"], self._step, trigger, attempt)
            return res
        except OSError as exc:
            if exc.errno in (errno.EROFS, errno.EACCES):      # R5: the sandbox (or a permission) refused a write in the backup folder: say so, never "an unexpected error"
                res = self._failed("destination_not_writable", REASONS["destination_not_writable"], self._step, trigger, attempt)
                return res
            self._crash_line(exc)
            _journal_crash(self._step, exc)
            res = self._failed("error", "%s at step %s" % (type(exc).__name__, self._step), self._step, trigger, attempt)
            return res
        except Exception as exc:    # noqa: BLE001
            self._crash_line(exc)
            _journal_crash(self._step, exc)      # the frames go to the server log only, without the message (L9, F-H2)
            res = self._failed("error", "%s at step %s" % (type(exc).__name__, self._step), self._step, trigger, attempt)
            return res
        finally:
            with self._lock:
                self.state()["running_since"] = None
                try:
                    self.save()
                except OSError as exc:
                    self._log("ERROR", "backup.job_crashed", "The backup settings file could not be saved.", step="save", err=type(exc).__name__,
                              errno=exc.errno if isinstance(exc.errno, int) else None, kind="bug")
            self._job_end(res, attempt, mono)
            _running_flag[0] = False
            _running.release()
            self._rows_changed()

    def _job_end(self, res, attempt, mono):
        ms = int((time.monotonic() - mono) * 1000)
        if res.get("ok"):
            outcome, level = "ok", "INFO"
        elif res.get("skipped"):
            outcome, level = "skipped", "INFO"
        else:
            outcome, level = "failed", "ERROR"
        f = {"job": "backup", "outcome": outcome, "ms": ms, "attempt": attempt}
        if res.get("ok"):
            f.update(bytes=int(res.get("bytes") or 0), keys_used=int(res.get("keys_used") or 0), keys_listed=int(res.get("keys_listed") or 0))
        else:
            f.update(reason=str(res.get("reason") or "error")[:60], step=str(res.get("step") or self._step)[:40])
        self._log(level, "job.finished", "Job finished.", **f)
        try:
            self.ctx.job_note(outcome, ms, f.get("reason"))
        except Exception as exc:      # noqa: BLE001  System health not told: the log line above still says how the job ended
            self._log("ERROR", "backup.job_crashed", "The job result could not be passed to System health.", step="job_note", err=type(exc).__name__, kind="bug")

    def _sched_day(self, now):
        """The UTC date of the most recent scheduled time at or before `now` (a retry belongs to the day of the run it retries)."""
        st = self.state()
        hh, mm = (int(x) for x in st["schedule"]["time"].split(":"))
        d = datetime.fromtimestamp(now, timezone.utc)
        inst = d.replace(hour=hh, minute=mm, second=0, microsecond=0)
        if inst > d:
            inst -= timedelta(days=1)
        return inst.strftime("%Y-%m-%d")

    def _failed(self, reason, text, step, trigger, attempt=1):
        skipped = reason == "busy"          # a deferred start is a skip, not a failure: no Warning (design M3); the stale-backup rule still catches a long run of skips
        with self._lock:
            st = self.state()
            now = self.ctx.clock()
            rec = {"at": _iso(now), "ok": False, "reason": reason, "text": text[:200], "trigger": trigger, "attempt": attempt, "step": step}
            lr0 = st.get("last_run")
            if skipped:
                rec.update(skipped=True, detail=text[:120])
                if isinstance(lr0, dict) and lr0.get("ok") is False and not lr0.get("skipped"):
                    st["last_skip"] = rec               # P4 C5: a skip never hides the last real failure: the result row and its alert stay open
                else:
                    st["last_run"] = rec
            else:
                st["last_run"] = rec
                st["last_skip"] = None
            if skipped and trigger == "schedule" and attempt > 1 and st["retry"]:
                r = st["retry"]                        # a retry that finds a sync running is one of the day's attempts: the next is at its planned time
                r.update(attempt=attempt, next_at=(r["first_at"] + RETRY_AFTER_S[attempt]) if attempt < len(RETRY_AFTER_S) + 1 else None)
            elif trigger == "schedule" and not skipped:
                if reason in NO_RETRY_REASONS:
                    st["retry"] = None            # a pause is not retried; the pause row says what is wrong
                else:
                    r = st["retry"] if (st["retry"] and attempt > 1) else {"day": self._sched_day(now), "first_at": now}
                    r.update(attempt=attempt, next_at=(r["first_at"] + RETRY_AFTER_S[attempt]) if attempt < len(RETRY_AFTER_S) + 1 else None)
                    st["retry"] = r
            self.save()
        if skipped:
            self.ctx.audit("backup.skipped", {"reason": reason, "detail": text[:120], "trigger": trigger})
            return {"ok": False, "reason": reason, "text": text, "skipped": True, "step": step}
        self.ctx.audit("backup.failed", {"reason": reason, "step": step, "trigger": trigger, "attempt": attempt})
        # no direct notice: the System health result row owns the alert, one open alert with reminders and one clear (design B1, B2, SW-H2)
        return {"ok": False, "reason": reason, "text": text, "step": step}

    def _run(self, trigger, t0):
        ctx = self.ctx
        age_lite.probe()
        if self.state()["state_lost"]:
            raise BackupError("state_unreadable", None, "state")
        if self.state().get("newer_version"):
            raise BackupError("settings_newer", None, "state")
        self.check_secret()
        view = self.refresh_keys()
        if not view.ok:
            raise BackupError("keys_file_refused", "The backup key file can't be trusted: %s" % view.reason_text, "keys_file")
        self._step = "keys"
        recipients = self.usable_recipients(view)
        if not recipients:
            raise BackupError("no_checked_key", None, "keys")
        if self.grant_refusal():
            raise BackupError("destination_grant_refused", None, "destination")
        dest = check_destination(view.destination)
        busy = ctx.busy()
        if busy:
            raise BackupError("busy", busy, "busy")
        self._step = "space"
        work = os.path.join(ctx.data_dir, WORK_DIR)
        os.makedirs(work, mode=0o700, exist_ok=True)
        os.chmod(work, 0o700)
        _clean_stale(work, dest)
        db_size = os.path.getsize(ctx.db_path)
        log_size = os.path.getsize(ctx.audit_log_path) if os.path.exists(ctx.audit_log_path) else 0
        if shutil.disk_usage(work).free < db_size * 1.1 + (64 << 20) or shutil.disk_usage(dest).free < (db_size + log_size) * 1.05 + (64 << 20):
            raise BackupError("no_space", None, "space")
        created = ctx.clock()
        stamp = datetime.fromtimestamp(created, timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        name = "ocw-backup-%s.tar.gz.age" % stamp
        final, part = os.path.join(dest, name), os.path.join(dest, name + ".partial")
        if os.path.lexists(final):
            raise BackupError("error", "A backup with this name exists.", "name")
        self._step = "members"
        try:     # R2 M1: the same rules the restore reader applies; a file it would refuse fails the backup now, with the file named and nothing written
            keyring_files = backup_format.keyring_members(ctx.keyring_dir)
        except backup_format.MemberRefused as exc:
            raise BackupError("member_refused", exc.text, "members")
        env_bytes = filtered_env(ctx.env)       # R2 M3: refuses a password that would not come back exactly
        self._step = "write"
        copy = os.path.join(work, "audit_store.db")
        fps = [k["fingerprint"] for k in recipients]
        code = new_code()
        members = []
        fd = os.open(part, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as out:
                w = age_lite.Writer(out, [k["recipient"] for k in recipients])
                tar = tarfile.open(fileobj=w, mode="w|gz", format=tarfile.PAX_FORMAT)
                chk = {"format": 1, "ocw_version": ctx.version, "created_at": _iso(created), "server_name": ctx.server_name, "recipient_fingerprints": fps,
                       "stanzas": w.stanzas, "check_code": code}
                self._add_bytes(tar, members, "backup-check.json", json.dumps(chk, sort_keys=True).encode("utf-8"), created)
                _sqlite_copy(ctx.db_path, copy)
                schema_version = _schema_of(copy)
                heads = _heads_of(copy)             # P4 C2: the heads of the copy that is in the backup, never a later read of the live database
                self._add_path(tar, members, "archive/audit_store.db", copy, created)
                os.unlink(copy)
                if os.path.exists(ctx.audit_log_path):
                    self._add_path(tar, members, "data/audit_log.jsonl", ctx.audit_log_path, created, size=log_size)
                for fn in SMALL_DATA:
                    p = os.path.join(ctx.data_dir, fn)
                    if os.path.isfile(p) and not os.path.islink(p):
                        with open(p, "rb") as fh:
                            self._add_bytes(tar, members, "data/" + fn, fh.read(16 << 20), created)
                for mname, mpath in keyring_files:
                    self._add_path(tar, members, mname, mpath, created)
                self._add_bytes(tar, members, "settings/restore.env", env_bytes, created)
                manifest = {"format": 1, "ocw_version": ctx.version, "created_at": _iso(created), "server_name": ctx.server_name,
                            "schema_version": schema_version, "chain_heads": heads, "members": members, "recipient_fingerprints": fps,
                            "stanzas": w.stanzas, "not_included": NOT_INCLUDED}
                self._add_bytes(tar, None, "backup-manifest.json", json.dumps(manifest, sort_keys=True).encode("utf-8"), created)
                tar.close()
                w.close()
                out.flush()
                os.fsync(out.fileno())
        except BaseException:
            _unlink(part)
            _unlink(copy)
            raise
        self._step = "readback"
        try:
            digest, size, info = _read_back(part)
        except BaseException:
            _unlink(part)
            raise
        if info["stanzas"] != len(recipients) or set(info["types"]) != {age_lite.STANZA_TYPE}:
            _unlink(part)
            raise BackupError("readback_failed", None, "readback")
        self._step = "index"
        os.rename(part, final)
        _fsync_dir(dest)
        _atomic_write(final + ".sha256", ("%s  %s\n" % (digest, name)).encode("ascii"))
        entry = {"name": name, "bytes": size, "sha256": digest, "created": _iso(created), "fingerprints": fps, "stanzas": info["stanzas"],
                 "readback_ok": True, "result": "ok"}
        with index_lock(dest):
            idx = self._read_idx(dest)
            idx["backups"] = [e for e in idx["backups"] if e["name"] != name] + [entry]
            write_index(dest, idx)
            self._seen_add(dest, name)
        salt = secrets.token_bytes(16)
        seconds = round(time.monotonic() - t0, 1)
        with self._lock:
            st = self.state()
            st["real_check_codes"][name] = {"salt": salt.hex(), "mac": self._mac(salt, code), "attempts": 0}
            names = sorted(st["real_check_codes"])
            for old in names[:-CODES_KEEP]:
                st["real_check_codes"].pop(old, None)
            st["last_run"] = {"at": _iso(ctx.clock()), "ok": True, "name": name, "bytes": size, "trigger": trigger}
            st["last_success"] = {"at": _iso(created), "name": name, "bytes": size, "sha256": digest, "keys_used": len(recipients), "keys_listed": len(view.keys)}
            st["last_success"]["seconds"] = seconds
            st["first_backup_at"] = st["first_backup_at"] or _iso(created)
            st["retry"] = None
            self.save()
        ctx.audit("backup.created", {"name": name, "bytes": size, "sha256": digest, "recipients": fps, "stanzas": info["stanzas"], "keys_used": len(recipients),
                                     "keys_listed": len(view.keys), "integrity": "ok", "readback_ok": True, "trigger": trigger, "seconds": seconds})
        removed = 0
        try:
            removed = len(self.prune(view))
            with self._lock:
                if self.state().get("prune_fail"):
                    self.state()["prune_fail"] = None
                    self.save()
        except Exception as exc:      # noqa: BLE001  a pruning problem never fails a finished backup; it logs, audits and raises the pruning row (A18)
            self._prune_failed(exc)
        off = tuple(self.state()["notice_off"])
        if "all" not in off:
            extra = {"skip": off} if off else {}
            keep = max(KEEP_MIN, min(KEEP_MAX, view.keep)) if view.keep is not None else KEEP_DEFAULT
            clause = (" Removed %d older %s; keeping the newest %d daily backups." % (removed, "backup" if removed == 1 else "backups", keep)) if removed else ""
            n = len(recipients)
            ctx.notify(backup_alerts.render_event("A1", name=name, size=human(size), n="%d %s" % (n, "key" if n == 1 else "keys"), fps=", ".join(fps), sha=digest,
                                                  removed=clause),
                       "Informational", "backup.made", name, False, **extra)
        return {"ok": True, "name": name, "bytes": size, "sha256": digest, "seconds": seconds, "keys_used": len(recipients), "keys_listed": len(view.keys)}

    def _add_bytes(self, tar, members, name, data, mtime):
        tar.addfile(_tarinfo(name, len(data), mtime), io.BytesIO(data))
        if members is not None:
            members.append({"name": name, "bytes": len(data), "sha256": hashlib.sha256(data).hexdigest()})

    def _add_path(self, tar, members, name, path, mtime, size=None):
        with open(path, "rb") as fh:
            size = os.fstat(fh.fileno()).st_size if size is None else size
            r = _Reader(fh, size)
            tar.addfile(_tarinfo(name, size, mtime), r)
            members.append({"name": name, "bytes": size, "sha256": r.h.hexdigest()})

    def _seen_add(self, dest, name):
        with self._lock:
            seen = self.state().get("dest_seen")
            if isinstance(seen, dict) and seen.get("dest") == dest and isinstance(seen.get("names"), list) and name not in seen["names"]:
                seen["names"] = sorted(seen["names"] + [name])

    def _seen_remove(self, dest, names):
        with self._lock:
            seen = self.state().get("dest_seen")
            if isinstance(seen, dict) and seen.get("dest") == dest and isinstance(seen.get("names"), list):
                seen["names"] = [n for n in seen["names"] if n not in names]

    def _prune_failed(self, exc):
        errno_ = exc.errno if isinstance(getattr(exc, "errno", None), int) else None
        self._log("ERROR", "backup.prune_failed", "Older backups could not be removed.", step="prune", err=type(exc).__name__, errno=errno_, kind="bug")
        self.ctx.audit("backup.prune_failed", {"err": type(exc).__name__, "errno": errno_})
        with self._lock:
            self.state()["prune_fail"] = {"at": _iso(self.ctx.clock()), "err": type(exc).__name__}
            try:
                self.save()
            except OSError as save_exc:
                self._log("ERROR", "backup.job_crashed", "The backup settings file could not be saved.", step="save", err=type(save_exc).__name__, kind="bug")
        self._rows_changed()          # P4b lab L3: the pruning row reaches System health now, so A18 counts its 15 minutes from the failure, not from the next 15-minute pass

    # ------------------------------------------------------------------------------------------------ retention
    def prune(self, view=None):
        """Retention (R1 H2, M1). Keep N counts distinct UTC days: for each day the newest good backup is that day's restore point, and the
        restore points of the newest N days are kept. Any other backup is pruned only once it is older than 24 hours, and never the newest good
        one. The index is reconciled with the folder first: an entry whose file is gone is marked `on_server: false`, never fills a keep slot,
        and nothing is deleted that this code cannot see. Nothing is pruned when root's file is refused."""
        view = view or self.refresh_keys()
        if not view.ok or view.keep is None:
            return []
        dest = check_destination(view.destination)
        keep = max(KEEP_MIN, min(KEEP_MAX, view.keep))
        with index_lock(dest):
            idx = self._read_idx(dest)
            reconcile_index(dest, idx)
            ents = sorted((e for e in idx["backups"] if e.get("on_server", True)), key=lambda e: e["name"], reverse=True)
            good = next((e["name"] for e in ents if e.get("readback_ok")), None)
            now = self.ctx.clock()
            points, days = set(), []
            for e in ents:                                        # newest first: the first good backup of a day is that day's restore point
                day = (e.get("created") or "")[:10]
                if e.get("readback_ok") and day not in days:
                    days.append(day)
                    if len(days) <= keep:
                        points.add(e["name"])
            doomed = [e for e in ents if e["name"] not in points and e["name"] != good and now - (_parse(e["created"]) or now) >= MIN_AGE_PRUNE_S]
            freed = 0
            gone = []
            failure = None
            for e in doomed:
                # P4b (N4): the archive is removed first and counts as gone the moment it is: a refused sidecar leaves a `.sha256` behind (harmless) but the
                # backup is not there, and the next check must not call it a file somebody else removed. Bytes freed count after the unlink.
                arch = os.path.join(dest, e["name"])
                try:
                    try:
                        size = os.lstat(arch).st_size
                        os.unlink(arch)
                        freed += size
                    except FileNotFoundError:
                        pass
                except OSError as exc:
                    failure = exc                  # one refused removal stops the run; what was already removed is still recorded below
                    break
                gone.append(e["name"])
                try:
                    for suffix in (".sha256", ".sig"):
                        try:
                            os.unlink(arch + suffix)
                        except FileNotFoundError:
                            pass
                except OSError as exc:
                    failure = exc
                    break
            if failure is not None and gone:
                self._seen_remove(dest, gone)        # the lab saw "backups disappeared" 45 s after a failed prune: our own removals are not someone else's (item 13)
                idx["backups"] = [e for e in idx["backups"] if e["name"] not in gone]
                write_index(dest, idx)
                with self._lock:
                    for n in gone:
                        self.state()["real_check_codes"].pop(n, None)
                    self.save()
                self.ctx.audit("backup.pruned", {"via": "auto", "names": gone, "bytes_freed": freed, "keep": keep, "keep_unit": "days"})
            if failure is not None:
                raise failure
            if gone:
                idx["backups"] = [e for e in idx["backups"] if e["name"] not in gone]
                self._seen_remove(dest, gone)               # our own pruning is not a deletion by anyone else (A17)
            if gone or idx.pop("_changed", False):
                write_index(dest, idx)
        if gone:
            with self._lock:
                for n in gone:
                    self.state()["real_check_codes"].pop(n, None)
                self.save()
            self.ctx.audit("backup.pruned", {"via": "auto", "names": gone, "bytes_freed": freed, "keep": keep, "keep_unit": "days"})
        return gone

    # ------------------------------------------------------------------------------------------------ the scheduler
    def tick(self, now_utc=None):
        """Called from the scheduler loop. Three failing ticks in a row become a row and an alert (design SW-M12); the error still goes up."""
        try:
            r = self._tick(now_utc)
        except Exception as exc:
            with self._lock:
                st = self.state()
                st["tick_fail"] = int(st.get("tick_fail") or 0) + 1
                try:
                    self.save()
                except OSError as save_exc:
                    self._log("ERROR", "backup.job_crashed", "The backup settings file could not be saved.", step="save", err=type(save_exc).__name__,
                              errno=save_exc.errno if isinstance(save_exc.errno, int) else None, kind="bug")
            self._log("ERROR", "backup.job_crashed", "The backup schedule check failed.", step="tick", err=type(exc).__name__,
                      errno=exc.errno if isinstance(getattr(exc, "errno", None), int) else None, kind="bug")
            raise
        with self._lock:
            st = self.state()
            if st.get("tick_fail"):
                st["tick_fail"] = 0
                self.save()
        return r

    _booted = False

    def _after_restart(self, st):
        """The first tick after the process started: a backup that was running when the old process stopped is reported, not forgotten (design SW-L2).
        The retry state is on disk, so the next attempt follows the saved count."""
        self._booted = True
        self._detect_restore(st)
        rs = st.get("running_since")
        if rs and not is_running():
            self._log("WARN", "backup.interrupted", "A backup was running when the service stopped.", attempt=int(rs.get("attempt") or 1),
                      started_at=str(rs.get("at"))[:20])
            self.ctx.audit("backup.interrupted", {"attempt": rs.get("attempt"), "started_at": rs.get("at")})
            st["running_since"] = None
            self.save()
        if not is_running():
            v = self.keys_view_cached
            dest = v.destination if v is not None and v.ok and isinstance(v.destination, str) and os.path.isdir(v.destination) else None
            n = _clean_stale(os.path.join(self.ctx.data_dir, WORK_DIR), dest)
            if n:
                self._log("INFO", "backup.cleaned", "Leftover backup work files were removed.", count=n)

    def _tick(self, now_utc=None):
        """Reads root's file, and starts a backup when one is due: the scheduled run once a day, then up to three retries at +1 h, +3 h and +7 h."""
        now_utc = now_utc or datetime.fromtimestamp(self.ctx.clock(), timezone.utc)
        view = self.refresh_keys()
        st = self.state()
        if not self._booted:
            self._after_restart(st)
        self._export_if_changed()
        self._restored_step(st)
        if view.ok and view.destination and not st["state_lost"]:
            self._files_gone_check(view)
        if st["schedule"]["on"] and not st["schedule"].get("on_at"):
            st["schedule"]["on_at"] = _iso(self.ctx.clock())          # a state from before this field: the clock starts at the first tick after the upgrade
            self.save()
        if not st["schedule"]["on"] or not view.ok or is_running() or st["state_lost"] or st.get("newer_version"):
            return False
        now = self.ctx.clock()
        ls = st["last_success"]
        ls_t = _parse(ls["at"]) if ls else None
        r = st["retry"]
        if r and r.get("attempt", 4) < 4 and r.get("next_at") and now - r.get("first_at", now) < 86400:
            if now >= r["next_at"] and now - self.last_attempt >= 0 and not (ls_t and ls_t >= r["first_at"]):
                return self.start("schedule", attempt=r["attempt"] + 1)[0]
            return False
        hh, mm = (int(x) for x in st["schedule"]["time"].split(":"))
        inst = now_utc.replace(hour=hh, minute=mm, second=0, microsecond=0)
        if now_utc < inst:
            return False
        if ls_t and ls_t >= inst.timestamp():
            return False
        if r and r.get("day") == inst.strftime("%Y-%m-%d"):
            return False                                             # this day's attempts are used up; tomorrow starts over
        if now - self.last_attempt < RUN_RETRY_S:
            return False
        return self.start("schedule", attempt=1)[0]

    # ------------------------------------------------------------------------------------------------ a restored server (A15)
    RESTORE_MARKER = "restore-prepared.json"
    RESTORE_MARKER_MAX = 64 << 10

    def _read_staging_marker(self, path):
        """The parsed `restore-prepared.json` of one staging folder, or None for anything that is not the plain, small file restore-prepare writes."""
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        except FileNotFoundError:
            return None
        except OSError as exc:
            _lost_line("restore_marker_open", exc)
            return None
        try:
            fst = os.fstat(fd)
            if not stat.S_ISREG(fst.st_mode) or fst.st_size > self.RESTORE_MARKER_MAX:
                return None
            raw = os.read(fd, self.RESTORE_MARKER_MAX + 1)
        except OSError as exc:
            _lost_line("restore_marker_read", exc)
            return None
        finally:
            os.close(fd)
        try:
            doc = json.loads(raw.decode("utf-8"))
        except ValueError:
            return None                                       # not JSON: not a marker; nothing to say about it
        return doc if isinstance(doc, dict) else None

    def _detect_restore(self, st):
        """The first tick after a start: a staging folder whose chain heads are exactly the live archive's chain heads means this archive is the
        staged backup, so the server was restored. Its two fields are shape-checked again here (the file sits in a folder the application account
        can write). The latch is kept in app state; A15 goes out when a channel exists (design F-H4)."""
        if st.get("restored"):
            return
        data = self.ctx.data_dir
        try:
            names = sorted(n for n in os.listdir(data) if backup_format.STAGING_NAME_RE.fullmatch(n))
        except OSError as exc:
            self._log("WARN", "backup.rows_failed", "The data folder could not be listed for a restore marker.", step="restore_detect", err=type(exc).__name__,
                      errno=exc.errno if isinstance(exc.errno, int) else None, kind="bug")
            return
        if not names:
            return
        try:
            live = self.ctx.chain_heads()
        except Exception as exc:      # noqa: BLE001  the archive could not be read: no claim is made
            self._log("WARN", "backup.rows_failed", "The chain heads could not be read for a restore marker.", step="restore_detect", err=type(exc).__name__, kind="bug")
            return
        for n in names:
            doc = self._read_staging_marker(os.path.join(data, n, self.RESTORE_MARKER))
            if not doc:
                continue
            ca, ver, heads = doc.get("created_at"), doc.get("ocw_version"), doc.get("chain_heads")
            if not (isinstance(ca, str) and backup_format.TIME_RE.fullmatch(ca) and isinstance(ver, str) and backup_format.VERSION_RE.fullmatch(ver)):
                continue
            if not isinstance(heads, dict) or heads != live:
                continue
            st["restored"] = {"backup_created_at": ca, "version": ver, "at": _iso(self.ctx.clock()), "a15_sent": False}
            self._log("INFO", "restore.first_start", "This server started for the first time after a restore.", backup_created_at=ca, source_ocw_version=ver,
                      staging_removed=0)
            self.ctx.audit("restore.first_start", {"backup_created_at": ca, "source_ocw_version": ver, "staging_removed": False})
            self.save()
            return

    def _restored_step(self, st):
        """Sends A15 once, as soon as a channel exists. Until then the page shows a row and nothing leaves the server."""
        r = st.get("restored")
        if not r or r.get("a15_sent") or not self.ctx.channels():
            return
        d = _parse(r["backup_created_at"])
        day = "%s %d" % (datetime.fromtimestamp(d, timezone.utc).strftime("%b"), datetime.fromtimestamp(d, timezone.utc).day) if d else "an unknown day"
        self._event("A15", "Warning", "backup.restored", "restore", date=day, ocw_version=r["version"])
        r["a15_sent"] = True
        self.save()

    # ------------------------------------------------------------------------------------------------ files that went (A17)
    ROOT_LINE_TYPES = ("backup.delete_requested", "backup.deleted")
    HISTORY_READ_MAX = 4 << 20

    def _root_delete_lines(self):
        """The delete lines root wrote to its history file (a request before the child runs, a result after), or None when the file can't be
        trusted (not root's, writable by others, a link): then nothing it says is believed. A missing file is an empty list."""
        path = os.path.join(self.ctx.updater_dir, backup_keys.HISTORY_NAME)
        try:
            backup_keys.check_location(path, self.ctx.root_uid, self.ctx.from_dir)
        except backup_keys.FileRefused as exc:
            if exc.reason == "missing":
                return []
            self._log("WARN", "backup.rows_failed", "Root's history file is not trusted, so its delete lines are not used.", step="history", err="FileRefused", kind="bug")
            return None
        try:
            with open(path, "rb") as fh:
                size = os.fstat(fh.fileno()).st_size
                fh.seek(max(0, size - self.HISTORY_READ_MAX))
                raw = fh.read(self.HISTORY_READ_MAX)
        except OSError as exc:
            _lost_line("history_read", exc)
            return None
        out = []
        for line in raw.splitlines():
            try:
                rec = json.loads(line.decode("utf-8"))
            except ValueError:
                continue                                                # a cut first line, or a line that is not JSON: not a delete line
            if isinstance(rec, dict) and rec.get("change") in self.ROOT_LINE_TYPES:
                out.append(rec)
        return out

    @staticmethod
    def _errno_word(code):
        return {errno.EIO: "input/output error", errno.ENOENT: "no such file or directory", errno.EACCES: "permission denied", errno.ESTALE: "stale file handle",
                errno.ENOTDIR: "not a folder", errno.ETIMEDOUT: "timed out", errno.EROFS: "read-only file system", errno.ENXIO: "no such device"}.get(code, "error %s" % code)

    _dest_err = None

    def _files_gone_check(self, view):
        """At each tick: backups this server had in the folder that are not there now. A folder that can't be listed is `destination.unknown`,
        never a deletion. With no earlier set (first run, a new folder, a lost settings file, a restore) the set is recorded and nothing is sent.
        Files named in a root delete line are A17a; the rest A17b, Critical when the newest good backup is among them (design F-M1)."""
        dest = view.destination
        if not dest:
            return
        with index_lock_if_possible(dest):
            try:
                present = {n for n in os.listdir(dest) if NAME_RE.match(n)}
            except OSError as exc:
                self._dest_err = exc.errno if isinstance(exc.errno, int) else 0
                self._log("WARN", "backup.rows_failed", "The backup folder could not be listed.", step="files_gone", err=type(exc).__name__,
                          errno=self._dest_err, kind="bug")
                return
            self._dest_err = None
            with self._lock:
                st = self.state()
                seen = st.get("dest_seen")
                if not isinstance(seen, dict) or seen.get("dest") != dest or not isinstance(seen.get("names"), list):
                    # P4b (M6): every result line root already holds is used up now. After a reset (settings lost, folder changed and changed back, a
                    # restore) an old long delete line must not give its count to files that vanish later with no command.
                    old = [r.get("req") for r in (self._root_delete_lines() or []) if r.get("change") == "backup.deleted" and isinstance(r.get("req"), str)
                           and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", r["req"])]
                    st["dest_seen"] = {"dest": dest, "names": sorted(present), "reqs": old[-200:]}
                    self.ctx.audit("backup.deleted_baseline", {"count": len(present)})
                    self.save()
                    return
                prev = {n for n in seen["names"] if isinstance(n, str) and NAME_RE.match(n)}       # P4 S-M1: only names of the exact pattern
                gone = sorted(prev - present)
                handled = [r for r in (seen.get("reqs") or []) if isinstance(r, str)][-200:]
                if present == prev:
                    return
                st["dest_seen"] = {"dest": dest, "names": sorted(present), "reqs": handled}
                self.save()
            if not gone:
                return
            idx = {e["name"]: e for e in self._read_idx(dest)["backups"]}
            good = sorted((n for n in prev if (idx.get(n) or {}).get("readback_ok")), reverse=True)
            newest_good = good[0] if good else None
        lines = self._root_delete_lines()
        named, budget = set(), 0
        now_t = self.ctx.clock()
        results = {}
        requests = {}
        for rec in (lines or []):
            req = rec.get("req") if isinstance(rec.get("req"), str) and re.fullmatch(r"[A-Za-z0-9_-]{1,64}", rec["req"]) else None
            if req is None:
                continue
            (results if rec.get("change") == "backup.deleted" else requests)[req] = rec
        new_handled = []
        for req, rec in results.items():          # P4 S-M1: only a result line counts, and each request once: it is used up at the check that sees it
            if req in handled:
                continue
            new_handled.append(req)
            names = rec.get("names") if isinstance(rec.get("names"), list) else []
            named |= {n for n in names if isinstance(n, str) and NAME_RE.match(n)}
            if rec.get("names_truncated") is True and type(rec.get("count")) is int and rec["count"] > len(names):
                budget += rec["count"] - len(names)                   # a long delete line lists 200 names; the rest are matched by count
        for req, rec in requests.items():         # a request with no result yet covers its names for one hour (the child may be deleting now); then it is not believed
            if req in results or req in handled:
                continue
            at = _parse(rec.get("at"))
            if at is not None and 0 <= now_t - at < 3600:
                names = rec.get("names") if isinstance(rec.get("names"), list) else []
                named |= {n for n in names if isinstance(n, str) and NAME_RE.match(n)}
        if new_handled:
            with self._lock:
                seen2 = self.state().get("dest_seen")
                if isinstance(seen2, dict):
                    seen2["reqs"] = (list(seen2.get("reqs") or []) + new_handled)[-200:]
                    self.save()
        covered = [n for n in gone if n in named]
        rest = [n for n in gone if n not in named]
        if budget and rest:
            covered += rest[:budget]
            rest = rest[budget:]
        for group, root_line in ((sorted(covered), True), (sorted(rest), False)):
            if not group:
                continue
            top = newest_good in group
            size = self._gone_size(group, idx)
            self.ctx.audit("backup.files_gone_seen", {"count": len(group), "names": group[:200], "with_root_record": "yes" if root_line else "no",
                                                      "newest_good_removed": bool(top)})
            ref = group[0]
            if root_line:
                self._event("A17a", "Warning", "backup.deleted_seen", ref, k=len(group), size=size, newest=backup_alerts.NEWEST_GOOD if top else "")
            else:
                self._event("A17b", "Critical" if top else "Warning", "backup.files_gone", ref, k=len(group), size=size)

    @staticmethod
    def _gone_size(names, idx):
        """The size of the files that went, summed only from index entries whose `bytes` is a whole number from 0 to 2^50 (F-L5)."""
        vals = [e["bytes"] for e in (idx.get(n) for n in names) if e and type(e.get("bytes")) is int and 0 <= e["bytes"] <= 1 << 50]
        return human(sum(vals)) if vals else "size unknown"

    _exported = None

    def _export_if_changed(self):
        v = self.keys_view_cached
        sig = (tuple(sorted(k["fingerprint"] for k in (v.keys if v else []) if self.is_checked(k))), self.state()["schedule"]["on"],
               self.state()["keys_seen"].get("serial"))
        if sig != self._exported:
            self._exported = sig
            self._export_for_root()

    # ------------------------------------------------------------------------------------------------ what the screens read
    def view(self):
        v = self.keys_view_cached or self.refresh_keys()
        st = self.state()
        now = self.ctx.clock()
        keys = []
        for k in v.keys:
            c = st["checks"].get(k["fingerprint"]) or {}
            rc = st["real_checks"].get(k["fingerprint"]) or {}
            if not k["usable"]:
                state = "not_usable"
            elif self.is_checked(k):
                state = "checked"
            else:
                state = "waiting"
            keys.append({"label": k["label"], "fingerprint": k["fingerprint"], "fingerprint_groups": group4(k["fingerprint"]), "added_at": k["added_at"],
                         "added_by": k["added_by"], "add_serial": k["add_serial"], "state": state, "checked_at": c.get("checked_at") if state == "checked" else None,
                         "unusable_reason": k["unusable_reason"], "real_check": rc.get("checked_at") and {"at": rc["checked_at"], "backup_name": rc.get("backup_name"),
                                                                                                         "stated_by": rc.get("stated_by")} or None,
                         "challenge_open": bool(c.get("code_mac")) and now <= c.get("expires_at", 0) and c.get("attempts", 0) < CHALLENGE_ATTEMPTS})
        return {"ok": v.ok, "reason": v.reason, "reason_text": v.reason_text, "serial": v.serial, "changed_at": v.changed_at, "changed_by": v.changed_by,
                "destination": v.destination, "folder_health_warning": bool(getattr(self, "folder_health_warning", False)), "keep": v.keep, "keys": keys, "max_keys": age_lite.MAX_KEYS, "schedule": st["schedule"], "schedule_off": st["schedule_off"],
                "last_run": st["last_run"], "last_success": st["last_success"], "backups": self.list_backups(), "restore_test": st["restore_test"],
                "running": is_running(), "channels": self.ctx.channels(), "notice_off": st["notice_off"], "tampered": v.tampered,
                "real_check_due": self._full_check_due(now), "updater": self.updater_state(),
                "refresh_command": "sudo bash get-ocw.sh --refresh-updater --version %s" % (self.ctx.version or ""),
                "version": self.ctx.version, "paused": self._paused_view(v), "last_run_info": failure_info(st["last_run"], st["schedule"]["on"]),
                "blocked": self._blocked(v), "next_at": self._next_at(now),
                "recent_changes": [{"kind": c["kind"], "at": _iso(c["at"]), "by": _actor(c["by"], True), "serial": c.get("serial"),
                                    "fingerprint_groups": group4(c["fingerprint"][:16]) if c.get("fingerprint") else None, "folder": None,
                                    "from": c.get("from"), "to": c.get("to")}
                                   for c in st["changes"] if now - c["at"] <= CHANGE_SHOW_S][-5:],
                "schedule_never_on": bool(not st["schedule"]["on"] and not st["schedule_off"] and any(k["state"] == "checked" for k in keys))}

    def grant_refusal(self):
        """Root's record that the key file's folder failed the rules at an upgrade and its write grant was removed (R5), or None. Read the way the key
        file is: a plain file, no link, root's, not writable by anyone else."""
        kind, doc = self._read_marker()
        if kind == "untrusted":                     # a record root does not own alone still stops backups
            return {"reason": "The upgrade's record about the backup folder can't be trusted.", "at": None, "code": "unknown", "untrusted": True}
        return doc

    def _read_marker(self):
        """("none" | "ok" | "untrusted", the marker's content or None). A marker that is there but is not root's alone is untrusted, which also pauses."""
        path = os.path.join(self.ctx.updater_dir, GRANT_REFUSED_FILE)
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        except FileNotFoundError:
            return "none", None
        except OSError:
            return "untrusted", None                               # a link, or a file this account can't open: not root's plain file
        try:
            st = os.fstat(fd)
            if not stat.S_ISREG(st.st_mode) or st.st_uid != TRUSTED_ROOT_UID or st.st_mode & 0o022:
                return "untrusted", None
            doc = json.loads(os.read(fd, 4096).decode("utf-8"))
        except (OSError, ValueError):
            return "untrusted", None
        finally:
            os.close(fd)
        if not isinstance(doc, dict):
            return "untrusted", None
        code = doc.get("reason_code") if doc.get("reason_code") in backup_alerts.GRANT_REASON_WORDS else "unknown"
        return "ok", {"reason": backup_format.printable(doc.get("reason"), 300), "at": doc.get("at"), "code": code}

    BLOCKED_HINTS = {
        "grant": "Backups are paused: the backup folder was refused at the last upgrade (see the red note above).",
        "marker": "Backups are paused: the upgrade's record about the backup folder can be changed by accounts other than root (see the red note above).",
        "state": "Backups are paused: the backup settings file was lost or is from a newer version (see the red note above).",
        "updater_old": "Refresh this server's updater first (see Add a backup key).",
        "no_updater": "This server has no updater, so backups can't be managed here.",
        "key_file": "Backups are paused until the key file is fixed (see the red note above).",
        "pq": "Backups are paused until the cryptography library is reinstalled (see the red note above).",
    }

    def _key_file_gone(self, v):
        return (not v.ok) and v.reason == "missing" and (self.state()["keys_seen"].get("serial") or 0) > 0

    def _blocked(self, v):
        """R3 design M1: ONE reason why the controls are unavailable, sent by the server, used for every disabled control and its hint (null when
        nothing blocks)."""
        reason = None
        st = self.state()
        if st["state_lost"] or st.get("newer_version"):
            reason = "state"                                   # P4 D-H1: Settings says what System health says
        elif self._key_file_gone(v):
            reason = "key_file"
        elif v.ok:
            kind, _doc = self._read_marker()
            if kind == "untrusted":
                reason = "marker"                              # P4 D-M2: its own cause, not "refused at the last upgrade"
            elif self.grant_refusal():
                reason = "grant"
            else:
                try:
                    _probe_cached()
                except age_lite.PQUnavailable:
                    reason = "pq"
                except Exception:       # noqa: BLE001
                    reason = None
        else:
            ust = self.updater_state()
            if v.reason == "missing" and ust == "old":
                reason = "updater_old"
            elif v.reason == "missing" and ust == "none":
                reason = "no_updater"
            elif v.reason != "missing":
                reason = "key_file"
        return {"reason": reason, "hint": self.BLOCKED_HINTS[reason]} if reason else None

    def _next_at(self, now):
        st = self.state()
        if not st["schedule"]["on"]:
            return None
        hh, mm = (int(x) for x in st["schedule"]["time"].split(":"))
        d = datetime.fromtimestamp(now, timezone.utc)
        nxt = d.replace(hour=hh, minute=mm, second=0, microsecond=0)
        if nxt <= d:
            nxt += timedelta(days=1)
        return nxt.strftime("%Y-%m-%dT%H:%M:%SZ")

    def _app_dir(self):
        return os.path.join(os.path.dirname(str(self.ctx.updater_dir).rstrip("/")), "current")

    @staticmethod
    def _account():
        try:
            import pwd
            return pwd.getpwuid(os.getuid()).pw_name
        except Exception:      # noqa: BLE001
            return None

    def _paused_view(self, v):
        """The red note on Settings > Backups: the same cause and fix System health shows, for every pause (P4 D-H1, D-M1, D-M2; the approved pause pattern)."""
        st = self.state()
        if st.get("newer_version"):
            return {"reading": "The backup settings file was written by a newer version of the application. Backups are paused until that version is back.",
                    "todo": "Nothing was changed or moved. Run that version again; this version reads the file and does not rewrite it.", "command": None}
        if st["state_lost"]:
            sl = st["state_lost"]
            return {"reading": state_lost_reading(sl), "todo": STATE_LOST_TODO_HERE, "command": None}
        if self._key_file_gone(v):
            reading, todo, command = paused_info(v)
            return {"reading": "The backup key file that was there is gone. Backups are paused.", "todo": todo, "command": command}
        if not v.ok and v.reason != "missing":
            reading, todo, command = paused_info(v)
            return {"reading": reading, "todo": todo, "command": command}
        if not v.ok:
            return None
        kind, _doc = self._read_marker()
        if kind == "untrusted":
            return {"reading": "The upgrade's record about the backup folder can be changed by accounts other than root. Backups are paused.", "todo": MARKER_TODO, "command": None}
        gr = self.grant_refusal()
        if gr:
            code = gr.get("code") if gr.get("code") in backup_alerts.GRANT_REASON_WORDS else "unknown"
            words = backup_alerts.GRANT_REASON_WORDS.get(code, backup_alerts.GRANT_UNKNOWN_WORDS)
            return {"reading": grant_reading(words), "todo": FAIL_TODO["destination_grant_refused"], "command": None}
        try:
            _probe_cached()
            return None
        except age_lite.PQUnavailable:
            reading, todo, command = pq_pause(self.ctx.version, self._app_dir(), self._account())
        except Exception:       # noqa: BLE001
            return None
        return {"reading": reading, "todo": todo, "command": command}

    def _full_check_due(self, now):
        st = self.state()
        if not st["first_backup_at"]:
            return False
        last = max([_parse(r.get("checked_at")) or 0 for r in st["real_checks"].values()] + [_parse(st["first_backup_at"]) or 0])
        return now - last > FULL_CHECK_DAYS * 86400

    NON_PAUSE_HOLD = ("backup_result|", "backup_folder|", "backup_setting|", "backup_prune", "backup_staging", "backup_ops|", "backup_unknown")

    def bell_message(self):
        """One plain sentence for the bell and the banner while the last backup run failed (a deferred start is not a failure), else None. It ends
        with the next good run, the way the result row does (design B5)."""
        try:
            lr = self.state().get("last_run")
        except Exception:      # noqa: BLE001  the bell never fails because of this
            return None
        if not isinstance(lr, dict) or lr.get("ok") is not False or lr.get("skipped"):
            return None
        code = lr.get("reason")
        return "The last backup failed: %s. %s" % (REASONS.get(code) or "an unexpected error stopped it", fail_sentence(code))

    def bell_info(self):
        """For the bell (P4 D-H2): {"text", "kind": "backup_failed", "since"} while the last backup run failed, else None. `since` is the failure time, which
        does not change between polls, so Mark all as read holds until the next good backup."""
        text = self.bell_message()
        if not text:
            return None
        return {"text": text, "kind": "backup_failed", "since": self.state()["last_run"].get("at")}

    SERVICE_UNIT = backup_alerts.SERVICE_UNIT
    LOGS_FILTER = "component=scheduler"

    def health_items(self, ready=None):
        """The Backups rows for System health's Storage section (spec 6.1). Reads cached state only; nothing probes or writes.
        `ready` is the updater's readiness record as the application read it (a dict) or None; the one field used is `backup_grant`.
        When the rows cannot be built the answer is a failure row and a `hold` row, never a missing row: an open alert is neither confirmed nor
        cleared by silence (design B3, SW-H5)."""
        try:
            return self._health_items_inner(ready)
        except Exception as exc:      # noqa: BLE001
            self._log("ERROR", "backup.rows_failed", "The backup health rows could not be built.", step="health_rows", err=type(exc).__name__,
                      errno=exc.errno if isinstance(getattr(exc, "errno", None), int) else None, kind="bug")
            return failure_rows()

    def _file_alert(self, reason):
        code = reason if reason in backup_keys.REASON_WORDS else "unknown"
        aid = "A9rollback" if code == "serial_rollback" else "A9"
        if code == "set_changed_same_serial" and "A9changed" in backup_alerts.STATES:
            aid = "A9changed"                        # P4 U-M2: its own words when the alert table has them
        elif code == "set_changed_same_serial":
            aid = "A9rollback"
        return backup_alerts.row_alert("file", aid, reason_code=code, words=backup_keys.refusal_words(code))

    @staticmethod
    def pause_other_prefixes():
        """The alert keys of every pause row except the key-file row, taken from the one condition table (P4 C7)."""
        return tuple("backup_paused|%s" % t for t in backup_alerts._PAUSED if t != "file")

    def _hold_row(self, other_pauses=False, all_pauses=False):
        hold = list(self.NON_PAUSE_HOLD) + (["backup_paused|"] if all_pauses else list(self.pause_other_prefixes()) if other_pauses else [])
        return {"key": "storage.backups.hold", "label": "Backups", "state": "ok", "reading": "", "hold": hold}

    ROW_LABELS = {"setup": "Backups", "state": "Backup settings file", "file": "Backup key file", "pq": "Backup encryption library", "last": "Last backup",
                  "failed": "Last backup", "waiting": "Backup key check", "missed": "Backup schedule", "result": "Last backup", "result_close": "Last backup",
                  "tick_failing": "Backup schedule check", "schedule_off": "Backup schedule", "no_channel": "Backup notice", "no_notice": "Backup notice",
                  "one_key": "Backup keys", "changed": "Backup keys changed", "keep_lowered": "Backups kept", "schedule_never": "Backup schedule",
                  "stale": "Backup schedule", "skipped": "Last scheduled start", "staging": "Restore staging folder", "destination": "Backup folder",
                  "real_check": "Backup read check", "restore_test": "Restore test", "marker_untrusted": "Backup folder record", "grant_unchecked": "Backup folder",
                  "space": "Backup folder", "pause_unknown": "Backups", "health_failed": "Backups", "prune_failed": "Backup pruning"}

    def _health_items_inner(self, ready=None):
        v = self.keys_view_cached or self.refresh_keys()
        st = self.state()
        now = self.ctx.clock()
        K = "storage.backups"
        out = []
        cl = types.SimpleNamespace(result=None, file=None)     # P4b (N11): this build's own closers; rows are built from several threads at once

        def add(key, state, reading, todo=None, **extra):
            head = key.split(".")[0]
            row = {"key": "%s.%s" % (K, key), "label": self.ROW_LABELS.get(head, "Backups"), "state": state, "reading": reading, "what_to_do": todo}
            row.update(extra)
            if key.startswith(backup_alerts.PAGE_ONLY_PREFIXES) or key in backup_alerts.NO_ALERT_TAILS:
                row["alert"] = False                      # the page shows it; the alert path never sees it (design SW-H1)
            out.append(row)
        # Every pause row is built first, in a step of its own (P4 M7): a failure in any later row never hides one of them.
        try:
            stop, gr = self._pause_rows(add, out, v, st, now, cl)
        except Exception as exc:      # noqa: BLE001  the pause rows are never silently missing (design F-H3)
            self._log("ERROR", "backup.rows_failed", "The backup pause rows could not be built.", step="pause_rows", err=type(exc).__name__, kind="bug")
            self._pause_unknown(add, out, "The backup pause state could not be read, so the pause rows are not shown.")
            out.append(self._hold_row(all_pauses=True))             # P4b (N5): an open pause alert is neither confirmed nor cleared by this failure
            stop, gr = False, None
        if stop:
            return out
        try:
            self._other_rows(add, out, v, st, now, gr, ready, cl)
        except Exception as exc:      # noqa: BLE001  the pause rows above stay; this part says it failed and holds its own alerts
            self._log("ERROR", "backup.rows_failed", "The backup health rows could not be built.", step="health_rows", err=type(exc).__name__,
                      errno=exc.errno if isinstance(getattr(exc, "errno", None), int) else None, kind="bug")
            out[:] = [r for r in out if not r.get("hold") and r["key"] not in ("storage.backups.health_failed",)]
            out.extend(failure_rows(paused=False))
        return out

    def _pause_unknown(self, add, out, reading):
        if any(r.get("key") == "storage.backups.pause_unknown" for r in out):
            return
        add("pause_unknown", "critical", reading, "Open View in Logs below and send the newest line's reference with a support bundle.",
            logs_filter=self.LOGS_FILTER, **backup_alerts.row_alert("pause_unknown", "pause_unknown"))

    def _pause_rows(self, add, out, v, st, now, cl):
        """(stop, grant refusal or None). `stop` is True when the key file is refused: no other row is built then, and the hold row keeps the other
        pause alerts open (P4 C7)."""
        if st.get("newer_version"):
            fields = {}
            ident = backup_alerts.identity("state", "newer")
            if ident:
                cond, key, mode, caps = ident
                fields = {"alert": True, "alert_what": "Backups are paused: the backup settings file was written by a newer version of the application.",
                          "alert_todo": "Nothing was changed or moved. Run that version again; backups resume when it can read the file.",
                          "clear_text": "Backups are no longer paused: the backup settings file can be read by this version.", "alert_cond": cond, "alert_key": key,
                          "alert_mode": mode, "caps": caps, "reason_code": "newer"}
            add("state", "critical", "The backup settings file was written by a newer version of the application. Backups are paused until that version is back.",
                "Nothing was changed or moved. Run that version again; this version reads the file and does not rewrite it.", **fields)
        if st["state_lost"]:
            sl = st["state_lost"]
            code = sl.get("code") if sl.get("code") in backup_alerts.STATE_LOST_WORDS else "damaged"
            add("state", "critical", state_lost_reading(sl), STATE_LOST_TODO, **backup_alerts.row_alert("state", "A19", reason_code=code, words=backup_alerts.STATE_LOST_WORDS[code]))
        if not v.ok:
            if v.reason == "missing" and (st["keys_seen"].get("serial") or 0) > 0:
                reading, todo, command = paused_info(v)               # the file was there and is gone: a pause, not "not set up"
                add("file", "critical", "The backup key file that was there is gone. Backups are paused.", todo + (("\n" + command) if command else ""), **self._file_alert("missing"))
                out.append(self._hold_row(other_pauses=True))
            elif v.reason == "missing":
                if self.updater_state() == "old":
                    add("setup", "off", "This server's updater hasn't refreshed its own files yet, so it can't manage backup keys.",
                        "Open Settings > Backups and run the refresh command shown there.")
                else:
                    add("setup", "off", "Not set up. Backup keys are added on the server.", "Open Settings > Backups: it shows the command to run on the server.")
            else:
                reading, todo, command = paused_info(v)
                add("file", "critical", reading, todo + (("\n" + command) if command else ""), **self._file_alert(v.reason))
                out.append(self._hold_row(other_pauses=True))          # the other rows were not built: their open alerts stay as they are (design SW-H5, P4 C7)
            return True, None
        if self._file_latch:                       # the key file is accepted now, but its refusal has not reached an alert yet
            lt = self._file_latch
            key = "backup_paused|file|%s" % (lt["reason"] if lt["reason"] in backup_keys.REASON_WORDS else "unknown")
            opened = False
            try:
                opened = bool(self.ctx.alert_open and self.ctx.alert_open(key))
            except Exception:      # noqa: BLE001  a failing lookup keeps the row (the 24 hours end it)
                opened = False
            if opened or now - lt["at"] > self.LATCH_S:
                self._file_latch = None
            else:
                late = types.SimpleNamespace(reason=lt["reason"], reason_text="The backup key file %s." % backup_keys.refusal_words(lt["reason"]))
                reading, todo, command = paused_info(late)
                add("file", "critical", reading + " It is accepted again now.", todo + (("\n" + command) if command else ""), **self._file_alert(lt["reason"]))
        if not self._file_latch:
            # the key file is accepted: it closes an open key-file pause alert (whatever its reason code) in the same pass, with A9's own clear text
            cl.file = ({"key": "storage.backups.file_close", "label": "Backup key file", "state": "ok", "reading": "",
                        "close_key": backup_alerts.identity("file", "x")[1].rsplit("|", 1)[0] + "|",
                        "close_text": backup_alerts.render("A9", words="", version=getattr(v, "serial", None) or "")[2]})
        try:
            _probe_cached()
        except age_lite.PQUnavailable:
            pr = pq_pause(self.ctx.version, self._app_dir(), self._account())
            add("pq", "critical", pr[0], pr[1], **backup_alerts.row_alert("pq", "A25"))
        except Exception as exc:      # noqa: BLE001  the check itself broke: a pause row, never silence (P4 M7)
            self._log("ERROR", "backup.rows_failed", "The encryption check could not run.", step="probe", err=type(exc).__name__, kind="bug")
            self._pause_unknown(add, out, "The encryption check could not run, so backups are paused.")
        marker, gr = None, None
        try:
            marker, _doc = self._read_marker()
            gr = self.grant_refusal()
        except Exception as exc:      # noqa: BLE001
            self._log("ERROR", "backup.rows_failed", "The backup pause rows could not be built.", step="pause_rows", err=type(exc).__name__, kind="bug")
            self._pause_unknown(add, out, "The backup pause state could not be read, so the pause rows are not shown.")
            out.append(self._hold_row(other_pauses=True))           # P4b (N5): the marker and grant alerts stay as they are
        if marker == "untrusted":
            add("marker_untrusted", "critical", "The upgrade's record about the backup folder can be changed by accounts other than root. Backups are paused.",
                MARKER_TODO, **backup_alerts.row_alert("marker_untrusted", "marker_untrusted"))
        elif gr:
            code = gr.get("code") if gr.get("code") in backup_alerts.GRANT_REASON_WORDS else "unknown"
            words = backup_alerts.GRANT_REASON_WORDS.get(code, backup_alerts.GRANT_UNKNOWN_WORDS)
            add("destination.grant", "critical", grant_reading(words), FAIL_TODO["destination_grant_refused"],
                **backup_alerts.row_alert("destination.grant", "A13", reason_code=code, words=words))
        return False, gr

    def _other_rows(self, add, out, v, st, now, gr, ready, cl):
        usable = [k for k in v.keys if k["usable"]]
        checked = [k for k in usable if self.is_checked(k)]
        waiting = [k for k in usable if not self.is_checked(k)]
        if not v.keys:
            add("setup", "off", "Not set up. Backup keys are added on the server.", "Open Settings > Backups: it shows the command to run on the server.")
            return
        ls, lr = st["last_success"], st["last_run"]
        fi = failure_info(lr, st["schedule"]["on"], for_health=True)
        self._result_rows(add, v, st, now, ls, lr, fi, checked, gr, cl)
        if fi and fi["kind"] == "skipped":
            add("skipped", "ok", fi["reading"])
        if checked and not st["schedule"]["on"] and not st["schedule_off"]:
            add("schedule_never", "warning", "Scheduled backups are not turned on. No backup is made unless someone chooses Back up now.", "Turn the schedule on in Settings > Backups.")
        if os.path.isdir(ctx_dir := self.ctx.data_dir):
            try:
                stg_all = sorted(n for n in os.listdir(ctx_dir) if n.startswith("restore-staging-"))
            except OSError:
                stg_all = []
            stg = [n for n in stg_all if backup_format.STAGING_NAME_RE.fullmatch(n)]            # R3 M2: only the name this tool makes is ever put in a command
            if stg:
                import shlex
                add("staging", "warning", "A restore staging folder is still on this server (%s). It holds a plain, unencrypted copy of the archive, the keyring and this server's settings." % stg[0],
                    "If the restore is finished or abandoned, remove it on the server:\nsudo rm -rf %s" % shlex.quote(os.path.join(ctx_dir, stg[0])),
                    **backup_alerts.row_alert("staging", "staging"))
            elif stg_all:
                add("staging", "warning", "A folder whose name starts with restore-staging- is in the data folder. If a restore left it, it holds a plain copy of a backup.",
                    "Look at the data folder on the server and remove it if the restore is finished. No command is suggested because its name is not one this tool makes.",
                    **backup_alerts.row_alert("staging", "staging"))
        for k in waiting:
            add("waiting.%s" % k["fingerprint"][:8], "warning", "A key is waiting for its check: %s... Backups don't use it yet." % group4(k["fingerprint"][:16]),
                "Run the check in Settings > Backups.")
        if not st["schedule"]["on"]:
            if st["schedule_off"]:
                so = st["schedule_off"]
                add("schedule_off", "warning", "Scheduled backups are off (turned off by %s on %s). The kept backups stay." % (_actor(so["by"]), _health_time(so["at"])),
                    "Turn the schedule on in Settings > Backups.", **backup_alerts.row_alert("schedule_off", "A5"))
        else:
            # An administrator's action is not a flap: the schedule-off alert clears in the pass that sees the schedule on, not after the 10-minute
            # hold that conditions the server measures (folder, disk) wait out.
            out.append({"key": "storage.backups.schedule_off_close", "label": "Backups", "state": "ok", "reading": "",
                        "close_key": backup_alerts.identity("schedule_off")[1], "close_text": backup_alerts.render("A5")[2]})
        self.folder_health_warning = False            # P4b L-h: Settings shows a neutral line while System health has a warning about the folder (flag in the view)
        if gr:
            pass                                    # its own pause row was built first
        elif self._dest_err is not None and v.destination and v.ok:
            self.folder_health_warning = True
            word = self._errno_word(self._dest_err)
            add("destination.unknown", "warning", "The backup folder could not be checked (%s)." % word,
                "On the server, check the folder exists and is mounted, then choose Check now.",
                **backup_alerts.row_alert("destination.unknown", "folder_unknown", errno_word=word))
        elif v.destination and v.ok and os.path.isdir(v.destination) and not folder_writable(v.destination):
            add("destination.readonly", "warning", "The backup folder isn't writable by the OCW service, so backups to it fail.", FAIL_TODO["destination_not_writable"],
                **backup_alerts.row_alert("destination.readonly", "A12"))
        grant_word = ready.get("backup_grant") if isinstance(ready, dict) else None
        if grant_word in ("not_reconciled", "reload_failed") and v.destination and v.ok and not gr:
            self.folder_health_warning = True
            add("grant_unchecked", "warning", _state_text("A14")[0], FAIL_TODO["destination_not_writable"], **backup_alerts.row_alert("grant_unchecked", "A14"))
        self._space_row(add, v)
        rs = st.get("restored")
        if rs and not rs.get("a15_sent") and not self.ctx.channels():
            add("restored_no_channel", "warning", "Restored from a backup: alert channels are not set up on this server.",
                "Add a channel in Settings > Alerting; the restore notice goes out when it is saved.")
        if not self.ctx.channels():
            add("no_channel", "warning", "No alert channel is set up, so no record of each backup's sha256 leaves this server.", "Add a channel in Settings > Alerting.")
        for ch in ("webhook", "email"):
            if ch in st["notice_off"] and ch in self.ctx.channels():
                add("no_notice.%s" % ch, "warning", "The Backup made notice is off for %s, so that channel gets no record of each backup's sha256." % ch.capitalize(),
                    "Turn it on in Settings > Backups.", **backup_alerts.row_alert("no_notice.%s" % ch, "A20", channel=ch.capitalize()))
        if len(checked) == 1:
            add("one_key", "warning", "Only one checked backup key. If it is lost, no one can open the backups.", "Add a second key on the server and keep it somewhere else.")
        for c in st["changes"]:
            if now - c["at"] > CHANGE_SHOW_S:
                continue
            when = _health_time(_iso(c["at"]))
            ver = "key file version %s" % c["serial"]
            check = "If you didn't expect this, check the key history on the server:\nsudo ocw-updater backup-key list"
            if c["kind"] == "added":
                add("changed.added.%s" % int(c["at"]), "warning", "Backup key added on the server by %s on %s (%s): %s..." % (_actor(c["by"], True), when, ver, group4(c["fingerprint"][:16])), check)
            elif c["kind"] == "removed":
                add("changed.removed.%s" % int(c["at"]), "warning", "Backup key removed on the server by %s on %s (%s): %s..." % (_actor(c["by"], True), when, ver, group4(c["fingerprint"][:16])), check)
            elif c["kind"] == "folder":
                add("changed.folder.%s" % int(c["at"]), "warning", "Backup folder changed on the server by %s on %s (%s)." % (_actor(c["by"], True), when, ver), check)
            elif c["kind"] == "keep_lowered":
                add("keep_lowered.%s" % int(c["at"]), "warning", "The number of kept backups was lowered on the server from the newest %d to the newest %d daily backups on %s." % (c["from"], c["to"], when), check)
        if st.get("prune_fail"):
            if (st["prune_fail"] or {}).get("err") == "IndexRebuilt":
                add("prune_failed", "warning", "The list of backups could not be read and was rebuilt from the folder. Older backups are removed again after the next good backup.",
                    "Check the backup folder's permissions on the server, then choose Back up now.", logs_filter=self.LOGS_FILTER, **backup_alerts.row_alert("prune_failed", "A18"))
            else:
                add("prune_failed", "warning", "Older backups could not be removed at the last run, so the backup folder keeps growing.",
                    "Open View in Logs below and send the newest line's reference with a support bundle, then check the folder's permissions on the server.",
                    logs_filter=self.LOGS_FILTER, **backup_alerts.row_alert("prune_failed", "A18"))
        for ch, k in sorted(self._undelivered_by_channel().items()):
            label = ch.capitalize()
            add("records_undelivered.%s" % ch, "warning", backup_alerts.one_form("%d backups have no sha256 record on %s: the messages expired before delivery." % (k, label), k),
                "Check the channel in Settings > Alerting, then compare the list in Settings > Backups.",
                **backup_alerts.row_alert("records_undelivered.%s" % ch, "A22", count=k, channel=label))
        if int(st.get("tick_fail") or 0) >= 3:
            add("tick_failing", "warning", "The backup schedule check has failed %d times in a row." % int(st["tick_fail"]),
                "Open View in Logs below and send the newest line's reference with a support bundle.", logs_filter=self.LOGS_FILTER,
                **backup_alerts.row_alert("tick_failing", "A23"))
        if self._full_check_due(now):
            add("real_check", "warning", "No one has opened a whole recent backup to check it for 180 days.", "Check that a real backup opens (Settings > Backups).")
        rt = st["restore_test"]
        base = _parse(rt["at"] + "T00:00:00Z") if rt else _parse(st["first_backup_at"])
        if ls and base and now - base > RESTORE_TEST_DAYS * 86400:
            add("restore_test", "warning", "No restore test recorded for 12 months.", "Run the restore drill on a spare server, then record it in Settings > Backups.")
        if cl.result:
            out.append(cl.result)
        if cl.file:
            out.append(cl.file)

    SPACE_WARN_BELOW = 3             # backups that still fit in the folder's free space before the row warns

    def _space_row(self, add, v):
        """P4 A-M11: how many more backups fit in the backup folder's free space, from the last good backup's size. Warns below 3, before a backup fails for space."""
        ls = self.state().get("last_success")
        if not (v.ok and isinstance(v.destination, str) and isinstance(ls, dict) and type(ls.get("bytes")) is int and ls["bytes"] > 0):
            return
        try:
            free = shutil.disk_usage(v.destination).free
        except OSError:
            return
        fit = int(free // ls["bytes"])
        if fit < self.SPACE_WARN_BELOW:
            add("space", "warning", "The backup folder has room for about %d more %s (%s free, the last backup was %s)." % (fit, "backup" if fit == 1 else "backups", human(free), human(ls["bytes"])),
                "Free space in the backup folder, or lower how many are kept on the server:\nsudo ocw-updater backup keep <N>")

    def _undelivered_names(self):
        """{channel: set of backup names} whose "Backup made" record never reached the channel (expired or refused), from the alert manager."""
        out = {}
        try:
            for u in (self.ctx.undelivered() or []):
                if NAME_RE.match(str(u.get("ref"))):
                    out.setdefault(str(u.get("channel")), set()).add(u["ref"])
        except Exception as exc:      # noqa: BLE001  the page still shows the list; the loss is logged
            self._log("ERROR", "backup.rows_failed", "The undelivered records could not be read.", step="undelivered", err=type(exc).__name__, kind="bug")
        return out

    def _undelivered_by_channel(self):
        """{channel: how many of the backups still on the server have no record there}. A pruned backup drops out, so the row clears as they age out."""
        by = self._undelivered_names()
        if not by:
            return {}
        try:
            names = {e["name"] for e in self.list_backups()}
        except Exception as exc:      # noqa: BLE001
            self._log("ERROR", "backup.rows_failed", "The backup list could not be read.", step="undelivered", err=type(exc).__name__, kind="bug")
            return {}
        return {ch: len(v & names) for ch, v in by.items() if v & names}

    def _result_rows(self, add, v, st, now, ls, lr, fi, checked, gr=None, cl=None):
        """The one result row (design SW-H2): failed, missed, never finished or stalled, one alert that escalates; and the closer that gives its clear
        text from the facts of this build (a newer last success, or the schedule turned off). Page wording is unchanged; the channel text is fixed."""
        on = st["schedule"]["on"]
        ls_t = _parse(ls["at"]) if ls else None
        on_at = _parse(st["schedule"].get("on_at")) if on else None
        base = max(ls_t or 0, on_at or 0)
        late = bool(on and base and now - base > MISSED_AFTER_S)
        rs = st.get("running_since")
        stalled, minutes = False, 0
        if is_running() and rs and _parse(rs.get("at")):
            limit = max(STALL_MIN_S, STALL_FACTOR * float((ls or {}).get("seconds") or 0))
            elapsed = (time.monotonic() - self._run_mono) if (self._run_mono and self._run_at == rs.get("at")) else now - _parse(rs["at"])
            if elapsed > limit:
                stalled, minutes = True, int(elapsed // 60)
                if st.get("stall_logged") != rs["at"]:
                    st["stall_logged"] = rs["at"]
                    self._log("WARN", "backup.stalled", "A backup has been running far longer than usual.", started_at=str(rs["at"])[:20], minutes=minutes)
        failed = bool(fi and fi["kind"] == "failed")
        if not failed:
            self._last_row(add, v, st, now, ls, checked)
        code = (lr or {}).get("reason") if failed else None
        reason = REASONS.get(code) or "an unexpected error stopped it" if failed else None
        last_txt = backup_alerts.alert_time(ls["at"]) if ls else "none yet"
        alert = on                                                  # a stalled, late or never-finished run is a scheduled backup's fault
        if stalled:
            vals = dict(time=backup_alerts.alert_time(rs["at"]), minutes=minutes)       # one reading and one next step on the page and in the alert (P4 P-M12)
            rd, td = _state_text("A21", **vals)
            add("result", "warning", rd, td, **(backup_alerts.row_alert("result", "A21", **vals) if alert else {}))
            return
        if late:
            last_try = reason if failed else "no try has failed"
            if ls:
                vals = dict(last=last_txt, reason=last_try)
                rd, td = _state_text("A3", **vals)
                add("result", "critical", rd, td, **backup_alerts.row_alert("result", "A3", **vals))
            else:
                vals = dict(time=backup_alerts.alert_time(st["schedule"].get("on_at")))
                rd, td = _state_text("A4", **vals)
                add("result", "critical", rd, td, **backup_alerts.row_alert("result", "A4", **vals))
            return
        if failed:
            prev = (" The previous one is from %s." % _health_time(ls["at"])) if ls else ""
            r = st.get("retry")
            if on and r and r.get("next_at") and r.get("attempt", 4) < 4:
                nxt = backup_alerts.alert_time(r["next_at"])
            else:
                na = self._next_at(now)
                nxt = backup_alerts.alert_time(na) if na else "when you choose Back up now"
            fields = {}
            if code not in OWN_ROW_REASONS:               # a pause has its own row and alert; a failed Back up now alerts too (design O2)
                fields = backup_alerts.row_alert("result", "A2", time=backup_alerts.alert_time(lr.get("at")), reason=reason, last=last_txt, next=nxt,
                                                 todo=backup_alerts.FAIL_TODO_SHORT.get(code, backup_alerts.FAIL_TODO_SHORT_DEFAULT))
            todo = SEE_PAUSE_ROW["destination_grant_refused"] if (code == "destination_grant_refused" and gr) else fi["todo"]      # the fix is shown once, on the pause row
            add("result", "warning", fi["reading"] + prev, todo, **fields)
            return
        # healthy: the closer carries the clear text for an open result alert
        if not on and (not ls or ls_t is None or now - ls_t > MISSED_AFTER_S):
            close = backup_alerts.render("A3close")[0]       # turned off, and no recent good backup explains the close
        elif ls:
            close = backup_alerts.render("A2", time=backup_alerts.alert_time(ls["at"]), reason="", last="", next="", todo="")[2]
        else:
            close = "Backups are working again."
        if cl is not None:
            cl.result = {"key": "storage.backups.result_close", "label": "Last backup", "state": "ok", "reading": "",
                         "close_key": "backup_result|storage.backups.result", "close_text": close}

    def _last_row(self, add, v, st, now, ls, checked):
        """The "last backup" page row (a page row only: the result row owns the alert)."""
        if ls:
            nxt = self._next_run_text(now)
            kl = ls.get("keys_listed", len(v.keys))
            ku = ls.get("keys_used", len(checked))
            last_ok_t = _parse(ls["at"])
            if not st["schedule"]["on"] and last_ok_t and now - last_ok_t > STALE_OFF_S:
                # R3 design M7: the last-backup row itself carries the warning, so a green row is never beside the same warning
                add("last", "warning", "Last encrypted backup %s (%s, %d days ago), encrypted to %d of %d %s. Scheduled backups are off." % (
                    _health_time(ls["at"]), human(ls["bytes"]), int((now - last_ok_t) // 86400), ku, kl, "key" if kl == 1 else "keys"),
                    "Choose Back up now, or turn the schedule on, in Settings > Backups.")
            else:
                add("last", "ok", "Last encrypted backup %s (%s), encrypted to %d of %d %s.%s" % (_health_time(ls["at"]), human(ls["bytes"]), ku, kl, "key" if kl == 1 else "keys", nxt))
        elif checked:
            add("last", "warning", "Backup keys are set up, but no backup has been made yet.", "Turn the schedule on, or choose Back up now, in Settings > Backups.")

    def running_text(self):
        """The words an upgrade or evidence build shows while it waits for a backup (design SW-H4), or None when no backup runs."""
        rs = self.state().get("running_since")
        if not is_running() or not rs:
            return None
        return "A backup started at %s is still running. It finishes on its own; the upgrade starts after it." % backup_alerts.alert_time(rs.get("at"))

    def _next_run_text(self, now):
        nxt = self._next_at(now)
        return (" Next %s." % _health_time(nxt)) if nxt else ""        # R3 design M3: the same form as every other time on the page

    def cover_sheet(self):
        """The cover sheet's "Encrypted backups" row and the manifest's additive `backup` object (cached; nothing probed)."""
        st = self.state()
        ls = st["last_success"]
        if ls:
            text = "An encrypted backup was last made on %s, encrypted to %d post-quantum %s. Backup keys are managed on the server's command line." % (
                ls["at"][:10], ls.get("keys_used", 0), "key" if ls.get("keys_used") == 1 else "keys")
        else:
            text = "No encrypted backups are set up in OCW. Backups made outside OCW are not known to it."
        return {"text": text, "manifest": {"last_backup_at": ls["at"] if ls else None, "keys_used": ls.get("keys_used") if ls else None,
                                           "schedule_on": bool(st["schedule"]["on"])}}


# ---------------------------------------------------------------------------------------------------------------- helpers
def _sv(flag):
    return {"step_up_verified": True} if flag else {}


def _day_of(name):
    m = re.match(r"ocw-backup-(\d{4})(\d{2})(\d{2})T", name)
    return "%s-%s-%s" % m.groups() if m else name


def _actor(by, here=False):
    """Who did it, for System health and the diagnostics file (R3 design M8): a `cli:<login>` actor is an operating-system login on the server, which the
    diagnostics redactor does not know, so it is never shown; the page says what the person did instead."""
    by = str(by or "")
    if here:                                                  # the sentence already says "on the server"
        return "an administrator"
    return "an administrator on the server" if by.startswith("cli:") or not by else "an administrator"        # R4 R3-M2: never a name or an address on Health, in Copy summary or in diagnostics


def _health_time(iso):
    """A time for System health, formatted the way the page's other dates are ("Dec 17, 2026, 18:25 UTC", no seconds), with no-break spaces so it
    never wraps in the middle of a date (design M5)."""
    t = _parse(iso)
    if t is None:
        return "an unknown time"
    d = datetime.fromtimestamp(t, timezone.utc)
    return "%s\u00a0%d,\u00a0%d,\u00a0%02d:%02d\u00a0UTC" % (d.strftime("%b"), d.day, d.year, d.hour, d.minute)


def pq_pause(version, app_dir=None, account=None):
    """R5 G7(c), P4b (MP4): one command the operator can type. `ocw-updater check-backup-library` runs the very probe this page ran, as the application
    account, and prints ok or the reason. The updater has no same-version reinstall, so when the check fails the repair is the next release (it rebuilds
    the libraries from its signed list), or the application folder restored from the operator's own backup. The arguments stay for callers that pass
    them; nothing here needs them any more. Every command printed here is checked against the real parser in the tests."""
    return ("This server's cryptography library can't make post-quantum backups. Backups are paused. Nothing was written.",
            "Check the library:\nsudo ocw-updater check-backup-library\n"
            "If the check fails, install the next release from the Updates page: it rebuilds the libraries from its signed list. "
            "If there is no newer release, restore the application folder from your own backup.", None)


SERVICE_UNIT = backup_alerts.SERVICE_UNIT
_RESTART = "sudo systemctl restart %s" % SERVICE_UNIT
# One sentence first (the bell shows only that line), then the commands, each on a line of its own (they render as copyable code, never inside prose).
FAIL_TODO = {
    "no_space": "Free space in the backup folder or lower the number kept, then choose Back up now in Settings > Backups.\nTo lower it on the server:\nsudo ocw-updater backup keep <N>",
    "destination": "Check the backup folder on the server, then choose Back up now.\nsudo ocw-updater backup-key list",
    "destination_not_writable": "Set the same folder again on the server, then restart the service.\nsudo ocw-updater backup-destination set <folder>\n" + _RESTART,
    "destination_grant_refused": "Choose a folder that passes the rules, on the server, then restart the service.\nsudo ocw-updater backup-destination set <folder>\n" + _RESTART,
    "readback_failed": "Check the disk under the backup folder, then choose Back up now.",
    "member_refused": "Rename or move the file named in Settings > Backups, in the OCW account's keyring folder on the server, then choose Back up now.",
    "password_unwritable": "Use a keyring password of printable characters without quotes, backslashes or #, then choose Back up now.",
    "no_checked_key": "Check a backup key in Settings > Backups, then choose Back up now.",
    "pq_unavailable": "Run the check shown in System health > Storage on the server.",
    "keys_file_refused": "Follow the red note in Settings > Backups, or System health > Storage.",
    "secret_unreadable": "Check the data folder's permissions on the server, then choose Back up now.",
    "state_unreadable": "Check the kept file and your keys, then turn the schedule on in Settings > Backups.",
    "settings_newer": "Run the newer version again; it reads the backup settings file.",
    "heads_unreadable": "Choose Back up now again. If it fails again, send a support bundle: the archive could not be read in full.",
}
FAIL_TODO_DEFAULT = "Open the failure in Settings > Backups, then choose Back up now."
# The same steps worded for the Settings > Backups page itself, which does not send the reader to the page it is on (P4b L-c).
FAIL_TODO_PAGE = {
    "no_space": "Free space in the backup folder, or lower how many are kept (run this on the server), then choose Back up now:\nsudo ocw-updater backup keep <N>",
}
STATE_LOST_TODO = "Check the kept file, run the check for each key again in Settings > Backups, then turn the schedule on."
STATE_LOST_TODO_HERE = "Check the kept file, run the check for each key again below, then turn the schedule on."          # the same step on Settings > Backups itself


def state_lost_reading(sl):
    """One sentence for the lost-settings pause, on both screens (P4b N13): the file's state, the pause, then where the file is."""
    why = sl.get("why") if isinstance(sl.get("why"), str) and sl.get("why") else "could not be read"
    kept = sl.get("kept_as")
    if kept and sl.get("earlier"):
        tail = " An earlier copy is kept as %s." % kept
    elif kept:
        tail = " It was kept as %s." % kept
    else:
        tail = " It was left where it is."
    return "The backup settings file on the server %s. Backups are paused.%s" % (why, tail)
MARKER_TODO = "On the server, run:\nsudo ocw-updater status\nThe next upgrade rewrites the record."
SEE_PAUSE_ROW = {"destination_grant_refused": "See Backup folder below.", "keys_file_refused": "See Backup key file.", "pq_unavailable": "See Backup encryption library.",
                 "state_unreadable": "See Backup settings file.", "settings_newer": "See Backup settings file."}


def fail_sentence(code):
    """The one sentence for a failed backup, the same on the bell and on the page (P4 D-M7): the first line of the page's next step."""
    return FAIL_TODO.get(code, FAIL_TODO_DEFAULT).split("\n")[0]


def _state_text(aid, **vals):
    """(reading, next step) of a state with its values filled in; the clear text is not built (it needs a value only known when it clears)."""
    reading, todo, _clear = backup_alerts.STATES[aid]
    return reading.format(**vals), (todo.format(**vals) if todo else None)


def grant_reading(words):
    """The page's reading for a refused folder: fixed words only (no folder name, no sentence from root)."""
    return "The last upgrade refused the backup folder: %s. Backups are paused." % words


def paused_info(v):
    """(reading, todo, command) for a key file the app refuses: ONE source for Settings > Backups and System health (design M1)."""
    if v.reason in ("serial_rollback", "set_changed_same_serial"):
        # R3 design H2: two steps (list, then acknowledge) and a stop condition. The commands sit on lines of their own; both screens show them as copyable code.
        if v.reason == "set_changed_same_serial":      # P4 U-M2: its own words; the file did not go back, it changed without a new version number
            first = ("The backup key file changed without a new version number. Backups are paused, and nothing is pruned. "
                     "Don't acknowledge it until you know every key in it.")
        else:
            first = ("The backup key file went back to an older version. Backups are paused, and nothing is pruned. This can happen when the server is restored from an old snapshot, "
                     "or when someone puts back an old copy of the file.")
        return (first,
                "1. List the keys in the file now:\nsudo ocw-updater backup-key list\n"
                "2. Check that you know every key listed, and that none of them is one you removed on purpose. Only then acknowledge the file (you type ACK at the terminal):\n"
                "sudo ocw-updater backup-key list --ack-serial\n"
                "If a key isn't yours, don't acknowledge. Remove it first (see An exposed key in the hosting guide).", None)
    if v.reason in ("writable", "ancestor_writable", "ancestor_not_root"):
        reading = "The backup key file, or a folder above it, can be changed by accounts other than root. Backups are paused."
    else:
        reading = (v.reason_text or "The backup key file can't be read.") + " Backups are paused."
    return reading, "Run this on the server to see what to fix:", "sudo ocw-updater backup-key list"


def failure_info(lr, schedule_on, for_health=False):
    """What the last attempt says and what to do about it, for both screens (design M3). A start that was deferred (a sync was running) is a
    skip, not a failure."""
    if not lr or lr.get("ok"):
        return None
    when = _health_time(lr.get("at"))
    if lr.get("skipped"):
        again = "It runs at the next scheduled time, or choose Back up now." if schedule_on else "Choose Back up now to run it."
        return {"kind": "skipped", "reading": "The backup at %s didn't start because %s. %s" % (when, (lr.get("detail") or "something else was running").replace(" is running", " was running"), again), "todo": None, "at": lr.get("at"), "detail": (lr.get("detail") or "something else was running").replace(" is running", " was running"), "again": again}
    # a file name from the keyring is shown on Settings > Backups only, never on System health or in the diagnostics file (P4 S-M4); a reason this version
    # does not know reads "it did not finish", never the stored text
    named = None if for_health else (backup_format.printable(lr.get("text"), 200) if lr.get("reason") == "member_refused" and lr.get("text") else None)
    why = named or REASONS.get(lr.get("reason"), "it did not finish")
    todo = FAIL_TODO.get(lr.get("reason"), FAIL_TODO_DEFAULT) if for_health else FAIL_TODO_PAGE.get(lr.get("reason")) or FAIL_TODO.get(lr.get("reason"), FAIL_TODO_DEFAULT)
    return {"kind": "failed", "reading": "Last backup failed at %s: %s." % (when, why), "todo": todo, "at": lr.get("at"), "why": why}


def _utc_text(iso):
    return (iso or "").replace("T", " ").replace("Z", "") + " UTC" if iso else "an unknown time"


def _unlink(p):
    try:
        os.unlink(p)
    except FileNotFoundError:
        pass
    except OSError as exc:
        _lost_line("unlink", exc)


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _clean_stale(work, dest):
    """A crash can leave the temporary SQLite copy and `.partial` files behind: the next run, and the first check after a start, delete them.
    Returns how many files went (P4 L2)."""
    n = 0
    for d, suffix in ((work, ""), (dest, ".partial")):
        if not d:
            continue
        try:
            for fn in os.listdir(d):
                if (suffix and fn.startswith("ocw-backup-") and fn.endswith(suffix)) or (not suffix and fn.startswith("audit_store")):
                    _unlink(os.path.join(d, fn))
                    n += 1
        except FileNotFoundError:
            continue
        except OSError as exc:
            _lost_line("clean", exc)
    return n


def filtered_env(env):
    lines = ["# Written by OCW's backup. Only these settings are kept; every other secret on this server is made again by the installer."]
    for k in ENV_ALLOW:
        v = env.get(k)
        if k == "KEYRING_UNLOCK_PASSWORD" and v and not backup_format.password_ok(v):
            raise BackupError("password_unwritable", None, "settings")
        if v and backup_format.env_value_ok(k, v):
            lines.append("%s=%s" % (k, v))
    return ("\n".join(lines) + "\n").encode("utf-8")


def _sqlite_copy(src, dst):
    """SQLite's online backup into a 0600 file in the work folder, then its integrity check."""
    _unlink(dst)
    s = sqlite3.connect("file:%s?mode=ro" % src, uri=True, timeout=60)
    try:
        d = sqlite3.connect(dst)
        try:
            s.backup(d)
            res = d.execute("PRAGMA integrity_check").fetchone()
        finally:
            d.close()
    finally:
        s.close()
    os.chmod(dst, 0o600)
    if not res or res[0] != "ok":
        _unlink(dst)
        raise BackupError("error", "The archive copy failed SQLite's integrity check.", "integrity")


def _schema_of(db_path):
    """The archive's schema version (the newest migration applied), as an integer. The manifest records it so a restore can refuse a backup
    from a newer release (R1 M5)."""
    conn = sqlite3.connect("file:%s?mode=ro" % db_path, uri=True, timeout=30)
    try:
        v = conn.execute("SELECT MAX(version) FROM schema_migrations").fetchone()[0]
    except sqlite3.Error:
        v = None
    finally:
        conn.close()
    if type(v) is not int:
        raise BackupError("error", "The archive copy has no schema version.", "schema")
    return v


_PROBE_CACHE = {}


def _probe_cached():
    """The capability probe for row and page reads (P4 E9): a post-quantum key pair, a seal and an open is not repeated on every read. The library cannot
    change under a running process, so a success and a clean "this library cannot do it" are kept for the probe and crypto functions in use; the job and
    the check routes still run the real probe. Any other error (a full open-file table, a memory error) is a one-off: it is not kept, so the next read
    runs the probe again (P4b N9). A kept refusal is raised as a new exception each time, so nothing grows on the kept one."""
    key = (age_lite.probe, age_lite._crypto)
    hit = _PROBE_CACHE.get("v")
    if hit is not None and hit[0][0] is key[0] and hit[0][1] is key[1]:
        if hit[1] is None:
            return True
        raise age_lite.PQUnavailable(*hit[1])
    try:
        age_lite.probe()
    except age_lite.PQUnavailable as exc:
        _PROBE_CACHE["v"] = (key, tuple(exc.args))
        raise age_lite.PQUnavailable(*exc.args)
    _PROBE_CACHE["v"] = (key, None)
    return True


def _declared_events():
    try:
        from server import obs_schema
        return obs_schema.EVENTS
    except Exception:      # noqa: BLE001
        return {}


def _heads_of(db_path):
    """The chain heads of the archive copy that goes into a backup: {environment id: head hash}. A copy whose table can't be read fails the backup
    (reason heads_unreadable): a backup with no heads is refused by every restore, so it is never reported good."""
    conn = sqlite3.connect("file:%s?mode=ro" % db_path, uri=True, timeout=30)
    try:
        heads = {r[0]: r[1] for r in conn.execute("SELECT environment_id, head_hash FROM chain_heads")}
    except sqlite3.Error:
        raise BackupError("heads_unreadable", None, "heads")
    finally:
        conn.close()
    return heads


def _read_back(path):
    """Re-reads the file from disk: its sha256 (the one recorded), size, and that the age header and STREAM structure are complete."""
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
        fh.seek(0)
        try:
            info = age_lite.inspect(fh)
        except age_lite.AgeError:
            raise BackupError("readback_failed", None, "readback")
    return h.hexdigest(), os.path.getsize(path), info


@contextlib.contextmanager
def index_lock(dest):
    fd = os.open(os.path.join(dest, ".backups-index.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        dirs = _held.__dict__.setdefault("dirs", set())
        dirs.add(dest)                       # this thread holds the lock: a rebuild inside it must not take it again
        try:
            yield
        finally:
            dirs.discard(dest)
    finally:
        os.close(fd)


@contextlib.contextmanager
def index_lock_if_possible(dest):
    """The same lock, for a reader that must still work when the folder is read-only (the listing needs no write): it goes on without the lock then.
    Nothing writes to a folder the service can't write to, so there is no second writer to wait for."""
    try:
        fd = os.open(os.path.join(dest, ".backups-index.lock"), os.O_RDWR | os.O_CREAT, 0o600)
    except OSError:
        yield
        return
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        dirs = _held.__dict__.setdefault("dirs", set())
        had = dest in dirs
        dirs.add(dest)
        try:
            yield
        finally:
            if not had:
                dirs.discard(dest)
    finally:
        os.close(fd)


INDEX_REBUILD_MAX = 5000
INDEX_BAD_KEEP = 5
_held = threading.local()


class _IndexDamaged(Exception):
    """The index file is there but its content is not the list this code writes."""


def _load_index(path):
    """The index as a dict; None when the file is not there; _IndexDamaged when it is there and is not a list of backups. Any OSError (a full open-file
    table, a refused read, an I/O error) goes up: it says nothing about the file's content, so it is never a reason to move the file aside (P4b N8)."""
    try:
        with open(path, "rb") as fh:
            data = json.loads(fh.read(16 << 20).decode("utf-8"))
    except FileNotFoundError:
        return None
    except ValueError:
        raise _IndexDamaged()
    if isinstance(data, dict) and isinstance(data.get("backups"), list):
        data["backups"] = [e for e in data["backups"] if isinstance(e, dict) and NAME_RE.match(str(e.get("name", "")))]
        return data
    raise _IndexDamaged()


def _prune_index_bad(dest):
    try:
        bad = sorted(n for n in os.listdir(dest) if n.startswith(INDEX_FILE + ".bad-"))
    except OSError:
        return
    for n in bad[:-INDEX_BAD_KEEP]:
        _unlink(os.path.join(dest, n))


def read_index(dest):
    """The backup list in the folder. A list whose content is damaged (or gone while backup files are there) is never silently replaced by an empty
    one: it is kept aside (`.bad-<time>`, the newest 5 kept), rebuilt from the folder's own files and sidecars, written back, and `_rebuilt` (the entry
    count) is set on the answer so the caller can log it and raise the pruning row (P4 A-M5). A read that fails for any other reason (EMFILE, EACCES,
    EIO) changes nothing and raises: a good list is never moved aside for a read error (P4b N8). The rebuild runs under the folder's index lock."""
    path = os.path.join(dest, INDEX_FILE)
    damaged = False
    try:
        data = _load_index(path)
    except _IndexDamaged:
        _lost_line("index_read", ValueError("content"))
        data, damaged = None, True
    except OSError as exc:
        _lost_line("index_read", exc)
        raise
    if data is not None:
        return data
    mine = dest in getattr(_held, "dirs", ())
    with (contextlib.nullcontext() if mine else index_lock_if_possible(dest)):
        if not mine:                              # another thread can have rebuilt it while this one waited for the lock
            try:
                again = _load_index(path)
            except _IndexDamaged:
                again, damaged = None, True
            except OSError as exc:
                _lost_line("index_read", exc)
                raise
            if again is not None:
                return again
        idx = _rebuild_index(dest)
        if not damaged and not idx["backups"]:
            return {"schema": 1, "backups": []}
        if damaged:
            with contextlib.suppress(OSError):
                os.replace(path, "%s.bad-%s" % (path, datetime.now(timezone.utc).strftime("%Y%m%dT%H%M%SZ")))
            _prune_index_bad(dest)
        try:
            write_index(dest, dict(idx))
        except OSError as exc:
            _lost_line("index_rebuild_write", exc)
        idx["_rebuilt"] = len(idx["backups"])
        return idx


def _rebuild_index(dest):
    """Entries from the files themselves: name, size, the time in the name and, when the `.sha256` sidecar is there, its hash. A sidecar is written only
    after the read-back passed, so its presence is what marks an entry `readback_ok` (a backup without one is never a restore point)."""
    out = []
    try:
        names = sorted(n for n in os.listdir(dest) if NAME_RE.match(n))[-INDEX_REBUILD_MAX:]
    except OSError:
        names = []
    for n in names:
        try:
            st = os.lstat(os.path.join(dest, n))
        except OSError:
            continue
        if not stat.S_ISREG(st.st_mode):
            continue
        sha = None
        with contextlib.suppress(OSError, ValueError):
            with open(os.path.join(dest, n + ".sha256"), "rb") as fh:
                tok = fh.read(200).decode("ascii", "replace").split()[:1]
            sha = tok[0] if tok and FP_RE.match(tok[0]) else None
        m = re.match(r"ocw-backup-(\d{4})(\d{2})(\d{2})T(\d{2})(\d{2})(\d{2})Z", n)
        out.append({"name": n, "bytes": st.st_size, "sha256": sha, "created": "%s-%s-%sT%s:%s:%sZ" % m.groups(), "fingerprints": [], "stanzas": None,
                    "readback_ok": bool(sha), "result": "ok" if sha else "unknown", "rebuilt": True})
    return {"schema": 1, "backups": out}


def reconcile_index(dest, idx):
    """Marks each index entry `on_server` by whether its file is a regular file in the folder now (R1 M1). Sets idx["_changed"] when a mark moved."""
    try:
        on_disk = {fn for fn in os.listdir(dest) if NAME_RE.match(fn)}
    except OSError:
        on_disk = None
    if on_disk is None:                      # the folder can't be listed: nothing is known, so nothing is marked and nothing will be deleted
        for e in idx["backups"]:
            e["on_server"] = False
        return idx
    for e in idx["backups"]:
        here = e["name"] in on_disk and stat.S_ISREG(_lstat_mode(os.path.join(dest, e["name"])))
        if e.get("on_server", True) != here:
            idx["_changed"] = True
        e["on_server"] = here
    return idx


def _lstat_mode(path):
    try:
        return os.lstat(path).st_mode
    except OSError:
        return 0


def write_index(dest, idx):
    idx = {k: v for k, v in idx.items() if k not in ("_changed", "_rebuilt")}
    idx["schema"] = 1
    _atomic_write(os.path.join(dest, INDEX_FILE), json.dumps(idx, sort_keys=True, indent=1).encode("utf-8"))


# ---------------------------------------------------------------------------------------------------------------- deletion (CLI only)
def plan_delete(dest, names=None, key=None, schedule_on=False):
    idx = read_index(dest)
    by = {e["name"]: e for e in idx["backups"]}
    on_disk = {fn for fn in os.listdir(dest) if NAME_RE.match(fn)}
    if key:
        chosen = sorted(n for n, e in by.items() if key in (e.get("fingerprints") or []) and n in on_disk)
    else:
        missing = [n for n in names if n not in on_disk]
        if missing:
            raise BackupError("error", "No such backup in %s: %s" % (dest, missing[0]))
        chosen = sorted(set(names))
    size = 0
    for n in chosen:
        with contextlib.suppress(OSError):
            size += os.lstat(os.path.join(dest, n)).st_size
    good = next((e["name"] for e in sorted(idx["backups"], key=lambda e: e["name"], reverse=True) if e.get("readback_ok") and e["name"] in on_disk), None)
    unindexed = len((on_disk - set(by)) | {n for n, e in by.items() if e.get("rebuilt") and n in on_disk}) if key else 0      # a rebuilt entry has no key list: it is not known either
    return {"names": chosen, "count": len(chosen), "bytes": size, "folder": dest, "not_in_index": unindexed, "includes_newest_good": bool(good and good in chosen), "schedule_on": bool(schedule_on)}


def delete_backups(dest, names=None, key=None, actor=None, via="cli"):
    """The only deletion outside retention. Touches only names matching the pattern, in `dest`; also removes each file's .sha256 and .sig."""
    plan = plan_delete(dest, names, key)
    freed = 0
    gone = []
    with index_lock(dest):
        for n in plan["names"]:
            if not NAME_RE.match(n):
                continue
            for suffix in ("", ".sha256", ".sig"):
                p = os.path.join(dest, n + suffix)
                try:
                    if not suffix:
                        freed += os.lstat(p).st_size
                    os.unlink(p)
                except FileNotFoundError:
                    pass
            gone.append(n)
        idx = read_index(dest)
        idx["backups"] = [e for e in idx["backups"] if e["name"] not in gone]
        write_index(dest, idx)
    return {"names": gone, "bytes_freed": freed, "via": via, "actor": actor}


def _cli(argv):
    import argparse
    p = argparse.ArgumentParser(prog="python -m server.backup")
    sub = p.add_subparsers(dest="cmd", required=True)
    sub.add_parser("library-check")           # P4b (MP4): what `sudo ocw-updater check-backup-library` runs, as the application account
    for c in ("delete-plan", "delete"):
        s = sub.add_parser(c)
        s.add_argument("names", nargs="*")
        s.add_argument("--key")
        s.add_argument("--via", default="cli")
        s.add_argument("--actor", default="")
        s.add_argument("--actor-uid", default="")
        s.add_argument("--loginuid", default="")
    a = p.parse_args(argv)
    if a.cmd == "library-check":
        try:
            age_lite.probe()
            print(json.dumps({"library": "ok"}))
        except age_lite.PQUnavailable:
            print(json.dumps({"library": "no_post_quantum"}))
        except Exception as exc:      # noqa: BLE001  any other failure is a failed check, with its class only
            print(json.dumps({"library": "error", "error": type(exc).__name__}))
        return 0
    data_dir = os.environ.get("OPA_DATA_DIR") or "."
    updater = os.environ.get("OCW_UPDATER_DIR") or DEFAULT_UPDATER_DIR
    try:
        view, _seen = backup_keys.load(os.path.join(updater, backup_keys.FILE_NAME), None, TRUSTED_ROOT_UID, validate=False)     # R2 MH1: a module constant, never read from the environment; tests set it in the test process
        if not view.ok:
            raise BackupError("keys_file_refused", "The backup key file can't be trusted: %s" % view.reason_text)
        dest = check_destination(view.destination)
        if a.key is not None and not FP_RE.match(a.key):
            raise BackupError("error", "Give the full 64-character fingerprint.")
        if a.names and any(not NAME_RE.match(n) for n in a.names):
            raise BackupError("error", "Not the name of a backup made by OCW.")
        if bool(a.names) == bool(a.key):
            raise BackupError("error", "Give backup names, or --key, not both and not neither.")
        if a.cmd == "delete-plan":
            sched = False
            try:
                with open(os.path.join(data_dir, ROOT_STATE_FILE), "rb") as fh:
                    sched = bool(json.loads(fh.read(1 << 20)).get("schedule_on"))
            except (OSError, ValueError):
                sched = True
            out = plan_delete(dest, a.names or None, a.key, sched)
        else:
            out = delete_backups(dest, a.names or None, a.key, actor=a.actor, via=a.via)
    except BackupError as exc:
        print(str(exc), file=sys.stderr)
        return 2
    except OSError as exc:
        print("The backup folder could not be used: %s" % type(exc).__name__, file=sys.stderr)
        return 2
    print(json.dumps(out))
    return 0


if __name__ == "__main__":
    sys.exit(_cli(sys.argv[1:]))
