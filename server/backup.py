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
import time
from datetime import datetime, timedelta, timezone

from server import age_lite, backup_format, backup_keys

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
MISSED_AFTER_S = 2 * 86400 + 2 * 3600
STALE_OFF_S = 7 * 86400          # with the schedule off, a last good backup older than this is a warning (design H1)
ENV_ALLOW = backup_format.ENV_ALLOW        # R2 M3: the one list the writer and the restore reader share (DEPLOYMENT_MODE is never carried)
ENV_EXCLUDE = ("DEPLOYMENT_MODE", "OPA_DATA_DIR", "NGINX_PROXY_SECRET", "INTERNAL_API_SHARED_SECRET")
SMALL_DATA = ("access_control.json", "banner_config.json", "release_keys.local.json", "storage_policy.json")
NOT_INCLUDED = ["session keys and every login gate's session key", "NGINX_PROXY_SECRET", "INTERNAL_API_SHARED_SECRET", "other environment settings",
                "the TLS key and the web server site", "the backup key file", "backup-check.key", "pre-upgrade copies", "support bundles"]
REASONS = {"pq_unavailable": "this server's cryptography library can't make post-quantum backups", "keys_file_refused": "the backup key file can't be trusted",
           "no_checked_key": "no backup key has passed its check", "no_space": "there is not enough free space", "readback_failed": "the file written did not read back whole",
           "busy": "a sync, an evidence build or an upgrade was running", "destination": "the backup folder can't be used", "paused": "backups are paused",
           "error": "an unexpected error stopped it", "state_unreadable": "the backup settings file on the server could not be read",
           "secret_unreadable": "the backup check secret could not be read", "running": "a backup was already running", "member_refused": "a file in the backup set is one a restore would refuse",
           "password_unwritable": "the keyring password in this server's settings can't be written into a backup exactly"}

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
        os.write(fd, data)
        os.fsync(fd)
    finally:
        os.close(fd)
    os.chmod(tmp, mode)
    os.replace(tmp, path)
    dfd = os.open(os.path.dirname(path) or ".", os.O_RDONLY)
    try:
        os.fsync(dfd)
    finally:
        os.close(dfd)


class Ctx(object):
    """What the module needs from its host; `serve.py` builds one from the engine. Every field has a harmless default for tests."""

    def __init__(self, data_dir, db_path, audit_log_path, keyring_dir=None, updater_dir=None, env=None, audit=None, notify=None, busy=None,
                 chain_heads=None, clock=time.time, root_uid=None, from_dir="/", version="", server_name="", channels=None):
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
    return path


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
                "changes": [], "stop_handled": 0, "manual_runs": [], "state_lost": None, "missed_alerted": None}

    def state(self):
        with self._lock:
            if self._st is None:
                self._st = self.default_state()
                try:
                    with open(self.state_path, "rb") as fh:
                        raw = fh.read(4 << 20)
                except FileNotFoundError:
                    return self._st                      # a first run: the only case that starts from defaults silently
                except OSError as exc:
                    self._state_lost("it could not be read (%s)" % type(exc).__name__)
                    return self._st
                try:
                    data = json.loads(raw.decode("utf-8"))
                    if not isinstance(data, dict) or data.get("schema") != 1:
                        raise ValueError("shape")
                except ValueError:
                    self._state_lost("it is damaged or not in the form this version writes")
                    return self._st
                self._st.update({k: v for k, v in data.items() if k in self._st})
            return self._st

    def _state_lost(self, why):
        """R1 M6: an unreadable or malformed app state file is never replaced by defaults without a trace. The file is kept aside, backups pause
        (until an administrator turns the schedule on again after checking their keys), health shows an error and one alert goes out."""
        kept = "%s.bad-%s" % (STATE_FILE, datetime.fromtimestamp(self.ctx.clock(), timezone.utc).strftime("%Y%m%dT%H%M%SZ"))
        try:
            os.replace(self.state_path, os.path.join(self.ctx.data_dir, kept))
        except OSError:
            kept = None
            self._no_save = True                         # could not move it aside: never write over it
        self._st["state_lost"] = {"at": _iso(self.ctx.clock()), "kept_as": kept, "why": why}
        self.ctx.audit("backup.state_unreadable", {"why": why, "kept_as": kept})
        self.ctx.notify("Backups are paused: the backup settings file on the server %s. It was kept%s. Check it, then turn scheduled backups on again in Settings > Backups."
                        % (why, (" as " + kept) if kept else " where it is"), "Critical", "backup.state_unreadable", why, False)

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
        body = {"schema": 1, "written_at": _iso(self.ctx.clock()), "checked": checked, "schedule_on": bool(self.state()["schedule"]["on"]),
                "serial_seen": seen if type(seen) is int else 0}
        _atomic_write(os.path.join(self.ctx.data_dir, ROOT_STATE_FILE), json.dumps(body, sort_keys=True).encode("utf-8"), mode=0o644)

    keys_view_cached = None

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
                self.ctx.notify("Backups are paused: the backup key file %s." % backup_keys.refusal_words(view.reason), "Critical", "backup.keys_file_refused",
                                "serial %s" % view.serial, False)
            elif view.reason == "missing" and (was.get("serial") or 0) > 0 and self._last_refusal != "missing":
                self.ctx.audit("backup.keys_file_refused", {"reason": "missing"})
                self.ctx.notify("Backups are paused: the backup key file that was there is gone.", "Critical", "backup.keys_file_refused", "missing", False)
            elif not view.ok and not view.tampered and view.reason != "missing" and self._last_refusal != view.reason:
                self.ctx.audit("backup.keys_file_refused", {"reason": view.reason})
                self.ctx.notify("Backups are paused: the backup key file %s." % backup_keys.refusal_words(view.reason), "Critical", "backup.keys_file_refused",
                                view.reason, False)
            self._last_refusal = None if view.ok else view.reason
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
                    self.ctx.notify("Scheduled backups were turned off on the server. No new backups will be made. The kept backups stay.", "Warning",
                                    "backup.schedule_off", "serial %s" % view.serial, False)
            if new_seen != was or view.change or st["schedule_off"]:
                self.save()
            return view

    _last_refusal = None

    def _announce_change(self, ch):
        st = self.state()
        added, removed = ch["added"], ch["removed"]
        self.ctx.audit("backup.keys_changed_seen", {k: ch[k] for k in ("from_serial", "to_serial", "added", "removed", "keep_from", "keep_to")})
        who = ch.get("by") or "an unknown account"
        now = self.ctx.clock()
        for fp in added:
            self.ctx.notify("Backup key added on the server by an administrator (serial %s): %s. Every backup from now on can be opened with it once it is checked."
                            % (ch["to_serial"], fp), "Critical", "backup.keys_changed", fp, False)
            st["changes"].append({"at": now, "kind": "added", "fingerprint": fp, "serial": ch["to_serial"], "by": who})
        for fp in removed:
            self.ctx.notify("Backup key removed on the server by an administrator (serial %s): %s." % (ch["to_serial"], fp), "Warning",
                            "backup.keys_changed", fp, False)
            st["changes"].append({"at": now, "kind": "removed", "fingerprint": fp, "serial": ch["to_serial"], "by": who})
        if ch.get("destination_from") and ch.get("destination_to") != ch.get("destination_from"):
            self.ctx.notify("Backup folder changed on the server by an administrator, to a folder named %s." % os.path.basename(str(ch.get("destination_to") or "").rstrip("/")),
                            "Warning", "backup.keys_changed", "folder", False)
            st["changes"].append({"at": now, "kind": "folder", "serial": ch["to_serial"], "by": who,
                                  "folder": backup_format.printable(os.path.basename(str(ch.get("destination_to") or "").rstrip("/")), 60)})
        kf, kt = ch.get("keep_from"), ch.get("keep_to")
        if isinstance(kf, int) and isinstance(kt, int) and kt != kf:
            if kt < kf:
                self.ctx.audit("backup.keep_changed", {"from": kf, "to": kt, "via": "cli"})
                self.ctx.notify("The number of kept backups was lowered on the server by an administrator from %d to %d days. Older backups will be deleted at the next run."
                                % (kf, kt), "Warning", "backup.keep_lowered", "serial %s" % ch["to_serial"], False)
                st["changes"].append({"at": now, "kind": "keep_lowered", "from": kf, "to": kt, "serial": ch["to_serial"], "by": who})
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
                    raise Refused("This check file can't be used any more. Download a new one.", 409, "spent")
                raise Refused("That code doesn't match. Check that you opened the file with the private key for %s. %d %s left."
                              % (key["label"], left, "try" if left == 1 else "tries"), 400, "wrong_code", tries_left=left)
            c.update({"checked_at": _iso(self.ctx.clock()), "code_mac": None, "challenge_salt": None, "attempts": 0})
            self.ctx.audit("backup.key_confirmed", {"fingerprint": fp, "add_serial": key["add_serial"], "attempt": 1}, actor_email)
            self.save()
        return {"message": "Checked. Backups from now on are encrypted to this key too."}

    def record_real_check(self, name, fp, code, variant, actor_email=None):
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
        view = self.refresh_keys()
        with self._lock:
            st = self.state()
            if on:
                if not view.ok:
                    raise Refused("Backups are paused: %s" % view.reason_text, 409, "keys_file_refused")
                if not self.usable_recipients(view):
                    raise Refused("Scheduled backups need at least one checked backup key. Check a key first.", 409, "no_checked_key")
                st["schedule"] = {"on": True, "time": time_text or "02:00"}
                st["schedule_off"] = None
                if st["state_lost"]:
                    self.ctx.audit("backup.state_unreadable_acknowledged", {"kept_as": st["state_lost"].get("kept_as")}, actor_email)
                    st["state_lost"] = None
                self.ctx.audit("backup.settings_changed", {"schedule": "on", "time": st["schedule"]["time"], **_sv(via_step_up)}, actor_email)
            elif st["schedule"]["on"]:
                st["schedule"] = {"on": False, "time": st["schedule"]["time"]}
                st["schedule_off"] = {"by": actor_email or "an administrator", "at": _iso(self.ctx.clock())}
                self.ctx.audit("backup.settings_changed", {"schedule": "off", **_sv(via_step_up)}, actor_email)
                self.ctx.notify("Scheduled backups were turned off by an administrator. No new backups will be made. The kept backups stay.",
                                "Warning", "backup.schedule_off", "schedule", False)
            self.save()

    def set_notice(self, channel, on, actor_email=None, via_step_up=False):
        """The "Backup made" notice, per channel (default on). Turning it off removes the off-server record of each backup's sha256 on that channel."""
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
        self.ctx.audit("backup.settings_changed", {"notice_channel": channel, "notice": "on" if on else "off", **_sv(via_step_up)}, actor_email)
        if not on:
            # Same path as turning the schedule off: a Warning on every channel, the one turned off included, outside the caps (design review H2).
            self.ctx.notify("The Backup made notice was turned off for %s by an administrator. Backups made from now on have no sha256 record on that channel."
                            % channel.capitalize(), "Warning", "backup.notice_off", channel, False)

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
        return read_index(dest)

    def list_backups(self):
        view = self.keys_view_cached or self.refresh_keys()
        if not view.ok or not view.destination:
            return []
        try:
            idx = reconcile_index(view.destination, read_index(view.destination))
            return sorted(({k: v for k, v in e.items()} for e in idx["backups"]), key=lambda e: e["name"], reverse=True)
        except OSError:
            return []

    # ------------------------------------------------------------------------------------------------ the job
    def _manual_today(self, now):
        day = _iso(now)[:10]
        return [t for t in self.state()["manual_runs"] if _iso(t)[:10] == day]

    def start(self, trigger, actor_email=None):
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
                    self.ctx.notify("Back up now was used a second time today by an administrator. Each extra backup in a day can push an older day's backup out "
                                    "of the kept set.", "Warning", "backup.manual_repeat", _iso(now)[:10], False)
            t = threading.Thread(target=self._thread_main, args=(trigger, actor_email), name="backup-job", daemon=True)
            self._thread = t
            _running_flag[0] = True       # claimed before the thread runs, so a sync can't slip in between
            t.start()
        return True, "Backing up."

    def _thread_main(self, trigger, actor_email):
        try:
            self.run_backup(trigger, actor_email, _claimed=True)
        except Exception:      # noqa: BLE001  run_backup records its own failures; this only keeps the thread quiet
            pass

    def run_backup(self, trigger="schedule", actor_email=None, _claimed=False):
        t0 = time.time()
        if not _claimed:
            if not _running.acquire(blocking=False):
                return {"ok": False, "reason": "running"}
            _running_flag[0] = True
        elif not _running.acquire(blocking=False):
            _running_flag[0] = False
            return {"ok": False, "reason": "running"}
        self._step = "preflight"
        self.last_attempt = self.ctx.clock()
        try:
            res = self._run(trigger, t0)
            return res
        except BackupError as exc:
            return self._failed(exc.reason, str(exc), exc.step or self._step, trigger)
        except age_lite.PQUnavailable:
            return self._failed("pq_unavailable", REASONS["pq_unavailable"], self._step, trigger)
        except Exception as exc:    # noqa: BLE001
            logging.getLogger("ocw.backup").exception("backup failed at step %s", self._step)      # the traceback goes to the server log only (L9)
            return self._failed("error", "%s at step %s" % (type(exc).__name__, self._step), self._step, trigger)
        finally:
            _running_flag[0] = False
            _running.release()

    def _failed(self, reason, text, step, trigger):
        skipped = reason == "busy"          # a deferred start is a skip, not a failure: no Warning (design M3); the stale-backup rule still catches a long run of skips
        with self._lock:
            st = self.state()
            st["last_run"] = {"at": _iso(self.ctx.clock()), "ok": False, "reason": reason, "text": text[:200], "trigger": trigger}
            if skipped:
                st["last_run"].update(skipped=True, detail=text[:120])
            self.save()
        if skipped:
            self.ctx.audit("backup.skipped", {"reason": reason, "detail": text[:120], "trigger": trigger})
            return {"ok": False, "reason": reason, "text": text, "skipped": True}
        self.ctx.audit("backup.failed", {"reason": reason, "step": step, "trigger": trigger})
        self.ctx.notify("Backup failed at %s: %s." % (_iso(self.ctx.clock()).replace("T", " ").replace("Z", " UTC"), REASONS.get(reason, text)),
                        "Warning", "backup.failed", reason, True)
        return {"ok": False, "reason": reason, "text": text}

    def _run(self, trigger, t0):
        ctx = self.ctx
        age_lite.probe()
        if self.state()["state_lost"]:
            raise BackupError("state_unreadable", None, "state")
        self.check_secret()
        view = self.refresh_keys()
        if not view.ok:
            raise BackupError("keys_file_refused", "The backup key file can't be trusted: %s" % view.reason_text, "keys_file")
        self._step = "keys"
        recipients = self.usable_recipients(view)
        if not recipients:
            raise BackupError("no_checked_key", None, "keys")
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
                            "schema_version": schema_version, "chain_heads": _safe(ctx.chain_heads), "members": members, "recipient_fingerprints": fps,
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
            idx = read_index(dest)
            idx["backups"] = [e for e in idx["backups"] if e["name"] != name] + [entry]
            write_index(dest, idx)
        salt = secrets.token_bytes(16)
        seconds = round(time.time() - t0, 1)
        with self._lock:
            st = self.state()
            st["real_check_codes"][name] = {"salt": salt.hex(), "mac": self._mac(salt, code), "attempts": 0}
            names = sorted(st["real_check_codes"])
            for old in names[:-CODES_KEEP]:
                st["real_check_codes"].pop(old, None)
            st["last_run"] = {"at": _iso(ctx.clock()), "ok": True, "name": name, "bytes": size, "trigger": trigger}
            st["last_success"] = {"at": _iso(created), "name": name, "bytes": size, "sha256": digest, "keys_used": len(recipients), "keys_listed": len(view.keys)}
            st["first_backup_at"] = st["first_backup_at"] or _iso(created)
            self.save()
        ctx.audit("backup.created", {"name": name, "bytes": size, "sha256": digest, "recipients": fps, "stanzas": info["stanzas"], "keys_used": len(recipients),
                                     "keys_listed": len(view.keys), "integrity": "ok", "readback_ok": True, "trigger": trigger, "seconds": seconds})
        off = tuple(self.state()["notice_off"])
        if "all" not in off:
            extra = {"skip": off} if off else {}
            ctx.notify("Backup made: %s, %s, sha256 %s, encrypted to %d %s: %s." % (name, human(size), digest, len(recipients), "key" if len(recipients) == 1 else "keys",
                                                                                 ", ".join(fps)),
                       "Informational", "backup.made", name, False, **extra)
        try:
            self.prune(view)
        except Exception:      # noqa: BLE001  a pruning problem never fails a finished backup
            pass
        return {"ok": True, "name": name, "bytes": size, "sha256": digest, "seconds": seconds}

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
            idx = read_index(dest)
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
            for e in doomed:
                for suffix in ("", ".sha256", ".sig"):
                    p = os.path.join(dest, e["name"] + suffix)
                    try:
                        if not suffix:
                            freed += os.lstat(p).st_size
                        os.unlink(p)
                    except FileNotFoundError:
                        pass
                gone.append(e["name"])
            if gone:
                idx["backups"] = [e for e in idx["backups"] if e["name"] not in gone]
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
        """Called from the scheduler loop: reads root's file, and starts a backup once a day when one is due."""
        now_utc = now_utc or datetime.fromtimestamp(self.ctx.clock(), timezone.utc)
        view = self.refresh_keys()
        st = self.state()
        self._export_if_changed()
        ls = st["last_success"]
        if st["schedule"]["on"] and ls and (_parse(ls["at"]) or 0) and self.ctx.clock() - _parse(ls["at"]) > MISSED_AFTER_S and st.get("missed_alerted") != ls["at"]:
            st["missed_alerted"] = ls["at"]                  # one Warning per miss (C9, R1 L15)
            self.ctx.notify("Scheduled backups have missed 2 runs in a row. The last backup that finished was at %s." % _utc_text(ls["at"]), "Warning", "backup.missed", ls["at"], False)
            self.save()
        if not st["schedule"]["on"] or not view.ok or is_running() or st["state_lost"]:
            return False
        hh, mm = (int(x) for x in st["schedule"]["time"].split(":"))
        if (now_utc.hour, now_utc.minute) < (hh, mm):
            return False
        ls = st["last_success"]
        if ls and _parse(ls["at"]) and datetime.fromtimestamp(_parse(ls["at"]), timezone.utc).date() == now_utc.date():
            return False
        if self.ctx.clock() - self.last_attempt < RUN_RETRY_S:
            return False
        return self.start("schedule")[0]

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
                "destination": v.destination, "keep": v.keep, "keys": keys, "max_keys": age_lite.MAX_KEYS, "schedule": st["schedule"], "schedule_off": st["schedule_off"],
                "last_run": st["last_run"], "last_success": st["last_success"], "backups": self.list_backups(), "restore_test": st["restore_test"],
                "running": is_running(), "channels": self.ctx.channels(), "notice_off": st["notice_off"], "tampered": v.tampered,
                "real_check_due": self._full_check_due(now), "updater": self.updater_state(),
                "refresh_command": "sudo bash get-ocw.sh --refresh-updater --version %s" % (self.ctx.version or ""),
                "version": self.ctx.version, "paused": self._paused_view(v), "last_run_info": failure_info(st["last_run"], st["schedule"]["on"]),
                "blocked": self._blocked(v), "next_at": self._next_at(now),
                "recent_changes": [{"kind": c["kind"], "at": _iso(c["at"]), "by": _actor(c["by"]), "serial": c.get("serial"),
                                    "fingerprint_groups": group4(c["fingerprint"][:16]) if c.get("fingerprint") else None, "folder": c.get("folder"),
                                    "from": c.get("from"), "to": c.get("to")}
                                   for c in st["changes"] if now - c["at"] <= CHANGE_SHOW_S][-5:],
                "schedule_never_on": bool(not st["schedule"]["on"] and not st["schedule_off"] and any(k["state"] == "checked" for k in keys))}

    BLOCKED_HINTS = {
        "updater_old": "Refresh this server's updater first (see Add a backup key).",
        "no_updater": "This server has no updater, so backups can't be managed here.",
        "key_file": "Backups are paused until the key file is fixed (see the red note above).",
        "pq": "Backups are paused until the cryptography library is reinstalled (see the red note above).",
    }

    def _blocked(self, v):
        """R3 design M1: ONE reason why the controls are unavailable, sent by the server, used for every disabled control and its hint (null when
        nothing blocks)."""
        reason = None
        if not v.ok:
            ust = self.updater_state()
            if v.reason == "missing" and ust == "old":
                reason = "updater_old"
            elif v.reason == "missing" and ust == "none":
                reason = "no_updater"
            elif v.reason != "missing":
                reason = "key_file"
        else:
            try:
                age_lite.probe()
            except age_lite.PQUnavailable:
                reason = "pq"
            except Exception:       # noqa: BLE001
                reason = None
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

    def _paused_view(self, v):
        if not v.ok and v.reason != "missing":
            reading, todo, command = paused_info(v)
        else:
            try:
                age_lite.probe()
                return None
            except age_lite.PQUnavailable:
                reading, todo, command = pq_pause(self.ctx.version)
            except Exception:       # noqa: BLE001
                return None
            if not v.ok:
                return None
        return {"reading": reading, "todo": todo, "command": command}

    def _full_check_due(self, now):
        st = self.state()
        if not st["first_backup_at"]:
            return False
        last = max([_parse(r.get("checked_at")) or 0 for r in st["real_checks"].values()] + [_parse(st["first_backup_at"]) or 0])
        return now - last > FULL_CHECK_DAYS * 86400

    def health_items(self):
        """The Backups rows for System health's Storage section (spec 6.1). Reads cached state only; nothing probes or writes."""
        v = self.keys_view_cached or self.refresh_keys()
        st = self.state()
        now = self.ctx.clock()
        K = "storage.backups"
        out = []

        def add(key, state, reading, todo=None):
            head = key.split(".")[0]
            label = {"setup": "Backups", "state": "Backup settings file", "file": "Backup key file", "pq": "Backup encryption library", "last": "Last backup", "failed": "Last backup", "waiting": "Backup key check",
                     "missed": "Backup schedule", "schedule_off": "Backup schedule", "no_channel": "Backup notice", "no_notice": "Backup notice", "one_key": "Backup keys", "changed": "Backup keys changed",
                     "keep_lowered": "Backups kept", "schedule_never": "Backup schedule", "stale": "Backup schedule", "skipped": "Last scheduled start", "staging": "Restore staging folder", "real_check": "Backup read check", "restore_test": "Restore test"}.get(head, "Backups")
            out.append({"key": "%s.%s" % (K, key), "label": label, "state": state, "reading": reading, "what_to_do": todo})
        if st["state_lost"]:
            sl = st["state_lost"]
            add("state", "critical", "The backup settings file on the server %s. Backups are paused. It was kept%s." % (sl.get("why"), (" as " + sl["kept_as"]) if sl.get("kept_as") else " where it is"),
                "Check the kept file, then turn scheduled backups on again in Settings > Backups after checking your keys.")
        if not v.ok:
            if v.reason == "missing":
                if self.updater_state() == "old":
                    add("setup", "off", "This server's updater hasn't refreshed its own files yet, so it can't manage backup keys.",
                        "Open Settings > Backups and run the refresh command shown there.")
                else:
                    add("setup", "off", "Not set up. Backup keys are added on the server.", "Open Settings > Backups: it shows the command to run on the server.")
            else:
                reading, todo, command = paused_info(v)
                add("file", "critical", reading, todo + (("\n" + command) if command else ""))
            return out
        try:
            age_lite.probe()
        except age_lite.PQUnavailable:
            add("pq", "critical", pq_pause(self.ctx.version)[0], pq_pause(self.ctx.version)[1])
        usable = [k for k in v.keys if k["usable"]]
        checked = [k for k in usable if self.is_checked(k)]
        waiting = [k for k in usable if not self.is_checked(k)]
        if not v.keys:
            add("setup", "off", "Not set up. Backup keys are added on the server.", "Open Settings > Backups: it shows the command to run on the server.")
            return out
        ls, lr = st["last_success"], st["last_run"]
        fi = failure_info(lr, st["schedule"]["on"])
        if fi and fi["kind"] == "failed":
            prev = (" The previous one is from %s." % _health_time(ls["at"])) if ls else ""
            add("failed", "warning", fi["reading"] + prev, fi["todo"])
        elif ls:
            nxt = self._next_run_text(now)
            kl = ls.get("keys_listed", len(v.keys))
            ku = ls.get("keys_used", len(checked))
            last_ok_t = _parse(ls["at"])
            stale = bool(not st["schedule"]["on"] and last_ok_t and now - last_ok_t > STALE_OFF_S)
            if stale:
                # R3 design M7: the last-backup row itself carries the warning, so a green row is never beside the same warning
                add("last", "warning", "Last encrypted backup %s (%s, %d days ago), encrypted to %d of %d %s. Scheduled backups are off." % (
                    _health_time(ls["at"]), human(ls["bytes"]), int((now - last_ok_t) // 86400), ku, kl, "key" if kl == 1 else "keys"),
                    "Choose Back up now, or turn the schedule on, in Settings > Backups.")
            else:
                add("last", "ok", "Last encrypted backup %s (%s), encrypted to %d of %d %s.%s" % (_health_time(ls["at"]), human(ls["bytes"]), ku, kl, "key" if kl == 1 else "keys", nxt))
        elif checked:
            add("last", "warning", "Backup keys are set up, but no backup has been made yet.", "Turn the schedule on, or choose Back up now, in Settings > Backups.")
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
                    "If the restore is finished or abandoned, remove it on the server:\nsudo rm -rf %s" % shlex.quote(os.path.join(ctx_dir, stg[0])))
            elif stg_all:
                add("staging", "warning", "A folder whose name starts with restore-staging- is in the data folder. It may hold a plain copy of a backup.",
                    "Look at the data folder on the server and remove it if the restore is finished. No command is suggested because its name is not one this tool makes.")
        for k in waiting:
            add("waiting.%s" % k["fingerprint"][:8], "warning", "A key is waiting for its check: %s... Backups don't use it yet." % group4(k["fingerprint"][:16]),
                "Run the check in Settings > Backups.")
        if st["schedule"]["on"]:
            last_ok = _parse(ls["at"]) if ls else None
            if last_ok and now - last_ok > MISSED_AFTER_S:
                add("missed", "warning", "No backup has finished in the last 2 scheduled runs.", "Open the last failure, or run Back up now.")
        else:
            if st["schedule_off"]:
                so = st["schedule_off"]
                add("schedule_off", "warning", "Scheduled backups are off (turned off by %s on %s). The kept backups stay." % (_actor(so["by"]), _health_time(so["at"])),
                    "Turn the schedule on in Settings > Backups.")
        if not self.ctx.channels():
            add("no_channel", "warning", "No alert channel is set up, so no record of each backup's sha256 leaves this server.", "Add a channel in Settings > Alerting.")
        for ch in ("webhook", "email"):
            if ch in st["notice_off"] and ch in self.ctx.channels():
                add("no_notice.%s" % ch, "warning", "The Backup made notice is off for %s, so that channel gets no record of each backup's sha256." % ch.capitalize(),
                    "Turn it on in Settings > Backups.")
        if len(checked) == 1:
            add("one_key", "warning", "Only one checked backup key. If it is lost, no one can open the backups.", "Add a second key on the server and keep it somewhere else.")
        for c in st["changes"]:
            if now - c["at"] > CHANGE_SHOW_S:
                continue
            when = _health_time(_iso(c["at"]))
            ver = "key file version %s" % c["serial"]
            check = "If you didn't expect this, check the key history on the server:\nsudo ocw-updater backup-key list"
            if c["kind"] == "added":
                add("changed.added.%s" % int(c["at"]), "warning", "Backup key added on the server by %s on %s (%s): %s..." % (_actor(c["by"]), when, ver, group4(c["fingerprint"][:16])), check)
            elif c["kind"] == "removed":
                add("changed.removed.%s" % int(c["at"]), "warning", "Backup key removed on the server by %s on %s (%s): %s..." % (_actor(c["by"]), when, ver, group4(c["fingerprint"][:16])), check)
            elif c["kind"] == "folder":
                add("changed.folder.%s" % int(c["at"]), "warning", "Backup folder changed on the server by %s on %s (%s)%s." % (_actor(c["by"]), when, ver, (" to a folder named %s" % c["folder"]) if c.get("folder") else ""), check)
            elif c["kind"] == "keep_lowered":
                add("keep_lowered.%s" % int(c["at"]), "warning", "The number of kept backups was lowered on the server from %d to %d on %s." % (c["from"], c["to"], when), check)
        if self._full_check_due(now):
            add("real_check", "warning", "No one has opened a whole recent backup to check it for 180 days.", "Check that a real backup opens (Settings > Backups).")
        rt = st["restore_test"]
        base = _parse(rt["at"] + "T00:00:00Z") if rt else _parse(st["first_backup_at"])
        if ls and base and now - base > RESTORE_TEST_DAYS * 86400:
            add("restore_test", "warning", "No restore test recorded for 12 months.", "Run the restore drill in the lab and record it.")
        return out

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


def _actor(by):
    """Who did it, for System health and the diagnostics file (R3 design M8): a `cli:<login>` actor is an operating-system login on the server, which the
    diagnostics redactor does not know, so it is never shown; the page says what the person did instead."""
    by = str(by or "")
    return "an administrator on the server" if by.startswith("cli:") or not by else "an administrator"        # R4 R3-M2: never a name or an address on Health, in Copy summary or in diagnostics


def _health_time(iso):
    """A time for System health, formatted the way the page's other dates are ("Dec 17, 2026, 18:25 UTC", no seconds), with no-break spaces so it
    never wraps in the middle of a date (design M5)."""
    t = _parse(iso)
    if t is None:
        return "an unknown time"
    d = datetime.fromtimestamp(t, timezone.utc)
    return "%s\u00a0%d,\u00a0%d,\u00a0%02d:%02d\u00a0UTC" % (d.strftime("%b"), d.day, d.year, d.hour, d.minute)


def pq_pause(version):
    """R3 design M9: the reinstall command, not a description of it."""
    return ("This server's cryptography library can't make post-quantum backups. Backups are paused. Nothing was written.",
            "Reinstall OCW from the release to put back the library it ships with. In the folder where you keep get-ocw.sh (or download it again from the release), run:\n"
            "sudo bash get-ocw.sh --version %s --reinstall" % (version or "X.Y.Z"), None)
FAIL_TODO = {
    "no_space": "Free space in the backup folder, or lower how many are kept on the server (sudo ocw-updater backup keep N), then choose Back up now.",
    "destination": "Check the backup folder on the server with:\nsudo ocw-updater backup-key list",
    "readback_failed": "Check the disk under the backup folder, then choose Back up now.",
    "member_refused": "Rename or move the file named in Settings > Backups, then choose Back up now.",
    "password_unwritable": "Use a keyring password of printable characters without quotes, backslashes or #, then choose Back up now.",
    "no_checked_key": "Check a backup key in Settings > Backups, then choose Back up now.",
}
FAIL_TODO_DEFAULT = "Open the failure in Settings > Backups, then choose Back up now."


def paused_info(v):
    """(reading, todo, command) for a key file the app refuses: ONE source for Settings > Backups and System health (design M1)."""
    if v.reason in ("serial_rollback", "set_changed_same_serial"):
        # R3 design H2: two steps (list, then acknowledge) and a stop condition. The commands sit on lines of their own; both screens show them as copyable code.
        return ("The backup key file went back to an older version. Backups are paused, and nothing is pruned. This can happen when the server is restored from an old snapshot, "
                "or when someone puts back an old copy of the file.",
                "1. List the keys in the file now:\nsudo ocw-updater backup-key list\n"
                "2. Check that you know every key listed, and that none of them is one you removed on purpose. Only then acknowledge the file (you type ACK at the terminal):\n"
                "sudo ocw-updater backup-key list --ack-serial\n"
                "If a key isn't yours, don't acknowledge. Remove it first (see An exposed key in the hosting guide).", None)
    if v.reason in ("writable", "ancestor_writable", "ancestor_not_root", "not_root_owned", "symlink"):
        reading = "The backup key file, or a folder above it, can be changed by accounts other than root. Backups are paused."
    else:
        reading = (v.reason_text or "The backup key file can't be read.") + " Backups are paused."
    return reading, "Run this on the server to see what to fix:", "sudo ocw-updater backup-key list"


def failure_info(lr, schedule_on):
    """What the last attempt says and what to do about it, for both screens (design M3). A start that was deferred (a sync was running) is a
    skip, not a failure."""
    if not lr or lr.get("ok"):
        return None
    when = _health_time(lr.get("at"))
    if lr.get("skipped"):
        again = "It runs at the next scheduled time, or choose Back up now." if schedule_on else "Choose Back up now to run it."
        return {"kind": "skipped", "reading": "The backup at %s didn't start because %s. %s" % (when, (lr.get("detail") or "something else was running").replace(" is running", " was running"), again), "todo": None, "at": lr.get("at"), "detail": (lr.get("detail") or "something else was running").replace(" is running", " was running"), "again": again}
    why = (backup_format.printable(lr.get("text"), 200) if lr.get("reason") == "member_refused" and lr.get("text") else None) or REASONS.get(lr.get("reason"), lr.get("text") or "it did not finish")
    return {"kind": "failed", "reading": "Last backup failed at %s: %s." % (when, why), "todo": FAIL_TODO.get(lr.get("reason"), FAIL_TODO_DEFAULT), "at": lr.get("at"), "why": why}


def _utc_text(iso):
    return (iso or "").replace("T", " ").replace("Z", "") + " UTC" if iso else "an unknown time"


def _safe(fn):
    try:
        return fn()
    except Exception:     # noqa: BLE001
        return {}


def _unlink(p):
    try:
        os.unlink(p)
    except OSError:
        pass


def _fsync_dir(path):
    fd = os.open(path, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _clean_stale(work, dest):
    """A crash can leave the temporary SQLite copy and `.partial` files behind: the next run deletes them."""
    for d, suffix in ((work, ""), (dest, ".partial")):
        try:
            for fn in os.listdir(d):
                if (suffix and fn.startswith("ocw-backup-") and fn.endswith(suffix)) or (not suffix and fn.startswith("audit_store")):
                    _unlink(os.path.join(d, fn))
        except OSError:
            pass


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
        yield
    finally:
        os.close(fd)


def read_index(dest):
    try:
        with open(os.path.join(dest, INDEX_FILE), "rb") as fh:
            data = json.loads(fh.read(16 << 20).decode("utf-8"))
        if isinstance(data, dict) and isinstance(data.get("backups"), list):
            data["backups"] = [e for e in data["backups"] if isinstance(e, dict) and NAME_RE.match(str(e.get("name", "")))]
            return data
    except (OSError, ValueError):
        pass
    return {"schema": 1, "backups": []}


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
    idx = {k: v for k, v in idx.items() if k != "_changed"}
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
    unindexed = len(on_disk - set(by)) if key else 0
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
    for c in ("delete-plan", "delete"):
        s = sub.add_parser(c)
        s.add_argument("names", nargs="*")
        s.add_argument("--key")
        s.add_argument("--via", default="cli")
        s.add_argument("--actor", default="")
        s.add_argument("--actor-uid", default="")
        s.add_argument("--loginuid", default="")
    a = p.parse_args(argv)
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
