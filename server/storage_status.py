"""5.69.0: the storage encryption status, the administrator's declaration, the "Require encrypted storage" gate and the installer's
acknowledgement.

  * The detection itself lives in server/updater/root/ocw_storage.py (standard library only; the root-owned updater imports it too).
    This module runs it off the request thread (at start, every 6 hours, on Check now), keeps the last reading in
    <data>/storage_status.json (a cache, never evidence), merges it with the root updater's reading
    (<data>/upgrade/storage-status.json) and writes `storage.status_changed` when the overall status changes.
  * The policy (<data>/storage_policy.json, written by the application account only, so it survives a restore like access_control.json):
    the declaration, the requirement and the acknowledgements. The file is re-read when it changes, so `ocw-updater storage require off`
    (run as the application account) takes effect without a restart.
  * The gate (`blocked(operation)`) reads only the cached state. It never probes, so it cannot slow or hang a sync.

Never says "encrypted" without evidence: a declaration is a separate, labelled status, and the detected reading stays visible beside it.
Standard library only.
"""
import importlib.util
import json
import os
import re
import sys
import threading
import time
from datetime import datetime, timedelta, timezone

OPERATIONS = {"sync": "sync", "scan": "scan", "import": "import", "package": "build the package"}
OPERATION_VERBS = {"sync": "sync", "scan": "scan", "import": "import", "package": "build the package"}
METHOD_KINDS = {
    "host": "Host or hypervisor encrypts the virtual disk",
    "cloud": "Cloud provider encrypts the volume",
    "sed": "Self-encrypting drive (hardware)",
    "network": "Storage server encrypts it (network storage)",
    "other": "Other",
}
NOTE_MIN, NOTE_MAX = 10, 500
REVIEW_DEFAULT_DAYS, REVIEW_MAX_DAYS = 365, 731
CHECK_WATCHDOG_S = 120              # a check that has not finished in this long is treated as hung; the next one may start
READING_MAX_AGE_S = 12 * 3600       # a reading older than this is not shown as current: no check has finished since
FUTURE_SLACK_S = 300                # a reading dated further ahead than this (the clock was stepped back) counts as aged out
STALE_S = 24 * 3600                 # a check that could not finish keeps the last definite answer this long
RECHECK_S = 6 * 3600
ACK_POLL_S = 60                     # how often the installer's answer file is looked for (it is written when the installer finishes, after the service has started)
CLOCK_JUMP_S = 60                   # the wall clock moved this much more (or less) than the monotonic clock: the clock jumped
CACHE_START_S = 60                  # right after start, the previous reading stands in for at most this long
BLOCKED_AUDIT_EVERY_S = 3600
ACK_KEEP = 300
STATUS_WORDS = {"encrypted": "Encrypted", "not_encrypted": "Not encrypted", "cant_tell": "Can't tell", "declared": "Declared encrypted",
                "checking": "Checking"}
_RANK = {"encrypted": 0, "declared": 0, "checking": 1, "cant_tell": 1, "not_encrypted": 2}
_CTRL = re.compile(r"[\x00-\x1f\x7f]")
_SAFE = re.compile(r"[^\x20-\x7e]")


def stop_text(probe, turning_on=True):
    """What turning the requirement on (or changing it) does right now, in the words the confirmation shows (design review H4 and N6)."""
    status = probe.get("effective")
    detected = probe.get("detected_status")
    if status == "declared":
        lead, tail = "This storage is declared encrypted, and this setting does not accept declarations, so", "To start them again, accept declarations or turn this off."
    elif detected == "not_encrypted":
        lead, tail = "This storage is not encrypted, so", "To start them again, declare platform encryption or turn this off."
    else:
        lead, tail = "OCW can't tell whether this storage is encrypted, so", "To start them again, declare platform encryption or turn this off."
    if status == "declared" and not turning_on:
        return ("Once declarations are not accepted, this storage counts as not encrypted, so syncs, scans, CSV imports and evidence package builds stop straight away. "
                "Reading the archive, Settings and upgrades keep working. %s" % tail)
    act = "turning this on stops" if turning_on else "this change stops"
    return "%s %s syncs, scans, CSV imports and evidence package builds straight away. Reading the archive, Settings and upgrades keep working. %s" % (lead, act, tail)


def _load_detector():
    mod = sys.modules.get("ocw_storage")
    if mod is not None:
        return mod
    path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "updater", "root", "ocw_storage.py")
    spec = importlib.util.spec_from_file_location("ocw_storage", path)
    mod = importlib.util.module_from_spec(spec)
    sys.modules["ocw_storage"] = mod
    try:
        spec.loader.exec_module(mod)
    except Exception:
        sys.modules.pop("ocw_storage", None)
        raise
    return mod


def _iso(t=None):
    return datetime.fromtimestamp(time.time() if t is None else t, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _parse(text):
    try:
        return datetime.strptime(text, "%Y-%m-%dT%H:%M:%SZ").replace(tzinfo=timezone.utc).timestamp()
    except (ValueError, TypeError):
        return None


def clean_text(value, limit):
    """One printable ASCII line: control characters and non-ASCII are dropped, runs of spaces collapse, capped at `limit`."""
    text = _SAFE.sub("", _CTRL.sub(" ", str(value or "")))
    return re.sub(r" {2,}", " ", text).strip()[:limit]


class PolicyError(ValueError):
    def __init__(self, message, reason="invalid", status=400):
        super().__init__(message)
        self.reason, self.status = reason, status


class StorageState(object):
    """One per process. `paths_fn()` -> {kind: path}; `audit_fn(action, details, actor_email=None, actor_sub=None)`;
    `alert_fn(kind, text)` is called when the overall status gets worse and once a day while operations are blocked."""

    def __init__(self, data_dir, paths_fn, audit_fn=None, alert_fn=None, clock=time.time, env_factory=None, write_json=None, root_uid=0, root_check_fn=None):
        self.data_dir = data_dir
        self.paths_fn, self.audit_fn, self.alert_fn, self.clock = paths_fn, audit_fn, alert_fn, clock
        self.env_factory = env_factory
        self.root_uid = root_uid                  # the root reading must be a file this user owns (None: not checked, for tests and desktop)
        self.root_check_fn = root_check_fn       # asks the root updater to look again (rate-limited by the caller)
        self._policy_bad_audited = False
        self._last_on = None
        self._write_json = write_json or _default_write
        self._lock = threading.RLock()
        self._started = clock()
        self._mono = time.monotonic           # tests replace it
        self._clock_ref = (clock(), self._mono())   # the wall and monotonic readings at the last look for a clock jump
        self._app = None                    # the last reading of this process's own check (a dict from ocw_storage.check)
        self._last_definite = None
        self.on_change = None
        self._checking = False
        self._check_started = 0.0
        self._thread = None
        self._ack_stamp = None
        self._stop = threading.Event()
        self._policy_cache = (None, None)  # (mtime_ns, dict)
        self._blocked_at = {}
        self._blocked_count = {}
        self._alerted_blocked_day = None
        self._load_cache()

    # ------------------------------------------------------------------------------------------------ files
    @property
    def status_path(self):
        return os.path.join(self.data_dir, "storage_status.json")

    @property
    def root_path(self):
        return os.path.join(self.data_dir, "upgrade", "storage-status.json")

    @property
    def policy_path(self):
        return os.path.join(self.data_dir, "storage_policy.json")

    @property
    def install_ack_path(self):
        return os.path.join(self.data_dir, "install-acknowledgement.json")

    @staticmethod
    def _read_json(path, cap=256 * 1024, owner_uid=None):
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
        except OSError:
            return None
        try:
            import stat as _stat
            st = os.fstat(fd)
            if not _stat.S_ISREG(st.st_mode) or (owner_uid is not None and st.st_uid != owner_uid):
                return None
            raw = os.read(fd, cap + 1)
        except OSError:
            return None
        finally:
            os.close(fd)
        if len(raw) > cap:
            return None
        try:
            data = json.loads(raw.decode("utf-8"))
        except (ValueError, UnicodeDecodeError):
            return None
        return data if isinstance(data, dict) else None

    def _load_cache(self):
        data = self._read_json(self.status_path)
        if data and isinstance(data.get("app"), dict) and data["app"].get("overall") in ("encrypted", "not_encrypted", "cant_tell"):
            self._app = data["app"]
            self._cached = True
        else:
            self._cached = False
        ld = (data or {}).get("last_definite")
        self._last_definite = ld if isinstance(ld, dict) and ld.get("overall") in ("encrypted", "not_encrypted") else None
        self._last_effective = (data or {}).get("last_effective") if isinstance((data or {}).get("last_effective"), str) else None

    def _save_cache(self):
        try:
            self._write_json(self.status_path, {"schema": 1, "app": self._app, "last_definite": self._last_definite,
                                                "last_effective": self._last_effective})
        except Exception:  # noqa: BLE001  (a cache that cannot be written costs nothing but a re-check)
            pass

    # ------------------------------------------------------------------------------------------------ policy
    def policy(self):
        """The policy. A file that is missing means the defaults. A file that exists but cannot be read (damaged, too large, not a plain file) means
        the requirement is ON and `unreadable` is set: a policy nobody can read must not switch the requirement off (5.69.0 review M3)."""
        try:
            st_ = os.lstat(self.policy_path)
            mtime = (st_.st_mtime_ns, st_.st_ino, st_.st_size)      # a rewrite inside one timestamp tick is still a different file (review F1)
        except OSError:
            mtime = None
        with self._lock:
            if self._policy_cache[0] == mtime and self._policy_cache[1] is not None:
                return self._policy_cache[1]
            data = self._read_json(self.policy_path) if mtime is not None else None
            pol = _normalise_policy(data)
            if mtime is not None and data is None:
                pol["require"] = dict(pol["require"], on=True, accept_declared=False)
                pol["unreadable"] = True
                if not self._policy_bad_audited:
                    self._policy_bad_audited = True
                    self._audit("storage.policy_unreadable", {"effect": "encrypted storage is required until the file is read or removed"})
            elif data is not None:
                self._policy_bad_audited = False
            self._policy_cache = (mtime, pol)
            was = self._last_on
            self._last_on = pol["require"]["on"]
            if was is True and not pol["require"]["on"] and (pol["require"].get("via") == "cli" or mtime is None) and self.alert_fn:
                try:
                    self.alert_fn("storage_requirement_off", "Require encrypted storage was turned off with a command on the server." if pol["require"].get("via") == "cli"
                                  else "Require encrypted storage is no longer on: the storage settings file is missing.")
                except Exception:  # noqa: BLE001
                    pass
            return pol

    def _save_policy(self, pol):
        """True once the policy is written. Never writes the stand-in for a file nobody could read over it (review F6)."""
        if pol.get("unreadable"):
            return False
        with self._lock:
            self._write_json(self.policy_path, pol)
            self._policy_cache = (None, None)
        return True

    def _keep_unreadable_policy(self):
        """Break-glass, step 1: a copy of the unreadable policy file is made beside it (a hard link, else a copy) and the original stays where it is until the fresh
        policy replaces it in one step, so the server never sees a missing file. A directory or a link that cannot be linked is moved instead (it cannot be replaced
        in one step). Returns (the name kept, moved). Raises PolicyError, with nothing changed, if it cannot be kept."""
        stamp = datetime.fromtimestamp(self.clock(), timezone.utc).strftime("%Y%m%dT%H%M%SZ")
        target = "%s.unreadable-%s" % (self.policy_path, stamp)
        n = 1
        while os.path.lexists(target):
            n += 1
            target = "%s.unreadable-%s-%d" % (self.policy_path, stamp, n)
        moved = False
        try:
            try:
                os.link(self.policy_path, target, follow_symlinks=False)
            except (OSError, NotImplementedError):
                copied = False
                if not os.path.islink(self.policy_path) and os.path.isfile(self.policy_path):
                    try:
                        import shutil
                        shutil.copy2(self.policy_path, target)
                        copied = True
                    except OSError:
                        if os.path.lexists(target):
                            try:
                                os.unlink(target)              # a half-written copy is ours: remove it by its exact name
                            except OSError:
                                pass
                if not copied:
                    # a file the application account does not own and cannot read (a restore run with sudo) cannot be linked or copied, but a folder
                    # the account owns lets it rename the entry; this is also the way for a directory or a link that cannot be linked
                    os.rename(self.policy_path, target)
                    moved = True
        except OSError as exc:
            if os.path.lexists(target) and not moved:
                try:
                    os.unlink(target)                  # a half-written copy is ours: remove it by its exact name
                except OSError:
                    pass
            raise PolicyError("The storage settings file cannot be read and could not be kept aside (%s). Nothing was changed. Move or remove %s, then run this again."
                              % (exc.strerror or type(exc).__name__, os.path.basename(self.policy_path)), "policy_unmovable", 409)
        return target, moved

    def _drop_kept(self, kept):
        """A failed break-glass puts things back as they were: our own copy is removed by its exact name; a moved original is moved back.
        Returns True when things are as they were."""
        target, moved = kept
        try:
            if moved:
                os.rename(target, self.policy_path)
            else:
                os.unlink(target)
        except OSError:
            return not moved      # our copy could not be removed: the original is still in place and nothing changed (a moved original that cannot go back did change)
        return True

    def _alert_off(self, how):
        if self.alert_fn:
            try:
                self.alert_fn("storage_requirement_off", "Require encrypted storage was turned off (%s)." % how)
            except Exception:  # noqa: BLE001
                pass

    def _audit(self, action, details, email=None, sub=None):
        if self.audit_fn:
            try:
                self.audit_fn(action, details, email, sub)
            except Exception:  # noqa: BLE001
                pass

    # ------------------------------------------------------------------------------------------------ detection
    def check_now(self, wait=False):
        """Starts a check on a thread (never on the request thread). Returns True when one started, False when one is already running."""
        with self._lock:
            if self._checking and self.clock() - self._check_started < CHECK_WATCHDOG_S:
                return False
            self._checking = True
            self._check_started = self.clock()
        t = threading.Thread(target=self._run_check, name="ocw-storage-check", daemon=True)
        t.start()
        if wait:
            t.join(30)
        return True

    def _run_check(self):
        try:
            det = _load_detector()
            env = self.env_factory() if self.env_factory else det.Env()
            result = det.check(self.paths_fn(), env, source="app", now=self.clock())
        except Exception as exc:  # noqa: BLE001
            result = {"overall": "cant_tell", "failed": True, "method": None, "reason": "the check could not finish (%s)" % type(exc).__name__,
                      "mixed": False, "checked_at": _iso(self.clock()), "source": "app", "platform": sys.platform, "paths": []}
        self.record(result)

    def record(self, result):
        """Stores a finished reading, keeps the last definite answer through a failed check (up to 24 hours) and writes the change."""
        with self._lock:
            now = self.clock()
            kept = None
            if result.get("failed") and self._last_definite is not None:
                t = _parse(self._last_definite.get("checked_at"))
                if t is not None and -FUTURE_SLACK_S <= now - t < STALE_S:
                    kept = dict(self._last_definite, stale=True, stale_reason=result.get("reason"), stale_checked_at=result.get("checked_at"))
            if kept is not None:
                self._app = kept
            else:
                self._app = result
                if result["overall"] in ("encrypted", "not_encrypted"):
                    self._last_definite = result
                elif not result.get("failed"):
                    self._last_definite = None          # a check that finished and could not tell replaces what was known (review M2)
            self._cached = False
            self._checking = False
        self._after_change()
        self._save_cache()
        if self.on_change:
            try:
                self.on_change()
            except Exception:  # noqa: BLE001
                pass

    def validate(self, kind, body):
        """The checks of a change without making it (the dry run before an MFA approval). Raises PolicyError."""
        body = body if isinstance(body, dict) else {}
        if kind == "declare":
            if self.view()["detected_status"] == "encrypted":
                raise PolicyError("OCW already detects encryption here, so there is nothing to declare.", "already_encrypted", 409)
            if body.get("method_kind") not in METHOD_KINDS:
                raise PolicyError("Choose how the platform encrypts this storage.", "method_required")
            note = clean_text(body.get("note"), NOTE_MAX + 50)
            if not NOTE_MIN <= len(note) <= NOTE_MAX:
                raise PolicyError("Say what encrypts it and where you checked (%d to %d characters)." % (NOTE_MIN, NOTE_MAX), "note_short" if len(note) < NOTE_MIN else "note_long")
            if body.get("confirmed") is not True:
                raise PolicyError("Tick the box to confirm you have checked that this storage is encrypted.", "not_confirmed")
            self._review_date(body.get("review_by"))
        elif kind in ("confirm", "remove"):
            if not self.policy()["declaration"]:
                raise PolicyError("There is no declaration to %s." % kind, "no_declaration", 409)
        elif kind == "require":
            for key in ("on", "accept_declared"):
                if key in body and not isinstance(body[key], bool):
                    raise PolicyError("%s must be true or false." % key, "bad_value")
            self._would_block(body)

    def _review_date(self, review_by):
        today = datetime.fromtimestamp(self.clock(), timezone.utc).date()
        if review_by in (None, ""):
            return (today + timedelta(days=REVIEW_DEFAULT_DAYS))
        try:
            rd = datetime.strptime(str(review_by), "%Y-%m-%d").date()
        except ValueError:
            raise PolicyError("The review date must be a date (YYYY-MM-DD).", "bad_review_date")
        if rd <= today:
            raise PolicyError("The review date must be in the future.", "review_past")
        if rd > today + timedelta(days=REVIEW_MAX_DAYS):
            raise PolicyError("The review date can be at most 24 months away.", "review_far")
        return rd

    def _would_block(self, body):
        cur = self.policy()["require"]
        new_on = body.get("on", cur["on"])
        new_accept = body.get("accept_declared", cur["accept_declared"])
        if (new_on == cur["on"] and new_accept == cur["accept_declared"]):
            return
        probe = dict(self.view(), require={"on": new_on, "accept_declared": new_accept})
        if new_on and not self.passes(probe) and body.get("confirm_stop") is not True:
            raise PolicyError(stop_text(probe, not cur["on"]), "would_block", 409)

    def _after_change(self):
        view = self.view()
        new = view["detected_status"]
        old = self._last_effective
        if new != old:
            if old is not None:
                self._audit("storage.status_changed", {"from": old, "to": new, "method": view.get("method"), "reason": view.get("reason"),
                                                       "source": view.get("source")})
                if old == "encrypted" and new != "encrypted" and self.alert_fn:
                    try:
                        self.alert_fn("storage_worse", "Storage is no longer detected as encrypted: %s." % STATUS_WORDS.get(new, new))
                    except Exception:  # noqa: BLE001
                        pass
            self._last_effective = new
            self._save_cache()

    def _root_reading(self):
        data = self._read_json(self.root_path, owner_uid=self.root_uid if sys.platform.startswith("linux") else None)
        if data and data.get("overall") in ("encrypted", "not_encrypted", "cant_tell") and isinstance(data.get("paths", []), list):
            return data
        return None

    def _age_of(self, reading):
        """Seconds since the application's reading was taken, or None when it has no readable time."""
        at = _parse(reading.get("checked_at"))
        return None if at is None else self.clock() - at

    def detected(self):
        """The merged reading (app + root), or None before any check. The application's own reading is aged out BEFORE the merge, so a reading that no longer
        counts is never shown as "confirmed by the root updater"; a reading dated in the future (the clock was stepped back) counts as aged out too."""
        with self._lock:
            app = self._app
            if app is not None and self._cached and self.clock() - self._started > CACHE_START_S:
                app = dict(app, overall="cant_tell", method=None, stale=False, failed=True, mixed=False,
                           reason="no fresh check has finished since the server started")
            elif app is not None:
                age = self._age_of(app)
                if app.get("stale"):       # kept through failed checks: for 24 hours at most
                    if age is not None and (age >= STALE_S or age < -FUTURE_SLACK_S):
                        app = dict(app, overall="cant_tell", method=None, mixed=False, stale=False, failed=True, reason="no check has finished for over 24 hours")
                elif age is not None and (age > READING_MAX_AGE_S or age < -FUTURE_SLACK_S):
                    app = dict(app, overall="cant_tell", method=None, stale=False, failed=True, mixed=False,
                               reason="no check has finished for over 12 hours")
        det = _load_detector()
        merged = det.merge(app, self._root_reading(), now=self.clock())
        if merged is not None and merged.get("root_dropped") in ("stale_or_future", "other_place") and self.root_check_fn:
            try:
                self.root_check_fn()
            except Exception:  # noqa: BLE001
                pass
        if merged is not None and app is not None and app.get("stale") and merged.get("source") in ("app", "app+root"):
            merged = dict(merged, stale=True, stale_reason=app.get("stale_reason"), stale_checked_at=app.get("stale_checked_at"))
        return merged

    def view(self):
        """Everything the screens and the gate need, from cached state only."""
        pol = self.policy()
        det = self.detected()
        detected_status = det["overall"] if det else "checking"
        decl = pol["declaration"]
        decl_view = None
        review = None
        effective = detected_status
        if detected_status != "encrypted" and decl:
            effective = "declared"
        if decl:
            due = _parse(decl.get("review_by") + "T00:00:00Z") if decl.get("review_by") else None
            now = self.clock()
            if due is not None and now >= due:
                review = "due"
            elif decl.get("detected_status_at_declaration") == "cant_tell" and detected_status == "not_encrypted":
                review = "detection_changed"
            else:
                review = "ok"
            decl_view = dict(decl, method_label=METHOD_KINDS.get(decl.get("method_kind"), "Other"), review=review)
        return {
            "detected_status": detected_status, "effective": effective, "label": STATUS_WORDS.get(effective, effective),
            "detected_label": STATUS_WORDS.get(detected_status, detected_status),
            "method": det.get("method") if det else None, "reason": det.get("reason") if det else None,
            "mixed": bool(det and det.get("mixed")), "source": det.get("source") if det else None, "root_dropped": det.get("root_dropped") if det else None, "detected": det,
            "stale": bool(det and det.get("stale")), "checking": self._checking,
            "declaration": decl_view, "require": dict(pol["require"]), "last_checked": det.get("checked_at") if det else None,
            "platform": det.get("platform") if det else None,
        }

    # ------------------------------------------------------------------------------------------------ declaration
    def _writable(self):
        if self.policy().get("unreadable"):
            raise PolicyError("The storage settings file cannot be read, so it is not changed. Restore storage_policy.json from a backup, or remove it to go back to the defaults.",
                              "policy_unreadable", 409)

    def declare(self, body, email, sub, via_step_up=False):
        body = body if isinstance(body, dict) else {}
        self._writable()
        self.validate("declare", body)
        view = self.view()
        kind = body["method_kind"]
        note = clean_text(body.get("note"), NOTE_MAX + 50)
        rd = self._review_date(body.get("review_by"))
        now = _iso(self.clock())
        with self._lock:
            pol = self.policy()
            pol = dict(pol, declaration={"method_kind": kind, "note": note, "declared_by_sub": sub, "declared_by_email": email, "declared_at": now,
                                         "review_by": rd.isoformat(), "detected_status_at_declaration": view["detected_status"]})
            self._save_policy(pol)
        details = {"method_kind": kind, "note": note, "review_by": rd.isoformat(), "detected_status": view["detected_status"]}
        if via_step_up:
            details["step_up_verified"] = True
        self._audit("storage.declared", details, email, sub)
        return self.view()

    def confirm_declaration(self, body, email, sub, via_step_up=False):
        self._writable()
        with self._lock:
            pol = self.policy()
            if not pol["declaration"]:
                raise PolicyError("There is no declaration to confirm.", "no_declaration", 409)
            today = datetime.fromtimestamp(self.clock(), timezone.utc).date()
            review_by = (today + timedelta(days=REVIEW_DEFAULT_DAYS)).isoformat()
            decl = dict(pol["declaration"], review_by=review_by, detected_status_at_declaration=self.view()["detected_status"])
            self._save_policy(dict(pol, declaration=decl))
        self._audit("storage.declaration_confirmed", {"review_by": review_by, **({"step_up_verified": True} if via_step_up else {})}, email, sub)
        return self.view()

    def remove_declaration(self, body, email, sub, via_step_up=False):
        self._writable()
        with self._lock:
            pol = self.policy()
            if not pol["declaration"]:
                raise PolicyError("There is no declaration to remove.", "no_declaration", 409)
            self._save_policy(dict(pol, declaration=None))
        reason = clean_text((body or {}).get("reason"), 200) or "removed by an administrator"
        self._audit("storage.declaration_removed", {"reason": reason, **({"step_up_verified": True} if via_step_up else {})}, email, sub)
        return self.view()

    # ------------------------------------------------------------------------------------------------ requirement
    def passes(self, view=None):
        view = view or self.view()
        if view["effective"] == "encrypted":
            return True
        if view["effective"] == "declared":
            return bool(view["require"]["accept_declared"])
        return False

    def set_requirement(self, body, email, sub, via="settings", via_step_up=False):
        body = body if isinstance(body, dict) else {}
        kept = None
        if via != "cli":
            self._writable()
        elif self.policy().get("unreadable"):
            kept = self._keep_unreadable_policy()     # the break-glass must work exactly when the file is the problem
        for key in ("on", "accept_declared"):
            if key in body and not isinstance(body[key], bool):
                raise PolicyError("%s must be true or false." % key, "bad_value")
        with self._lock:
            pol = _normalise_policy({}) if kept else self.policy()      # the fresh policy starts from the defaults; the unreadable one has nothing to carry over
            cur = pol["require"]
            new_on = body.get("on", cur["on"])
            new_accept = body.get("accept_declared", cur["accept_declared"])
            if new_on == cur["on"] and new_accept == cur["accept_declared"] and not kept:
                return self.view()
            if not kept:
                self._would_block(body)
            new = {"on": new_on, "accept_declared": new_accept, "via": via, "changed_by": email or sub, "changed_at": _iso(self.clock())}
            try:
                saved = self._save_policy(dict(pol, require=new))
            except OSError:
                saved = False
            if not saved:
                if kept and not self._drop_kept(kept):
                    name = os.path.basename(kept[0])
                    self._audit("storage.policy_moved_aside", {"kept_as": name, "replaced_with": "nothing: the new file could not be written and the old one could not be put back"}, None, None)
                    self._alert_off("a command on the server")
                    raise PolicyError("The storage settings file was moved aside to %s and the new one could not be written, so encrypted storage is no longer required until a policy "
                                      "is saved. Move %s back to restore the old file, or run this command again." % (name, name), "not_saved_moved", 409)
                raise PolicyError("The storage settings could not be saved. Nothing was changed.", "not_saved", 409)
            if kept:
                self._policy_bad_audited = False
        if kept:
            self._audit("storage.policy_moved_aside", {"kept_as": os.path.basename(kept[0]), "replaced_with": "a new file with the requirement %s" % ("on" if new_on else "off")}, None, None)
        details = {"required": new_on, "accept_declared": new_accept, "via": via}
        if via_step_up:
            details["step_up_verified"] = True
        self._audit("storage.requirement_changed", details, email, sub)
        if (cur["on"] or kept) and not new_on:
            self._alert_off("a command on the server" if via == "cli" else "Settings")
        return self.view()

    # ------------------------------------------------------------------------------------------------ the gate
    def blocked(self, operation, trigger="manual", actor_email=None, actor_sub=None):
        """None when the operation may start; otherwise {"message": text, "status": word}. Reads cached state only."""
        pol = self.policy()
        if not pol["require"]["on"]:
            return None
        view = self.view()
        if self.passes(view):
            return None
        verb = OPERATION_VERBS.get(operation, operation)
        status = view["detected_label"] if view["detected_status"] in ("not_encrypted", "cant_tell") else "Can't tell"
        message = ("Not started: this server requires encrypted storage. Storage is %s, so OCW didn't %s. Nothing was read or stored. "
                   "An administrator can fix the storage, declare platform encryption, or turn off the requirement in Settings > Storage." % (status, verb))
        now = self.clock()
        with self._lock:
            self._blocked_count[operation] = self._blocked_count.get(operation, 0) + 1
            last = self._blocked_at.get(operation)
            write = last is None or now - last >= BLOCKED_AUDIT_EVERY_S
            if write:
                self._blocked_at[operation] = now
                count, self._blocked_count[operation] = self._blocked_count[operation], 0
        if write:
            self._audit("storage.blocked", {"operation": operation, "status": view["detected_status"], "trigger": trigger, "count": count}, actor_email, actor_sub)
        if trigger == "scheduled" and self.alert_fn:
            day = datetime.fromtimestamp(now, timezone.utc).date()
            if self._alerted_blocked_day != day:
                self._alerted_blocked_day = day
                try:
                    self.alert_fn("storage_blocked", message)
                except Exception:  # noqa: BLE001
                    pass
        return {"message": message, "status": status, "audited": write}

    # ------------------------------------------------------------------------------------------------ acknowledgement
    def needs_acknowledgement(self, sub):
        """True when this admin must see the first-sign-in dialog: the status is Not encrypted or Can't tell, and they have no
        acknowledgement for it or a better one (a worse status asks again)."""
        sub = sub or "__local__"
        view = self.view()
        if view["effective"] not in ("not_encrypted", "cant_tell"):
            return False
        mine = [a for a in self.policy()["acknowledgements"] if a.get("sub") == sub]
        if not mine:
            return True
        return _RANK.get(view["effective"], 1) > max(_RANK.get(a.get("status"), 1) for a in mine)

    def acknowledge(self, email, sub, where="first_run"):
        """"I understand" (`first_run`) writes an audit entry; "Open storage settings" (`seen`) only remembers that this administrator has seen this status,
        and writes none."""
        sub = sub or "__local__"
        if self.policy().get("unreadable") or not self.needs_acknowledgement(sub):
            return                              # nothing new to acknowledge, or a policy that cannot be saved: no entry (the route cannot fill the audit log)
        view = self.view()
        with self._lock:
            pol = self.policy()
            acks = (pol["acknowledgements"] + [{"sub": sub, "status": view["effective"], "at": _iso(self.clock()), "where": where}])[-ACK_KEEP:]
            self._save_policy(dict(pol, acknowledgements=acks))
        if where != "seen":
            self._audit("storage.acknowledged", {"status": view["effective"], "where": where}, email, None if sub == "__local__" else sub)

    def _import_installer_answer(self):
        """The three outcomes of one look at the installer's answer file: "recorded" (the audit event was written now), "settled" (nothing more to do for this
        file: it was recorded before, or it holds no answer to record), or "retry" (it could not be judged now: the policy is unreadable at this moment, the file is
        not readable or not yet root-owned, or the policy could not be saved; nothing was audited)."""
        if self.policy().get("unreadable"):
            return "retry"
        data = self._read_json(self.install_ack_path, cap=16 * 1024, owner_uid=self.root_uid if sys.platform.startswith("linux") else None)
        if not data:
            return "retry"
        at = clean_text(data.get("at"), 40)
        status = data.get("status") if data.get("status") in ("not_encrypted", "cant_tell") else None       # the installer only records an answer to a question
        if not status or _parse(at) is None:
            return "settled"
        with self._lock:
            pol = self.policy()
            if pol.get("installer_ack_at") == at:
                return "settled"
            try:
                saved = self._save_policy(dict(pol, installer_ack_at=at))
            except OSError:
                saved = False
            if not saved:
                return "retry"          # never audited without being remembered: the next tick would audit it again
        self._audit("storage.acknowledged", {"status": status, "where": "installer", "installer_version": clean_text(data.get("installer_version"), 20)},
                    "installer (root)", None)
        return "recorded"

    def import_installer_acknowledgement(self):
        """Imports the root installer's answer once (`where: installer`). Returns True when it wrote the audit event."""
        return self._import_installer_answer() == "recorded"

    # ------------------------------------------------------------------------------------------------ thread
    def start(self):
        if self._thread is not None:
            return
        self.check_now()
        if self.root_check_fn:
            try:
                self.root_check_fn()
            except Exception:  # noqa: BLE001
                pass
        try:
            self.import_installer_acknowledgement()
        except Exception:  # noqa: BLE001
            pass
        self._thread = threading.Thread(target=self._loop, name="ocw-storage", daemon=True)
        self._thread.start()

    def _poll_acknowledgement(self):
        """The installer writes its answer when it has finished, which can be after the service started and read the folder for the first time. So the file is looked
        for on every tick, and read only when it is new or changed (one stat otherwise). The file's stamp is kept only once the look is settled (recorded, recorded
        before, or no answer in it); a look that could not be judged is repeated on the next tick, and writes nothing while it fails. Never raises."""
        try:
            st_ = os.stat(self.install_ack_path)
        except OSError:
            return False
        stamp = (st_.st_mtime_ns, st_.st_ino, st_.st_size, st_.st_ctime_ns, st_.st_uid)       # owner and change time: a file that becomes root-owned is a new file
        if stamp == self._ack_stamp:
            return False
        try:
            outcome = self._import_installer_answer()
        except Exception:  # noqa: BLE001
            return False
        if outcome != "retry":
            self._ack_stamp = stamp
        return outcome == "recorded"

    def _poll_clock(self):
        """5.72.1 (tracker 555, 558): the re-check waits on a monotonic 6-hour timer, but a reading's age is taken on the wall clock. After a VM resume
        (or a time change) the wall clock moves and the monotonic one does not, so the reading looked over 12 hours old for hours ("Can't tell. No
        check has finished for over 12 hours") before the next check was due. When the two clocks disagree by more than CLOCK_JUMP_S since the last
        look, a check starts now. Returns True when it did. Never raises."""
        try:
            wall, mono = self.clock(), self._mono()
            wall0, mono0 = self._clock_ref
            self._clock_ref = (wall, mono)
            if abs((wall - wall0) - (mono - mono0)) > CLOCK_JUMP_S:
                self.check_now()
                return True
        except Exception:  # noqa: BLE001
            pass
        return False

    def _loop(self):
        next_check = time.monotonic() + RECHECK_S
        while not self._stop.wait(ACK_POLL_S):
            if self._poll_clock():
                next_check = time.monotonic() + RECHECK_S
            self._poll_acknowledgement()
            if time.monotonic() >= next_check:
                next_check = time.monotonic() + RECHECK_S
                self.check_now()

    def stop(self):
        self._stop.set()


def _default_write(path, value):
    import create_secret_folders as engine
    engine._atomic_write_json(path, value)


def _normalise_policy(data):
    data = data if isinstance(data, dict) else {}
    decl = data.get("declaration")
    if isinstance(decl, dict) and decl.get("method_kind") in METHOD_KINDS and isinstance(decl.get("note"), str):
        decl = {k: (decl.get(k) if isinstance(decl.get(k), str) else None) for k in
                ("method_kind", "note", "declared_by_sub", "declared_by_email", "declared_at", "review_by", "detected_status_at_declaration")}
    else:
        decl = None
    req = data.get("require") if isinstance(data.get("require"), dict) else {}
    require = {"on": req.get("on") is True, "accept_declared": req.get("accept_declared") is not False, "via": req.get("via") if req.get("via") in ("settings", "cli") else None,
               "changed_by": req.get("changed_by") if isinstance(req.get("changed_by"), str) else None,
               "changed_at": req.get("changed_at") if isinstance(req.get("changed_at"), str) else None}
    acks = [{"sub": a.get("sub"), "status": a.get("status"), "at": a.get("at"), "where": a.get("where")}
            for a in (data.get("acknowledgements") or []) if isinstance(a, dict)][-ACK_KEEP:]
    return {"schema": 1, "declaration": decl, "require": require, "acknowledgements": acks,
            "installer_ack_at": data.get("installer_ack_at") if isinstance(data.get("installer_ack_at"), str) else None}


def default_paths(data_dir, db_path, logs_dir=None, env_file="/etc/opa-compliance-wizard.env", backups_dir=None):
    """The paths the status covers (archive, data folder, settings file: required; logs: shown)."""
    paths = {"archive": db_path, "data": data_dir}
    if env_file and os.path.exists(env_file):
        paths["settings"] = env_file
    if logs_dir:
        paths["logs"] = logs_dir
    if backups_dir:
        paths["backups"] = backups_dir      # 5.72.0: shown, not required (the backups are encrypted files)
    return paths


# -- the process's one instance ------------------------------------------------------------------------------------------------
_STATE = None


def install(state):
    global _STATE
    _STATE = state
    return state


def get():
    return _STATE


def blocked(operation, trigger="manual", actor_email=None, actor_sub=None):
    """The gate for the four operations the requirement stops. None (go ahead) when nothing is installed or the requirement is off."""
    state = _STATE
    if state is None:
        return None
    try:
        return state.blocked(operation, trigger, actor_email, actor_sub)
    except Exception:  # noqa: BLE001  (fails closed: an error in the gate never lets data in)
        return {"status": "Can't tell", "message": "Not started: this server requires encrypted storage. Storage is Can't tell, so OCW didn't %s. "
                "Nothing was read or stored. An administrator can fix the storage, declare platform encryption, or turn off the requirement in "
                "Settings > Storage." % OPERATION_VERBS.get(operation, operation)}


# ---------------------------------------------------------------------------------------------------------------- wording
_KIND_WORDS = {"archive": "the archive", "data": "the data folder", "settings": "the settings file", "logs": "the logs folder", "backups": "the backup folder"}


def _words(kinds):
    kinds = [_KIND_WORDS.get(k, k) for k in kinds]
    return kinds[0] if len(kinds) == 1 else ", ".join(kinds[:-1]) + " and " + kinds[-1]


def _sentence(text):
    text = (text or "").strip()
    return (text[:1].upper() + text[1:]).rstrip(".") + "." if text else ""


def reason_kind(reason):
    """A code for why OCW can't tell, for the screens to choose wording by (not English text): vm, network, container, unfinished, or None."""
    r = (reason or "").lower()
    if "virtual machine" in r:
        return "vm"
    if "network" in r:
        return "network"
    if "container" in r:
        return "container"
    if "could not finish" in r or "no fresh check" in r or "no check has finished" in r:
        return "unfinished"
    return None


def what_to_do_for(view, here=False):
    """The advice under a reading. `here` is the wording for the Settings > Storage page itself, where the form is on the page (the server picks it, so the
    wording lives in one place)."""
    where = "below" if here else "in Settings > Storage"
    status, reason = view["detected_status"], (view.get("reason") or "").lower()
    if status == "not_encrypted":
        return "Move the data to encrypted storage, or declare platform encryption %s." % where
    if status == "cant_tell":
        it = "declare it below" if here else "declare it in Settings > Storage"
        kind = reason_kind(reason)
        if kind == "vm":
            return "Check the host or provider. If it encrypts the disk, %s." % it
        if kind == "network":
            return "Check the storage server's encryption, then %s." % it
        if kind == "container":
            return "Check the host that runs the container. If it encrypts the disk, %s." % it
        if kind == "unfinished":
            return "Check now. If it keeps failing, send the diagnostics."
        return "If you know the platform encrypts this storage, %s." % it
    return None


def _path_sentence(p):
    """One required path that is not encrypted, in words that match what OCW found there."""
    where = _KIND_WORDS.get(p["kind"], p["kind"])
    on = " (%s)" % " on ".join(x for x in (p.get("fstype"), (p.get("chain") or [None])[-1] if len(p.get("chain") or []) > 1 else None) if x) if p.get("fstype") else ""
    if p["status"] == "not_encrypted":
        return "No encryption layer under %s%s." % (where, on)
    return "OCW can't tell for %s: %s." % (where, (p.get("reason") or "it could not examine it").rstrip("."))


def _failing_because(view):
    det = view.get("detected") or {}
    rest = [p for p in det.get("paths", []) if p.get("required") and p["status"] != "encrypted"]
    bare = [p["kind"] for p in rest if p["status"] == "not_encrypted"]
    if view["detected_status"] == "not_encrypted" and bare:
        return "%s %s not encrypted" % (_words(bare), "is" if len(bare) == 1 else "are")
    return "OCW can't tell whether the storage is encrypted"


def _mixed_todo(rest, here, where):
    """The advice for a Mixed reading. When some path is known to be unencrypted it is the move-or-encrypt advice; when every path that is not encrypted is one OCW
    could not examine, nothing is known to be wrong, so it is the per-reason advice (who to ask, then declare) with the move as the other branch."""
    settings = any(p["kind"] == "settings" for p in rest)
    if any(p["status"] == "not_encrypted" for p in rest):
        return ("The settings file holds the password that opens the stored credentials. Move the settings file to the encrypted disk, or encrypt its disk too." if settings
                else "Move the data to encrypted storage, or declare platform encryption %s." % where)
    first = next((p for p in rest if p["status"] == "cant_tell"), {})
    lead = "The settings file holds the password that opens the stored credentials. " if settings else ""
    other = "move the settings file to the encrypted disk." if settings else "move the data to encrypted storage."
    if reason_kind(first.get("reason")) == "network":
        it = "declare it below" if here else "declare it in Settings > Storage"
        return "%sCheck with whoever runs the storage server. If it encrypts the data, %s; if not, %s" % (lead, it, other)
    base = what_to_do_for({"detected_status": "cant_tell", "reason": first.get("reason")}, here)
    return "%s%s If it does not encrypt it, %s" % (lead, base, other)


def storage_reading(view, here=False):
    """(state, reading, what_to_do) for the Storage encryption item of System health. `here`: the advice worded for the Settings > Storage page."""
    where = "below" if here else "in Settings > Storage"
    eff, det = view["effective"], view.get("detected") or {}
    stale = ""
    if view.get("stale"):
        stale = " The last check could not finish (%s); this is the last definite result." % (view.get("stale_reason") or "no reason given")
    if eff == "checking":
        return "unknown", "Checking the storage.", None
    paths = det.get("paths") or []
    req = [p for p in paths if p.get("required")]
    if view["mixed"]:
        enc = [p["kind"] for p in req if p["status"] == "encrypted"]
        rest = [p for p in req if p["status"] != "encrypted"]
        return ("warning" if any(p["status"] == "not_encrypted" for p in rest) else "unknown"), "Mixed. %s %s encrypted. %s" % (_sentence(_words(enc))[:-1], "is" if len(enc) == 1 else "are", " ".join(_path_sentence(p) for p in rest)), \
            _mixed_todo(rest, here, where)
    decl = view["declaration"]
    if eff == "declared":
        base = "Declared encrypted by an administrator: \"%s\". " % decl["method_label"]
        if view["detected_status"] == "not_encrypted":
            base += "OCW found no encryption in this system."
        else:
            base += "OCW could not detect it (%s)." % ((view.get("reason") or "no reason given").rstrip("."))
        if decl["review"] == "due":
            return "warning", base + stale, "Declaration due for review. Confirm or remove it below." if here else "Declaration due for review. Confirm or remove it in Settings > Storage."
        if decl["review"] == "detection_changed":
            return "warning", base + stale, "OCW now finds no encryption under the archive (it could not tell before). Check the declaration."
        return "ok", base + stale, None
    if eff == "encrypted":
        where = _words([p["kind"] for p in req]) if req else "the archive"
        return "ok", "Encrypted: %s under %s.%s" % (view.get("method") or "encryption found", where, stale), None
    if eff == "not_encrypted":
        p = next((p for p in req if p["status"] == "not_encrypted"), None) or {}
        chain = " on ".join(x for x in (p.get("fstype"), (p.get("chain") or [None])[-1] if len(p.get("chain") or []) > 1 else None) if x)
        return "warning", "Not encrypted. No encryption was found under the archive%s.%s" % (" (%s)" % chain if chain else "", stale), what_to_do_for(view, here)
    # Can't tell is shown as Unknown, the existing neutral state; amber is kept for a risk OCW has found (a deliberate deviation from spec 6.3)
    return "unknown", "Can't tell. %s%s" % (_sentence(view.get("reason") or "OCW could not examine this storage"), stale), what_to_do_for(view, here)


def health_items(state):
    view = state.view()
    s, reading, todo = storage_reading(view)
    todo_here = storage_reading(view, here=True)[2]
    items = [{"key": "storage.encryption", "label": "Encryption", "state": s, "reading": reading, "what_to_do": todo, "what_to_do_here": todo_here}]
    req = view["require"]
    if state.policy().get("unreadable"):
        items.append({"key": "storage.policy", "label": "Storage settings file", "state": "critical",
                      "reading": "The storage settings file could not be read, so OCW is treating encrypted storage as required.",
                      "what_to_do": "Restore storage_policy.json from a backup, or run 'sudo ocw-updater storage require off' on the server: it keeps the unreadable file beside it and starts again from the defaults."})
    if req["on"]:
        if state.passes(view):
            how = "Storage shows as encrypted" if view["effective"] == "encrypted" else "Storage is declared encrypted and declarations are accepted"
            items.append({"key": "storage.requirement", "label": "Require encrypted storage", "state": "ok",
                          "reading": "On. %s, so syncs, scans, imports and evidence package builds run." % how, "what_to_do": None})
        else:
            if view["effective"] == "declared":
                why = "this setting does not accept a declaration and OCW does not detect encryption"
            else:
                why = _failing_because(view)
            items.append({"key": "storage.requirement", "label": "Require encrypted storage", "state": "warning",
                          "reading": "On. Syncs, scans, CSV imports and evidence package builds are stopped because %s." % why,
                          "what_to_do": "To start them again, fix the storage, declare platform encryption in Settings > Storage, or turn off Require encrypted storage.",
                          "what_to_do_here": "To start them again, fix the storage, declare platform encryption above, or untick Require encrypted storage."})
    return items


# ---------------------------------------------------------------------------------------------------------------- cover sheet
COVER_NOTE = ("This shows the state when the package was built, not over the whole period. Disk encryption protects stored data on a disk that "
              "is switched off, removed or copied; it does not protect data on a running system. This is a statement by the application, not "
              "something the checking program in this package checks.")


def _utc_text(iso):
    return (iso or "").replace("T", " ").replace("Z", "") + " UTC" if iso else "an unknown time"


def cover_sheet(state):
    """The cover sheet's "Storage of the archive" text and the manifest's additive `storage` object, from cached state (no probing).
    {"status": text, "source": text, "note": text, "manifest": dict}. Claims nothing beyond what the reading says."""
    view = state.view()
    det = view.get("detected") or {}
    eff, detected = view["effective"], view["detected_status"]
    when = _utc_text(view.get("last_checked"))
    via = {"app": "checked by the application account", "root": "checked by the root updater",
           "app+root": "checked by the application account and confirmed by the root updater"}.get(view.get("source") or "app", "checked by the application account")
    reason = _sentence(view.get("reason") or "OCW could not examine this storage")
    stale = (" The newest check could not finish, so this is the last definite reading (%s)." % when) if view.get("stale") else ""
    decl = view["declaration"]
    if eff == "encrypted":
        status = "Encrypted: %s" % (view.get("method") or "a named encryption layer")
        source = "Detected by OCW on %s from the operating system (%s).%s" % (when, via, stale)
    elif eff == "declared":
        status = "Declared encrypted by the platform (not detected)"
        why = "OCW found no encryption in this system." if detected == "not_encrypted" else "OCW could not detect encryption itself: %s" % reason
        source = "Declared by %s on %s, review due %s. Their note: \"%s\". %s" % (
            "an administrator (see the audit log)", (decl.get("declared_at") or "")[:10], decl.get("review_by") or "unknown", decl.get("note") or "", why)
    elif eff == "not_encrypted":
        status = "Not encrypted"
        source = "Detected by OCW on %s. No encryption was found under the archive.%s" % (when, stale)
    elif eff == "cant_tell":
        status = "Can't tell"
        source = "%s No administrator has recorded platform encryption.%s" % (reason, stale)
    else:
        status = "Can't tell"
        source = "OCW had no storage reading when this package was built. No administrator has recorded platform encryption."
    if view.get("mixed"):
        req = [p for p in det.get("paths", []) if p.get("required")]
        source += " Encrypted: %s. Not encrypted or not known: %s." % (_words([p["kind"] for p in req if p["status"] == "encrypted"]),
                                                                       _words([p["kind"] for p in req if p["status"] != "encrypted"]))
    manifest = {"status": eff if eff != "checking" else "cant_tell", "detected_status": detected if detected != "checking" else "cant_tell",
                "method": view.get("method"), "checked_at": view.get("last_checked"), "source": view.get("source"),
                "declared": bool(decl), "declared_at": (decl or {}).get("declared_at"), "review_by": (decl or {}).get("review_by")}
    return {"status": status, "source": source, "note": COVER_NOTE, "manifest": manifest}
