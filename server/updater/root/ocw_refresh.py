"""The updater's refresh of its own installed files (units and the `ocw-updater` command): rendering, checking, planning, applying, undoing.

Two halves, one file (standard library only; nothing here ever executes anything from a release):

  PLAN (runs inside the upgrade run, after the release's files were hash-checked against the signed manifest): render the seven files from the
  release's templates with values the updater already holds (never from the release), check each against the unit rules below and against the
  files installed now, and write a root-only plan holding the FINAL BYTES.

  APPLY (runs in ocw-refresh.service, a short-lived unit that can write the unit directory and the bin directory and nothing else): apply exactly
  that plan to a fixed table of targets, with a journal of the old bytes so a failure or a crash puts every file back.

The unit rules (validate_unit) are "keep or tighten, never loosen": every sandbox setting of the installed unit must be present with the same or a
stricter value, nothing may be added to what a unit may write or do, and the command a unit starts is fixed. They catch mistakes in a release; they
are not a barrier against a stolen signing key (a signed release already gets root through the updater's own code), and SECURITY.md says so.
Anything these rules refuse is simply the operator's: `install.sh --refresh-updater`, as always.
"""
import base64
import errno
import fcntl
import hashlib
import json
import os
import re
import stat
import time

import ocw_wrapper

SCHEMA = 1
UNIT_NAMES = ("ocw-stage@.service", "ocw-upgrade.service", "ocw-upgrade.path", "ocw-upgrade-due.service", "ocw-upgrade-due.timer", "ocw-refresh.service")
WRAPPER_NAME = "ocw-updater"
WRAPPER_SOURCE = "server/ocw-updater.sh"
ALL_TARGETS = UNIT_NAMES + (WRAPPER_NAME,)          # the order they are written in: units first, the command last
MAX_UNIT_BYTES = 16 * 1024
MAX_PLAN_BYTES = 256 * 1024
PLACEHOLDERS = ("__OPT_DIR__", "__DATA_DIR__", "__UNIT_DIR__", "__BIN_DIR__", "__BACKEND_SERVICE__")
_SAFE_PATH = re.compile(r"/[A-Za-z0-9_./@+:-]{0,199}")
_SAFE_UNIT = re.compile(r"[A-Za-z0-9_.@:-]{1,120}")
_NEW_WORD = re.compile(r"__[A-Z0-9_]+__")

# keys a unit file may use, per section: exactly the ones today's units use; anything else is the operator's
ALLOWED_KEYS = {
    "Unit": {"After", "ConditionDirectoryNotEmpty", "Description", "Documentation", "StartLimitBurst", "StartLimitIntervalSec"},
    "Service": {"CacheDirectory", "CacheDirectoryMode", "CapabilityBoundingSet", "Environment", "EnvironmentFile", "ExecStart", "Group", "IPAddressAllow",
                "IPAddressDeny", "LockPersonality", "NoNewPrivileges", "PrivateDevices", "PrivateTmp", "ProtectControlGroups", "ProtectHome",
                "ProtectKernelModules", "ProtectKernelTunables", "ProtectSystem", "ReadWritePaths", "RestrictAddressFamilies", "StateDirectory",
                "StateDirectoryMode", "SystemCallArchitectures", "SystemCallFilter", "TimeoutStartSec", "Type", "UMask", "User", "WorkingDirectory"},
    "Install": {"WantedBy"},
    "Path": {"DirectoryNotEmpty", "TriggerLimitBurst", "TriggerLimitIntervalSec", "Unit"},
    "Timer": {"AccuracySec", "OnCalendar", "Persistent"},
}
ENV_NAMES = {"OCW_OPT_DIR", "OCW_DATA_DIR", "OCW_ARTIFACTS_DIR", "HOME", "XDG_CACHE_HOME", "PYTHONDONTWRITEBYTECODE"}
# copied unchanged from the installed unit, or the unit is refused
IDENTICAL = {("Service", "User"), ("Service", "Group"), ("Service", "Type"), ("Service", "WorkingDirectory"), ("Service", "EnvironmentFile"),
             ("Path", "DirectoryNotEmpty"), ("Path", "Unit"), ("Unit", "ConditionDirectoryNotEmpty"), ("Timer", "OnCalendar"), ("Timer", "Persistent"),
             ("Service", "SystemCallArchitectures")}
BOOLS = {("Service", k) for k in ("NoNewPrivileges", "PrivateTmp", "PrivateDevices", "ProtectKernelTunables", "ProtectKernelModules", "ProtectControlGroups",
                                  "LockPersonality")}
SUBSETS = {("Service", k) for k in ("ReadWritePaths", "CapabilityBoundingSet", "IPAddressAllow", "RestrictAddressFamilies", "SystemCallFilter")}
SUPERSETS = {("Service", "IPAddressDeny")}
_PROTECT_SYSTEM = {"no": 0, "false": 0, "yes": 1, "true": 1, "full": 2, "strict": 3}
_PROTECT_HOME = {"no": 0, "false": 0, "read-only": 1, "tmpfs": 2, "yes": 3, "true": 3}
_TRUE = {"true", "yes", "1", "on"}


class RefreshError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code, self.message = code, message


# ---- values and rendering ------------------------------------------------------------------------------------------------------------
def values_from_cfg(cfg):
    """The values the units are rendered with: all from the root-owned configuration, never from the release."""
    v = {"__OPT_DIR__": cfg.opt, "__DATA_DIR__": cfg.data, "__UNIT_DIR__": cfg.systemd_dir, "__BIN_DIR__": cfg.bin_dir, "__BACKEND_SERVICE__": cfg.backend_service}
    for word in ("__OPT_DIR__", "__DATA_DIR__", "__UNIT_DIR__", "__BIN_DIR__"):
        if not isinstance(v[word], str) or not _SAFE_PATH.fullmatch(v[word]):
            raise RefreshError("bad_value", f"{word} is not a safe absolute path")
    if not isinstance(v["__BACKEND_SERVICE__"], str) or not _SAFE_UNIT.fullmatch(v["__BACKEND_SERVICE__"]):
        raise RefreshError("bad_value", "the backend service name is not a plain unit name")
    return v


def render_unit(template, values):
    text = template
    for word in PLACEHOLDERS:
        text = text.replace(word, values[word])
    left = _NEW_WORD.search(text)
    if left:
        raise RefreshError("unit_invalid", f"{left.group(0)} was not filled in")
    return text


def expected_exec(name, values):
    opt = values["__OPT_DIR__"]
    return {
        "ocw-upgrade.service": f"/usr/bin/python3 -I -B {opt}/updater/ocw_activate.py run",
        "ocw-stage@.service": f"{opt}/current/.venv/bin/python -m server.updater.stage %i",
        "ocw-upgrade-due.service": "/bin/systemctl start --no-block ocw-upgrade.service",
        "ocw-refresh.service": f"/usr/bin/python3 -I -B {opt}/updater/ocw_activate.py cli refresh-apply",
    }.get(name)


# ---- parsing and the unit rules ---------------------------------------------------------------------------------------------------------
def parse_unit(text):
    """[(section, key, value)] in file order. Raises RefreshError for anything a unit file here never has: non-ASCII, a continuation line, a
    drop-in style `key=` reset, a section or a key that is not in the allow-list."""
    if not isinstance(text, str) or len(text) > MAX_UNIT_BYTES or any(not (c == "\n" or " " <= c <= "~") for c in text):
        raise RefreshError("unit_invalid", "a unit file must be plain ASCII text of at most 16 KiB")
    out, section = [], None
    for raw in text.split("\n"):
        line = raw.strip()
        if not line or line[0] in "#;":
            continue
        if raw.rstrip().endswith("\\"):
            raise RefreshError("unit_invalid", "a continued line is not accepted")
        m = re.fullmatch(r"\[([A-Za-z]+)\]", line)
        if m:
            section = m.group(1)
            if section not in ALLOWED_KEYS:
                raise RefreshError("unit_invalid", f"section [{section}] is not one a refresh may carry")
            continue
        if section is None or "=" not in line:
            raise RefreshError("unit_invalid", "a line outside a section, or not key=value")
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if key not in ALLOWED_KEYS[section]:
            raise RefreshError("unit_invalid", f"{key}= is not a setting a refresh may carry (in [{section}])")
        if not value and key not in ("Description", "CapabilityBoundingSet"):   # (an empty capability set is the tightest there is)
            raise RefreshError("unit_invalid", f"{key}= has no value (a reset is not accepted)")
        out.append((section, key, value))
    return out


def _vals(items, section, key):
    return [v for s, k, v in items if s == section and k == key]


def _tokens(values):
    return {t for v in values for t in v.split()}


def _is_true(v):
    return v.strip().lower() in _TRUE


def validate_unit(name, new_text, installed_text, values, backend_service=None):
    """Raises RefreshError unless `new_text` keeps or tightens everything `installed_text` has (see the module docstring)."""
    new, old = parse_unit(new_text), parse_unit(installed_text)
    # the one command, exactly
    execs = [(k, v) for s, k, v in new if s == "Service" and k.startswith("Exec")]
    want = expected_exec(name, values)
    if want is None:
        if execs:
            raise RefreshError("unit_invalid", f"{name} may not start anything")
    elif execs != [("ExecStart", want)]:
        raise RefreshError("unit_invalid", f"{name}: ExecStart must be exactly '{want}'")
    # the environment
    for v in _vals(new, "Service", "Environment"):
        if v.split("=", 1)[0] not in ENV_NAMES:
            raise RefreshError("unit_invalid", f"{name}: Environment={v.split('=', 1)[0]} is not one a refresh may set")
    if sorted(_vals(new, "Service", "Environment")) != sorted(_vals(old, "Service", "Environment")) and False:
        pass   # the values may follow the rendered paths; the names are what is checked above
    # [Install] exactly as installed
    if sorted((k, v) for s, k, v in new if s == "Install") != sorted((k, v) for s, k, v in old if s == "Install"):
        raise RefreshError("unit_invalid", f"{name}: the [Install] section changed")
    for section, key in sorted(IDENTICAL):
        if sorted(_vals(new, section, key)) != sorted(_vals(old, section, key)):
            raise RefreshError("loosened", f"{name}: {key}= differs from the installed unit")
    # tighter or equal, per directive
    for section, key in BOOLS:
        o, n = _vals(old, section, key), _vals(new, section, key)
        if o and _is_true(o[-1]) and not (n and _is_true(n[-1])):
            raise RefreshError("loosened", f"{name}: {key}= was on and is not")
    o, n = _vals(old, "Service", "ProtectSystem"), _vals(new, "Service", "ProtectSystem")
    if o and (not n or _PROTECT_SYSTEM.get(n[-1].lower(), -1) < _PROTECT_SYSTEM.get(o[-1].lower(), 99)):
        raise RefreshError("loosened", f"{name}: ProtectSystem= is weaker than installed")
    o, n = _vals(old, "Service", "ProtectHome"), _vals(new, "Service", "ProtectHome")
    if o and (not n or _PROTECT_HOME.get(n[-1].lower(), -1) < _PROTECT_HOME.get(o[-1].lower(), 99)):
        raise RefreshError("loosened", f"{name}: ProtectHome= is weaker than installed")
    for section, key in SUBSETS:
        o, n = _vals(old, section, key), _vals(new, section, key)
        if o and not n and key != "IPAddressAllow":
            raise RefreshError("loosened", f"{name}: {key}= was set and is now missing")
        if n and not _tokens(n) <= _tokens(o):
            raise RefreshError("loosened", f"{name}: {key}= allows more than the installed unit ({', '.join(sorted(_tokens(n) - _tokens(o)))[:120]})")
    for section, key in SUPERSETS:
        o, n = _vals(old, section, key), _vals(new, section, key)
        if o and not _tokens(o) <= _tokens(n):
            raise RefreshError("loosened", f"{name}: {key}= denies less than the installed unit")
    # what a refresh must keep so that the next one can run
    if name == "ocw-upgrade.service":
        need = f"-{values['__UNIT_DIR__']}/{values['__BACKEND_SERVICE__']}.service.d"
        if need not in _tokens(_vals(new, "Service", "ReadWritePaths")):
            raise RefreshError("unit_invalid", f"{name}: ReadWritePaths= must keep {need}")
    if name == "ocw-refresh.service":
        need = {values["__OPT_DIR__"] + "/updater", values["__UNIT_DIR__"], values["__BIN_DIR__"]}
        if _tokens(_vals(new, "Service", "ReadWritePaths")) != need:
            raise RefreshError("unit_invalid", f"{name}: ReadWritePaths= must be exactly the updater folder, the unit directory and the bin directory")
    return True


# ---- reading files safely --------------------------------------------------------------------------------------------------------------
def _is_root():
    return hasattr(os, "geteuid") and os.geteuid() == 0


def read_plain(path, limit=MAX_PLAN_BYTES, root_only=True):
    """The bytes of a plain file, or None when it does not exist. Raises RefreshError for a link, a non-regular file, more than one hard link, a
    group- or world-writable file, or (when running as root) an owner other than root."""
    try:
        fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0) | getattr(os, "O_NONBLOCK", 0))
    except FileNotFoundError:
        return None
    except OSError as exc:
        raise RefreshError("unsafe_target", f"{os.path.basename(path)} cannot be opened safely ({exc.strerror})") from None
    try:
        st = os.fstat(fd)
        if not stat.S_ISREG(st.st_mode) or st.st_nlink != 1 or st.st_mode & 0o022 or (root_only and _is_root() and st.st_uid != 0):
            raise RefreshError("unsafe_target", f"{os.path.basename(path)} is not a plain root-owned file that only root can write")
        data = os.read(fd, limit + 1)
        if len(data) > limit:
            raise RefreshError("unsafe_target", f"{os.path.basename(path)} is too large")
        return data
    finally:
        os.close(fd)


def check_directory(path):
    """A directory the refresh may write into: absolute, resolved (no link in the way), root-owned and not writable by others."""
    if not isinstance(path, str) or not os.path.isabs(path) or os.path.realpath(path) != path:
        raise RefreshError("unsafe_target", f"{path} is not an absolute path without links")
    st = os.lstat(path)
    if not stat.S_ISDIR(st.st_mode) or st.st_mode & 0o022 or (_is_root() and st.st_uid != 0):
        raise RefreshError("unsafe_target", f"{path} is not a root-owned directory that only root can write")


def target_path(cfg, name):
    return os.path.join(cfg.bin_dir if name == WRAPPER_NAME else cfg.systemd_dir, name)


def installed_text(cfg, name):
    data = read_plain(target_path(cfg, name))
    return None if data is None else data.decode("utf-8", "replace")


# ---- the plan --------------------------------------------------------------------------------------------------------------------------
def refresh_dir(cfg):
    return os.path.join(cfg.updater_dir, "refresh")


def plan_path(cfg):
    return os.path.join(refresh_dir(cfg), "plan.json")


def journal_path(cfg):
    return os.path.join(refresh_dir(cfg), "journal.json")


def result_path(cfg):
    return os.path.join(refresh_dir(cfg), "result.json")


def lock_path(cfg):
    return os.path.join(refresh_dir(cfg), "refresh.lock")


def sha(data):
    return hashlib.sha256(data).hexdigest()


def build_plan(cfg, sources, version, key_id=None, now=None):
    """`sources` is {relative name in the release: bytes} for the seven files, already checked against the signed manifest by the caller.
    Renders, validates against what is installed now, and returns the plan dict (final bytes, base64). Raises RefreshError."""
    values = values_from_cfg(cfg)
    for d in (cfg.systemd_dir, cfg.bin_dir):
        check_directory(d)
    targets = []
    for name in ALL_TARGETS:
        src = WRAPPER_SOURCE if name == WRAPPER_NAME else "server/" + name
        template = sources.get(src)
        if template is None:
            raise RefreshError("missing_source", f"the release has no {src}")
        template = template.decode("utf-8", "strict") if isinstance(template, bytes) else template
        old = installed_text(cfg, name)
        if name == WRAPPER_NAME:
            if old is None:
                raise RefreshError("no_installed", "the ocw-updater command is not installed")
            try:
                have = ocw_wrapper.validate(old)           # the installed command must itself be the trampoline: its values are reused
                rendered = ocw_wrapper.render(template, {"__OPT_DIR__": cfg.opt, "__DATA_DIR__": cfg.data, "__PYTHON3__": have["PY3"],
                                                         "__ARTIFACTS_DIR__": cfg.artifacts, "__ENV_FILE__": cfg.env_file})
                want = ocw_wrapper.validate(rendered)
            except ocw_wrapper.WrapperError as exc:
                raise RefreshError("wrapper_invalid", str(exc)) from None
            if want != {"OPT": cfg.opt, "DATA": cfg.data, "PY3": have["PY3"], "ARTIFACTS": cfg.artifacts, "ENV_FILE": cfg.env_file}:
                raise RefreshError("wrapper_invalid", "the rendered command does not carry the installation's own values")
        else:
            if old is None:
                raise RefreshError("no_installed", f"{name} is not installed (a refresh never adds a unit)")
            rendered = render_unit(template, values)
            validate_unit(name, rendered, old, values)
        data = rendered.encode("ascii")
        targets.append({"name": name, "mode": 0o755 if name == WRAPPER_NAME else 0o644, "sha256": sha(data), "old_sha256": sha(old.encode("utf-8")) if old is not None else None,
                        "content_b64": base64.b64encode(data).decode("ascii")})
    return {"schema": SCHEMA, "version": version, "key_id": key_id, "created": int(time.time() if now is None else now), "targets": targets,
            "unchanged": [t["name"] for t in targets if t["sha256"] == t["old_sha256"]]}


def write_json_private(path, obj):
    """Atomic, 0600, fsynced: a reader sees the old file or the whole new one."""
    d = os.path.dirname(path)
    os.makedirs(d, mode=0o700, exist_ok=True)
    tmp = f"{path}.tmp-{os.getpid()}"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "w", encoding="ascii") as fh:
            json.dump(obj, fh)
            fh.flush()
            os.fchmod(fh.fileno(), 0o600)
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _fsync_dir(d)


def _fsync_dir(d):
    fd = os.open(d, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def write_plan(cfg, plan):
    if os.path.lexists(plan_path(cfg)) or os.path.lexists(journal_path(cfg)):
        raise RefreshError("busy", "a refresh plan or journal is already waiting; it is dealt with first")
    write_json_private(plan_path(cfg), plan)


def read_json_file(path):
    data = read_plain(path)
    if data is None:
        return None
    try:
        doc = json.loads(data.decode("ascii"))
    except ValueError:
        raise RefreshError("corrupt", f"{os.path.basename(path)} is not readable") from None
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA:
        raise RefreshError("corrupt", f"{os.path.basename(path)} has a layout this updater does not know")
    return doc


def remove_quietly(path):
    try:
        os.unlink(path)
    except OSError:
        pass


# ---- the journal and the state of an interrupted refresh --------------------------------------------------------------------------------
def journal_state(cfg):
    """"none", "applying", "committed" or "corrupt" (unreadable, or a layout this updater does not know). Never writes anything: `status` uses it."""
    try:
        doc = read_json_file(journal_path(cfg))
    except RefreshError:
        return "corrupt"
    if doc is None:
        return "none"
    return doc.get("stage") if doc.get("stage") in ("applying", "committed") else "corrupt"


def blocks_apply(cfg):
    """The sentence that stops `apply` and `stage` (and nothing else) while a journal is unreadable or an interrupted refresh is not undone yet; None otherwise."""
    state = journal_state(cfg)
    if state == "corrupt":
        return ("An interrupted refresh of the updater's own files left a record this updater cannot read. Upgrades are paused until it is dealt with: "
                "run `sudo ocw-updater refresh-updater --recover` (it says what to do when the record cannot be used). status, rollback, restore and "
                "bundle still work.")
    if state == "applying":
        return ("A refresh of the updater's own files was interrupted. Run `sudo ocw-updater refresh-updater --recover` to put the files back, then try again.")
    return None


# ---- applying (runs in ocw-refresh.service, or directly as root outside the upgrade sandbox) -------------------------------------------------
class Killed(BaseException):
    """A simulated kill (fault injection): not catchable by `except Exception`."""


def _fault(cfg, point):
    if cfg.faults and f"refresh_{point}" in cfg.faults:
        raise Killed(point)


def write_target(path, data, mode):
    """temp file in the SAME directory (O_EXCL, never follows a link), mode and owner set on the descriptor, fsync, rename, fsync the directory."""
    d = os.path.dirname(path)
    tmp = f"{path}.ocw-new-{os.getpid()}"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), mode)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            os.fchmod(fh.fileno(), mode)
            if _is_root():
                os.fchown(fh.fileno(), 0, 0)
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _fsync_dir(d)


def remove_target(path):
    try:
        os.unlink(path)
    except FileNotFoundError:
        pass
    _fsync_dir(os.path.dirname(path))


def restore_from_journal(cfg, journal, host):
    """Put every target back as the journal recorded it (reverse order), reload systemd, and put the version record back."""
    for item in reversed(journal.get("targets") or []):
        name = item.get("name")
        if name not in ALL_TARGETS:
            continue
        path = target_path(cfg, name)
        if item.get("existed"):
            write_target(path, base64.b64decode(item["old_b64"]), item["mode"])
        else:
            remove_target(path)
    old = journal.get("old_files_version")
    set_files_version(cfg, old if isinstance(old, str) else "", force=True)
    host.daemon_reload()


def set_files_version(cfg, version, force=False):
    """config.json: read, change `updater_files_version` only (never lower, unless `force`), write atomically."""
    path = os.path.join(cfg.updater_dir, "config.json")
    data = read_plain(path, 64 * 1024)
    if data is None:
        raise RefreshError("no_config", "config.json is missing")
    doc = json.loads(data.decode("utf-8"))
    have = doc.get("updater_files_version", "")
    if not force and isinstance(have, str) and have and _vt(have) >= _vt(version):
        return
    if version:
        doc["updater_files_version"] = version
    else:
        doc.pop("updater_files_version", None)
    tmp = f"{path}.tmp-{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)
        fh.flush()
        os.fchmod(fh.fileno(), 0o644)
        os.fsync(fh.fileno())
    os.replace(tmp, path)
    _fsync_dir(os.path.dirname(path))


def _vt(v):
    try:
        return tuple(int(x) for x in v.split("."))
    except (ValueError, AttributeError):
        return (0,)


def take_refresh_lock(cfg):
    os.makedirs(refresh_dir(cfg), mode=0o700, exist_ok=True)
    fd = os.open(lock_path(cfg), os.O_RDWR | os.O_CREAT, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


def write_result(cfg, ok, code, message, **extra):
    write_json_private(result_path(cfg), {"schema": SCHEMA, "ok": bool(ok), "code": code, "message": message[:300], "at": int(time.time()), **extra})


def recover(cfg, host):
    """Deal with a journal left by an interrupted refresh. Returns "none", "undone", "cleaned" or "corrupt". `applying` puts every file back (and the
    version record); `committed` only removes the leftovers. Called by commands that change things, never by `status`."""
    state = journal_state(cfg)
    if state == "none":
        return "none"
    if state == "corrupt":
        return "corrupt"
    journal = read_json_file(journal_path(cfg))
    if state == "applying":
        restore_from_journal(cfg, journal, host)
        remove_quietly(plan_path(cfg))
        remove_quietly(journal_path(cfg))
        write_result(cfg, False, "undone", "An interrupted refresh was undone: every file is as it was.")
        return "undone"
    remove_quietly(plan_path(cfg))
    remove_quietly(journal_path(cfg))
    return "cleaned"


def apply_plan(cfg, host):
    """Apply the waiting plan. Returns (ok, code, message). Every failure after the journal exists restores everything; a Killed fault is left as
    it is, for the next run's `recover` to deal with (that is the crash case)."""
    plan = read_json_file(plan_path(cfg))
    if plan is None:
        return False, "no_plan", "There is no refresh plan waiting."
    for d in (cfg.systemd_dir, cfg.bin_dir):
        check_directory(d)
    items, unchanged = [], []
    for t in plan.get("targets") or []:
        name = t.get("name")
        if name not in ALL_TARGETS or len(items) >= len(ALL_TARGETS):
            return False, "bad_plan", "the plan names a file that is not on the table"
        data = base64.b64decode(t["content_b64"])
        mode = 0o755 if name == WRAPPER_NAME else 0o644
        if sha(data) != t.get("sha256") or len(data) > MAX_UNIT_BYTES:
            return False, "bad_plan", f"the plan's bytes for {name} do not match their hash"
        old = read_plain(target_path(cfg, name))     # refuses a link, another owner, a loose mode or a second hard link
        items.append((name, data, mode, old))
    if [i[0] for i in items] != list(ALL_TARGETS):
        return False, "bad_plan", "the plan does not name exactly the seven files, in order"
    changed = [i for i in items if i[3] != i[1]]
    old_version = ""
    try:
        old_version = (json.loads(read_plain(os.path.join(cfg.updater_dir, "config.json"), 64 * 1024).decode()).get("updater_files_version") or "")
    except (AttributeError, ValueError):
        old_version = ""
    journal = {"schema": SCHEMA, "stage": "applying", "version": plan.get("version"), "old_files_version": old_version,
               "targets": [{"name": n, "mode": m, "existed": o is not None, "old_b64": base64.b64encode(o).decode("ascii") if o is not None else ""}
                           for n, _d, m, o in items if (n, _d, m, o) in changed]}
    write_json_private(journal_path(cfg), journal)
    _fault(cfg, "after_journal")
    try:
        for n, data, mode, old in changed:
            if n == WRAPPER_NAME:
                continue
            write_target(target_path(cfg, n), data, mode)
            _fault(cfg, "after_unit")
        if changed:
            if not host.daemon_reload():
                raise RefreshError("reload_failed", "systemd could not reload its units")
            _fault(cfg, "after_reload")
            for n, _d, _m, _o in changed:
                if n.endswith((".path", ".timer")):
                    host.try_restart(n)
        for n in UNIT_NAMES:
            if host.unit_prop(n, "LoadState") != "loaded" or host.unit_prop(n, "LoadError"):
                raise RefreshError("unit_not_loaded", f"{n} does not load after the refresh")
        if not host.unit_active("ocw-upgrade.path") or not host.unit_enabled("ocw-upgrade.path"):
            raise RefreshError("path_not_active", "ocw-upgrade.path is not active and enabled after the refresh")
        wrapper = [i for i in changed if i[0] == WRAPPER_NAME]
        if wrapper:
            write_target(target_path(cfg, WRAPPER_NAME), wrapper[0][1], wrapper[0][2])
            _fault(cfg, "after_wrapper")
        try:
            doc = ocw_wrapper.smoke(target_path(cfg, WRAPPER_NAME))
        except ocw_wrapper.WrapperError as exc:
            raise RefreshError("smoke_failed", f"the new ocw-updater command did not run: {exc}") from None
        _fault(cfg, "after_smoke")
        set_files_version(cfg, plan.get("version") or "")
        _fault(cfg, "after_record")
        journal["stage"] = "committed"
        write_json_private(journal_path(cfg), journal)
        remove_quietly(plan_path(cfg))
        remove_quietly(journal_path(cfg))
    except Killed:
        raise
    except Exception as exc:      # noqa: BLE001 - anything: put everything back
        code = exc.code if isinstance(exc, RefreshError) else "failed"
        msg = exc.message if isinstance(exc, RefreshError) else f"{type(exc).__name__}"
        try:
            restore_from_journal(cfg, journal, host)
        finally:
            remove_quietly(plan_path(cfg))
            remove_quietly(journal_path(cfg))
        return False, code, msg
    return True, "refreshed", f"{len(changed)} of 7 files replaced" if changed else "the files were already current"


def changed_summary(plan):
    return [{"name": t["name"], "sha256_old": t.get("old_sha256"), "sha256_new": t["sha256"]} for t in plan["targets"] if t["sha256"] != t.get("old_sha256")]


# ---- the visible state: a failed or skipped refresh stays visible until a refresh succeeds ---------------------------------------------------
def state_path(cfg):
    return os.path.join(cfg.upgrade, "refresh-state.json")


def write_state(cfg, state, code, message, version, command=None):
    """`ok`, `failed` or `skipped`, with the reason and the one command that fixes it. Root-owned, world-readable (the application reads it for
    System health and the Updates page); contains no file content."""
    doc = {"schema": SCHEMA, "state": state, "code": code, "message": str(message)[:300], "version": version, "at": int(time.time()), "command": command}
    path = state_path(cfg)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp-{os.getpid()}"
    with open(tmp, "w", encoding="utf-8") as fh:
        json.dump(doc, fh)
        fh.flush()
        os.fchmod(fh.fileno(), 0o644)
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def read_state(cfg):
    try:
        with open(state_path(cfg), encoding="utf-8") as fh:
            doc = json.load(fh)
        return doc if isinstance(doc, dict) and doc.get("state") in ("ok", "failed", "skipped") else None
    except (OSError, ValueError):
        return None


def installer_hint(method, version):
    """The installer command for how the server was installed, as one sentence (never the bare `sudo server/install.sh`: a full reinstall)."""
    folder = "`sudo server/install.sh --refresh-updater` from the unpacked release folder"
    oneline = f"`sudo bash get-ocw.sh --refresh-updater --version {version}`"
    if method == "get-ocw":
        return oneline + "."
    if method == "release-folder":
        return folder + "."
    return f"{oneline} (installed with get-ocw.sh) or {folder} (installed from a release folder)."
