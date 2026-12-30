"""The updater's refresh of its own installed files (units and the `ocw-updater` command): rendering, checking, planning, applying, undoing.

Two halves, one file (standard library only; nothing here ever executes anything from a release):

  PLAN (runs inside the upgrade run, after the release's files were hash-checked against the signed manifest): render the seven files from the
  release's templates with values the updater already holds (never from the release), check each against the unit rules below and against the
  files installed now, and write a root-only plan holding the FINAL BYTES.

  APPLY (runs in ocw-refresh.service, a short-lived unit that can write the unit directory and the bin directory and nothing else): apply exactly
  that plan to a fixed table of targets, with a journal of the old bytes so a failure or a crash puts every file back.

The unit rules (validate_unit) are "keep or tighten, never loosen" for what a unit can write, reach, hold or run as: every sandbox setting of the
installed unit must be present with the same or a stricter value, nothing can be added to the paths, capabilities, address families or environment of a
unit, the account and folders it uses stay identical, and the command a unit starts is fixed. They do NOT judge other settings (Description, After,
timeouts, start limits, trigger intervals): those are listed in NOT_JUDGED. They catch mistakes in a release; they are not a barrier against a stolen
signing key (a signed release already gets root through the updater's own code), and SECURITY.md says so.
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
import sys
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
                "StateDirectoryMode", "SystemCallArchitectures", "SystemCallFilter", "TimeoutStartSec", "Type", "UMask", "User", "WorkingDirectory",
                # on-only hardening switches a later release may add (never turn off)
                "RestrictSUIDSGID", "RestrictNamespaces", "RestrictRealtime", "ProtectKernelLogs", "ProtectClock", "ProtectHostname", "MemoryDenyWriteExecute"},
    "Install": {"WantedBy"},
    "Path": {"DirectoryNotEmpty", "TriggerLimitBurst", "TriggerLimitIntervalSec", "Unit"},
    "Timer": {"AccuracySec", "OnCalendar", "Persistent"},
}
ENV_NAMES = {"OCW_OPT_DIR", "OCW_DATA_DIR", "OCW_ARTIFACTS_DIR", "HOME", "XDG_CACHE_HOME", "PYTHONDONTWRITEBYTECODE"}
# copied unchanged from the installed unit, or the unit is refused
IDENTICAL = {("Service", "User"), ("Service", "Group"), ("Service", "Type"), ("Service", "WorkingDirectory"), ("Service", "EnvironmentFile"),
             ("Path", "DirectoryNotEmpty"), ("Path", "Unit"), ("Unit", "ConditionDirectoryNotEmpty"), ("Timer", "OnCalendar"), ("Timer", "Persistent"),
             ("Service", "SystemCallArchitectures"),
             # folders systemd creates and hands to the unit's account, and the mode files are created with
             ("Service", "StateDirectory"), ("Service", "StateDirectoryMode"), ("Service", "CacheDirectory"), ("Service", "CacheDirectoryMode"), ("Service", "UMask")}
ON_ONLY = {("Service", k) for k in ("RestrictSUIDSGID", "RestrictNamespaces", "RestrictRealtime", "ProtectKernelLogs", "ProtectClock", "ProtectHostname",
                                    "MemoryDenyWriteExecute")}
# settings the rules do not judge (said so in SECURITY.md): wording, ordering, timing
NOT_JUDGED = {("Unit", "After"), ("Unit", "Description"), ("Unit", "Documentation"), ("Unit", "StartLimitBurst"), ("Unit", "StartLimitIntervalSec"),
              ("Service", "TimeoutStartSec"), ("Path", "TriggerLimitBurst"), ("Path", "TriggerLimitIntervalSec"), ("Timer", "AccuracySec")}
BOOLS = {("Service", k) for k in ("NoNewPrivileges", "PrivateTmp", "PrivateDevices", "ProtectKernelTunables", "ProtectKernelModules", "ProtectControlGroups",
                                  "LockPersonality")}
SUBSETS = {("Service", k) for k in ("ReadWritePaths", "CapabilityBoundingSet", "IPAddressAllow", "RestrictAddressFamilies", "SystemCallFilter")}
RESTRICTIONS = {("Service", k) for k in ("CapabilityBoundingSet", "RestrictAddressFamilies", "SystemCallFilter")}   # adding one where there was none only tightens
SUPERSETS = {("Service", "IPAddressDeny")}
# every key a refresh may carry has a rule: the command and the environment (below), [Install] (below), or one of these tables
RULED = (IDENTICAL | ON_ONLY | BOOLS | SUBSETS | SUPERSETS | NOT_JUDGED | {("Service", "ExecStart"), ("Service", "Environment"), ("Service", "ProtectSystem"),
                                                                         ("Service", "ProtectHome"), ("Install", "WantedBy")})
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
                raise RefreshError("unit_invalid", f"section [{section}] is not one a refresh can carry")
            continue
        if section is None or "=" not in line:
            raise RefreshError("unit_invalid", "a line outside a section, or not key=value")
        key, value = line.split("=", 1)
        key, value = key.strip(), value.strip()
        if key not in ALLOWED_KEYS[section]:
            raise RefreshError("unit_invalid", f"{key}= is not a setting a refresh can carry (in [{section}])")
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


def _env_assignments(items):
    """{"NAME=value", ...} from every Environment= line; a quote or a missing `=` is refused (nothing here uses either)."""
    out = set()
    for v in _vals(items, "Service", "Environment"):
        for word in v.split():
            if "=" not in word or '"' in word or "'" in word or "\\" in word:
                raise RefreshError("unit_invalid", "an Environment= line is not plain NAME=value words")
            out.add(word)
    return out


def validate_unit(name, new_text, installed_text, values, backend_service=None):
    """Raises RefreshError unless `new_text` keeps or tightens everything `installed_text` has (see the module docstring)."""
    new, old = parse_unit(new_text), parse_unit(installed_text)
    # the one command, exactly
    execs = [(k, v) for s, k, v in new if s == "Service" and k.startswith("Exec")]
    want = expected_exec(name, values)
    if want is None:
        if execs:
            raise RefreshError("unit_invalid", f"{name} is not allowed to start anything")
    elif execs != [("ExecStart", want)]:
        raise RefreshError("unit_invalid", f"{name}: ExecStart must be exactly '{want}'")
    # the environment: exactly the installed assignments (every word of every line, not only the first), from the allowed names, and the paths the
    # updater's own configuration gives
    new_env, old_env = _env_assignments(new), _env_assignments(old)
    for word in new_env:
        if word.split("=", 1)[0] not in ENV_NAMES:
            raise RefreshError("unit_invalid", f"{name}: Environment={word.split('=', 1)[0]} is not one a refresh can set")
    if new_env != old_env:
        raise RefreshError("loosened", f"{name}: the Environment= settings differ from the installed unit")
    pinned = {"OCW_OPT_DIR": values["__OPT_DIR__"], "OCW_DATA_DIR": values["__DATA_DIR__"]}
    for word in new_env:
        k, _, v = word.partition("=")
        if k in pinned and v != pinned[k]:
            raise RefreshError("loosened", f"{name}: {k}= does not point at this installation's own folder")
    # [Install] exactly as installed
    if sorted((k, v) for s, k, v in new if s == "Install") != sorted((k, v) for s, k, v in old if s == "Install"):
        raise RefreshError("unit_invalid", f"{name}: the [Install] section changed")
    for section, key in sorted(IDENTICAL):
        if sorted(_vals(new, section, key)) != sorted(_vals(old, section, key)):
            raise RefreshError("loosened", f"{name}: {key}= differs from the installed unit")
    # tighter or equal, per directive
    for section, key in sorted(BOOLS):
        o, n = _vals(old, section, key), _vals(new, section, key)
        if o and _is_true(o[-1]) and not (n and _is_true(n[-1])):
            raise RefreshError("loosened", f"{name}: {key}= was on and is not")
    for section, key in sorted(ON_ONLY):
        o, n = _vals(old, section, key), _vals(new, section, key)
        if n and not _is_true(n[-1]):
            raise RefreshError("loosened", f"{name}: {key}= can only be switched on")
        if o and _is_true(o[-1]) and not (n and _is_true(n[-1])):
            raise RefreshError("loosened", f"{name}: {key}= was on and is not")
    o, n = _vals(old, "Service", "ProtectSystem"), _vals(new, "Service", "ProtectSystem")
    if o and (not n or _PROTECT_SYSTEM.get(n[-1].lower(), -1) < _PROTECT_SYSTEM.get(o[-1].lower(), 99)):
        raise RefreshError("loosened", f"{name}: ProtectSystem= is weaker than installed")
    o, n = _vals(old, "Service", "ProtectHome"), _vals(new, "Service", "ProtectHome")
    if o and (not n or _PROTECT_HOME.get(n[-1].lower(), -1) < _PROTECT_HOME.get(o[-1].lower(), 99)):
        raise RefreshError("loosened", f"{name}: ProtectHome= is weaker than installed")
    for section, key in sorted(SUBSETS):
        o, n = _vals(old, section, key), _vals(new, section, key)
        if any(t.startswith("~") for t in _tokens(o) | _tokens(n)):
            # a deny list ("~A B"): a subset would DROP denials. Not judged as a set: it must be exactly as installed.
            if sorted(o) != sorted(n):
                raise RefreshError("loosened", f"{name}: {key}= is a deny list and differs from the installed unit")
            continue
        if o and not n and key != "IPAddressAllow":
            raise RefreshError("loosened", f"{name}: {key}= was set and is now missing")
        if (section, key) in RESTRICTIONS and not o:
            continue                                  # a restriction added where there was none only tightens
        if n and not _tokens(n) <= _tokens(o):
            raise RefreshError("loosened", f"{name}: {key}= allows more than the installed unit ({', '.join(sorted(_tokens(n) - _tokens(o)))[:120]})")
    for section, key in sorted(SUPERSETS):
        o, n = _vals(old, section, key), _vals(new, section, key)
        if o and not _tokens(o) <= _tokens(n):
            raise RefreshError("loosened", f"{name}: {key}= denies less than the installed unit")
    # what a refresh must keep so that the next one can run
    if name == "ocw-upgrade.service":
        need = f"-{values['__UNIT_DIR__']}/{values['__BACKEND_SERVICE__']}.service.d"
        if need not in _tokens(_vals(new, "Service", "ReadWritePaths")):
            raise RefreshError("unit_invalid", f"{name}: ReadWritePaths= must keep {need}")
    if name == "ocw-refresh.service":
        need = {values["__OPT_DIR__"] + "/updater/refresh", values["__UNIT_DIR__"], values["__BIN_DIR__"]}
        if _tokens(_vals(new, "Service", "ReadWritePaths")) != need:
            raise RefreshError("unit_invalid", f"{name}: ReadWritePaths= must be exactly the refresh folder, the unit directory and the bin directory")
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
    """A directory the refresh can write into: absolute, resolved (no link in the way), root-owned and not writable by others."""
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
PLAN_MAX_AGE = 6 * 3600          # a plan older than this is never applied
_VERSION_RE = re.compile(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}")
_TEMP_RE = re.compile(r"^(?P<name>[A-Za-z0-9@._-]+)\.ocw-new-[0-9]+$")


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


def check_private_dir(path, create=False):
    """The refresh folder: a real directory (never a link), mode 0700, owned by root when running as root. Missing: created when `create`, else
    returns False. Anything else raises RefreshError."""
    try:
        st = os.lstat(path)
    except FileNotFoundError:
        if not create:
            return False
        os.mkdir(path, 0o700)
        os.chmod(path, 0o700)
        return True
    if not stat.S_ISDIR(st.st_mode) or stat.S_IMODE(st.st_mode) != 0o700 or (_is_root() and st.st_uid != 0):
        raise RefreshError("unsafe_target", f"{path} is not a real root-owned folder with mode 0700")
    return True


def installed_release(cfg):
    """The release the `current` link names ("5.99.0"), or None."""
    try:
        t = os.readlink(cfg.current)
    except OSError:
        return None
    v = os.path.basename(t.rstrip("/"))
    return v if _VERSION_RE.fullmatch(v) else None


def build_plan(cfg, sources, version, key_id=None, now=None, run_id=None):
    """`sources` is {relative name in the release: bytes} for the seven files, already checked against the signed manifest by the caller.
    Renders, validates against what is installed now, and returns the plan dict (final bytes, base64). The plan is bound to the release it was
    made for, the hashes of the files it replaces, the run that made it and the time. Raises RefreshError."""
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
        if old is None:
            raise RefreshError("no_installed", f"{name} is not installed (a refresh never adds a file)")
        if name == WRAPPER_NAME:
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
            rendered = render_unit(template, values)
            validate_unit(name, rendered, old, values)
        data = rendered.encode("ascii")
        targets.append({"name": name, "sha256": sha(data), "old_sha256": sha(old.encode("utf-8")), "content_b64": base64.b64encode(data).decode("ascii")})
    return {"schema": SCHEMA, "version": version, "installed": installed_release(cfg), "run_id": run_id, "key_id": key_id,
            "created": int(time.time() if now is None else now), "targets": targets, "unchanged": [t["name"] for t in targets if t["sha256"] == t["old_sha256"]]}


def write_json_private(path, obj):
    """Atomic, 0600, fsynced: a reader sees the old file or the whole new one. The folder must be the real 0700 root folder (created if missing)."""
    d = os.path.dirname(path)
    check_private_dir(d, create=True)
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
    check_private_dir(refresh_dir(cfg), create=True)
    if os.path.lexists(plan_path(cfg)) or os.path.lexists(journal_path(cfg)):
        raise RefreshError("busy", "a refresh plan or journal is already waiting; it is dealt with first")
    write_json_private(plan_path(cfg), plan)


def read_json_file(path):
    if not check_private_dir(os.path.dirname(path)):
        return None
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


def remove_plan(cfg):
    remove_quietly(plan_path(cfg))


# ---- the journal and the state of an interrupted refresh --------------------------------------------------------------------------------
def validate_journal(doc):
    """The journal as a list of (name, old_bytes, old_sha256, new_sha256), after checking every field. Anything else raises RefreshError('corrupt'):
    a journal is obeyed only when it is exactly what this updater writes (names from the fixed table, each once, bytes that decode and fit, hashes)."""
    if not isinstance(doc, dict) or doc.get("schema") != SCHEMA or doc.get("stage") not in ("applying", "committed"):
        raise RefreshError("corrupt", "the journal has a layout this updater does not know")
    items = doc.get("targets")
    if not isinstance(items, list) or len(items) > len(ALL_TARGETS):
        raise RefreshError("corrupt", "the journal's list of files is not usable")
    out, seen = [], set()
    for it in items:
        if not isinstance(it, dict):
            raise RefreshError("corrupt", "the journal names something that is not a file entry")
        name = it.get("name")
        if name not in ALL_TARGETS or name in seen:
            raise RefreshError("corrupt", "the journal names a file that is not on the table, or names one twice")
        seen.add(name)
        try:
            old = base64.b64decode(it.get("old_b64") or "", validate=True)
        except (ValueError, TypeError):
            raise RefreshError("corrupt", "the journal holds bytes that do not decode") from None
        if it.get("existed") is not True or not old or len(old) > MAX_UNIT_BYTES:
            raise RefreshError("corrupt", "the journal holds no old bytes for a file (a refresh never adds one)")
        hashes = []
        for k in ("old_sha256", "new_sha256"):
            v = it.get(k)
            if not isinstance(v, str) or not re.fullmatch(r"[0-9a-f]{64}", v):
                raise RefreshError("corrupt", "the journal has a hash that is not a hash")
            hashes.append(v)
        if sha(old) != hashes[0]:
            raise RefreshError("corrupt", "the journal's old bytes do not match their hash")
        out.append((name, old, hashes[0], hashes[1]))
    return out


def _denied(path):
    """True when a person who is not root cannot look at `path` (the folder or the file is closed to them). Never true for root."""
    if _is_root():
        return False
    for p in (os.path.dirname(path), path):
        try:
            os.stat(p)
        except PermissionError:
            return True
        except OSError:
            return False
    return not os.access(path, os.R_OK)


def journal_state(cfg):
    """"none", "applying", "committed" or "corrupt" (unreadable, a layout this updater does not know, or anything a valid journal never has).
    Never writes anything: `status` uses it. "unreadable" (5.72.0, H10): the caller is not root and the record is closed to it, which says nothing
    about the record itself."""
    try:
        doc = read_json_file(journal_path(cfg))
        if doc is None:
            return "none"
        validate_journal(doc)
    except (RefreshError, OSError):
        return "unreadable" if _denied(journal_path(cfg)) else "corrupt"
    return doc["stage"]


INSTALLER_MESSAGE = ("run the installer, which also clears this record: `sudo server/install.sh --refresh-updater` from the unpacked release folder "
                     "(or, on a server installed with get-ocw.sh, `sudo bash get-ocw.sh --refresh-updater --version X.Y.Z`)")


def blocks_apply(cfg):
    """The sentence that stops `apply` and `stage` (and nothing else) while a journal is unreadable or an interrupted refresh is not undone yet; None otherwise."""
    try:
        check_private_dir(refresh_dir(cfg))
    except RefreshError:
        return ("The updater's refresh folder is not as it should be (a real folder, owned by root, mode 0700), so upgrades are paused. One step: "
                + INSTALLER_MESSAGE + ". status, rollback, restore and bundle still work.")
    state = journal_state(cfg)
    if state == "corrupt":
        return ("An interrupted refresh of the updater's own files left a record this updater cannot use, so upgrades are paused. One step: "
                + INSTALLER_MESSAGE + ". status, rollback, restore and bundle still work.")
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
    """temp file in the SAME directory (O_EXCL, never follows a link, 0600 until just before the rename), mode and owner set on the descriptor, fsync,
    rename, fsync the directory. A kill leaves at most `<name>.ocw-new-<pid>`, which the next apply or recovery removes."""
    d = os.path.dirname(path)
    tmp = f"{path}.ocw-new-{os.getpid()}"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        with os.fdopen(fd, "wb") as fh:
            fh.write(data)
            fh.flush()
            if _is_root():
                os.fchown(fh.fileno(), 0, 0)
            os.fchmod(fh.fileno(), mode)           # only now, just before the rename
            os.fsync(fh.fileno())
        os.replace(tmp, path)
    except BaseException:
        try:
            os.unlink(tmp)
        except OSError:
            pass
        raise
    _fsync_dir(d)


def clean_temp_files(cfg):
    """Remove `<table name>.ocw-new-<digits>` leftovers (a refresh killed inside write_target) from the two folders. Plain files only."""
    for d in (cfg.systemd_dir, cfg.bin_dir):
        try:
            names = os.listdir(d)
        except OSError:
            continue
        for n in names:
            m = _TEMP_RE.match(n)
            if m and m.group("name") in ALL_TARGETS:
                p = os.path.join(d, n)
                try:
                    if stat.S_ISREG(os.lstat(p).st_mode):
                        os.unlink(p)
                except OSError:
                    pass


def _mode_for(name):
    return 0o755 if name == WRAPPER_NAME else 0o644


def restore_from_journal(cfg, entries, host):
    """Put every target back as the journal recorded it (reverse order), but only where the file is still what THIS refresh wrote: a file that is
    already the old bytes is fine, and a file that is neither (someone, for instance the installer, replaced it since) is left alone and reported.
    Returns (restored, left_alone). Raises RefreshError('undo_failed') after trying every file when any write failed; the journal then stays."""
    restored, left, failed = [], [], []
    for name, old, old_hash, new_hash in reversed(entries):
        path = target_path(cfg, name)
        try:
            current = read_plain(path)
            cur = sha(current) if current is not None else None
            if cur == old_hash:
                continue
            if cur == new_hash:
                write_target(path, old, _mode_for(name))
                restored.append(name)
            else:
                left.append(name)
        except (RefreshError, OSError):
            failed.append(name)
    clean_temp_files(cfg)
    problems = settle_units(cfg, host, restored)
    if failed:
        raise RefreshError("undo_failed", "could not put these back: " + ", ".join(failed))
    if problems:
        raise RefreshError("units_down", "; ".join(problems))
    return restored, left


def settle_units(cfg, host, names):
    """After files were put back (or replaced): reload systemd, restart the changed path and timer units, and make sure the units that must be running
    are: ocw-upgrade.path (when enabled) and the timer (when enabled). Returns the list of problems, empty when all is well."""
    problems = []
    if not host.daemon_reload():
        problems.append("systemd could not reload its units")
    for n in names:
        if n.endswith((".path", ".timer")):
            host.try_restart(n)
    for unit in ("ocw-upgrade.path", "ocw-upgrade-due.timer"):
        try:
            if host.unit_enabled(unit) and not host.unit_active(unit):
                host.start(unit)
                if not host.unit_active(unit):
                    problems.append(f"{unit} is not running: run `sudo systemctl start {unit}`")
        except Exception:      # noqa: BLE001
            problems.append(f"{unit} could not be checked")
    return problems


def set_files_version(cfg, version, force=False):
    """config.json: read, change `updater_files_version` only (never lower, unless `force`), write atomically. Called by the upgrade run or the
    command-line repair AFTER a successful apply: the helper itself cannot write config.json."""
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
    if version:
        write_installed_marker(cfg, version)


INSTALLED_NAME = "updater-installed.json"


def installed_path(cfg):
    return os.path.join(cfg.upgrade, INSTALLED_NAME)


def write_installed_marker(cfg, version, force=False):
    """5.72.0: <upgrade>/updater-installed.json {files_version, at}, world-readable: how the application knows a root updater is installed and since when
    (the watcher row's 26 hours count from `at`, and survive the application's restarts). `at` stays when the same version is recorded again; a new files
    version starts it again. Never raises: a marker that cannot be written is logged by the caller's next run (`ensure_installed_marker`)."""
    if not (isinstance(version, str) and re.fullmatch(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}", version)):
        return False
    at = int(time.time())
    try:
        old = json.loads((read_plain(installed_path(cfg), 4096) or b"{}").decode("utf-8"))
        if not force and old.get("files_version") == version and isinstance(old.get("at"), int) and 0 < old["at"] <= at:
            return True
    except (OSError, ValueError, AttributeError, RefreshError):
        pass
    try:
        path = installed_path(cfg)
        os.makedirs(os.path.dirname(path), exist_ok=True)
        tmp = f"{path}.tmp-{os.getpid()}"
        fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o644)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump({"schema": 1, "files_version": version, "at": at}, fh, sort_keys=True)
            fh.flush()
            os.fchmod(fh.fileno(), 0o644)
            os.fsync(fh.fileno())
        os.replace(tmp, path)
        return True
    except OSError:
        return False


def ensure_installed_marker(cfg):
    """The marker for the files version config.json records now: written when it is missing or names another version (a server whose updater was
    put in place before the marker existed). Called with every readiness record."""
    version = _files_version_now(cfg)
    return bool(version) and write_installed_marker(cfg, version)


def _vt(v):
    try:
        return tuple(int(x) for x in v.split("."))
    except (ValueError, AttributeError):
        return (0,)


def take_refresh_lock(cfg):
    check_private_dir(refresh_dir(cfg), create=True)
    fd = os.open(lock_path(cfg), os.O_RDWR | os.O_CREAT | getattr(os, "O_NOFOLLOW", 0), 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        os.close(fd)
        return None
    return fd


def write_result(cfg, ok, code, message, **extra):
    write_json_private(result_path(cfg), {"schema": SCHEMA, "ok": bool(ok), "code": code, "message": message[:300], "at": int(time.time()), **extra})


def recover(cfg, host):
    """Deal with a journal left by an interrupted refresh. Returns "none", "undone", "cleaned", "corrupt" or "undo_failed" (the journal is KEPT in
    that case, and apply and stage stay paused). `applying` puts back every file that is still what this refresh wrote; `committed` only removes
    the leftovers. Called by commands that change things, never by `status`. Details of the last recovery are in result.json."""
    state = journal_state(cfg)
    if state == "none":
        return "none"
    if state == "corrupt":
        return "corrupt"
    doc = read_json_file(journal_path(cfg))
    entries = validate_journal(doc)
    if state == "applying":
        try:
            restored, left = restore_from_journal(cfg, entries, host)
        except RefreshError as exc:
            write_result(cfg, False, exc.code, "The undo did not finish: " + exc.message + ". Nothing was removed; run `sudo ocw-updater refresh-updater --recover` again.")
            return "undo_failed"
        remove_plan(cfg)
        remove_quietly(journal_path(cfg))
        note = "An interrupted refresh was undone: " + (f"{len(restored)} file(s) put back" if restored else "every file was already as it was")
        if left:
            note += "; left alone because something else has replaced them since: " + ", ".join(left)
        write_result(cfg, False, "undone", note + ".", restored=restored, left_alone=left)
        return "undone"
    clean_temp_files(cfg)
    remove_plan(cfg)
    remove_quietly(journal_path(cfg))
    write_result(cfg, True, "cleaned", "The refresh had finished; leftovers were removed.")
    return "cleaned"


def _probe_name(name):
    """A template (`ocw-stage@.service`) is not a unit name systemctl can show; an instance of it is."""
    return name.replace("@.", "@ocw-probe.") if "@." in name else name


def apply_plan(cfg, host, expect_run_id=None, now=None):
    """Apply the waiting plan. Returns (ok, code, message). Every failure after the journal exists puts the files back; if that does not finish the
    journal is KEPT (stage `applying`) and the result is `undo_failed`. A Killed fault is left as it is, for the next run's `recover`."""
    now = time.time() if now is None else now
    plan = read_json_file(plan_path(cfg))
    if plan is None:
        return False, "no_plan", "There is no refresh plan waiting."
    for d in (cfg.systemd_dir, cfg.bin_dir):
        check_directory(d)
    # the plan must still describe this machine: this release, files that are still what it was made against, and not too old
    cur = installed_release(cfg)
    if cur is None or not isinstance(plan.get("version"), str) or not _VERSION_RE.fullmatch(plan["version"]) or plan["version"] != cur:
        return False, "stale_plan", "The plan is for a release that is not the installed one."
    if not isinstance(plan.get("targets"), list):
        return False, "bad_plan", "the plan's list of files is not usable"
    created = plan.get("created")
    if not isinstance(created, int) or isinstance(created, bool) or not 0 <= now - created <= PLAN_MAX_AGE:
        return False, "stale_plan", "The plan is too old (or dated in the future)."
    if expect_run_id is not None and plan.get("run_id") != expect_run_id:
        return False, "stale_plan", "The plan was made by another run."
    clean_temp_files(cfg)
    items = []
    for t in plan.get("targets") or []:
        name = t.get("name")
        if name not in ALL_TARGETS or len(items) >= len(ALL_TARGETS):
            return False, "bad_plan", "the plan names a file that is not on the table"
        try:
            data = base64.b64decode(t["content_b64"], validate=True)
        except (ValueError, KeyError, TypeError):
            return False, "bad_plan", f"the plan's bytes for {name} do not decode"
        if sha(data) != t.get("sha256") or not data or len(data) > MAX_UNIT_BYTES:
            return False, "bad_plan", f"the plan's bytes for {name} do not match their hash"
        old = read_plain(target_path(cfg, name))     # refuses a link, another owner, a loose mode or a second hard link
        if old is None:
            return False, "bad_plan", f"{name} is not installed (a refresh never adds a file)"
        if sha(old) != t.get("old_sha256"):
            return False, "stale_plan", f"{name} changed after the plan was made"
        items.append((name, data, old))
    if [i[0] for i in items] != list(ALL_TARGETS):
        return False, "bad_plan", "the plan does not name exactly the seven files, in order"
    changed = [i for i in items if i[2] != i[1]]
    if changed:
        bad = verify_with_systemd(cfg, host, changed)
        if bad:
            return False, "verify_failed", bad
    journal = {"schema": SCHEMA, "stage": "applying", "version": plan.get("version"), "run_id": plan.get("run_id"),
               "targets": [{"name": n, "existed": True, "old_b64": base64.b64encode(o).decode("ascii"), "old_sha256": sha(o), "new_sha256": sha(d)}
                           for n, d, o in changed]}
    entries = validate_journal(journal)            # a journal this updater would refuse is never put on disk
    write_json_private(journal_path(cfg), journal)
    _fault(cfg, "after_journal")
    try:
        for n, data, old in changed:
            if n == WRAPPER_NAME:
                continue
            write_target(target_path(cfg, n), data, _mode_for(n))
            _fault(cfg, "after_unit")
        if changed:
            if not host.daemon_reload():
                raise RefreshError("reload_failed", "systemd could not reload its units")
            _fault(cfg, "after_reload")
            for n, _d, _o in changed:
                if n.endswith((".path", ".timer")) and not host.try_restart(n):
                    raise RefreshError("restart_failed", f"{n} could not be restarted with its new settings")
        for n in UNIT_NAMES:
            if host.unit_prop(_probe_name(n), "LoadState") != "loaded" or host.unit_prop(_probe_name(n), "LoadError"):
                raise RefreshError("unit_not_loaded", f"{n} does not load after the refresh")
        for unit in ("ocw-upgrade.path", "ocw-upgrade-due.timer"):
            if host.unit_enabled(unit) and not host.unit_active(unit):
                raise RefreshError("path_not_active", f"{unit} is enabled but not running after the refresh")
        wrapper = [i for i in changed if i[0] == WRAPPER_NAME]
        if wrapper:
            write_target(target_path(cfg, WRAPPER_NAME), wrapper[0][1], _mode_for(WRAPPER_NAME))
            _fault(cfg, "after_wrapper")
        try:
            ocw_wrapper.smoke(target_path(cfg, WRAPPER_NAME))
        except ocw_wrapper.WrapperError as exc:
            raise RefreshError("smoke_failed", f"the new ocw-updater command did not run: {exc}") from None
        _fault(cfg, "after_smoke")
        journal["stage"] = "committed"
        write_json_private(journal_path(cfg), journal)
        _fault(cfg, "after_commit")
        remove_plan(cfg)
        remove_quietly(journal_path(cfg))
    except Killed:
        raise
    except Exception as exc:      # noqa: BLE001 - anything: put everything back
        code = exc.code if isinstance(exc, RefreshError) else "failed"
        msg = exc.message if isinstance(exc, RefreshError) else f"{type(exc).__name__}"
        try:
            restore_from_journal(cfg, entries, host)
        except Exception as undo:  # noqa: BLE001 - the undo itself failed: keep the journal, say so, never lose the record
            detail = undo.message if isinstance(undo, RefreshError) else type(undo).__name__
            return False, "undo_failed", f"{msg}; and the undo did not finish ({detail}). The record is kept: run `sudo ocw-updater refresh-updater --recover`"
        remove_plan(cfg)
        remove_quietly(journal_path(cfg))
        return False, code, msg
    return True, "refreshed", f"{len(changed)} of 7 files replaced" if changed else "the files were already current"


LAST = {}   # what the last verify step did (for result.json): {"rc", "checked", "kept"}


def verify_with_systemd(cfg, host, changed):
    """Before the first rename: `systemd-analyze verify` on the new unit files, written to the refresh folder. Returns a sentence when systemd says
    one is broken (a setting it cannot parse), else None. A missing systemd-analyze, or a warning about an executable or a path, is not a refusal."""
    d = os.path.join(refresh_dir(cfg), "verify")
    paths = []
    try:
        if os.path.lexists(d):
            for n in os.listdir(d):
                remove_quietly(os.path.join(d, n))
        else:
            os.mkdir(d, 0o700)
        for n, data, _o in changed:
            if n == WRAPPER_NAME:
                continue
            p = os.path.join(d, n.replace("@.", "@ocw-probe."))
            with open(p, "wb") as fh:
                fh.write(data)
            os.chmod(p, 0o644)
            paths.append(p)
        if not paths:
            return None
        rc, out = host.analyze_verify(paths)
    except OSError:
        return None
    finally:
        try:
            for n in os.listdir(d):
                remove_quietly(os.path.join(d, n))
            os.rmdir(d)
        except OSError:
            pass
    names = [p_.rsplit("/", 1)[-1] for p_ in paths] + [d]
    mine = [ln.strip()[:300] for ln in out.splitlines() if any(n in ln for n in names)]      # only lines about our own files count
    bad = [ln for ln in mine if re.search(r"Failed to parse|Invalid|invalid|bad setting|Failed to load", ln)
           and "executable" not in ln and "No such file" not in ln and "not found" not in ln]
    LAST["verify"] = {"rc": rc, "checked": [os.path.basename(p_) for p_ in paths], "kept": mine[:20]}
    sys.stderr.write(f"systemd-analyze verify: rc={rc}, {len(paths)} unit file(s) checked, {len(mine)} line(s) about them, {len(bad)} complaint(s)\n")
    for ln in mine[:20]:
        sys.stderr.write("  " + ln + "\n")
    if rc == 127:
        sys.stderr.write("systemd-analyze is not available here: the units were NOT checked before they were written\n")
        return None
    return ("systemd says a new unit file is not valid: " + bad[0][:200]) if bad else None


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


# The result codes that mean "files may be half-replaced and a record waits". The same list is on the application side (service.REFRESH_UNFINISHED).
UNFINISHED_CODES = ("undo_failed", "helper_failed", "no_result", "internal_error", "corrupt")
UNDONE_AFTER_INTERRUPT = "undone_after_interrupt"
RECORD_CLEARED = "record_cleared"


def clear_orphan_state(cfg):
    """No journal exists but the state file still says a refresh did not finish (the installer removed the journal, or it was lost): rewrite it as a
    plain, repairable note so the page stops blocking upgrades. Returns True when it rewrote one. Never raises."""
    try:
        with open(state_path(cfg), encoding="utf-8") as fh:
            doc = json.load(fh)
        if not isinstance(doc, dict) or doc.get("code") not in UNFINISHED_CODES:
            return False
        write_state(cfg, "failed", RECORD_CLEARED, "The record of an interrupted refresh was gone, so it was cleared; the files were not checked.",
                    doc.get("version") if isinstance(doc.get("version"), str) else None, command="sudo ocw-updater refresh-updater")
        return True
    except Exception:  # noqa: BLE001
        return False


def note_recovery(cfg, what):
    """After a recovery (`--recover` or the boot run) ended as "undone" or "cleaned", rewrite the state file so the page and System health stop
    saying the refresh did not finish: the journal is gone and every file is either as it was (undone) or already the new one (cleaned). Never raises."""
    if what not in ("undone", "cleaned"):
        return
    try:
        ver = installed_release(cfg)
        if what == "undone":
            write_state(cfg, "failed", UNDONE_AFTER_INTERRUPT, "The refresh was interrupted; every file was put back.", ver,
                        command="sudo ocw-updater refresh-updater")
        else:
            write_state(cfg, "ok", "refreshed", "The refresh had finished; leftovers were removed.", ver)
    except (OSError, ValueError):
        pass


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


# ---- the readiness record for the application (5.72.0, H9) -----------------------------------------------------------------------------
# `upgrade/updater-ready.json`: root writes it at the end of every apply, refresh and due-timer run; the application reads it for the "updater
# ready" row of System health. Fixed words and a version number only: nothing that a person or the application account could have written
# into it (no paths, no names, no file content). Absent means "not reported yet", never an alarm.
READY_NAME = "updater-ready.json"
READY_STALE_S = 8 * 86400            # the application raises a Warning when the file is older than this while the due timer is on
READY_SCHEMA = 1
GRANT_WORDS = ("none", "written", "remade", "unchanged", "removed", "refused", "not_reconciled", "reload_failed")
# Every word the readiness record can carry, per field: the one list the writer's tests and the application's reader are checked against
# (tests/test_p4b_watcher_5720.py), so a word added here that the page does not read fails a test.
UNIT_WORDS = ("active", "stopped", "off", "unknown")
READY_WORDS = {"inbox_ok": ("ok", "missing", "wrong_owner", "wrong_mode", "unsafe", "unknown"),
               "path_unit_active": UNIT_WORDS, "due_timer": UNIT_WORDS, "upgrade_service": ("ok", "failed", "unknown"),
               "backup_grant": GRANT_WORDS}
_PLAIN_VERSION = re.compile(r"[0-9]{1,4}\.[0-9]{1,4}\.[0-9]{1,4}\Z")


def ready_path(cfg):
    return os.path.join(cfg.upgrade, READY_NAME)


def _chown_fd(fd, uid, gid):
    os.fchown(fd, uid, gid)


def _inbox_dirs(cfg):
    return (os.path.dirname(cfg.requests), cfg.requests)


def _put_dir_right(path, uid, gid):
    """Owner and mode 0700 for a folder, through an open handle: a link swapped in by the application account (it can write inside the inbox)
    is refused (O_NOFOLLOW), and what is changed is the folder that was opened and checked, never whatever the name points to a moment later.
    Returns "ok" or "unsafe"; raises OSError when the change itself fails."""
    fd = os.open(path, os.O_RDONLY | getattr(os, "O_DIRECTORY", 0) | getattr(os, "O_NOFOLLOW", 0))
    try:
        if not stat.S_ISDIR(os.fstat(fd).st_mode):
            return "unsafe"
        _chown_fd(fd, uid, gid)
        os.fchmod(fd, 0o700)
        return "ok"
    finally:
        os.close(fd)


# What each inbox word means and what puts it right, in the words the application's System health page uses (server/obs_health.py,
# READY_INBOX_PROBLEMS; a test holds the two together). `refresh-updater` puts the folder right because it runs `ensure_inbox` as root;
# a link or file where the folder should be is never touched, so it is removed by hand first.
INBOX_PROBLEM_TEXT = {"missing": "the folder is missing", "wrong_owner": "the folder belongs to the wrong account",
                      "wrong_mode": "the folder has the wrong permissions", "unsafe": "the folder is not a plain folder"}
INBOX_FIX_TEXT = {"missing": "sudo ocw-updater refresh-updater", "wrong_owner": "sudo ocw-updater refresh-updater",
                  "wrong_mode": "sudo ocw-updater refresh-updater",
                  "unsafe": "remove it, then run: sudo ocw-updater refresh-updater"}


def inbox_look(cfg):
    """The inbox's state without changing anything (what `status` reports): the word `ensure_inbox` would return."""
    return ensure_inbox(cfg, repair=False)[0]


def ensure_inbox(cfg, repair=True):
    """The inbox folders, as the installer makes them (the application account's, mode 0700). Missing ones are made; a wrong owner or mode is put
    back (`_put_dir_right`). Returns ("ok" | "missing" | "wrong_owner" | "wrong_mode" | "unsafe" | "unknown", repaired) where repaired is True when
    something was changed. Only root repairs; anyone else only looks."""
    uid, gid = cfg.ids()
    can_fix = repair and _is_root() and uid is not None
    repaired = False
    word = "ok"

    def note(w):
        nonlocal word
        if word == "ok":
            word = w
    for path in _inbox_dirs(cfg):
        try:
            st = os.lstat(path)
        except FileNotFoundError:
            if not can_fix:
                note("missing")
                continue
            try:
                os.mkdir(path, 0o700)
                if _put_dir_right(path, uid, gid) == "unsafe":
                    return "unsafe", repaired
                repaired = True
            except OSError:
                note("missing")
            continue
        except OSError:
            return "unknown", repaired
        if not stat.S_ISDIR(st.st_mode):
            return "unsafe", repaired
        wrong_owner = uid is not None and st.st_uid != uid
        wrong_mode = stat.S_IMODE(st.st_mode) != 0o700
        if not (wrong_owner or wrong_mode):
            continue
        if not can_fix:
            note("wrong_owner" if wrong_owner else "wrong_mode")
            continue
        try:
            if _put_dir_right(path, uid, gid) == "unsafe":
                return "unsafe", repaired
            repaired = True
        except OSError:
            note("wrong_owner" if wrong_owner else "wrong_mode")
    return word, repaired


def _unit_word(host, unit):
    try:
        if not host.unit_enabled(unit):
            return "off"
        return "active" if host.unit_active(unit) else "stopped"
    except Exception:      # noqa: BLE001  a check that cannot run is "unknown", never a clean answer
        return "unknown"


def repair_units(cfg, host, log=None):
    """The updater's own watcher units, put back when they gave up (5.72.0): `ocw-upgrade.path` and the daily timer that are switched on but not running
    (typically after systemd's start limit, when something retriggered the service too fast) are reset and started. A unit that is switched off is
    left off: that is a choice. Returns the list of what was started. Never raises."""
    emit = log or (lambda level, msg, **kw: print(json.dumps({"level": level, "msg": msg, **kw}), flush=True))
    fixed = []
    for unit, word in (("ocw-upgrade.path", "path_unit"), ("ocw-upgrade-due.timer", "due_timer")):
        try:
            if not (host.unit_enabled(unit) and not host.unit_active(unit)):
                continue
            host.systemctl("reset-failed", unit)
            host.systemctl("reset-failed", "ocw-upgrade.service")
            host.start(unit)
            if host.unit_active(unit):
                fixed.append(word)
                emit("INFO", "updater.repaired", what=word)
            else:
                emit("WARN", "updater.repair_failed", what=word)
        except Exception as exc:      # noqa: BLE001
            try:
                emit("WARN", "updater.repair_failed", what=word, err=type(exc).__name__)
            except Exception:         # noqa: BLE001
                pass
    return fixed


def _service_word(host):
    try:
        state = host.unit_prop("ocw-upgrade.service", "ActiveState")
    except Exception:      # noqa: BLE001
        return "unknown"
    if not state:
        return "unknown"
    return "failed" if state == "failed" else "ok"


def _previous_grant(cfg):
    try:
        with open(ready_path(cfg), encoding="utf-8") as fh:
            word = json.load(fh).get("backup_grant")
        return word if word in GRANT_WORDS else "none"
    except (OSError, ValueError, AttributeError):
        return "none"


def _files_version_now(cfg):
    """The files version as config.json holds it NOW (the run's own Cfg was read at its start, before this run recorded the new version)."""
    try:
        with open(os.path.join(cfg.updater_dir, "config.json"), encoding="utf-8") as fh:
            v = json.load(fh).get("updater_files_version")
    except (OSError, ValueError, AttributeError):
        return ""
    return v if isinstance(v, str) and _PLAIN_VERSION.match(v) else ""


def ready_doc(cfg, host, backup_grant=None):
    inbox, repaired = ensure_inbox(cfg)
    try:
        check_private_dir(refresh_dir(cfg))       # a missing folder is as it should be before the first refresh: only a wrong one is "bad"
        refresh_dir_ok = "ok"
    except (RefreshError, OSError):
        refresh_dir_ok = "bad"
    jstate = journal_state(cfg)
    if jstate not in ("none", "applying", "committed", "corrupt"):
        jstate = "unknown"
    files = _files_version_now(cfg)
    grant = backup_grant if backup_grant in GRANT_WORDS else _previous_grant(cfg)
    doc = {"schema": READY_SCHEMA, "inbox_ok": inbox, "journal_state": jstate, "refresh_dir_ok": refresh_dir_ok,
           "path_unit_active": _unit_word(host, "ocw-upgrade.path"), "due_timer": _unit_word(host, "ocw-upgrade-due.timer"),
           "upgrade_service": _service_word(host),
           "backup_grant": grant, "files_version": files, "written_at": int(time.time()), "stale_after_s": READY_STALE_S}
    return doc, repaired


def write_ready_file(cfg, doc):
    path = ready_path(cfg)
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = f"{path}.tmp-{os.getpid()}"
    try:
        os.unlink(tmp)
    except FileNotFoundError:
        pass
    fd = os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, "O_NOFOLLOW", 0), 0o644)    # never through a link someone left at this name
    with os.fdopen(fd, "w", encoding="utf-8") as fh:
        json.dump(doc, fh, sort_keys=True)
        fh.flush()
        os.fchmod(fh.fileno(), 0o644)
        os.fsync(fh.fileno())
    os.replace(tmp, path)


def write_ready(cfg, host, backup_grant=None, log=None):
    """Looks at the updater's own parts and writes the readiness record. Never raises: a record that cannot be written is logged as
    `updater.ready_not_written` and the run goes on (the application then shows the record as old). Returns the record, or None."""
    emit = log or (lambda level, msg, **kw: print(json.dumps({"level": level, "msg": msg, **kw}), flush=True))
    try:
        ensure_installed_marker(cfg)
        doc, repaired = ready_doc(cfg, host, backup_grant)
        if repaired:
            emit("INFO", "updater.repaired", what="inbox")
        write_ready_file(cfg, doc)
        return doc
    except Exception as exc:      # noqa: BLE001
        try:
            emit("WARN", "updater.ready_not_written", err=type(exc).__name__, errno=getattr(exc, "errno", None))
        except Exception:         # noqa: BLE001
            pass
        return None
