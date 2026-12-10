"""The add-on boundary of the core tool (5.62.0).

Core only reads from OPA and Okta. Anything that creates, changes or deletes something there lives in an add-on: a separate
signed download that an administrator with root on the server (or the person who owns the computer) installs on purpose, and
that an administrator turns on in Settings. Core never imports an add-on. This module is the one place that:

  * finds an installed add-on in ONE fixed folder, for ONE allow-listed name, for the EXACT version of this tool;
  * checks it before importing a line of it: the signature of the package it was installed from (kept in the add-on's own
    folder), the key it was signed with against this install's pinned keys, and every file on disk against the signed manifest;
  * imports it only when it is turned on, and takes what it registers (routes under its own prefix, the audit actions it may
    write, nothing else) through the small interface `Registration`;
  * keeps the short "Folder Builder unlock": a write needs a second factor that is at most ten minutes old.

Where add-ons live: <install>/addons/<name>/<core version>/ on a server (next to releases/, root-owned, so the service account
cannot write there), or <data folder>/installed-addons/<name>/<core version>/ on a computer. The
folder name carries the version, so after an upgrade the tool simply finds no add-on for the new version until the updater (a
server) or `launch.py addon install` (a computer) puts one there; nothing ever runs against a different version.

This is not a sandbox. An add-on runs in the same process as core, with its own credentials; the separation is by construction
(its own credential store entries, its own write client, a transport in core that refuses writes) and by review.
"""

import importlib
import json
import os
import re
import sys
import threading
import time
from pathlib import Path

import create_secret_folders as engine
from server.updater import addon_verify as verifylib
from server.updater import keys as keylib

ADDONS = verifylib.ADDONS
STATE_FILE = "addons_state.json"
ROUTE_PREFIX = "/api/addons/"
UNLOCK_TTL_SECONDS = 10 * 60               # the Folder Builder unlock: a fresh second factor is at most this old
ALLOWED_METHODS = ("GET", "POST", "DELETE")
MAX_ROUTES = 40
_NAME_OK = re.compile(r"^[a-z][a-z-]{0,30}$")
_VERSION_DIR = re.compile(r"^\d+\.\d+\.\d+$")

_lock = threading.RLock()
_loaded = {}        # name -> Loaded
_refused = {}       # name -> (code, text) from the last check
_state_cache = {}   # name -> {"enabled": bool, ...}; filled from the state file once, kept by enable/disable
_unlocks = {}       # (name, sub, issuer, fingerprint) -> monotonic expiry
_UNLOCK_CAP = 2000


class AddonError(Exception):
    def __init__(self, code, message):
        super().__init__(message)
        self.code = code


# ---------------------------------------------------------------------------------------------------------------------
# where things are
# ---------------------------------------------------------------------------------------------------------------------
def addons_root():
    """The folder that holds add-ons. OCW_ADDONS_DIR moves it (tests only use it). Server layout: <install>/addons next to
    releases/ (the code runs from <install>/releases/<version>); anything else (a computer, a checkout): <data folder>/installed-addons."""
    override = os.environ.get("OCW_ADDONS_DIR")
    # (a test run only: a production process never lets the environment move the one folder add-ons are loaded from)
    if override and os.path.isabs(override) and ("pytest" in sys.modules or os.environ.get("OCW_TEST_MODE") == "1" or os.environ.get("OCW_SOAK") == "1"):
        return Path(override)
    here = Path(__file__).resolve().parent
    if here.parent.name == "releases":
        return here.parent.parent / "addons"
    return Path(engine._data_dir()) / "installed-addons"


def core_version():
    return engine.SCRIPT_VERSION


def addon_dir(name, version=None):
    return addons_root() / name / (version or core_version())


def _state_path():
    return Path(engine._data_dir()) / STATE_FILE


def _read_state():
    try:
        with open(_state_path(), encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else {}
    except (OSError, ValueError):
        return {}


def _write_state(data):
    engine._atomic_write_json(str(_state_path()), data, mode=0o640)


def is_enabled(name):
    """Whether an administrator has turned this add-on on (a setting, kept in the data folder). It says nothing about whether
    the add-on is installed or verified: see is_active."""
    with _lock:
        if name not in _state_cache:
            _state_cache[name] = bool((_read_state().get("enabled") or {}).get(name))
        return _state_cache[name]


def _set_enabled(name, value, actor=None):
    with _lock:
        state = _read_state()
        enabled = dict(state.get("enabled") or {})
        if value:
            enabled[name] = True
        else:
            enabled.pop(name, None)
        state["enabled"] = enabled
        history = list(state.get("history") or [])[-19:]
        history.append({"name": name, "enabled": bool(value), "at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
                        "by": (actor or "")[:80]})
        state["history"] = history
        _write_state(state)
        _state_cache[name] = bool(value)


# ---------------------------------------------------------------------------------------------------------------------
# what is installed, and whether it is genuine
# ---------------------------------------------------------------------------------------------------------------------
def _key_list():
    return keylib.effective_key_list()


def installed_versions(name):
    base = addons_root() / name
    try:
        return sorted(d for d in os.listdir(base) if _VERSION_DIR.match(d) and (base / d).is_dir() and not (base / d).is_symlink())
    except OSError:
        return []


def inspect(name):
    """Looks at the folder for THIS version. Returns {"installed": False, "other_versions": [...]} when there is none, otherwise
    {"installed": True, "version", "key_id", "manifest", "dir"}. Raises AddonError(code, text) when something is there but is not
    genuine. It reads every file once (the files are small); it is called at start, when turning on, and by the status page's
    own check, never per request."""
    if name not in ADDONS:
        raise AddonError("unknown_addon", "That add-on is not one this version knows.")
    version = core_version()
    folder = addon_dir(name, version)
    if folder.is_symlink():
        raise AddonError("unsafe_member", "The add-on's folder is a link, which is not allowed.")
    if not folder.is_dir():
        return {"installed": False, "other_versions": [v for v in installed_versions(name) if v != version]}
    signed = folder / verifylib.SIGNED_DIR
    tar_path = signed / verifylib.package_file_name(name, version)
    sig_path = signed / (verifylib.package_file_name(name, version) + ".minisig")
    for p in (tar_path, sig_path):
        if p.is_symlink() or not p.is_file():
            raise AddonError("missing_member", "The add-on's signed package is missing from its folder. Reinstall it.")
    try:
        info = verifylib.verify_addon(str(tar_path), str(sig_path), _key_list(), name, version)
        verifylib.check_installed_tree(folder, info.manifest, name)
    except verifylib.AddonVerifyError as exc:
        raise AddonError(exc.code, str(exc))
    except keylib.KeyListError as exc:
        raise AddonError(getattr(exc, "code", "no_key_pinned"), str(exc))
    return {"installed": True, "version": version, "key_id": info.key_id, "manifest": info.manifest, "dir": str(folder),
            "sha256": info.sha256}


# ---------------------------------------------------------------------------------------------------------------------
# registration: the only things an add-on may hand to core
# ---------------------------------------------------------------------------------------------------------------------
class Route:
    __slots__ = ("method", "pattern", "handler", "capability", "unlock", "sample", "name", "needs_env")

    def __init__(self, method, pattern, handler, capability, unlock, sample, name, needs_env):
        self.method, self.pattern, self.handler = method, pattern, handler
        self.capability, self.unlock, self.sample, self.name = capability, unlock, sample, name
        self.needs_env = needs_env


class Registration:
    """What `register(api)` of an add-on is given. Everything it declares is checked here, once, when it is turned on."""

    def __init__(self, name):
        self.name = name
        self.prefix = f"{ROUTE_PREFIX}{name}/"
        self.routes = []
        self.audit_actions = set()
        self.environment_deleted = []

    def route(self, method, pattern, handler, capability, unlock=False, sample=None, name=None, needs_env=True):
        """pattern: a regular expression for the whole path, starting with this add-on's prefix; named groups become the
        handler's `req.params`. capability: a shared permission key core checks before the handler runs (None only for a route
        that touches no environment, with needs_env=False). unlock: the handler needs the fresh second factor. sample: a path
        that matches the pattern (used by the tests)."""
        if method not in ALLOWED_METHODS:
            raise AddonError("bad_registration", f"method {method} is not allowed")
        if not isinstance(pattern, str) or not pattern.startswith("^" + re.escape(self.prefix)):
            raise AddonError("bad_registration", "a route outside the add-on's own prefix")
        if len(self.routes) >= MAX_ROUTES:
            raise AddonError("bad_registration", "too many routes")
        if needs_env and capability not in {c["key"] for c in engine.SHARED_CAPABILITIES}:
            raise AddonError("bad_registration", f"unknown permission {capability!r}")
        if not needs_env and capability is not None:
            raise AddonError("bad_registration", "a route with no environment has no permission to check")
        compiled = re.compile(pattern)
        if sample is not None and not compiled.match(sample):
            raise AddonError("bad_registration", "a route's sample does not match its pattern")
        for other in self.routes:
            if other.method == method and (other.pattern.pattern == pattern or (sample and other.pattern.match(sample))):
                raise AddonError("bad_registration", "a duplicate route")
        self.routes.append(Route(method, compiled, handler, capability, bool(unlock), sample, name or handler.__name__, bool(needs_env)))

    def declare_audit_actions(self, *actions):
        for a in actions:
            if not isinstance(a, str) or not re.match(r"^[a-z_]+\.[a-z_]+$", a):
                raise AddonError("bad_registration", "an audit action name that is not allowed")
            self.audit_actions.add(a)

    def on_environment_deleted(self, fn):
        self.environment_deleted.append(fn)


class Loaded:
    def __init__(self, name, module, registration, info):
        self.name, self.module, self.registration, self.info = name, module, registration, info
        self.dir = info["dir"]
        self.assets = {rel.split("/", 2)[2] for rel in info["manifest"]["files"] if rel.startswith("ui/assets/")}


def _inside(file, folder):
    try:
        return bool(file) and (str(Path(file).resolve()) + os.sep).startswith(str(Path(folder).resolve()) + os.sep)
    except OSError:
        return False


def _purge_foreign_modules(package, folder):
    """A module of this package already imported from somewhere other than the verified folder is dropped first, so the code
    that runs is the code that was checked."""
    for mod in [m for m in sys.modules if m == package or m.startswith(package + ".")]:
        if not _inside(getattr(sys.modules[mod], "__file__", None), folder):
            del sys.modules[mod]


def template_of(pattern):
    """`^/api/addons/x/a/(?P<rg>[^/]+)/b$` -> `/api/addons/x/a/:rg/b`: the label the request log uses (no id of any request is ever in it)."""
    out = re.sub(r"\(\?P<([a-z_]+)>[^)]*\)", lambda m: ":" + m.group(1), pattern)
    return out.lstrip("^").rstrip("$").replace("\\", "")


def load(name):
    """Checks and imports the add-on. Idempotent. Raises AddonError; on success the add-on's routes are live (while it is on)."""
    with _lock:
        if name in _loaded:
            return _loaded[name]
        info = inspect(name)
        if not info["installed"]:
            raise AddonError("not_installed", "The add-on is not installed for this version.")
        package = ADDONS[name]["package"]
        folder = info["dir"]
        _purge_foreign_modules(package, folder)
        added = folder not in sys.path
        if added:
            sys.path.insert(0, folder)
        previous = sys.dont_write_bytecode
        sys.dont_write_bytecode = True      # nothing compiled may appear beside the signed sources
        try:
            module = importlib.import_module(package)
            if not _inside(getattr(module, "__file__", None), folder):
                raise AddonError("shadowed", "The add-on's code did not come from its own folder.")
            reg = Registration(name)
            module.register(reg)
        except AddonError:
            raise
        except Exception as exc:  # noqa: BLE001 - an add-on that fails to start is refused, never a crash of core
            engine.log_error("config", "op.error", "An add-on could not be started.", exc, level="ERROR")
            raise AddonError("start_failed", "The add-on could not be started; see the log.")
        finally:
            sys.dont_write_bytecode = previous
            if added and folder in sys.path:
                sys.path.remove(folder)
        loaded = Loaded(name, module, reg, info)
        _loaded[name] = loaded
        try:
            from server import obs_routes   # the request log labels the add-on's routes by template, never by path (see obs_routes)
            obs_routes.add_templates([(r.method, template_of(r.pattern.pattern)) for r in reg.routes])
        except Exception as exc:  # noqa: BLE001 - labelling never stops an add-on from loading
            engine.log_error("config", "op.warning", "The add-on's routes could not be labelled for the request log.", exc, level="WARN")
        _refused.pop(name, None)
        return loaded


def startup():
    """Called once when the server starts: loads every add-on that is turned on and genuine. A failure never stops core; it is
    remembered and shown (System health, Settings > Add-ons) and logged."""
    for name in ADDONS:
        if not is_enabled(name):
            continue
        try:
            load(name)
        except AddonError as exc:
            _refused[name] = (exc.code, str(exc))
            engine.log_event("ERROR", "config", "op.error", f"The {name} add-on is turned on but was not loaded.", reason=exc.code)


def active(name):
    """The loaded add-on if it is turned on (and was genuine when it loaded), else None. Cheap: one stat of its own folder, so that an
    add-on that was uninstalled while the service runs stops answering at once (its code stays in memory, but nothing reaches it)."""
    with _lock:
        loaded = _loaded.get(name)
        if loaded is None or not _state_cache.get(name, False):
            return None
        if not os.path.isdir(loaded.dir):
            _drop_removed(name)
            return None
        return loaded


def _drop_removed(name):
    """The folder is gone (uninstalled): turn it off in the setting too, forget it, and say why on the Settings card."""
    _loaded.pop(name, None)
    package = ADDONS[name]["package"]
    for mod in [m for m in sys.modules if m == package or m.startswith(package + ".")]:
        del sys.modules[mod]                       # so a reinstall of the same version imports what is on disk, not what was cached
    _refused[name] = ("not_installed", "The add-on was removed from this machine, so it was turned off. Install it again to use it.")
    try:
        _set_enabled(name, False, "removed from disk")
    except OSError:
        _state_cache[name] = False
    drop_unlocks(name)
    engine.log_event("WARN", "config", "op.warning", f"The {name} add-on was removed from disk while running; it was turned off.")


def enable(name, actor=None):
    """Turns the add-on on: checks it first, imports it, then records the setting. Raises AddonError."""
    with _lock:
        _inspect_memo.pop(name, None)
        try:
            loaded = load(name)
        except AddonError as exc:
            _refused[name] = (exc.code, str(exc))
            raise
        _set_enabled(name, True, actor)
        return loaded


def disable(name, actor=None):
    """Turns it off at once: its routes answer 404 from the next request. The code stays in memory until the service restarts."""
    with _lock:
        _set_enabled(name, False, actor)
        _refused.pop(name, None)
        drop_unlocks(name)


_inspect_memo = {}      # name -> (monotonic time, result or AddonError): the status page asks often, and checking reads every file
INSPECT_MEMO_SECONDS = 10


def _inspect_for_status(name):
    now = time.monotonic()
    with _lock:
        hit = _inspect_memo.get(name)
        if hit and now - hit[0] < INSPECT_MEMO_SECONDS:
            if isinstance(hit[1], AddonError):
                raise hit[1]
            return hit[1]
    try:
        result = inspect(name)
    except AddonError as exc:
        with _lock:
            _inspect_memo[name] = (now, exc)
        raise
    with _lock:
        _inspect_memo[name] = (now, result)
    return result


def status(name, detail=True):
    """The page's picture of one add-on. `detail=False` is what any signed-in person may see (nothing about keys or files)."""
    active(name)       # notices an add-on that was removed while running (and turns it off)
    enabled = is_enabled(name)
    out = {"name": name, "title": ADDONS[name]["title"], "core_version": core_version(), "enabled": enabled,
           "active": active(name) is not None, "installed": False, "version": None, "state": "not_installed",
           "reason": None, "reason_text": None, "other_versions": [], "signed_by": None}
    if not detail:
        return {"name": name, "title": out["title"], "active": out["active"], "enabled": enabled}
    try:
        with _lock:
            loaded = _loaded.get(name)
        info = {"installed": True, "version": loaded.info["version"], "key_id": loaded.info["key_id"]} if loaded else _inspect_for_status(name)
    except AddonError as exc:
        out.update(installed=True, state="refused", reason=exc.code, reason_text=str(exc))
        return out
    if not info["installed"]:
        out["other_versions"] = info.get("other_versions", [])
        if enabled:
            out["state"] = "refused"
            out["reason"], out["reason_text"] = "not_installed", ("Turned on, but no copy of the add-on for this version is installed. "
                                                                   "Install it on the server (see the add-on page in the docs).")
        return out
    out.update(installed=True, version=info["version"], signed_by=info["key_id"], state="on" if out["active"] else "off")
    refused = _refused.get(name)
    if enabled and not out["active"]:
        out["state"] = "refused"
        out["reason"], out["reason_text"] = refused or ("not_loaded", "Turned on, but not loaded yet. Restart the service.")
    return out


def last_refusal(name):
    return _refused.get(name)


# ---------------------------------------------------------------------------------------------------------------------
# the Folder Builder unlock: a write needs a second factor at most ten minutes old (server mode)
# ---------------------------------------------------------------------------------------------------------------------
def unlock(name, sub, issuer, fingerprint, ttl=UNLOCK_TTL_SECONDS):
    now = time.monotonic()
    with _lock:
        for k in [k for k, exp in _unlocks.items() if exp <= now]:
            del _unlocks[k]
        if len(_unlocks) >= _UNLOCK_CAP:
            del _unlocks[min(_unlocks, key=_unlocks.get)]
        _unlocks[(name, sub, issuer or "", fingerprint)] = now + ttl
    return ttl


def unlock_seconds_left(name, sub, issuer, fingerprint):
    if not sub or not fingerprint:
        return 0
    with _lock:
        exp = _unlocks.get((name, sub, issuer or "", fingerprint))
    if exp is None:
        return 0
    left = exp - time.monotonic()
    return int(left) if left > 0 else 0


def drop_unlocks(name):
    with _lock:
        for k in [k for k in _unlocks if k[0] == name]:
            del _unlocks[k]


# ---------------------------------------------------------------------------------------------------------------------
# routes and files
# ---------------------------------------------------------------------------------------------------------------------
def find_route(method, path):
    """(loaded, route, match) for the active add-on whose prefix this path is under, or None. A path under the prefix of an
    add-on that is not turned on is simply not found."""
    for name in ADDONS:
        if not path.startswith(f"{ROUTE_PREFIX}{name}/"):
            continue
        loaded = active(name)
        if loaded is None:
            return None
        for route in loaded.registration.routes:
            if route.method == method:
                m = route.pattern.match(path)
                if m:
                    return loaded, route, m
        return None
    return None


def routes_for_tests(name):
    loaded = _loaded.get(name)
    return list(loaded.registration.routes) if loaded else []


def asset_file(path):
    """The file to serve for /assets/<file> when it belongs to an active add-on's built interface, else None."""
    if not path.startswith("/assets/"):
        return None
    rel = path[len("/assets/"):]
    if "/" in rel or not rel:
        return None
    for name in ADDONS:
        loaded = active(name)
        if loaded is not None and rel in loaded.assets:
            p = Path(loaded.dir) / "ui" / "assets" / rel
            if p.is_file() and not p.is_symlink():
                return p
    return None


def audit_allowed(name, action):
    loaded = active(name)
    return bool(loaded and action in loaded.registration.audit_actions)


def notify_environment_deleted(environment_id):
    """Lets an active add-on forget what it keeps for an environment (its own credentials). Best effort; never raises."""
    for name in ADDONS:
        loaded = active(name)
        if loaded is None:
            continue
        for fn in loaded.registration.environment_deleted:
            try:
                fn(environment_id)
            except Exception as exc:  # noqa: BLE001
                engine.log_error("config", "op.warning", "An add-on could not clean up after an environment was deleted.", exc, level="WARN")


def reset_for_tests():
    with _lock:
        _loaded.clear()
        _refused.clear()
        _state_cache.clear()
        _unlocks.clear()
        _inspect_memo.clear()
    try:
        from server import obs_routes
        del obs_routes._ADDON_TEMPLATES[:]
    except ImportError:
        pass
