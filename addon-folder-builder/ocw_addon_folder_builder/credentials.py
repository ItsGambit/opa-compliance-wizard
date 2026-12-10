"""Folder Builder: the separate write credential (5.62.0).

Core reads with the environment's reporting credential and never writes. Folder Builder writes with a credential of its own,
kept in the operating system's credential store under a service name that only this add-on uses
(`ocw-folder-builder-write:<environment id>`), so the reporting credential can be as narrow as the vendors allow.

  * New setups: no write credential means no write. The page asks for one (an OPA service-user key, and an Okta API token if
    the environment creates Okta groups) and says why.
  * Existing environments of an install that used Folder Builder before 5.62.0 may keep using their one credential for writes,
    shown as "same credential as reporting" with a recommendation to split. Which environments qualify is decided ONCE, when the
    add-on is first turned on (`ensure_state`), from what the audit log already records; an environment created later never does.

Nothing here reads core's reporting secrets except in that legacy case, and core has no code that reads this credential.
"""
import json
import os
import threading
import time

import create_secret_folders as engine

from . import clients

KEYRING_PREFIX = "ocw-folder-builder-write"
FIELDS = ("key_id", "key_secret", "okta_api_token")
STATE_FILE = "addon_folder_builder.json"
# The audit actions that mean Folder Builder wrote something before it became an add-on.
LEGACY_ACTIONS = ("resource_group.create", "project.create", "policy.create", "policy.update", "group.create",
                  "service_account.join_group", "folders.execute", "folder.delete", "group.remove_member")
MAX_AUDIT_LINES_SCANNED = 5_000_000
MAX_CACHED_CLIENTS = 16

_lock = threading.RLock()
_client_cache = {}   # (environment_id, fingerprint) -> (opa, okta)


class NoWriteCredential(Exception):
    """The environment has no credential Folder Builder may write with."""


# -- the credential store (these three are what tests replace) -----------------------------------------------------------
def _service(environment_id):
    return engine._keyring_service(environment_id, prefix=KEYRING_PREFIX)


def _kr_get(environment_id, field):
    if not engine.KEYRING_AVAILABLE:
        return None
    value = engine._keyring_get_raw(_service(environment_id), field)
    if value:
        engine._remember_secret(value)
    return value or None


def _kr_set(environment_id, field, value):
    engine._require_keyring()
    engine._remember_secret(value)
    engine.keyring.set_password(_service(environment_id), field, value)


def _kr_delete(environment_id, field):
    if not engine.KEYRING_AVAILABLE:
        return
    try:
        engine.keyring.delete_password(_service(environment_id), field)
    except Exception:  # noqa: BLE001 - a missing entry is not an error
        pass


# -- state: which environments may keep one credential --------------------------------------------------------------------
def _state_path():
    return os.path.join(engine._data_dir(), STATE_FILE)


def _read_state():
    try:
        with open(_state_path(), encoding="utf-8") as fh:
            data = json.load(fh)
        return data if isinstance(data, dict) else None
    except (OSError, ValueError):
        return None


def _legacy_environment_names():
    """Names of the environments the audit log shows Folder Builder was used on BEFORE the add-on existed: entries older than the first
    entry that mentions an add-on (installed, enabled, unlocked, credential saved...), or all of them when there is none yet. Streams the
    file (never loads it) and gives up after MAX_AUDIT_LINES_SCANNED lines. Returns a set of display names."""
    first_addon_entry = None
    earliest = {}                  # environment name -> timestamp of its oldest Folder Builder entry
    try:
        needles = tuple(f'"action":"{a}"' for a in LEGACY_ACTIONS) + tuple(f'"action": "{a}"' for a in LEGACY_ACTIONS)
        with open(engine._audit_log_path(), encoding="utf-8", errors="replace") as fh:
            for i, line in enumerate(fh):
                if i >= MAX_AUDIT_LINES_SCANNED:
                    break
                is_addon = '"action":"addon.' in line or '"action": "addon.' in line or "folder_builder.unlocked" in line
                if not is_addon and not any(n in line for n in needles):
                    continue
                try:
                    entry = json.loads(line)
                except ValueError:
                    continue
                stamp = str(entry.get("timestamp") or "")
                action = str(entry.get("action") or "")
                if action.startswith("addon.") or action == "folder_builder.unlocked":
                    if first_addon_entry is None or stamp < first_addon_entry:
                        first_addon_entry = stamp
                elif action in LEGACY_ACTIONS:
                    name = (entry.get("details") or {}).get("env_name")
                    if isinstance(name, str) and name and (name not in earliest or stamp < earliest[name]):
                        earliest[name] = stamp
    except OSError:
        return set()
    return {n for n, stamp in earliest.items() if first_addon_entry is None or stamp < first_addon_entry}


def ensure_state():
    """Run when the add-on loads. The first time ever, records which environments may keep sharing the reporting credential: only those
    the audit log shows Folder Builder was used on before the add-on existed, never one created (or first used) since. If the record cannot
    be saved the add-on does NOT load (an empty, unsaved list would be rebuilt later from a log that by then holds newer entries)."""
    with _lock:
        if _read_state() is not None:
            return
        names = _legacy_environment_names()
        legacy = sorted(i for i, meta in engine.list_all_environments().items() if meta.get("name") in names) if names else []
        data = {"schema": 1, "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "shared_credential_environments": legacy}
        engine._atomic_write_json(_state_path(), data, mode=0o640)     # may raise: then the add-on is refused, not loaded


def shared_credential_allowed(environment_id):
    state = _read_state() or {}
    return environment_id in (state.get("shared_credential_environments") or [])


def retire_shared_credential(environment_id):
    """Called once a separate write credential is saved: the environment never goes back to the shared one."""
    with _lock:
        state = _read_state()
        if state is None:
            return
        ids = [i for i in (state.get("shared_credential_environments") or []) if i != environment_id]
        state["shared_credential_environments"] = ids
        engine._atomic_write_json(_state_path(), state, mode=0o640)


# -- reading and saving -------------------------------------------------------------------------------------------------
def describe(environment_id, has_okta_url):
    """What the page shows: {"opa": bool, "okta": bool, "mode": "separate" | "shared" | "missing"} (no values)."""
    opa = bool(_kr_get(environment_id, "key_id") and _kr_get(environment_id, "key_secret"))
    okta = bool(_kr_get(environment_id, "okta_api_token"))
    if opa:
        return {"opa": True, "okta": okta, "mode": "separate", "okta_needed": bool(has_okta_url)}
    if shared_credential_allowed(environment_id):
        return {"opa": True, "okta": bool(has_okta_url), "mode": "shared", "okta_needed": bool(has_okta_url)}
    return {"opa": False, "okta": False, "mode": "missing", "okta_needed": bool(has_okta_url)}


def save(environment_id, values):
    """Stores the fields given (non-empty strings). A separate OPA pair needs both key_id and key_secret together."""
    clean = {k: v.strip() for k, v in values.items() if k in FIELDS and isinstance(v, str) and v.strip()}
    if ("key_id" in clean) != ("key_secret" in clean):
        raise ValueError("Enter the OPA key id and the key secret together.")
    for field, value in clean.items():
        if len(value) > 2000:
            raise ValueError(f"{field} is too long.")
    for field, value in clean.items():
        _kr_set(environment_id, field, value)
    if "key_id" in clean:
        retire_shared_credential(environment_id)
    _drop_cached(environment_id)
    return sorted(clean)


def forget(environment_id):
    for field in FIELDS:
        _kr_delete(environment_id, field)
    _drop_cached(environment_id)


def _drop_cached(environment_id):
    with _lock:
        for key in [k for k in _client_cache if k[0] == environment_id]:
            del _client_cache[key]


# -- the write clients ---------------------------------------------------------------------------------------------------
def write_clients(environment_id, owner, need_okta=False):
    """(opa_write_client, okta_write_client or None). Builds them from the write credential; for an environment that may still
    share one credential, from the reporting credential (and only then). Cached per environment (one token exchange, not one per
    request); a saved credential or a deleted environment drops the entry. Raises NoWriteCredential."""
    meta = engine.list_all_environments().get(environment_id)
    if meta is None:
        raise NoWriteCredential("This environment no longer exists.")
    key_id, key_secret = _kr_get(environment_id, "key_id"), _kr_get(environment_id, "key_secret")
    okta_token = _kr_get(environment_id, "okta_api_token")
    if not (key_id and key_secret):
        if not shared_credential_allowed(environment_id):
            raise NoWriteCredential("Folder Builder needs its own write credential for this environment. Add it under Settings > Add-ons.")
        shared = engine.get_environment_credentials_by_id(environment_id, owner=owner)
        key_id, key_secret = shared.get("key_id") or "", shared.get("key_secret") or ""
        okta_token = okta_token or shared.get("okta_api_token") or ""
        if not (key_id and key_secret):
            raise NoWriteCredential("This environment has no OPA credential saved.")
    fingerprint = (meta["base_domain"], meta["team_name"], meta.get("okta_url") or "", key_id, hash(key_secret), hash(okta_token or ""))
    cache_key = (environment_id, fingerprint)
    with _lock:
        cached = _client_cache.get(cache_key)
    if cached is None:
        opa = clients.OpaWriteClient(meta["base_domain"], meta["team_name"], key_id, key_secret)
        okta = clients.OktaWriteClient(meta["okta_url"], okta_token) if (meta.get("okta_url") and okta_token) else None
        with _lock:
            _drop_cached(environment_id)
            while len(_client_cache) >= MAX_CACHED_CLIENTS:
                del _client_cache[next(iter(_client_cache))]
            _client_cache[cache_key] = (opa, okta)
        cached = (opa, okta)
    opa, okta = cached
    if need_okta and okta is None:
        raise NoWriteCredential("Creating a group needs an Okta API token for writing. Add it under Settings > Add-ons.")
    return opa, okta
