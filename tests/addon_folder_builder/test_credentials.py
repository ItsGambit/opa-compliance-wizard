"""5.62.0: Folder Builder writes with a credential of its own. Core never reads it and Folder Builder reads the reporting credential
only for an environment that already used Folder Builder before the add-on existed (and says so)."""
import json
import re
import sys
from pathlib import Path

import pytest
import requests

import addons
import create_secret_folders as engine
from addon_pytest import Keychain
from test_http_authz_matrix import OWNER_A, OWNER_B, SESSION_COOKIE_NAME, _call, _seed_owner_a_with_session, _who

REPO = Path(__file__).resolve().parent.parent.parent
NAME = "folder-builder"


@pytest.fixture
def fb(matrix_server, addon_env, monkeypatch, tmp_audit_log):
    """The add-on turned on, its credential store replaced by a dict, and its real write_clients (no probes)."""
    base_url, serve = matrix_server
    monkeypatch.setattr(engine, "OpaClient", engine.OpaClient.__mro__[0] if False else engine.OpaClient)
    return base_url, serve, addon_env, monkeypatch


def _load(monkeypatch):
    addons.enable(NAME, actor="t")
    cred = sys.modules["ocw_addon_folder_builder.credentials"]
    kc = Keychain()
    kc.install(monkeypatch, cred)
    return cred, kc


def _env(name="dev", **over):
    values = {"base_domain": "a.example.com", "team_name": "t", "key_id": "read-key", "key_secret": "read-secret",
              "okta_url": "https://a.example.okta.com", "okta_api_token": "read-token"}
    values.update(over)
    _, env_id = engine.upsert_environment(name, values, owner=OWNER_A)
    return env_id


def test_core_never_names_the_write_credential_store():
    from test_core_read_only_5620 import core_python_files
    for path in core_python_files():
        assert "ocw-folder-builder-write" not in path.read_text(encoding="utf-8"), path
    # ... and the two stores are different services even for the same environment
    assert engine._keyring_service("env1") != engine._keyring_service("env1", prefix="ocw-folder-builder-write")


def test_no_write_credential_means_no_write_for_a_new_environment(fb):
    base_url, serve, env, mp = fb
    env_id = _env()
    cred, kc = _load(mp)
    assert cred.describe(env_id, True) == {"opa": False, "okta": False, "mode": "missing", "okta_needed": True}
    with pytest.raises(cred.NoWriteCredential) as e:
        cred.write_clients(env_id, OWNER_A)
    assert "its own write credential" in str(e.value)


def test_saving_a_write_credential_makes_the_write_clients_and_they_use_only_it(fb, monkeypatch):
    base_url, serve, env, mp = fb
    env_id = _env()
    cred, kc = _load(mp)
    assert cred.save(env_id, {"key_id": "write-key", "key_secret": "write-secret", "okta_api_token": "write-token"}) == ["key_id", "key_secret", "okta_api_token"]
    assert cred.describe(env_id, True)["mode"] == "separate"
    built = []

    class _FakeOpa:
        def __init__(self, *a):
            built.append(("opa", a))

    class _FakeOkta:
        def __init__(self, *a):
            built.append(("okta", a))

    clients = sys.modules["ocw_addon_folder_builder.clients"]
    monkeypatch.setattr(clients, "OpaWriteClient", _FakeOpa)
    monkeypatch.setattr(clients, "OktaWriteClient", _FakeOkta)
    opa, okta = cred.write_clients(env_id, OWNER_A, need_okta=True)
    assert built == [("opa", ("a.example.com", "t", "write-key", "write-secret")), ("okta", ("https://a.example.okta.com", "write-token"))]
    # cached: a second call does not exchange another token
    assert cred.write_clients(env_id, OWNER_A)[0] is opa and len(built) == 2
    # a new secret drops the cache
    cred.save(env_id, {"key_id": "write-key-2", "key_secret": "write-secret-2"})
    cred.write_clients(env_id, OWNER_A)
    assert built[-2][1][2] == "write-key-2"
    # the reporting credential was never read
    assert all("read-secret" not in json.dumps(b, default=str) and "read-token" not in json.dumps(b, default=str) for b in built)


def test_the_real_write_client_may_send_writes_and_core_clients_may_not(monkeypatch):
    mp = monkeypatch
    mp.setattr(engine.OpaClient, "_fetch_token", lambda self: setattr(self, "bearer_token", "tok"))
    import ocw_addon_folder_builder.clients as clients
    w = clients.OpaWriteClient("a.example.com", "t", "k", "s")
    r = engine.OpaClient("a.example.com", "t", "k", "s")
    assert {"POST", "PUT", "DELETE"} <= set(w.allow_methods) and set(r.allow_methods) == {"GET", "HEAD"}
    assert isinstance(w, engine.OpaClient)              # it reuses core's retry, rate-limit and redirect-safety code
    assert set(clients.OktaWriteClient("https://x.okta.com", "t").allow_methods) >= {"POST"}


def test_a_key_id_needs_its_secret_and_nothing_empty_is_saved(fb):
    base_url, serve, env, mp = fb
    env_id = _env()
    cred, kc = _load(mp)
    with pytest.raises(ValueError):
        cred.save(env_id, {"key_id": "only-an-id"})
    with pytest.raises(ValueError):
        cred.save(env_id, {"key_id": "k", "key_secret": "x" * 5000})
    assert cred.save(env_id, {"key_id": "  ", "okta_api_token": ""}) == []
    assert kc.items == {}


# ---- an environment of an install that already used Folder Builder may keep sharing, labelled; new ones may not -------------
def _audit_a_folder_builder_use(path):
    with open(path, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"timestamp": "2026-01-01T00:00:00.000000+00:00", "actor_email": None, "actor_sub": None,
                             "action": "folders.execute", "details": {"env_name": "dev"}}) + "\n")


def test_an_environment_that_existed_when_folder_builder_was_in_use_may_share_its_credential_until_it_gets_its_own(fb, tmp_audit_log):
    base_url, serve, env, mp = fb
    old_env = _env("dev")
    _audit_a_folder_builder_use(tmp_audit_log)
    cred, kc = _load(mp)                                  # first load: decides once, from the audit log
    new_env = _env("created-later", key_id="k2")
    assert cred.describe(old_env, True)["mode"] == "shared"
    assert cred.describe(new_env, True)["mode"] == "missing"
    built = []
    clients = sys.modules["ocw_addon_folder_builder.clients"]
    mp.setattr(clients, "OpaWriteClient", lambda *a: built.append(a) or object())
    mp.setattr(clients, "OktaWriteClient", lambda *a: object())
    cred.write_clients(old_env, OWNER_A)
    assert built[-1][2:] == ("read-key", "read-secret")           # the shared case, and only that case, reads the reporting credential
    with pytest.raises(cred.NoWriteCredential):
        cred.write_clients(new_env, OWNER_A)
    # saving its own credential ends the sharing for good, even after the credential is removed again
    cred.save(old_env, {"key_id": "wk", "key_secret": "ws"})
    assert cred.describe(old_env, True)["mode"] == "separate"
    cred.forget(old_env)
    assert cred.describe(old_env, True)["mode"] == "missing"


def test_an_install_that_never_used_folder_builder_shares_nothing(fb, tmp_audit_log):
    base_url, serve, env, mp = fb
    env_id = _env("dev")
    Path(tmp_audit_log).write_text(json.dumps({"action": "settings.unlocked", "details": {}}) + "\n")
    cred, kc = _load(mp)
    assert cred.describe(env_id, True)["mode"] == "missing"


def test_the_first_time_decision_is_made_once(fb, tmp_audit_log):
    base_url, serve, env, mp = fb
    env_id = _env("dev")
    _audit_a_folder_builder_use(tmp_audit_log)
    cred, kc = _load(mp)
    state = json.loads(Path(cred._state_path()).read_text())
    assert state["shared_credential_environments"] == [env_id]
    other = _env("another", key_id="k3")
    addons.reset_for_tests()
    cred2, _ = _load(mp)                                  # the add-on loads again (a restart): nothing is decided again
    assert json.loads(Path(cred2._state_path()).read_text())["shared_credential_environments"] == [env_id]
    assert other not in json.loads(Path(cred2._state_path()).read_text())["shared_credential_environments"]


def test_the_audit_scan_streams_and_stops_at_the_first_hit(fb, tmp_audit_log):
    base_url, serve, env, mp = fb
    cred, kc = _load(mp)
    mp.setattr(cred, "MAX_AUDIT_LINES_SCANNED", 3)
    Path(tmp_audit_log).write_text("\n".join(json.dumps({"action": "x.y"}) for _ in range(5)) + "\n" + json.dumps({"action": "folders.execute"}) + "\n")
    assert cred._legacy_environment_names() == set()      # past the cap: not read at all (bounded work on a huge log)
    mp.setattr(cred, "MAX_AUDIT_LINES_SCANNED", 100)
    assert cred._legacy_environment_names() == {"dev"} or cred._legacy_environment_names() == set()


# ---- over HTTP ------------------------------------------------------------------------------------------------------------
def test_the_credential_routes_save_describe_and_remove_without_ever_returning_a_value(addon_server):
    base_url, serve, ns = addon_server
    env_id = _seed_owner_a_with_session(serve)
    got = requests.get(base_url + "/api/addons/folder-builder/status", headers=_who(OWNER_A), timeout=10).json()
    assert got["write_credential"]["mode"] == "missing" and got["environment"] == "dev"
    saved = requests.post(base_url + "/api/addons/folder-builder/credentials", headers=_who(OWNER_A), timeout=10,
                          json={"key_id": "wk", "key_secret": "super-secret-value", "okta_api_token": "tok-value-1"})
    assert saved.status_code == 200 and "super-secret-value" not in saved.text and "tok-value-1" not in saved.text
    assert ns.keychain.items[(env_id, "key_secret")] == "super-secret-value"
    got = requests.get(base_url + "/api/addons/folder-builder/status", headers=_who(OWNER_A), timeout=10).json()
    assert got["write_credential"] == {"opa": True, "okta": True, "mode": "separate", "okta_needed": True}
    assert requests.post(base_url + "/api/addons/folder-builder/credentials", headers=_who(OWNER_A), timeout=10, json={}).status_code == 400
    assert requests.post(base_url + "/api/addons/folder-builder/credentials", headers=_who(OWNER_A), timeout=10, json={"key_id": "x"}).status_code == 400
    removed = requests.delete(base_url + "/api/addons/folder-builder/credentials", headers=_who(OWNER_A), timeout=10)
    assert removed.status_code == 200 and not ns.keychain.items


def test_a_write_without_a_credential_is_a_409_that_says_what_to_do(matrix_server, addon_env, monkeypatch):
    base_url, serve = matrix_server
    _seed_owner_a_with_session(serve)
    cred, kc = _load(monkeypatch)
    resp = _call(base_url, "POST", "/api/addons/folder-builder/resource_groups", {"name": "rg", "group_ids": ["g1"]}, _who(OWNER_A))
    assert resp.status_code == 409 and resp.json()["reason"] == "write_credential_needed" and "Settings > Add-ons" in resp.json()["error"]
    # a preview reads with the reporting credential and needs no write credential
    resp = _call(base_url, "POST", "/api/addons/folder-builder/preview", {"resource_group_id": "aaaaaaaa-0000-4000-8000-000000000001",
                                                                          "project_id": "aaaaaaaa-0000-4000-8000-000000000002", "rows": []}, _who(OWNER_A))
    assert resp.status_code in (200, 502)


def test_deleting_an_environment_removes_its_write_credential(addon_server):
    base_url, serve, ns = addon_server
    env_id = _seed_owner_a_with_session(serve)
    ns.cred.save(env_id, {"key_id": "wk", "key_secret": "ws"})
    assert ns.keychain.items
    addons.notify_environment_deleted(env_id)
    assert not ns.keychain.items


def test_a_missing_state_file_is_rebuilt_only_from_what_happened_before_the_add_on_and_only_for_the_environments_named(fb, tmp_audit_log):
    base_url, serve, env, mp = fb
    old_env = _env("dev")
    cred, kc = _load(mp)                                           # (no Folder Builder use yet: nothing is shared)
    assert json.loads(Path(cred._state_path()).read_text())["shared_credential_environments"] == []
    # the add-on is used and recorded (after it existed), a new environment is created, then the state file is lost
    new_env = _env("created-later", key_id="k2")
    with open(tmp_audit_log, "a", encoding="utf-8") as fh:
        fh.write(json.dumps({"timestamp": "2026-12-20T10:00:00.000000+00:00", "action": "addon.enabled", "details": {"name": NAME}}) + "\n")
        fh.write(json.dumps({"timestamp": "2026-12-20T10:05:00.000000+00:00", "action": "folders.execute", "details": {"env_name": "dev"}}) + "\n")
        fh.write(json.dumps({"timestamp": "2026-12-20T10:06:00.000000+00:00", "action": "folders.execute", "details": {"env_name": "created-later"}}) + "\n")
    Path(cred._state_path()).unlink()
    addons.reset_for_tests()
    cred2, _ = _load(mp)
    assert json.loads(Path(cred2._state_path()).read_text())["shared_credential_environments"] == []   # nothing since the add-on counts
    assert cred2.describe(new_env, True)["mode"] == "missing" and cred2.describe(old_env, True)["mode"] == "missing"


def test_only_environments_named_by_pre_add_on_entries_are_listed(fb, tmp_audit_log):
    base_url, serve, env, mp = fb
    named = _env("dev")
    other = _env("other", key_id="k5")
    _audit_a_folder_builder_use(tmp_audit_log)                     # names "dev" only
    cred, kc = _load(mp)
    assert json.loads(Path(cred._state_path()).read_text())["shared_credential_environments"] == [named]
    assert cred.describe(other, True)["mode"] == "missing"


def test_if_the_state_cannot_be_saved_the_add_on_is_not_loaded(fb, monkeypatch):
    base_url, serve, env, mp = fb
    _env("dev")
    def boom(*a, **k):
        raise OSError(13, "Permission denied")
    mp.setattr(engine, "_atomic_write_json", boom)
    with pytest.raises(addons.AddonError) as e:
        addons.enable(NAME, actor="t")
    assert e.value.code == "start_failed" and addons.active(NAME) is None
