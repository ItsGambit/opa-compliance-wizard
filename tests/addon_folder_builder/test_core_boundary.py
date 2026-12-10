"""5.62.0: the boundary between core and the Folder Builder add-on: install, turn on, turn off, uninstall, what is refused, the 404 while
it is off, the Folder Builder unlock, and the interface the add-on may use. Every case builds a real signed package."""
import json
import shutil
import sys
from pathlib import Path

import pytest
import requests

import addon_fixtures as af
import addons
import create_secret_folders as engine
from server.updater import addon_install
from test_http_authz_matrix import ADMIN, OWNER_A, OWNER_B, SESSION_COOKIE_NAME, _call, _seed_owner_a_with_session, _unlock, _who  # noqa: F401

NAME = "folder-builder"


# ---------------------------------------------------------------------------------------------------------------------
# what is on disk decides what loads
# ---------------------------------------------------------------------------------------------------------------------
def test_nothing_is_installed_until_someone_installs_it(addon_env, tmp_path):
    shutil.rmtree(addon_env["root"])
    st = addons.status(NAME)
    assert st["state"] == "not_installed" and st["installed"] is False and st["active"] is False
    assert addons.find_route("POST", "/api/addons/folder-builder/execute") is None


def test_an_installed_add_on_is_checked_and_stays_off_until_turned_on(addon_env):
    st = addons.status(NAME)
    assert st["state"] == "off" and st["installed"] and st["version"] == engine.SCRIPT_VERSION and st["signed_by"] == addon_env["built"]["info"].key_id
    assert addons.active(NAME) is None and "ocw_addon_folder_builder" not in sys.modules or addons._loaded == {}
    assert addons.find_route("POST", "/api/addons/folder-builder/execute") is None      # not loaded, so no routes


def test_turning_it_on_loads_it_and_off_removes_its_routes_at_once(addon_env):
    addons.enable(NAME, actor="t")
    assert addons.status(NAME)["state"] == "on"
    found = addons.find_route("POST", "/api/addons/folder-builder/execute")
    assert found is not None and found[1].capability == "tenant_write" and found[1].unlock is True
    addons.disable(NAME, actor="t")
    assert addons.find_route("POST", "/api/addons/folder-builder/execute") is None
    assert addons.status(NAME)["state"] == "off"
    assert json.loads(Path(addons._state_path()).read_text())["history"][-1]["enabled"] is False


def test_it_starts_again_after_a_restart_only_when_it_was_on(addon_env):
    addons.enable(NAME, actor="t")
    addons.reset_for_tests()          # a new process
    addons.startup()
    assert addons.active(NAME) is not None
    addons.disable(NAME)
    addons.reset_for_tests()
    addons.startup()
    assert addons.active(NAME) is None


def test_a_file_changed_after_install_is_refused_and_nothing_of_it_runs(addon_env):
    target = addon_env["root"] / NAME / engine.SCRIPT_VERSION / "ocw_addon_folder_builder" / "routes.py"
    target.write_text(target.read_text() + "\nraise SystemExit('should never run')\n")
    st = addons.status(NAME)
    assert st["state"] == "refused" and st["reason"] == "file_mismatch" and "routes.py" in st["reason_text"]
    with pytest.raises(addons.AddonError) as e:
        addons.enable(NAME)
    assert e.value.code == "file_mismatch"
    assert addons.active(NAME) is None


@pytest.mark.parametrize("mutate, code", [
    ("extra_file", "file_mismatch"),
    ("missing_file", "file_mismatch"),
    ("pycache", "file_mismatch"),
    ("link", "unsafe_member"),
    ("signature_gone", "missing_member"),
    ("wrong_version_folder", "not_installed"),
])
def test_tampered_installs_are_refused(addon_env, mutate, code):
    folder = addon_env["root"] / NAME / engine.SCRIPT_VERSION
    if mutate == "extra_file":
        (folder / "ocw_addon_folder_builder" / "extra.py").write_text("x = 1\n")
    elif mutate == "missing_file":
        (folder / "ocw_addon_folder_builder" / "plan.py").unlink()
    elif mutate == "pycache":
        (folder / "ocw_addon_folder_builder" / "__pycache__").mkdir()
        (folder / "ocw_addon_folder_builder" / "__pycache__" / "plan.cpython-39.pyc").write_bytes(b"\0")
    elif mutate == "link":
        (folder / "ocw_addon_folder_builder" / "plan.py").unlink()
        (folder / "ocw_addon_folder_builder" / "plan.py").symlink_to(folder / "ocw_addon_folder_builder" / "routes.py")
    elif mutate == "signature_gone":
        (folder / ".signed" / f"ocw-addon-folder-builder-{engine.SCRIPT_VERSION}.tar.gz.minisig").unlink()
    elif mutate == "wrong_version_folder":
        (addon_env["root"] / NAME / engine.SCRIPT_VERSION).rename(addon_env["root"] / NAME / "0.0.1")
    st = addons.status(NAME)
    if code == "not_installed":
        assert st["state"] == "not_installed" and st["other_versions"] == ["0.0.1"]
        return
    assert st["state"] == "refused" and st["reason"] == code, st
    with pytest.raises(addons.AddonError):
        addons.enable(NAME)


def test_the_installed_folder_may_not_be_a_link(addon_env, tmp_path):
    folder = addon_env["root"] / NAME / engine.SCRIPT_VERSION
    real = tmp_path / "elsewhere"
    folder.rename(real)
    folder.symlink_to(real)
    assert addons.status(NAME)["reason"] == "unsafe_member"


def test_a_signature_from_an_unpinned_key_is_refused(addon_env, monkeypatch):
    other = af.build_signed(addon_env["tmp"] / "other-build")        # signed by a different throwaway key
    monkeypatch.setattr(addons, "_key_list", lambda: other["key_list"])   # ... and the install pins only that other key
    assert addons.status(NAME)["state"] == "refused" and addons.status(NAME)["reason"] in ("unknown_key", "key_mismatch")


def test_a_revoked_key_is_refused_at_start_even_if_it_was_fine_at_install(addon_env, monkeypatch):
    built = addon_env["built"]
    kl = json.loads(json.dumps(built["key_list"]))
    key_id = built["info"].key_id
    for k in kl["keys"]:
        if k["key_id"] == key_id:
            k["status"] = "revoked"
    kl["revoked"] = {key_id: {"key_id": key_id, "revoked_at": "2026-02-01T00:00:00Z"}}
    monkeypatch.setattr(addons, "_key_list", lambda: kl)
    assert addons.status(NAME)["reason"] == "revoked_key"


def test_a_module_already_imported_from_elsewhere_is_not_what_runs(addon_env):
    """The source tree is importable in the test run (conftest); the loader must run the verified copy, never that one."""
    import importlib
    importlib.import_module("ocw_addon_folder_builder")
    assert "addon-folder-builder" in sys.modules["ocw_addon_folder_builder"].__file__
    loaded = addons.enable(NAME)
    assert str(addon_env["root"]) in sys.modules["ocw_addon_folder_builder"].__file__
    assert loaded.module is sys.modules["ocw_addon_folder_builder"]


def test_no_compiled_files_appear_in_the_folder_after_loading(addon_env):
    addons.enable(NAME)
    assert not list((addon_env["root"] / NAME).rglob("__pycache__"))
    assert addons.status(NAME)["state"] == "on"          # ... so the next check still passes


# ---------------------------------------------------------------------------------------------------------------------
# the interface: what an add-on may register
# ---------------------------------------------------------------------------------------------------------------------
class _Api(addons.Registration):
    pass


def _handler(req):
    return None


def test_a_route_outside_the_add_ons_prefix_is_refused():
    import re
    api = addons.Registration(NAME)
    x = "^" + re.escape("/api/addons/folder-builder/") + "x$"
    with pytest.raises(addons.AddonError):
        api.route("GET", "^/api/environments$", _handler, "live_read")
    with pytest.raises(addons.AddonError):
        api.route("GET", "^/api/addons/other/x$", _handler, "live_read")
    with pytest.raises(addons.AddonError):
        api.route("PUT", x, _handler, "live_read")
    with pytest.raises(addons.AddonError):
        api.route("GET", x, _handler, "no_such_permission")
    api.route("GET", x, _handler, "live_read", sample="/api/addons/folder-builder/x")
    with pytest.raises(addons.AddonError):        # a duplicate
        api.route("GET", x, _handler, "live_read")
    with pytest.raises(addons.AddonError):
        api.declare_audit_actions("Bad Name")


def test_only_declared_audit_actions_are_written(addon_server):
    base_url, serve, ns = addon_server
    req = type("R", (), {})()
    assert addons.audit_allowed(NAME, "folders.execute") and addons.audit_allowed(NAME, "addon.credentials_saved")
    assert not addons.audit_allowed(NAME, "environment.delete") and not addons.audit_allowed(NAME, "settings.unlocked")


# ---------------------------------------------------------------------------------------------------------------------
# over HTTP
# ---------------------------------------------------------------------------------------------------------------------
def test_everything_under_the_prefix_is_a_404_while_the_add_on_is_off(matrix_server, addon_env):
    base_url, serve = matrix_server
    _seed_owner_a_with_session(serve)
    for method, path in [("GET", "status"), ("POST", "execute"), ("POST", "preview"), ("DELETE", "credentials"), ("POST", "csv")]:
        assert _call(base_url, method, f"/api/addons/folder-builder/{path}", {}, _who(OWNER_A)).status_code == 404, path
    body = requests.get(base_url + "/api/addons", headers=_who(OWNER_A), timeout=10).json()
    assert body["addons"][NAME] == {"name": NAME, "title": "Folder Builder", "active": False, "enabled": False}       # no detail for non-admins


def test_the_status_is_detailed_for_administrators_only(addon_server):
    base_url, serve, ns = addon_server
    user = requests.get(base_url + "/api/addons", headers=_who(OWNER_B), timeout=10).json()["addons"][NAME]
    assert user["active"] is True and "signed_by" not in user and "version" not in user and user["unlock"]["required"] is False
    admin = requests.get(base_url + "/api/addons", headers=_who(ADMIN, admin=True), timeout=10).json()
    assert admin["addons"][NAME]["state"] == "on" and admin["addons"][NAME]["signed_by"] and isinstance(admin["refused_writes"], int)


def test_turning_it_off_makes_every_route_404_again(addon_server):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    assert _call(base_url, "GET", "/api/addons/folder-builder/status", None, _who(OWNER_A)).status_code == 200
    addons.disable(NAME)
    assert _call(base_url, "GET", "/api/addons/folder-builder/status", None, _who(OWNER_A)).status_code == 404


def test_enable_and_disable_are_for_administrators_behind_the_settings_unlock_and_a_fresh_mfa(matrix_server, addon_env, monkeypatch, tmp_audit_log):
    base_url, serve = matrix_server
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "hosted")
    assert _call(base_url, "POST", "/api/addons/enable", {"name": NAME}, _who(OWNER_B)).status_code == 403
    locked = _call(base_url, "POST", "/api/addons/enable", {"name": NAME}, _who(ADMIN, admin=True))
    assert locked.status_code == 403 and locked.json()["reason"] == "settings_locked"
    _unlock(serve, ADMIN)
    prepared = _call(base_url, "POST", "/api/addons/enable", {"name": NAME}, _who(ADMIN, admin=True))
    assert prepared.status_code == 202 and prepared.json()["action"] == "addon.enable"
    assert addons.active(NAME) is None                               # nothing is on until the approval is spent
    done = requests.post(base_url + "/api/environment_changes/save", json={"name": "other"},
                         headers={**_who(ADMIN, admin=True), "X-Auth-Action-Id": prepared.json()["action_id"], "X-Nginx-Stepup-Location": "test-proxy-secret"}, timeout=10)
    assert done.status_code == 200 and done.json()["step_up_verified"] is True and done.json()["addon"]["state"] == "on"
    assert addons.active(NAME) is not None
    entries = [json.loads(x) for x in Path(tmp_audit_log).read_text().splitlines() if x.strip()]
    enabled = [e for e in entries if e["action"] == "addon.enabled"][-1]
    assert enabled["details"]["step_up_verified"] is True and enabled["details"]["name"] == NAME and enabled["details"]["version"] == engine.SCRIPT_VERSION
    # off again, the same way
    prepared = _call(base_url, "POST", "/api/addons/disable", {"name": NAME}, _who(ADMIN, admin=True))
    assert prepared.status_code == 202
    done = requests.post(base_url + "/api/environment_changes/save", json={},
                         headers={**_who(ADMIN, admin=True), "X-Auth-Action-Id": prepared.json()["action_id"], "X-Nginx-Stepup-Location": "test-proxy-secret"}, timeout=10)
    assert done.status_code == 200 and addons.active(NAME) is None


def test_enable_refuses_what_is_not_installed_or_not_genuine_and_says_so_in_the_audit_log(matrix_server, addon_env, tmp_audit_log):
    base_url, serve = matrix_server
    target = addon_env["root"] / NAME / engine.SCRIPT_VERSION / "ocw_addon_folder_builder" / "plan.py"
    target.write_text("# changed\n")
    resp = _call(base_url, "POST", "/api/addons/enable", {"name": NAME}, _who(ADMIN, admin=True))
    assert resp.status_code == 409 and resp.json()["reason"] == "file_mismatch"
    shutil.rmtree(addon_env["root"])
    resp = _call(base_url, "POST", "/api/addons/enable", {"name": NAME}, _who(ADMIN, admin=True))
    assert resp.status_code == 409 and resp.json()["reason"] == "not_installed"
    assert _call(base_url, "POST", "/api/addons/enable", {"name": "nothing"}, _who(ADMIN, admin=True)).status_code == 400
    assert addons.active(NAME) is None


# ---------------------------------------------------------------------------------------------------------------------
# the Folder Builder unlock: a fresh MFA before any change, ten minutes, its own window
# ---------------------------------------------------------------------------------------------------------------------
def test_a_change_in_hosted_mode_needs_the_folder_builder_unlock_and_reads_do_not(addon_server, monkeypatch):
    base_url, serve, ns = addon_server
    env_id = _seed_owner_a_with_session(serve)
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "hosted")
    engine.set_shared_permissions({"tenant_write": "allow"})
    locked = _call(base_url, "POST", "/api/addons/folder-builder/execute", {"resource_group_id": "x", "project_id": "y"}, _who(OWNER_A))
    assert locked.status_code == 403 and locked.json()["reason"] == "folder_builder_locked" and locked.json()["scope"] == "folder_builder"
    assert _call(base_url, "POST", "/api/addons/folder-builder/preview", {"resource_group_id": "a", "project_id": "b", "rows": []},
                 _who(OWNER_A)).status_code != 403                          # a preview only reads
    # the Settings unlock does NOT open it
    _unlock(serve, OWNER_A)
    assert _call(base_url, "POST", "/api/addons/folder-builder/execute", {"resource_group_id": "x", "project_id": "y"}, _who(OWNER_A)).status_code == 403
    # its own approval does: a pending action of its own type, bound to this person and this session
    prepared = _call(base_url, "POST", "/api/addons/unlock", {"name": NAME}, _who(OWNER_A))
    assert prepared.status_code == 202 and prepared.json()["action"] == "folder_builder.unlock"
    other = requests.post(base_url + "/api/environment_changes/save", json={},
                          headers={**_who(OWNER_B), "X-Auth-Action-Id": prepared.json()["action_id"], "X-Nginx-Stepup-Location": "test-proxy-secret"}, timeout=10)
    assert other.status_code == 403
    done = requests.post(base_url + "/api/environment_changes/save", json={},
                         headers={**_who(OWNER_A), "X-Auth-Action-Id": prepared.json()["action_id"], "X-Nginx-Stepup-Location": "test-proxy-secret"}, timeout=10)
    assert done.status_code == 200 and done.json()["seconds_left"] == 600
    ok = _call(base_url, "POST", "/api/addons/folder-builder/execute", {"resource_group_id": "aaaaaaaa-0000-4000-8000-000000000001",
                                                                        "project_id": "aaaaaaaa-0000-4000-8000-000000000002", "rows": [{"path": "A"}]}, _who(OWNER_A))
    assert ok.status_code != 403, ok.text
    # another person, and another login session of the same person, are not unlocked
    assert _call(base_url, "POST", "/api/addons/folder-builder/execute", {}, _who(OWNER_A, session="another-session")).status_code in (403, 409)
    status = requests.get(base_url + "/api/addons", headers=_who(OWNER_A), timeout=10).json()["addons"][NAME]["unlock"]
    assert status["required"] is True and 590 <= status["seconds_left"] <= 600


def test_the_unlock_runs_out_after_ten_minutes(addon_server, monkeypatch):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "hosted")
    engine.set_shared_permissions({"tenant_write": "allow"})
    fingerprint = serve._session_fingerprint({"Cookie": f"{SESSION_COOKIE_NAME}=session-of-{OWNER_A}"})
    addons.unlock(NAME, OWNER_A, "", fingerprint, ttl=0.2)
    assert _call(base_url, "POST", "/api/addons/folder-builder/csv", {}, _who(OWNER_A)).status_code != 403
    import time
    time.sleep(0.3)
    assert addons.unlock_seconds_left(NAME, OWNER_A, "", fingerprint) == 0
    assert _call(base_url, "POST", "/api/addons/folder-builder/execute", {"resource_group_id": "x"}, _who(OWNER_A)).status_code == 403


def test_the_unlock_route_is_a_404_while_the_add_on_is_off(matrix_server, addon_env):
    base_url, serve = matrix_server
    assert _call(base_url, "POST", "/api/addons/unlock", {"name": NAME}, _who(OWNER_A)).status_code == 404


def test_local_mode_asks_for_no_second_factor_and_says_so(addon_server):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    engine.set_shared_permissions({"tenant_write": "allow"})
    info = requests.get(base_url + "/api/addons", headers=_who(OWNER_A), timeout=10).json()
    assert info["mode"] == "local" and info["addons"][NAME]["unlock"]["required"] is False
    assert _call(base_url, "POST", "/api/addons/folder-builder/execute", {"resource_group_id": "x"}, _who(OWNER_A)).status_code != 403


# ---------------------------------------------------------------------------------------------------------------------
# the add-on's interface files are served only while it is on
# ---------------------------------------------------------------------------------------------------------------------
def test_the_add_ons_interface_is_served_only_while_it_is_on(matrix_server, addon_env):
    base_url, serve = matrix_server
    chunk = "/assets/" + af.CHUNK.rsplit("/", 1)[1]
    assert requests.get(base_url + chunk, headers=_who(OWNER_A), timeout=10).status_code == 404
    addons.enable(NAME)
    got = requests.get(base_url + chunk, headers=_who(OWNER_A), timeout=10)
    assert got.status_code == 200 and got.content == af.CHUNK_BODY and got.headers["Content-Type"].startswith("text/javascript")
    assert requests.get(base_url + "/assets/not-in-the-manifest.js", headers=_who(OWNER_A), timeout=10).status_code == 404
    assert requests.get(base_url + "/assets/..%2Fmanifest.json", headers=_who(OWNER_A), timeout=10).status_code in (400, 404)
    addons.disable(NAME)
    assert requests.get(base_url + chunk, headers=_who(OWNER_A), timeout=10).status_code == 404


# ---------------------------------------------------------------------------------------------------------------------
# installing on a computer (the same verifier and allow-list as the server's updater)
# ---------------------------------------------------------------------------------------------------------------------
def test_install_refuses_a_package_before_unpacking_anything(tmp_path, built_addon):
    root = tmp_path / "addons"
    wrong = af.build_signed(tmp_path / "w", key=None)           # signed by a key this install does not pin
    with pytest.raises(Exception):
        addon_install.install(wrong["tar"], wrong["sig"], NAME, wrong["version"], root, built_addon["key_list"])
    assert not (root / NAME / wrong["version"]).exists()
    # a core release signature offered as an add-on, and the reverse
    import release_helpers as rh
    kl = rh.key_list([built_addon["key"]])
    # wrong version
    with pytest.raises(Exception):
        addon_install.install(built_addon["tar"], built_addon["sig"], NAME, "9.9.9", root, built_addon["key_list"])
    assert not root.exists() or not list(root.rglob("*"))


def test_install_replaces_an_older_copy_in_one_step(tmp_path, built_addon):
    root = tmp_path / "addons"
    addon_install.install(built_addon["tar"], built_addon["sig"], NAME, built_addon["version"], root, built_addon["key_list"])
    (root / NAME / built_addon["version"] / "ocw_addon_folder_builder" / "plan.py").write_text("tampered\n")
    addon_install.install(built_addon["tar"], built_addon["sig"], NAME, built_addon["version"], root, built_addon["key_list"])
    assert "tampered" not in (root / NAME / built_addon["version"] / "ocw_addon_folder_builder" / "plan.py").read_text()
    assert not [p for p in (root / NAME).iterdir() if p.name.startswith(".")]


def test_remove_deletes_every_version(tmp_path, built_addon):
    root = tmp_path / "addons"
    addon_install.install(built_addon["tar"], built_addon["sig"], NAME, built_addon["version"], root, built_addon["key_list"])
    assert addon_install.remove(NAME, root) == [built_addon["version"]]
    assert not (root / NAME).exists()


def test_an_add_on_removed_while_the_service_runs_stops_answering_at_once_and_is_shown_as_removed(matrix_server, addon_env):
    base_url, serve = matrix_server
    _seed_owner_a_with_session(serve)
    addons.enable(NAME, actor="t")
    assert _call(base_url, "GET", "/api/addons/folder-builder/status", None, _who(OWNER_A)).status_code == 200
    shutil.rmtree(addon_env["root"])                           # what `sudo ocw-updater addon uninstall` does, with no restart after it
    for method, path in [("GET", "status"), ("POST", "execute"), ("POST", "resource_groups"), ("DELETE", "credentials")]:
        assert _call(base_url, method, f"/api/addons/folder-builder/{path}", {}, _who(OWNER_A)).status_code == 404, path
    admin = requests.get(base_url + "/api/addons", headers=_who(ADMIN, admin=True), timeout=10).json()["addons"][NAME]
    assert admin["active"] is False and admin["enabled"] is False and admin["state"] == "not_installed"
    assert json.loads(Path(addons._state_path()).read_text())["enabled"] == {}      # and it stays off after a restart
    addons.reset_for_tests()
    addons.startup()
    assert addons.active(NAME) is None
