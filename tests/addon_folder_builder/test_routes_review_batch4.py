"""The Folder Builder add-on's routes, from batch 4 of the 2026-10-05 external review (ENG2-02, ENG2-05, ENG2-06): a same-named folder
elsewhere is shown and never adopted, a policy write is serialised and compared before the PUT, malformed input is a 400 before any write,
and an execute still audits when its results file cannot be written. Moved here from tests/test_review_batch4_engine.py with the routes;
the bodies are unchanged apart from the add-on's address and the way a client double is handed to the add-on."""
import json
import threading
import time

import pytest

import create_secret_folders as engine
import ocw_addon_folder_builder.plan as fb_plan  # noqa: F401
from test_http_authz_matrix import ADMIN, FOLDER, OWNER_A, PROJ, RG, _call, _seed_owner_a_with_session, _who  # noqa: F401
from test_review_batch4_engine import FolderClient


def test_preview_route_shows_name_in_use(addon_server):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    with serve._sessions_lock:
        serve._sessions[OWNER_A]["client"] = FolderClient()
    resp = _call(base_url, "POST", "/api/addons/folder-builder/preview",
                 {"resource_group_id": RG, "project_id": PROJ, "rows": [{"path": "Prod/DB"}, {"path": "prod"}]},
                 _who(OWNER_A))
    assert resp.status_code == 200, resp.text
    tree = {t["path"]: t for t in resp.json()["tree"]}
    assert tree["Prod/DB"]["exists"] is False and tree["Prod/DB"]["name_in_use_at"] == "Dev/DB"
    assert tree["Prod"]["name_in_use_at"] is None
    assert resp.json()["case_variants"] == [["Prod", "prod"]]


class PolicyClient:
    def __init__(self, policy, folder_name="FolderName", changes_between_gets=False):
        self.policy = policy
        self.folder_name = folder_name
        self.changes_between_gets = changes_between_gets
        self.gets = 0
        self.puts = []

    def get_folder(self, rg, proj, folder_id):
        if folder_id != FOLDER:
            raise engine.OpaApiError(404, "get_folder", "not found")
        return {"id": FOLDER, "name": self.folder_name}

    def get_security_policy(self, policy_id):
        self.gets += 1
        policy = json.loads(json.dumps(self.policy))
        if self.changes_between_gets and self.gets >= 2:
            policy["principals"]["user_groups"] = []  # someone removed the group in the OPA console
        return policy

    def update_security_policy(self, policy_id, body, rate_limit_wait=True):
        self.put_waits = getattr(self, "put_waits", []) + [rate_limit_wait]
        self.puts.append(body)
        self.policy = body

    def wait_for_rate_limit(self):
        self.waits = getattr(self, "waits", 0) + 1
        return 0.0

    def create_security_policy(self, body):
        return {**body, "id": "new-policy"}


def _policy(rg=RG, extra_principal_key=False):
    principals = {"user_groups": [{"id": "g-keep", "name": "Keep"}], "workload_roles": []}
    if extra_principal_key:
        principals["future_kind"] = [{"id": "x"}]
    return {"id": "pol", "name": "P", "active": True, "type": "default", "resource_group": {"id": rg, "name": "RG"},
            "principals": principals, "rules": []}


def _assign(base_url, body):
    return _call(base_url, "POST", f"/api/addons/folder-builder/resource_groups/{RG}/projects/{PROJ}/folders/{FOLDER}/policy", body,
                 _who(OWNER_A))


def _with_client(serve, client, ns=None):
    with serve._sessions_lock:
        serve._sessions[OWNER_A]["client"] = client
    if ns is not None:   # the add-on writes with its own client (a double standing in for it here)
        ns.cred.write_clients = lambda env_id, owner, need_okta=False: (client, None)


BASE_BODY = {"mode": "existing", "policy_id": "pol", "privileges": {"list": True}, "group_refs": [{"id": "g-new", "name": "New"}]}


def test_a_policy_changed_between_read_and_write_is_not_overwritten(addon_server):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    client = PolicyClient(_policy(), changes_between_gets=True)
    _with_client(serve, client, ns)
    resp = _assign(base_url, BASE_BODY)
    assert resp.status_code == 409 and "changed in OPA" in resp.json()["error"]
    assert client.puts == []


def test_a_normal_assignment_keeps_unknown_principal_keys_and_uses_opas_folder_name(addon_server):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    client = PolicyClient(_policy(extra_principal_key=True), folder_name="RealName")
    _with_client(serve, client, ns)
    resp = _assign(base_url, {**BASE_BODY, "folder_name": "SpoofedName"})
    assert resp.status_code == 200, resp.text
    put = client.puts[0]
    assert put["principals"]["future_kind"] == [{"id": "x"}]
    assert [g["id"] for g in put["principals"]["user_groups"]] == ["g-keep", "g-new"]
    selector = put["rules"][0]["resource_selector"]["selectors"][0]["selector"]["secret_folder"]
    assert selector == {"id": FOLDER, "name": "RealName"}
    assert put["rules"][0]["name"] == "RealName-access"


def test_a_policy_from_another_resource_group_is_refused(addon_server):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    client = PolicyClient(_policy(rg="some-other-rg"))
    _with_client(serve, client, ns)
    resp = _assign(base_url, BASE_BODY)
    assert resp.status_code == 400 and client.puts == []


@pytest.mark.parametrize("override", [
    {"privileges": {"secret_reveal": "false"}},          # a non-empty string used to GRANT
    {"privileges": ["list"]},
    {"group_refs": [{"name": "no id"}]},
    {"group_refs": "g1"},
    {"workload_role_refs": [{"id": "../x"}]},
    {"mfa": {"reauth_seconds": 30, "acr_values": "x", "extra": 1}},  # used to be a TypeError -> 500
    {"mfa": {"reauth_seconds": "30", "acr_values": "x"}},
    {"mfa": {"reauth_seconds": -1, "acr_values": "x"}},
    {"rule_name": 7},
    {"mode": "bogus"},
])
def test_malformed_assignment_input_is_a_400_before_any_write(addon_server, override):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    client = PolicyClient(_policy())
    _with_client(serve, client, ns)
    resp = _assign(base_url, {**BASE_BODY, **override})
    assert resp.status_code == 400, (override, resp.status_code, resp.text)
    assert client.puts == [] and client.gets == 0


def test_a_folder_not_in_the_project_is_refused(addon_server):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    client = PolicyClient(_policy())
    client.get_folder = lambda rg, proj, fid: (_ for _ in ()).throw(engine.OpaApiError(404, "x", "nope"))
    _with_client(serve, client, ns)
    resp = _assign(base_url, BASE_BODY)
    assert resp.status_code == 400 and client.puts == []


def test_wizard_writes_to_one_policy_are_serialised(addon_server, monkeypatch):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    inside = {"now": 0, "max": 0}
    guard = threading.Lock()

    class SlowClient(PolicyClient):
        def update_security_policy(self, policy_id, body, rate_limit_wait=True):
            with guard:
                inside["now"] += 1
                inside["max"] = max(inside["max"], inside["now"])
            time.sleep(0.2)
            with guard:
                inside["now"] -= 1
            super().update_security_policy(policy_id, body, rate_limit_wait)

    client = SlowClient(_policy())
    _with_client(serve, client, ns)
    threads = [threading.Thread(target=_assign, args=(base_url, BASE_BODY)) for _ in range(3)]
    for t in threads:
        t.start()
    for t in threads:
        t.join()
    assert inside["max"] == 1
    assert len(client.puts) == 3


def test_execute_route_still_audits_when_the_results_file_cannot_be_written(addon_server, monkeypatch, tmp_audit_log):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    _with_client(serve, FolderClient(tree={}), ns)

    def unwritable(path, results):
        raise PermissionError(13, "Permission denied")

    monkeypatch.setattr(ns.pkg.plan, "write_results_csv", unwritable)   # (the copy the server loaded, not the source tree's)
    resp = _call(base_url, "POST", "/api/addons/folder-builder/execute", {"resource_group_id": RG, "project_id": PROJ, "rows": [{"path": "A"}]},
                 _who(OWNER_A))
    assert resp.status_code == 200 and resp.json()["output_file"] is None
    actions = [json.loads(l)["action"] for l in tmp_audit_log.read_text().splitlines()]
    assert "folders.execute" in actions


@pytest.mark.parametrize("rows", [[{"path": 5}], [{"path": ["a"]}], ["A/B"], [{"path": "A", "description": 3}]])
def test_non_string_rows_are_a_400_not_a_500(addon_server, rows):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    with serve._sessions_lock:
        serve._sessions[OWNER_A]["client"] = FolderClient(tree={})
    resp = _call(base_url, "POST", "/api/addons/folder-builder/preview", {"resource_group_id": RG, "project_id": PROJ, "rows": rows}, _who(OWNER_A))
    assert resp.status_code == 400, resp.text


def test_dot_names_are_invalid_in_preview(addon_server):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    with serve._sessions_lock:
        serve._sessions[OWNER_A]["client"] = FolderClient(tree={})
    resp = _call(base_url, "POST", "/api/addons/folder-builder/preview", {"resource_group_id": RG, "project_id": PROJ, "rows": [{"path": "A/.."}]},
                 _who(OWNER_A))
    assert resp.status_code == 200
    assert resp.json()["invalid_names"] == [{"path": "A/..", "name": ".."}]


def test_policy_put_goes_out_without_rate_limit_waits_and_after_a_fresh_wait(addon_server):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    client = PolicyClient(_policy())
    _with_client(serve, client, ns)
    assert _assign(base_url, BASE_BODY).status_code == 200
    assert client.put_waits == [False] and client.waits == 1


def test_a_429_on_the_policy_put_re_waits_and_re_reads_before_retrying(addon_server):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)

    class Limited(PolicyClient):
        def update_security_policy(self, policy_id, body, rate_limit_wait=True):
            if not getattr(self, "limited_once", False):
                self.limited_once = True
                raise engine.OpaApiError(429, "u", "slow down")
            super().update_security_policy(policy_id, body, rate_limit_wait)

    client = Limited(_policy())
    _with_client(serve, client, ns)
    assert _assign(base_url, BASE_BODY).status_code == 200
    assert client.waits == 2 and client.gets == 4 and len(client.puts) == 1  # first read, 2 re-reads, final read
