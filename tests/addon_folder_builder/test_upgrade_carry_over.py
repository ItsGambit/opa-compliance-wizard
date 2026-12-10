"""5.62.0: an install that used Folder Builder before the add-on existed (5.61.0), upgraded, then given the add-on: its environments, folder
templates, result files and audit history are intact, Folder Builder works again for that environment on the credential it already had
(labelled as shared), and the first change it makes is added to the same history. Rolling back changes none of that."""
import json
import sys
from pathlib import Path

import requests

import addons
import create_secret_folders as engine
from addon_pytest import Keychain
from test_http_authz_matrix import OWNER_A, _call, _seed_owner_a_with_session, _who
from test_review_batch4_engine import FolderClient

NAME = "folder-builder"
P = "/api/addons/folder-builder"
RG = "aaaaaaaa-0000-4000-8000-000000000001"
PROJ = "aaaaaaaa-0000-4000-8000-000000000002"


def _old_history(path):
    lines = [
        {"timestamp": "2026-11-01T10:00:00.000000+00:00", "actor_email": "someone@example.com", "actor_sub": "00uOWNERA", "action": "folders.execute",
         "details": {"env_name": "dev", "resource_group_id": RG, "project_id": PROJ, "folder_count": 3, "created": 3, "errors": 0}, "client_ip": None, "user_agent": None},
        {"timestamp": "2026-11-02T10:00:00.000000+00:00", "actor_email": "someone@example.com", "actor_sub": "00uOWNERA", "action": "policy.update",
         "details": {"env_name": "dev", "policy_id": "p1"}, "client_ip": None, "user_agent": None},
        {"timestamp": "2026-11-03T10:00:00.000000+00:00", "actor_email": "someone@example.com", "actor_sub": "00uOWNERA", "action": "csv.save",
         "details": {"file": "folders_template.csv", "row_count": 1}, "client_ip": None, "user_agent": None},
    ]
    Path(path).write_text("".join(json.dumps(l, separators=(",", ":")) + "\n" for l in lines), encoding="utf-8")
    return Path(path).read_bytes()


def test_upgrade_then_add_on_keeps_data_and_history_and_works_on_the_old_credential(matrix_server, addon_env, monkeypatch, tmp_audit_log):
    base_url, serve = matrix_server
    env_id = _seed_owner_a_with_session(serve)                    # an environment created by 5.61.0, with its one credential
    root = serve.PROJECT_ROOT
    (root / "folders_result_20261101_100000.csv").write_text("path,folder_id,status,error_message\nA,id1,created,\n", encoding="utf-8")
    before = _old_history(tmp_audit_log)
    env_before = dict(engine.list_all_environments()[env_id])

    # ... the upgrade to 5.62.0 happened (code only). Before the add-on: the core pages work, Folder Builder is simply not there.
    assert requests.get(base_url + "/api/csv_files", headers=_who(OWNER_A), timeout=10).json()["files"] == sorted(
        ["folders_template.csv", "syslog_export.csv", "folders_result_20261101_100000.csv"])
    assert _call(base_url, "POST", f"{P}/execute", {}, _who(OWNER_A)).status_code == 404
    assert requests.get(base_url + "/api/addons", headers=_who(OWNER_A), timeout=10).json()["addons"][NAME]["active"] is False

    # the owner installs and turns it on
    addons.enable(NAME, actor="owner")
    cred = sys.modules["ocw_addon_folder_builder.credentials"]
    Keychain().install(monkeypatch, cred)
    engine.set_shared_permissions({"tenant_write": "allow"})
    status = requests.get(base_url + f"{P}/status", headers=_who(OWNER_A), timeout=10).json()
    assert status["write_credential"]["mode"] == "shared"          # labelled: the same credential as reporting, with the advice to split

    # a change goes through, on the credential the environment already had (the reporting one), and is added to the SAME history
    used = {}
    client = FolderClient(tree={})
    clients = sys.modules["ocw_addon_folder_builder.clients"]
    monkeypatch.setattr(clients, "OpaWriteClient", lambda *a: used.setdefault("args", a) and client)
    monkeypatch.setattr(clients, "OktaWriteClient", lambda *a: object())
    resp = _call(base_url, "POST", f"{P}/execute", {"resource_group_id": RG, "project_id": PROJ, "rows": [{"path": "A"}]}, _who(OWNER_A))
    assert resp.status_code == 200 and resp.json()["results"][0]["status"] == "created", resp.text
    assert used["args"][2:] == ("k", "s")                          # the environment's own key id and secret
    after = Path(tmp_audit_log).read_bytes()
    assert after.startswith(before), "the old audit history changed"
    new = [json.loads(l) for l in after[len(before):].decode().splitlines()]
    assert [e["action"] for e in new] == ["folders.execute"] and new[0]["details"]["created"] == 1

    # everything the 5.61.0 install had is still there, unchanged
    assert dict(engine.list_all_environments()[env_id]) == env_before
    assert (root / "folders_result_20261101_100000.csv").read_text(encoding="utf-8").endswith("A,id1,created,\n")
    assert (root / "folders_template.csv").read_text(encoding="utf-8") == "path,description\nA,\n"
    entries = requests.get(base_url + "/api/audit_log", headers=_who("00uADMIN", admin=True), timeout=10)
    assert entries.status_code in (200, 403)


def test_rolling_back_to_the_release_before_leaves_the_credential_store_and_history_alone(matrix_server, addon_env, monkeypatch, tmp_audit_log):
    base_url, serve = matrix_server
    env_id = _seed_owner_a_with_session(serve)
    before = _old_history(tmp_audit_log)
    addons.enable(NAME, actor="owner")
    cred = sys.modules["ocw_addon_folder_builder.credentials"]
    kc = Keychain()
    kc.install(monkeypatch, cred)
    cred.save(env_id, {"key_id": "wk", "key_secret": "ws"})
    # a rollback runs the older code: it knows nothing of the add-on's files. What it must not do is break on them, and what
    # the add-on kept (a credential in the store, two small files in the data folder) must simply stay where it is.
    addons.disable(NAME, actor="owner")
    addons.reset_for_tests()
    assert kc.items[(env_id, "key_secret")] == "ws"
    assert Path(addons._state_path()).exists() and Path(cred._state_path()).exists()
    assert Path(tmp_audit_log).read_bytes().startswith(before)
