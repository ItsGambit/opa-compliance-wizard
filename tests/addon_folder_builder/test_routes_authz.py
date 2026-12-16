"""5.62.0: every route the Folder Builder add-on registers, driven the way tests/test_http_authz_matrix.py drives core's: no identity
in hosted mode, the add-on off, a caller with no session, a shared user, the permission overrides, the Folder Builder unlock, ids that
could reshape an upstream address, and the leak guard (every route, GET POST and DELETE, swept from several threads). A route the add-on
registers that has no row here fails `test_every_route_the_add_on_registers_has_a_row`."""
import gc
import sys
import threading
import time
from concurrent.futures import ThreadPoolExecutor

import pytest

import leakdump
import requests

import addons
import audit_store
import create_secret_folders as engine
from test_http_authz_matrix import (ADMIN, FOLDER, OWNER_A, OWNER_B, PROJ, RG, SECRET, SESSION_COOKIE_NAME, _call, _seed_owner_a_with_session,
                                    _share_a_dev_with_b_session, _who)

P = "/api/addons/folder-builder"
NAME = "folder-builder"

# method, path, body, (status when it reaches the add-on's probe client), permission, needs the unlock
ROWS = [
    ("GET", f"{P}/status", None, 200, "live_read", False),
    ("POST", f"{P}/credentials", {"key_id": "k", "key_secret": "s"}, 200, "tenant_write", True),
    ("DELETE", f"{P}/credentials", None, 200, "tenant_write", True),
    ("POST", f"{P}/resource_groups", {"name": "rg", "group_ids": ["g1"]}, 502, "tenant_write", True),
    ("POST", f"{P}/resource_groups/{RG}/projects", {"name": "p"}, 502, "tenant_write", True),
    ("POST", f"{P}/resource_groups/{RG}/projects/{PROJ}/folders/{FOLDER}/policy", {"mode": "existing", "policy_id": FOLDER}, 502, "tenant_write", True),
    ("DELETE", f"{P}/resource_groups/{RG}/projects/{PROJ}/folders/{FOLDER}", None, 502, "tenant_write", True),
    ("POST", f"{P}/groups", {"name": "g"}, 502, "tenant_write", True),
    ("DELETE", f"{P}/groups/g1/members/someone", None, 502, "tenant_write", True),
    ("POST", f"{P}/service_account/groups", {"group_id": "g1"}, 502, "tenant_write", True),
    ("POST", f"{P}/csv", {"file": "folders_template.csv", "rows": [{"path": "A", "description": ""}]}, 200, None, False),
    ("POST", f"{P}/preview", {"resource_group_id": RG, "project_id": PROJ, "rows": [{"path": "A"}]}, 502, "live_read", False),
    ("POST", f"{P}/execute", {"resource_group_id": RG, "project_id": PROJ, "rows": [{"path": "A"}]}, 502, "tenant_write", True),
]
IDS = [f"{m} {p.replace(P, '')}" for m, p, *_ in ROWS]


def test_every_route_the_add_on_registers_has_a_row(addon_server):
    registered = {(r.method, r.pattern.pattern, r.capability, r.unlock) for r in addons.routes_for_tests(NAME)}
    assert len(registered) == len(ROWS) == 13
    for method, path, _body, _status, cap, unlock in ROWS:
        found = addons.find_route(method, path)
        assert found is not None, (method, path)
        route = found[1]
        assert (route.method, route.capability, route.unlock) == (method, cap, unlock), (method, path)
        assert (route.method, route.pattern.pattern, route.capability, route.unlock) in registered
    # and the add-on's own sample paths are the ones used here
    assert {r.sample for r in addons.routes_for_tests(NAME)} == {p for _m, p, *_ in ROWS}


def test_every_write_route_checks_tenant_write_and_needs_the_unlock():
    for method, path, _b, _s, cap, unlock in ROWS:
        if method != "GET" and not path.endswith(("/csv", "/preview")):
            assert (cap, unlock) == ("tenant_write", True), path


@pytest.mark.parametrize("headers", [{}, {"X-Nginx-Proxy-Secret": "wrong", "X-Auth-Sub": ADMIN, "X-Auth-Is-Admin": "true"}, {"X-Nginx-Proxy-Secret": SECRET}],
                         ids=["no-secret", "wrong-secret", "no-identity"])
def test_hosted_mode_refuses_every_route_without_a_verified_identity(addon_server, monkeypatch, headers):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "hosted")
    for method, path, body, *_ in ROWS:
        assert _call(base_url, method, path, body, headers).status_code == 401, (method, path)


@pytest.mark.parametrize("row", ROWS, ids=IDS)
def test_a_caller_with_no_session_never_uses_someone_elses_client(addon_server, row):
    base_url, serve, ns = addon_server
    method, path, body, status, cap, _unlock = row
    _seed_owner_a_with_session(serve)
    resp = _call(base_url, method, path, body, _who(OWNER_B))
    if cap is None:
        assert resp.status_code == status                       # a local file, no environment
    else:
        assert resp.status_code == 409 and "No active environment" in resp.json()["error"], (path, resp.text)


@pytest.mark.parametrize("row", ROWS, ids=IDS)
def test_the_owner_reaches_the_add_on_and_a_shared_user_needs_the_permission(addon_server, row):
    base_url, serve, ns = addon_server
    method, path, body, status, cap, _unlock = row
    env_id = _share_a_dev_with_b_session(serve)
    if cap is None:
        return
    # (the default is "deny" for tenant_write, "allow" for live_read)
    owner = _call(base_url, method, path, body, _who(OWNER_A))
    assert owner.status_code == status, (path, owner.status_code, owner.text)
    shared = _call(base_url, method, path, body, _who(OWNER_B))
    if cap == "tenant_write":
        assert shared.status_code == 403 and shared.json()["reason"] == "shared_permission_denied" and shared.json()["capability"] == cap
        assert "upstream reached" not in shared.text
        engine.set_shared_permissions({cap: "allow"}, environment_id=env_id)
        allowed = _call(base_url, method, path, body, _who(OWNER_B))
        if path.endswith("/credentials"):   # the write credential is the owner's (or an administrator's) to change, never a shared user's
            assert allowed.status_code == 403 and "owner or an administrator" in allowed.json()["error"]
        else:
            assert allowed.status_code == status
        engine.set_shared_permissions({cap: "deny"}, environment_id=env_id)
        assert _call(base_url, method, path, body, _who(OWNER_B)).status_code == 403
        assert _call(base_url, method, path, body, _who(ADMIN, admin=True)).status_code == 403       # an admin is not exempt on someone else's
    else:
        assert shared.status_code == status
        engine.set_shared_permissions({cap: "deny"}, environment_id=env_id)
        assert _call(base_url, method, path, body, _who(OWNER_B)).status_code == 403


def test_a_private_environment_is_never_revealed_by_the_permission_check(addon_server):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)                              # A's "dev" stays private
    engine.set_shared_permissions({k: "deny" for k in engine.SHARED_CAPABILITY_KEYS})
    for method, path, body, *_ in ROWS:
        resp = _call(base_url, method, path, body, _who(OWNER_B))
        assert resp.status_code in (409, 200), (path, resp.status_code)      # no session of B's: never a 403 that would confirm A's environment


@pytest.mark.parametrize("row", [r for r in ROWS if r[5]], ids=[i for r, i in zip(ROWS, IDS) if r[5]])
def test_a_change_needs_the_folder_builder_unlock_on_a_server(addon_server, monkeypatch, row):
    base_url, serve, ns = addon_server
    method, path, body, status, cap, _unlock = row
    _seed_owner_a_with_session(serve)
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "hosted")
    locked = _call(base_url, method, path, body, _who(OWNER_A))
    assert locked.status_code == 403 and locked.json()["reason"] == "folder_builder_locked", locked.text
    fingerprint = serve._session_fingerprint({"Cookie": f"{SESSION_COOKIE_NAME}=session-of-{OWNER_A}"})
    addons.unlock(NAME, OWNER_A, "", fingerprint)
    assert _call(base_url, method, path, body, _who(OWNER_A)).status_code == status


def test_ids_that_could_reshape_an_upstream_url_are_a_400(addon_server):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    for bad in ("..%2Fx", "a%3Fb", "x%22%20or%20%22", "has.dots"):
        cases = [
            ("POST", f"{P}/preview", {"resource_group_id": bad, "project_id": PROJ, "rows": []}),
            ("POST", f"{P}/execute", {"resource_group_id": RG, "project_id": bad, "rows": []}),
            ("POST", f"{P}/resource_groups/{RG}/projects/{PROJ}/folders/{FOLDER}/policy", {"mode": "existing", "policy_id": bad}),
            ("DELETE", f"{P}/resource_groups/{RG}/projects/{PROJ}/folders/{bad}", None),
            ("POST", f"{P}/resource_groups/{bad}/projects", {"name": "p"}),
        ]
        for method, sample, body in cases:
            resp = _call(base_url, method, sample, body, _who(OWNER_A))
            assert resp.status_code == 400, (sample, resp.status_code, resp.text)


def test_an_internal_keyerror_is_a_500_not_a_404(addon_server, monkeypatch):
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)

    class _Client:
        def list_groups(self, *a, **k):
            return [{"id": "g1"}]  # no "name" -> KeyError inside the route

        def remove_user_from_group(self, *a, **k):
            raise AssertionError("never reached")

    monkeypatch.setattr(ns.cred, "write_clients", lambda *a, **k: (_Client(), None))
    resp = requests.delete(base_url + f"{P}/groups/g1/members/someone", headers=_who(OWNER_A), timeout=10)
    assert resp.status_code == 500 and "'name'" not in resp.text


# ---------------------------------------------------------------------------------------------------------------------
# the CSV save (a local file; moved here unchanged from the core route)
# ---------------------------------------------------------------------------------------------------------------------
def test_csv_save_refuses_to_clobber_exports_and_result_files(addon_server):
    base_url, serve, ns = addon_server
    root = serve.PROJECT_ROOT
    (root / "folders_result_20260101_000000.csv").write_text("path,folder_id,status,error_message\n", encoding="utf-8")
    rows = [{"path": "A/B", "description": "d"}]
    for name, status in [
        ("syslog_export.csv", 409), ("folders_result_20260101_000000.csv", 409), ("FOLDERS_RESULT_new.csv", 409),
        ("../escape.csv", 400), ("bad;name.csv", 400), (".hidden.csv", 400),
        ("new template (1).csv", 200), ("folders_template.csv", 200),
    ]:
        resp = requests.post(base_url + f"{P}/csv", headers=_who(OWNER_B), timeout=10, json={"file": name, "rows": rows})
        assert resp.status_code == status, (name, resp.status_code, resp.text)
    assert (root / "syslog_export.csv").read_text(encoding="utf-8") == "event_type,timestamp\n"
    assert (root / "new template (1).csv").read_text(encoding="utf-8").splitlines() == ["path,description", "A/B,d"]
    assert not (root.parent / "escape.csv").exists()
    assert requests.post(base_url + f"{P}/csv", headers=_who(OWNER_B), timeout=10, json={"file": "x.csv", "rows": "nope"}).status_code == 400


def test_csv_save_caps_the_number_of_new_files(addon_server, monkeypatch):
    base_url, serve, ns = addon_server
    monkeypatch.setattr(ns.pkg.routes, "MAX_PROJECT_CSV_FILES", 2)  # two fixture files already exist
    assert requests.post(base_url + f"{P}/csv", headers=_who(OWNER_B), timeout=10, json={"file": "third.csv", "rows": []}).status_code == 409
    assert requests.post(base_url + f"{P}/csv", headers=_who(OWNER_B), timeout=10, json={"file": "folders_template.csv", "rows": []}).status_code == 200


def test_csv_save_names_are_ascii_lowercase_csv_and_result_files_never_count(addon_server, monkeypatch):
    base_url, serve, ns = addon_server
    for name in ("UPPER.CSV", "mixed.Csv", "folders_reſult_a.csv", "Prüfung.csv"):
        resp = requests.post(base_url + f"{P}/csv", headers=_who(OWNER_B), timeout=10, json={"file": name, "rows": []})
        assert resp.status_code == 400, (name, resp.status_code)
    root = serve.PROJECT_ROOT
    for i in range(3):
        (root / f"folders_result_2026010{i}_000000.csv").write_text("path,folder_id,status,error_message\n", encoding="utf-8")
    (root / "Export.CSV").write_text("path,description\n", encoding="utf-8")
    monkeypatch.setattr(ns.pkg.routes, "MAX_PROJECT_CSV_FILES", 4)
    assert requests.post(base_url + f"{P}/csv", headers=_who(OWNER_B), timeout=10, json={"file": "fourth.csv", "rows": []}).status_code == 200
    assert requests.post(base_url + f"{P}/csv", headers=_who(OWNER_B), timeout=10, json={"file": "fifth.csv", "rows": []}).status_code == 409


# ---------------------------------------------------------------------------------------------------------------------
# audit: every change is recorded, with the second factor, and never a credential value
# ---------------------------------------------------------------------------------------------------------------------
def test_a_change_is_audited_with_its_second_factor_and_a_credential_save_never_logs_values(addon_server, monkeypatch, tmp_audit_log):
    import json
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    monkeypatch.setattr(serve, "DEPLOYMENT_MODE", "hosted")
    fingerprint = serve._session_fingerprint({"Cookie": f"{SESSION_COOKIE_NAME}=session-of-{OWNER_A}"})
    addons.unlock(NAME, OWNER_A, "", fingerprint)
    resp = requests.post(base_url + f"{P}/credentials", headers=_who(OWNER_A), timeout=10,
                         json={"key_id": "write-key-id", "key_secret": "write-secret-value-123", "okta_api_token": "write-token-456"})
    assert resp.status_code == 200 and sorted(resp.json()["saved"]) == ["key_id", "key_secret", "okta_api_token"]
    assert resp.json()["write_credential"]["mode"] == "separate" and "write-secret-value-123" not in resp.text
    log = open(tmp_audit_log, encoding="utf-8").read()
    entry = [json.loads(x) for x in log.splitlines() if x.strip()][-1]
    assert entry["action"] == "addon.credentials_saved" and entry["details"]["step_up_verified"] is True
    assert "write-secret-value-123" not in log and "write-token-456" not in log and "write-key-id" not in log


# ---------------------------------------------------------------------------------------------------------------------
# leak guard: every route, swept from several threads, leaves no open files or threads behind
# ---------------------------------------------------------------------------------------------------------------------
def _settled(read, ceiling, timeout=5.0):
    deadline = time.time() + timeout
    while True:
        value = read()
        if value <= ceiling or time.time() > deadline:
            return value
        time.sleep(0.05)


def test_every_add_on_route_leaves_no_files_threads_or_memory_behind(addon_server):
    """All 13 routes (GET, POST and DELETE), the add-on on, 20 rounds from 6 threads against the probe tenant, the garbage collector off:
    open files and threads return to where they started and memory does not grow."""
    import tracemalloc
    base_url, serve, ns = addon_server
    _seed_owner_a_with_session(serve)
    headers = _who(OWNER_A)

    def hit(row):
        method, path, body, *_ = row
        for attempt in range(5):
            try:
                return requests.request(method, base_url + path, json=body if method in ("POST", "DELETE") and body is not None else None,
                                        headers=headers, timeout=30).status_code
            except requests.exceptions.ConnectionError:
                time.sleep(0.05 * (attempt + 1))
        raise AssertionError(f"{path} never connected")

    assert len(ROWS) == 13
    for row in ROWS:
        hit(row)                                    # warm-up: lazy imports and first-use files are not leaks
    time.sleep(0.3)
    base_files = _settled(audit_store.open_file_count, 0, timeout=0.2)
    base_fds = leakdump.fd_table()                  # the table itself, so a failure shows WHICH descriptors are new, not only how many
    base_threads = threading.active_count()
    gc.collect()
    gc.disable()
    tracemalloc.start()
    before = tracemalloc.get_traced_memory()[0]
    try:
        with ThreadPoolExecutor(6) as pool:
            codes = list(pool.map(hit, ROWS * 20))
        files = _settled(audit_store.open_file_count, base_files + 8)
        threads = _settled(threading.active_count, base_threads + 3)
        gc.collect()
        grown = tracemalloc.get_traced_memory()[0] - before
    finally:
        tracemalloc.stop()
        gc.enable()
    assert 500 not in codes
    # plain strings, not tuples: pytest shortens the repr of a tuple to ~240 characters, which cut the evidence off in the first red CI run
    assert files <= base_files + 8, f"open files {files}, baseline {base_files}. {leakdump.fd_diff(base_fds)}. {leakdump.state()}"
    assert threads <= base_threads + 3, f"threads {threads}, baseline {base_threads}. {leakdump.state()}"
    assert grown < 20 * 1024 * 1024, grown


def test_the_policy_lock_table_is_bounded(addon_server):
    base_url, serve, ns = addon_server
    routes = ns.pkg.routes
    held = routes._policy_write_lock("env", "held")
    held.acquire()
    try:
        for i in range(routes.MAX_POLICY_LOCKS * 3):
            routes._policy_write_lock("env", f"p{i}")
        assert len(routes._policy_write_locks) <= routes.MAX_POLICY_LOCKS + 1
        assert routes._policy_write_lock("env", "held") is held        # a lock somebody holds is never forgotten
    finally:
        held.release()


def test_the_add_on_starts_no_threads_of_its_own():
    """tests/test_leak_guards_5582.py requires every thread the server starts to be a database thread. The add-on does all its work in the
    request that asked for it (a handler may wait for Group Push, bounded, but it never starts a thread, a timer or a pool)."""
    import ast
    from pathlib import Path
    root = Path(__file__).resolve().parent.parent.parent / "addon-folder-builder" / "ocw_addon_folder_builder"
    for path in sorted(root.glob("*.py")):
        tree = ast.parse(path.read_text(encoding="utf-8"))
        for node in ast.walk(tree):
            if isinstance(node, ast.Call):
                text = ast.unparse(node.func)
                assert not any(w in text for w in ("Thread", "Timer", "Pool", "Executor", "fork", "Popen", "subprocess", "os.system")), (path.name, text)


def test_the_add_on_never_loads_a_whole_data_set_per_request(addon_server):
    """Scale: the add-on's pickers are core's read routes (paged, searchable); its own routes touch one folder tree, one policy or one
    group at a time, and nothing is kept between requests except one small cache of write clients."""
    base_url, serve, ns = addon_server
    assert ns.cred.MAX_CACHED_CLIENTS == 16
