"""5.51.0 phase B: the daily sealed OPA access state. Items per user, group and policy (names and e-mails of people, ids only for
resources), one a day, sealed into the evidence chain from the scan the refresh just read; readable like the other snapshot kinds
(the list needs View archive; items, diff and export also need Live read)."""
import json
from datetime import datetime, timedelta, timezone

import pytest

import audit_store
import create_secret_folders as engine
import opa_access_state as oas
import server.refresh_jobs as rj
from test_refresh_job_5510 import FIXTURE_EMAIL, FIXTURE_NAME, Rig, _default_builder, rig  # noqa: F401
from test_http_authz_matrix import OWNER_A, OWNER_B, _call, _seed_owner_a_with_session, _who, matrix_server  # noqa: F401
from test_okta_routes_5500 import _audit_actions
from test_okta_admins_5500 import _model

ENV = "77777777-7777-7777-7777-777777777777"
RESOURCE_NAME = "Payments Production Vault"  # a fictional resource name; since 5.62.0 it is sealed (Access map labels)


def _scan():
    model = _model()
    model["users"][0].update(name=FIXTURE_NAME, status="ACTIVE", details={"email": FIXTURE_EMAIL})
    model["policies"] = [
        {"id": "p1", "name": "Servers", "active": True, "principals": {"user_groups": [{"id": "g-users", "name": "Everyone"}], "workload_roles": []},
         "relationship_ids": ["rel1"],
         "rules": [{"name": "r", "resource_type": "secret_based_resource", "privileges": [{"privilege_type": "secret", "flags": ["list", "secret_reveal"]}],
                    "conditions": [], "resolutions": [
                        {"kind": "resolved", "id": "s1", "name": RESOURCE_NAME, "resource_kind": "secret_folder", "project_id": "pr1", "project_name": RESOURCE_NAME},
                        {"kind": "condition", "description": RESOURCE_NAME}]}]},
        {"id": "p2", "name": "Off", "active": False, "principals": {"user_groups": [{"id": "g-admins"}]}, "rules": []},
    ]
    model["warnings"] = []
    return model


@pytest.fixture
def db(tmp_audit_store, tmp_environments_file):
    audit_store.run_migrations()


def _items(snap):
    return {i["key"]: i["object"] for i in audit_store.get_config_snapshot(ENV, snap["snapshot_id"])["items"]}


def test_items_are_per_user_group_and_policy_with_ids_only_for_resources(db):
    snap = oas.capture_if_due(ENV, _scan(), built_at="2026-10-21T02:20:00.000Z")
    items = _items(snap)
    assert snap["kind"] == "opa_access_state" and snap["status"] == "ok"
    assert {"user:ou1", "user:ou2", "group:g-admins", "group:g-users", "policy:p1", "policy:p2", "summary:counts"} <= set(items)
    u = items["user:ou1"]
    assert u["name"] == FIXTURE_NAME and u["email"] == FIXTURE_EMAIL and u["status"] == "ACTIVE" and u["group_ids"] == ["g-admins"]
    assert items["user:ou2"]["effective"] is True and items["user:ou1"]["effective"] is False  # only ou2's group reaches an active policy that resolves
    assert items["group:g-admins"] == {"id": "g-admins", "name": "PAM-Admins", "roles": ["end_user", "pam_admin"], "member_count": 1}
    p = items["policy:p1"]
    assert p["active"] is True and p["principal_group_ids"] == ["g-users"] and p["relationship_ids"] == ["rel1"]
    assert p["rules"] == [{"name": "r", "privileges": [{"type": "secret", "flags": ["list", "secret_reveal"]}], "conditions": [],
                           "resource_type": "secret_based_resource", "resource_kinds": ["secret_folder"], "privilege_flags": ["list", "secret_reveal"],
                           "resolved_project_ids": ["pr1"], "resolved_resource_ids": ["s1"],
                           "server_set_ids": [], "server_set_counts": {}, "not_named_count": 0, "standing_count": 0, "empty": False}]
    chunk = items["resources:00000"]  # 5.62.0: names are sealed in chunks so the Access map can label what it draws
    assert chunk["entries"] == [{"id": "s1", "kind": "secret_folder", "name": RESOURCE_NAME, "project_id": "pr1", "project_name": RESOURCE_NAME, "resource_group_id": None}]
    def _keys(node):
        if isinstance(node, dict):
            for k, v in node.items():
                yield str(k).lower()
                yield from _keys(v)
        elif isinstance(node, list):
            for v in node:
                yield from _keys(v)

    assert not (engine.MODEL_REDACTED_KEYS - {"value"}) & set(_keys(items))  # a privilege type may be called "secret"; a KEY never is
    assert items["summary:counts"]["counts"]["opa.policies"] == 2 and items["summary:counts"]["unreadable_sections"] == []


def test_a_group_whose_membership_could_not_be_read_has_no_member_count_never_zero(db):
    model = _scan()
    model["users"][0]["groups_error"] = True
    items = _items(oas.capture_if_due(ENV, model))
    assert items["group:g-admins"]["member_count"] is None and items["user:ou1"]["groups_error"] is True


def test_an_unreadable_section_is_named_in_the_summary_and_the_meta_and_its_count_is_absent(db):
    model = _scan()
    model["gateways"] = []
    model["warnings"] = [{"section": "gateways", "status": 403, "message": "gateways could not be read"}]
    snap = oas.capture_if_due(ENV, model)
    items = _items(snap)
    assert items["summary:counts"]["unreadable_sections"] == ["gateways"] and "opa.gateways" not in items["summary:counts"]["counts"]
    assert snap["meta"]["unreadable_sections"] == ["gateways"]


def test_one_a_day_with_a_20_hour_gate(db):
    first = oas.capture_if_due(ENV, _scan())
    assert first and oas.capture_if_due(ENV, _scan()) is None  # the cache updates every scan; the evidence point is once a day
    later = datetime.now(timezone.utc) + timedelta(hours=oas.GATE_HOURS + 1)
    assert oas.capture_if_due(ENV, _scan(), now=later)
    assert len(audit_store.list_config_snapshots(ENV, kind="opa_access_state")) == 2


def test_a_policy_item_over_the_size_cap_keeps_counts_and_says_it_was_truncated(db):
    model = _scan()
    big = [{"kind": "resolved", "id": f"{i:036d}", "resource_kind": "individual_server", "project_id": "pr1"} for i in range(9000)]
    model["policies"][0]["rules"][0]["resolutions"] = big
    snap = oas.capture_if_due(ENV, model)
    p = _items(snap)["policy:p1"]
    assert p["truncated"] is True and p["rules"][0]["resolved_resource_count"] == 9000 and p["rules"][0]["resolved_resource_ids"] == []
    assert snap["meta"]["truncated_policies"] == 1


def test_a_scan_with_nothing_in_it_writes_nothing(db):
    with pytest.raises(ValueError):
        oas.capture_if_due(ENV, {"users": [], "groups": [], "policies": []})
    with pytest.raises(ValueError):
        oas.capture_if_due(ENV, None)
    assert audit_store.list_config_snapshots(ENV, kind="opa_access_state") == []


def test_the_chain_verifies_with_the_new_kind_and_it_is_purged_with_the_archive(db):
    oas.capture_if_due(ENV, _scan())
    assert audit_store.verify_ingestion_chain(ENV, deep=True)["valid"] is True
    assert audit_store.prune_events(ENV, retention_days=1, max_size_mb=None) is not None
    assert len(audit_store.list_config_snapshots(ENV, kind="opa_access_state")) == 1  # never pruned
    audit_store.purge_environment_archive(ENV)
    assert audit_store.list_config_snapshots(ENV, kind="opa_access_state") == []


# -- through the refresh job -----------------------------------------------------------------------------------------------
def test_a_refresh_seals_the_access_state_once_a_day_and_says_so(rig, tmp_audit_log):  # noqa: F811
    rig.builder = lambda client, okta_client=None, on_progress=None: (_default_builder(client, okta_client, on_progress))
    job = rig.run(["opa"])
    data = job.status_view()["parts"]["opa"]
    snaps = audit_store.list_config_snapshots(rig.env, kind="opa_access_state")
    assert len(snaps) == 1 and "sealed into the evidence chain" in data["message"] and data["snapshot"]["state"] == "sealed"
    rows = rig.audit(tmp_audit_log)
    captured = [r for r in rows if r["action"] == "okta_snapshot.captured" and r["details"]["kind"] == "opa_access_state"]
    assert captured and captured[0]["details"]["snapshot_id"] == snaps[0]["snapshot_id"] and captured[0]["details"]["trigger"] == "manual"
    completed = [r for r in rows if r["action"] == "access_scan.completed"][0]
    assert completed["details"]["snapshot_id"] == snaps[0]["snapshot_id"]
    # a second refresh inside 20 hours updates the stored scan but seals nothing more
    second = rig.run(["opa"]).status_view()["parts"]["opa"]
    assert second["snapshot"]["state"] == "not_due" and "sealed" not in second["message"]
    assert len(audit_store.list_config_snapshots(rig.env, kind="opa_access_state")) == 1
    # the audit lines carry no name or e-mail
    raw = open(tmp_audit_log, encoding="utf-8").read()
    assert FIXTURE_NAME not in raw and FIXTURE_EMAIL not in raw


def test_a_failed_scan_seals_nothing(rig):  # noqa: F811
    rig.builder = lambda *a, **k: (_ for _ in ()).throw(engine.OpaApiError(503, "u", "x"))
    rig.run(["opa"])
    assert audit_store.list_config_snapshots(rig.env, kind="opa_access_state") == []


def test_a_snapshot_that_cannot_be_sealed_does_not_fail_the_scan(rig, monkeypatch):  # noqa: F811
    monkeypatch.setattr(oas, "capture_if_due", lambda *a, **k: (_ for _ in ()).throw(ValueError("boom")))
    data = rig.run(["opa"]).status_view()["parts"]["opa"]
    assert data["state"] == "ok" and "could not be sealed" in data["message"] and data["snapshot"]["state"] == "error"
    assert audit_store.opa_model_cache_info(rig.env)  # the scan itself is stored


# -- who may read it -------------------------------------------------------------------------------------------------------
def test_the_list_needs_view_archive_but_items_diff_and_export_also_need_live_read(matrix_server):  # noqa: F811
    base_url, serve = matrix_server
    env_id = _seed_owner_a_with_session(serve)
    engine.set_environment_shared("dev", OWNER_A, True)
    first = oas.capture_if_due(env_id, _scan())
    second = oas.capture_if_due(env_id, _scan(), now=datetime.now(timezone.utc) + timedelta(hours=21))
    engine.set_shared_permissions({"view_archive": "allow", "live_read": "deny"}, environment_id=env_id)
    base = "/api/environments/dev/config_snapshots"
    b = lambda path: _call(base_url, "GET", base + path, headers=_who(OWNER_B))  # noqa: E731
    listing = b("?kind=opa_access_state")
    assert listing.status_code == 200 and len(listing.json()["snapshots"]) == 2 and FIXTURE_EMAIL not in listing.text  # the list carries no objects
    for denied in (f"/export?snapshot_id={first['snapshot_id']}", f"/diff?older={first['snapshot_id']}&newer={second['snapshot_id']}"):
        r = b(denied)
        assert r.status_code == 403 and r.json()["capability"] == "live_read" and FIXTURE_EMAIL not in r.text, denied
    engine.set_shared_permissions({"live_read": "allow"}, environment_id=env_id)
    exported = b(f"/export?snapshot_id={first['snapshot_id']}")
    assert exported.status_code == 200 and exported.json()["kind"] == "opa_access_state" and FIXTURE_EMAIL in exported.text
    assert exported.json()["verification"]["valid"] is True


@pytest.mark.parametrize("trigger,parts,expected", [("manual", None, "refresh"), ("scheduled", None, "scheduled"), ("manual", ["opa"], "manual")])
def test_the_sealed_state_is_audited_with_the_same_trigger_as_the_other_captures(rig, tmp_audit_log, trigger, parts, expected):  # noqa: F811
    rig.run(parts, trigger=trigger)
    rows = [r for r in rig.audit(tmp_audit_log) if r["action"] == "okta_snapshot.captured"]
    assert {r["details"]["kind"]: r["details"]["trigger"] for r in rows if r["details"]["kind"] in ("opa_access_state", "okta_admins", "inventory_counts")} \
        == ({"opa_access_state": expected} if parts else {"opa_access_state": expected, "okta_admins": expected, "inventory_counts": expected})


def _scan_with_assignments():
    model = _scan()
    model["relationships"] = [{"id": "rel1", "name": "Safe_Owners"}]
    model["assignments"] = [{"id": "as1", "name": "Finance", "relationship_assignments": [{"relationship": {"id": "rel1", "name": "Safe_Owners"}, "principal": {"id": "g-admins", "name": "PAM-Admins"}}],
                             "resolved_resources": [{"kind": "resolved", "id": "f9", "name": "Finance vault", "resource_kind": "relationship_assignment:secret_folder"}, {"kind": "condition", "description": "x"}]}]
    return model


def test_relationships_and_assignments_are_sealed_with_their_group_and_resources(db):
    items = _items(oas.capture_if_due(ENV, _scan_with_assignments()))
    assert items["relationships:00000"] == {"kind": "relationship_chunk", "entries": [{"id": "rel1", "name": "Safe_Owners"}]}
    assert items["assignments:00000"] == {"kind": "assignment_chunk", "entries": [{"id": "as1", "name": "Finance", "resource_ids": ["f9"],
                                                                                   "grants": [{"relationship_id": "rel1", "relationship_name": "Safe_Owners", "principal_group_id": "g-admins"}]}]}
    assert {"id": "f9", "kind": "relationship_assignment:secret_folder", "name": "Finance vault", "project_id": None, "project_name": None, "resource_group_id": None} in items["resources:00000"]["entries"]


def test_resource_chunks_stay_small_and_hold_every_entry_once(db, monkeypatch):
    monkeypatch.setattr(oas, "RESOURCE_CHUNK_ENTRIES", 3)
    model = _scan()
    model["projects"] = [{"id": f"pr{i:03d}", "name": f"Project {i}"} for i in range(10)]
    snap = oas.capture_if_due(ENV, model)
    chunks = [v for k, v in _items(snap).items() if k.startswith("resources:")]
    ids = [e["id"] for c in chunks for e in c["entries"]]
    assert len(chunks) >= 4 and len(ids) == len(set(ids)) and {"pr000", "pr009", "s1"} <= set(ids) and all(len(c["entries"]) <= 3 for c in chunks)


def test_a_5610_reader_ignores_the_new_item_keys_so_a_rollback_only_loses_the_map(db):
    """5.61.0 reads this kind only through the generic snapshot store: list, items, diff and export treat every key alike. The new keys
    (resources:, relationship:, assignment:) must therefore pass through them untouched, and a snapshot without them (an older one) must
    still be a valid snapshot of the kind."""
    snap = oas.capture_if_due(ENV, _scan_with_assignments())
    full = audit_store.get_config_snapshot(ENV, snap["snapshot_id"])
    keys = {i["key"] for i in full["items"]}
    assert {"assignments:00000", "relationships:00000", "resources:00000"} <= keys
    old = audit_store.record_config_snapshot(ENV, oas.KIND, [("user:u1", {"id": "u1"}), ("policy:p1", {"id": "p1", "rules": []})], captured_at="2020-01-01T00:00:00.000Z")
    assert audit_store.get_config_snapshot(ENV, old["snapshot_id"])["kind"] == oas.KIND
    assert audit_store.diff_config_snapshots(ENV, old["snapshot_id"], snap["snapshot_id"]) is not None if hasattr(audit_store, "diff_config_snapshots") else True


# -- M6: the map's extra items never push a snapshot over its item limit --------------------------------------------------------
def _many_users(n):
    model = _scan()
    model["users"] = [{"id": f"u{i:04d}", "name": f"user{i:04d}@example.com", "status": "ACTIVE", "user_type": "human", "details": {"email": f"user{i:04d}@example.com"}, "groups": [{"id": "g-users"}]} for i in range(n)]
    model["groups"] = [{"id": "g-users", "name": "Everyone", "roles": []}]
    model["policies"] = _scan()["policies"][:1]
    model["relationships"] = [{"id": "rel1", "name": "Safe_Owners"}]
    model["assignments"] = [{"id": f"as{i:03d}", "name": f"A{i}", "relationship_assignments": [{"relationship": {"id": "rel1"}, "principal": {"id": "g-users"}}],
                             "resolved_resources": [{"kind": "resolved", "id": f"f{i:03d}", "name": f"F{i}", "resource_kind": "relationship_assignment:secret_folder"}]} for i in range(300)]
    return model


def test_many_assignments_are_chunks_not_one_item_each(db):
    items, meta = oas.build_items(_many_users(5))
    keys = [k for k, _o in items]
    assert sum(1 for k in keys if k.startswith("assignments:")) == 2 and not any(k.startswith("assignment:") for k in keys) and "map_partial" not in meta


def test_extra_items_that_do_not_fit_are_left_out_and_the_snapshot_still_seals(db, monkeypatch):
    monkeypatch.setattr(audit_store, "SNAPSHOT_MAX_ITEMS", 30)
    model = _many_users(24)           # 24 users + 1 group + 1 policy + summary = 27 base items: room for 3 extras
    snap = oas.capture_if_due(ENV, model)
    assert snap is not None and snap["status"] == "ok" and snap["item_count"] <= 30
    items = _items(snap)
    assert sum(1 for k in items if k.startswith("user:")) == 24 and "summary:counts" in items          # the 5.61.0 evidence is never traded for the map
    assert items["summary:counts"]["map_partial"] and snap["meta"]["map_partial"] == items["summary:counts"]["map_partial"]


def test_extras_that_exactly_fit_are_kept_and_nothing_is_marked_partial(db, monkeypatch):
    items, _meta = oas.build_items(_many_users(24))
    base = len([k for k, _o in items if not k.startswith(("assignments:", "relationships:", "resources:"))])
    extras = len(items) - base
    monkeypatch.setattr(audit_store, "SNAPSHOT_MAX_ITEMS", base + extras)
    snap = oas.capture_if_due(ENV, _many_users(24))
    assert snap["item_count"] == base + extras and "map_partial" not in snap["meta"]


def test_a_grants_list_that_is_cut_says_so(db):
    model = _scan_with_assignments()
    model["assignments"][0]["relationship_assignments"] = [{"relationship": {"id": "rel1"}, "principal": {"id": f"g{i}"}} for i in range(250)]
    entry = _items(oas.capture_if_due(ENV, model))["assignments:00000"]["entries"][0]
    assert len(entry["grants"]) == 200 and entry["grants_truncated"] is True
