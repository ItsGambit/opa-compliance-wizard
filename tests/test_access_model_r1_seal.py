"""5.68.0 (R1): sealing format 3, the Access map's reading of server sets and owners, effective access, the rollback to the previous release's
reader, and the compare flag across the 2 -> 3 boundary. Fictional data only."""
import copy
import importlib.util
import json
import sys
from pathlib import Path

import pytest

import access_map as am
import access_rows
import audit_store
import create_secret_folders as engine
import okta_admins
import opa_access_state as oas
import selector_naming as naming
from naming_fixtures import Ids, ad_account, ad_selector, label_rule, namer, server, user

ENV = "99999999-9999-9999-9999-999999999999"
FIXTURES = Path(__file__).resolve().parent / "fixtures" / "previous_release"


@pytest.fixture
def db(tmp_audit_store):
    audit_store.run_migrations()
    am.clear_cache()
    yield
    am.clear_cache()


def world():
    """Three servers in two resource groups, one individual account owned by u1, one owned by nobody, two people in one group."""
    ids = Ids(21)
    servers = [server(ids, "srv-a", {"env": "prod"}, rg="rg-a"), server(ids, "srv-b", {"env": "prod"}, rg="rg-b"), server(ids, "srv-c", {"env": "dev"}, rg="rg-a")]
    accounts = [ad_account(ids, "svc-mine", owner="u1"), ad_account(ids, "svc-orphan", status="NO MATCH")]
    users = [{**user("u1", ["g1"]), "status": "ACTIVE", "user_type": "human", "details": {"email": "u1@example.com"}},
             {**user("u2", ["g1"]), "status": "ACTIVE", "user_type": "human", "details": {"email": "u2@example.com"}}]
    nm = namer(servers, ad=accounts, users=users)
    rules = [{"name": "labels", "resource_type": "server_based_resource", "privileges": [{"privilege_type": "ssh", "flags": ["user"]}], "conditions": [],
              "resource_selector": {"selectors": [{"selector_type": "server_label", "selector": label_rule(env="prod")}]}},
             {"name": "accounts", "resource_type": "active_directory_based_resource", "privileges": [{"privilege_type": "rdp", "flags": ["user"]}], "conditions": [],
              "resource_selector": {"selectors": [{"selector_type": "active_directory", "selector": ad_selector(condition=("STARTS_WITH", "svc"))}]}}]
    out_rules = []
    for rule in rules:
        rows, _e, _i = engine._resolve_rule(rule, {"namer": nm}, "rg-a", frozenset(["g1"]))
        out_rules.append({"name": rule["name"], "resource_type": rule["resource_type"], "privileges": rule["privileges"], "conditions": [], "resolutions": rows})
    return {
        "users": users, "groups": [{"id": "g1", "name": "Group One", "roles": []}],
        "policies": [{"id": "p1", "name": "Policy One", "active": True, "resource_group": {"id": "rg-a"}, "principals": {"user_groups": [{"id": "g1"}]},
                      "relationship_ids": [], "rules": out_rules}],
        "resource_groups": [{"id": "rg-a", "name": "A"}, {"id": "rg-b", "name": "B"}], "projects": [{"id": "proj-a", "name": "Example Project", "resource_group_id": "rg-a"}],
        "servers": servers, "active_directory_accounts": accounts, "database_accounts": [], "assignments": [], "relationships": [], "warnings": [],
        "server_sets": nm.sets, "server_completeness": nm.completeness(), "naming_rules": {"version": 2, "facts": naming.FACTS, "open": naming.OPEN},
        "naming_inputs": {"rules": {}, "missing_servers": [], "touched_server_ids": []},
    }, servers, accounts


def seal(model, captured_at=None):
    items, meta = oas.build_items(model)
    meta["map_format"] = oas.MAP_FORMAT
    meta["naming_rules_version"] = naming.NAMING_RULES_VERSION
    return audit_store.record_config_snapshot(ENV, oas.KIND, items, status="ok", source_endpoint=oas.SOURCE_ENDPOINT, meta=meta, captured_at=captured_at), items


def test_format_3_seals_each_server_set_once_before_the_map_extras_and_the_rule_holds_only_ids(db):
    model, servers, _ = world()
    items, meta = oas.build_items(model)
    keys = [k for k, _o in items]
    set_keys = [k for k in keys if k.startswith("server_set:")]
    assert oas.MAP_FORMAT == 3 and len(set_keys) == 1
    assert max(keys.index(k) for k in set_keys) < min(keys.index(k) for k in keys if k.startswith("resources:"))
    policy = dict(items)["policy:p1"]
    label_rule_item = policy["rules"][0]
    sid = label_rule_item["server_set_ids"][0]
    assert label_rule_item["server_set_counts"] == {sid: 2} and label_rule_item["resolved_resource_ids"] == []
    assert label_rule_item["resource_kinds"] == ["individual_server"] and label_rule_item["resolved_project_ids"] == ["proj-a"]
    assert sorted(dict(items)[set_keys[0]]["ids"]) == sorted(s["id"] for s in servers[:2])
    summary = dict(items)["summary:counts"]
    assert summary["naming_rules_version"] == 2 and summary["map_format"] == 3 and "map_partial" not in summary and "map_partial" not in meta


def test_a_resource_entry_carries_the_owner_of_an_individual_account(db):
    model, _s, accounts = world()
    entries = {e["id"]: e for e in oas._resource_entries(model)}
    mine, orphan = entries[accounts[0]["id"]], entries[accounts[1]["id"]]
    assert mine["account_type"] == "INDIVIDUAL" and mine["owner_user_id"] == "u1" and "owner_is_principal" not in mine
    assert orphan["owner_user_id"] is None and orphan["account_type"] == "INDIVIDUAL"


def test_the_map_reads_server_sets_and_reaches_the_servers_of_a_label_rule_in_both_resource_groups(db):
    model, servers, _ = world()
    seal(model)
    index = am.get_index(ENV)
    reached = set(index.p_res["p1"])
    assert {servers[0]["id"], servers[1]["id"]} <= reached and servers[2]["id"] not in reached
    assert index.naming_rules_version == 2 and am._map_data(index)["before_naming_rules"] is False


def test_an_individual_account_is_reachable_only_by_its_owner_in_the_map(db):
    model, _s, accounts = world()
    seal(model)
    mine, orphan = accounts[0]["id"], accounts[1]["id"]

    def out(person):
        res = am.paths(ENV, f"user:{person}", "out", detail=True, limit=100)
        return {leaf["chain"][-1]["id"] for leaf in res["rows"]}

    assert mine in out("u1") and mine not in out("u2")
    assert orphan not in out("u1") and orphan not in out("u2")
    who = am.paths(ENV, f"resource:{mine}", "in", detail=True, limit=100)
    assert {r["chain"][-1]["id"] for r in who["rows"]} == {"u1"}
    assert sum(r["paths"] for r in am.paths(ENV, f"resource:{orphan}", "in", detail=True, limit=100)["rows"]) == 0       # nobody reaches it
    assert am.path_totals(am.get_index(ENV), "resource", orphan, "in")["paths"] == 0
    totals = am.path_totals(am.get_index(ENV), "user", "u2", "out")
    assert totals["distinct"]["resource"] == 2          # u2 reaches the two servers, never the account


def test_effective_access_counts_a_server_set_by_its_length_and_an_individual_account_for_its_owner_only(db):
    model, _s, _a = world()
    users, _ud = okta_admins.effective_access(model)
    assert users["u1"]["resources"] == 3 and users["u2"]["resources"] == 2       # two servers for both; the account only for u1
    import inventory_counts
    assert inventory_counts.opa_counts(model)["opa.policy_resource_grants"] == 2 + 2        # two servers, two named accounts (one owned by nobody)


def test_an_owner_who_is_not_a_principal_gives_no_access_through_the_rule(db):
    model, _s, _a = world()
    model["users"][0]["groups"] = []                                             # u1 leaves the group: u1 still owns the account
    users, _ud = okta_admins.effective_access(model)
    assert "u1" not in users and users["u2"]["resources"] == 2


def test_the_expanders_expand_a_set_and_count_it_by_length(db):
    model, servers, _ = world()
    rule = model["policies"][0]["rules"][0]
    rows = list(access_rows.rule_rows(rule, model))
    assert sorted(r["id"] for r in rows) == sorted(s["id"] for s in servers[:2]) and all(r["label_scope"] == "team" for r in rows)
    assert access_rows.rule_counts(rule, model) == {"named": 2, "not_named": 0, "standing": 0}
    assert list(access_rows.rule_rows(rule, model, expand_sets=False)) == []


# ---- rollback (E11) ------------------------------------------------------------------------------------------------------------------
def _load_previous(tmp_path):
    """The 5.67.0 reader: its opa_access_state and access_map, loaded side by side with this release's under other names."""
    saved = {n: sys.modules.get(n) for n in ("opa_access_state",)}
    try:
        spec = importlib.util.spec_from_file_location("opa_access_state_prev", FIXTURES / "opa_access_state.py")
        prev_oas = importlib.util.module_from_spec(spec)
        sys.modules["opa_access_state_prev"] = prev_oas
        spec.loader.exec_module(prev_oas)
        sys.modules["opa_access_state"] = prev_oas
        spec = importlib.util.spec_from_file_location("access_map_prev", FIXTURES / "access_map.py")
        prev_map = importlib.util.module_from_spec(spec)
        sys.modules["access_map_prev"] = prev_map
        spec.loader.exec_module(prev_map)
    finally:
        for n, mod in saved.items():
            if mod is not None:
                sys.modules[n] = mod
    return prev_oas, prev_map


def test_the_previous_release_reads_a_format_3_snapshot_without_error_and_sees_no_servers_on_label_rules(db, tmp_path):
    model, servers, accounts = world()
    snap, _items = seal(model)
    full = audit_store.get_config_snapshot(ENV, snap["snapshot_id"])
    prev_oas, prev_map = _load_previous(tmp_path)
    index = prev_map.MapIndex(ENV, None, {prev_oas.KIND: full, "okta_group_push": None, "okta_group_rules": None}, {})
    assert index.has_opa and "p1" in index.policies
    reached = set(index.p_res["p1"])
    assert servers[0]["id"] not in reached and servers[1]["id"] not in reached           # the label rule shows no servers, as documented
    assert accounts[0]["id"] in reached                                                  # everything it knows is still read
    current = am.get_index(ENV)
    assert servers[0]["id"] in set(current.p_res["p1"])                                  # the data is intact: this release reads it again


def test_the_snapshot_compare_flags_the_2_to_3_boundary(db):
    model, _s, _a = world()
    older, _ = seal(model, captured_at="2026-12-01T00:00:00Z")
    items, meta = oas.build_items(model)
    items = [(k, ({kk: vv for kk, vv in o.items() if kk not in ("naming_rules_version", "map_format")} if k == "summary:counts" else o)) for k, o in items
             if not k.startswith("server_set:")]
    meta.pop("map_format", None)
    audit_store.record_config_snapshot(ENV, oas.KIND, items, status="ok", source_endpoint=oas.SOURCE_ENDPOINT, meta=meta, captured_at="2026-11-01T00:00:00Z")
    snaps = audit_store.list_config_snapshots(ENV, kind=oas.KIND, limit=5)
    by_date = sorted(snaps, key=lambda s: s["captured_at"])
    across = audit_store.diff_config_snapshots(ENV, by_date[0]["snapshot_id"], by_date[1]["snapshot_id"])
    assert across["counting_rules_changed"] is True and "Counting rules changed" in across["counting_rules_note"]
    same, _ = seal(model, captured_at="2026-12-02T00:00:00Z")
    within = audit_store.diff_config_snapshots(ENV, older["snapshot_id"], same["snapshot_id"])
    assert "counting_rules_changed" not in within


def test_a_snapshot_from_before_the_upgrade_carries_the_pre_upgrade_note(db):
    model, _s, _a = world()
    items, meta = oas.build_items(model)
    items = [(k, ({kk: vv for kk, vv in o.items() if kk not in ("naming_rules_version", "map_format")} if k == "summary:counts" else o)) for k, o in items
             if not k.startswith("server_set:")]
    meta["map_format"] = 2
    audit_store.record_config_snapshot(ENV, oas.KIND, items, status="ok", source_endpoint=oas.SOURCE_ENDPOINT, meta=meta, captured_at="2026-11-01T00:00:00Z")
    am.clear_cache()
    index = am.get_index(ENV)
    assert index.naming_rules_version == 0 and am._map_data(index)["before_naming_rules"] is True


# ---- the consistency rule (§9 / §10.5) ----------------------------------------------------------------------------------------------
def test_one_person_one_resource_the_map_effective_access_and_who_can_reach_agree_through_a_pushed_group(db):
    """An individual account owned by Alex, reached through the Engineering group that an Okta group is pushed to: Alex reaches it, no other member does,
    and "who can reach it" lists Alex and nobody else, through the direct members of the group and through the pushed Okta group alike."""
    from access_map_fixture import ENV as MAP_ENV, model as map_model, seal as seal_map, seal_okta
    scan = map_model()
    account = {"kind": "resolved", "id": "ad-own", "name": "svc-alex@example.test", "resource_kind": "individual_active_directory_account", "project_id": "pr1",
               "project_name": "data-platform", "account_type": "INDIVIDUAL", "owner": "ou-alex", "owner_in_scan": True, "owner_is_principal": True}
    orphan = dict(account, id="ad-none", name="svc-none@example.test", owner=None, owner_in_scan=None, owner_is_principal=None)
    scan["policies"][0]["rules"][0]["resolutions"] = scan["policies"][0]["rules"][0]["resolutions"] + [account, orphan]
    seal_map(env=MAP_ENV, scan=scan)
    seal_okta(env=MAP_ENV)
    am.clear_cache()
    members = ["ou-alex", "ou-sam", "ou-lee"]                      # the people of g-eng in the fixture
    reach = {}
    for person in members:
        rows = am.paths(MAP_ENV, f"user:{person}", "out", detail=True, limit=500)["rows"]
        reach[person] = {r["chain"][-1]["id"] for r in rows if r["paths"] > 0}
    assert "ad-own" in reach["ou-alex"] and "ad-own" not in reach["ou-sam"] and "ad-own" not in reach["ou-lee"]
    assert all("ad-none" not in v for v in reach.values())
    # effective access counts the account for its owner only, the same answer as the map's counted paths
    base = map_model()
    base_users, _ = okta_admins.effective_access(base)
    users, _ud = okta_admins.effective_access(scan)
    assert users["ou-alex"]["resources"] == base_users["ou-alex"]["resources"] + 1          # the account, for Alex only
    assert users["ou-sam"]["resources"] == base_users["ou-sam"]["resources"] and users["ou-lee"]["resources"] == base_users["ou-lee"]["resources"]
    # who can reach it: the owner only, through the direct members and through the pushed Okta group
    who = am.paths(MAP_ENV, "resource:ad-own", "in", detail=True, limit=500)
    assert {r["chain"][-1]["id"] for r in who["rows"] if r["paths"] > 0} == {"ou-alex"}
    assert am.path_totals(am.get_index(MAP_ENV), "resource", "ad-own", "in")["distinct"]["user"] == 1
    nobody = am.path_totals(am.get_index(MAP_ENV), "resource", "ad-none", "in")
    assert nobody["paths"] == 0 and nobody["distinct"]["user"] == 0


def test_naming_rules_since_is_the_first_snapshot_counted_by_the_new_rules_and_reaches_the_map_and_the_overview(db):
    import inventory_counts
    model, _s, _a = world()
    assert oas.naming_rules_since(ENV) is None
    items, meta = oas.build_items(model)
    old = [(k, o) for k, o in items if not k.startswith("server_set:")]
    audit_store.record_config_snapshot(ENV, oas.KIND, old, status="ok", source_endpoint=oas.SOURCE_ENDPOINT, meta=dict(meta, map_format=2), captured_at="2026-11-01T08:00:00Z")
    assert oas.naming_rules_since(ENV) is None                       # a format-2 snapshot is not counted by the new rules
    assert oas.naming_rules_since(ENV) is None                       # "none yet" is kept for a minute
    seal(model, captured_at="2026-12-05T08:00:00Z")
    assert oas.naming_rules_since(ENV) is None                       # still the kept answer inside the minute
    oas._SINCE.clear()
    seal(model, captured_at="2026-12-06T08:00:00Z")
    assert oas.naming_rules_since(ENV) == "2026-12-05T08:00:00.000Z"     # a timestamp, so the screen can show it in the reader's own zone
    # a partial seal (no map format) from a new scan counts as the new rules too
    oas._SINCE.clear()
    audit_store.record_config_snapshot("other-env", oas.KIND, [("summary:counts", {"counts": {}})], status="ok", source_endpoint=oas.SOURCE_ENDPOINT,
                                       meta={"map_partial": True, "naming_rules_version": 2}, captured_at="2026-12-02T08:00:00Z")
    assert oas.naming_rules_since("other-env") == "2026-12-02T08:00:00.000Z"
    am.clear_cache()
    assert am._map_data(am.get_index(ENV))["naming_rules_since"] == "2026-12-05T08:00:00.000Z"
    audit_store.record_config_snapshot(ENV, inventory_counts.KIND_INVENTORY, [("opa.policies", {"series": "opa.policies", "side": "opa", "label": "x", "count": 1})],
                                       status="ok", source_endpoint="inventory", meta={}, captured_at="2026-12-06T09:00:00Z")
    assert inventory_counts.series_summary(ENV)["naming_rules_since"] == "2026-12-05T08:00:00.000Z"


def test_on_a_date_counted_before_the_naming_rules_only_a_policy_with_a_label_rule_says_its_servers_are_not_listed(db):
    model, _s, _a = world()
    items, meta = oas.build_items(model)
    old = [(k, o) for k, o in items if not k.startswith("server_set:")]
    # as 5.67.0 sealed it: the label rule shows no servers; a second policy has only an account rule
    old = [(k, ({**o, "rules": [({**r, "resolved_resource_ids": [], "resource_kinds": [], "server_set_ids": []} if r.get("resource_type") == "server_based_resource" else r) for r in o["rules"]]}
                if k == "policy:p1" else o)) for k, o in old]
    old = [(k, ({kk: vv for kk, vv in o.items() if kk not in ("naming_rules_version", "map_format")} if k == "summary:counts" else o)) for k, o in old]
    audit_store.record_config_snapshot(ENV, oas.KIND, old, status="ok", source_endpoint=oas.SOURCE_ENDPOINT, meta=dict(meta, map_format=2), captured_at="2026-11-01T08:00:00Z")
    am.clear_cache()
    index = am.get_index(ENV)
    assert am.make_node(index, "policy", "p1")["not_listed_before_naming"] is True
    assert am._chain_node(index, "policy", "p1", None)["not_listed_before_naming"] is True        # the List view reads the same flag from its chain
    am.clear_cache()
    seal(model, captured_at="2026-12-06T08:00:00Z")
    assert "not_listed_before_naming" not in am.make_node(am.get_index(ENV), "policy", "p1")
