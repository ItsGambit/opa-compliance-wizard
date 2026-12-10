"""5.62.2 Access map: a snapshot sealed before this version's map data is sealed again once and completed from the latest scan (#164), and
resource groups and projects can start a map (#166). Fictional data only."""
from datetime import datetime, timedelta, timezone

import pytest

import access_map as am
import audit_store
import opa_access_state as oas
from access_map_fixture import ENV, model


@pytest.fixture
def db(tmp_audit_store):
    audit_store.run_migrations()
    am.clear_cache()
    yield
    am.clear_cache()


def hier_model():
    """The shared fixture plus two resource groups: Platform (project data-platform) and Finance Group (project ledger, one vault)."""
    m = model()
    m["resource_groups"] = [{"id": "rg1", "name": "Platform Resource Group"}, {"id": "rg2", "name": "Finance Resource Group"}]
    m["projects"] = [{"id": "pr1", "name": "data-platform", "resource_group_id": "rg1"}, {"id": "pr2", "name": "ledger", "resource_group_id": "rg2"}]

    def tag(r):
        if r.get("id") in ("f9", "f10"):
            r.update(project_id="pr2", project_name="ledger", resource_group_id="rg2")
        else:
            r.update(resource_group_id="rg1")
    for p in m["policies"]:
        for rule in p["rules"]:
            for r in rule["resolutions"]:
                tag(r)
    for a in m["assignments"]:
        for r in a["resolved_resources"]:
            tag(r)
    return m


def seal_as(version_meta, scan, captured_at, drop_resources=False):
    items, meta = oas.build_items(scan)
    if drop_resources:
        items = [i for i in items if not i[0].startswith("resources:")]
    meta.pop("map_format", None)
    meta.update(version_meta)
    return audit_store.record_config_snapshot(ENV, oas.KIND, items, status="ok", source_endpoint=oas.SOURCE_ENDPOINT, meta=meta, captured_at=captured_at)


def iso(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%SZ")


def test_new_entries_carry_the_resource_group_and_the_snapshot_says_which_map_format_it_holds(db):
    entries = {e["id"]: e for e in oas._resource_entries(hier_model())}
    assert entries["s1"]["resource_group_id"] == "rg1" and entries["pr1"]["resource_group_id"] == "rg1" and entries["f9"]["resource_group_id"] == "rg2"
    assert entries["rg1"]["kind"] == "resource_group" and entries["rg1"]["resource_group_id"] is None
    snap = oas.capture_if_due(ENV, hier_model(), built_at="2026-12-09T10:00:00Z")
    assert snap["meta"]["map_format"] == oas.MAP_FORMAT == 2


def test_a_snapshot_without_the_map_data_is_sealed_again_once_inside_the_gate_and_the_reason_is_recorded(db):
    now = datetime.now(timezone.utc)
    seal_as({}, hier_model(), iso(now - timedelta(hours=2)), drop_resources=True)       # sealed by 5.61.0: no resources:<n>
    assert oas.due_reason(ENV, now) == "map_format"
    again = oas.capture_if_due(ENV, hier_model(), built_at="x", now=now)
    assert again is not None and again["meta"]["sealed_because"] == "map_format" and again["meta"]["map_format"] == oas.MAP_FORMAT
    assert oas.due_reason(ENV, now) is None and oas.capture_if_due(ENV, hier_model(), now=now) is None      # once: the new one carries the number
    assert oas.due_reason(ENV, now + timedelta(hours=21)) == "gate"


def test_a_5_62_0_snapshot_that_has_names_but_no_resource_group_is_also_sealed_again(db):
    now = datetime.now(timezone.utc)
    seal_as({"map_format": 1}, hier_model(), iso(now - timedelta(hours=1)))
    assert oas.due_reason(ENV, now) == "map_format"
    seal_as({"map_format": 2}, hier_model(), iso(now))
    assert oas.due_reason(ENV, now + timedelta(minutes=1)) is None


def test_a_failed_snapshot_is_not_resealed_by_the_format_rule(db):
    now = datetime.now(timezone.utc)
    audit_store.record_config_snapshot(ENV, oas.KIND, [], status="error", source_endpoint=oas.SOURCE_ENDPOINT, meta={}, captured_at=iso(now - timedelta(hours=1)))
    assert oas.due_reason(ENV, now) is None


def old_map_with_scan(db_now=None):
    now = datetime.now(timezone.utc)
    seal_as({}, hier_model(), iso(now - timedelta(hours=3)), drop_resources=True)
    audit_store.store_opa_model_cache(ENV, hier_model(), built_at=iso(now - timedelta(minutes=5)), already_redacted=True)
    am.clear_cache()
    return now


def test_search_finds_resources_by_the_name_in_the_latest_scan_when_the_sealed_snapshot_has_none_and_says_so(db):
    old_map_with_scan()
    hits = am.search(ENV, "resource", "prod-db")
    assert [n["label"] for n in hits["results"]] == ["prod-db-01"]
    assert hits["results"][0]["name_from"] == "latest_scan"
    data = hits["map_data"]
    assert data["older_snapshot"] and data["names_from_scan"] and not data["names_sealed"] and data["seal_on_next_scan"] and data["next_seal_at"]
    facts = am.expand(ENV, "resource:s1", "in")["node"]["facts"]
    assert facts["name_from"] == "latest_scan" and facts["name_sealed"] is False and facts["resource_group"] == "Platform Resource Group"


def test_without_a_stored_scan_the_ids_remain_and_the_map_says_the_hierarchy_is_unknown(db):
    now = datetime.now(timezone.utc)
    seal_as({}, hier_model(), iso(now - timedelta(hours=3)), drop_resources=True)
    am.clear_cache()
    r = am.search(ENV, "resource", "prod-db")
    assert r["results"] == [] and r["map_data"]["names_from_scan"] is False and r["map_data"]["hierarchy_known"] is False


def test_a_current_snapshot_needs_no_scan_and_names_are_sealed(db):
    oas.capture_if_due(ENV, hier_model(), built_at="x")
    am.clear_cache()
    r = am.search(ENV, "resource", "prod-db")
    assert r["results"][0].get("name_from") is None and r["map_data"]["older_snapshot"] is False and r["map_data"]["hierarchy_known"] is True


def test_search_offers_resource_groups_and_projects_and_each_result_names_where_it_sits(db):
    oas.capture_if_due(ENV, hier_model(), built_at="x")
    assert [n["label"] for n in am.search(ENV, "resource_group", "resource")["results"]] == ["Finance Resource Group", "Platform Resource Group"]
    r = am.search(ENV, "project", "data")["results"][0]
    assert r["label"] == "data-platform" and r["resource_group"] == "Platform Resource Group" and r["container"] == "project"
    server = am.search(ENV, "resource", "prod-db")["results"][0]
    assert server["project"] == "data-platform" and server["resource_group"] == "Platform Resource Group"


def test_what_a_resource_group_reaches_is_its_projects_then_what_sits_in_them(db):
    oas.capture_if_due(ENV, hier_model(), built_at="x")
    r = am.expand(ENV, "resource:rg1", "out")
    assert [c["label"] for c in r["children"]] == ["data-platform"] and r["children"][0]["link"]["kind"] == "contains" and r["children"][0]["child_count"] == 3
    r = am.expand(ENV, "resource:pr1", "out")
    assert sorted(c["label"] for c in r["children"]) == ["=cmd|' /C calc'!A0", "prod-app-01", "prod-db-01"]
    p = am.paths(ENV, "resource:rg1", "out")
    assert p["totals"]["rows"] >= 1
    with pytest.raises(am.BadRequest):
        am.paths(ENV, "resource:s1", "out")
    f = am.find(ENV, "resource:rg1", "out", target="resource:s1")
    assert [n["label"] for n in f["paths"][0]] == ["Platform Resource Group", "data-platform", "prod-db-01"]
    assert [n["label"] for n in am.find(ENV, "resource:rg1", "out", q="prod")["results"]] == ["prod-app-01", "prod-db-01"]


def test_who_can_reach_a_project_is_everyone_who_reaches_anything_inside_it_each_person_once(db):
    oas.capture_if_due(ENV, hier_model(), built_at="x")
    r = am.expand(ENV, "resource:pr1", "in")
    assert [c["label"] for c in r["children"]] == ["Ops approval", "SSH access"]
    groups = am.expand(ENV, "policy:p-ssh", "in", ctx="resource:pr1")
    assert [c["label"] for c in groups["children"]] == ["Engineering-Admins"]
    p = am.paths(ENV, "resource:rg1", "in", detail=True, limit=500)
    people = {row["chain"][-1]["label"] for row in p["rows"]}
    assert people == {"alex@example.com", "sam@example.com", "lee@example.com"}
    assert p["totals"]["distinct"]["user"] == 3
    # the vault sits in the other resource group: only the groups of the policy whose assignment names it reach it
    kim = am.paths(ENV, "resource:rg2", "in", detail=True, limit=500)
    assert {row["chain"][-1]["label"] for row in kim["rows"]} >= {"kim@example.com"}
    assert "alex@example.com" in {row["chain"][-1]["label"] for row in kim["rows"]}     # Alex is in Ops, which holds Ops vault
    assert "sam@example.com" not in {row["chain"][-1]["label"] for row in kim["rows"]}
    f = am.find(ENV, "resource:pr1", "in", target="user:ou-sam")
    assert f["total_paths"] >= 1
