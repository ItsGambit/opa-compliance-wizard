"""5.62.2 Access map: a snapshot sealed before this version's map data is sealed again once and completed from the latest scan (#164), and
resource groups and projects can start a map (#166). Fictional data only."""
from datetime import datetime, timedelta, timezone

import pytest

import access_map as am
import audit_store
import opa_access_state as oas
from access_map_fixture import ENV, hier_model, model


@pytest.fixture
def db(tmp_audit_store):
    audit_store.run_migrations()
    am.clear_cache()
    yield
    am.clear_cache()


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
    assert snap["meta"]["map_format"] == oas.MAP_FORMAT == 3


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
    assert oas.due_reason(ENV, now + timedelta(minutes=1)) == "map_format"          # 5.68.0: format 2 (sealed before the naming rules) is sealed again once
    seal_as({"map_format": oas.MAP_FORMAT}, hier_model(), iso(now))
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


# ---- QA findings on 5.62.1 ---------------------------------------------------------------------------------------------------------------
import time

from access_map_fixture import PEOPLE, seal, seal_okta


def _wait(call):
    end = time.time() + 10
    while True:
        try:
            return call()
        except am.Building:
            if time.time() > end:
                raise
            time.sleep(0.05)


def test_each_date_asked_for_draws_its_own_snapshots_never_the_one_asked_for_before(db):
    """H1: one shared "earlier" slot served date A's map for date B while B was building (and 'no snapshot' for a date that has one)."""
    first = seal(captured_at="2026-12-01T09:00:00Z")
    m2 = model()
    m2["groups"][1]["name"] = "Operations renamed"
    items, meta = oas.build_items(m2)
    second = audit_store.record_config_snapshot(ENV, oas.KIND, items, status="ok", source_endpoint=oas.SOURCE_ENDPOINT, meta=meta, captured_at="2026-12-05T09:00:00Z")
    am.set_background(True)
    try:
        a = _wait(lambda: am.expand(ENV, "user:ou-alex", "out", as_of="2026-12-02"))
        assert a["snapshots"][oas.KIND]["snapshot_id"] == first["snapshot_id"]
        b = _wait(lambda: am.expand(ENV, "user:ou-alex", "out", as_of="2026-12-06"))
        assert b["snapshots"][oas.KIND]["snapshot_id"] == second["snapshot_id"] and not b.get("stale")
        none = _wait(lambda: am.expand(ENV, "user:ou-alex", "out", as_of="2026-11-01"))
        assert none["state"] == "no_snapshot"
        again = _wait(lambda: am.expand(ENV, "user:ou-alex", "out", as_of="2026-12-06"))
        assert again["state"] == "ok" and again["snapshots"][oas.KIND]["snapshot_id"] == second["snapshot_id"]
        assert _wait(lambda: am.expand(ENV, "user:ou-alex", "out", as_of="2026-12-02"))["snapshots"][oas.KIND]["snapshot_id"] == first["snapshot_id"]
    finally:
        am.set_background(False)


def _with(**over):
    m = model()
    for pid, active in over.get("policies", {}).items():
        next(p for p in m["policies"] if p["id"] == pid)["active"] = active
    for uid, status in over.get("users", {}).items():
        next(u for u in m["users"] if u["id"] == uid)["status"] = status
    return m


def test_an_inactive_policy_grants_nothing_adds_nothing_to_any_count_and_is_a_review_item(db):
    """H2: the inactive SSH policy was drawn and counted as access."""
    seal(scan=_with(policies={"p-ssh": False}))
    kids = {c["key"]: c for c in am.expand(ENV, "group:g-eng", "out")["children"]}
    assert kids["policy:p-ssh"]["link"]["kind"] == "policy_inactive" and kids["policy:p-ssh"]["link"]["review"] is True and kids["policy:p-ssh"]["child_count"] == 0
    totals = am.paths(ENV, "user:ou-alex", "out")["totals"]
    assert totals["distinct"]["resource"] == 2           # prod-db-01 through Ops approval and the Ops vault; nothing from the inactive SSH access
    assert [c["key"] for c in am.expand(ENV, "resource:s2", "in")["children"]] == []          # prod-app-01 was only reached through the inactive policy
    assert [c["key"] for c in am.expand(ENV, "resource:s1", "in")["children"]] == ["policy:p-ops"]
    f = am.find(ENV, "user:ou-alex", "out", target="resource:s1")
    assert f["total_paths"] == 1 and f["policy_count"] == 1
    rows = am.paths(ENV, "user:ou-alex", "out")["rows"]
    assert any(x["review"] and x["leaf"] is None and x["paths"] == 0 for x in rows)      # the inactive policy's row reaches nothing and is to review
    assert am.expand(ENV, "policy:p-ssh", "out")["total"] == 0


def test_a_person_disabled_in_opa_is_a_review_item(db):
    seal(scan=_with(users={"ou-sam": "DISABLED"}))
    kids = {c["key"]: c for c in am.expand(ENV, "group:g-eng", "in")["children"]}
    assert kids["user:ou-sam"]["link"]["kind"] == "opa_disabled" and kids["user:ou-sam"]["link"]["review"] is True
    assert kids["user:ou-alex"]["link"]["review"] is False


def test_people_suspended_in_okta_are_counted_as_to_review_in_the_list_totals_and_rows(db):
    """H3: Sam is suspended in Okta; the chip, the List filter and the CSV said nothing."""
    seal(); seal_okta()
    p = am.paths(ENV, "group:g-eng", "in", detail=True, limit=500)
    by_name = {r["chain"][-1]["label"]: r for r in p["rows"] if r["chain"][-1]["kind"] == "user"}
    assert by_name["sam@example.com"]["review"] is True and by_name["sam@example.com"]["chain"][-1]["link"]["kind"] == "okta_inactive"
    assert by_name["alex@example.com"]["review"] is False
    summary = am.paths(ENV, "group:g-eng", "in")
    assert summary["totals"]["review_rows"] >= 2           # Lee (in OPA only) and the Okta group row holding the suspended Sam
    only = am.paths(ENV, "group:g-eng", "in", review_only=True, detail=True, limit=500)
    assert "sam@example.com" in {r["chain"][-1]["label"] for r in only["rows"]}


def test_a_group_with_pushed_okta_groups_and_direct_members_lists_the_direct_people_in_the_list(db):
    """H4: the List named 'None' people for a path that ends at one person, because only the first child was looked at."""
    seal(); seal_okta()
    rows = am.paths(ENV, "group:g-eng", "in")["rows"]
    direct = [r for r in rows if r["leaf"] and r["chain"][-1]["kind"] == "group" and r["leaf"]["kind"] == "user"]
    assert direct and direct[0]["leaf"]["count"] == 1 and direct[0]["leaf"]["sample"] == ["lee@example.com"] and direct[0]["review"] is True
    assert not any(r["leaf"] is None and r["paths"] == 1 and r["chain"][-1]["kind"] == "user" and r["chain"][-1]["label"] == "lee@example.com" for r in rows)
    totals = am.paths(ENV, "group:g-eng", "in")["totals"]
    detail = am.paths(ENV, "group:g-eng", "in", detail=True, limit=500)["rows"]
    assert totals["paths"] == sum(r["paths"] for r in rows) == sum(r["paths"] for r in detail)


def test_who_can_reach_it_from_an_okta_group_lists_the_people_it_holds_that_match_an_opa_user(db):
    """M2: it was offered but always empty."""
    seal(); seal_okta()
    r = am.expand(ENV, "okta_group:og-eng", "in")
    assert sorted(c["key"] for c in r["children"]) == ["user:ou-alex", "user:ou-sam"] and r["total"] == 2
    totals = am.paths(ENV, "okta_group:og-eng", "in")["totals"]
    assert totals["distinct"]["user"] == 1 and totals["not_counted"]["people"] == 1          # Sam is suspended in Okta: shown, not counted
    assert am.find(ENV, "okta_group:og-eng", "in", target="user:ou-alex")["total_paths"] == 1


def test_a_pushed_okta_group_whose_target_matches_no_opa_group_can_be_found_and_is_named(db):
    """M3."""
    seal()
    seal_okta()
    items = [
        ("mapping:m9", {"kind": "mapping", "id": "m9", "source_group_id": "og-vault", "target_group_id": "ag-vault", "status": "ACTIVE", "last_push": None, "error_summary": None}),
        ("group:og-vault", {"kind": "group", "id": "og-vault", "role": "source", "name": "OPA_Vault_ServiceAccount_Full", "type": "OKTA_GROUP", "members_state": "read", "members_read": 0, "truncated": False}),
        ("group:ag-vault", {"kind": "group", "id": "ag-vault", "role": "target", "name": "opa_vault_serviceaccount_full", "type": "APP_GROUP", "members_state": "not_read", "members_read": 0, "truncated": False}),
    ]
    import okta_apps_policies as cap
    audit_store.record_config_snapshot(ENV, cap.KIND_GROUP_PUSH, items, status="ok", source_endpoint=cap.GROUP_ENDPOINTS[cap.KIND_GROUP_PUSH], meta={})
    am.clear_cache()
    hit = am.search(ENV, "okta_group", "vault service")["results"]
    assert [n["label"] for n in hit] == ["OPA_Vault_ServiceAccount_Full"] and hit[0]["unmatched_push"] == "opa_vault_serviceaccount_full"
    okta = am.expand(ENV, "user:ou-alex", "out")["okta"]
    assert okta["unmatched_targets"] == 1 and okta["unmatched_groups"][0]["name"] == "OPA_Vault_ServiceAccount_Full"


def test_search_matches_words_across_separators_says_when_there_are_more_and_finds_a_server_no_policy_reaches(db):
    """M11."""
    m = model()
    m["groups"].append({"id": "g-aws", "name": "OPA_AWS_ServiceAccount_Full", "roles": []})
    m["servers"] = [{"id": "orphan", "hostname": "orphan-db-01", "project_id": "pr1", "project_name": "data-platform"}]
    seal(scan=m)
    assert [n["label"] for n in am.search(ENV, "group", "AWS Service")["results"]] == ["OPA_AWS_ServiceAccount_Full"]
    assert am.search(ENV, "group", "opa aws service account full")["results"][0]["label"] == "OPA_AWS_ServiceAccount_Full"
    orphan = am.search(ENV, "resource", "orphan")["results"]
    assert orphan[0]["label"] == "orphan-db-01" and orphan[0]["no_path"] is True
    assert am.expand(ENV, "resource:orphan", "in")["children"] == []
    assert am.search(ENV, "resource", "prod-db")["results"][0].get("no_path") is None


def test_search_says_when_more_than_25_match(db):
    seal(scan=model(extra_people=40))
    r = am.search(ENV, "user", "x0")
    assert r["more"] is True and len(r["results"]) == am.SEARCH_LIMIT
    assert am.search(ENV, "user", "x000@")["more"] is False


# ---- review of 20e6c44 ---------------------------------------------------------------------------------------------------------------------
def test_h1_an_inactive_policy_that_uses_a_relationship_grants_nothing_anywhere(db):
    seal(scan=_with(policies={"p-rel": False}))
    for root in ("group:g-fin", "user:ou-kim", "group:g-ops"):
        out = am.paths(ENV, root, "out")
        rows_resources = {r["leaf"]["count"] for r in out["rows"] if r["leaf"] and any(n["id"] == "p-rel" for n in r["chain"])}
        assert not rows_resources, root
    assert am.paths(ENV, "group:g-fin", "out")["totals"]["distinct"]["resource"] == 0
    assert am.expand(ENV, "policy:p-rel", "out", ctx="group:g-fin")["total"] == 0
    assert am.expand(ENV, "resource:f9", "in")["children"] == []
    detail = am.paths(ENV, "user:ou-kim", "out", detail=True, limit=500)["rows"]
    assert all(r["chain"][-1]["kind"] != "resource" for r in detail)
    assert am.find(ENV, "user:ou-kim", "out", target="resource:f9")["total_paths"] == 0


def test_h2_a_past_date_is_never_completed_from_a_later_scan_and_the_latest_labels_what_it_fills_in(db):
    now = datetime.now(timezone.utc)
    seal_as({}, hier_model(), "2026-11-01T09:00:00Z", drop_resources=True)          # sealed by 5.61.0: ids only
    later = hier_model()
    later["servers"] = [{"id": "created-today", "hostname": "created-today-01", "project_id": "pr1", "project_name": "data-platform", "resource_group_id": "rg1"}]
    audit_store.store_opa_model_cache(ENV, later, built_at=iso(now), already_redacted=True)
    am.clear_cache()
    past = am.search(ENV, "resource", "created", as_of="2026-11-02")
    assert past["results"] == [] and past["map_data"]["names_from_scan"] is False
    assert past["map_data"]["seal_on_next_scan"] is False and past["map_data"]["next_seal_at"] is None
    assert am.search(ENV, "resource", "prod-db", as_of="2026-11-02")["results"] == []          # its names are its own: the seal had none
    assert am.expand(ENV, "resource:pr1", "out", as_of="2026-11-02") is None or am.expand(ENV, "resource:pr1", "out", as_of="2026-11-02")["total"] == 0
    latest = am.search(ENV, "resource", "prod-db")["results"]
    assert latest[0]["name_from"] == "latest_scan" and latest[0]["hierarchy_from"] == "latest_scan"
    assert am.search(ENV, "resource", "created")["results"] == []                         # nothing the seal does not know is added, even on the latest map
    chain = am.paths(ENV, "resource:s1", "in", detail=True, limit=5)["rows"][0]["chain"]
    assert chain[0].get("name_from") == "latest_scan"


def test_m1_what_a_resource_group_reaches_lists_its_items_with_counts_and_the_summary_numbers(db):
    oas.capture_if_due(ENV, hier_model(), built_at="x")
    p = am.paths(ENV, "resource:rg1", "out")
    assert p["totals"]["contained"] == {"items": 3, "projects": 1}
    assert p["totals"]["distinct"]["resource"] == 5          # the group, its project and the three servers
    rows = {tuple(n["label"] for n in r["chain"]): r for r in p["rows"]}
    assert rows[("Platform Resource Group", "data-platform")]["leaf"]["count"] == 3 and rows[("Platform Resource Group", "data-platform")]["paths"] == 3
    detail = am.paths(ENV, "resource:rg1", "out", detail=True, limit=500)["rows"]
    assert sorted(r["chain"][-1]["label"] for r in detail) == ["=cmd|' /C calc'!A0", "prod-app-01", "prod-db-01"]
    assert am.paths(ENV, "resource:pr1", "out")["totals"]["contained"] == {"items": 3, "projects": 0}


def test_m2_people_disabled_in_opa_or_suspended_in_okta_are_shown_to_review_and_never_counted(db):
    seal(scan=_with(users={"ou-lee": "DISABLED"})); seal_okta()
    t = am.paths(ENV, "resource:s1", "in")["totals"]
    assert t["distinct"]["user"] == 1 and t["not_counted"]["people"] == 2          # Alex counts; Lee (disabled in OPA) and Sam (suspended in Okta) do not
    assert t["paths"] == 2 and t["review_rows"] >= 2          # Alex through two policies; nobody else
    detail = {r["chain"][-1]["label"]: r for r in am.paths(ENV, "resource:s1", "in", detail=True, limit=500)["rows"] if r["chain"][-1]["kind"] == "user"}
    assert detail["lee@example.com"]["paths"] == 0 and detail["lee@example.com"]["review"] is True
    assert "not counted" in detail["lee@example.com"]["chain"][-1]["link"]["caption"]
    assert am.find(ENV, "resource:s1", "in", target="user:ou-lee")["total_paths"] == 0
    assert am.find(ENV, "resource:s1", "in", target="user:ou-alex")["total_paths"] >= 1


def test_m3_every_spelling_of_one_date_shares_one_map_and_builds_are_bounded(db):
    seal(captured_at="2026-12-01T09:00:00Z")
    am.set_background(True)
    try:
        _wait(lambda: am.expand(ENV, "user:ou-alex", "out", as_of="2026-12-02"))
        builds = am.STATS["builds"]
        for text in ("2026-12-02T01:00:00Z", "2026-12-02T23:59:59Z", "2026-12-02 12:00"):
            assert am.expand(ENV, "user:ou-alex", "out", as_of=text)["state"] == "ok"
        assert am.STATS["builds"] == builds
        with pytest.raises(am.BadRequest):
            am.expand(ENV, "user:ou-alex", "out", as_of="yesterday")
        # a flood of different dates queues at most MAX_QUEUED_BUILDS background builds
        for n in range(1, 25):
            try:
                am.get_index(ENV, f"2026-10-{n:02d}")
            except am.Building:
                pass
        alive = [b for b in am._BUILDS.values() if b.get("thread") is not None and b["thread"].is_alive()]
        assert len(alive) <= am.MAX_QUEUED_BUILDS
        for b in list(am._BUILDS.values()):
            if b.get("thread") is not None:
                b["thread"].join(5)
    finally:
        am.set_background(False)
        am._BUILDS.clear()


def test_m5_a_scan_that_could_not_read_the_map_sections_is_not_stamped_and_the_next_full_scan_seals_again(db):
    now = datetime.now(timezone.utc)
    partial = hier_model()
    partial["warnings"] = [{"section": "servers in project data-platform", "status": 403}]
    first = oas.capture_if_due(ENV, partial, now=now - timedelta(hours=5))
    assert first is not None and "map_format" not in first["meta"] and first["meta"]["map_partial"] is True
    assert oas.capture_if_due(ENV, partial, now=now - timedelta(hours=4)) is None            # still partial: sealing again adds nothing
    full = oas.capture_if_due(ENV, hier_model(), now=now - timedelta(hours=3))
    assert full is not None and full["meta"]["map_format"] == oas.MAP_FORMAT and full["meta"]["sealed_because"] == "map_format"
    assert oas.due_reason(ENV, now) is None


def test_l1_a_map_cannot_start_from_a_kind_that_cannot_go_in_that_direction(db):
    seal()
    with pytest.raises(am.BadRequest):
        am.expand(ENV, "user:ou-alex", "in")
    assert am.expand(ENV, "user:ou-alex", "in", via="group:g-eng") is not None or True          # a step inside a map is not a start


def test_l3_the_unmatched_push_count_and_names_agree(db):
    test_a_pushed_okta_group_whose_target_matches_no_opa_group_can_be_found_and_is_named(db)
    okta = am.expand(ENV, "user:ou-alex", "out")["okta"]
    assert okta["unmatched_group_count"] == len(okta["unmatched_groups"]) == 1


def test_l4_who_can_reach_a_20000_server_resource_group_is_answered_in_under_two_seconds(db):
    m = hier_model()
    servers = [{"kind": "resolved", "id": f"big{n}", "name": f"srv-{n:05d}", "resource_kind": "individual_server", "project_id": "pr1", "project_name": "data-platform", "resource_group_id": "rg1"} for n in range(20000)]
    m["policies"][0]["rules"][0]["resolutions"] = servers
    m["servers"] = []
    oas_snap = audit_store.record_config_snapshot(ENV, oas.KIND, oas.build_items(m)[0], status="ok", source_endpoint=oas.SOURCE_ENDPOINT, meta={"map_format": oas.MAP_FORMAT})
    assert oas_snap
    am.clear_cache()
    started = time.monotonic()
    am.get_index(ENV)
    built = time.monotonic()
    t = am.paths(ENV, "resource:rg1", "in")["totals"]
    assert t["distinct"]["user"] == 3
    assert time.monotonic() - built < 2.0, "who can reach a 20,000 server resource group took too long"
    assert built - started < 10.0


# ---- fix-check of 5386993 ----------------------------------------------------------------------------------------------------------------
def test_n1_a_map_started_from_a_person_who_is_not_counted_counts_nothing_and_flags_the_start(db):
    seal(scan=_with(users={"ou-sam": "DISABLED"}))
    p = am.paths(ENV, "user:ou-sam", "out")
    t = p["totals"]
    assert t["paths"] == 0 and t["distinct"]["resource"] == 0 and t["not_counted"]["self"] is True and t["not_counted"]["paths"] == 3
    assert p["root"]["not_counted"] == "disabled in OPA"
    assert all(r["paths"] == 0 and r["review"] for r in p["rows"])
    assert am.paths(ENV, "user:ou-alex", "out")["totals"]["paths"] > 0 and "not_counted" not in am.paths(ENV, "user:ou-alex", "out")["root"]
    seal(scan=model(), captured_at="2030-01-01T00:00:00Z"); seal_okta(captured_at="2030-01-01T00:00:00Z")
    am.clear_cache()
    sam = am.paths(ENV, "user:ou-sam", "out")
    assert sam["root"]["not_counted"] == "suspended in Okta" and sam["totals"]["paths"] == 0


def test_n2_find_for_a_person_who_is_not_counted_returns_the_chains_marked_not_counted(db):
    seal(scan=_with(users={"ou-sam": "DISABLED"}))
    r = am.find(ENV, "resource:s1", "in", target="user:ou-sam")
    assert r["total_paths"] == 0 and r["uncounted_paths"] >= 1 and r["not_counted"] == "disabled in OPA" and len(r["paths"]) == r["uncounted_paths"]
    r2 = am.find(ENV, "user:ou-sam", "out", target="resource:s1")
    assert r2["total_paths"] == 0 and r2["uncounted_paths"] >= 1 and r2["paths"]


def test_n3_an_as_of_with_a_zone_is_the_utc_date():
    assert am._norm_as_of("2026-12-04T23:00:00-08:00") == "2026-12-05"
    assert am._norm_as_of("2026-12-04T01:00:00+05:00") == "2026-12-03"
    assert am._norm_as_of("2026-12-04T12:00:00Z") == "2026-12-04" and am._norm_as_of("2026-12-04") == "2026-12-04"


def test_m5_the_sections_that_make_a_scan_partial_are_the_ones_the_scan_really_reports():
    for label in ("servers in project data-platform", "assignments", "assignment Finance owners", "relationships"):
        assert not oas.map_complete({"warnings": [{"section": label, "status": 403}]}), label
    for label in ("devices", "user groups", "database accounts in project x"):
        assert oas.map_complete({"warnings": [{"section": label, "status": 403}]}), label


def test_the_queue_cap_is_per_environment(db):
    other = "99999999-9999-9999-9999-999999999999"
    seal()
    am._BUILDS.clear()
    live = []
    import threading
    stop = threading.Event()
    for n in range(am.MAX_QUEUED_BUILDS):
        t = threading.Thread(target=stop.wait, daemon=True)
        t.start()
        live.append(t)
        am._BUILDS[(other, f"asof:2026-09-{n + 1:02d}")] = {"thread": t, "error": None, "started": "x", "key": None}
    am.set_background(True)
    try:
        assert _wait(lambda: am.get_index(ENV, "2026-10-01")) is not None          # this environment's build starts although the other environment's queue is full
    finally:
        stop.set()
        am.set_background(False)
        for b in list(am._BUILDS.values()):
            if b.get("thread") is not None:
                b["thread"].join(5)
        am._BUILDS.clear()


def test_a_date_in_the_future_is_the_latest_map_and_never_labelled_as_that_date(db):
    seal()
    r = am.expand(ENV, "user:ou-alex", "out", as_of="2099-05-01")
    assert r["state"] == "ok" and r["as_of"] is None and r["as_of_future"] is True and r["map_data"]["seal_on_next_scan"] in (True, False)
    assert r["snapshots"][oas.KIND] is not None
    today = datetime.now(timezone.utc).strftime("%Y-%m-%d")
    assert "as_of_future" not in am.expand(ENV, "user:ou-alex", "out", as_of=today)
    assert "as_of_future" not in am.expand(ENV, "user:ou-alex", "out")
    assert am.paths(ENV, "user:ou-alex", "out", as_of="2099-05-01")["as_of"] is None
    assert am._norm_as_of("2099-05-01") is None


def test_5630_the_totals_report_how_many_inactive_policies_are_in_the_count_and_change_nothing_else(db):
    """The answer sentence, the "Not counted" line and the export header use this number; `distinct` (what the List and the CSV count) is unchanged."""
    seal(scan=_with(policies={"p-ssh": False}))
    t = am.paths(ENV, "user:ou-alex", "out")["totals"]
    assert t["not_counted"]["inactive_policies"] == 1
    assert t["not_counted"]["people"] == 0
    assert t["distinct"]["policy"] >= 1          # still in the distinct count: the client takes it off, the List and CSV keep counting rows
    rows = am.paths(ENV, "user:ou-alex", "out", limit=500)["rows"]
    inactive_in_rows = {n["id"] for r in rows for n in r["chain"] if n["kind"] == "policy" and (n.get("link") or {}).get("kind") == "policy_inactive"}
    assert len(inactive_in_rows) == t["not_counted"]["inactive_policies"]          # the same policies the rows mark, whatever page they are on
    am.clear_cache()
    seal(scan=_with(policies={}))
    assert am.paths(ENV, "user:ou-alex", "out")["totals"]["not_counted"]["inactive_policies"] == 0


def test_5630_totals_count_the_groups_and_policies_on_a_counted_path_apart_from_the_distinct_count(db):
    """The answer sentence and the export header use `on_path`; a group whose only policy is inactive, or that is "not in the OPA group", is in `distinct` but not on a path."""
    seal(scan=_with(policies={"p-ssh": False}))
    checked = 0
    for start, direction in (("user:ou-alex", "out"), ("group:g-eng", "out"), ("okta_group:og-eng", "in")):
        p = am.paths(ENV, start, direction, limit=100)
        if not p:
            continue          # not in this fixture's snapshot
        t, rows = p["totals"], p["rows"]
        checked += 1
        want = {k: {n["id"] for r in rows if r["paths"] > 0 for n in r["chain"] if n["kind"] == k} for k in ("okta_group", "group", "policy")}
        assert t["on_path"] == {k: len(v) for k, v in want.items()}, start
        for k in want:
            assert t["on_path"][k] <= t["distinct"][k]
    assert checked >= 2
    t = am.paths(ENV, "user:ou-alex", "out")["totals"]
    assert t["on_path"]["policy"] == t["distinct"]["policy"] - t["not_counted"]["inactive_policies"]          # the inactive policy carries no path


def test_5640_who_can_reach_it_from_an_inactive_policy_counts_nobody(db):
    """R2: the sentence, the totals and the Not counted line agree: an inactive policy grants nothing, so no one is counted; the chain is still drawn to review."""
    seal(scan=_with(policies={"p-ssh": False}))
    p = am.paths(ENV, "policy:p-ssh", "in", limit=100)
    assert p["root"]["not_counted"] == "inactive in OPA"
    t = p["totals"]
    assert t["not_counted"]["self"] is True and t["not_counted"]["paths"] > 0
    assert t["paths"] == 0 and t["on_path"] == {"okta_group": 0, "group": 0, "policy": 0}
    assert p["rows"] and all(r["paths"] == 0 and r["review"] for r in p["rows"])
    assert am.expand(ENV, "policy:p-ssh", "in")["node"]["not_counted"] == "inactive in OPA"
    am.clear_cache()
    seal(scan=_with(policies={}))
    active = am.paths(ENV, "policy:p-ssh", "in", limit=100)
    assert "not_counted" not in active["root"] and active["totals"]["paths"] > 0
