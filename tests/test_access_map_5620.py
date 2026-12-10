"""5.62.0 Access map: the index, expand, search, paths and find, against a small fictional organisation (tests/access_map_fixture.py)."""
import pytest

import access_map as am
import audit_store
import okta_apps_policies as cap
from access_map_fixture import ENV, model, seal, seal_okta


@pytest.fixture
def db(tmp_audit_store):
    audit_store.run_migrations()
    am.clear_cache()
    yield
    am.clear_cache()


def _kids(node, direction, ctx=None, **kw):
    r = am.expand(ENV, node, direction, ctx=ctx, **kw)
    return r, {c["key"]: c for c in r["children"]}


def test_without_a_sealed_scan_the_map_says_so_and_draws_nothing(db):
    r = am.expand(ENV, "user:ou-alex", "out")
    assert r["state"] == "no_snapshot" and r["children"] == []


def test_a_person_reaches_their_opa_groups_policies_and_resources(db):
    seal()
    r, kids = _kids("user:ou-alex", "out")
    assert [c["label"] for c in r["children"]] == ["Engineering-Admins", "Ops"] and r["total"] == 2
    assert kids["group:g-eng"]["link"]["caption"] == "OPA member" and kids["group:g-eng"]["child_count"] == 1
    r, kids = _kids("group:g-eng", "out")
    assert list(kids) == ["policy:p-ssh"] and kids["policy:p-ssh"]["link"]["kind"] == "named" and kids["policy:p-ssh"]["child_count"] == 3
    r, kids = _kids("policy:p-ssh", "out", ctx="group:g-eng")
    assert [c["label"] for c in r["children"]] == ["=cmd|' /C calc'!A0", "prod-app-01", "prod-db-01"]
    assert kids["resource:s2"]["link"]["caption"] == "ssh: admin; ssh: sudo" and kids["resource:s1"]["link"]["caption"] == "ssh: admin"
    assert kids["resource:s1"]["sub"] == "Server, data-platform"


def test_a_group_named_through_an_assignment_brings_only_its_own_resources(db):
    seal()
    r, kids = _kids("group:g-ops", "out")
    assert kids["policy:p-rel"]["link"] == {**kids["policy:p-rel"]["link"], "kind": "assignment", "caption": "by assignment"} and kids["policy:p-rel"]["child_count"] == 1
    _, ops = _kids("policy:p-rel", "out", ctx="group:g-ops")
    _, fin = _kids("policy:p-rel", "out", ctx="group:g-fin")
    _, whole = _kids("policy:p-rel", "out")
    assert list(ops) == ["resource:f10"] and list(fin) == ["resource:f9"] and set(whole) == {"resource:f9", "resource:f10"}
    # the other way: the vault is reached by the one group whose assignment names it, not by both groups of the policy
    _, groups = _kids("policy:p-rel", "in", ctx="resource:f9")
    assert list(groups) == ["group:g-fin"]


def test_who_can_reach_a_server_lists_policies_groups_and_the_groups_people(db):
    seal()
    _, pols = _kids("resource:s1", "in")
    assert list(pols) == ["policy:p-ops", "policy:p-ssh"]
    _, groups = _kids("policy:p-ssh", "in", ctx="resource:s1")
    assert list(groups) == ["group:g-eng"]
    r, people = _kids("group:g-eng", "in")
    assert [c["label"] for c in r["children"]] == ["alex@example.com", "lee@example.com", "sam@example.com"] and r["total"] == 3


def test_a_group_pages_its_people_ten_then_twenty_five_and_never_returns_more_than_a_page(db):
    seal(scan=model(extra_people=60))
    first = am.expand(ENV, "group:g-eng", "in")
    assert len(first["children"]) == 10 and first["total"] == 63 and first["next"] == 10
    second = am.expand(ENV, "group:g-eng", "in", after=10)
    assert len(second["children"]) == 25 and second["next"] == 35
    third = am.expand(ENV, "group:g-eng", "in", after=35, limit=500)
    assert len(third["children"]) == am.PAGE_MAX - 0 or len(third["children"]) == 28
    assert len({c["key"] for c in first["children"] + second["children"]}) == 35      # no person twice across pages
    with pytest.raises(am.BadRequest):
        am.expand(ENV, "group:g-eng", "in", after="x")


def test_bad_requests(db):
    seal()
    for bad in ("nonsense", "box:1", "user:"):
        with pytest.raises(am.BadRequest):
            am.expand(ENV, bad, "out")
    with pytest.raises(am.BadRequest):
        am.expand(ENV, "user:ou-alex", "sideways")
    assert am.expand(ENV, "user:nobody", "out") is None


def test_search_needs_two_characters_and_finds_by_name_or_email(db):
    seal()
    with pytest.raises(am.BadRequest):
        am.search(ENV, "user", "a")
    names = [n["label"] for n in am.search(ENV, "user", "AL")["results"]]
    assert names == ["alex@example.com"]
    assert [n["label"] for n in am.search(ENV, "resource", "prod")["results"]] == ["prod-app-01", "prod-db-01"]
    assert [n["label"] for n in am.search(ENV, "user", "sa", within="group:g-eng")["results"]] == ["sam@example.com"]


def test_paths_group_resources_into_one_row_and_count_every_path(db):
    seal()
    r = am.paths(ENV, "user:ou-alex", "out")
    assert r["totals"]["paths"] == 5 and r["totals"]["rows"] == 3          # g-eng/p-ssh (3 resources), g-ops/p-ops (1), g-ops/p-rel (1 by assignment)
    row = next(x for x in r["rows"] if x["chain"][-1]["label"] == "SSH access")
    assert row["paths"] == 3 and row["leaf"]["by_kind"] == {"Server": 3}
    assert r["totals"]["distinct"]["resource"] == 4 and r["totals"]["distinct"]["group"] == 2
    detail = am.paths(ENV, "user:ou-alex", "out", detail=True, limit=500)
    assert len(detail["rows"]) == r["totals"]["paths"] and all(x["paths"] == 1 for x in detail["rows"])
    assert sum(x["paths"] for x in r["rows"]) == len(detail["rows"])        # the List's Paths column adds up to the true path count


def test_a_person_with_no_group_has_no_rows_and_a_resource_cannot_start_a_what_it_can_reach_map(db):
    seal()
    assert am.paths(ENV, "user:ou-zed", "out")["rows"][0]["leaf"] is None
    with pytest.raises(am.BadRequest):
        am.paths(ENV, "resource:s1", "out")


def test_find_draws_every_path_from_the_root_to_one_server(db):
    seal()
    r = am.find(ENV, "user:ou-alex", "out", target="resource:s1")
    # Alex reaches prod-db-01 through SSH access (Engineering-Admins) and through Ops approval (Ops): two paths, two policies
    assert r["total_paths"] == 2 and r["policy_count"] == 2 and sorted(r["grants"]) == ["ssh: admin", "ssh: user"]
    assert all([n["kind"] for n in p] == ["user", "group", "policy", "resource"] for p in r["paths"])
    none = am.find(ENV, "user:ou-sam", "out", target="resource:s1")
    assert none["total_paths"] == 1                                       # Sam is in Engineering-Admins only
    matches = am.find(ENV, "user:ou-alex", "out", q="prod")
    assert [n["label"] for n in matches["results"]][:2] == ["prod-app-01", "prod-db-01"]
    people = am.find(ENV, "resource:s1", "in", target="user:ou-alex")
    assert people["total_paths"] == 2


def test_the_index_is_built_once_per_snapshot_set_and_rebuilt_when_a_new_one_lands(db):
    seal()
    am.get_index(ENV)
    builds = am.STATS["builds"]
    for _ in range(3):
        am.get_index(ENV)
    assert am.STATS["builds"] == builds
    seal(captured_at="2099-01-01T00:00:00.000Z")
    am.get_index(ENV)
    assert am.STATS["builds"] == builds + 1


def test_one_memory_cap_covers_all_environments_and_evicts_the_least_recently_used(db, monkeypatch):
    other = "99999999-9999-9999-9999-999999999999"
    seal(); seal(env=other)
    monkeypatch.setenv("OCW_ACCESS_MAP_CACHE_MB", "1")
    monkeypatch.setattr(am.MapIndex, "_estimate", lambda self: 700 * 1024)
    am.get_index(ENV)
    am.get_index(other)
    assert am.cache_state()["entries"] == 1 and am.STATS["evictions"] >= 1
    am.get_index(ENV)        # rebuilt on demand
    assert am.cache_state()["entries"] == 1


def test_an_older_snapshot_without_names_still_draws_with_ids(db):
    items = [("user:u1", {"id": "u1", "name": "Old User", "group_ids": ["g1"]}), ("group:g1", {"id": "g1", "name": "G"}),
             ("policy:p1", {"id": "p1", "name": "P", "active": True, "principal_group_ids": ["g1"], "relationship_ids": [],
                            "rules": [{"resource_type": "x", "privilege_flags": ["list"], "resolved_resource_ids": ["r-unnamed"], "resolved_project_ids": []}]})]
    audit_store.record_config_snapshot(ENV, "opa_access_state", items, status="ok")
    _, kids = _kids("policy:p1", "out", ctx="group:g1")
    assert kids["resource:r-unnamed"]["label"] == "r-unnamed" and kids["resource:r-unnamed"]["link"]["caption"] == "list"


# ---- Stage B: the Okta half --------------------------------------------------------------------------
def test_without_a_push_capture_there_are_no_okta_groups_and_no_review_links(db):
    seal()
    r, kids = _kids("user:ou-alex", "out")
    assert all(c["kind"] == "group" for c in r["children"]) and r["okta"]["push"]["state"] == "never_captured"


def test_a_person_reaches_opa_groups_through_the_pushed_okta_group(db):
    seal(); seal_okta()
    r, kids = _kids("user:ou-alex", "out")
    assert [c["key"] for c in r["children"]] == ["okta_group:og-eng", "okta_group:og-ops"]
    assert kids["okta_group:og-eng"]["link"]["caption"] == "member, rule group"        # a rule assigns to the group; never "by rule" of this person
    assert "assigns people to this Okta group. This person is a member." in kids["okta_group:og-eng"]["link"]["reason"]
    assert kids["okta_group:og-ops"]["link"]["caption"] == "member"
    r, kids = _kids("okta_group:og-eng", "out", ctx="user:ou-alex")
    assert list(kids) == ["group:g-eng"] and kids["group:g-eng"]["link"]["caption"] == "pushed, active (by name)" and kids["group:g-eng"]["link"]["matched_by_name"] is True
    r, kids = _kids("okta_group:og-ops", "out", ctx="user:ou-alex")
    assert kids["group:g-ops"]["link"]["caption"] == "push error" and kids["group:g-ops"]["link"]["review"] is True


def test_a_person_in_the_okta_group_but_not_the_opa_group_has_no_path_through_it(db):
    seal(); seal_okta()
    # Kim is in no Okta group here; use Alex against Operations after removing Alex from Ops in OPA
    scan = model()
    scan["users"][0]["groups"] = [{"id": "g-eng"}]            # Alex is no longer an OPA member of Ops
    seal(scan=scan, captured_at="2099-01-01T00:00:00.000Z")
    r, kids = _kids("okta_group:og-ops", "out", ctx="user:ou-alex")
    node = kids["group:g-ops"]
    assert node["link"]["kind"] == "in_okta_only" and node["link"]["caption"] == "Not in the OPA group" and node["end"] is True and node["child_count"] == 0
    assert "no access" not in str(node["link"]).lower()


def test_an_opa_member_in_no_pushed_okta_group_is_in_opa_only_and_the_okta_only_count_is_given(db):
    seal(); seal_okta()
    r, kids = _kids("user:ou-lee", "out")
    assert kids["group:g-eng"]["link"]["kind"] == "opa_only" and kids["group:g-eng"]["link"]["review"] is True
    r = am.expand(ENV, "group:g-eng", "in")
    keys = [c["key"] for c in r["children"]]
    assert keys == ["okta_group:og-eng", "user:ou-lee"]                       # the Okta group first, then the person who is in OPA only
    assert r["in_okta_only"] == 1                                              # Pat is in the Okta group but not an OPA member: never listed as a person
    _, people = _kids("okta_group:og-eng", "in", ctx="group:g-eng")
    assert sorted(people) == ["user:ou-alex", "user:ou-sam"] and "user:ou-lee" not in people
    assert people["user:ou-alex"]["link"]["kind"] == "opa_member"
    assert people["user:ou-sam"]["link"]["kind"] == "okta_inactive" and people["user:ou-sam"]["link"]["review"] is True      # suspended in Okta: a review item (5.62.2)


def test_a_suspended_okta_member_is_marked_and_a_partial_group_says_so(db):
    seal(); seal_okta(truncated=True)
    _, people = _kids("okta_group:og-eng", "in", ctx="group:g-eng")
    assert people["user:ou-sam"].get("okta_status") == "SUSPENDED"
    n = am.expand(ENV, "group:g-eng", "in")["children"][0]
    assert n["partial"].startswith("members partly read")


def test_a_refused_push_read_is_stated_and_the_earlier_read_is_still_used(db):
    seal(); seal_okta(captured_at="2026-12-01T00:00:00.000Z")
    audit_store.record_config_snapshot(ENV, cap.KIND_GROUP_PUSH, [], status="refused", source_endpoint="x", meta={"error_code": "E0000006"}, captured_at="2026-12-02T00:00:00.000Z")
    am.clear_cache()
    r = am.expand(ENV, "user:ou-alex", "out")
    assert r["okta"]["push"]["state"] == "refused" and r["okta"]["push"]["error_code"] == "E0000006" and r["okta"]["push"]["has_earlier"] is True


def test_find_through_the_okta_half_names_the_okta_group(db):
    seal(); seal_okta()
    r = am.find(ENV, "user:ou-alex", "out", target="resource:s1")
    kinds = [[n["kind"] for n in p] for p in r["paths"]]
    assert ["user", "okta_group", "group", "policy", "resource"] in kinds and r["total_paths"] == 2


def test_a_leaf_that_the_root_also_reaches_another_way_says_how_many_other_paths(db):
    seal()
    r = am.expand(ENV, "policy:p-ssh", "out", ctx="group:g-eng", via="user:ou-alex")
    by = {c["key"]: c for c in r["children"]}
    assert "also_via" not in by["resource:s3"]                         # prod-db-01 is the one Alex reaches twice
    r = am.expand(ENV, "policy:p-ops", "out", ctx="group:g-ops", via="user:ou-alex")
    assert r["children"][0]["key"] == "resource:s1" and r["children"][0]["also_via"] == 1
    r = am.expand(ENV, "group:g-eng", "in", via="resource:s1")
    assert [c.get("also_via") for c in r["children"]] == [1, None, None]      # Alex reaches prod-db-01 through two groups


def test_rows_to_review_come_first_and_can_be_the_only_rows(db):
    seal(); seal_okta()
    first = am.paths(ENV, "user:ou-alex", "out", review_first=True)
    flags = [r["review"] for r in first["rows"]]
    assert flags == sorted(flags, reverse=True) and any(flags)        # the push error to Ops is the review row
    only = am.paths(ENV, "user:ou-alex", "out", review_only=True)
    assert only["rows"] and all(r["review"] for r in only["rows"]) and first["totals"]["review_rows"] == len([r for r in am.paths(ENV, "user:ou-alex", "out", limit=100)["rows"] if r["review"]])


def test_a_person_under_an_okta_group_counts_every_path_to_the_resource_when_a_push_was_read(db):
    seal(); seal_okta()
    r = am.expand(ENV, "okta_group:og-eng", "in", ctx="group:g-eng", via="resource:s1")
    by = {c["key"]: c for c in r["children"]}
    assert by["user:ou-alex"].get("also_via") == 1 and "also_via" not in by["user:ou-sam"]       # Alex reaches prod-db-01 through Ops as well
    f = am.find(ENV, "resource:s1", "in", target="user:ou-alex")
    kinds = sorted(tuple(n["kind"] for n in p) for p in f["paths"])
    assert f["total_paths"] == 2 and ("resource", "policy", "group", "okta_group", "user") in kinds
    lee = am.find(ENV, "resource:s1", "in", target="user:ou-lee")                               # Lee is in OPA only: a direct child of the group
    assert lee["total_paths"] == 1 and [n["kind"] for n in lee["paths"][0]] == ["resource", "policy", "group", "user"]
