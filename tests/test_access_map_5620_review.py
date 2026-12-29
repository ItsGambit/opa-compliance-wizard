"""5.62.0 independent review: one test per finding (each failed before its fix). Fictional data from tests/access_map_fixture.py."""
import threading
import time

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


def _alex_out_of_ops():
    """Alex is still in the Okta group Operations (pushed to OPA's Ops) but no longer an OPA member of Ops."""
    seal(); seal_okta(ops_status="ACTIVE")
    scan = model()
    scan["users"][0]["groups"] = [{"id": "g-eng"}]
    seal(scan=scan, captured_at="2099-01-01T00:00:00.000Z")
    am.clear_cache()


# ---- H1: nothing below an "in Okta only" group is a path -----------------------------------------------------------------------
def test_h1_find_does_not_follow_a_path_through_an_in_okta_only_group(db):
    _alex_out_of_ops()
    f = am.find(ENV, "user:ou-alex", "out", target="resource:s1")
    assert f["total_paths"] == 1 and f["policy_count"] == 1
    assert not any(n["key"] == "group:g-ops" for p in f["paths"] for n in p)
    ends = am.find(ENV, "user:ou-alex", "out", target="group:g-ops")        # the group itself is still found: it is where the link ends
    assert ends["total_paths"] == 1 and ends["paths"][0][-1]["link"]["kind"] == "in_okta_only"


def test_h1_find_text_search_does_not_offer_what_lies_below_it(db):
    _alex_out_of_ops()
    keys = [n["key"] for n in am.find(ENV, "user:ou-alex", "out", q="ops")["results"]]
    assert "policy:p-ops" not in keys and "resource:f10" not in keys


def test_h1_the_list_and_the_csv_stop_at_the_end_and_the_totals_do_not_count_below_it(db):
    _alex_out_of_ops()
    for detail in (False, True):
        rows = am.paths(ENV, "user:ou-alex", "out", limit=500, detail=detail)["rows"]
        assert not any(n["key"] in ("policy:p-ops", "policy:p-rel", "resource:f10") for r in rows for n in r["chain"])
        end_rows = [r for r in rows if r["chain"][-1]["key"] == "group:g-ops"]
        assert end_rows and all(r["paths"] == 0 and r["leaf"] is None and r["end"] == "in_okta_only" for r in end_rows)
    t = am.paths(ENV, "user:ou-alex", "out")["totals"]
    assert t["distinct"]["policy"] == 1 and t["distinct"]["resource"] == 3 and t["paths"] == 3


def test_h1_also_via_does_not_count_a_path_through_the_end(db):
    _alex_out_of_ops()
    r = am.expand(ENV, "policy:p-ssh", "out", ctx="group:g-eng", via="user:ou-alex")
    assert all("also_via" not in c for c in r["children"])           # s1 is reached once now
    assert am._leaf_path_count(am.get_index(ENV), ("user", "ou-alex"), "out", "s1") == 1


def test_h1_who_can_reach_it_lists_only_people_the_scan_puts_in_the_group(db):
    seal(); seal_okta(ops_status="ACTIVE")
    am.clear_cache()
    r = am.expand(ENV, "group:g-ops", "in")
    assert r["in_okta_only"] == 0
    # Pat is in the Okta group Engineering but is no OPA user: never a person in the map, counted in the pill
    assert am.expand(ENV, "group:g-eng", "in")["in_okta_only"] == 1


# ---- H2: "Also via" is cheap ---------------------------------------------------------------------------------------------------
def _big_scan(members):
    scan = model()
    scan["users"] += [{"id": f"ou-b{i:05d}", "name": f"big{i:05d}@example.com", "status": "ACTIVE", "user_type": "human", "details": {"email": f"big{i:05d}@example.com"}, "groups": [{"id": "g-eng"}, {"id": "g-ops"}]} for i in range(members)]
    return scan


def test_h2_a_page_of_100_people_with_also_via_is_fast_even_in_a_big_group(db):
    seal(scan=_big_scan(12000))
    # push read too, so the Okta-group branch is exercised
    seal_okta()
    am.clear_cache()
    am.get_index(ENV)
    t = time.monotonic()
    r = am.expand(ENV, "group:g-eng", "in", limit=100, via="resource:s1")
    first = time.monotonic() - t
    t = time.monotonic()
    r2 = am.expand(ENV, "okta_group:og-eng", "in", ctx="group:g-eng", limit=100, via="resource:s1")
    second = time.monotonic() - t
    assert len(r["children"]) == 100 and len(r2["children"]) <= 100
    assert first < 0.5 and second < 0.5, (first, second)


@pytest.mark.parametrize("push", [False, True])
@pytest.mark.parametrize("gone", [False, True])
def test_h2_the_fast_count_agrees_with_the_walk_for_every_root_and_leaf(db, push, gone):
    seal()
    if push:
        seal_okta(ops_status="ACTIVE")
    if gone:
        scan = model(); scan["users"][0]["groups"] = [{"id": "g-eng"}]
        seal(scan=scan, captured_at="2099-01-01T00:00:00.000Z")
    am.clear_cache()
    index = am.get_index(ENV)
    leaf_res = ["s1", "s2", "s3", "f9", "f10"]
    for root in [("user", u) for u in index.users] + [("group", g) for g in index.groups] + [("policy", p) for p in index.policies]:
        for rid in leaf_res:
            walked = am._find_chains(index, root, "out", ("resource", rid), 0)[1]
            assert am._leaf_path_count(index, root, "out", rid) == walked, (root, rid)
    for root in [("resource", r) for r in leaf_res] + [("group", g) for g in index.groups] + [("policy", p) for p in index.policies]:
        for uid in index.users:
            walked = am._find_chains(index, root, "in", ("user", uid), 0)[1]
            assert am._leaf_path_count(index, root, "in", uid) == walked, (root, uid)


# ---- H3: find in this group -------------------------------------------------------------------------------------------------
def test_h3_search_within_an_okta_group_needs_and_uses_the_group_it_hangs_from(db):
    seal(); seal_okta()
    r = am.search(ENV, "user", "al", within="okta_group:og-eng", ctx="group:g-eng")
    assert [n["key"] for n in r["results"]] == ["user:ou-alex"]
    assert am.search(ENV, "user", "al", within="okta_group:og-eng")["results"] == []          # without the OPA group above it, nobody can be said to be in it


def test_h3_search_within_an_opa_group_with_a_push_finds_every_member(db):
    seal(); seal_okta()
    assert [n["key"] for n in am.search(ENV, "user", "al", within="group:g-eng")["results"]] == ["user:ou-alex"]
    assert [n["key"] for n in am.search(ENV, "user", "lee", within="group:g-eng")["results"]] == ["user:ou-lee"]        # in OPA only: a direct child
    assert [n["key"] for n in am.search(ENV, "user", "sa", within="group:g-eng")["results"]] == ["user:ou-sam"]        # reached through the Okta group


def test_h3_a_resource_search_within_a_policy_uses_the_group_above_it(db):
    seal()
    assert [n["key"] for n in am.search(ENV, "resource", "prod", within="policy:p-ssh", ctx="group:g-eng")["results"]] == ["resource:s2", "resource:s1"]
    r = am.search(ENV, "resource", "vault", within="policy:p-rel", ctx="group:g-fin")
    assert [n["key"] for n in r["results"]] == ["resource:f9"]


# ---- M1: assignment scoping keeps ordinary rules --------------------------------------------------------------------------------
def _mixed_rules_scan():
    scan = model()
    scan["policies"][2]["rules"].append({"name": "plain", "resource_type": "server_based_resource", "privileges": [{"privilege_type": "ssh", "flags": ["user"]}], "conditions": [],
                                         "resolutions": [{"kind": "resolved", "id": "s2", "name": "prod-app-01", "resource_kind": "individual_server", "project_id": "pr1", "project_name": "data-platform"}]})
    return scan


def test_m1_a_group_with_an_assignment_also_gets_the_ordinary_rules_of_the_policy(db):
    seal(scan=_mixed_rules_scan())
    r = am.expand(ENV, "policy:p-rel", "out", ctx="group:g-fin")
    assert sorted(c["key"] for c in r["children"]) == ["resource:f9", "resource:s2"]
    assert sorted(c["key"] for c in am.expand(ENV, "policy:p-rel", "out", ctx="group:g-ops")["children"]) == ["resource:f10", "resource:s2"]


def test_m1_the_policy_is_drawn_as_granting_the_ordinary_resource_to_its_groups(db):
    seal(scan=_mixed_rules_scan())
    groups = [c["key"] for c in am.expand(ENV, "policy:p-rel", "in", ctx="resource:s2")["children"]]
    assert sorted(groups) == ["group:g-fin", "group:g-ops"]
    assert "policy:p-rel" in [c["key"] for c in am.expand(ENV, "resource:s2", "in")["children"]]


def test_m1_relationship_resources_go_only_to_groups_that_hold_the_relationship(db):
    scan = _mixed_rules_scan()
    scan["policies"][2]["principals"]["user_groups"].append({"id": "g-eng"})         # named as a principal, with no assignment
    seal(scan=scan)
    named = sorted(c["key"] for c in am.expand(ENV, "policy:p-rel", "out", ctx="group:g-eng")["children"])
    assert named == ["resource:s2"]                                                  # the ordinary rule only, never the finance vaults
    assert [c["key"] for c in am.expand(ENV, "policy:p-rel", "in", ctx="resource:f9")["children"]] == ["group:g-fin"]


# ---- M2: paging does not re-walk -----------------------------------------------------------------------------------------------
def _wide_scan(n_resources=400, policies=6):
    scan = model()
    many = [{"kind": "resolved", "id": f"r{i:05d}", "name": f"srv-{i:05d}", "resource_kind": "individual_server", "project_id": "pr1", "project_name": "dp"} for i in range(n_resources)]
    for k in range(policies):
        scan["policies"].append({"id": f"pp{k}", "name": f"Policy {k}", "active": True, "principals": {"user_groups": [{"id": "g-eng"}]}, "relationship_ids": [],
                                 "rules": [{"name": "r", "resource_type": "server_based_resource", "privileges": [{"privilege_type": "ssh", "flags": ["user"]}], "conditions": [], "resolutions": many}]})
    return scan


def test_m2_sequential_pages_resume_one_walk_and_return_every_row_once(db, monkeypatch):
    seal(scan=_wide_scan())
    walks = []
    real_init = am._Cursor.__init__
    monkeypatch.setattr(am._Cursor, "__init__", lambda self, *a, **k: (walks.append(1), real_init(self, *a, **k))[1])
    seen, after, pages = [], 0, 0
    while after is not None:
        r = am.paths(ENV, "user:ou-alex", "out", after=after, limit=100, detail=True)
        seen += [tuple(n["key"] for n in row["chain"]) for row in r["rows"]]
        after, pages = r["next"], pages + 1
    assert len(seen) == len(set(seen)) == 2400 + 5 and pages >= 24
    assert len(walks) == 1          # one walk resumed for every page, not one walk per page


def test_m2_a_page_asked_for_out_of_order_still_starts_from_the_right_row(db):
    seal(scan=_wide_scan())
    whole = []
    after = 0
    while after is not None:
        r = am.paths(ENV, "user:ou-alex", "out", after=after, limit=100, detail=True)
        whole += [row["chain"][-1]["key"] for row in r["rows"]]
        after = r["next"]
    am.drop_cursors()
    jump = am.paths(ENV, "user:ou-alex", "out", after=1234, limit=50, detail=True)
    assert [row["chain"][-1]["key"] for row in jump["rows"]] == whole[1234:1284] and jump["next"] == 1284


def test_m2_two_walks_of_different_starts_do_not_share_a_cursor(db):
    seal(scan=_wide_scan())
    a = am.paths(ENV, "user:ou-alex", "out", after=0, limit=10, detail=True)
    b = am.paths(ENV, "user:ou-sam", "out", after=0, limit=10, detail=True)
    a2 = am.paths(ENV, "user:ou-alex", "out", after=10, limit=10, detail=True)
    assert a2["rows"][0]["chain"][0]["key"] == "user:ou-alex" and b["rows"][0]["chain"][0]["key"] == "user:ou-sam" and a["next"] == 10


def test_m2_a_detailed_walk_of_many_paths_is_linear_not_quadratic(db):
    seal(scan=_wide_scan(n_resources=1500, policies=8))
    t = time.monotonic()
    after, n = 0, 0
    while after is not None:
        r = am.paths(ENV, "user:ou-alex", "out", after=after, limit=500, detail=True)
        n += len(r["rows"]); after = r["next"]
    assert n >= 12000 and time.monotonic() - t < 6.0, (n, time.monotonic() - t)


# ---- M3: members that were not read are not "in OPA only" -----------------------------------------------------------------------
def test_m3_a_partly_read_okta_group_makes_no_opa_only_review_items(db):
    seal(); seal_okta(truncated=True)
    r = am.expand(ENV, "group:g-eng", "in")
    people = [c for c in r["children"] if c["kind"] == "user"]
    assert people and all(c["link"]["kind"] == "opa_unknown" and not c["link"]["review"] for c in people)
    assert "members not read" in people[0]["link"]["caption"]
    assert r["in_okta_only"] == 0                                         # from a partly read group nothing can be said about who is NOT in it
    u = am.expand(ENV, "user:ou-lee", "out")
    assert [c["link"]["kind"] for c in u["children"]] == ["opa_unknown"]
    assert am.paths(ENV, "user:ou-lee", "out")["totals"]["review_rows"] == 0


def test_m3_the_everyone_group_and_an_unreadable_read_are_partial_too(db):
    seal(); push, _rules = seal_okta()
    snap = audit_store.get_config_snapshot(ENV, push["snapshot_id"])
    items = []
    for i in snap["items"]:
        o = dict(i["object"])
        if i["key"] == "group:og-eng":
            o["members_state"] = "everyone"
        items.append((i["key"], o))
    audit_store.record_config_snapshot(ENV, cap.KIND_GROUP_PUSH, items, status="ok", source_endpoint="x", meta={}, captured_at="2099-01-01T00:00:00.000Z")
    am.clear_cache()
    assert all(c["link"]["kind"] != "opa_only" for c in am.expand(ENV, "group:g-eng", "in")["children"] if c["kind"] == "user")


def test_m3_a_fully_read_group_still_flags_opa_only(db):
    seal(); seal_okta()
    assert am.expand(ENV, "user:ou-lee", "out")["children"][0]["link"]["kind"] == "opa_only"


# ---- M5: one build at a time, and the cache counts what an index has cached -------------------------------------------------------
def test_m5_builds_for_different_environments_never_overlap(db, monkeypatch):
    other = "99999999-9999-9999-9999-999999999999"
    seal(); seal(env=other)
    running, peak, lock = [0], [0], threading.Lock()
    real = am.MapIndex._link_everything

    def slow(self):
        with lock:
            running[0] += 1; peak[0] = max(peak[0], running[0])
        time.sleep(0.15)
        real(self)
        with lock:
            running[0] -= 1
    monkeypatch.setattr(am.MapIndex, "_link_everything", slow)
    threads = [threading.Thread(target=am.get_index, args=(e,)) for e in (ENV, other)]
    [t.start() for t in threads]; [t.join() for t in threads]
    assert peak[0] == 1


def test_m5_a_stale_index_is_freed_before_the_new_one_is_built(db, monkeypatch):
    seal()
    am.get_index(ENV)
    seal(captured_at="2099-01-01T00:00:00.000Z")
    seen = []
    real = am.MapIndex.__init__

    def spy(self, *a, **k):
        seen.append(len(am._CACHE))
        real(self, *a, **k)
    monkeypatch.setattr(am.MapIndex, "__init__", spy)
    am.get_index(ENV)
    assert seen == [0]


def test_m5_lists_an_index_keeps_for_later_pages_are_counted_and_capped(db):
    seal(scan=_big_scan(3000)); seal_okta()
    index = am.get_index(ENV)
    before = index.current_bytes()
    index.group_members_in_okta("og-eng", "g-eng")
    index.direct_members("g-eng")
    assert index.current_bytes() > before
    for i in range(200):
        index._remember(("fill", i), list(range(2000)))
    assert index._lazy_bytes <= am.LAZY_MAX_BYTES and len(index._lazy) <= 64


# ---- L: cheap lows -------------------------------------------------------------------------------------------------------------
def test_l7_search_orders_are_precomputed(db):
    seal(); seal_okta()
    index = am.get_index(ENV)
    assert index.res_search and index.og_search and [n["label"] for n in am.search(ENV, "resource", "prod")["results"]] == ["prod-app-01", "prod-db-01"]


def test_a_chain_node_says_the_same_as_the_node_it_stands_for(db):
    seal(); seal_okta()
    index = am.get_index(ENV)
    for kind, ident in [("user", "ou-alex"), ("group", "g-eng"), ("okta_group", "og-eng"), ("policy", "p-ops"), ("resource", "s1")]:
        assert am._chain_node(index, kind, ident, None)["sub"] == am.make_node(index, kind, ident)["sub"]


# ---- the owner's freedom: build in the background, keep what has not changed, on disk ---------------------------------------------
@pytest.fixture
def background(db):
    am.set_background(True)
    yield
    am.set_background(False)
    for _ in range(100):
        if not any(b.get("thread") is not None and b["thread"].is_alive() for b in list(am._BUILDS.values())):
            break
        time.sleep(0.05)
    am._BUILDS.clear()


def _wait_built(env=ENV, as_of=None, seconds=10.0):
    end = time.monotonic() + seconds
    while time.monotonic() < end:
        try:
            return am.get_index(env, as_of)
        except am.Building:
            time.sleep(0.02)
    raise AssertionError("the map was not built in time")


def test_a_map_that_is_not_built_is_built_in_the_background_and_a_request_answers_building_at_once(background):
    seal(); seal_okta()
    t = time.monotonic()
    with pytest.raises(am.Building) as exc:
        am.get_index(ENV)
    assert time.monotonic() - t < 1.0 and exc.value.info["started"] and not exc.value.info["error"]
    index = _wait_built()
    assert index.has_opa and am.build_info(ENV) is None


def test_a_build_that_finishes_before_the_request_answers_is_returned_not_reported_as_building(background, monkeypatch):
    """The build thread can finish (installing the index and removing its entry) between starting it and the request deciding what to answer. CI's random-order
    run hit that (seed 527872083): the request raised Building with an empty info. Forced here: the build is waited for inside the start call."""
    seal(); seal_okta()
    real_start = am._start_background_build

    def start_and_finish(*a, **k):
        real_start(*a, **k)
        for b in list(am._BUILDS.values()):
            if b.get("thread") is not None:
                b["thread"].join(15)
    monkeypatch.setattr(am, "_start_background_build", start_and_finish)
    index = am.get_index(ENV)                      # the finished index, not an exception
    assert index.has_opa and am.build_info(ENV) is None


def test_building_always_carries_what_the_route_and_the_page_read_even_when_no_entry_exists(background, monkeypatch):
    """No entry and no index (the queue is full, or a failure is not retried yet): Building still says since when, with the same keys a real entry has."""
    seal(); seal_okta()
    monkeypatch.setattr(am, "_start_background_build", lambda *a, **k: None)
    with pytest.raises(am.Building) as exc:
        am.get_index(ENV)
    info = exc.value.info
    assert info["started"] and info["error"] is None and set(info) >= {"started", "key", "error", "failed_at"}


def test_the_older_map_keeps_being_served_with_a_note_while_a_newer_one_is_built(background, monkeypatch):
    seal()
    old = _wait_built()
    seal(scan=_big_scan(7), captured_at="2099-01-01T00:00:00.000Z")
    gate = threading.Event()
    real = am.MapIndex._link_everything
    monkeypatch.setattr(am.MapIndex, "_link_everything", lambda self: (gate.wait(5), real(self))[1])
    served = am.get_index(ENV)
    assert served is old                                                  # stale, but served
    block = am._snapshots_block(served)
    assert block["building"] and block["building"]["started_at"]
    assert block["stale"]["reason"] == "building" and block["stale"]["newer_snapshot_at"]
    r = am.expand(ENV, "user:ou-alex", "out")
    assert r["state"] == "ok" and r["building"]["started_at"]
    gate.set()
    new = _wait_built()
    for _ in range(100):
        if new is not old:
            break
        time.sleep(0.05)
        new = am.get_index(ENV)
    assert new is not old and len(new.users) == len(old.users) + 7 and am._snapshots_block(new)["building"] is None and am._snapshots_block(new)["stale"] is None


def test_n1_there_is_no_map_cache_on_disk_and_no_pickle_in_the_map_code(background, tmp_path):
    """The saved map was removed: a file the evidence chain does not cover can be forged, and a build takes seconds. Nothing is written beside the archive."""
    import os, re
    seal()
    _wait_built()
    assert not os.path.exists(os.path.join(os.path.dirname(audit_store._audit_db_path()), "access-map-cache"))
    src = open(os.path.join(os.path.dirname(am.__file__), "access_map.py"), encoding="utf-8").read()
    assert not re.search(r"^\s*(import|from)\s+(pickle|marshal|zlib|hashlib)\b", src, re.M) and "Unpickler" not in src
    for name in ("save_to_disk", "load_from_disk", "_cache_file", "_cache_dir"):
        assert not hasattr(am, name)


def test_n1_a_restart_builds_again_in_the_background_and_an_old_dev_cache_folder_is_removed(background, monkeypatch):
    import os
    seal()
    _wait_built()
    legacy = os.path.join(os.path.dirname(audit_store._audit_db_path()), "access-map-cache")
    os.makedirs(legacy)
    open(os.path.join(legacy, "x.idx"), "wb").write(b"old")
    am._CACHE.clear()                                   # a restart
    # #219: the background build waits on an event THIS test controls, so "still building" is true when it is asserted, on any runner speed
    release = threading.Event()
    real_build = am._build
    monkeypatch.setattr(am, "_build", lambda *a, **k: (release.wait(30), real_build(*a, **k))[1])
    am.set_background(True)                             # what the server does at start
    try:
        assert not os.path.exists(legacy)
        with pytest.raises(am.Building):
            am.get_index(ENV)
    finally:
        release.set()
    assert _wait_built().has_opa


def test_deleting_an_environment_drops_its_built_map(db):
    seal()
    am.get_index(ENV)
    am.purge_cache(ENV)
    assert not am._CACHE


def test_a_failed_background_build_is_said_and_not_retried_on_every_request(background, monkeypatch):
    seal()
    calls = []
    monkeypatch.setattr(am, "_build", lambda *a, **k: (calls.append(1), (_ for _ in ()).throw(RuntimeError("boom")))[1])
    with pytest.raises(am.Building):
        am.get_index(ENV)
    for _ in range(100):
        info = am.build_info(ENV)
        if info and info["error"]:
            break
        time.sleep(0.02)
    assert info["error"] == "RuntimeError"
    with pytest.raises(am.Building) as exc:
        am.get_index(ENV)
    assert exc.value.info["error"] and len(calls) == 1


def test_a_background_build_leaves_no_thread_or_file_open_behind(background):
    import os
    before_threads = threading.active_count()
    before_fds = len(os.listdir("/proc/self/fd")) if os.path.isdir("/proc/self/fd") else None
    for i in range(3):
        seal(captured_at=f"2099-01-0{i + 1}T00:00:00.000Z")
        _wait_built()
    for _ in range(100):
        if threading.active_count() <= before_threads:
            break
        time.sleep(0.05)
    assert threading.active_count() <= before_threads
    if before_fds is not None:
        assert len(os.listdir("/proc/self/fd")) <= before_fds + 3


def test_n2_after_a_failed_rebuild_the_old_map_is_served_as_stale_with_the_reason_never_as_current(background, monkeypatch):
    seal()
    old = _wait_built()
    seal(scan=_big_scan(3), captured_at="2099-01-01T00:00:00.000Z")
    monkeypatch.setattr(am, "_build", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    first = am.get_index(ENV)
    assert first is old and am._snapshots_block(first)["stale"]["reason"] in ("building", "failed")
    for _ in range(100):
        info = am.build_info(ENV)
        if info and info["error"]:
            break
        time.sleep(0.02)
    served = am.get_index(ENV)
    assert served is old
    block = am._snapshots_block(served)
    assert block["building"] is None                                          # nothing is being built any more ...
    st = block["stale"]                                                       # ... but the map is still older than the newest snapshots, and says so
    assert st["reason"] == "failed" and st["error"] == "RuntimeError" and st["since"] and st["newer_snapshot_at"].startswith("2099-01-01")
    r = am.expand(ENV, "user:ou-alex", "out")
    assert r["state"] == "ok" and r["stale"]["reason"] == "failed"
    assert block["snapshots"]["opa_access_state"]["captured_at"] < st["newer_snapshot_at"]


def test_n2_a_map_that_is_current_has_no_stale_note(db):
    seal()
    assert am._snapshots_block(am.get_index(ENV))["stale"] is None
