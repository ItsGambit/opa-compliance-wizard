"""5.62.0 (tracker #159) Okta group rules and the OPA app's group push: the capture, against the fake Okta of the 5.61.0 tests (extended with
group rules and push mappings in the shapes a live org returned). Read-only: GET only, no Okta org is called."""
import json

import pytest

import audit_store
import okta_apps_policies as cap
from test_okta_apps_policies_5610 import A_OPA, ENV, G_ENG, G_ENG_APP, G_OPS, G_OPS_APP, U_ALEX, U_KIM, FakeOkta, _err


def _items(snap):
    return {i["key"]: i["object"] for i in audit_store.get_config_snapshot(ENV, snap["snapshot_id"])["items"]}


@pytest.fixture
def db(tmp_audit_store):
    audit_store.run_migrations()


def test_group_rules_keep_the_name_the_groups_they_assign_to_and_the_expression(db):
    snaps = cap.capture_and_store(ENV, FakeOkta())
    rules = _items(snaps[cap.KIND_GROUP_RULES])
    rule = rules["rule:0prRULE0000000000001"]
    assert rule["name"] == "Engineers by department" and rule["assigns_to_group_ids"] == [G_ENG] and "Engineering" in rule["expression"]
    assert set(rule) == {"kind", "id", "name", "status", "assigns_to_group_ids", "expression", "last_updated"}      # nothing else of the rule is kept


def test_push_mappings_target_groups_and_source_members_are_stored_in_chunks(db):
    snaps = cap.capture_and_store(ENV, FakeOkta())
    items = _items(snaps[cap.KIND_GROUP_PUSH])
    assert items["mapping:gpm1"]["source_group_id"] == G_ENG and items["mapping:gpm1"]["target_group_id"] == G_ENG_APP and items["mapping:gpm1"]["status"] == "ACTIVE"
    assert items["mapping:gpm2"]["status"] == "ERROR" and items["mapping:gpm2"]["error_summary"] == "Group name already exists"
    assert items[f"group:{G_ENG_APP}"]["name"] == "Engineering-OPA" and items[f"group:{G_ENG_APP}"]["role"] == "target" and items[f"group:{G_ENG_APP}"]["type"] == "APP_GROUP"
    assert items[f"group:{G_ENG}"]["role"] == "source" and items[f"group:{G_ENG}"]["members_read"] == 2
    chunk = items[f"members:{G_ENG}:0000"]
    assert sorted(i for i, _l in chunk["people"]) == [U_ALEX, "00uSAM00000000000001"] and ["alex@example.com"] == [l for i, l in chunk["people"] if i == U_ALEX]
    blob = json.dumps(items)
    assert "mobilePhone" not in blob and "555-0100" not in blob and "credentials" not in blob       # nothing of a person but id and login


def test_a_source_group_over_25000_members_is_marked_partial_and_stored_in_small_items(db, monkeypatch):
    monkeypatch.setattr(cap, "MAX_PUSH_SOURCE_MEMBERS", 5000)
    fake = FakeOkta()
    fake.opa_members[G_ENG] = [{"id": f"00u{i:017d}", "status": "ACTIVE", "profile": {"login": f"user{i}@example.com"}} for i in range(5000)]
    snaps = cap.capture_and_store(ENV, fake)
    stored = audit_store.get_config_snapshot(ENV, snaps[cap.KIND_GROUP_PUSH]["snapshot_id"])
    objs = {i["key"]: i["object"] for i in stored["items"]}
    assert objs[f"group:{G_ENG}"]["truncated"] is True and objs[f"group:{G_ENG}"]["members_read"] == 5000
    assert (stored["meta"]["partial_groups"] == [{"id": G_ENG, "read": 5000}]) and stored["meta"]["truncated_groups"] == 1
    chunks = [k for k in objs if k.startswith(f"members:{G_ENG}:")]
    assert len(chunks) == 3 and all(len(json.dumps(objs[k])) < 200 * 1024 for k in chunks)


def test_the_read_only_administrator_token_is_refused_on_push_and_that_is_not_a_failure_of_the_capture(db):
    fake = FakeOkta(fail={"push_mappings": lambda: _err(403, "E0000006", "You do not have permission to access the feature you are requesting")})
    snaps = cap.capture_and_store(ENV, fake)
    push = snaps[cap.KIND_GROUP_PUSH]
    assert push["status"] == "refused" and push["meta"]["error_code"] == "E0000006"
    assert snaps[cap.KIND_GROUP_RULES]["status"] == "ok" and all(snaps[k]["status"] == "ok" for k in cap.KINDS)      # rules and the four parts are unaffected
    state, message, _extra = cap.refresh_result(snaps)
    assert state == "ok" and "group push could not be read with this token's role" in message


def test_group_rules_refused_is_recorded_and_the_push_still_runs(db):
    snaps = cap.capture_and_store(ENV, FakeOkta(fail={"group_rules": lambda: _err(403, "E0000006")}))
    assert snaps[cap.KIND_GROUP_RULES]["status"] == "refused" and snaps[cap.KIND_GROUP_PUSH]["status"] == "ok"


def test_an_unreadable_source_group_is_noted_per_part_and_the_rest_is_kept(db):
    fake = FakeOkta()
    original = fake.list_all

    def flaky(path, *a, **k):
        if path.startswith(f"/api/v1/groups/{G_OPS}/users"):
            raise _err(500, "E0000009", "boom")
        return original(path, *a, **k)
    fake.list_all = flaky
    snaps = cap.capture_and_store(ENV, fake)
    push = audit_store.get_config_snapshot(ENV, snaps[cap.KIND_GROUP_PUSH]["snapshot_id"])
    assert push["status"] == "ok" and [u["part"] for u in push["meta"]["unreadable"]] == ["push_group_members"]
    objs = {i["key"]: i["object"] for i in push["items"]}
    assert objs[f"group:{G_OPS}"]["members_state"] == "unreadable" and objs[f"group:{G_ENG}"]["members_state"] == "read"


def test_no_opa_app_means_the_push_is_recorded_as_an_error_with_a_reason_not_as_empty(db):
    fake = FakeOkta()
    fake.apps = [a for a in fake.apps if a["id"] != A_OPA]
    snaps = cap.capture_and_store(ENV, fake)
    assert snaps[cap.KIND_GROUP_PUSH]["status"] == "error" and snaps[cap.KIND_GROUP_PUSH]["meta"]["error_code"] == "no_opa_app"
    assert "No Okta Privileged Access app" in cap.refresh_result(snaps)[1]


def test_an_unchanged_read_is_not_stored_again_and_a_changed_rule_is(db):
    first = cap.capture_and_store(ENV, FakeOkta(), captured_at="2026-12-01T10:00:00.000Z")
    again = cap.capture_and_store(ENV, FakeOkta(), captured_at="2026-12-02T10:00:00.000Z")
    assert again[cap.KIND_GROUP_RULES].get("unchanged") and again[cap.KIND_GROUP_RULES]["snapshot_id"] == first[cap.KIND_GROUP_RULES]["snapshot_id"]
    assert again[cap.KIND_GROUP_PUSH].get("unchanged")
    changed = FakeOkta()
    changed.group_rules[0]["name"] = "Engineers (renamed)"
    third = cap.capture_and_store(ENV, changed, captured_at="2026-12-03T10:00:00.000Z")
    assert not third[cap.KIND_GROUP_RULES].get("unchanged") and third[cap.KIND_GROUP_PUSH].get("unchanged")


def test_the_group_part_has_its_own_time_and_never_takes_the_four_parts_time(db):
    class Clock:
        def __init__(self):
            self.t = 0.0

        def __call__(self):
            return self.t

    clock = Clock()

    class Slow(FakeOkta):
        def list_all(self, path, *a, **k):
            clock.t += 100 if path.startswith("/api/v1/groups/rules") else 0.01
            return super().list_all(path, *a, **k)

    # the group rules call alone costs 100 s of fake time; the group part's own 60 s budget is used up, the other parts were already stored
    snaps = cap.capture_and_store(ENV, Slow(), budget_secs=3600, group_budget_secs=60, clock=clock)
    assert all(snaps[k]["status"] == "ok" for k in cap.KINDS)
    assert snaps[cap.KIND_GROUP_RULES]["status"] == "ok" or snaps[cap.KIND_GROUP_PUSH]["meta"].get("error_code") == "timed_out"


def test_a_deadline_that_leaves_no_time_skips_the_group_part_and_stores_nothing_for_it(db):
    clock = lambda: 1000.0  # noqa: E731
    snaps = cap.capture_and_store(ENV, FakeOkta(), clock=clock, hard_deadline=1000.0 + cap.MARGIN_SECS + 5)
    assert set(snaps) == set(cap.KINDS)


def test_the_capture_only_ever_uses_get(db):
    seen = []
    fake = FakeOkta()
    original = fake.request

    def spy(method, path, *a, **k):
        seen.append(method)
        return original(method, path, *a, **k)
    fake.request = spy
    cap.capture_and_store(ENV, fake)
    assert set(seen) == {"GET"}
