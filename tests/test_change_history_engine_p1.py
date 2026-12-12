"""5.65.0 Change history, the engine: the index of pointers over the sealed snapshots (ADR-001). Fictional ids and names only."""
import json
import re
from pathlib import Path

import pytest

import audit_store
import change_history as ch
import change_history_diff as dd

ENV = "77777777-7777-7777-7777-777777777777"
OTHER = "88888888-8888-8888-8888-888888888888"
P1, P2 = "rstPOLICY0000000001", "rstPOLICY0000000002"
A1 = "0oaAPP00000000000001"


@pytest.fixture
def db(tmp_audit_store, tmp_environments_file):
    audit_store.run_migrations()


def rule(rid, name, priority, status="ACTIVE", actions=None, conditions=None):
    return {"id": rid, "name": name, "status": status, "priority": priority, "system": False, "type": "ACCESS_POLICY", "created": "c",
            "lastUpdated": "l", "conditions": conditions, "actions": actions or {"appSignOn": {"access": "ALLOW"}}}


def policy(pid=P1, name="VPN sign-in", status="ACTIVE", rules=(), last="2026-12-01T00:00:00.000Z", app_ids=(), state="read", description="d", truncated=False, ptype="ACCESS_POLICY", priority=1):
    obj = {"kind": "policy", "id": pid, "type": ptype, "category": "app_sign_in", "resource_type": "APP", "name": name, "description": description,
           "status": status, "priority": priority, "system": False, "created": "c", "lastUpdated": last, "conditions": None, "settings": None,
           "rules": None if rules is None else list(rules), "app_ids": sorted(app_ids) if state == "read" else None, "mappings_state": state}
    if truncated:
        obj["truncated"] = True
    return obj


def meta(n=1, **extra):
    return {"unreadable": [], "unavailable_types": [], "policies_total": n, **extra}


def snap_policies(policies, at, status="ok", m=None):
    items = [(f"policy:{p['id']}", p) for p in policies]
    return audit_store.record_config_snapshot(ENV, "okta_policies", items if status == "ok" else [], status=status, captured_at=at,
                                              meta=(m if m is not None else meta(len(items))))


def app(aid=A1, label="CRM", status="ACTIVE", last="l"):
    return {"kind": "app", "id": aid, "name": "salesforce", "label": label, "status": status, "sign_on_mode": "SAML_2_0", "created": "c", "lastUpdated": last,
            "features": [], "self_service": False, "universal_logout": None, "access_policy_id": P1}


def assignment(aid=A1, groups=(), users=(), state="read", truncated=False):
    return {"kind": "app_assignments", "app_id": aid, "state": state, "groups": [{"id": g, "priority": 0} for g in groups],
            "direct_users": [{"id": u, "status": "ACTIVE", "sync_state": "x", "login": "kim@example.com"} for u in users], "direct_users_count": len(users),
            "group_users_count": 0, "truncated": truncated}


def snap_apps(pairs, at, status="ok", m=None):
    items = []
    for a, asg in pairs:
        items += [(f"app:{a['id']}", a), (f"app_assignments:{a['id']}", asg)]
    return audit_store.record_config_snapshot(ENV, "okta_apps", items if status == "ok" else [], status=status, captured_at=at,
                                              meta=(m if m is not None else {"unreadable": [], "apps_total": len(pairs), "apps_truncated": False}))


def day(n):
    return f"2026-12-{n:02d}T06:00:00.000Z"


def rows(table, **where):
    conn = audit_store._get_connection()
    sql = f"SELECT * FROM {table} WHERE environment_id = ?" + "".join(f" AND {k} = ?" for k in where)
    return [dict(r) for r in conn.execute(sql, (ENV, *where.values()))]


def versions(object_id=None, include_markers=False):
    out = [v for v in rows("history_versions") if (object_id is None or v["object_id"] == object_id) and (include_markers or not v["is_marker"])]
    return sorted(out, key=lambda v: (v["seen_at"], v["snapshot_id"]))


# --------------------------------------------------------------------------------------------------------------------------------------
def test_migration_16_adds_the_seven_tables_and_they_are_archive_tables(db):
    names = {r[0] for r in audit_store._get_connection().execute("SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 'history_%'")}
    expected = {"history_objects", "history_items", "history_versions", "history_state", "history_reads", "history_erasures", "history_settings"}
    assert names == expected and expected <= set(audit_store.ARCHIVE_TABLES)
    assert audit_store.MIGRATIONS[16] and audit_store._schema_version(audit_store._get_connection()) == 16


def test_baseline_makes_objects_and_no_versions(db):
    snap_policies([policy(P1), policy(P2, name="Other")], day(1))
    stats = ch.derive(ENV)
    assert stats["objects"] == 2 and stats["versions"] == 0 and not stats["failed"]
    objs = {o["object_id"]: o for o in rows("history_objects")}
    assert objs[P1]["first_is_baseline"] == 1 and objs[P1]["name"] == "VPN sign-in" and objs[P1]["state"] == "present"
    assert versions() == []
    assert ch.status(ENV)["state"] == "ready"


def test_a_last_updated_only_change_is_no_version(db):
    snap_policies([policy(last="2026-12-01T00:00:00.000Z")], day(1))
    snap_policies([policy(last="2026-12-02T09:00:00.000Z")], day(2))
    ch.derive(ENV)
    assert versions() == []
    item = rows("history_items", item_key=f"policy:{P1}")[0]
    newest = audit_store.list_config_snapshots(ENV, kind="okta_policies", limit=1)[0]
    assert item["snapshot_id"] == newest["snapshot_id"]     # the pointer moves to the newest sealed copy of the same state


def test_a_rule_inserted_is_one_change_and_later_priorities_are_not_listed(db):
    r1, r2, r3 = rule("ru1", "Staff", 1), rule("ru2", "Contractors", 2), rule("ru3", "Default", 99)
    snap_policies([policy(rules=[r1, r3])], day(1))
    snap_policies([policy(rules=[r1, rule("ru2", "Contractors", 2), rule("ru3", "Default", 100)])], day(2))
    ch.derive(ENV)
    [v] = versions()
    summary = json.loads(v["summary_json"])
    assert summary["rules"] == {"added": 1} and v["change"] == "changed"
    before, after = (audit_store.get_config_snapshot(ENV, s["snapshot_id"]) for s in reversed(audit_store.list_config_snapshots(ENV, kind="okta_policies")))
    res = dd.diff_sections("okta_policy", "main", before["items"][0]["object"], after["items"][0]["object"])
    assert [(o["op"], o.get("position")) for o in res["ops"]] == [("added", 2)]


def test_inserting_a_policy_renumbers_the_others_without_a_version_each_but_a_reorder_is_one(db):
    a, b, c = "rstA0000000000000001", "rstB0000000000000001", "rstC0000000000000001"
    snap_policies([policy(a, name="A", priority=1), policy(b, name="B", priority=2), policy(c, name="C", priority=3)], day(1))
    new = "rstNEW000000000000001"
    snap_policies([policy(new, name="New", priority=1), policy(a, name="A", priority=2), policy(b, name="B", priority=3), policy(c, name="C", priority=4)], day(2))
    ch.derive(ENV)
    assert [(v["object_id"], v["change"]) for v in versions()] == [(new, "added")]          # not a "Priority changed" version for every later policy
    snap_policies([policy(new, name="New", priority=1), policy(b, name="B", priority=2), policy(a, name="A", priority=3), policy(c, name="C", priority=4)], day(3))
    ch.derive(ENV)
    moved = [v for v in versions() if v["seen_at"] == day(3)]
    assert len(moved) == 1 and json.loads(moved[0]["summary_json"])["fields"] == ["priority"]     # a real swap: one policy moved relative to the others
    res = dd.diff_sections("okta_policy", "main", policy(a, name="A", priority=2), policy(a, name="A", priority=3), sections=["order"])
    assert [(o["field"], o["before"], o["after"]) for o in res["ops"]] == [("priority", 2, 3)]
    snap_policies([policy(new, name="New", priority=1), policy(b, name="B", priority=2), policy(c, name="C", priority=7)], day(4), m=meta(3))     # a removal and a gap in the numbers
    ch.derive(ENV)
    assert [v for v in versions() if v["seen_at"] == day(4) and v["change"] != "removed"] == []


def test_a_gap_in_the_numbers_is_not_a_change_but_a_reorder_is(db):
    snap_policies([policy(rules=[rule("a", "A", 1), rule("b", "B", 2), rule("c", "C", 3)])], day(1))
    snap_policies([policy(rules=[rule("a", "A", 1), rule("b", "B", 5), rule("c", "C", 9)])], day(2))   # same order, new numbers
    snap_policies([policy(rules=[rule("c", "C", 1), rule("a", "A", 2), rule("b", "B", 3)])], day(3))   # c moved to the top
    ch.derive(ENV)
    [v] = versions()
    assert json.loads(v["summary_json"])["rules"] == {"moved": 1}
    assert v["seen_at"] == day(3)


def test_failed_refused_and_empty_reads_never_remove(db):
    snap_policies([policy(P1), policy(P2, name="Two")], day(1))
    snap_policies([], day(2), status="error", m={"error_code": "capture_failed"})
    snap_policies([], day(3), status="refused", m={"error_code": "forbidden"})
    snap_policies([policy(P1)], day(4), m=meta(1, unreadable=[{"part": "policy_list", "state": "error"}]))   # a type list failed: incomplete
    ch.derive(ENV)
    assert versions() == [] and {o["state"] for o in rows("history_objects")} == {"present"}
    assert rows("history_state", kind="okta_policies")[0]["last_snapshot_id"] == audit_store.list_config_snapshots(ENV, kind="okta_policies", limit=1)[0]["snapshot_id"]
    snap_policies([policy(P1)], day(5))     # a complete read without the second policy
    ch.derive(ENV)
    [v] = versions()
    assert v["change"] == "removed" and v["object_id"] == P2
    assert {o["object_id"]: o["state"] for o in rows("history_objects")}[P2] == "removed"


def test_a_truncated_app_list_does_not_remove(db):
    snap_apps([(app(), assignment())], day(1))
    snap_apps([], day(2), m={"unreadable": [], "apps_total": 0, "apps_truncated": True})
    ch.derive(ENV)
    assert versions() == []


def test_a_type_list_cut_at_its_cap_blocks_that_type_only(db):
    many = [policy(f"rstFILL{i:014d}", name=f"fill {i}") for i in range(1999)]
    snap_policies([policy(P1, ptype="ACCESS_POLICY"), policy(P2, name="pw", ptype="PASSWORD")] + many, day(1), m=meta(2001))
    # the ACCESS_POLICY list now returns exactly its cap (2000): it may be cut, so P1 missing means nothing; the PASSWORD list is short, so P2 missing is real
    snap_policies([policy(f"rstOTHER{i:013d}", name=f"o{i}") for i in range(2000)], day(2), m=meta(2000))
    ch.derive(ENV)
    removed = {v["object_id"] for v in versions() if v["change"] == "removed"}
    assert P2 in removed and P1 not in removed and not any(o.startswith("rstFILL") for o in removed)


def test_an_unavailable_policy_type_does_not_hide_the_removal_of_another_type(db):
    """A typical org lacks a policy type (Okta answers 400): that must not stop a deletion of another type from being seen (spec 16, ADR 6.5)."""
    m = meta(2, unavailable_types=["DEVICE_SIGNAL_COLLECTION"])
    snap_policies([policy(P1), policy(P2, name="Two", ptype="PASSWORD")], day(1), m=m)
    snap_policies([policy(P1)], day(2), m=meta(1, unavailable_types=["DEVICE_SIGNAL_COLLECTION"]))
    ch.derive(ENV)
    [v] = versions()
    assert v["change"] == "removed" and v["object_id"] == P2


def test_a_failed_type_list_blocks_removals_of_that_type_only(db):
    snap_policies([policy(P1), policy(P2, name="Two", ptype="PASSWORD")], day(1))
    bad = meta(1, unreadable=[{"part": "policy_list", "policy_type": "PASSWORD", "state": "error"}])
    snap_policies([policy("rstNEWONE000000000001", name="new", ptype="ACCESS_POLICY")], day(2), m=bad)
    ch.derive(ENV)
    gone = {v["object_id"] for v in versions() if v["change"] == "removed"}
    assert P1 in gone and P2 not in gone                       # the ACCESS_POLICY list was read, the PASSWORD list was not


def test_a_policy_first_listed_after_a_read_that_could_not_list_its_type_is_first_recorded_not_added(db):
    pw = "rstPASSWORD0000000001"
    snap_policies([policy(P1)], day(1), m=meta(1, unreadable=[{"part": "policy_list", "policy_type": "PASSWORD", "state": "error"}]))
    snap_policies([policy(P1), policy(pw, name="Password policy", ptype="PASSWORD")], day(2))
    snap_policies([policy(P1), policy(pw, name="Password policy", ptype="PASSWORD"), policy(P2, name="really new", ptype="ACCESS_POLICY")], day(3))
    ch.derive(ENV)
    objs = {o["object_id"]: o for o in rows("history_objects")}
    assert objs[pw]["first_is_baseline"] == 1                  # it existed all along; the earlier read just could not see it
    assert objs[P2]["first_is_baseline"] == 0
    assert [(v["object_id"], v["change"]) for v in versions()] == [(P2, "added")]


def test_an_app_first_listed_after_a_truncated_read_is_first_recorded(db):
    snap_apps([(app(), assignment())], day(1), m={"unreadable": [], "apps_total": 1, "apps_truncated": True})
    snap_apps([(app(), assignment()), (app("0oaLATER0000000001", label="Later"), assignment("0oaLATER0000000001"))], day(2))
    ch.derive(ENV)
    assert versions() == [] and {o["object_id"]: o["first_is_baseline"] for o in rows("history_objects")}["0oaLATER0000000001"] == 1


def test_a_removed_object_that_returns_is_added_again(db):
    snap_policies([policy(P1), policy(P2, name="Two")], day(1))
    snap_policies([policy(P1)], day(2))
    snap_policies([policy(P1), policy(P2, name="Two")], day(3))
    ch.derive(ENV)
    kinds = [(v["change"], json.loads(v["summary_json"]).get("returned")) for v in versions(P2)]
    assert kinds == [("removed", None), ("added", True)]
    assert {o["object_id"]: o["state"] for o in rows("history_objects")}[P2] == "present"


def test_a_new_object_after_the_baseline_is_added_not_first_recorded(db):
    snap_policies([policy(P1)], day(1))
    snap_policies([policy(P1), policy(P2, name="Two")], day(2))
    ch.derive(ENV)
    [v] = versions()
    assert v["change"] == "added" and v["object_id"] == P2
    assert {o["object_id"]: o["first_is_baseline"] for o in rows("history_objects")} == {P1: 1, P2: 0}


def test_retention_keeps_n_states_prunes_only_the_index_and_deep_verify_passes(db):
    ch.derive(ENV)  # settings row at the default N = 5
    for i in range(1, 9):       # a baseline and 7 changes
        snap_policies([policy(description=f"d{i}")], day(i))
    before_snapshots = audit_store._get_connection().execute("SELECT COUNT(*) FROM config_snapshot_items").fetchone()[0]
    ch.derive(ENV)
    kept = versions(P1)
    assert len(kept) == 4 and ch.get_settings(ENV)["versions_kept"] == 5          # 4 change rows = 5 states
    assert rows("history_objects")[0]["versions_pruned"] == 3                      # "older versions pruned: 3"
    assert audit_store._get_connection().execute("SELECT COUNT(*) FROM config_snapshot_items").fetchone()[0] == before_snapshots
    assert audit_store.verify_ingestion_chain(ENV, deep=True)["valid"]
    assert [v["seen_at"] for v in kept] == [day(5), day(6), day(7), day(8)]


def test_lowering_n_prunes_in_a_background_sweep_and_raising_asks_for_a_rebuild(db):
    for i in range(1, 7):
        snap_policies([policy(description=f"d{i}")], day(i))
    ch.derive(ENV)
    assert len(versions()) == 4
    res = ch.set_versions_kept(ENV, 3)
    assert res["previous"] == 5 and not res["rebuild_suggested"]
    assert len(versions()) == 4                                      # nothing is pruned inside the request
    ch.derive(ENV)
    assert len(versions()) == 2 and rows("history_objects")[0]["versions_pruned"] == 3
    assert ch.set_versions_kept(ENV, 8)["rebuild_suggested"] is True
    for bad in (1, 101, True, "5", None):
        with pytest.raises(ValueError):
            ch.set_versions_kept(ENV, bad)


def test_a_rerun_and_a_stopped_run_never_duplicate(db):
    for i in range(1, 6):
        snap_policies([policy(P1, description=f"d{i}"), policy(P2, name="Two", description=f"x{i}")], day(i))
    ch.derive(ENV)
    first = sorted((v["object_id"], v["snapshot_id"], v["summary_json"]) for v in versions())
    ch.derive(ENV)
    conn = audit_store._get_connection()
    conn.execute("UPDATE history_state SET last_snapshot_id = 0 WHERE environment_id = ?", (ENV,))   # a watermark lost: the same work again
    conn.commit()
    ch.derive(ENV)
    assert sorted((v["object_id"], v["snapshot_id"], v["summary_json"]) for v in versions()) == first


def test_a_run_that_stops_between_batches_resumes(db, monkeypatch):
    monkeypatch.setattr(ch, "BATCH_OBJECTS", 1)
    snap_policies([policy(P1), policy(P2, name="Two")], day(1))
    snap_policies([policy(P1, description="n1"), policy(P2, name="Two", description="n2")], day(2))
    ticks = iter([0, 0, 0, 0, 0, 1000, 1000, 1000, 1000])    # the budget ends after the first batch of the second snapshot
    stats = ch.derive(ENV, budget_secs=10, clock=lambda: next(ticks, 1000))
    assert stats["building"] and ch.status(ENV)["state"] == "building"
    assert len(versions()) < 2
    stats = ch.derive(ENV)
    assert not stats["building"] and len(versions()) == 2 and ch.status(ENV)["state"] == "ready"


def test_a_part_that_could_not_be_read_is_a_marker_and_a_net_change_since_the_last_full_read(db):
    r_a, r_b = rule("a", "A", 1), rule("b", "B", 2)
    snap_policies([policy(rules=[r_a])], day(1))
    snap_policies([policy(rules=None)], day(2))                       # rules unreadable
    snap_policies([policy(rules=None, description="d2")], day(3))     # still unreadable, a real change elsewhere
    snap_policies([policy(rules=[r_a, r_b], description="d2")], day(4))
    ch.derive(ENV)
    allv = versions(include_markers=True)
    assert [(v["change"], v["is_marker"]) for v in allv] == [("became_unreadable", 1), ("changed", 0), ("changed", 0)]
    real = [v for v in allv if not v["is_marker"]]
    assert json.loads(real[0]["summary_json"])["fields"] == ["description"] and json.loads(real[0]["summary_json"])["unknown"] == ["rules"]
    last = json.loads(real[1]["summary_json"])
    assert last["rules"] == {"added": 1} and last["net"] == ["rules"]    # the change since the last FULL read, not "all rules added"
    part = json.loads(real[1]["parts_json"])[0]
    assert part["before_full"]["rules"]["snapshot_id"] < part["before_snapshot_id"]
    assert rows("history_objects")[0]["versions_pruned"] == 0             # the marker is not a version and is not counted


def test_apps_are_one_object_of_two_items(db):
    snap_apps([(app(), assignment(groups=["g1"]))], day(1))
    snap_apps([(app(), assignment(groups=["g1", "g2"], users=["u1"]))], day(2))
    snap_apps([(app(label="CRM 2"), assignment(groups=["g1", "g2"], users=["u1"]))], day(3))
    ch.derive(ENV)
    v1, v2 = versions(A1)
    assert json.loads(v1["summary_json"]) == {"groups": {"added": 1}, "direct_users": {"added": 1}}
    assert [p["part"] for p in json.loads(v1["parts_json"])] == ["assignments"] and json.loads(v2["summary_json"])["fields"] == ["label"]
    assert {r["part"] for r in rows("history_items")} == {"main", "assignments"}


def test_a_direct_users_name_edit_and_a_truncated_assignment_list_are_no_versions(db):
    snap_apps([(app(), assignment(users=["u1"]))], day(1))
    a = assignment(users=["u1"])
    a["direct_users"][0]["login"] = "someone-else@example.com"
    snap_apps([(app(), a)], day(2))
    snap_apps([(app(), assignment(users=[], truncated=True))], day(3))      # unknown, not "all users removed"
    ch.derive(ENV)
    assert versions() == []
    assert [v["change"] for v in versions(include_markers=True)] == ["became_unreadable"]


def test_the_store_holds_no_value(db):
    secret_name, secret_login = "Payroll Admins Policy", "kim@example.com"
    snap_policies([policy(name=secret_name, description="top secret text", rules=[rule("a", "Secret Rule", 1)])], day(1))
    snap_policies([policy(name=secret_name, description="other secret", rules=[rule("a", "Secret Rule", 1, status="INACTIVE")])], day(2))
    snap_apps([(app(label="Hidden label"), assignment(users=["u1"]))], day(1))
    snap_apps([(app(label="Hidden label 2"), assignment(users=["u1", "u2"]))], day(2))
    ch.derive(ENV)
    stored = " ".join(v["summary_json"] + v["parts_json"] for v in rows("history_versions"))
    for text in ("top secret", "other secret", "Secret Rule", "Hidden label", secret_login, "ALLOW"):
        assert text not in stored
    assert [o["name"] for o in rows("history_objects") if o["object_id"] == P1] == [secret_name]   # the one personal-ish value: the display name
    assert "delta" not in {c[1] for c in audit_store._get_connection().execute("PRAGMA table_info(history_versions)")}


def test_an_erased_object_is_never_derived_again_not_even_by_a_rebuild(db):
    snap_policies([policy(P1), policy(P2, name="Two")], day(1))
    snap_policies([policy(P1, description="n"), policy(P2, name="Two", description="n")], day(2))
    conn = audit_store._get_connection()
    conn.execute("INSERT INTO history_erasures (environment_id, object_type, object_id, erased_at) VALUES (?, 'okta_policy', ?, 'x')", (ENV, P2))
    conn.commit()
    ch.derive(ENV)
    assert {v["object_id"] for v in versions()} == {P1} and {o["object_id"] for o in rows("history_objects")} == {P1}
    conn.execute("UPDATE history_settings SET rebuilt_at = NULL WHERE environment_id = ?", (ENV,))
    conn.commit()
    ch.rebuild(ENV)
    ch.derive(ENV)
    assert {o["object_id"] for o in rows("history_objects")} == {P1} and len(rows("history_erasures")) == 1


def test_rebuild_gives_the_same_index_and_keeps_reads_erasures_and_settings(db):
    for i in range(1, 6):
        snap_policies([policy(description=f"d{i}", rules=[rule("a", "A", 1, status="ACTIVE" if i % 2 else "INACTIVE")])], day(i))
    snap_apps([(app(), assignment(groups=["g"]))], day(1))
    snap_apps([(app(status="INACTIVE"), assignment(groups=["g"]))], day(2))
    ch.derive(ENV)

    def shape():
        return (sorted((v["object_id"], v["snapshot_id"], v["change"], v["summary_json"], v["parts_json"]) for v in rows("history_versions")),
                sorted((o["object_id"], o["state"], o["first_is_baseline"], o["versions_pruned"]) for o in rows("history_objects")),
                sorted((i["item_key"], i["item_sha"], i["snapshot_id"], i["tracked_sha"]) for i in rows("history_items")))

    live = shape()
    assert live[0]
    conn = audit_store._get_connection()
    conn.execute("INSERT INTO history_reads (environment_id, kind, read_at, snapshot_id) VALUES (?, 'okta_policies', ?, 1)", (ENV, "2026-12-09T06:00:00.000Z"))
    conn.execute("INSERT INTO history_erasures (environment_id, object_type, object_id, erased_at) VALUES (?, 'okta_policy', 'rstNOTHERE0000000001', 'x')", (ENV,))
    conn.commit()
    ch.set_versions_kept(ENV, 5)
    ch.rebuild(ENV)
    # the request only marks it: the watermark is at the floor and the flag is set; the rows are deleted by the background step
    assert ch.get_settings(ENV)["rebuild_pending"] == 1 and {r["last_snapshot_id"] for r in rows("history_state")} == {0} and rows("history_versions")
    assert ENV in ch.environments_to_derive()
    ch.derive(ENV)
    assert ch.get_settings(ENV)["rebuild_pending"] == 0 and len(rows("history_reads")) == 1 and len(rows("history_erasures")) == 1
    assert shape() == live                     # backfill is the same engine: everything but the window basis is the same
    with pytest.raises(ValueError):
        ch.rebuild(ENV)                        # refused within ten minutes of the previous one


def test_a_crash_in_the_middle_of_a_rebuild_never_turns_objects_into_added_versions(db):
    for i in range(1, 5):
        snap_policies([policy(P1, description=f"d{i}"), policy(P2, name="Two")], day(i))
    ch.derive(ENV)
    live = sorted((v["object_id"], v["snapshot_id"], v["change"]) for v in versions())
    ch.rebuild(ENV)
    conn = audit_store._get_connection()
    conn.execute("DELETE FROM history_versions WHERE environment_id = ?", (ENV,))          # the process dies after the first table was emptied
    conn.execute("DELETE FROM history_objects WHERE environment_id = ?", (ENV,))           # (or after two of the three)
    conn.commit()
    ch.derive(ENV)
    assert sorted((v["object_id"], v["snapshot_id"], v["change"]) for v in versions()) == live
    assert all(o["first_is_baseline"] == 1 for o in rows("history_objects")) and not any(v["change"] == "added" for v in versions())


def test_a_lowered_n_and_a_requested_rebuild_wake_the_scheduler_and_a_failure_does_not_stop_the_kinds(db, monkeypatch):
    for i in range(1, 7):
        snap_policies([policy(description=f"d{i}")], day(i))
    ch.derive(ENV)
    ch.set_versions_kept(ENV, 2)
    assert ENV in ch.environments_to_derive()                       # no new snapshot is needed for the sweep to run
    with monkeypatch.context() as m:
        m.setattr(ch, "_sweep_prune", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
        stats = ch.derive(ENV)
    assert stats["failed"] is True                                   # recorded, never raised
    assert ENV not in ch.environments_to_derive()                    # backing off: not started again on every tick
    assert audit_store._get_connection().execute("SELECT housekeeping_error FROM history_settings").fetchone()[0].startswith("1:RuntimeError")
    assert {r["status"] for r in rows("history_state")} <= {"ready"}   # recorded on the settings row, never against a kind
    ch.derive(ENV, force=True)
    assert len(versions()) == 1 and rows("history_settings")[0]["housekeeping_error"] is None
    assert ch.rebuild(ENV)["rebuilding"] is True and ch.rebuild(ENV).get("already_requested") is True   # asking twice is one rebuild


def test_windows_name_their_basis(db):
    snap_policies([policy()], day(1))
    snap_policies([policy(description="n")], day(3))
    conn = audit_store._get_connection()
    first = audit_store.list_config_snapshots(ENV, kind="okta_policies")[-1]["snapshot_id"]
    conn.execute("INSERT INTO history_reads (environment_id, kind, read_at, snapshot_id) VALUES (?, 'okta_policies', ?, ?)", (ENV, day(2), first))
    conn.commit()
    ch.derive(ENV)
    [v] = versions()
    assert (v["window_from"], v["window_basis"], v["sealed_window_from"]) == (day(2), "read", day(1))
    assert v["seen_at"] == day(3)


def test_two_environments_never_mix(db):
    snap_policies([policy()], day(1))
    audit_store.record_config_snapshot(OTHER, "okta_policies", [(f"policy:{P1}", policy(name="Other env"))], captured_at=day(1), meta=meta())
    ch.derive(ENV)
    ch.derive(OTHER)
    audit_store.record_config_snapshot(OTHER, "okta_policies", [(f"policy:{P1}", policy(name="Other env", description="n"))], captured_at=day(2), meta=meta())
    ch.derive(OTHER)
    assert versions() == [] and len([v for v in audit_store._get_connection().execute("SELECT * FROM history_versions WHERE environment_id = ?", (OTHER,))]) == 1


def test_orphan_sweep_removes_rows_of_a_purged_environment_only(db):
    snap_policies([policy()], day(1))
    ch.derive(ENV)
    assert ch.orphan_sweep() == 0 and rows("history_objects")      # an environment with snapshots stays
    conn = audit_store._get_connection()
    for t in ("config_snapshot_items", "config_snapshots"):          # what an older release's purge leaves behind: history rows only
        conn.execute(f"DELETE FROM {t} WHERE environment_id = ?", (ENV,))
    conn.commit()
    assert rows("history_objects")
    assert ch.orphan_sweep() > 0 and not rows("history_objects") and not rows("history_state") and not rows("history_settings")


def test_purge_environment_archive_clears_the_history_tables(db):
    snap_policies([policy()], day(1))
    ch.derive(ENV)
    assert audit_store.purge_environment_archive(ENV)["history_objects"] == 1


def _plan(sql, params):
    return " | ".join(r[3] for r in audit_store._get_connection().execute("EXPLAIN QUERY PLAN " + sql, params))


def test_the_anti_join_is_pinned_to_the_sealed_primary_key(db):
    """The exact SQL the engine runs: pinned to (snapshot_id, item_key), never the (environment_id) index that walks every item of the environment."""
    snap_policies([policy()], day(1))
    ch.derive(ENV)
    assert "INDEXED BY sqlite_autoindex_config_snapshot_items_1" in ch.CHANGED_ITEMS_SQL
    plan = _plan(ch.CHANGED_ITEMS_SQL, ("okta_policies", 1, ENV))
    assert "sqlite_autoindex_config_snapshot_items_1 (snapshot_id=?)" in plan
    assert "idx_config_snapshot_items_env" not in plan and "SCAN i" not in plan
    # the removal side: tracked items missing from the snapshot, looked up by primary key in the sealed table
    gone = _plan("SELECT h.item_key FROM history_items h WHERE h.environment_id = ? AND h.kind = ? AND h.present = 1 AND NOT EXISTS "
                 "(SELECT 1 FROM config_snapshot_items i WHERE i.snapshot_id = ? AND i.environment_id = h.environment_id AND i.item_key = h.item_key)", (ENV, "okta_policies", 1))
    assert "idx_config_snapshot_items_env" not in gone


def test_the_pin_matters_on_a_busy_archive(db):
    """With many sealed items in other kinds the unpinned query would take the environment index; the pinned one must not (this fails if the pin is removed)."""
    conn = audit_store._get_connection()
    snap_policies([policy()], day(1))
    for k in range(3):
        audit_store.record_config_snapshot(ENV, "opa_access_state", [(f"user:{k}-{i}", {"i": i}) for i in range(300)], captured_at=day(2 + k))
    ch.derive(ENV)
    assert "idx_config_snapshot_items_env" not in _plan(ch.CHANGED_ITEMS_SQL, ("okta_policies", 1, ENV))
    assert conn.execute(ch.CHANGED_ITEMS_SQL, ("okta_policies", 1, ENV)).fetchall() == []


def test_the_engine_makes_no_network_call_and_imports_no_client():
    for name in ("change_history.py", "change_history_diff.py"):
        text = (Path(__file__).resolve().parent.parent / name).read_text()
        assert not re.search(r"^\s*(import|from)\s+(urllib|http|requests|socket|ssl)", text, re.M)
        for word in ("okta_client", "OktaClient", "OpaClient", "list_all(", "request("):
            assert word not in text
        for forbidden in ("get_config_snapshot(", "latest_config_snapshot(", "diff_config_snapshots(", "verify_config_snapshot(", "config_series(",
                          "verify_ingestion_chain("):
            assert forbidden not in text


def test_the_estimate_is_computed_from_row_counts_and_grows_with_n(db):
    snap_policies([policy(P1), policy(P2, name="Two")], day(1))
    ch.derive(ENV)
    st = ch.status(ENV)
    assert st["counts"]["objects"] == 2 and st["counts"]["items"] == 2
    assert st["counts"]["estimate_bytes"] == ch.estimate_bytes(2, 2, 5) and ch.estimate_bytes(2, 2, 50) > ch.estimate_bytes(2, 2, 5)


def test_items_are_parsed_before_the_write_lock_is_taken():
    """The prepare step reads and parses; only the write step runs under the process-wide write lock (reviewed 2026-12-10, M6)."""
    import inspect
    prepare, write = inspect.getsource(ch._prepare_object), inspect.getsource(ch._write_object)
    assert "_db_lock" not in prepare and "BEGIN" not in prepare and "json.loads" in prepare + inspect.getsource(ch._item)
    assert "json.loads" not in write and "_item(" not in write            # the write step touches no sealed JSON


def test_a_rebuild_whose_delete_fails_derives_nothing_until_it_finishes_and_never_turns_history_into_added(db, monkeypatch):
    for i in range(1, 5):
        snap_policies([policy(P1, description=f"d{i}"), policy(P2, name="Two")], day(i))
    ch.derive(ENV)
    live = sorted((v["object_id"], v["snapshot_id"], v["change"]) for v in versions())
    ch.rebuild(ENV)
    real = ch._finish_rebuild

    def fails_after_the_versions(conn, env, budget_end, clock):
        conn.execute("DELETE FROM history_versions WHERE environment_id = ?", (env,))        # part of the deletes happened, then the error
        conn.commit()
        raise RuntimeError("disk")
    with monkeypatch.context() as m:
        m.setattr(ch, "_finish_rebuild", fails_after_the_versions)
        stats = ch.derive(ENV)
        assert stats["failed"] and stats["snapshots"] == 0                               # no kind was derived with the rebuild pending
        snap_policies([policy(P1, description="d5"), policy(P2, name="Two")], day(5))       # a new read arrives while it is failing
        assert ch.derive(ENV, force=True)["snapshots"] == 0
        assert {r["last_snapshot_id"] for r in rows("history_state")} == {0}                  # the watermark never moved
    assert ch.get_settings(ENV)["rebuild_pending"] == 1
    ch.derive(ENV, force=True)                                                              # the real step finishes the deletes, then builds from the floor
    assert ch.get_settings(ENV)["rebuild_pending"] == 0
    got = sorted((v["object_id"], v["snapshot_id"], v["change"]) for v in versions())
    assert not any(v["change"] == "added" for v in versions()) and all(o["first_is_baseline"] == 1 for o in rows("history_objects"))
    assert [g for g in got if g in live] == live and len(got) == len(live) + 1               # the earlier history is intact, plus the day-5 change


def test_finishing_a_rebuild_puts_the_watermarks_back_to_the_floor_in_the_same_step(db):
    snap_policies([policy(P1), policy(P2, name="Two")], day(1))
    snap_policies([policy(P1, description="n"), policy(P2, name="Two")], day(2))
    ch.derive(ENV)
    ch.rebuild(ENV)
    conn = audit_store._get_connection()
    conn.execute("UPDATE history_state SET last_snapshot_id = 99 WHERE environment_id = ?", (ENV,))      # a derivation that slipped in against the half-deleted index
    conn.commit()
    assert ch._finish_rebuild(conn, ENV, 10 ** 9, lambda: 0) is True
    assert {r["last_snapshot_id"] for r in rows("history_state")} == {0} and ch.get_settings(ENV)["rebuild_pending"] == 0


def test_rows_written_by_an_older_deriver_version_are_rebuilt_once(db):
    snap_policies([policy(P1), policy(P2, name="Two")], day(1))
    snap_policies([policy(P1, description="n"), policy(P2, name="Two")], day(2))
    ch.derive(ENV)
    conn = audit_store._get_connection()
    conn.execute("UPDATE history_state SET deriver_version = 1 WHERE environment_id = ?", (ENV,))      # as a pre-release build left them
    conn.execute("UPDATE history_versions SET deriver_version = 1 WHERE environment_id = ?", (ENV,))
    conn.commit()
    ch.derive(ENV)
    assert {r["deriver_version"] for r in rows("history_state")} == {ch.DERIVER_VERSION} and {v["deriver_version"] for v in versions()} == {ch.DERIVER_VERSION}
    assert [(v["object_id"], v["change"]) for v in versions()] == [(P1, "changed")]


# ---------------------------------------------------------------------------
# Pinned plans for the per-object lookups (found by the enterprise-size release gate) and the per-object time ceiling
# ---------------------------------------------------------------------------
def test_per_object_item_lookups_are_pinned_to_the_object_index(db):
    """Unpinned, SQLite walks the (environment_id) prefix of history_items for every object: milliseconds per call at enterprise size, growing with the table."""
    snap_policies([policy()], day(1))
    ch.derive(ENV)
    for name in ("ITEMS_OF_OBJECT_SQL", "PRESENT_KEYS_OF_OBJECT_SQL", "PRESENT_ITEMS_OF_OBJECT_SQL", "MARK_OBJECT_ABSENT_SQL"):
        sql = getattr(ch, name)
        assert "INDEXED BY idx_history_items_object" in sql
        plan = _plan(sql, (ENV, "okta_policy", P1))
        assert "idx_history_items_object (environment_id=? AND object_type=? AND object_id=?)" in plan, (name, plan)
        assert "PRIMARY KEY" not in plan


def test_per_object_version_lookups_are_pinned_to_the_identity_index(db):
    """Unpinned, the type feed index is chosen and every version of the object TYPE is walked for each object written or read."""
    snap_policies([policy()], day(1))
    ch.derive(ENV)
    for name, params in (("KEPT_CANDIDATES_SQL", (ENV, "okta_policy", P1)), ("DELETE_OLD_MARKERS_SQL", (ENV, "okta_policy", P1, "9999")),
                         ("VERSIONS_OF_OBJECT_SQL", (ENV, "okta_policy", P1))):
        sql = getattr(ch, name)
        assert "INDEXED BY idx_history_versions_identity" in sql
        plan = _plan(sql, params)
        assert "idx_history_versions_identity (environment_id=? AND object_type=? AND object_id=?)" in plan, (name, plan)
        assert "idx_history_versions_type_feed" not in plan


def _many_policies(env, n):
    items = [(f"policy:rstBUDGET{i:012d}", policy(f"rstBUDGET{i:012d}", name=f"Policy {i}")) for i in range(n)]
    audit_store.record_config_snapshot(env, "okta_policies", items, captured_at=day(1), meta=meta(n))
    items2 = [(k, {**o, "description": "edited"}) for k, o in items]
    audit_store.record_config_snapshot(env, "okta_policies", items2, captured_at=day(2), meta=meta(n))


def _derived_shape(env):
    conn = audit_store._get_connection()
    out = {}
    for t, cols in (("history_objects", "object_type, object_id, state, first_snapshot_id, last_change_at"),
                    ("history_items", "kind, item_key, item_sha, snapshot_id, present"),
                    ("history_versions", "object_type, object_id, snapshot_id, change, is_marker, seen_at, summary_json")):
        out[t] = sorted(tuple(r) for r in conn.execute(f"SELECT {cols} FROM {t} WHERE environment_id = ?", (env,)))
    out["state"] = sorted(tuple(r) for r in conn.execute("SELECT kind, last_snapshot_id, status FROM history_state WHERE environment_id = ?", (env,)))
    return out


class _TickClock:
    """Each read of the clock is one second; a run's budget is a number of reads, so a test can stop it between two objects."""
    def __init__(self):
        self.now = 0.0

    def __call__(self):
        self.now += 1.0
        return self.now


def _reset_index(env):
    conn = audit_store._get_connection()
    for t in ("history_versions", "history_items", "history_objects", "history_reads"):
        conn.execute(f"DELETE FROM {t} WHERE environment_id = ?", (env,))
    conn.execute("UPDATE history_state SET last_snapshot_id = floor_snapshot_id, status = 'building' WHERE environment_id = ?", (env,))
    conn.commit()


def _derive_in_short_runs(env, budget, clock):
    runs = 0
    while ch.status(env)["state"] != "ready":
        stats = ch.derive(env, budget_secs=budget, clock=clock)
        assert not stats["failed"]
        runs += 1
        assert runs < 200
    return runs


def test_a_budget_that_ends_mid_batch_writes_what_was_prepared_and_the_next_run_finishes_identically(db):
    n = 40
    _many_policies(ENV, n)
    assert not ch.derive(ENV)["building"]
    control = _derived_shape(ENV)
    assert len(control["history_objects"]) == n
    _reset_index(ENV)
    first = ch.derive(ENV, budget_secs=25, clock=_TickClock())    # ends inside the first snapshot's only batch: far fewer reads than objects
    assert first["building"] and not first["failed"]
    assert 0 < len(rows("history_objects")) < n                   # the prepared objects were written, not thrown away
    assert [r["status"] for r in rows("history_state", kind="okta_policies")] == ["building"]
    assert _derive_in_short_runs(ENV, 25, _TickClock()) >= 1
    assert _derived_shape(ENV) == control


def test_the_run_stops_within_a_few_reads_of_its_budget(db):
    """The overrun is bounded by one object (a handful of clock reads), not by a 500-object batch."""
    _many_policies(ENV, 60)
    reads = []
    clock = _TickClock()

    def counting():
        reads.append(1)
        return clock()
    ch.derive(ENV, budget_secs=15, clock=counting)
    assert len(reads) <= 15 + 10


def test_a_budget_that_ends_in_the_removal_loop_finishes_identically_next_run(db):
    n = 30
    items = [(f"policy:rstGONE{i:014d}", policy(f"rstGONE{i:014d}", name=f"Policy {i}")) for i in range(n)]
    audit_store.record_config_snapshot(ENV, "okta_policies", items, captured_at=day(1), meta=meta(n))
    audit_store.record_config_snapshot(ENV, "okta_policies", items[:1], captured_at=day(2), meta=meta(1))
    ch.derive(ENV)
    control = _derived_shape(ENV)
    assert len([r for r in rows("history_objects") if r["state"] == "removed"]) == n - 1
    for budget in range(3, 80, 6):                                 # some of these end inside the first snapshot, some inside the removal loop
        _reset_index(ENV)
        _derive_in_short_runs(ENV, budget, _TickClock())
        assert _derived_shape(ENV) == control, budget
