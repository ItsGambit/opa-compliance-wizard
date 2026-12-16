"""5.69.0: Change history shows names (with login) for the Okta user and group ids a diff names, from stored data only."""
import json
import re

import pytest

import audit_store
import change_history as ch
import change_history_names as names
import change_history_read as rd
from test_change_history_engine_p1 import ENV, OTHER, P1, A1, app, assignment, day, policy, rule, snap_apps, snap_policies

U_KIM, U_OLD, U_GONE, U_NEVER, U_UNKNOWN = "00uKIMKIMKIMKIMKIM01", "00uOLDOLDOLDOLDOLD02", "00uGONEGONEGONEGON03", "00uNEVERNEVERNEVERN04", "00uUNKNOWNUNKNOWNUN05"
G_STAFF, G_OLD = "00gSTAFFSTAFFSTAFFS01", "00gOLDOLDOLDOLDOLD02"


@pytest.fixture
def db(tmp_audit_store, tmp_environments_file, monkeypatch):
    monkeypatch.setattr(rd, "_now_iso", lambda: "2027-06-01T00:00:00.000Z")
    audit_store.run_migrations()


def user(uid, first, last, login, status="ACTIVE"):
    return (f"user:{uid}", {"kind": "user", "id": uid, "status": status, "login": login, "email": login, "first_name": first, "last_name": last})


def gone(kind, ident):
    return (f"{kind}:{ident}", {"kind": kind, "id": ident, "missing": True})


def directory(items, at, env=ENV):
    audit_store.record_config_snapshot(env, "okta_directory", items, captured_at=at, meta={"unreadable": []})


def conditions(users=(), groups=()):
    return {"people": {"users": {"include": list(users), "exclude": []}, "groups": {"include": list(groups), "exclude": []}}}


def test_names_come_from_the_snapshot_nearest_the_version_and_say_when_they_are_newer(db):
    directory([user(U_KIM, "Kim", "Lee", "kim@example.com"), ("group:%s" % G_STAFF, {"kind": "group", "id": G_STAFF, "name": "Staff"})], day(2))
    directory([user(U_KIM, "Kimberly", "Lee", "kim@example.com"), ("group:%s" % G_STAFF, {"kind": "group", "id": G_STAFF, "name": "Staff 2"})], day(20))
    found, counts = names.resolve(ENV, [U_KIM, G_STAFF], as_of=day(5))
    assert found[U_KIM]["name"] == "Kim Lee" and found[U_KIM]["login"] == "kim@example.com" and found[U_KIM]["later_than_version"] is False
    assert found[G_STAFF]["name"] == "Staff" and found[G_STAFF]["as_of"] == day(2)
    found, _ = names.resolve(ENV, [U_KIM], as_of=day(1))                  # nothing before the version: the newest, and it says so
    assert found[U_KIM]["name"] == "Kimberly Lee" and found[U_KIM]["later_than_version"] is True
    assert "email" not in found[U_KIM] and "kim@example.com" == found[U_KIM]["login"]
    assert names.label_of(found[U_KIM]) == "Kimberly Lee (kim@example.com)"


def test_an_unknown_id_stays_an_id_and_a_name_is_never_guessed(db):
    directory([user(U_KIM, "Kim", "Lee", "kim@example.com")], day(2))
    found, counts = names.resolve(ENV, [U_KIM, U_UNKNOWN, "not-an-id", "00uSHORT"], as_of=day(5))
    assert set(found) == {U_KIM} and counts["total"] == 2 and U_UNKNOWN not in found


def test_a_deactivated_user_shows_details_and_the_date_of_the_snapshot_that_shows_it(db):
    directory([user(U_OLD, "Old", "Hand", "old@example.com", status="DEPROVISIONED")], day(10))
    p = names.resolve(ENV, [U_OLD], as_of=day(11))[0][U_OLD]
    assert p["okta_status"] == "DEPROVISIONED" and p["missing"] is False and names.label_of(p) == "Old Hand (old@example.com)"
    assert p["notation"] == "Deactivated in Okta (as of 10 December 2026)" and p["details_as_of"] == day(10)


def test_a_deleted_user_takes_details_from_an_older_snapshot_and_dates_only_what_snapshots_show(db):
    directory([user(U_GONE, "Gone", "Away", "gone@example.com")], day(2))
    directory([], day(5))                                       # not referenced here: absence proves nothing
    directory([gone("user", U_GONE)], day(8))                   # first snapshot in which Okta says it is gone
    directory([gone("user", U_GONE)], day(12))
    p = names.resolve(ENV, [U_GONE], as_of=day(14))[0][U_GONE]
    assert p["missing"] is True and p["name"] == "Gone Away" and p["login"] == "gone@example.com"
    assert p["details_as_of"] == day(2) and p["missing_since"] == day(8)
    assert p["notation"] == "Not in Okta on 8 December 2026 (last seen 2 December 2026). Details from 2 December 2026."
    assert names.label_of(p) == "Gone Away (gone@example.com)"


def test_a_deleted_user_no_snapshot_ever_held_stays_a_bare_id(db):
    directory([gone("user", U_NEVER)], day(8))
    found, counts = names.resolve(ENV, [U_NEVER], as_of=day(14))
    assert found == {} and counts["total"] == 1


def test_a_deleted_group_is_recovered_the_same_way(db):
    directory([("group:%s" % G_OLD, {"kind": "group", "id": G_OLD, "name": "Old group"})], day(2))
    directory([gone("group", G_OLD)], day(9))
    p = names.resolve(ENV, [G_OLD], as_of=day(14))[0][G_OLD]
    assert p["name"] == "Old group" and p["missing_since"] == day(9) and p["notation"].startswith("Not in Okta on 9 December 2026 (last seen 2 December 2026).")


def test_other_sources_fill_in_sealed_assignment_detail_and_administrators_and_the_environment_is_a_boundary(db):
    sealed = [{"direct_users": [{"id": U_KIM, "login": "kim@example.com", "first_name": "Kim", "last_name": None, "status": "ACTIVE"}, {"id": U_UNKNOWN}]}]
    found, _ = names.resolve(ENV, [U_KIM, U_UNKNOWN], as_of=day(5), sealed_items=sealed)
    assert found[U_KIM]["source"] == "assignments" and found[U_KIM]["name"] == "Kim" and U_UNKNOWN not in found
    audit_store.record_config_snapshot(ENV, "okta_admins", [user(U_UNKNOWN, "Ada", "Admin", "ada@example.com")], captured_at=day(3), meta={"unreadable": []})
    assert names.resolve(ENV, [U_UNKNOWN], as_of=day(5))[0][U_UNKNOWN]["source"] == "admins"
    directory([user(U_KIM, "Other", "Tenant", "other@example.com")], day(2), env=OTHER)         # another environment's directory is never read
    assert names.resolve(ENV, [U_KIM], as_of=day(5))[0] == {}


def test_the_id_cap_and_the_scan_of_added_and_removed_rules():
    ids = ["00u%017d" % i for i in range(250)]
    assert len(names.collect_ids({"x": ids})) == 250
    assert names.collect_ids({"a": ["00u" + "A" * 17], "long": "x" * 100 + " 00u" + "B" * 17 + " " + "y" * 100}) == ["00u" + "A" * 17, "00u" + "B" * 17]


def test_the_cap_limits_lookups_and_is_reported(db):
    ids = ["00u%017d" % i for i in range(250)]
    directory([user(i, "N", "N", "n@example.com") for i in ids], day(2))
    found, counts = names.resolve(ENV, ids, as_of=day(5))
    assert counts["total"] == 250 and counts["looked_up"] == names.MAX_IDS and len(found) == names.MAX_IDS


def test_a_diff_carries_the_people_map_per_part_and_the_json_export_keeps_it(db):
    directory([user(U_KIM, "Kim", "Lee", "kim@example.com"), user(U_OLD, "Old", "Hand", "old@example.com", status="DEPROVISIONED"),
               ("group:%s" % G_STAFF, {"kind": "group", "id": G_STAFF, "name": "Staff"})], day(1))
    snap_policies([policy(P1, name="VPN", rules=[rule("r1", "Staff", 1, conditions=conditions(users=[U_KIM], groups=[G_STAFF]))])], day(1))
    snap_policies([policy(P1, name="VPN", rules=[rule("r1", "Staff", 1, conditions=conditions(users=[U_KIM, U_OLD, U_UNKNOWN], groups=[G_STAFF]))])], day(3))
    snap_apps([(app(), assignment(users=[U_KIM]))], day(1))
    snap_apps([(app(), assignment(users=[U_KIM, U_UNKNOWN]))], day(3))
    ch.derive(ENV)
    hist = rd.object_history(ENV, "okta_policy", P1)
    d = rd.diff(ENV, "okta_policy", P1, version_id=hist["versions"][0]["version_id"])
    people = d["people"]
    assert people[U_OLD]["okta_status"] == "DEPROVISIONED" and people[U_OLD]["notation"].startswith("Deactivated in Okta")
    assert people[U_KIM]["label"] == "Kim Lee (kim@example.com)" and U_UNKNOWN not in people
    assert d["people_note"]["unnamed"] == 1
    part = d["parts"][0]
    assert set(part["people"]) <= set(people) and U_OLD in part["people"]
    assert '"email"' not in json.dumps(people)                      # name and login only
    exported = rd.export_object(ENV, "okta_policy", P1)
    ex_people = exported["versions"][0]["diff"][0]["people"]
    assert exported["versions"][0]["people"][U_KIM]["login"] == "kim@example.com" and "names" in exported["versions"][0]
    assert ex_people[U_KIM]["login"] == "kim@example.com" and "Names:" in exported["note"] and "never the e-mail address" in exported["note"]
    # the app's diff shows only the added direct user (no stored name); the unchanged one is not on screen, so it is neither looked up nor sent (review M8)
    ah = rd.object_history(ENV, "okta_app", A1)
    ad = rd.diff(ENV, "okta_app", A1, version_id=ah["versions"][0]["version_id"])
    assert set(ad["people"]) == {U_UNKNOWN} and ad["people_note"]["ids"] == 1          # (the fixture gives every assigned user the same login)


def test_a_failure_in_the_name_lookup_leaves_the_diff_as_it_was(db, monkeypatch):
    snap_policies([policy(P1, name="VPN")], day(1))
    snap_policies([policy(P1, name="VPN", description="b")], day(3))
    ch.derive(ENV)
    monkeypatch.setattr(names, "resolve", lambda *a, **k: (_ for _ in ()).throw(RuntimeError("boom")))
    hist = rd.object_history(ENV, "okta_policy", P1)
    d = rd.diff(ENV, "okta_policy", P1, version_id=hist["versions"][0]["version_id"])
    assert d["people"] == {} and d["parts"][0]["people"] == {} and d["parts"][0]["ops"]


def test_many_ids_do_not_grow_the_connections_or_threads(db):
    import threading
    ids = ["00u%017d" % i for i in range(180)]
    directory([user(i, "N", "N", "n@example.com") for i in ids], day(2))
    before = (threading.active_count(), audit_store.open_connection_count())
    for _ in range(40):
        names.resolve(ENV, ids, as_of=day(5))
    assert (threading.active_count(), audit_store.open_connection_count()) == before


def test_the_json_export_carries_the_app_names_map_it_used_to_drop(db):
    snap_policies([policy(P1, name="VPN", app_ids=[])], day(1))
    snap_policies([policy(P1, name="VPN", app_ids=[A1])], day(3))
    snap_apps([(app(label="CRM"), assignment())], day(1))
    ch.derive(ENV)
    exported = rd.export_object(ENV, "okta_policy", P1)
    version = exported["versions"][0]
    assert version["names"] == {A1: "CRM"} or A1 in version["names"]
    assert "maps an app id" in exported["note"]


def test_m7_a_deleted_user_named_from_a_fallback_source_still_shows_as_gone(db):
    directory([gone("user", U_GONE)], day(8))
    sealed = [{"direct_users": [{"id": U_GONE, "login": "gabriel.awai@example.com", "first_name": "Gabriel", "last_name": "Awai", "status": "ACTIVE"}]}]
    p = names.resolve(ENV, [U_GONE], as_of=day(14), sealed_items=sealed)[0][U_GONE]
    assert p["missing"] is True and p["missing_since"] == day(8) and p["name"] == "Gabriel Awai"
    assert p["notation"] == "Not in Okta on 8 December 2026."                              # no date for these details: none is claimed
    audit_store.record_config_snapshot(ENV, "okta_admins", [user(U_UNKNOWN, "Ada", "Admin", "ada@example.com")], captured_at=day(3), meta={"unreadable": []})
    directory([gone("user", U_UNKNOWN)], day(8))
    q = names.resolve(ENV, [U_UNKNOWN], as_of=day(14))[0][U_UNKNOWN]
    assert q["missing"] is True and q["details_as_of"] == day(3) and "Details from 3 December 2026." in q["notation"]


def test_m8_only_ids_the_screen_shows_are_looked_up_and_sent_and_the_cap_drops_the_last_shown(db):
    shown, hidden = "00u" + "S" * 17, "00u" + "H" * 17
    directory([user(shown, "Shown", "Person", "shown@example.com"), user(hidden, "Hidden", "Person", "hidden@example.com")], day(2))
    snap_policies([policy(P1, name="VPN", rules=[rule("r1", "Staff", 1, conditions=conditions(users=[hidden]))])], day(1))
    snap_policies([policy(P1, name="VPN", rules=[rule("r1", "Staff", 1, conditions=conditions(users=[hidden, shown]))])], day(3))
    snap_apps([(app(), assignment(users=[hidden]))], day(1))
    ch.derive(ENV)
    hist = rd.object_history(ENV, "okta_policy", P1)
    d = rd.diff(ENV, "okta_policy", P1, version_id=hist["versions"][0]["version_id"])
    assert shown in d["people"]                                                    # the added user is on screen
    assert names.collect_ids({"a": [shown, hidden]}, ordered=True) == [shown, hidden]
    many = ["00u%017d" % i for i in range(300)]
    directory([user(i, "N", "N", "n@example.com") for i in many], day(2))
    found, counts = names.resolve(ENV, many, as_of=day(5))
    assert set(found) == set(many[:names.MAX_IDS]) and counts["total"] == 300      # the first 200 shown are named, the last 100 are not
