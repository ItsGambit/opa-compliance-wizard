"""5.68.0 (R1): the resolver names a selector only when every reading of the open questions gives the same set.

One fixture per fixed fact (F1a-F9) and one per open question (O1-O14); completeness of the server list; shared server sets; ownership; the
standing row; the naming inputs and recompute. All ids are random-looking, all names are placeholders. This replaces the 5.45.1 resolver tests
(tests/test_selector_names_5451.py): the candidate lists and the inferred operating-system match no longer exist, each case below names what
took its place."""
import copy
import json

import pytest

import access_rows
import create_secret_folders as engine
import selector_naming as naming
from naming_fixtures import (Ids, ad_account, ad_selector, codes, db_account, db_selector, kinds, label_rule, namer, resolve, server, user)

JWT = "eyJhbGciOiJIUzI1NiJ9.eyJzdWIiOiJ1c2VyIn0.abcdefghijklmnop"
SSWS = "00" + "A1b2C3d4E5" * 4 + "xyz1"          # 44 characters starting with 00


def _fact(fid):
    return next(f for f in naming.FACTS if f["id"] == fid)


def _set_of(nm, rows):
    ref = next(r for r in rows if r["kind"] == "server_set")
    return set(nm.sets[ref["set_id"]])


# ---- the facts -------------------------------------------------------------------------------------------------------
def test_f1a_a_system_label_rule_reaches_servers_in_every_resource_group():
    ids = Ids()
    a, b = server(ids, "srv-a", {"system.os_type": "linux"}, rg="rg-a"), server(ids, "srv-b", {"system.os_type": "linux"}, rg="rg-b")
    nm = namer([a, b])
    rows, _ = resolve(nm, "server_label", label_rule(**{"system.os_type": "linux"}), rg="rg-a")
    assert _set_of(nm, rows) == {a["id"], b["id"]} and rows[0]["label_scope"] == "team" and rows[0]["matched_by"] == "label"
    assert _fact("F1a")["evidence"] == "access_report"


def test_f1b_a_custom_label_rule_reaches_servers_in_every_resource_group_and_is_marked_assumed():
    ids = Ids()
    a, b = server(ids, "srv-a", {"tier": "gold"}, rg="rg-a"), server(ids, "srv-b", {"tier": "gold"}, rg="rg-b")
    nm = namer([a, b])
    rows, _ = resolve(nm, "server_label", label_rule(tier="gold"), rg="rg-a")
    assert _set_of(nm, rows) == {a["id"], b["id"]}
    assert _fact("F1b")["evidence"] == "extrapolated" and "Assumed" in _fact("F1b")["statement"]


def test_f2_labels_are_read_from_the_servers_own_labels_not_from_its_fields():
    ids = Ids()
    # the fields say linux, the labels do not carry the system label: not matched. The label carries a different text than the field: matched by the label.
    a = server(ids, "srv-a", {}, os_type="linux")
    b = server(ids, "srv-b", {"system.os": "ubuntu_24.04"}, os="Ubuntu 24.04")
    nm = namer([a, b])
    rows, _ = resolve(nm, "server_label", label_rule(**{"system.os": "ubuntu_24.04"}))
    assert _set_of(nm, rows) == {b["id"]}
    assert "inferred" not in json.dumps(rows) and "match_note" not in json.dumps(rows)
    assert _fact("F2")["evidence"] == "observed_data"


def test_f3_a_starts_with_name_condition_ignores_letter_case_and_is_named():
    ids = Ids()
    accounts = [ad_account(ids, "SVC-one", owner="u1"), ad_account(ids, "svc-two", owner="u2"), ad_account(ids, "other", owner="u3")]
    nm = namer(ad=accounts, users=[user("u1"), user("u2"), user("u3")])
    rows, _ = resolve(nm, "active_directory", ad_selector(condition=("STARTS_WITH", "svc-")))
    assert sorted(r["account_name"] for r in rows if r["kind"] == "resolved") == ["SVC-one", "svc-two"] and "name_case_open" not in codes(rows)
    assert _fact("F3")["evidence"] == "access_report"


@pytest.mark.parametrize("status", ["MATCH", "MANUAL MATCH"])
def test_f4_an_individual_account_belongs_to_its_matched_person(status):
    ids = Ids()
    acct = ad_account(ids, "svc-one", status=status, owner="u1")
    nm = namer(ad=[acct], users=[user("u1", ["g1"])])
    rows, _ = resolve(nm, "active_directory", ad_selector(condition=("STARTS_WITH", "svc")), groups=frozenset(["g1"]))
    row = next(r for r in rows if r["kind"] == "resolved")
    assert row["owner"] == "u1" and row["account_type"] == "INDIVIDUAL" and row["owner_in_scan"] is True and row["owner_is_principal"] is True
    assert _fact("F4")["evidence"] == "documented+access_report"


def test_f5_a_shared_account_is_available_to_every_principal_and_has_no_owner():
    ids = Ids()
    acct = ad_account(ids, "shared-ops", account_type="SHARED", status="NO MATCH")
    nm = namer(ad=[acct])
    rows, _ = resolve(nm, "active_directory", ad_selector(specific=["shared-ops"]))
    row = next(r for r in rows if r["kind"] == "resolved")
    assert row["account_type"] == "SHARED" and "owner" not in row and row["matched_by"] == "listed"
    assert _fact("F5")["evidence"] == "documented+access_report"


def test_f6_a_deleted_server_is_matched_by_no_rule_and_is_not_counted_missing():
    ids = Ids()
    live, gone = server(ids, "srv-live", {"env": "prod"}), server(ids, "srv-gone", {"env": "prod"}, deleted="2026-11-01T00:00:00Z")
    nm = namer([live, gone])
    rows, _ = resolve(nm, "server_label", label_rule(env="prod"))
    assert _set_of(nm, rows) == {live["id"]} and codes(rows) == []
    assert nm.completeness() == {"team_wide": 1, "in_projects": 1, "missing": 0, "read": True}
    assert _fact("F6")["evidence"] == "documented"


def test_f7_an_individual_account_with_no_match_is_reachable_by_nobody():
    ids = Ids()
    nm = namer(ad=[ad_account(ids, "svc-one", status="NO MATCH"), ad_account(ids, "svc-two", status="MATCH")])      # the second has no matched person
    rows, _ = resolve(nm, "active_directory", ad_selector(condition=("STARTS_WITH", "svc")))
    owned = [r for r in rows if r["kind"] == "resolved"]
    assert len(owned) == 2 and all(r["owner"] is None for r in owned)
    assert _fact("F7")["evidence"] == "documented"


def test_f8_a_database_rule_with_an_empty_name_list_matches_nothing():
    ids = Ids()
    nm = namer(db=[db_account(ids, "dbuser")])
    rows, empty = resolve(nm, "database", db_selector([]))
    assert rows == [] and empty
    assert _fact("F8")["evidence"] == "documented"


def test_f9_a_shared_by_name_rule_with_no_matching_account_is_a_standing_row():
    ids = Ids()
    nm = namer(ad=[ad_account(ids, "other", account_type="SHARED", status="NO MATCH")])
    rows, _ = resolve(nm, "active_directory", ad_selector(names=["future-shared"]))
    standing = [r for r in rows if r["kind"] == "standing_name"]
    assert [r["name"] for r in standing] == ["future-shared"] and "later" in standing[0]["note"]
    assert _fact("F9")["evidence"] == "documented"


def test_every_fact_is_stored_with_its_evidence_class():
    assert [f["id"] for f in naming.FACTS] == ["F1a", "F1b", "F2", "F3", "F4", "F5", "F6", "F7", "F8", "F9"]
    assert {f["evidence"] for f in naming.FACTS} <= {"documented", "access_report", "observed_data", "extrapolated", "documented+access_report"}
    assert all(f["statement"] and f["scope"] and f["checked"] for f in naming.FACTS)
    assert [o["id"] for o in naming.OPEN] == [f"O{i}" for i in range(1, 15)]


# ---- the open questions: agree -> named, differ -> the code ----------------------------------------------------------------------------------
def test_o1_a_name_and_a_domain_that_combine_differently_are_not_named():
    ids = Ids()
    nm = namer(ad=[ad_account(ids, "svc-a", domain="a.test", owner="u1"), ad_account(ids, "other", domain="a.test", owner="u1")])
    rows, _ = resolve(nm, "active_directory", ad_selector(condition=("STARTS_WITH", "svc"), domains=["a.test"]))
    assert codes(rows) == ["name_domain_combination_open"] and [r for r in rows if r["kind"] == "resolved"] == []
    agree = namer(ad=[ad_account(ids, "svc-a", domain="a.test", owner="u1")], users=[user("u1")])
    rows, _ = resolve(agree, "active_directory", ad_selector(condition=("STARTS_WITH", "svc"), domains=["a.test"]))
    assert codes(rows) == [] and len([r for r in rows if r["kind"] == "resolved"]) == 1


def test_o2_two_name_fields_that_give_different_accounts_are_not_named():
    ids = Ids()
    nm = namer(ad=[ad_account(ids, "alpha", sam="beta", upn="alpha@example.test", owner="u1")])
    rows, _ = resolve(nm, "active_directory", ad_selector(condition=("EQUALS", "alpha")))
    assert "name_field_open" in codes(rows)
    same = namer(ad=[ad_account(ids, "alpha", sam="alpha", upn="alpha@example.test", owner="u1")], users=[user("u1")])
    assert codes(resolve(same, "active_directory", ad_selector(condition=("EQUALS", "alpha")))[0]) == []


def test_o3_several_labels_that_combine_differently_are_not_named():
    ids = Ids()
    a, b = server(ids, "srv-a", {"env": "prod", "tier": "gold"}), server(ids, "srv-b", {"env": "prod"})
    nm = namer([a, b])
    rows, _ = resolve(nm, "server_label", label_rule(env="prod", tier="gold"))
    assert codes(rows) == ["label_combination_open"] and "server_set" not in kinds(rows)
    nm2 = namer([a])
    rows, _ = resolve(nm2, "server_label", label_rule(env="prod", tier="gold"))
    assert codes(rows) == [] and _set_of(nm2, rows) == {a["id"]}


def test_o4_the_accounts_inside_the_policys_resource_group_are_named_and_the_others_counted():
    ids = Ids()
    inside, outside = ad_account(ids, "svc-in", owner="u1", rg="rg-a"), ad_account(ids, "svc-out", owner="u1", rg="rg-b")
    nm = namer(ad=[inside, outside], users=[user("u1")])
    rows, _ = resolve(nm, "active_directory", ad_selector(condition=("STARTS_WITH", "svc")))
    named = [r["account_name"] for r in rows if r["kind"] == "resolved"]
    row = next(r for r in rows if r["kind"] == "not_named")
    assert named == ["svc-in"] and row["reason"]["code"] == "resource_group_scope_open" and row["count"] == 1


def test_o5_active_servers_are_named_and_the_others_are_one_counted_row():
    ids = Ids()
    a, b = server(ids, "srv-a", {"env": "prod"}), server(ids, "srv-b", {"env": "prod"}, state="DISABLED")
    nm = namer([a, b])
    rows, _ = resolve(nm, "server_label", label_rule(env="prod"))
    not_active = next(r for r in rows if r["kind"] == "not_named")
    assert _set_of(nm, rows) == {a["id"]} and not_active["reason"]["code"] == "server_not_active" and not_active["count"] == 1
    assert "not active" in not_active["reason"]["text"]


def test_o6_a_label_that_differs_only_in_case_is_not_named():
    ids = Ids()
    nm = namer([server(ids, "srv-a", {"env": "Prod"})])
    rows, _ = resolve(nm, "server_label", label_rule(env="prod"))
    assert codes(rows) == ["label_case_open"]
    assert codes(resolve(nm, "server_label", label_rule(env="Prod"))[0]) == []


def test_o7_a_domain_that_differs_only_in_case_is_not_named():
    ids = Ids()
    nm = namer(ad=[ad_account(ids, "svc-a", domain="Example.Test", owner="u1")])
    rows, _ = resolve(nm, "active_directory", ad_selector(domains=["example.test"]))
    assert codes(rows) == ["domain_case_open"]


def test_o8_database_conditions_and_case_are_open_until_they_agree():
    ids = Ids()
    nm = namer(db=[db_account(ids, "App_Reader"), db_account(ids, "app_writer"), db_account(ids, "other")])
    rows, _ = resolve(nm, "database", db_selector([("STARTS_WITH", "app_"), ("ENDS_WITH", "reader")]))
    assert "database_conditions_open" in codes(rows)
    rows, _ = resolve(nm, "database", db_selector([("EQUALS", "app_reader")]))
    assert codes(rows) == ["database_case_open"]
    rows, _ = resolve(nm, "database", db_selector([("EQUALS", "other")]))
    assert [r["name"] for r in rows if r["kind"] == "resolved"] == ["other"] and codes(rows) == []


def test_o9_a_policy_without_a_resource_group_names_no_account_selector():
    ids = Ids()
    nm = namer(ad=[ad_account(ids, "svc-a", owner="u1")], db=[db_account(ids, "x")])
    assert codes(resolve(nm, "active_directory", ad_selector(condition=("STARTS_WITH", "svc")), rg=None)[0]) == ["no_resource_group"]
    assert codes(resolve(nm, "database", db_selector([("EQUALS", "x")]), rg=None)[0]) == ["no_resource_group"]


def test_o10_a_shared_name_rule_that_also_matches_an_individual_account_is_not_named():
    ids = Ids()
    nm = namer(ad=[ad_account(ids, "ops", account_type="INDIVIDUAL", owner="u1")])
    rows, _ = resolve(nm, "active_directory", ad_selector(names=["ops"]))
    assert codes(rows) == ["account_type_open"]
    shared_only = namer(ad=[ad_account(ids, "ops", account_type="SHARED", status="NO MATCH")])
    rows, _ = resolve(shared_only, "active_directory", ad_selector(names=["ops"]))
    assert codes(rows) == [] and [r["account_type"] for r in rows if r["kind"] == "resolved"] == ["SHARED"]


def test_o11_an_individual_rule_that_also_matches_a_shared_account_is_not_named():
    ids = Ids()
    nm = namer(ad=[ad_account(ids, "svc-shared", account_type="SHARED", status="NO MATCH"), ad_account(ids, "svc-own", owner="u1")], users=[user("u1")])
    rows, _ = resolve(nm, "active_directory", ad_selector(condition=("STARTS_WITH", "svc")))
    assert codes(rows) == ["account_type_open"]


def test_o12_an_account_whose_match_to_a_person_is_not_confirmed_is_one_counted_row():
    ids = Ids()
    accounts = [ad_account(ids, "svc-a", owner="u1"), ad_account(ids, "svc-b", status="PARTIAL MATCH", owner="u1"), ad_account(ids, "svc-c", status="DUPLICATE", owner="u2")]
    nm = namer(ad=accounts, users=[user("u1"), user("u2")])
    rows, _ = resolve(nm, "active_directory", ad_selector(condition=("STARTS_WITH", "svc")))
    row = next(r for r in rows if r["kind"] == "not_named")
    assert [r["account_name"] for r in rows if r["kind"] == "resolved"] == ["svc-a"]
    assert row["reason"]["code"] == "owner_match_open" and row["count"] == 2 and row["heading"] == "2 accounts whose match to a person is not confirmed"


def test_o13_a_server_scope_by_label_is_listed_only_when_the_team_and_the_resource_group_readings_agree():
    ids = Ids()
    a, b = server(ids, "win-a", {"role": "dc"}, rg="rg-a"), server(ids, "win-b", {"role": "dc"}, rg="rg-b")
    accounts = [ad_account(ids, "svc-a", account_type="SHARED", status="NO MATCH")]
    nm = namer([a, b], ad=accounts)
    scope = [{"selector_type": "server_label", "selector": {"labels": {"role": "dc"}}}]
    rows, _ = resolve(nm, "active_directory", ad_selector(specific=["svc-a"], servers=scope))
    row = next(r for r in rows if r["kind"] == "resolved")
    assert "scope_set" not in row and row["scope_reason"]["code"] == "label_scope_open" and "listed" not in json.dumps(row["scope_reason"]).lower().replace("not listed", "")
    only_a = namer([a], ad=accounts)
    rows, _ = resolve(only_a, "active_directory", ad_selector(specific=["svc-a"], servers=scope))
    row = next(r for r in rows if r["kind"] == "resolved")
    assert set(only_a.sets[row["scope_set"]]) == {a["id"]} and "scope_reason" not in row and "scope_servers" not in row


def test_o14_shared_name_case_and_the_other_name_formats_are_open():
    ids = Ids()
    nm = namer(ad=[ad_account(ids, "Ops", account_type="SHARED", status="NO MATCH")])
    assert codes(resolve(nm, "active_directory", ad_selector(names=["ops"]))[0]) == ["name_case_open"]
    individual = namer(ad=[ad_account(ids, "SVC-A", owner="u1")], users=[user("u1")])
    assert "name_case_open" in codes(resolve(individual, "active_directory", ad_selector(condition=("EQUALS", "svc-a")))[0])


def test_the_no_selector_and_unknown_shapes_are_rule_not_understood():
    nm = namer()
    rule = {"resource_type": "server_based_resource", "resource_selector": {"selectors": []}}
    rows, _empty, _inputs = engine._resolve_rule(rule, {"namer": nm}, "rg-a")
    assert codes(rows) == ["no_selector"] and rows[0]["reason"]["category"] == "rule_not_understood"
    rows, _ = resolve(nm, "server_label", {"_type": "server_label", "server_selector": {"labels": {}}})
    assert codes(rows) == ["unsupported_selector"]
    ids = Ids()
    nm = namer(ad=[ad_account(ids, "x")])
    assert codes(resolve(nm, "active_directory", ad_selector(condition=("MATCHES", "x")))[0]) == ["unsupported_name_format"]
    rule = {"resource_type": "x", "resource_selector": {"selectors": [{"selector_type": "something_new", "selector": {}}]}}
    rows, _empty, _inputs = engine._resolve_rule(rule, {"namer": nm}, "rg-a")
    assert codes(rows) == ["unsupported_selector_kind"]


def test_a_rule_that_matches_nothing_in_complete_lists_is_empty_not_a_row():
    ids = Ids()
    nm = namer([server(ids, "srv-a", {"env": "dev"})])
    rows, empty = resolve(nm, "server_label", label_rule(env="prod"))
    assert rows == [] and empty
    rule = {"name": "r", "resolutions": rows}
    assert access_rows.rule_counts(rule, {}) == {"named": 0, "not_named": 0, "standing": 0}


def test_a_rule_is_empty_even_when_a_server_was_not_read_if_that_server_cannot_match():
    ids = Ids()
    read = server(ids, "srv-a", {"env": "dev"})
    team = [{"id": read["id"], "labels": {"env": "dev"}, "state": "ACTIVE"}, {"id": ids(), "labels": {"env": "prod"}, "state": "ACTIVE"}]
    nm = namer([read], team=team)
    rows, empty = resolve(nm, "server_label", label_rule(env="staging"))
    assert rows == [] and empty                        # the unread server's labels are known from the team list and do not match
    rows, empty = resolve(nm, "server_label", label_rule(env="prod"))
    assert codes(rows) == ["servers_unavailable"] and not empty     # one that matches is not read: not empty, said so


def test_the_removed_5451_codes_and_guess_words_are_gone():
    removed = {"readings_disagree", "candidates", "system_label_unsupported", "no_server_matched", "no_account_matched"}
    assert removed.isdisjoint(naming.ALL_CODES)
    for code in naming.ALL_CODES:
        text = naming.reason_text(code, 2)
        assert not any(w in text.lower() for w in ("possibl", "candidate", "inferred", "probabl", "may have been"))


# ---- completeness (E3) -----------------------------------------------------------------------------------------------------------------
def test_completeness_with_equal_lists_has_no_row():
    ids = Ids()
    nm = namer([server(ids, "srv-a", {"env": "prod"})])
    rows, _ = resolve(nm, "server_label", label_rule(env="prod"))
    assert codes(rows) == [] and nm.completeness() == {"team_wide": 1, "in_projects": 1, "missing": 0, "read": True}


def test_k_missing_servers_of_which_j_may_match_names_the_read_ones_plus_one_row_with_j():
    ids = Ids()
    read = server(ids, "srv-a", {"env": "prod"})
    team = [{"id": read["id"], "labels": {"env": "prod"}, "state": "ACTIVE"},
            {"id": ids(), "labels": {"env": "prod"}, "state": "ACTIVE"}, {"id": ids(), "labels": {"env": "dev"}, "state": "ACTIVE"},
            {"id": ids(), "labels": None, "state": "ACTIVE"}]
    nm = namer([read], team=team)
    rows, _ = resolve(nm, "server_label", label_rule(env="prod"))
    row = next(r for r in rows if r["kind"] == "not_named")
    assert _set_of(nm, rows) == {read["id"]} and row["reason"]["code"] == "servers_unavailable"
    assert row["count"] == 2 and "2 servers could not be read" in row["reason"]["text"]       # one that matches, one whose labels cannot be read
    assert nm.completeness() == {"team_wide": 4, "in_projects": 1, "missing": 3, "read": True}


def test_a_refused_team_wide_read_names_the_read_servers_and_says_the_full_list_could_not_be_read():
    ids = Ids()
    read = server(ids, "srv-a", {"env": "prod"})
    nm = namer([read], team=None)
    rows, _ = resolve(nm, "server_label", label_rule(env="prod"))
    row = next(r for r in rows if r["kind"] == "not_named")
    assert _set_of(nm, rows) == {read["id"]} and row["reason"]["text"] == "the latest scan could not read the team's full server list."
    assert "count" not in row and nm.completeness()["read"] is False and nm.completeness()["missing"] is None


def test_an_inactive_server_is_compared_not_missing():
    ids = Ids()
    off = server(ids, "srv-off", {"env": "prod"}, state="DISABLED")
    nm = namer([off])
    assert nm.completeness()["missing"] == 0
    assert codes(resolve(nm, "server_label", label_rule(env="prod"))[0]) == ["server_not_active"]


def test_a_server_whose_labels_cannot_be_read_is_counted_not_guessed():
    ids = Ids()
    bad = server(ids, "srv-bad", labels=None)
    bad["labels"] = None
    nm = namer([bad, server(ids, "srv-ok", {"env": "prod"})])
    rows, _ = resolve(nm, "server_label", label_rule(env="prod"))
    assert "server_labels_unreadable" in codes(rows)


# ---- server sets -----------------------------------------------------------------------------------------------------------------------
def test_identical_match_sets_share_one_set_id_and_the_id_is_stable():
    ids = Ids()
    servers = [server(ids, "srv-a", {"env": "prod", "tier": "gold"}), server(ids, "srv-b", {"env": "prod", "tier": "gold"})]
    nm = namer(servers)
    r1, _ = resolve(nm, "server_label", label_rule(env="prod"))
    r2, _ = resolve(nm, "server_label", label_rule(tier="gold"))
    assert r1[0]["set_id"] == r2[0]["set_id"] and len(nm.sets) == 1
    assert r1[0]["set_id"] == naming.set_id_of([s["id"] for s in servers]) and len(r1[0]["set_id"]) == 32
    again = namer(servers)
    assert resolve(again, "server_label", label_rule(env="prod"))[0][0]["set_id"] == r1[0]["set_id"]


def test_an_ad_scope_uses_a_server_set_and_no_row_copies_the_scope_servers():
    ids = Ids()
    a = server(ids, "win-a", {"role": "dc"}, rg="rg-a")
    accounts = [ad_account(ids, f"svc-{i}", owner="u1") for i in range(5)]
    nm = namer([a], ad=accounts, users=[user("u1")])
    scope = [{"selector_type": "server_label", "selector": {"labels": {"role": "dc"}}}]
    rows, _ = resolve(nm, "active_directory", ad_selector(condition=("STARTS_WITH", "svc"), servers=scope))
    resolved = [r for r in rows if r["kind"] == "resolved"]
    assert len(resolved) == 5 and {r["scope_set"] for r in resolved} == {naming.set_id_of([a["id"]])}
    assert all("scope_servers" not in r for r in resolved) and len(nm.sets) == 1
    assert all(i in {s["id"] for s in [a]} for ids_ in nm.sets.values() for i in ids_)


# ---- ownership (B2, E7, honesty a) --------------------------------------------------------------------------------------------------------
def test_an_owner_that_is_not_in_the_scan_is_marked_and_the_scan_warns_with_a_count():
    ids = Ids()
    nm = namer(ad=[ad_account(ids, "svc-a", owner="ghost")], users=[user("u1")])
    row = next(r for r in resolve(nm, "active_directory", ad_selector(condition=("STARTS_WITH", "svc")))[0] if r["kind"] == "resolved")
    assert row["owner"] == "ghost" and row["owner_in_scan"] is False and row["owner_is_principal"] is None


def test_a_partial_users_list_gives_owner_unreadable_instead_of_not_in_scan():
    ids = Ids()
    nm = namer(ad=[ad_account(ids, "svc-a", owner="ghost"), ad_account(ids, "svc-b", owner="u1")], users=[user("u1")], users_complete=False)
    rows, _ = resolve(nm, "active_directory", ad_selector(condition=("STARTS_WITH", "svc")))
    row = next(r for r in rows if r["kind"] == "not_named")
    assert row["reason"]["code"] == "owner_unreadable" and row["count"] == 1
    assert [r["account_name"] for r in rows if r["kind"] == "resolved"] == ["svc-b"]


def test_an_owner_who_is_not_a_principal_of_the_rule_is_marked_true_false_or_unknown():
    ids = Ids()
    accounts = [ad_account(ids, "svc-in", owner="u-in"), ad_account(ids, "svc-out", owner="u-out"), ad_account(ids, "svc-unk", owner="u-unk")]
    users = [user("u-in", ["g1"]), user("u-out", ["g9"]), user("u-unk", groups_error=True)]
    nm = namer(ad=accounts, users=users)
    rows, _ = resolve(nm, "active_directory", ad_selector(condition=("STARTS_WITH", "svc")), groups=frozenset(["g1"]))
    flags = {r["account_name"]: r["owner_is_principal"] for r in rows if r["kind"] == "resolved"}
    assert flags == {"svc-in": True, "svc-out": False, "svc-unk": None}


# ---- the standing row (E8) -------------------------------------------------------------------------------------------------------------
def test_a_standing_row_needs_an_empty_union_and_complete_lists():
    ids = Ids()
    complete = namer(ad=[ad_account(ids, "unrelated", account_type="SHARED", status="NO MATCH")])
    assert kinds(resolve(complete, "active_directory", ad_selector(names=["future-name"]))[0]) == ["standing_name"]
    incomplete = namer(ad=None)
    assert codes(resolve(incomplete, "active_directory", ad_selector(names=["future-name"]))[0]) == ["accounts_unavailable"]
    differing = namer(ad=[ad_account(ids, "Future-Name", account_type="SHARED", status="NO MATCH")])
    assert codes(resolve(differing, "active_directory", ad_selector(names=["future-name"]))[0]) == ["name_case_open"]


# ---- the naming inputs (E9, E10) and recompute -------------------------------------------------------------------------------------------
def _inputs_of(selector_type, selector):
    out, changed = engine._clean_selector_tree(selector)
    inp = naming.build_input(selector_type, out, "text", check=engine._credential_shaped)
    return inp, changed


def test_naming_inputs_keep_only_the_allow_listed_fields():
    sel = {"_type": "server_label", "server_selector": {"labels": {"env": "prod"}}, "__proto__": {"x": 1}, "extra": "ignored"}
    inp, _ = _inputs_of("server_label", sel)
    assert set(inp) == {"type", "rule_text", "labels", "altered"} and inp["labels"] == [["env", "prod"]] and inp["altered"] is True
    clean, _ = _inputs_of("server_label", {"_type": "server_label", "server_selector": {"labels": {"env": "prod"}}})
    assert clean["altered"] is False
    ad, _ = _inputs_of("active_directory", ad_selector(condition=("STARTS_WITH", "svc"), domains=["example.test"], names=["a"]))
    assert set(ad) == {"type", "rule_text", "individual", "shared", "servers", "ssh_servers", "altered"} and ad["individual"]["match_value"] == "svc"
    db, _ = _inputs_of("database", db_selector([("EQUALS", "x")]))
    assert db["conditions"] == [{"format": "EQUALS", "match_value": "x"}] and db["connection_ids"] == ["conn-1"]


@pytest.mark.parametrize("secret", [JWT, SSWS])
def test_a_credential_shaped_match_value_is_redacted_and_marked_and_the_scan_is_still_stored(secret):
    ids = Ids()
    nm = namer(ad=[ad_account(ids, "svc-a", owner="u1")], users=[user("u1")])
    rule = {"name": "r", "resource_type": "active_directory_based_resource", "resource_selector": {"selectors": [
        {"selector_type": "active_directory", "selector": ad_selector(condition=("EQUALS", secret))}]}}
    rows, _empty, inputs = engine._resolve_rule(rule, {"namer": nm}, "rg-a")
    assert inputs[0]["individual"]["match_value"] == "[redacted]" and inputs[0]["altered"] is True
    model = {"policies": [{"id": "p1", "rules": [{"name": "r", "resolutions": rows}]}], "naming_inputs": {"rules": {"p1": {"0": {"selectors": inputs, "altered": True}}}}}
    stored, _hits = engine.redact_model_for_storage_report(model)           # raises (the scan would be refused) if a credential shape remains
    assert secret not in json.dumps(stored)
    assert secret not in json.dumps(rows)


def test_a_credential_shaped_value_is_removed_from_the_wording_of_the_rows_too():
    ids = Ids()
    nm = namer(ad=[ad_account(ids, "x")])
    rows, _ = resolve(nm, "active_directory", ad_selector(condition=("EQUALS", JWT)))
    assert JWT not in json.dumps(rows)


def _world_model():
    """A small model the way build_access_model returns it, from a fake client (see test_review_batch4_engine.ModelClient's shape)."""
    ids = Ids(11)
    servers = [server(ids, "srv-a", {"env": "prod"}, rg="rg-a"), server(ids, "srv-b", {"env": "prod"}, rg="rg-b")]
    accounts = [ad_account(ids, "svc-a", owner="u1"), ad_account(ids, "svc-b", owner="u2", status="PARTIAL MATCH")]
    users = [user("u1", ["g1"]), user("u2", ["g1"])]
    policies = [{"id": "p1", "name": "P", "active": True, "resource_group": {"id": "rg-a", "name": "A"}, "principals": {"user_groups": [{"id": "g1"}]},
                 "rules": [{"name": "r1", "resource_type": "server_based_resource", "resource_selector": {"selectors": [
                     {"selector_type": "server_label", "selector": label_rule(env="prod")}]}},
                           {"name": "r2", "resource_type": "active_directory_based_resource", "resource_selector": {"selectors": [
                               {"selector_type": "active_directory", "selector": ad_selector(condition=("STARTS_WITH", "svc"))}]}}]}]
    nm = namer(servers, ad=accounts, users=users)
    inputs, out_rules = {}, []
    for i, rule in enumerate(policies[0]["rules"]):
        rows, empty, inps = engine._resolve_rule(rule, {"namer": nm}, "rg-a", frozenset(["g1"]))
        out_rules.append({"name": rule["name"], "resolutions": rows})
        inputs[str(i)] = {"selectors": inps, "altered": any(x["altered"] for x in inps)}
    model = {"servers": servers, "active_directory_accounts": accounts, "database_accounts": [], "users": users, "warnings": [],
             "policies": [{**policies[0], "rules": out_rules}], "server_sets": nm.sets, "server_completeness": nm.completeness(),
             "naming_inputs": {"rules": {"p1": inputs}, "missing_servers": nm.missing_servers_input(), "touched_server_ids": []}}
    return model


def test_recompute_of_a_clean_copy_equals_the_scan():
    model = _world_model()
    again = naming.recompute(copy.deepcopy(model))
    assert again["refused"] == [] and again["labels_altered"] == 0
    assert again["resolutions"] == {"p1": {str(i): r["resolutions"] for i, r in enumerate(model["policies"][0]["rules"])}}
    assert again["sets"] == model["server_sets"]


def test_recompute_refuses_an_altered_rule():
    model = _world_model()
    model["naming_inputs"]["rules"]["p1"]["1"]["altered"] = True
    result = naming.recompute(model)
    assert ("p1", "1", "altered") in result["refused"] and "1" not in result["resolutions"].get("p1", {})


def test_recompute_refuses_a_rule_that_reads_labels_the_safety_pass_changed():
    model = _world_model()
    model["naming_inputs"]["touched_server_ids"] = [model["servers"][0]["id"]]
    result = naming.recompute(model)
    assert ("p1", "0", "labels_altered") in result["refused"] and result["labels_altered"] == 1
    assert "1" in result["resolutions"]["p1"]       # the account rule does not read server labels


def test_the_safety_pass_records_the_servers_whose_labels_it_changed_or_dropped():
    model = _world_model()
    model["servers"][0]["labels"] = {"env": "prod", "token": "should-be-dropped"}
    model["servers"][1]["labels"] = {"env": "ghp_" + "A1b2C3d4E5f6G7h8I9j0K1l2M3n4"}
    stored, hits = engine.redact_model_for_storage_report(model)
    assert stored["naming_inputs"]["touched_server_ids"] == sorted(s["id"] for s in model["servers"])
    assert "token" not in stored["servers"][0]["labels"] and stored["servers"][1]["labels"]["env"] == "[redacted]"


def test_served_model_removes_the_server_only_keys_and_names_the_environment():
    model = _world_model()
    out = engine.served_model(model, "env-1")
    assert "naming_inputs" not in out and out["environment_id"] == "env-1" and "naming_inputs" in model and "environment_id" not in model
    assert set(engine.SERVER_ONLY_MODEL_KEYS) == {"naming_inputs"}


def test_every_selector_value_in_the_model_survives_the_name_like_pass_intact():
    model = _world_model()
    stored, hits = engine.redact_model_for_storage_report(model)
    assert hits == [] and stored["naming_inputs"] == model["naming_inputs"]
    assert stored["policies"] == model["policies"] and stored["server_sets"] == model["server_sets"]


# ---- through build_access_model (the scan) ----------------------------------------------------------------------------------------
class ScanClient:
    """A fictional tenant for build_access_model: two projects in two resource groups, a label rule and an account rule in a policy of the first."""

    def __init__(self, team="same", ad_accounts=None):
        from test_review_batch4_engine import ModelClient
        self.base = ModelClient()
        self.team = team
        self.ids = Ids(77)
        self.srv = {"p1": [server(self.ids, "srv-a", {"env": "prod"}, rg="rg1", project="p1")], "p2": [server(self.ids, "srv-b", {"env": "prod"}, rg="rg2", project="p2")]}
        self.hidden = {"id": self.ids(), "labels": {"env": "prod"}, "state": "ACTIVE"}      # in the team list, in no project list
        self.ad_accounts = ad_accounts if ad_accounts is not None else [ad_account(self.ids, "svc-a", owner="ghost", rg="rg1"), ad_account(self.ids, "svc-b", owner="u1", rg="rg1")]

    def __getattr__(self, name):
        return getattr(self.base, name)

    def list_resource_groups(self):
        return [{"id": "rg1", "name": "One"}, {"id": "rg2", "name": "Two"}]

    def list_projects(self, rg):
        return [{"id": "p1" if rg == "rg1" else "p2", "name": "P"}]

    def list_users(self):
        return [{"id": "u1", "name": "person-one"}]

    def list_user_groups(self, name):
        return [{"id": "g1", "name": "G1"}]

    def list_project_servers(self, rg, proj):
        return [dict(s) for s in self.srv[proj]]

    def list_all_servers(self):
        if self.team is None:
            raise engine.OpaApiError(403, "all_servers", "Missing capability")
        return [{"id": s["id"], "labels": s["labels"], "state": s["state"]} for lst in self.srv.values() for s in lst] + ([self.hidden] if self.team == "hidden" else [])

    def list_project_active_directory_accounts(self, rg, proj):
        return [dict(a) for a in self.ad_accounts] if proj == "p1" else []

    def list_security_policies(self):
        return [{"id": "pol", "name": "P", "active": True, "resource_group": {"id": "rg1"}, "principals": {"user_groups": [{"id": "g1", "name": "G1"}]}, "rules": [
            {"name": "labels", "resource_type": "server_based_resource", "privileges": [], "conditions": [],
             "resource_selector": {"selectors": [{"selector_type": "server_label", "selector": label_rule(env="prod")}]}},
            {"name": "accounts", "resource_type": "active_directory_based_resource", "privileges": [], "conditions": [],
             "resource_selector": {"selectors": [{"selector_type": "active_directory", "selector": ad_selector(condition=("STARTS_WITH", "svc"))}]}},
            {"name": "nothing", "resource_type": "server_based_resource", "privileges": [], "conditions": [],
             "resource_selector": {"selectors": [{"selector_type": "server_label", "selector": label_rule(env="staging")}]}}]}]


def test_the_scan_names_label_rules_across_resource_groups_and_stores_the_naming_beside_the_model():
    model = engine.build_access_model(ScanClient())
    labels, accounts, nothing = model["policies"][0]["rules"]
    ref = labels["resolutions"][0]
    assert ref["kind"] == "server_set" and len(model["server_sets"][ref["set_id"]]) == 2           # both resource groups, F1a/F1b
    assert [r["owner_in_scan"] for r in accounts["resolutions"] if r["kind"] == "resolved"] == [False, True]
    assert nothing["resolutions"] == [] and nothing["empty"] == {"text": "Servers labelled env = staging"}
    assert model["server_completeness"] == {"team_wide": 2, "in_projects": 2, "missing": 0, "read": True}
    assert model["naming_rules"]["version"] == 2 and [f["id"] for f in model["naming_rules"]["facts"]][:2] == ["F1a", "F1b"]
    assert {"p1", "pol"} & set(model["naming_inputs"]["rules"]) == {"pol"} and len(model["naming_inputs"]["rules"]["pol"]) == 3
    warning = next(w for w in model["warnings"] if w["section"] == "Active Directory account owners")
    assert warning["status"] == "not_in_scan" and warning["count"] == 1                           # B2
    recomputed = naming.recompute(copy.deepcopy(model))
    assert recomputed["refused"] == [] and recomputed["resolutions"]["pol"] == {str(i): r["resolutions"] for i, r in enumerate(model["policies"][0]["rules"])}


def test_the_scan_counts_the_servers_no_project_list_showed():
    model = engine.build_access_model(ScanClient(team="hidden"))
    labels = model["policies"][0]["rules"][0]
    row = next(r for r in labels["resolutions"] if r["kind"] == "not_named")
    assert row["reason"]["code"] == "servers_unavailable" and row["count"] == 1 and len(model["server_sets"][labels["resolutions"][0]["set_id"]]) == 2
    assert model["server_completeness"]["missing"] == 1
    assert model["naming_inputs"]["missing_servers"][0]["labels"] == {"env": "prod"}
    again = naming.recompute(copy.deepcopy(model))
    assert again["resolutions"]["pol"]["0"] == labels["resolutions"]                              # the count survives a recompute


def test_a_refused_team_wide_list_is_a_warning_and_the_rules_say_so_and_the_scan_still_names_what_it_read():
    model = engine.build_access_model(ScanClient(team=None))
    assert any(w["section"] == "team-wide servers" and w["status"] == 403 for w in model["warnings"])
    labels = model["policies"][0]["rules"][0]
    assert model["server_completeness"] == {"team_wide": None, "in_projects": 2, "missing": None, "read": False}
    assert [r["kind"] for r in labels["resolutions"]] == ["server_set", "not_named"] and labels["resolutions"][1]["reason"]["code"] == "servers_unavailable"


def test_a_model_from_the_scan_is_stored_and_every_stored_value_survives():
    model = engine.build_access_model(ScanClient(team="hidden"))
    stored, hits = engine.redact_model_for_storage_report(model)
    assert hits == [] and stored["policies"] == model["policies"] and stored["naming_inputs"] == model["naming_inputs"]
    import audit_store
    assert json.dumps(stored["server_sets"], sort_keys=True) == json.dumps(model["server_sets"], sort_keys=True)
    assert len(engine.canonical_model_json(stored)) > 0 and audit_store.opa_model_counts(stored)["servers"] == 2


# ---- round 1 of the reviews -----------------------------------------------------------------------------------------------------------------
def test_an_altered_or_unknown_selector_is_never_named_empty_or_standing():
    ids = Ids()
    nm = namer([server(ids, "srv-a", {"env": "prod"})], ad=[ad_account(ids, "x", account_type="SHARED", status="NO MATCH")], db=[db_account(ids, "dbuser")])
    # an unknown key, at the top and deep inside
    for sel in ({"_type": "server_label", "server_selector": {"labels": {"env": "dev"}}, "surprise": 1}, {"_type": "server_label", "server_selector": {"labels": {"env": "dev"}, "extra": 1}}):
        rows, empty = resolve(nm, "server_label", sel)
        assert codes(rows) == ["unsupported_selector"] and not empty
    # a credential-shaped name in a shared-by-name rule: not a standing row for "[redacted]"
    rows, empty = resolve(nm, "active_directory", ad_selector(names=[JWT]))
    assert codes(rows) == ["unsupported_selector"] and "standing_name" not in kinds(rows) and not empty
    # a database rule whose conditions are not a list: not "matches nothing"
    rows, empty = resolve(nm, "database", {"_type": "database", "database_connections": [{"id": "conn-1", "name": "c"}], "database_accounts": {"unexpected": True}})
    assert codes(rows) == ["unsupported_selector"] and not empty
    rows, empty = resolve(nm, "database", {"_type": "database", "database_connections": [{"id": "conn-1", "name": "c"}], "database_accounts": ["text"]})
    assert codes(rows) == ["unsupported_selector"] and not empty
    # an absent or empty list is F8
    assert resolve(nm, "database", {"_type": "database", "database_connections": [{"id": "conn-1", "name": "c"}]})[1]
    # the keys real selectors carry are known
    rows, _ = resolve(nm, "server_label", {"_type": "server_label", "server_selector": {"labels": {"env": "prod"}}, "account_selector_type": "none", "account_selector": {"_type": "none"}})
    assert codes(rows) == []


def test_shared_names_and_domains_are_read_as_both_and_as_either():
    ids = Ids()
    accts = [ad_account(ids, "ops", domain="a.test", account_type="SHARED", status="NO MATCH"), ad_account(ids, "tools", domain="a.test", account_type="SHARED", status="NO MATCH")]
    nm = namer(ad=accts)
    rows, _ = resolve(nm, "active_directory", ad_selector(names=["ops"], shared_domains=["a.test"]))
    assert "name_domain_combination_open" in codes(rows) and [r for r in rows if r["kind"] == "resolved"] == []
    same = namer(ad=[ad_account(ids, "ops", domain="a.test", account_type="SHARED", status="NO MATCH")])
    rows, _ = resolve(same, "active_directory", ad_selector(names=["ops"], shared_domains=["a.test"]))
    assert codes(rows) == [] and [r["account_name"] for r in rows if r["kind"] == "resolved"] == ["ops"]


def test_a_deleted_scope_server_is_ignored_and_an_unread_one_is_counted():
    ids = Ids()
    live, gone = server(ids, "win-live", rg="rg-a"), server(ids, "win-gone", rg="rg-a", deleted="2026-11-01T00:00:00Z")
    accts = [ad_account(ids, "shared-x", account_type="SHARED", status="NO MATCH")]
    nm = namer([live, gone], ad=accts)
    scope = [{"selector_type": "individual_server", "selector": {"server": {"id": gone["id"], "name": "win-gone"}}}, {"selector_type": "individual_server", "selector": {"server": {"id": live["id"], "name": "win-live"}}}]
    rows, _ = resolve(nm, "active_directory", ad_selector(specific=["shared-x"], servers=scope))
    row = next(r for r in rows if r["kind"] == "resolved")
    assert nm.sets[row["scope_set"]] == [live["id"]] and "scope_reason" not in row          # F6: nothing to say about the deleted one
    hidden = {"id": ids(), "labels": {}, "state": "ACTIVE"}
    nm2 = namer([live], ad=accts, team=[{"id": live["id"], "labels": {}, "state": "ACTIVE"}, hidden])
    scope2 = [{"selector_type": "individual_server", "selector": {"server": {"id": hidden["id"], "name": "x"}}}]
    row = next(r for r in resolve(nm2, "active_directory", ad_selector(specific=["shared-x"], servers=scope2))[0] if r["kind"] == "resolved")
    assert row["scope_reason"]["code"] == "servers_unavailable"


def test_two_labels_that_differ_only_in_case_both_count_and_a_missing_state_is_not_not_active():
    ids = Ids()
    a = server(ids, "srv-a", {"Env": "prod", "env": "dev"})
    nm = namer([a])
    rows, _ = resolve(nm, "server_label", label_rule(env="prod"))
    assert codes(rows) == ["label_case_open"]                   # the folded reading finds it; it is not "matches nothing"
    rows, empty = resolve(namer([server(ids, "srv-b", {"Env": "dev", "env": "prod"})]), "server_label", label_rule(env="dev"))
    assert not empty
    nostate = server(ids, "srv-c", {"env": "prod"}, state=None)
    rows, _ = resolve(namer([nostate]), "server_label", label_rule(env="prod"))
    assert codes(rows) == ["servers_unavailable"] and "not active" not in json.dumps(rows)


def test_accounts_without_a_domain_or_a_group_or_an_owner_id_are_counted_not_dropped():
    ids = Ids()
    no_domain = ad_account(ids, "svc-a", domain=None, owner="u1", upn=None)
    rows, _ = resolve(namer(ad=[no_domain], users=[user("u1")]), "active_directory", ad_selector(domains=["a.test"]))
    assert codes(rows) == ["domain_unreadable"]
    no_group = ad_account(ids, "svc-b", owner="u1")
    no_group["resource_group_id"] = None
    rows, _ = resolve(namer(ad=[no_group], users=[user("u1")]), "active_directory", ad_selector(condition=("STARTS_WITH", "svc")))
    assert codes(rows) == ["accounts_unavailable"] and "resource_group_scope_open" not in codes(rows)
    no_id = ad_account(ids, "svc-c")
    no_id["matched_user"] = {"name": "Someone"}
    rows, _ = resolve(namer(ad=[no_id]), "active_directory", ad_selector(condition=("STARTS_WITH", "svc")))
    assert codes(rows) == ["owner_unreadable"]


def test_no_match_with_a_named_person_is_unconfirmed_and_a_plain_no_match_has_no_owner():
    ids = Ids()
    odd = ad_account(ids, "svc-a", status="NO MATCH", owner="u1")
    rows, _ = resolve(namer(ad=[odd], users=[user("u1")]), "active_directory", ad_selector(condition=("STARTS_WITH", "svc")))
    assert codes(rows) == ["owner_match_open"] and [r for r in rows if r["kind"] == "resolved"] == []
    assert "owner_match_open" in _fact("F7")["scope"]


def test_a_credential_shaped_label_on_an_unread_server_is_cleaned_in_the_naming_inputs():
    ids = Ids()
    read = server(ids, "srv-a", {"env": "prod"})
    secret_server = {"id": ids(), "labels": {"note": JWT}, "state": "ACTIVE"}
    nm = namer([read], team=[{"id": read["id"], "labels": {"env": "prod"}, "state": "ACTIVE"}, secret_server])
    kept = nm.missing_servers_input()
    assert kept[0]["labels"] == {"note": "[redacted]"} and nm.altered_missing_ids == {secret_server["id"]}
    model = {"naming_inputs": {"missing_servers": kept, "touched_server_ids": sorted(nm.altered_missing_ids), "rules": {}}}
    stored, _hits = engine.redact_model_for_storage_report(model)
    assert JWT not in json.dumps(stored)


def test_a_database_selector_with_no_connection_name_says_so_instead_of_a_question_mark():
    text = engine.describe_dynamic_selector(None, "database", {"_type": "database", "database_connections": [{"id": "c1"}], "database_accounts": [{"account_name_format": "EQUALS", "value": "x"}]})
    assert text == "Database accounts (connection not named in the scan) where name equals 'x'" and "?" not in text
    named = engine.describe_dynamic_selector(None, "database", {"_type": "database", "database_connections": [{"id": "c1", "name": "reporting-db"}], "database_accounts": []})
    assert named == "Database accounts in reporting-db"


def test_a_scalar_server_scope_is_not_understood_not_read_as_no_scope():
    ids = Ids()
    nm = namer(ad=[ad_account(ids, "shared-x", account_type="SHARED", status="NO MATCH")])
    sel = ad_selector(specific=["shared-x"])
    for bad in ("all-servers", {"selectors": "all-servers"}):
        sel["servers"] = bad
        rows, _ = resolve(nm, "active_directory", sel)
        assert codes(rows) == ["unsupported_selector"] and [r for r in rows if r["kind"] == "resolved"] == [], bad
