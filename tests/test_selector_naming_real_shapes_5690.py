"""5.69.0: selectors exactly as a real OPA tenant returns them (field names only, fictional values).

5.68.0 named nothing on a real tenant: every selector OPA returns carries the read-only `_type` discriminator (the API spec marks it required), the
schema check treated it as an unknown key, marked the rule altered and showed it as Not named. None of the 5.68.0 fixtures had it. These fixtures do,
at every level the real read showed (see the vendor notes on selector field names), and the guard at the end keeps all fixtures that way."""
import copy
import re
from pathlib import Path

import pytest

import create_secret_folders as engine
import selector_naming as naming
from naming_fixtures import Ids, ad_account, codes, db_account, namer, resolve, server

SID = "S-1-5-21-1111111111-2222222222-3333333333-1001"


def real_server_label(labels, usernames=None):
    """account_selector_type is `none` or `username`, and account_selector._type equals it (seen on a real tenant)."""
    return {"_type": "server_label", "account_selector_type": "username" if usernames else "none",
            "account_selector": ({"_type": "username", "usernames": list(usernames)} if usernames else {"_type": "none"}),
            "server_selector": {"labels": dict(labels)}}


def scope_entry(kind, server_id=None, labels=None):
    """One server limit of an Active Directory rule: `server_label` carries `labels`, `individual_server` carries `server`; the inner `_type` equals selector_type."""
    if kind == "server_label":
        return {"selector_type": "server_label", "selector": {"_type": "server_label", "labels": dict(labels)}}
    return {"selector_type": "individual_server", "selector": {"_type": "individual_server", "server": {"id": server_id, "name": "example-host", "type": "server"}}}


def real_active_directory(server_id=None, labels=None, name_format="STARTS_WITH", value="svc-"):
    """Active Directory selectors have no top-level `_type` on a real tenant."""
    scope = ([scope_entry("server_label", labels=labels)] if labels else []) + ([scope_entry("individual_server", server_id=server_id)] if server_id else [])
    return {"individual_accounts": {"by_condition": {"account_name_format": name_format, "value": value}},
            "shared_accounts": {"by_domain": ["example.test"], "by_matching_names": [{"account_name": "shared-one"}],
                                "specific_accounts": [{"account_name": "shared-two", "account_sid": SID, "domain": "example.test"}]},
            "servers": {"selectors": copy.deepcopy(scope)}, "ssh_servers": {"selectors": copy.deepcopy(scope)}}


def real_database(conn_id="conn-1", name_format="STARTS_WITH", value="app_"):
    """Database selectors have no top-level `_type` on a real tenant; connections carry `type`."""
    return {"database_connections": [{"id": conn_id, "name": "Example DB", "type": "mysql"}],
            "database_accounts": [{"account_name_format": name_format, "value": value}]}


# ---- every real path is accepted ----------------------------------------------------------------------------------------
@pytest.mark.parametrize("kind, selector", [
    ("server_label", real_server_label({"env": "prod"})),
    ("server_label", real_server_label({"env": "prod"}, usernames=["alice"])),
    ("active_directory", real_active_directory(server_id="s-1", labels={"env": "prod"})),
    ("database", real_database()),
])
def test_a_selector_as_opa_returns_it_is_not_marked_altered(kind, selector):
    inp = naming.build_input(kind, selector, "a rule", check=engine._credential_shaped)
    assert inp["altered"] is False and not inp.get("broken")
    tree, changed = engine._clean_selector_tree(selector)
    assert tree == selector and changed is False          # the redaction pass neither flags nor alters them


def test_the_type_field_is_ignored_at_every_level_and_only_that_one_key():
    sel = real_server_label({"env": "prod"})
    sel["server_selector"]["_type"] = "x"
    sel["account_selector"]["_type"] = "y"
    assert naming.unknown_keys(sel, naming._SCHEMAS["server_label"]) is False
    ad = real_active_directory(server_id="s-1", labels={"a": "b"})
    ad["_type"] = "active_directory"                      # absent on a real tenant, never "unknown" if present
    ad["servers"]["selectors"][0]["selector"]["_type"] = "server_label"
    assert naming.unknown_keys(ad, naming._SCHEMAS["active_directory"]) is False


@pytest.mark.parametrize("kind, selector, path", [
    ("server_label", real_server_label({"env": "prod"}) | {"surprise": 1}, "top level"),
    ("server_label", real_server_label({"env": "prod"}) | {"server_selector": {"labels": {"env": "prod"}, "new_field": 1}}, "server_selector"),
    ("active_directory", real_active_directory() | {"new_scope": {}}, "top level"),
    ("active_directory", real_active_directory(server_id="s-1") | {"servers": {"selectors": [scope_entry("individual_server", server_id="s-1") | {"extra": 1}]}}, "scope entry"),
    ("active_directory", real_active_directory(server_id="s-1") | {"servers": {"selectors": [{"selector_type": "individual_server", "selector": {"server": {"id": "s-1", "extra": 1}}}]}}, "scope server"),
    ("active_directory", real_active_directory() | {"shared_accounts": {"specific_accounts": [{"account_name": "x", "extra": 1}]}}, "specific account"),
    ("server_label", real_server_label({"env": "prod"}, usernames=["a"]) | {"account_selector": {"_type": "username", "usernames": ["a"], "extra": 1}}, "account selector"),
    ("active_directory", real_active_directory(labels={"a": "b"}) | {"servers": {"selectors": [{"selector_type": "server_label", "selector": {"labels": {"a": "b"}, "server_selector": {"labels": {"a": "b"}}}}]}}, "scope server_selector"),
    ("database", real_database() | {"surprise": 1}, "top level"),
    ("database", real_database() | {"database_connections": [{"id": "c", "name": "n", "type": "mysql", "extra": 1}]}, "connection"),
])
def test_a_genuinely_unknown_key_still_marks_the_rule_altered(kind, selector, path):
    assert naming.build_input(kind, selector, "a rule", check=engine._credential_shaped)["altered"] is True, path


# ---- end to end: the rules name what they match --------------------------------------------------------------------------
def test_a_label_rule_as_opa_returns_it_names_the_matching_servers():
    ids = Ids()
    a, b, c = server(ids, "srv-a", {"env": "prod"}), server(ids, "srv-b", {"env": "prod"}), server(ids, "srv-c", {"env": "test"})
    nm = namer([a, b, c])
    rows, _ = resolve(nm, "server_label", real_server_label({"env": "prod"}))
    assert codes(rows) == []
    ref = next(r for r in rows if r["kind"] == "server_set")
    assert set(nm.sets[ref["set_id"]]) == {a["id"], b["id"]}


def test_an_active_directory_rule_as_opa_returns_it_names_exactly_its_accounts_and_its_scope():
    ids = Ids()
    s1 = server(ids, "srv-a", {"env": "prod"})
    nm = namer([s1], ad=[ad_account(ids, "svc-one"), ad_account(ids, "other"), ad_account(ids, "shared-two", account_type="SHARED")])
    rows, _ = resolve(nm, "active_directory", real_active_directory(server_id=s1["id"]) | {"shared_accounts": {"specific_accounts": [{"account_name": "shared-two", "account_sid": SID, "domain": "example.test"}]}})
    assert codes(rows) == []
    assert sorted(r["name"] for r in rows) == ["shared-two", "svc-one@example.test"]
    assert {r["scope_text"] for r in rows} == {"Only on servers srv-a; or SSH servers srv-a"}      # the one server, on both the server and the SSH limit


def test_a_database_rule_as_opa_returns_it_names_exactly_its_accounts():
    ids = Ids()
    nm = namer([], db=[db_account(ids, "app_one"), db_account(ids, "app_two"), db_account(ids, "other")])
    rows, _ = resolve(nm, "database", real_database())
    assert codes(rows) == []
    assert sorted(r["name"] for r in rows if r["kind"] == "resolved") == ["app_one", "app_two"]


# ---- F1: the type fields must agree, and a kind OCW does not know is not named -------------------------------------------
def _altered(kind, selector):
    return naming.build_input(kind, selector, "a rule", check=engine._credential_shaped)["altered"]


def test_f1_a_top_level_type_that_differs_from_the_selector_type_is_not_named():
    sel = real_server_label({"env": "prod"})
    sel["_type"] = "database"
    assert _altered("server_label", sel) is True
    ids = Ids()
    nm = namer([server(ids, "srv-a", {"env": "prod"})])
    rows, _ = resolve(nm, "server_label", sel)
    assert codes(rows) == ["unsupported_selector"]


def test_f1_an_account_selector_type_that_differs_from_account_selector_type_is_not_named():
    sel = real_server_label({"env": "prod"}, usernames=["a"])
    sel["account_selector"]["_type"] = "none"
    assert _altered("server_label", sel) is True
    sel = real_server_label({"env": "prod"})
    sel["account_selector_type"] = "username"           # the sibling says username, the object says none
    assert _altered("server_label", sel) is True


def test_f1_a_scope_entry_whose_inner_type_differs_from_its_selector_type_is_not_named():
    sel = real_active_directory(labels={"a": "b"})
    sel["servers"]["selectors"][0]["selector"]["_type"] = "individual_server"
    assert _altered("active_directory", sel) is True


@pytest.mark.parametrize("entry", [
    {"selector": {"_type": "server_label", "labels": {"a": "b"}}},                                              # selector_type missing
    {"selector_type": "something_new", "selector": {"_type": "something_new", "labels": {"a": "b"}}},          # a kind OCW does not know
    {"selector_type": "server_label", "selector": {"_type": "server_label"}},                                    # the matching key is missing
    {"selector_type": "server_label", "selector": {"_type": "server_label", "labels": {"a": "b"}, "server": {"id": "s", "name": "n", "type": "server"}}},   # both keys
    {"selector_type": "individual_server", "selector": {"_type": "individual_server", "labels": {"a": "b"}}},     # the wrong key for the kind
    {"selector_type": "individual_server", "selector": {"_type": "individual_server", "labels": {"a": "b"}, "server": {"id": "s", "name": "n", "type": "server"}}},
])
def test_f1_a_scope_entry_without_exactly_the_one_matching_key_for_a_known_kind_is_not_named(entry):
    sel = real_active_directory()
    sel["servers"] = {"selectors": [entry]}
    assert _altered("active_directory", sel) is True
    sel = real_active_directory()
    sel["ssh_servers"] = {"selectors": [entry]}
    assert _altered("active_directory", sel) is True


def test_f1_the_real_tenant_combinations_all_pass_and_name_correctly():
    ids = Ids()
    a, b = server(ids, "srv-a", {"env": "prod"}), server(ids, "srv-b", {"env": "test"})
    nm = namer([a, b], ad=[ad_account(ids, "svc-one")], db=[db_account(ids, "app_one")])
    for sel in (real_server_label({"env": "prod"}), real_server_label({"env": "prod"}, usernames=["alice"])):
        assert _altered("server_label", sel) is False
        rows, _ = resolve(nm, "server_label", sel)
        ref = next(r for r in rows if r["kind"] == "server_set")
        assert set(nm.sets[ref["set_id"]]) == {a["id"]}
    for scope in ([scope_entry("server_label", labels={"env": "prod"})], [scope_entry("individual_server", server_id=b["id"])],
                  [scope_entry("server_label", labels={"env": "prod"}), scope_entry("individual_server", server_id=b["id"])]):
        sel = real_active_directory()
        sel["servers"], sel["ssh_servers"] = {"selectors": scope}, {"selectors": scope}
        assert _altered("active_directory", sel) is False
        rows, _ = resolve(nm, "active_directory", sel)
        assert "unsupported_selector" not in codes(rows) and [r for r in rows if r["kind"] == "resolved"]
    assert _altered("database", real_database()) is False
    # `_type` may be absent where a real tenant has none (active_directory, database): both with and without it, equal to the selector type, pass
    assert _altered("active_directory", real_active_directory() | {"_type": "active_directory"}) is False
    assert _altered("database", real_database() | {"_type": "database"}) is False


# ---- the guard: fixtures stay API-shaped ---------------------------------------------------------------------------------
def test_the_naming_fixtures_build_api_shaped_selectors():
    from naming_fixtures import ad_selector, db_selector, label_rule
    assert label_rule(a="b")["_type"] and ad_selector(condition=("STARTS_WITH", "x"))["_type"] and db_selector([("STARTS_WITH", "x")])["_type"]
    assert db_selector([("STARTS_WITH", "x")])["database_connections"][0]["type"]


def test_every_test_selector_literal_carries_the_type_field():
    """A selector written inline in a test must carry `_type` as OPA's API does, unless it is one of the deliberate not-understood shapes listed here."""
    deliberate = {("test_access_names_5446.py", '{"server_selector": {"labels": {}}}'), ("test_access_names_5446.py", '{"server_selector": {}}')}
    bad = []
    for path in sorted(Path(__file__).parent.glob("test_*.py")) + [Path(__file__).parent / "naming_fixtures.py"]:
        if path.name == Path(__file__).name:
            continue
        for number, line in enumerate(path.read_text(encoding="utf-8").splitlines(), 1):
            if re.search(r'\{"server_selector"|\{"database_connections": \[\{"id"', line) and "_type" not in line:
                if not any(path.name == f and frag in line for f, frag in deliberate):
                    bad.append(f"{path.name}:{number}")
    assert bad == []
