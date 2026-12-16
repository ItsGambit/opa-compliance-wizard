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
    return {"_type": "server_label", "account_selector_type": "usernames" if usernames else "all",
            "account_selector": ({"_type": "usernames", "usernames": list(usernames)} if usernames else {"_type": "all"}),
            "server_selector": {"labels": dict(labels)}}


def real_active_directory(server_id=None, labels=None, name_format="STARTS_WITH", value="svc-"):
    scope = []
    if labels:
        scope.append({"selector_type": "server_label", "selector": {"_type": "server_label", "labels": dict(labels)}})
    if server_id:
        scope.append({"selector_type": "individual_server", "selector": {"_type": "individual_server", "server": {"id": server_id, "name": "example-host", "type": "server"}}})
    return {"_type": "active_directory",
            "individual_accounts": {"by_condition": {"account_name_format": name_format, "value": value}},
            "shared_accounts": {"by_domain": ["example.test"], "by_matching_names": [{"account_name": "shared-one"}],
                                "specific_accounts": [{"account_name": "shared-two", "account_sid": SID, "domain": "example.test"}]},
            "servers": {"selectors": copy.deepcopy(scope)}, "ssh_servers": {"selectors": copy.deepcopy(scope)}}


def real_database(conn_id="conn-1", name_format="STARTS_WITH", value="app_"):
    return {"_type": "database", "database_connections": [{"id": conn_id, "name": "Example DB", "type": "mysql"}],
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
    ad["servers"]["selectors"][0]["_type"] = "z"
    ad["shared_accounts"]["_type"] = "w"
    assert naming.unknown_keys(ad, naming._SCHEMAS["active_directory"]) is False


@pytest.mark.parametrize("kind, selector, path", [
    ("server_label", real_server_label({"env": "prod"}) | {"surprise": 1}, "top level"),
    ("server_label", real_server_label({"env": "prod"}) | {"server_selector": {"labels": {"env": "prod"}, "new_field": 1}}, "server_selector"),
    ("active_directory", real_active_directory() | {"new_scope": {}}, "top level"),
    ("active_directory", real_active_directory(server_id="s-1") | {"servers": {"selectors": [{"selector_type": "individual_server", "selector": {"server": {"id": "s-1"}, "extra": 1}}]}}, "scope entry"),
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


def test_an_active_directory_rule_as_opa_returns_it_is_understood():
    ids = Ids()
    s1 = server(ids, "srv-a", {"env": "prod"})
    nm = namer([s1], ad=[ad_account(ids, "svc-one"), ad_account(ids, "other")])
    rows, _ = resolve(nm, "active_directory", real_active_directory(server_id=s1["id"], labels={"env": "prod"}))
    assert "unsupported_selector" not in codes(rows)


def test_a_database_rule_as_opa_returns_it_names_its_accounts():
    ids = Ids()
    nm = namer([], db=[db_account(ids, "app_one"), db_account(ids, "other")])
    rows, _ = resolve(nm, "database", real_database())
    assert "unsupported_selector" not in codes(rows)
    assert [r for r in rows if r.get("kind") == "resolved"] and all(r.get("label") != "other" and r.get("name") != "other" for r in rows)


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
