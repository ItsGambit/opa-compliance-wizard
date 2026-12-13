"""5.68.0: the two expanders (access_rows.py and frontend/src/utils/ruleResources.ts) are checked against one fixture the resolver generates
(tests/fixtures/naming/expander_cases.json). Here: the fixture is what the resolver makes today, and the Python expander gives its answers. The browser's
expander is asserted against the same file in ruleResources.crosslang.test.ts. Regenerate with OCW_WRITE_FIXTURES=1 after a deliberate change."""
import json
import os
from pathlib import Path

import access_rows
import create_secret_folders as engine
import selector_naming as naming
from naming_fixtures import Ids, ad_account, ad_selector, db_account, db_selector, label_rule, namer, server, user

FIXTURE = Path(__file__).resolve().parent / "fixtures" / "naming" / "expander_cases.json"


def generate():
    ids = Ids(909)
    servers = [server(ids, f"host-{i}", {"env": "prod" if i < 4 else "dev"}, rg=f"rg-{i % 2}", state="ACTIVE" if i != 3 else "DISABLED") for i in range(6)]
    accounts = [ad_account(ids, "svc-mine", owner="u1"), ad_account(ids, "svc-theirs", owner="u2"), ad_account(ids, "svc-orphan", status="NO MATCH"),
                ad_account(ids, "svc-pending", status="PARTIAL MATCH", owner="u2")]
    users = [user("u1", ["g1"]), user("u2", ["g9"])]
    nm = namer(servers, ad=accounts, db=[db_account(ids, "Reporting")], users=users)
    cases = {}
    selectors = {
        "label_set_with_rows": [("server_label", label_rule(env="prod"))],
        "label_nothing": [("server_label", label_rule(env="staging"))],
        "label_two_open": [("server_label", label_rule(env="prod", tier="x"))],
        "accounts_owned": [("active_directory", ad_selector(condition=("STARTS_WITH", "svc")))],
        "standing": [("active_directory", ad_selector(names=["future-name"]))],
        "database_open": [("database", db_selector([("EQUALS", "reporting")]))],
        "mixed": [("server_label", label_rule(env="prod")), ("active_directory", ad_selector(names=["future-name"]))],
    }
    for name, entries in selectors.items():
        rule = {"name": name, "resource_type": "x", "resource_selector": {"selectors": [{"selector_type": t, "selector": s} for t, s in entries]}}
        rows, empty, _inputs = engine._resolve_rule(rule, {"namer": nm}, "rg-a", frozenset(["g1"]))
        out_rule = {"name": name, "resolutions": rows, **({"empty": {"text": empty}} if empty else {})}
        model = {"servers": servers, "server_sets": nm.sets}
        cases[name] = {"rule": out_rule, "expected_ids": sorted(r["id"] for r in access_rows.rule_rows(out_rule, model)),
                       "expected_counts": access_rows.rule_counts(out_rule, model),
                       "expected_owned": dict(sorted(access_rows.rule_summary(out_rule, model)["owned"].items()))}
    return {"servers": servers, "server_sets": nm.sets, "cases": cases}


def test_the_fixture_is_what_the_resolver_makes_today():
    made = generate()
    if os.environ.get("OCW_WRITE_FIXTURES") == "1":
        FIXTURE.write_text(json.dumps(made, indent=1, sort_keys=True) + "\n")
    assert json.loads(FIXTURE.read_text()) == json.loads(json.dumps(made, sort_keys=True)), "regenerate with OCW_WRITE_FIXTURES=1"


def test_the_python_expander_gives_the_fixture_answers():
    data = json.loads(FIXTURE.read_text())
    model = {"servers": data["servers"], "server_sets": data["server_sets"]}
    for name, case in data["cases"].items():
        assert sorted(r["id"] for r in access_rows.rule_rows(case["rule"], model)) == case["expected_ids"], name
        assert access_rows.rule_counts(case["rule"], model) == case["expected_counts"], name
    assert data["cases"]["label_set_with_rows"]["expected_counts"]["named"] == 3
    assert data["cases"]["accounts_owned"]["expected_owned"] == {"u1": 1, "u2": 1}
