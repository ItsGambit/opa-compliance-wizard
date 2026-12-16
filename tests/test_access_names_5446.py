"""5.44.6: last used by exact account name when the System Log id differs from
the OPA account id; Active Directory shared accounts named from the rule;
server_label selectors resolved to named servers. Names, ids and projects are
all placeholders."""
import pytest

import create_secret_folders as engine

SEL_RG = "rg-1"


class FakeOktaClient:
    def __init__(self, events):
        self._events = events

    def get_system_log_page(self, path):  # 5.50.0 polling pass: an empty page means "caught up"
        self.__dict__.setdefault("page_paths", []).append(path)
        pages = self.__dict__.setdefault("pages", [])
        return pages.pop(0) if pages else ([], None)

    def get_system_log(self, **_kwargs):
        return self._events, True


def _event(name, event_type, debug, target_id="log-id-unrelated"):
    return {
        "uuid": "e-" + name, "eventType": event_type, "published": "2026-10-03T00:00:00.000Z",
        "actor": {"id": "00uActor"}, "outcome": {"result": "SUCCESS"},
        "debugContext": {"debugData": dict(debug)},
        "target": [{"id": target_id, "type": "Service Account", "displayName": name},
                   {"id": "team-1", "type": "Team", "displayName": "Example Team"}],
    }


def _lookup(events, requests):
    return engine.find_last_access_for_user(FakeOktaClient(events), "00uUSER", requests)


REVEAL = "pam.service_account.password.reveal"
DB = {"serviceAccountType": "DATABASE_ACCOUNT"}
KIND = "individual_database_account"
DB_REQ = [
    {"resource_kind": KIND, "resource_id": "a1", "account_name": "svc_app", "name_unique": True},
    {"resource_kind": KIND, "resource_id": "a2", "account_name": "audit", "name_unique": True},
]


@pytest.mark.parametrize("event_type,debug", [
    (REVEAL, DB),
    ("pam.resource.checkout", {"resourceType": "PAM_DATABASE_ACCOUNT"}),
])
def test_database_last_used_falls_back_to_the_exact_account_name_when_the_ids_differ(event_type, debug):
    res = _lookup([_event("svc_app", event_type, debug)], DB_REQ)
    assert len(res["a1"]["events"]) == 1 and res["a1"]["events"][0]["matched_by"] == "name"
    assert res["a2"]["events"] == [] and "ambiguous" not in res["a2"]


def test_name_fallback_is_exact_and_family_bound():
    events = [
        _event("SVC_APP", REVEAL, DB),                                  # case differs
        _event("svc_app_2", REVEAL, DB),                                # longer name
        _event("svc", REVEAL, DB),                                      # substring
        _event("svc_app", REVEAL, {"serviceAccountType": "PAM_AD_ACCOUNT"}),   # other family
        _event("svc_app", REVEAL, {}),                                  # no family evidence
    ]
    res = _lookup(events, DB_REQ)
    assert res["a1"]["events"] == [] and res["a1"]["complete"] is True and "ambiguous" not in res["a1"]


def test_name_is_not_used_without_the_request_carrying_it():
    res = _lookup([_event("svc_app", REVEAL, DB)], [{"resource_kind": KIND, "resource_id": "a1"}])
    assert res["a1"]["events"] == []


def test_id_match_still_works_and_is_not_marked_as_a_name_match():
    res = _lookup([_event("svc_app", REVEAL, DB, target_id="a1")], DB_REQ)
    assert len(res["a1"]["events"]) == 1 and "matched_by" not in res["a1"]["events"][0]


def test_a_shared_name_is_ambiguous_not_guessed_and_not_never_used():
    req = [
        {"resource_kind": KIND, "resource_id": "a1", "account_name": "svc_app", "name_unique": False},
        {"resource_kind": KIND, "resource_id": "a3", "account_name": "svc_app", "name_unique": False},
    ]
    res = _lookup([_event("svc_app", REVEAL, DB)], req)
    assert res["a1"]["events"] == [] and res["a1"]["ambiguous"] is True
    assert res["a3"]["events"] == [] and res["a3"]["ambiguous"] is True
    # an id match for one of them is attributed by id; the other is not flagged
    res = _lookup([_event("svc_app", REVEAL, DB, target_id="a1")], req)
    assert len(res["a1"]["events"]) == 1 and res["a3"]["events"] == [] and "ambiguous" not in res["a3"]


def test_active_directory_last_used_falls_back_to_the_account_name():
    req = [{"resource_kind": "individual_active_directory_account", "resource_id": "d1", "account_name": "svc_one", "name_unique": True}]
    assert len(_lookup([_event("svc_one", REVEAL, {"serviceAccountType": "PAM_AD_ACCOUNT"})], req)["d1"]["events"]) == 1
    assert _lookup([_event("svc_one", REVEAL, DB)], req)["d1"]["events"] == []


def _dbacct(aid, name, conn="c1"):
    return {"id": aid, "account_name": name, "database_connection": {"id": conn, "name": "example-conn-" + conn},
            "project_id": "p1", "project_name": "Example Project", "resource_group_id": SEL_RG}


def _dbsel(conns, *conds):
    return {"_type": "database", "database_connections": [{"id": c, "name": "n", "type": "mysql"} for c in conns],
            "database_accounts": [{"account_name_format": f, "value": v} for f, v in conds]}


def _namer(servers=(), ad=(), db=(), team="same", users=()):
    import selector_naming
    team_servers = [{"id": s["id"], "labels": s.get("labels"), "state": s.get("state")} for s in servers] if team == "same" else team
    return selector_naming.Namer(list(servers), team_servers, None if ad is None else list(ad), None if db is None else list(db), list(users))


def _resolve(rule, namer, rg=SEL_RG):
    return engine._resolve_rule(rule, {"namer": namer}, rg)[0]


def test_resolved_rows_carry_the_name_and_whether_it_is_unique():
    accts = [_dbacct("a1", "svc_app"), _dbacct("a3", "audit"), _dbacct("a5", "svc_app", conn="c2")]
    rule = {"resource_type": "database_based_resource", "resource_selector": {"selectors": [{"selector_type": "database", "selector": _dbsel(["c1", "c2"], ("EQUALS", "svc_app"))}]}}
    rows = _resolve(rule, _namer(db=accts))
    assert [(r["id"], r["account_name"], r["name_unique"]) for r in rows] == [("a1", "svc_app", False), ("a5", "svc_app", False)]
    rule["resource_selector"]["selectors"][0]["selector"] = _dbsel(["c1"], ("EQUALS", "audit"))
    assert _resolve(rule, _namer(db=accts))[0]["name_unique"] is True


AD_ACCOUNTS = [
    {"id": "d1", "account_name": "svc_one", "sam_account_name": "svc_one", "upn": "svc_one@example.test", "domain": {"name": "example.test"},
     "account_type": "INDIVIDUAL", "match_status": "NO MATCH", "resource_group_id": SEL_RG, "project_id": "p1", "project_name": "Example Project"},
    {"id": "d2", "account_name": "shared_admin", "sam_account_name": "shared_admin", "upn": "shared_admin@example.test", "domain": {"name": "example.test"},
     "account_type": "SHARED", "match_status": "NO MATCH", "resource_group_id": SEL_RG},
]


def _ad_rule(selector):
    return {"resource_type": "active_directory_based_resource",
            "resource_selector": {"selectors": [{"selector_type": "active_directory", "selector": selector}]}}


def test_ad_shared_accounts_named_in_the_rule_become_named_rows_and_the_rest_is_one_not_named_row():
    out = _resolve(_ad_rule({"shared_accounts": {
        "specific_accounts": [{"account_name": "shared_admin"}, {"account_name": "shared_other", "account_sid": "S-1-5-21-1-2-3-1002", "domain": "example.test"}],
        "by_domain": ["example.test"]}}), _namer(ad=AD_ACCOUNTS))
    assert [(r["kind"], r.get("name")) for r in out[:2]] == [("resolved", "shared_admin"), ("resolved", "shared_other")]
    assert out[0]["id"] == "d2" and out[0]["name_unique"] is True and out[1]["id"] == "shared:shared_other"
    # the domain rule also matches the individual account in that domain: the open question O10, one Not-named row
    assert [r["kind"] for r in out] == ["resolved", "resolved", "not_named"] and out[2]["reason"]["code"] == "account_type_open"


def test_ad_individual_and_shared_parts_are_both_kept():
    shared = {"specific_accounts": [{"account_name": "shared_admin"}]}
    cond = {"by_condition": {"account_name_format": "STARTS_WITH", "value": "svc"}}
    ad = [dict(AD_ACCOUNTS[0], match_status="MATCH", matched_user={"id": "u1", "name": "Example Person"}), AD_ACCOUNTS[1]]
    namer = _namer(ad=ad, users=[{"id": "u1", "groups": []}])
    out = _resolve(_ad_rule({"individual_accounts": cond, "shared_accounts": shared}), namer)
    assert sorted(r["name"] for r in out) == ["shared_admin", "svc_one@example.test"] and all(r["kind"] == "resolved" for r in out)
    # an account matched both ways appears once
    ind = [dict(ad[0]), dict(ad[1], account_type="INDIVIDUAL", match_status="NO MATCH")]
    out = _resolve(_ad_rule({"individual_accounts": {"by_domain": ["example.test"]}, "shared_accounts": shared}), _namer(ad=ind, users=[{"id": "u1", "groups": []}]))
    assert sorted(r["name"] for r in out if r["kind"] == "resolved") == ["shared_admin@example.test", "svc_one@example.test"] and len(out) == 2


def _server(sid, host, labels, state="ACTIVE", rg=SEL_RG):
    return {"id": sid, "hostname": host, "labels": labels, "state": state, "deleted_at": None,
            "project_id": "p1", "project_name": "Example Project", "resource_group_id": rg}


SERVERS = [
    _server("s1", "example-web-01", {"env": "prod", "tier": "web"}),
    _server("s2", "example-db-01", {"env": "prod", "tier": "db"}),
    _server("s3", "example-dev-01", {"env": "dev"}),
]


def _label_sel(**labels):
    return {"_type": "server_label", "server_selector": {"labels": labels}, "account_selector_type": "none", "account_selector": {"_type": "none"}}


def _server_rule(selector):
    return {"resource_type": "server_based_resource",
            "resource_selector": {"selectors": [{"selector_type": "server_label", "selector": selector}]}}


def _servers_of(rows, namer):
    ref = next((r for r in rows if r["kind"] == "server_set"), None)
    return sorted(namer.sets[ref["set_id"]]) if ref else []


def test_server_label_selector_resolves_to_a_named_server_set():
    namer = _namer(SERVERS)
    out = _resolve(_server_rule(_label_sel(env="prod")), namer)
    assert [r["kind"] for r in out] == ["server_set"] and _servers_of(out, namer) == ["s1", "s2"]
    assert out[0]["label_scope"] == "team" and "Servers labeled env=prod" in out[0]["via_selector"]
    model = {"servers": [dict(s) for s in SERVERS], "server_sets": namer.sets}
    import access_rows
    rows = list(access_rows.rule_rows({"resolutions": out}, model))
    assert [(r["name"], r["id"], r["resource_kind"]) for r in rows] == [("example-web-01", "s1", "individual_server"), ("example-db-01", "s2", "individual_server")]
    assert rows[0]["project_name"] == "Example Project"


def test_server_label_selector_reasons_when_not_certain():
    # successor of "stays a selector when not certain": every case is a named set, an empty rule or one Not-named row with its code
    def codes(sel, servers=SERVERS, rg=SEL_RG, team="same"):
        namer = _namer(servers, team=team)
        rows, empty, _i = engine._resolve_rule(_server_rule(sel), {"namer": namer}, rg)
        return [r["reason"]["code"] for r in rows if r["kind"] == "not_named"], bool(empty), _servers_of(rows, namer)
    assert codes(_label_sel(env="prod")) == ([], False, ["s1", "s2"])
    assert codes(_label_sel(env="staging")) == ([], True, [])                               # nothing matches: the rule is empty
    assert codes(_label_sel(env="prod"), team=None) == (["servers_unavailable"], False, ["s1", "s2"])    # the full list was not read: named, plus one row
    assert codes(_label_sel(env="prod"), rg=None) == ([], False, ["s1", "s2"])             # a label rule is team-wide: no resource group is needed
    assert codes(_label_sel(env="prod"), rg="rg-2") == ([], False, ["s1", "s2"])           # ... and the policy's group does not limit it (F1a)
    assert codes(_label_sel(**{"system.cloud_provider": "aws"})) == ([], True, [])         # no server carries it: nothing to name
    assert codes({"server_selector": {"labels": {}}})[0] == ["unsupported_selector"]
    assert codes({"server_selector": {}})[0] == ["unsupported_selector"]
    assert codes(_label_sel(env="Prod"))[0] == ["label_case_open"]                          # only matches if case is ignored
    assert codes(_label_sel(env="prod", tier="web"))[0] == ["label_combination_open"]       # all-labels vs any-label readings differ
    inactive = _server("s4", "example-old-01", {"env": "prod"}, state="INACTIVE")
    assert codes(_label_sel(env="prod"), servers=SERVERS + [inactive]) == (["server_not_active"], False, ["s1", "s2"])
    unlabeled = {"id": "s5", "hostname": "example-x", "resource_group_id": SEL_RG}
    assert "server_labels_unreadable" in codes(_label_sel(env="prod"), servers=SERVERS + [unlabeled])[0]
    assert codes(_label_sel(tier="web"))[2] == ["s1"]
    # without the lists a rule is still understood by kind: no namer means the selector kind is not understood
    out = engine._resolve_rule(_server_rule(_label_sel(env="prod")), {}, SEL_RG)[0]
    assert [r["reason"]["code"] for r in out] == ["unsupported_selector_kind"]
